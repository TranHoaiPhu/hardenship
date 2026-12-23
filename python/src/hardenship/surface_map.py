from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any

from .constants import MAX_SOURCE_FILE_BYTES, TOOL_VERSION
from .fs_walk import create_ignore_matcher, is_source_candidate, load_ignore_patterns, walk_files
from .source_scan import detect_stacks

ZONE_PATTERNS = [
    {
        "zone": "auth-and-crypto",
        "label": "Authentication, Authorization & Cryptography",
        "pathRe": re.compile(
            r"(?:^|[/_.-])(?:auth|authz|cred|credentials|login|session|token|jwt|oauth|ldap|rbac|policy|seal|sealed|storeseal|manifestsign|signing|crypto|keystore|secret|license|protect|selfprotect|security)(?:[/_.-]|$)",
            re.IGNORECASE,
        ),
        "contentRe": re.compile(
            "".join((r"\b(?:PBKDF2|Ed25519|Fer", r"net|AESGCM|jwt\.|bcrypt|argon2|CryptProtectData|compare_digest|timingSafeEqual|verify_password)\b"))
        ),
    },
    {
        "zone": "api-and-ipc",
        "label": "API Endpoints, Local Servers & IPC Bridges",
        "pathRe": re.compile(
            r"(?:^|[/_.-])(?:routes?|router|api|server|endpoints?|controller|ipc|bridge|webview|window|preload)(?:[/_.-]|$)",
            re.IGNORECASE,
        ),
        "contentRe": re.compile(
            r"(?:@(?:app|router)\.(?:get|post|put|delete|patch|api_route)|app\.(?:get|post|put|delete|use)\(|ipcMain\.handle|contextBridge\.exposeInMainWorld|tauri::command|http\.HandleFunc)"
        ),
    },
    {
        "zone": "packaging-and-build",
        "label": "Build, Compilation, Packaging & Installers",
        "pathRe": re.compile(
            r"(?:^|[/_.-])(?:build|packaging|package|setup|installer|release|signing|obfuscate|compiled|bundlecheck|secretscan|vite\.config|webpack\.config|electron-builder|tauri\.conf|cargo\.toml|pyproject\.toml|dockerfile)(?:[/_.-]|$)|\.(?:nsi|spec)$",
            re.IGNORECASE,
        ),
        "contentRe": re.compile("".join((r"(?:PyInstaller|nui", r"tka|electron-builder|makensis|signtool|codesign|sourcemap|profile\.release)")), re.IGNORECASE),
    },
    {
        "zone": "ci-and-supply-chain",
        "label": "CI/CD Pipelines & Dependency Manifests",
        "pathRe": re.compile(
            r"(?:\.github/workflows/|\.gitlab-ci|jenkinsfile|package\.json$|package-lock\.json$|pnpm-lock\.yaml$|requirements.*\.txt$|poetry\.lock$|cargo\.lock$|go\.sum$)",
            re.IGNORECASE,
        ),
        "contentRe": None,
    },
    {
        "zone": "client-ui",
        "label": "Frontend & Client UI Surface",
        "pathRe": re.compile(r"(?:^|/)(?:web|frontend|client|ui|renderer|pages|components)/", re.IGNORECASE),
        "contentRe": None,
    },
]

ROUTE_EXTRACTORS = [
    {
        "stack": "python-fastapi-flask",
        "extensions": frozenset({".py", ".pyw"}),
        "regex": re.compile(r"""@(?:app|router|bp)\.(get|post|put|delete|patch|api_route)\(\s*["']([^"']+)["']""", re.IGNORECASE),
    },
    {
        "stack": "node-express-hono",
        "extensions": frozenset({".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"}),
        "regex": re.compile(r"""\b(?:app|router|fastify)\.(get|post|put|delete|patch)\(\s*["']([^"']+)["']""", re.IGNORECASE),
    },
    {
        "stack": "electron-ipc",
        "extensions": frozenset({".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"}),
        "regex": re.compile(r"""\bipcMain\.(handle|on)\(\s*["']([^"']+)["']""", re.IGNORECASE),
    },
    {
        "stack": "go-http",
        "extensions": frozenset({".go"}),
        "regex": re.compile(r"""\b(?:HandleFunc|GET|POST|PUT|DELETE)\(\s*["']([^"']+)["']"""),
    },
]

LOCKFILES = frozenset({
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "poetry.lock",
    "uv.lock",
    "pdm.lock",
    "pipfile.lock",
    "cargo.lock",
    "go.sum",
})

_CI_SEC_RE = re.compile(r"(?:hardenship|codeql|semgrep|gitleaks|trivy|bandit|sarif)", re.IGNORECASE)
_CODE_SIGN_RE = re.compile(r"(?:signtool|codesign|cosign|notarytool)", re.IGNORECASE)
_MANIFEST_SIGN_RE = re.compile(r"(?:Ed25519|verify_manifest_signature|files\.sha256\.sig|SHA256SUMS)", re.IGNORECASE)


def map_security_surface(
    target_dir: str | Path,
    ignore: list[str] | None = None,
    exclude_dirs: list[str] | None = None,
) -> dict[str, Any]:
    started_at = time.monotonic()
    root_dir = os.path.abspath(str(target_dir))
    if not os.path.isdir(root_dir):
        raise ValueError(f"Target directory does not exist: {root_dir}")

    ignore_patterns = [*load_ignore_patterns(root_dir), *(ignore or [])]
    ignore_matcher = create_ignore_matcher(ignore_patterns)
    all_files = walk_files(root_dir, extra_skip_dirs=exclude_dirs, ignore_matcher=ignore_matcher)
    stacks = detect_stacks(root_dir, all_files)

    zones: dict[str, dict[str, Any]] = {z["zone"]: {"label": z["label"], "files": []} for z in ZONE_PATTERNS}
    entry_points: list[dict[str, Any]] = []
    lockfiles_found: list[str] = []
    manifest_files: list[str] = []
    has_ci_workflow = False
    has_security_gate_in_ci = False
    has_code_signing = False
    has_manifest_signing = False

    for file in all_files:
        rel_posix = file["relPosix"]
        abs_path = file["absPath"]
        base = os.path.basename(rel_posix).lower()
        if base in LOCKFILES:
            lockfiles_found.append(rel_posix)
        if base in ("package.json", "pyproject.toml", "requirements.txt", "cargo.toml", "go.mod"):
            manifest_files.append(rel_posix)
        if rel_posix.startswith(".github/workflows/") or base == ".gitlab-ci.yml":
            has_ci_workflow = True

        if not is_source_candidate(abs_path):
            continue
        try:
            if os.path.getsize(abs_path) > MAX_SOURCE_FILE_BYTES:
                continue
            content = Path(abs_path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if (rel_posix.startswith(".github/workflows/") or base == ".gitlab-ci.yml") and _CI_SEC_RE.search(content):
            has_security_gate_in_ci = True
        if _CODE_SIGN_RE.search(content):
            has_code_signing = True
        if _MANIFEST_SIGN_RE.search(content):
            has_manifest_signing = True

        for z in ZONE_PATTERNS:
            path_hit = bool(z["pathRe"].search(rel_posix))
            content_hit = bool(z["contentRe"].search(content)) if z["contentRe"] is not None else False
            if path_hit or content_hit:
                zones[z["zone"]]["files"].append(rel_posix)

        _, file_ext = os.path.splitext(rel_posix.lower())
        active = [ext for ext in ROUTE_EXTRACTORS if file_ext in ext["extensions"]]
        if active:
            for idx, line in enumerate(re.split(r"\r\n|\r|\n", content)):
                for ext in active:
                    for match in ext["regex"].finditer(line):
                        if len(match.groups()) >= 2:
                            method = match.group(1).upper()
                            route_path = match.group(2)
                        else:
                            method = "ROUTE"
                            route_path = match.group(1)
                        entry_points.append({
                            "kind": ext["stack"],
                            "method": method,
                            "path": route_path,
                            "file": rel_posix,
                            "line": idx + 1,
                        })

    zone_summary: dict[str, dict[str, Any]] = {}
    for key, data in zones.items():
        unique = sorted(set(data["files"]))
        zone_summary[key] = {
            "label": data["label"],
            "count": len(unique),
            "files": unique[:40],
        }

    questions: list[str] = []
    if zone_summary["auth-and-crypto"]["count"] > 0:
        questions.append(
            "Verify whether every secret, hash, and role decision in auth-and-crypto executes inside an authoritative server boundary or on an untrusted client host."
        )
    if entry_points:
        questions.append(
            f"Trace authentication, authorization, and input validation across all {len(entry_points)} discovered HTTP/IPC entry point(s), including default/fallback routes."
        )
    if any(s in stacks for s in ("pyinstaller", "electron", "tauri", "webview")):
        questions.append(
            "Audit the full source-to-artifact build pipeline: confirm what ships as native code vs readable scripts/assets, how local IPC tokens cross the WebView/renderer boundary, and how offline tampering is detected."
        )
    if manifest_files and not lockfiles_found:
        questions.append(
            "Dependency manifest(s) detected without a committed lockfile; verify reproducible dependency pinning in CI."
        )
    if has_ci_workflow and not has_security_gate_in_ci:
        questions.append(
            "CI workflow exists without an automated security or release-artifact gate; wire SARIF and dist checks into CI."
        )

    return {
        "mode": "surface-map",
        "tool": "hardenship",
        "version": TOOL_VERSION,
        "target": root_dir,
        "stacks": stacks,
        "posture": {
            "hasCiWorkflow": has_ci_workflow,
            "hasSecurityGateInCi": has_security_gate_in_ci,
            "hasCodeSigning": has_code_signing,
            "hasManifestSigning": has_manifest_signing,
            "lockfiles": lockfiles_found,
            "manifests": manifest_files,
        },
        "zones": zone_summary,
        "entryPoints": {
            "total": len(entry_points),
            "items": entry_points[:80],
        },
        "architecturalQuestions": questions,
        "stats": {
            "totalFilesDiscovered": len(all_files),
            "durationMs": int((time.monotonic() - started_at) * 1000),
        },
    }
