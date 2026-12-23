from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any

from .constants import MAX_SOURCE_FILE_BYTES, SEVERITY_ORDER, SEVERITY_WEIGHT, TOOL_VERSION
from .fs_walk import (
    create_ignore_matcher,
    decode_utf16_variants,
    is_source_candidate,
    load_ignore_patterns,
    walk_files,
)
from .rules import SECRET_PATTERNS, SOURCE_RULES, is_comment_line, is_rule_applicable, strip_python_docstrings

_NON_SHIPPED_DIR_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|__mocks__|spec|specs|testing|testdata|fixtures?|examples?|__examples?[^/]*|samples?|templates?|docs?|docs_src|benchmarks?|fuzz|e2e)/",
    re.IGNORECASE,
)
_NON_SHIPPED_FILE_RE = re.compile(
    r"(?:^test_[^/]*\.py|_test\.(?:py|go|rs)|\.(?:test|spec)\.[cm]?[jt]sx?|^conftest\.py)$",
    re.IGNORECASE,
)
_INLINE_IGNORE_RE = re.compile(r"hardenship-ignore(?::\s*([A-Z0-9,\-\s]+))?", re.IGNORECASE)


def is_non_shipped_path(rel_posix: str) -> bool:
    base = rel_posix.rsplit("/", 1)[-1]
    return bool(_NON_SHIPPED_DIR_RE.search(rel_posix) or _NON_SHIPPED_FILE_RE.search(base))


def _is_inline_ignored(line_text: str, rule_id: str) -> bool:
    m = _INLINE_IGNORE_RE.search(line_text)
    if not m:
        return False
    group = m.group(1)
    if not group:
        return True
    ids = [part.strip().upper() for part in re.split(r"[,\s]+", group) if part.strip()]
    return rule_id.upper() in ids


def detect_stacks(root_dir: str | Path, files: list[dict[str, str]]) -> list[str]:
    stacks: set[str] = set()
    rel_set = {f["relPosix"].lower() for f in files}
    bases = {os.path.basename(f["relPosix"]).lower() for f in files}

    if (
        "pyproject.toml" in bases
        or "requirements.txt" in bases
        or "setup.py" in bases
        or any(f["relPosix"].endswith(".py") for f in files)
    ):
        stacks.add("python")
    if any(f["relPosix"].endswith(".spec") for f in files):
        stacks.add("pyinstaller")
    if "package.json" in bases:
        stacks.add("node")
        try:
            pkg = json.loads((Path(root_dir) / "package.json").read_text(encoding="utf-8", errors="replace"))
            deps = {}
            if isinstance(pkg.get("dependencies"), dict):
                deps.update(pkg["dependencies"])
            if isinstance(pkg.get("devDependencies"), dict):
                deps.update(pkg["devDependencies"])
            if "electron" in deps or "electron-builder" in deps or "@electron-forge/cli" in deps:
                stacks.add("electron")
            if "@tauri-apps/api" in deps or "@tauri-apps/cli" in deps:
                stacks.add("tauri")
            if "vite" in deps:
                stacks.add("vite")
            if any(k in deps for k in ("react", "next", "vue", "svelte")):
                stacks.add("frontend")
            if any(k in deps for k in ("express", "fastify", "koa", "hono")):
                stacks.add("node-api")
        except (OSError, ValueError):
            pass
    if "cargo.toml" in bases:
        stacks.add("rust")
    if "go.mod" in bases:
        stacks.add("go")
    if any(f["relPosix"].endswith(".csproj") or f["relPosix"].endswith(".sln") for f in files):
        stacks.add("dotnet")
    if "cmakelists.txt" in bases:
        stacks.add("cpp")
    if "dockerfile" in bases or any(f["relPosix"].endswith(".dockerfile") for f in files):
        stacks.add("docker")
    if any("vite.config." in p for p in rel_set):
        stacks.add("vite")
    if any("tauri.conf.json" in p for p in rel_set):
        stacks.add("tauri")

    fastapi_re = re.compile(r"\bfrom\s+fastapi\b|\bimport\s+fastapi\b")
    nuitka_re = re.compile("".join((r"\bnui", r"tka\b")), re.IGNORECASE)
    webview_re = re.compile(r"\bimport\s+webview\b|\bpywebview\b", re.IGNORECASE)
    for f in files:
        if not f["relPosix"].endswith(".py"):
            continue
        if "fastapi" in stacks and "nuitka" in stacks and "webview" in stacks:
            break
        try:
            abs_path = f["absPath"]
            if os.path.getsize(abs_path) > 256 * 1024:
                continue
            text = Path(abs_path).read_text(encoding="utf-8", errors="replace")
            if "fastapi" not in stacks and fastapi_re.search(text):
                stacks.add("fastapi")
            if "nuitka" not in stacks and nuitka_re.search(text):
                stacks.add("nuitka")
            if "webview" not in stacks and webview_re.search(text):
                stacks.add("webview")
        except OSError:
            continue

    return sorted(stacks)


def compute_hardening_score(findings: list[dict[str, Any]]) -> int:
    penalty = sum(SEVERITY_WEIGHT.get(item.get("severity", ""), 0) for item in findings)
    return max(0, 100 - min(100, penalty))


def summarize_by_severity(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.get("severity", "")
        if sev in counts:
            counts[sev] += 1
    return counts


def exceeds_threshold(findings: list[dict[str, Any]], fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return False
    min_rank = SEVERITY_ORDER.get(fail_on.lower())
    if min_rank is None:
        return False
    return any(SEVERITY_ORDER.get(f.get("severity", ""), 0) >= min_rank for f in findings)


def scan_source(
    target_dir: str | Path,
    ignore: list[str] | None = None,
    exclude_dirs: list[str] | None = None,
    include_tests: bool = False,
) -> dict[str, Any]:
    started_at = time.monotonic()
    root_dir = os.path.abspath(str(target_dir))
    if not os.path.isdir(root_dir):
        raise ValueError(f"Target directory does not exist: {root_dir}")

    ignore_patterns = [*load_ignore_patterns(root_dir), *(ignore or [])]
    ignore_matcher = create_ignore_matcher(ignore_patterns)
    all_files = walk_files(root_dir, extra_skip_dirs=exclude_dirs, ignore_matcher=ignore_matcher)
    stacks = detect_stacks(root_dir, all_files)

    text_cache: dict[str, str | None] = {}

    def read_text(rel_posix: str) -> str | None:
        if rel_posix not in text_cache:
            abs_path = os.path.join(root_dir, *rel_posix.split("/"))
            try:
                if os.path.getsize(abs_path) <= MAX_SOURCE_FILE_BYTES:
                    text_cache[rel_posix] = Path(abs_path).read_text(encoding="utf-8", errors="replace")
                else:
                    text_cache[rel_posix] = None
            except OSError:
                text_cache[rel_posix] = None
        return text_cache[rel_posix]

    rule_context = {
        "rootDir": root_dir,
        "fileList": [f["relPosix"] for f in all_files],
        "readText": read_text,
    }

    findings: list[dict[str, Any]] = []
    scanned_files = 0
    skipped_large_files = 0
    secrets_only_files = 0

    for file in all_files:
        abs_path = file["absPath"]
        rel_posix = file["relPosix"]
        if not is_source_candidate(abs_path):
            continue
        try:
            size = os.path.getsize(abs_path)
        except OSError:
            continue
        if size > MAX_SOURCE_FILE_BYTES:
            skipped_large_files += 1
            continue
        try:
            raw = Path(abs_path).read_bytes()
        except OSError:
            continue

        scanned_files += 1
        secrets_only = not include_tests and is_non_shipped_path(rel_posix)
        if secrets_only:
            secrets_only_files += 1

        has_utf16_bom = len(raw) >= 2 and raw[0] == 0xFF and raw[1] == 0xFE
        if has_utf16_bom:
            usable = (len(raw) - 2) & ~1
            encodings = [("utf-16-le", raw[2 : 2 + usable].decode("utf-16-le", errors="replace"))]
        else:
            encodings = [("utf-8", raw.decode("utf-8", errors="replace").lstrip("\ufeff"))]
            if b"\x00" in raw:
                for variant in decode_utf16_variants(raw):
                    encodings.append(("utf-16-le", variant))

        for enc_label, enc_text in encodings:
            lines = re.split(r"\r\n|\r|\n", enc_text)
            for pattern in SECRET_PATTERNS:
                rx = pattern["regex"]
                validator = pattern.get("validateMatch")
                for idx, line_text in enumerate(lines):
                    if _is_inline_ignored(line_text, pattern["id"]):
                        continue
                    for match in rx.finditer(line_text):
                        if validator and not validator(match):
                            continue
                        findings.append({
                            "ruleId": pattern["id"],
                            "title": pattern["name"],
                            "category": "secrets",
                            "severity": pattern["severity"],
                            "cwe": pattern["cwe"],
                            "owasp": pattern["owasp"],
                            "file": rel_posix,
                            "line": idx + 1,
                            "detail": f"{pattern['name']} detected ({enc_label}, value redacted).",
                            "remediation": pattern["remediation"],
                        })
                        break

        primary_text = encodings[0][1]
        primary_lines = re.split(r"\r\n|\r|\n", primary_text)
        lower_rel = rel_posix.lower()
        is_py_file = lower_rel.endswith(".py") or lower_rel.endswith(".spec")
        structural_text = strip_python_docstrings(primary_text) if is_py_file else primary_text
        structural_lines = structural_text.split("\n") if is_py_file else primary_lines

        for rule in SOURCE_RULES:
            if secrets_only and rule["category"] != "secrets":
                continue
            if not is_rule_applicable(rule, rel_posix):
                continue
            applies = rule.get("applies")
            if applies and not applies(rel_posix, structural_text, rule_context):
                continue

            if rule["mode"] == "file":
                if primary_lines and _INLINE_IGNORE_RE.search(primary_lines[0]) and _is_inline_ignored(primary_lines[0], rule["id"]):
                    continue
                for hit in rule["check"](structural_text, rel_posix, rule_context):
                    hit_line = int(hit.get("line") or 1)
                    hit_line_text = primary_lines[hit_line - 1] if 0 < hit_line <= len(primary_lines) else ""
                    if _is_inline_ignored(hit_line_text, rule["id"]):
                        continue
                    findings.append({
                        "ruleId": rule["id"],
                        "title": rule["title"],
                        "category": rule["category"],
                        "severity": rule["severity"],
                        "cwe": rule["cwe"],
                        "owasp": rule["owasp"],
                        "file": rel_posix,
                        "line": hit_line,
                        "detail": hit["detail"],
                        "remediation": rule["remediation"],
                    })
            elif rule["mode"] == "line":
                rx = rule["regex"]
                for idx, line_text in enumerate(structural_lines):
                    orig_line = primary_lines[idx] if idx < len(primary_lines) else ""
                    if is_comment_line(line_text) or _is_inline_ignored(orig_line, rule["id"]):
                        continue
                    if rx.search(line_text):
                        findings.append({
                            "ruleId": rule["id"],
                            "title": rule["title"],
                            "category": rule["category"],
                            "severity": rule["severity"],
                            "cwe": rule["cwe"],
                            "owasp": rule["owasp"],
                            "file": rel_posix,
                            "line": idx + 1,
                            "detail": rule["detail"],
                            "remediation": rule["remediation"],
                        })

    findings.sort(
        key=lambda f: (
            -SEVERITY_ORDER.get(f["severity"], 0),
            f["file"],
            f["line"],
        )
    )

    return {
        "mode": "source-scan",
        "tool": "hardenship",
        "version": TOOL_VERSION,
        "target": root_dir,
        "stacks": stacks,
        "stats": {
            "totalFilesDiscovered": len(all_files),
            "scannedFiles": scanned_files,
            "skippedLargeFiles": skipped_large_files,
            "secretsOnlyFiles": secrets_only_files,
            "durationMs": int((time.monotonic() - started_at) * 1000),
        },
        "score": compute_hardening_score(findings),
        "summary": summarize_by_severity(findings),
        "findings": findings,
    }
