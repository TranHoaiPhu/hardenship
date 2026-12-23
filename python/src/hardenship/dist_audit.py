from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any

from .constants import SEVERITY_ORDER, TOOL_VERSION
from .fs_walk import create_ignore_matcher, load_ignore_patterns, scan_file_chunks_dual_encoding, walk_files
from .pe_inspect import find_build_user_paths_in_binary, inspect_pe_binary, inspect_pyinstaller_archive
from .rules import SECRET_PATTERNS
from .source_scan import compute_hardening_score, summarize_by_severity

PRIVATE_KEY_FILENAMES = frozenset({"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"})

TEXT_SCAN_EXTENSIONS = frozenset({
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte",
    ".map", ".json", ".jsonc", ".html", ".htm", ".css", ".xml", ".yml", ".yaml",
    ".toml", ".ini", ".cfg", ".conf", ".txt", ".md", ".env", ".py", ".cs", ".sh",
    ".ps1", ".bat", ".cmd", ".config", ".properties", ".pem", ".asar",
})

TEXT_SCAN_FILENAMES = frozenset({
    ".npmrc", ".pypirc", ".netrc", ".git-credentials", ".dockercfg", *PRIVATE_KEY_FILENAMES,
})

MANIFEST_NAMES = frozenset({
    "files.sha256", "sha256sums", "sha256sums.txt", "checksums.txt", "manifest.sha256",
})

SIGNATURE_EXTENSIONS = frozenset({".sig", ".asc", ".minisig", ".p7s"})

_MAP_RE = re.compile(r"\.(?:js|mjs|cjs|css)\.map$", re.IGNORECASE)
_DBG_RE = re.compile(r"\.(?:pdb|dwp|dwarf|dbg)$", re.IGNORECASE)
_DSYM_RE = re.compile(r"\.dsym/", re.IGNORECASE)
_ENV_EXAMPLE_RE = re.compile(r"\.(?:example|sample|template|dist)$")
_KEY_EXT_RE = re.compile(r"\.(?:key|p12|pfx|jks|keystore|ppk)$", re.IGNORECASE)
_RAW_SRC_RE = re.compile(r"\.(?:ts|tsx|cs|go|rs|java|kt|cpp|cc|c)$", re.IGNORECASE)
_BAK_RE = re.compile(r"\.bak(?:$|[\d._-])", re.IGNORECASE)
_TMP_EXT_RE = re.compile(r"\.(?:orig|tmp|swp|log|sqlite|sqlite3|db)$", re.IGNORECASE)
_GIT_DIR_RE = re.compile(r"(?:^|/)\.git/", re.IGNORECASE)
_PY_BYTECODE_RE = re.compile(r"\.(?:py|pyc|pyo)$", re.IGNORECASE)
_PYI_RE = re.compile(r"\.pyi$", re.IGNORECASE)


def _match_dist_checks(rel_posix: str, product_packages: list[str]) -> list[tuple[dict[str, str], str]]:
    hits: list[tuple[dict[str, str], str]] = []
    base = os.path.basename(rel_posix).lower()
    lower = rel_posix.lower()

    if _MAP_RE.search(rel_posix):
        hits.append(({
            "id": "DIST-001",
            "title": "JavaScript/CSS sourcemap shipped in release output",
            "severity": "high",
            "cwe": "CWE-540",
            "owasp": "A05:2021",
            "remediation": "Disable sourcemaps in production bundler configs or move .map files to an internal symbol server excluded from dist/.",
        }, rel_posix))

    dsym_m = _DSYM_RE.search(rel_posix)
    if _DBG_RE.search(rel_posix) or dsym_m:
        loc = rel_posix[: dsym_m.start() + 5] if dsym_m else rel_posix
        hits.append(({
            "id": "DIST-002",
            "title": "Debug symbol file shipped in release output",
            "severity": "high",
            "cwe": "CWE-489",
            "owasp": "A05:2021",
            "remediation": "Strip debug symbols during release builds and archive .pdb/.dSYM files outside the distributed package.",
        }, loc))

    if (
        base == ".env"
        or (base.startswith(".env.") and not _ENV_EXAMPLE_RE.search(base))
        or base in PRIVATE_KEY_FILENAMES
        or _KEY_EXT_RE.search(base)
    ):
        hits.append(({
            "id": "DIST-003",
            "title": "Environment or secret configuration file shipped in release output",
            "severity": "critical",
            "cwe": "CWE-200",
            "owasp": "A02:2021",
            "remediation": "Never bundle .env files or private keystores inside release artifacts; configure runtime secrets via host secret stores.",
        }, rel_posix))

    if _RAW_SRC_RE.search(rel_posix) and not lower.endswith(".d.ts"):
        hits.append(({
            "id": "DIST-004",
            "title": "Raw source code file shipped in release output",
            "severity": "medium",
            "cwe": "CWE-540",
            "owasp": "A05:2021",
            "remediation": "Compile auxiliary source files into binaries/assemblies during CI and exclude raw source extensions from release staging.",
        }, rel_posix))

    if _BAK_RE.search(base) or base.endswith("~") or _TMP_EXT_RE.search(base):
        hits.append(({
            "id": "DIST-005",
            "title": "Backup, temporary, or live log artifact leaked into release output",
            "severity": "medium",
            "cwe": "CWE-530",
            "owasp": "A05:2021",
            "remediation": "Build release artifacts from a clean git checkout in an isolated staging directory; never package live install or data folders.",
        }, rel_posix))

    git_m = _GIT_DIR_RE.search(rel_posix)
    if git_m:
        loc = rel_posix[: git_m.start() + len(git_m.group(0)) - 1]
        hits.append(({
            "id": "DIST-006",
            "title": "Version-control metadata directory shipped in release output",
            "severity": "high",
            "cwe": "CWE-527",
            "owasp": "A05:2021",
            "remediation": "Exclude .git/ from distribution archives so full repository history and metadata are never shipped.",
        }, loc))

    if product_packages and _PY_BYTECODE_RE.search(rel_posix):
        if any(
            lower.startswith(f"{p}/") or f"/{p}/" in lower or lower.endswith(f"/{p}.py") or lower.endswith(f"/{p}.pyc")
            for p in product_packages
        ):
            hits.append(({
                "id": "DIST-007",
                "title": "Product Python bytecode or source files shipped uncompiled",
                "severity": "high",
                "cwe": "CWE-656",
                "owasp": "A05:2021",
                "remediation": "Compile product packages with Nuitka or Cython before staging and assert zero product .py/.pyc files remain in dist/.",
            }, rel_posix))

    if _PYI_RE.search(rel_posix):
        matched_pyi = (
            "/" not in rel_posix
            if not product_packages
            else any(
                base == f"{p}.pyi" or base.startswith(f"{p}.") or lower.startswith(f"{p}/") or f"/{p}/" in lower
                for p in product_packages
            )
        )
        if matched_pyi:
            hits.append(({
                "id": "DIST-011",
                "title": "Python type stub (.pyi) shipped in release output",
                "severity": "high",
                "cwe": "CWE-540",
                "owasp": "A05:2021",
                "remediation": "Compile Nuitka extensions with `--no-pyi-file` and exclude all `.pyi` stubs from release staging so module constants and signatures do not ship.",
            }, rel_posix))

    if base in ("protection.json", "hardening-report.json"):
        hits.append(({
            "id": "DIST-015",
            "title": "Build protection blueprint metadata shipped in release output",
            "severity": "low",
            "cwe": "CWE-200",
            "owasp": "A05:2021",
            "remediation": "Keep build protection checklists in CI/release metadata outside the shipped application directory so reverse engineers are not handed an inventory of compiled extensions and checks.",
        }, rel_posix))

    return hits


def _is_audited_pe_binary(rel_posix: str, product_packages: list[str]) -> bool:
    base = os.path.basename(rel_posix).lower()
    _, ext = os.path.splitext(base)
    at_root = "/" not in rel_posix
    if ext == ".exe" and at_root:
        return True
    if ext == ".pyd":
        if not product_packages:
            return True
        return any(base == f"{p}.pyd" or base.startswith(f"{p}.") for p in product_packages)
    return False


def audit_dist(
    dist_dir: str | Path,
    ignore: list[str] | None = None,
    product_packages: list[str] | None = None,
    skip_integrity_check: bool = False,
) -> dict[str, Any]:
    started_at = time.monotonic()
    root_dir = os.path.abspath(str(dist_dir))
    if not os.path.isdir(root_dir):
        raise ValueError(f"Distribution directory does not exist: {root_dir}")

    pkg_lower = [p.lower() for p in (product_packages or [])]
    ignore_patterns = [*load_ignore_patterns(root_dir), *(ignore or [])]
    ignore_matcher = create_ignore_matcher(ignore_patterns)

    files = walk_files(root_dir, skip_dirs=set(), ignore_matcher=ignore_matcher, include_hidden_dirs=True)

    findings: list[dict[str, Any]] = []
    extension_counts: dict[str, int] = {}
    reported_groups: set[str] = set()
    has_integrity_manifest = False
    has_detached_signature = False
    text_files_scanned = 0
    skipped_oversized = 0
    pe_binaries_inspected = 0

    for file in files:
        rel_posix = file["relPosix"]
        abs_path = file["absPath"]
        base = os.path.basename(rel_posix).lower()
        _, raw_ext = os.path.splitext(base)
        ext = raw_ext or "(none)"
        at_root = "/" not in rel_posix
        extension_counts[ext] = extension_counts.get(ext, 0) + 1

        if at_root and base in MANIFEST_NAMES:
            has_integrity_manifest = True
        if at_root and raw_ext in SIGNATURE_EXTENSIONS:
            has_detached_signature = True

        for check, loc in _match_dist_checks(rel_posix, pkg_lower):
            group_key = f"{check['id']}:{loc}"
            if group_key in reported_groups:
                continue
            reported_groups.add(group_key)
            findings.append({
                "ruleId": check["id"],
                "title": check["title"],
                "category": "packaging",
                "severity": check["severity"],
                "cwe": check["cwe"],
                "owasp": check["owasp"],
                "file": loc,
                "line": 1,
                "detail": f"Packaged artifact matched {check['id']}: {loc}",
                "remediation": check["remediation"],
            })

        if raw_ext in TEXT_SCAN_EXTENSIONS or base in TEXT_SCAN_FILENAMES or base.startswith(".env"):
            seen_for_file: set[str] = set()

            def on_chunk(text: str, encoding: str, byte_offset: int) -> bool:
                for pattern in SECRET_PATTERNS:
                    dedupe_key = f"{pattern['id']}:{pattern['name']}:{encoding}"
                    if dedupe_key in seen_for_file:
                        continue
                    validator = pattern.get("validateMatch")
                    for match in pattern["regex"].finditer(text):
                        if validator and not validator(match):
                            continue
                        seen_for_file.add(dedupe_key)
                        findings.append({
                            "ruleId": pattern["id"],
                            "title": f"{pattern['name']} in packaged artifact",
                            "category": "secrets",
                            "severity": pattern["severity"],
                            "cwe": pattern["cwe"],
                            "owasp": pattern["owasp"],
                            "file": rel_posix,
                            "line": 1,
                            "detail": f"{pattern['name']} found in release file ({encoding}, chunk at byte {byte_offset}, value redacted).",
                            "remediation": pattern["remediation"],
                        })
                        break
                return False

            result = scan_file_chunks_dual_encoding(abs_path, on_chunk)
            if result["scanned"]:
                text_files_scanned += 1
            elif result["reason"] == "exceeds_limit":
                skipped_oversized += 1

        if _is_audited_pe_binary(rel_posix, pkg_lower):
            pe = inspect_pe_binary(abs_path)
            if pe is not None:
                pe_binaries_inspected += 1
                missing: list[str] = []
                if not pe["aslr"]:
                    missing.append("ASLR/DYNAMIC_BASE")
                if not pe["dep"]:
                    missing.append("DEP/NX_COMPAT")
                if pe["is64"] and not pe["highEntropyVa"]:
                    missing.append("HIGH_ENTROPY_VA")
                if not pe["cfg"]:
                    missing.append("CFG/GUARD_CF")
                if missing:
                    critical_missing = not pe["aslr"] or not pe["dep"]
                    findings.append({
                        "ruleId": "DIST-010",
                        "title": "PE binary missing native exploit/RE hardening mitigations",
                        "category": "packaging",
                        "severity": "high" if critical_missing else "medium",
                        "cwe": "CWE-693",
                        "owasp": "A05:2021",
                        "file": rel_posix,
                        "line": 1,
                        "detail": f"PE binary is missing DllCharacteristics mitigation(s): {', '.join(missing)}.",
                        "remediation": "Compile and link Windows binaries with ASLR (/DYNAMICBASE /HIGHENTROPYVA), DEP (/NXCOMPAT), Control Flow Guard (/guard:cf), and strip debug records (/DEBUG:NONE).",
                    })
                if pe["pdbPaths"]:
                    findings.append({
                        "ruleId": "DIST-010",
                        "title": "PE binary leaks CodeView PDB debug path",
                        "category": "packaging",
                        "severity": "medium",
                        "cwe": "CWE-489",
                        "owasp": "A05:2021",
                        "file": rel_posix,
                        "line": 1,
                        "detail": f"PE CodeView RSDS debug record embeds local PDB path(s) ({len(pe['pdbPaths'])} entry).",
                        "remediation": "Link release binaries with `/DEBUG:NONE` (or `/PDBALTPATH:%_PDB%`) so developer workstation paths are not embedded in PE headers.",
                    })
                leaked_paths = find_build_user_paths_in_binary(abs_path)
                if leaked_paths:
                    findings.append({
                        "ruleId": "DIST-012",
                        "title": "Packaged native binary embeds build-machine user profile paths",
                        "category": "packaging",
                        "severity": "low",
                        "cwe": "CWE-538",
                        "owasp": "A05:2021",
                        "file": rel_posix,
                        "line": 1,
                        "detail": f"Found {len(leaked_paths)} machine-specific user path string(s) inside native binary.",
                        "remediation": "Build from a neutral path or strip debug/source path strings with compiler path-remapping flags (`/d1trimfile`, `-fmacro-prefix-map`, `--lto=yes`).",
                    })
                if at_root and raw_ext == ".exe" and not pe["hasAuthenticode"]:
                    findings.append({
                        "ruleId": "DIST-014",
                        "title": "Packaged Windows executable lacks OS Authenticode signature",
                        "category": "integrity",
                        "severity": "low",
                        "cwe": "CWE-345",
                        "owasp": "A08:2021",
                        "file": rel_posix,
                        "line": 1,
                        "detail": "PE IMAGE_DIRECTORY_ENTRY_SECURITY is empty; Windows OS trust cannot detect offline binary patching.",
                        "remediation": "Sign shipped executables and installers with an enterprise PKI or EV Authenticode certificate plus RFC 3161 timestamp (`signtool sign /fd SHA256 /tr ...`).",
                    })

            if at_root and raw_ext == ".exe":
                pyi = inspect_pyinstaller_archive(abs_path)
                if pyi and pyi["hasArchive"]:
                    product_hits = [
                        name
                        for name in pyi["entryNames"]
                        if any(
                            name.lower() == p or name.lower().startswith(f"{p}.") or name.lower().startswith(f"{p}/")
                            for p in pkg_lower
                        )
                    ] if pkg_lower else []
                    oversized_scripts = [
                        s
                        for s in pyi["scripts"]
                        if not re.match(r"^pyi(?:boot|mod|rth)", s["name"], re.IGNORECASE)
                        and s["uncompressedBytes"] > 4096
                    ]
                    if product_hits:
                        findings.append({
                            "ruleId": "DIST-013",
                            "title": "PyInstaller CArchive embeds extractable product bytecode",
                            "category": "packaging",
                            "severity": "high",
                            "cwe": "CWE-656",
                            "owasp": "A05:2021",
                            "file": rel_posix,
                            "line": 1,
                            "detail": f"PyInstaller CArchive ({pyi['entryCount']} entries) contains declared product module(s): {', '.join(product_hits[:4])}.",
                            "remediation": "Compile product packages to native machine code (e.g. Nuitka standalone or package mode) and verify zero product modules remain inside the PyInstaller CArchive or PYZ.",
                        })
                    elif oversized_scripts:
                        names = ", ".join(f"{s['name']} ({s['uncompressedBytes']} B)" for s in oversized_scripts)
                        findings.append({
                            "ruleId": "DIST-013",
                            "title": "PyInstaller CArchive ships large extractable entry script bytecode",
                            "category": "packaging",
                            "severity": "medium",
                            "cwe": "CWE-656",
                            "owasp": "A05:2021",
                            "file": rel_posix,
                            "line": 1,
                            "detail": f"PyInstaller CArchive carries extractable entry script(s) >4 KiB: {names}.",
                            "remediation": "Move startup security/bootstrap logic into the compiled native extension, keep the PyInstaller entry stub minimal, and build the spec with `optimize=2` (or migrate to pure Nuitka standalone builds).",
                        })

    if files and not skip_integrity_check:
        if not has_integrity_manifest:
            findings.append({
                "ruleId": "DIST-008",
                "title": "Missing SHA-256 release integrity manifest",
                "category": "integrity",
                "severity": "medium",
                "cwe": "CWE-354",
                "owasp": "A08:2021",
                "file": ".",
                "line": 1,
                "detail": "No SHA-256 checksum manifest (e.g., files.sha256 or SHA256SUMS) found at distribution root.",
                "remediation": "Generate a deterministic SHA-256 manifest covering every shipped file during CI packaging.",
            })
        if has_integrity_manifest and not has_detached_signature:
            findings.append({
                "ruleId": "DIST-009",
                "title": "Integrity manifest lacks cryptographic signature",
                "category": "integrity",
                "severity": "medium",
                "cwe": "CWE-345",
                "owasp": "A08:2021",
                "file": ".",
                "line": 1,
                "detail": "Found checksum manifest without a detached signature (.sig/.asc/.minisig); an attacker who modifies the host can rewrite unsigned hashes.",
                "remediation": "Sign the checksum manifest with an offline/HSM-backed Ed25519 or Sigstore key and pin the public key inside the verifier.",
            })

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), f["file"]))

    return {
        "mode": "dist-audit",
        "tool": "hardenship",
        "version": TOOL_VERSION,
        "target": root_dir,
        "stats": {
            "totalFiles": len(files),
            "textFilesScanned": text_files_scanned,
            "peBinariesInspected": pe_binaries_inspected,
            "skippedOversized": skipped_oversized,
            "hasIntegrityManifest": has_integrity_manifest,
            "hasDetachedSignature": has_detached_signature,
            "extensionCounts": extension_counts,
            "durationMs": int((time.monotonic() - started_at) * 1000),
        },
        "score": compute_hardening_score(findings),
        "summary": summarize_by_severity(findings),
        "findings": findings,
    }
