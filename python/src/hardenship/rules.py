from __future__ import annotations

import os
import re
from typing import Any, Callable

from .fs_walk import shannon_entropy


def _p(*parts: str) -> str:
    return "".join(parts)


_PLACEHOLDER_RE = re.compile(
    r"(?:example|sample|placeholder|changeme|your[_-]|dummy|fake|test[_-]?key|tests?[_-]|insecure|not[_-]?secret|redacted|xxxx|000000|123456|abcdef)",
    re.IGNORECASE,
)
_WORD_LIST_RE = re.compile(r"^[a-z]+(?:[_.-][a-z]+)+$", re.IGNORECASE)
_PASSWORD_HASH_RE = re.compile(
    r"^(?:(?:md5|sha1|sha256|sha512|pbkdf2_sha1|pbkdf2_sha256|argon2\w*|bcrypt\w*|scrypt)\$|\$(?:2[abxy]?|argon2\w*|scrypt|[156])\$)",
    re.IGNORECASE,
)
_HAS_SECRET_PUNCT_RE = re.compile(r"[0-9_\-./+=~]")


def is_likely_secret_value(value: str) -> bool:
    if not value or len(value) < 16:
        return False
    if _PLACEHOLDER_RE.search(value) or _WORD_LIST_RE.search(value) or _PASSWORD_HASH_RE.search(value):
        return False
    if not _HAS_SECRET_PUNCT_RE.search(value):
        return False
    return shannon_entropy(value) >= 3.2


def is_comment_line(line_text: str) -> bool:
    return bool(re.match(r"^\s*(?:#(?!!)|//|/\*|\*(?!\*?\s*[=(])|<!--)", line_text))


def strip_python_docstrings(content: str) -> str:
    lines = re.split(r"\r\n|\r|\n", content)
    out: list[str] = []
    in_quote: str | None = None
    for line in lines:
        if in_quote is not None:
            out.append("")
            if in_quote in line:
                in_quote = None
            continue
        trimmed = line.lstrip()
        m = re.match(r'^(?:[rRuUbBfF]{0,2})("""|\'\'\')', trimmed)
        if m:
            q = m.group(1)
            after = trimmed[len(m.group(0)) :]
            out.append("")
            if q not in after:
                in_quote = q
            continue
        out.append(line)
    return "\n".join(out)


def _find_first_line(content: str, rx: re.Pattern[str]) -> int:
    lines = re.split(r"\r\n|\r|\n", content)
    for idx, line in enumerate(lines):
        if rx.search(line):
            return idx + 1
    return 1


def _collect_line_hits(content: str, predicate: Callable[[str], bool], detail: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    lines = re.split(r"\r\n|\r|\n", content)
    for idx, line in enumerate(lines):
        if not is_comment_line(line) and predicate(line):
            hits.append({"line": idx + 1, "detail": detail})
    return hits


def toml_section(content: str, name: str) -> tuple[int, str] | None:
    lines = re.split(r"\r\n|\r|\n", content)
    header = re.compile(rf"^\s*\[\s*{re.escape(name)}\s*\]\s*(?:#.*)?$")
    for idx, line in enumerate(lines):
        if header.search(line):
            body: list[str] = []
            for j in range(idx + 1, len(lines)):
                if re.match(r"^\s*\[", lines[j]):
                    break
                body.append(lines[j])
            return idx + 1, "\n".join(body)
    return None


def is_cargo_workspace_member(rel_posix: str, ctx: dict[str, Any]) -> bool:
    parts = rel_posix.split("/")
    file_list: list[str] = ctx.get("fileList", [])
    read_text: Callable[[str], str | None] = ctx["readText"]
    for depth in range(len(parts) - 2, -1, -1):
        candidate = "/".join([*parts[:depth], "Cargo.toml"])
        match = next((rel for rel in file_list if rel.lower() == candidate.lower()), None)
        if match and match != rel_posix:
            text = read_text(match)
            if text and re.search(r"^\s*\[workspace\]", text, re.MULTILINE):
                return True
    return False


SECRET_PATTERNS: list[dict[str, Any]] = [
    {
        "id": "SEC-001",
        "name": "GitHub Personal Access Token",
        "severity": "critical",
        "cwe": "CWE-798",
        "owasp": "A02:2021",
        "regex": re.compile(
            _p("(?<![A-Za-z0-9_])(?:gh", "p_|gh", "o_|gh", "u_|gh", "s_|github_", "pat_)[A-Za-z0-9_]{20,}")
        ),
        "remediation": "Revoke the token immediately, remove it from git history, and inject credentials at runtime from a secret manager or CI environment.",
    },
    {
        "id": "SEC-001",
        "name": "GitLab Personal Access Token",
        "severity": "critical",
        "cwe": "CWE-798",
        "owasp": "A02:2021",
        "regex": re.compile(_p("(?<![A-Za-z0-9_])gl", "pat-[A-Za-z0-9_\\-]{20,}")),
        "remediation": "Revoke the GitLab token immediately and load tokens exclusively from protected CI/CD variables.",
    },
    {
        "id": "SEC-001",
        "name": "Cloud / LLM Provider API Key",
        "severity": "critical",
        "cwe": "CWE-798",
        "owasp": "A02:2021",
        "regex": re.compile(
            _p(
                "(?<![A-Za-z0-9_\\-])(?:sk",
                "-(?:proj-|ant-)?[A-Za-z0-9_\\-]{20,}|AK",
                "IA[0-9A-Z]{16}|AI",
                "za[0-9A-Za-z_\\-]{30,}|xox",
                "[baprs]-[0-9A-Za-z\\-]{18,}|npm",
                "_[A-Za-z0-9]{30,}|pypi",
                "-[A-Za-z0-9_\\-]{30,})",
            )
        ),
        "remediation": "Rotate the exposed API key immediately and broker upstream API access through an authenticated backend service.",
    },
    {
        "id": "SEC-002",
        "name": "Embedded Private Key Block",
        "severity": "critical",
        "cwe": "CWE-321",
        "owasp": "A02:2021",
        "regex": re.compile(_p("-----BEGIN ", "(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
        "remediation": "Remove private key material from source and build outputs; store signing keys in HSM, KMS, or OS-protected keystores (DPAPI/Keychain).",
    },
    {
        "id": "SEC-003",
        "name": "Hardcoded Credential Literal",
        "severity": "high",
        "cwe": "CWE-798",
        "owasp": "A02:2021",
        "regex": re.compile(
            _p(
                "(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?token|secret[_-]?key|db[_-]?password|pass",
                "wd|pass",
                "word)[\"']?\\s*[:=]\\s*[\"']([^\"'\\s]{16,128})[\"']",
            ),
            re.IGNORECASE,
        ),
        "validateMatch": lambda m: is_likely_secret_value(m.group(1)),
        "remediation": "Move secrets out of source code and static configs into runtime environment variables or a server-side token broker.",
    },
    {
        "id": "SEC-005",
        "name": "Plaintext Client Enrollment / Bootstrap Key",
        "severity": "medium",
        "cwe": "CWE-798",
        "owasp": "A02:2021",
        "regex": re.compile(
            _p("(?:enrollment[_-]?key|enrol[_-]?key|bootstrap[_-]?key|registration[_-]?key)[\"']?\\s*[:=]\\s*[\"']([^\"'\\s]{16,128})[\"']"),
            re.IGNORECASE,
        ),
        "validateMatch": lambda m: is_likely_secret_value(m.group(1)),
        "remediation": "Replace shared client-shipped enrollment keys with authenticated per-user directory/Kerberos/mTLS onboarding on the server, and block privileged/reserved accounts from shared-key enrollment.",
    },
]


def _check_tb001(content: str, _rel: str, _ctx: dict[str, Any]) -> list[dict[str, Any]]:
    kdf_re = re.compile(
        _p("(?:PBKDF", "2HMAC|pbkdf", "2_hmac|Fer", "net\\(|AES", "GCM\\(|createDecipher", "iv|CryptoJS\\.AES\\.decrypt)"),
        re.IGNORECASE,
    )
    material_re = re.compile(
        _p(
            "(?:_(?:P|S|B|KEY|SALT|BLOB|PASSPHRASE)\\s*=\\s*(?:\\(\\s*\\d+(?:\\s*,\\s*\\d+){7,}\\s*\\)|b[\"'][^\"']{12,}[\"']|[\"'][0-9a-f]{24,}[\"'])|def\\s+_un",
            "mask\\b|function\\s+un",
            "mask\\b)",
        ),
        re.IGNORECASE,
    )
    if kdf_re.search(content) and material_re.search(content):
        return [{
            "line": _find_first_line(content, kdf_re),
            "detail": "Key derivation/decryption routine paired with embedded static key/salt material in client code.",
        }]
    return []


def _check_tb002(content: str, _rel: str, _ctx: dict[str, Any]) -> list[dict[str, Any]]:
    has_hash_func = re.search(
        _p("(?:pbkdf", "2_hmac|scrypt|bcrypt\\.checkpw|argon2|compare_digest|timingSafeEqual)"),
        content,
        re.IGNORECASE,
    )
    has_hex = re.search(r'["\'][0-9a-f]{64}["\']', content, re.IGNORECASE)
    decl_re = re.compile(_p("\\b(?:_PASS", "WORDS|PASSWORD_", "HASH|ADMIN_", "HASH|DEV_", "PASSWORD)\\b\\s*[:=]"))
    if has_hash_func and has_hex and decl_re.search(content):
        return [{
            "line": _find_first_line(content, decl_re),
            "detail": "Hardcoded password digest verified locally on the client.",
        }]
    return []


def _check_tb003(content: str, _rel: str, _ctx: dict[str, Any]) -> list[dict[str, Any]]:
    verify_false_re = re.compile(_p("\\bver", "ify\\s*=\\s*False\\b"))
    other_re = re.compile(
        _p(
            "(?:reject",
            "Unauthorized\\s*:\\s*false|Insecure",
            "SkipVerify\\s*:\\s*true|NODE_TLS_REJECT_",
            "UNAUTHORIZED\\s*=\\s*[\"']?0|scheme['\"]?\\s*[:=]\\s*['\"]plain['\"])",
        )
    )
    assert_fp_re = re.compile(_p("\\bassert_", "fingerprint\\b"))
    lines = re.split(r"\r\n|\r|\n", content)
    hits: list[dict[str, Any]] = []
    detail = "TLS verification bypass or plaintext fallback weakens transport/storage confidentiality and integrity."
    for idx, line_text in enumerate(lines):
        if is_comment_line(line_text):
            continue
        if other_re.search(line_text):
            hits.append({"line": idx + 1, "detail": detail})
            continue
        if verify_false_re.search(line_text):
            nearby = "\n".join(lines[max(0, idx - 12) : min(len(lines), idx + 4)])
            if assert_fp_re.search(nearby):
                continue
            hits.append({"line": idx + 1, "detail": detail})
    return hits


def _check_tb006(content: str, _rel: str, _ctx: dict[str, Any]) -> list[dict[str, Any]]:
    is_fastapi = bool(re.search(_p("\\bFast", "API\\s*\\("), content))
    docs_re = re.compile(_p("(?<![\\w.])(?:docs_", "url|openapi_", "url|redoc_", "url)\\s*=\\s*[\"'][^\"']+[\"']"))
    debug_re = re.compile(_p("(?:^DEB", "UG\\s*=\\s*True\\b|\\bapp\\.run\\([^)]{0,400}\\bdeb", "ug\\s*=\\s*True)"))
    swagger_re = re.compile(r"get_(?:swagger_ui|redoc)_html\s*\(")
    detail = "Production builds that expose OpenAPI/Swagger or debug mode disclose full route contracts, schemas, and internal stack traces."
    return _collect_line_hits(
        content,
        lambda line: bool(debug_re.search(line) or (is_fastapi and docs_re.search(line) and not swagger_re.search(line))),
        detail,
    )


def _check_tb008(content: str, _rel: str, _ctx: dict[str, Any]) -> list[dict[str, Any]]:
    origin_re = re.compile(r"""(?:allow_origins\s*=\s*\[\s*["']\*["']\s*\]|origin\s*:\s*["']\*["'])""")
    cred_re = re.compile(r"(?:allow_credentials\s*=\s*True|credentials\s*:\s*true)")
    if origin_re.search(content) and cred_re.search(content):
        return [{
            "line": _find_first_line(content, re.compile(r"(?:allow_origins|origin\s*:)")),
            "detail": "Wildcard CORS policy paired with credentials enabled exposes authenticated endpoints to cross-origin callers.",
        }]
    return []


def _check_tb011(content: str, _rel: str, _ctx: dict[str, Any]) -> list[dict[str, Any]]:
    override_re = re.compile(
        _p(
            "(?:os\\.env",
            "iron\\.get|os\\.get",
            "env|process\\.env\\[)\\s*\\(?\\s*[\"'][A-Z0-9_]*",
            "(?:DEV_NTIDS|ADMIN_NTIDS|SKIP_AUTH|DISABLE_AUTH|BYPASS_AUTH|AUTH_MODE|LOCAL_AUTH|OFFLINE_AUTH|ALLOW_DEBUGGER|JENKINS_NTID|NO_JENKINS|FAKE_USER|IMPERSONATE|SKIP_VERIFY|DISABLE_VERIFY|NO_VERIFY|DISABLE_INTEGRITY|DISABLE_PROTECT|SKIP_SEAL)[\"']",
        ),
        re.IGNORECASE,
    )
    frozen_gate_re = re.compile(r"\b(?:frozen|is_frozen|IS_PROD|NODE_ENV|production)\b", re.IGNORECASE)
    lines = re.split(r"\r\n|\r|\n", content)
    hits: list[dict[str, Any]] = []
    for idx, line in enumerate(lines):
        if is_comment_line(line) or not override_re.search(line):
            continue
        window = "\n".join(lines[max(0, idx - 4) : min(len(lines), idx + 2)])
        if not frozen_gate_re.search(window):
            hits.append({
                "line": idx + 1,
                "detail": "Security-sensitive environment override is read without gating it off in frozen/production builds.",
            })
    return hits


def _pkg001_applies(rel_posix: str, content: str, ctx: dict[str, Any]) -> bool:
    base = rel_posix.split("/")[-1]
    if not re.match(r"^tsconfig.*\.json$", base, re.IGNORECASE):
        return True
    if re.search(r'"noEmit"\s*:\s*true', content):
        return False
    directory = rel_posix[: rel_posix.rfind("/") + 1] if "/" in rel_posix else ""
    bundler_re = re.compile(r"^(?:vite|webpack|rollup|esbuild|next|nuxt|rspack|tsup)\.config\.", re.IGNORECASE)
    for rel in ctx.get("fileList", []):
        if rel.startswith(directory) and "/" not in rel[len(directory) :] and bundler_re.match(rel[len(directory) :]):
            return False
    return True


def _check_pkg002(content: str, _rel: str, _ctx: dict[str, Any]) -> list[dict[str, Any]]:
    has_esbuild = bool(re.search(r"drop\s*:\s*\[[^\]]{0,200}debugger", content, re.IGNORECASE))
    has_terser = bool(re.search(r"drop_console\s*:\s*true", content, re.IGNORECASE))
    has_rolldown = bool(re.search(r"dropConsole\s*:\s*true", content) and re.search(r"dropDebugger\s*:\s*true", content))
    if not has_esbuild and not has_terser and not has_rolldown:
        return [{
            "line": 1,
            "detail": "Vite production build retains console logs and debugger statements unless esbuild.drop or Rolldown minify.compress.dropConsole/dropDebugger is configured.",
        }]
    return []


def _check_pkg003(content: str, _rel: str, _ctx: dict[str, Any]) -> list[dict[str, Any]]:
    analysis_re = re.compile(r"\bAnalysis\s*\(")
    aot_re = re.compile(_p("(?:nui", "tka|cyt", "hon|\\.pyd|compiled)"), re.IGNORECASE)
    if analysis_re.search(content) and not aot_re.search(content):
        return [{
            "line": _find_first_line(content, analysis_re),
            "detail": "PyInstaller bundles Python modules as readable .pyc bytecode archives (PyInstaller 6+ removed bytecode encryption).",
        }]
    return []


def _check_pkg005(content: str, rel_posix: str, ctx: dict[str, Any] | None) -> list[dict[str, Any]]:
    pkg_re = re.compile(r"^\s*\[package\]", re.MULTILINE)
    ws_re = re.compile(r"^\s*\[workspace\]", re.MULTILINE)
    if not pkg_re.search(content) and not ws_re.search(content):
        return []
    if not ws_re.search(content) and ctx and is_cargo_workspace_member(rel_posix, ctx):
        return []
    section = toml_section(content, "profile.release")
    has_strip = section is not None and bool(re.search(r"^\s*strip\s*=", section[1], re.MULTILINE))
    has_lto = section is not None and bool(re.search(r"^\s*lto\s*=", section[1], re.MULTILINE))
    if has_strip and has_lto:
        return []
    missing_parts = []
    if not has_strip:
        missing_parts.append("`strip`")
    if not has_lto:
        missing_parts.append("`lto`")
    line = section[0] if section is not None else _find_first_line(content, re.compile(r"^\s*\[(?:package|workspace)\]", re.MULTILINE))
    return [{
        "line": line,
        "detail": f"Cargo.toml `[profile.release]` does not set {' and '.join(missing_parts)}, shipping full symbol tables or unoptimized release binaries.",
    }]


def _check_pkg008(content: str, _rel: str, _ctx: dict[str, Any]) -> list[dict[str, Any]]:
    nuitka_re = re.compile(_p("(?:[\"']nui", "tka[\"']|\\b-m\\s+nui", "tka\\b|\\bnui", "tka\\s+--)"), re.IGNORECASE)
    release_re = re.compile(_p("--(?:mo", "de=package|stand", "alone|mod", "ule|one", "file)\\b"), re.IGNORECASE)
    if not nuitka_re.search(content) or not release_re.search(content):
        return []
    missing: list[str] = []
    if not re.search(r"--no-pyi-file\b", content):
        missing.append("--no-pyi-file")
    if not re.search(r"--python-flag=[^\s\"']*no_docstrings", content):
        missing.append("--python-flag=no_docstrings")
    if not re.search(r"--python-flag=[^\s\"']*no_asserts", content):
        missing.append("--python-flag=no_asserts")
    if not re.search(r"--lto=yes\b", content):
        missing.append("--lto=yes")
    if not missing:
        return []
    return [{
        "line": _find_first_line(content, release_re),
        "detail": f"Nuitka build omits recommended hardening flag(s): {', '.join(missing)}.",
    }]


def _check_pkg009(content: str, rel_posix: str, ctx: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not ctx or not isinstance(ctx.get("fileList"), list):
        return []
    parts = rel_posix.split("/")
    if len(parts) < 2 or len(parts) > 3:
        return []
    if len(parts) == 3 and not re.match(r"^(?:src|server|packages|lib)$", parts[0], re.IGNORECASE):
        return []
    pkg_name = parts[-2]
    pkg_dir = "/".join(parts[:-1])
    mode_pkg_re = re.compile(_p("--mo", "de=package\\b"))
    builder = None
    for rel in ctx["fileList"]:
        if not (rel.endswith(".py") or rel.endswith(".sh") or rel.endswith(".ps1")):
            continue
        txt = ctx["readText"](rel)
        if not txt or not mode_pkg_re.search(txt):
            continue
        if f'"{pkg_dir}"' in txt or f"'{pkg_dir}'" in txt or f"--include-package={pkg_name}" in txt:
            builder = rel
            break
    if not builder:
        return []
    guard_re = re.compile(r"""(?:enforce_compiled_host|sys\.frozen|getattr\(\s*sys\s*,\s*["']frozen["']|_MEIPASS)""")
    if "__compiled__" in content and guard_re.search(content):
        return []
    return [{
        "line": 1,
        "detail": f"Compiled package '{pkg_name}' ({rel_posix}) lacks a __compiled__ frozen-host guard, allowing external Python processes to import its .pyd directly.",
    }]


def _check_pkg010(content: str, _rel: str, _ctx: dict[str, Any]) -> list[dict[str, Any]]:
    analysis_re = re.compile(r"\bAnalysis\s*\(")
    if not analysis_re.search(content):
        return []
    if re.search(r"\boptimize\s*=\s*2\b", content):
        return []
    return [{
        "line": _find_first_line(content, analysis_re),
        "detail": "PyInstaller Analysis() omits `optimize=2`, leaving docstrings and assert statements inside bundled entry scripts and PYZ bytecode.",
    }]


def _check_rt006(content: str, _rel: str, _ctx: dict[str, Any]) -> list[dict[str, Any]]:
    start_re = re.compile(_p("\\bweb", "view\\.start\\s*\\("))
    if not start_re.search(content):
        return []
    line = _find_first_line(content, start_re)
    hits: list[dict[str, Any]] = []
    debug_re = re.compile(_p("\\bweb", "view\\.start\\([^)]{0,200}\\bdeb", "ug\\s*=\\s*True\\b"))
    if debug_re.search(content):
        hits.append({
            "line": line,
            "detail": "pywebview started with debug=True, enabling WebView2 DevTools in packaged runs.",
        })
    sanitize_re = re.compile(r"(?:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS|allow_autoplay\s*\(|sanitize_webview)", re.IGNORECASE)
    if not sanitize_re.search(content):
        hits.append({
            "line": line,
            "detail": "Desktop WebView launcher does not sanitize inherited WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS remote-debugging flags.",
        })
    local_api_re = re.compile(r"(?:uvicorn|create_app|start_in_background|127\.0\.0\.1|localhost|http://)", re.IGNORECASE)
    static_html_re = re.compile(_p("\\bweb", "view\\.create_window\\([^)]{0,300}\\bhtml\\s*="))
    token_re = re.compile(r"(?:session_token|token_urlsafe|token_hex)")
    serves_local_api = bool(local_api_re.search(content))
    uses_static_html_only = bool(static_html_re.search(content)) and not serves_local_api
    if not uses_static_html_only and not token_re.search(content):
        hits.append({
            "line": line,
            "detail": "Desktop WebView launcher starts a local API without minting a per-session IPC token.",
        })
    return hits


def _check_rt007(content: str, _rel: str, _ctx: dict[str, Any]) -> list[dict[str, Any]]:
    lines = re.split(r"\r\n|\r|\n", content)
    active_lines = [(idx + 1, line) for idx, line in enumerate(lines) if not is_comment_line(line)]
    if not active_lines:
        return []
    active_text = "\n".join(line for _, line in active_lines)
    active_low = active_text.lower()
    hits: list[dict[str, Any]] = []

    dacl_call_re = re.compile(_p("\\b(?:SetSecurity", "Info|SetKernelObject", "Security)\\s*\\("))
    dacl_ctx = (
        _p("GetCurrent", "Process") in active_text
        or _p("SE_KERNEL_", "OBJECT") in active_text
        or _p("DACL_SECURITY_", "INFORMATION") in active_text
        or _p("GetSecurityDescriptor", "Dacl") in active_text
        or "0x80000004" in active_low
        or "0x00101401" in active_low
    )
    if dacl_ctx:
        for line_no, line in active_lines:
            if dacl_call_re.search(line):
                hits.append({
                    "line": line_no,
                    "detail": "Restricting the current Windows process DACL via SetSecurityInfo / SetKernelObjectSecurity risks crashing .NET CLR/pythonnet initialization (PROCESS_VM_READ) and breaking multiprocessing/child-worker handle duplication with WinError 5 (PROCESS_DUP_HANDLE).",
                })
                break

    gtc_re = re.compile(_p("\\bGetThread", "Context\\s*\\("))
    gct_re = re.compile(_p("\\bGetCurrent", "Thread\\s*\\("))
    for line_no, line in active_lines:
        if gtc_re.search(line) and gct_re.search(line):
            hits.append({
                "line": line_no,
                "detail": "Calling GetThreadContext on the running current thread via GetCurrentThread is undefined behavior per Win32 docs and risks corporate EDR false positives.",
            })
            break

    ntsit_re = re.compile(_p("\\bNtSetInformation", "Thread\\s*\\("))
    hide_flag = _p("ThreadHide", "FromDebugger")
    comma_17_re = re.compile(r",\s*17\s*,")
    for line_no, line in active_lines:
        if ntsit_re.search(line) and ("0x11" in line.lower() or hide_flag in line or comma_17_re.search(line)):
            hits.append({
                "line": line_no,
                "detail": "Calling NtSetInformationThread with ThreadHideFromDebugger (0x11) sets an irreversible kernel thread flag that degrades crash diagnostics and risks stability issues on managed CLR/WebView desktop apps.",
            })
            break

    return hits


def _check_tb007(content: str, _rel: str, _ctx: dict[str, Any]) -> list[dict[str, Any]]:
    # Python `re` requires fixed-width lookbehinds, so check `def`/`function` prefixes explicitly.
    base_re = re.compile(
        _p(
            "(?:\\bpic",
            "kle\\.loads?\\((?!\\s*pic",
            "kle\\.dumps\\()|\\bya",
            "ml\\.load\\((?![^)]{0,400}\\bLoader\\s*=\\s*(?:ya",
            "ml\\.)?C?(?:Safe|Base)Loader\\b)|\\bmar",
            "shal\\.loads\\(|\\bnew\\s+Func",
            "tion\\(|subpro",
            "cess\\.(?:run|Popen|call|check_output|check_call)\\([^)]{0,400}sh",
            "ell\\s*=\\s*True)",
        )
    )
    eval_re = re.compile(_p("(?<![.\\w:])ev", "al\\((?![\"']use strict[\"'])"))
    decl_eval_re = re.compile(_p("\\b(?:def|function)\\s{1,8}ev", "al\\("))
    detail = "Unsafe deserialization, eval, or shell=True enables arbitrary code/command execution on untrusted input."
    hits: list[dict[str, Any]] = []
    for idx, line in enumerate(re.split(r"\r\n|\r|\n", content)):
        if is_comment_line(line):
            continue
        if base_re.search(line):
            hits.append({"line": idx + 1, "detail": detail})
            continue
        for m in eval_re.finditer(line):
            prefix = line[max(0, m.start() - 16) : m.start() + 5]
            if not decl_eval_re.search(prefix):
                hits.append({"line": idx + 1, "detail": detail})
                break
    return hits


def _check_tb009(content: str, _rel: str, _ctx: dict[str, Any]) -> list[dict[str, Any]]:
    call_re = re.compile(
        r"\.(?:execute|executemany|query|raw)\(\s*"
        r"(?:[fF][\"'](?:SELECT|INSERT|UPDATE|DELETE|select|insert|update|delete)\b"
        r"|`(?:SELECT|INSERT|UPDATE|DELETE|select|insert|update|delete)\b[^`]{0,400}\$\{"
        r"|(?P<q>[\"'])(?:SELECT|INSERT|UPDATE|DELETE|select|insert|update|delete)\b(?:(?!(?P=q)).){0,400}(?P=q)\s*"
        r"(?:\+(?!\s*[A-Z][A-Z0-9_]*\b(?!\s*\())|%\s*\(?|\.format\())"
    )
    detail = "Interpolating variables directly into SQL statements risks SQL injection."
    return _collect_line_hits(content, lambda line: bool(call_re.search(line)), detail)


SOURCE_RULES: list[dict[str, Any]] = [
    {
        "id": "TB-001",
        "title": "Client-side embedded key derivation or obfuscated secret unpacking",
        "category": "trust-boundary",
        "severity": "high",
        "cwe": "CWE-321",
        "owasp": "A02:2021",
        "extensions": [".py", ".js", ".ts", ".mjs", ".cjs", ".cs", ".go", ".rs"],
        "mode": "file",
        "check": _check_tb001,
        "remediation": "Obfuscating key material in client code does not create a secret boundary. Move credentials to an authenticated server API or use user-supplied short-lived tokens.",
    },
    {
        "id": "TB-002",
        "title": "Client-side hardcoded password digest or local privilege hash",
        "category": "trust-boundary",
        "severity": "high",
        "cwe": "CWE-259",
        "owasp": "A07:2021",
        "extensions": [".py", ".js", ".ts", ".cs", ".go", ".rs", ".java"],
        "mode": "file",
        "check": _check_tb002,
        "remediation": "Verify privileged roles on an authoritative backend and issue signed, short-lived session claims rather than verifying local password hashes inside client binaries.",
    },
    {
        "id": "TB-003",
        "title": "TLS certificate verification disabled or insecure plaintext crypto fallback",
        "category": "trust-boundary",
        "severity": "high",
        "cwe": "CWE-295",
        "owasp": "A02:2021",
        "extensions": [".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".rs", ".cs", ".java", ".sh", ".ps1"],
        "mode": "file",
        "check": _check_tb003,
        "remediation": "Enforce strict TLS certificate verification and fail closed instead of falling back to plaintext storage when OS keystores (DPAPI/Keychain) are unavailable.",
    },
    {
        "id": "TB-004",
        "title": "Unsigned release manifest or update bypass permitted",
        "category": "trust-boundary",
        "severity": "high",
        "cwe": "CWE-494",
        "owasp": "A08:2021",
        "extensions": [".py", ".js", ".ts", ".go", ".rs", ".cs"],
        "mode": "line",
        "regex": re.compile(
            _p("(?:accepting\\s+unsigned", "\\s+manifest|skip", "Signature\\s*[:=]\\s*true|verify", "Signature\\s*[:=]\\s*false|allow", "Unsigned\\s*[:=]\\s*true)"),
            re.IGNORECASE,
        ),
        "detail": "Updater or manifest loader explicitly permits unsigned artifacts.",
        "remediation": "Require cryptographic signature verification (Ed25519 / Authenticode / Sigstore) unconditionally on every update feed and remove unsigned exemptions.",
    },
    {
        "id": "TB-005",
        "title": "Session or API token passed in URL query parameter",
        "category": "trust-boundary",
        "severity": "medium",
        "cwe": "CWE-598",
        "owasp": "A07:2021",
        "extensions": [".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".cs"],
        "mode": "line",
        "regex": re.compile(
            r"""(?:query_params\.get\(\s*["'](?:k|token|api_key|auth|secret)["']\s*\)|req\.query\.(?:token|api_key|apiKey|auth)\b|[?&](?:k|token|api_key|access_token)=\$\{|[?&](?:k|token|api_key|access_token)=\{)"""
        ),
        "detail": "Credentials in URL query strings leak into browser history, WebView profiles, Referer headers, and access logs.",
        "remediation": "Pass session tokens exclusively via HttpOnly SameSite=Strict cookies or Authorization/custom headers injected over an isolated bridge.",
    },
    {
        "id": "TB-006",
        "title": "API documentation / OpenAPI schema or debug server enabled unconditionally",
        "category": "trust-boundary",
        "severity": "medium",
        "cwe": "CWE-215",
        "owasp": "A05:2021",
        "extensions": [".py", ".js", ".ts", ".mjs", ".cjs"],
        "mode": "file",
        "check": _check_tb006,
        "remediation": "Gate docs_url, openapi_url, and debug flags behind an explicit development-only environment check and force them off in frozen/production builds.",
    },
    {
        "id": "TB-007",
        "title": "Unsafe deserialization or dynamic code execution",
        "category": "trust-boundary",
        "severity": "high",
        "cwe": "CWE-502",
        "owasp": "A08:2021",
        "extensions": [".py", ".js", ".ts", ".mjs", ".cjs"],
        "mode": "file",
        "check": _check_tb007,
        "remediation": "Use JSON or yaml.safe_load, pass argument arrays to subprocess with shell=False, and remove eval/new Function calls.",
    },
    {
        "id": "TB-008",
        "title": "Wildcard CORS origin combined with credentials",
        "category": "trust-boundary",
        "severity": "high",
        "cwe": "CWE-942",
        "owasp": "A05:2021",
        "extensions": [".py", ".js", ".ts", ".go", ".rs", ".cs"],
        "mode": "file",
        "check": _check_tb008,
        "remediation": "Restrict CORS origins to an explicit allowlist of trusted origins and disable credentials for public endpoints.",
    },
    {
        "id": "TB-009",
        "title": "Dynamic SQL query constructed via string interpolation or formatting",
        "category": "trust-boundary",
        "severity": "high",
        "cwe": "CWE-89",
        "owasp": "A03:2021",
        "extensions": [".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".cs", ".java"],
        "mode": "file",
        "check": _check_tb009,
        "remediation": "Use parameterized queries/prepared statements (`?`, `%s`, `$1`) and never concatenate untrusted values into SQL text.",
    },
    {
        "id": "TB-010",
        "title": "Weak cryptographic primitive (MD5/SHA-1 password hash or AES-ECB mode)",
        "category": "trust-boundary",
        "severity": "medium",
        "cwe": "CWE-327",
        "owasp": "A02:2021",
        "extensions": [".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".rs", ".cs", ".java"],
        "mode": "line",
        "regex": re.compile(
            _p("(?:MODE_", "ECB|modes\\.", "ECB|aes-\\d+-", "ecb|CipherMode\\.", "ECB|(?:md5|sha1)\\([^)]{0,200}(?:password|passwd|secret|token))"),
            re.IGNORECASE,
        ),
        "detail": "AES-ECB leaks plaintext block patterns and unsalted MD5/SHA-1 is broken for password or secret hashing.",
        "remediation": "Use authenticated encryption (AES-GCM or ChaCha20-Poly1305) and memory-hard KDFs (Argon2id or scrypt/PBKDF2-HMAC-SHA256) for credentials.",
    },
    {
        "id": "TB-011",
        "title": "Environment variable privilege or security override not gated off in production builds",
        "category": "trust-boundary",
        "severity": "high",
        "cwe": "CWE-807",
        "owasp": "A07:2021",
        "extensions": [".py", ".js", ".ts", ".mjs", ".cjs"],
        "mode": "file",
        "check": _check_tb011,
        "remediation": "Guard developer/test environment overrides behind `not paths.frozen()` / `not getattr(sys, 'frozen', False)` (or `NODE_ENV !== 'production'`) so end users cannot spoof roles or disable controls.",
    },
    {
        "id": "PKG-001",
        "title": "Frontend sourcemaps enabled in production bundler config",
        "category": "packaging",
        "severity": "high",
        "cwe": "CWE-540",
        "owasp": "A05:2021",
        "filenameRegex": re.compile(r"(?:vite|webpack|rollup|esbuild|next|nuxt|tsconfig)\.config\.|^tsconfig.*\.json$", re.IGNORECASE),
        "applies": _pkg001_applies,
        "mode": "line",
        "regex": re.compile(
            r"""(?:"?sourcemap"?\s*:\s*(?:true|["'](?:inline|both|hidden)["'])|"?sourceMap"?\s*:\s*true|\bdevtool\s*:\s*["'](?:source-map|inline-source-map|eval-source-map)["'])"""
        ),
        "detail": "Shipping JavaScript/TypeScript sourcemaps reconstructs full original frontend source code directly from production assets.",
        "remediation": "Set sourcemap: false (or devtool: false) for shipped builds; if crash symbolication is needed, upload private sourcemaps to an internal collector and strip them from dist/.",
    },
    {
        "id": "PKG-002",
        "title": "Vite/esbuild production config does not strip console or debugger statements",
        "category": "packaging",
        "severity": "low",
        "cwe": "CWE-489",
        "owasp": "A05:2021",
        "filenameRegex": re.compile(r"^vite\.config\.(?:js|ts|mjs|cjs)$", re.IGNORECASE),
        "mode": "file",
        "check": _check_pkg002,
        "remediation": "Configure `esbuild: { drop: ['console', 'debugger'] }` (or `rolldownOptions.output.minify.compress: { dropConsole: true, dropDebugger: true }` on Vite 8+) to strip noisy diagnostics from production bundles.",
    },
    {
        "id": "PKG-003",
        "title": "PyInstaller build spec without native AOT compilation gate",
        "category": "packaging",
        "severity": "medium",
        "cwe": "CWE-656",
        "owasp": "A05:2021",
        "extensions": [".spec"],
        "mode": "file",
        "check": _check_pkg003,
        "remediation": "Compile proprietary Python packages to native extensions or standalone binaries via Nuitka (--standalone --no-pyi-file --python-flag=no_docstrings) or Cython, and gate releases on product_bytecode == 0.",
    },
    {
        "id": "PKG-004",
        "title": "Insecure Electron BrowserWindow or packaging configuration",
        "category": "packaging",
        "severity": "critical",
        "cwe": "CWE-749",
        "owasp": "A05:2021",
        "extensions": [".js", ".ts", ".mjs", ".cjs", ".json"],
        "mode": "line",
        "regex": re.compile(
            _p(
                "(?:\\bnode",
                "Integration\\s*:\\s*true\\b|\\bcontext",
                "Isolation\\s*:\\s*false\\b|\\bweb",
                "Security\\s*:\\s*false\\b|\\ballowRunning",
                "InsecureContent\\s*:\\s*true\\b|\"as",
                "ar\"\\s*:\\s*false)",
            )
        ),
        "detail": "Weak Electron webPreferences or disabled ASAR exposes Node.js primitives to renderer XSS and ships unpackaged source.",
        "remediation": "Enforce contextIsolation: true, nodeIntegration: false, sandbox: true, webSecurity: true, ASAR integrity checks, and Electron Fuses in production builds.",
    },
    {
        "id": "PKG-005",
        "title": "Rust Cargo.toml release profile missing symbol strip or LTO hardening",
        "category": "packaging",
        "severity": "low",
        "cwe": "CWE-489",
        "owasp": "A05:2021",
        "filenameRegex": re.compile(r"^cargo\.toml$", re.IGNORECASE),
        "mode": "file",
        "check": _check_pkg005,
        "remediation": 'Configure `[profile.release]` with `strip = true`, `lto = true`, `codegen-units = 1`, and `panic = "abort"` for hardened release builds.',
    },
    {
        "id": "PKG-006",
        "title": "Unverified curl-pipe-shell supply-chain command in scripts or CI",
        "category": "packaging",
        "severity": "high",
        "cwe": "CWE-494",
        "owasp": "A08:2021",
        "extensions": [".sh", ".bash", ".yml", ".yaml", ".dockerfile", ".ps1"],
        "filenameRegex": re.compile(r"^(?:dockerfile|makefile)$", re.IGNORECASE),
        "mode": "line",
        "regex": re.compile(
            _p("(?:\\bcu", "rl\\s[^\\n|]{0,400}\\|\\s*(?:sudo\\s+)?(?:sh|bash)\\b|\\bwg", "et\\s[^\\n|]{0,400}\\|\\s*(?:sudo\\s+)?(?:sh|bash)\\b|Invoke-Expression\\s*\\(\\s*\\(New-Object|\\biw", "r\\s[^\\n|]{0,400}\\|\\s*iex\\b)"),
            re.IGNORECASE,
        ),
        "detail": "Piping remote network scripts straight into a shell skips checksum and signature verification.",
        "remediation": "Download version-pinned release artifacts, verify SHA-256 digests or signatures, and then execute.",
    },
    {
        "id": "PKG-007",
        "title": "Floating container base image tag (:latest) in Dockerfile",
        "category": "packaging",
        "severity": "low",
        "cwe": "CWE-1104",
        "owasp": "A08:2021",
        "extensions": [".dockerfile"],
        "filenameRegex": re.compile(r"^dockerfile(?:\..+)?$", re.IGNORECASE),
        "mode": "line",
        "regex": re.compile(r"^\s*FROM\s+[^\s]+:latest(?:\s|$)", re.IGNORECASE),
        "detail": "Using `:latest` breaks build reproducibility and can pull unreviewed upstream changes into release images.",
        "remediation": "Pin container base images to an explicit version tag and immutable SHA-256 digest (`image:tag@sha256:...`).",
    },
    {
        "id": "PKG-008",
        "title": "Nuitka build invocation missing anti-reverse-engineering flags",
        "category": "packaging",
        "severity": "medium",
        "cwe": "CWE-489",
        "owasp": "A05:2021",
        "extensions": [".py", ".sh", ".ps1", ".cmd", ".bat", ".yml", ".yaml"],
        "mode": "file",
        "check": _check_pkg008,
        "remediation": "Pass `--lto=yes --no-pyi-file --python-flag=no_docstrings --python-flag=no_asserts` to Nuitka (plus MSVC `/guard:cf /OPT:REF /OPT:ICF /DEBUG:NONE`) to strip metadata and flatten native call graphs without breaking runtime dataclass/FastAPI annotations.",
    },
    {
        "id": "PKG-009",
        "title": "Nuitka-compiled Python package missing frozen-host import guard",
        "category": "packaging",
        "severity": "high",
        "cwe": "CWE-656",
        "owasp": "A05:2021",
        "filenameRegex": re.compile(r"^__init__\.py$", re.IGNORECASE),
        "mode": "file",
        "check": _check_pkg009,
        "remediation": 'Guard compiled package `__init__.py` under `if "__compiled__" in globals():` to verify `sys.frozen`, PyInstaller\'s `FrozenImporter`, real executable path (`GetModuleFileNameW`), and Ed25519 manifest integrity before initializing.',
    },
    {
        "id": "PKG-010",
        "title": "PyInstaller build spec does not enable optimize=2 bytecode stripping",
        "category": "packaging",
        "severity": "low",
        "cwe": "CWE-489",
        "owasp": "A05:2021",
        "extensions": [".spec"],
        "mode": "file",
        "check": _check_pkg010,
        "remediation": "Set `optimize=2` in `Analysis(...)` to strip docstrings and asserts from bundled entry scripts and PYZ archives.",
    },
    {
        "id": "RT-001",
        "title": "Local backend bound to all network interfaces (0.0.0.0)",
        "category": "runtime",
        "severity": "medium",
        "cwe": "CWE-668",
        "owasp": "A05:2021",
        "extensions": [".py", ".js", ".ts", ".go", ".rs"],
        "mode": "line",
        "regex": re.compile(
            _p("(?:host\\s*[:=]\\s*[\"']0\\.0\\.", "0\\.0[\"']|listen\\([^)]{0,200}[\"']0\\.0\\.", "0\\.0[\"']|uvicorn\\.run\\([^)]{0,400}[\"']0\\.0\\.", "0\\.0[\"'])")
        ),
        "detail": "Binding a local tool or desktop companion API to 0.0.0.0 exposes it to the LAN instead of loopback only.",
        "remediation": "Bind local desktop/CLI services strictly to 127.0.0.1 with an ephemeral port and per-session authentication header.",
    },
    {
        "id": "RT-002",
        "title": "Remote debugging or DevTools flag enabled in application code",
        "category": "runtime",
        "severity": "high",
        "cwe": "CWE-489",
        "owasp": "A05:2021",
        "extensions": [".py", ".js", ".ts", ".mjs", ".cjs", ".cs", ".rs"],
        "mode": "line",
        "regex": re.compile(
            _p("(?:openDev", "Tools\\s*\\(|--remote-debugging-", "port(?:\\s*=\\s*|\\s+)\\d+|webContents\\.openDev", "Tools|dev", "Tools\\s*:\\s*true)")
        ),
        "detail": "Exposed DevTools/CDP endpoints allow local processes to attach, inspect runtime state, and capture session credentials.",
        "remediation": "Disable DevTools and strip inherited Chromium/WebView2 remote-debugging environment arguments in packaged production builds.",
    },
    {
        "id": "RT-003",
        "title": "Archive extraction without explicit path-traversal validation",
        "category": "runtime",
        "severity": "high",
        "cwe": "CWE-22",
        "owasp": "A01:2021",
        "extensions": [".py"],
        "mode": "line",
        "regex": re.compile(_p("\\b(?:tar", "file|zip", "file)\\b[^\\n]{0,400}\\.extract", "all\\(")),
        "detail": "Calling extractall() without validating resolved destination paths can allow Zip Slip directory traversal.",
        "remediation": "Validate every archive member path resolves inside the target root (or pass filter='data' on Python 3.12+ tarfile) before extracting.",
    },
    {
        "id": "RT-005",
        "title": "Raw exception stack trace returned in HTTP response body",
        "category": "runtime",
        "severity": "medium",
        "cwe": "CWE-209",
        "owasp": "A05:2021",
        "extensions": [".py", ".js", ".ts", ".mjs", ".cjs"],
        "mode": "line",
        "regex": re.compile(
            _p("(?:JSON", "Response\\([^)]{0,400}trace", "back\\.format_exc|res\\.(?:send|json)\\([^)]{0,200}(?:err|error)\\.stack\\b)")
        ),
        "detail": "Returning raw stack traces to API callers leaks internal file paths, framework versions, and code structure.",
        "remediation": "Write full stack traces only to local server logs and return a generic error identifier or concise user-safe message.",
    },
    {
        "id": "RT-006",
        "title": "Desktop WebView launcher missing remote-debugging env sanitization or per-session IPC token",
        "category": "runtime",
        "severity": "medium",
        "cwe": "CWE-306",
        "owasp": "A07:2021",
        "extensions": [".py"],
        "mode": "file",
        "check": _check_rt006,
        "remediation": "Force `webview.start(..., debug=False)`, strip inherited `--remote-debugging-port/--remote-debugging-pipe` from `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, and mint a random per-launch session token validated via header or HttpOnly cookie.",
    },
    {
        "id": "RT-007",
        "title": "Invasive Windows process DACL restriction or unsafe anti-debug kernel call",
        "category": "runtime",
        "severity": "medium",
        "cwe": "CWE-703",
        "owasp": "A04:2021",
        "extensions": [".py", ".cs", ".cpp", ".c", ".rs", ".go"],
        "mode": "file",
        "check": _check_rt007,
        "remediation": "Remove invasive Windows process DACL restrictions and kernel anti-debug thread hooks from CLR/WebView/multi-process desktop apps. Prefer native AOT compilation, signed SHA-256 manifests, loopback per-session tokens, and Authenticode signing; if a native-only app explicitly opts into DACL hardening, preserve PROCESS_DUP_HANDLE (0x0040) and PROCESS_QUERY_LIMITED_INFORMATION (0x1000), apply strictly after runtime init, and smoke-test live GUI + child-worker spawn + updater shutdown.",
    },
    {
        "id": "SEC-004",
        "title": "Machine-specific user profile path hardcoded in repository",
        "category": "secrets",
        "severity": "low",
        "cwe": "CWE-538",
        "owasp": "A05:2021",
        "extensions": [".py", ".js", ".ts", ".json", ".yml", ".yaml", ".toml", ".ps1", ".sh", ".cmd", ".bat", ".spec"],
        "mode": "line",
        "regex": re.compile(
            _p(
                "(?<![\\w/:.\\\\-])(?:[A-Za-z]:(?:\\\\\\\\|\\\\|/)User",
                "s(?:\\\\\\\\|\\\\|/)|/User",
                "s/|/ho",
                "me/)(?!(?:user|username|users|foo|bar|baz|me|you|john|jane|johndoe|janedoe|runner|name|someone|example|admin|test|shared|public|default)(?:[\\\\/\"'`\\s]|$))[A-Za-z0-9._-]{2,}",
            )
        ),
        "detail": "Personal user paths leak operator usernames and break reproducible builds across machines.",
        "remediation": "Resolve paths dynamically from environment variables, OS user directories, or project-relative roots.",
    },
]


def is_rule_applicable(rule: dict[str, Any], rel_posix: str) -> bool:
    base = os.path.basename(rel_posix)
    _, ext = os.path.splitext(base)
    ext = ext.lower()
    fn_rx = rule.get("filenameRegex")
    exts = rule.get("extensions") or []
    if fn_rx and exts:
        return bool(fn_rx.search(base)) or ext in exts
    if fn_rx:
        return bool(fn_rx.search(base))
    if exts:
        return ext in exts
    return True
