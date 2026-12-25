# HardenShip Rules Catalog

Every finding carries a stable rule ID, severity level, CWE identifier, OWASP Top 10 mapping, and actionable remediation.

## Secret Hygiene (`SEC-*`)

Matched secret values are **never** emitted in terminal, JSON, Markdown, or SARIF output. Both UTF-8 and UTF-16-LE encodings are checked. Secret patterns run on every file, including tests, docs, and comments; structural rules (`TB`, `PKG`, `RT`, `SEC-004`) skip whole-line comments and non-shipped test/example/docs trees unless `--include-tests` is set.

| Rule ID | Severity | CWE | Description |
| --- | --- | --- | --- |
| `SEC-001` | Critical | CWE-798 | Exposed GitHub, GitLab, AWS, Google, OpenAI/Anthropic, Slack, npm, or PyPI provider tokens. |
| `SEC-002` | Critical | CWE-321 | Embedded PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----`). |
| `SEC-003` | High | CWE-798 | High-entropy hardcoded credential assignment (`api_key`, `access_token`, `client_secret`, `password`) with placeholder filtering. |
| `SEC-004` | Low | CWE-538 | Hardcoded machine-specific user profile paths (`C:\Users\<user>`, `/Users/<user>`, `/home/<user>`). |
| `SEC-005` | Medium | CWE-798 | Plaintext client-shipped enrollment or bootstrap key (`enrollment_key`, `bootstrap_key`) in source or release configs (value redacted). |

## Trust Boundaries (`TB-*`)

| Rule ID | Severity | CWE | Description |
| --- | --- | --- | --- |
| `TB-001` | High | CWE-321 | Client-side embedded key derivation (PBKDF2/Fernet/AES) paired with static XOR/byte-array key or salt material. |
| `TB-002` | High | CWE-259 | Client-side hardcoded password digest verified locally (`_PASSWORDS` / `ADMIN_HASH` + KDF/constant-time compare). |
| `TB-003` | High | CWE-295 | Unpinned TLS certificate verification bypass (`verify=False` without `assert_fingerprint`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`) or `"plain"` keystore fallback. |
| `TB-004` | High | CWE-494 | Explicit unsigned update/manifest bypass (`allowUnsigned`, `skipSignature`, accepting unsigned manifests). |
| `TB-005` | Medium | CWE-598 | Session or API token accepted or sent via URL query parameter (`?k=`, `?token=`, `?api_key=`). |
| `TB-006` | Medium | CWE-215 | Unconditional FastAPI docs / OpenAPI schema (`docs_url`, `openapi_url`, `redoc_url` set to a path), `app.run(debug=True)`, or module-level `DEBUG = True`. |
| `TB-007` | High | CWE-502 | Unsafe deserialization or dynamic execution (`pickle.loads`, unsafe `yaml.load`, `marshal.loads`, `eval`, `new Function`, `subprocess(..., shell=True)`). |
| `TB-008` | High | CWE-942 | Wildcard CORS origin (`*`) combined with credentials enabled. |
| `TB-009` | High | CWE-89 | Dynamic SQL query constructed via string interpolation or formatting. |
| `TB-010` | Medium | CWE-327 | Weak cryptographic primitive (`AES-ECB` mode or `MD5`/`SHA-1` on passwords/secrets). |
| `TB-011` | High | CWE-807 | Security-sensitive environment override (`*_DEV_NTIDS`, `*_SKIP_AUTH`, `*_AUTH_MODE`, `*_LOCAL_AUTH`, `*_DISABLE_INTEGRITY`, `*_JENKINS_NTID`, `*_ALLOW_DEBUGGER`) read without gating it off in frozen/production builds. |

## Build & Packaging Hardening (`PKG-*`)

| Rule ID | Severity | CWE | Description |
| --- | --- | --- | --- |
| `PKG-001` | High | CWE-540 | Production sourcemaps enabled in Vite, Webpack, Rollup, Next.js, or TypeScript configs. |
| `PKG-002` | Low | CWE-489 | Vite production config retains `console` and `debugger` statements (`esbuild.drop` / Rolldown `dropConsole` + `dropDebugger` missing). |
| `PKG-003` | Medium | CWE-656 | PyInstaller `.spec` without native AOT compilation gate (PyInstaller 6+ ships readable `.pyc` archives). |
| `PKG-004` | Critical | CWE-749 | Insecure Electron `webPreferences` (`nodeIntegration: true`, `contextIsolation: false`, `webSecurity: false`) or `asar: false`. |
| `PKG-005` | Low | CWE-489 | Rust crate or workspace root `Cargo.toml` missing `strip` or `lto` under `[profile.release]` (workspace members are skipped). |
| `PKG-006` | High | CWE-494 | Unverified `curl | sh`, `wget | bash`, or `iwr | iex` command in scripts/CI. |
| `PKG-007` | Low | CWE-1104 | Floating container base image tag (`:latest`) in a Dockerfile. |
| `PKG-008` | Medium | CWE-489 | Nuitka release build invocation missing `--lto=yes`, `--no-pyi-file`, `--python-flag=no_docstrings`, or `--python-flag=no_asserts`. |
| `PKG-009` | High | CWE-656 | Nuitka-compiled Python package (`__init__.py`) missing a `__compiled__` frozen-host import guard, allowing external Python interpreters to import its `.pyd` directly. |
| `PKG-010` | Low | CWE-489 | PyInstaller `.spec` omits `optimize=2`, retaining docstrings and assert statements in bundled entry scripts and `PYZ` bytecode. |

## Runtime & Local IPC (`RT-*`)

| Rule ID | Severity | CWE | Description |
| --- | --- | --- | --- |
| `RT-001` | Medium | CWE-668 | Local backend bound to `0.0.0.0` instead of loopback `127.0.0.1`. |
| `RT-002` | High | CWE-489 | Remote debugging (`--remote-debugging-port`) or DevTools opened in application code. |
| `RT-003` | High | CWE-22 | Python `tarfile`/`zipfile` `.extractall()` without path-traversal validation. |
| `RT-005` | Medium | CWE-209 | Raw exception traceback/stack trace returned directly in an HTTP response body. |
| `RT-006` | Medium | CWE-306 | Desktop WebView launcher (`webview.start`) missing `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` remote-debugging sanitization, missing per-session IPC token, or passing `debug=True`. |
| `RT-007` | Medium | CWE-703 | Invasive Windows process DACL restriction (`SetSecurityInfo`/`SetKernelObjectSecurity` on current process), running-thread `GetThreadContext(GetCurrentThread())`, or irreversible `NtSetInformationThread(ThreadHideFromDebugger)` that crash `.NET CLR`/`pythonnet`, break `multiprocessing.spawn` (`WinError 5`), or trigger EDR false positives. |

## Release Artifact Hygiene Gate (`DIST-*`)

| Rule ID | Severity | CWE | Description |
| --- | --- | --- | --- |
| `DIST-001` | High | CWE-540 | `.js.map` / `.css.map` sourcemap shipped in `dist/`. |
| `DIST-002` | High | CWE-489 | `.pdb`, `.dSYM`, `.dwarf`, or `.dbg` debug symbol file shipped in `dist/` (each `.dSYM` bundle reported once). |
| `DIST-003` | Critical | CWE-200 | `.env` file or private keystore (`.key`, `.p12`, `.pfx`, `.jks`, `.ppk`, `id_rsa`, `id_ed25519`) shipped in `dist/`. |
| `DIST-004` | Medium | CWE-540 | Raw source file (`.ts`, `.cs`, `.go`, `.rs`, `.java`, `.cpp`, `.c`) shipped in `dist/`. |
| `DIST-005` | Medium | CWE-530 | Backup, log, or local database file (`.bak`, `.bak-*`, `*~`, `.orig`, `.log`, `.sqlite`, `.db`) shipped in `dist/`. |
| `DIST-006` | High | CWE-527 | `.git/` metadata directory shipped in `dist/` (reported once per repository directory). |
| `DIST-007` | High | CWE-656 | Uncompiled product `.py`/`.pyc`/`.pyo` shipped for a declared `--product-package`. |
| `DIST-008` | Medium | CWE-354 | Missing SHA-256 release integrity manifest (`files.sha256` / `SHA256SUMS`) at the distribution root. |
| `DIST-009` | Medium | CWE-345 | Root integrity manifest present without a root-level detached cryptographic signature (`.sig`, `.asc`, `.minisig`, `.p7s`). |
| `DIST-010` | Medium/High | CWE-693 / CWE-489 | Packaged Windows PE binary (`.exe`/product `.pyd`) missing ASLR, DEP, High-Entropy VA, or Control Flow Guard (`CFG`), or leaking a CodeView `RSDS` PDB path. |
| `DIST-011` | High | CWE-540 | Uncompiled Python type stub (`.pyi`) shipped for a product package. |
| `DIST-012` | Low | CWE-538 | Packaged native binary (stream-scanned across >32 MiB extensions) embeds build-machine user profile paths. |
| `DIST-013` | Medium/High | CWE-656 | Embedded PyInstaller CArchive carries declared product modules (`HIGH`) or oversized extractable entry-script bytecode >4 KiB (`MEDIUM`). |
| `DIST-014` | Low | CWE-345 | Root packaged Windows executable (`.exe`) lacks an OS Authenticode signature (`IMAGE_DIRECTORY_ENTRY_SECURITY` empty). |
| `DIST-015` | Low | CWE-200 | Build protection blueprint metadata (`protection.json` / `hardening-report.json`) shipped inside end-user `dist/`. |

The dist secret scan reads text, bundle, sourcemap, `.pem`, `.asar`, and credential files (`.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`) in 1 MiB overlapping chunks, decoding UTF-16-LE at both byte alignments.
