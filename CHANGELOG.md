# Changelog

All notable changes to HardenShip are documented in this file.

## [1.2.1] - 2026-12-29

### Added
- Text-only community directory bundle at `plugins/hardenship/` (skills, commands, and read-only reviewers).
- `doctor` now checks that bundle against the directory portal's wording rules.
- New cross-runtime rule `RT-007` (Node.js, Python, and Rust parity + STRIDE Denial-of-Service & Layer-3 plan mapping) flagging invasive Windows process DACL restrictions (`SetSecurityInfo`/`SetKernelObjectSecurity` on current process), running-thread `GetThreadContext(GetCurrentThread())`, and irreversible `NtSetInformationThread(ThreadHideFromDebugger)` calls that break `.NET CLR`/`pythonnet` init (`PROCESS_VM_READ`) and `multiprocessing.spawn` child workers (`PROCESS_DUP_HANDLE` -> `WinError 5`).

### Fixed
- Synced Node.js `buildThreatModel` STRIDE rule mappings (`TB-011`, `SEC-005`, `PKG-008`..`PKG-010`, `RT-006`, `RT-007`, `DIST-010`..`DIST-015`) to match Python and Rust parity.
- Fixed Rust `TB-003` plaintext-scheme detection to match single-quoted dictionary keys (`{'scheme': 'plain'}`) identically to Node.js and Python, and fixed UTF-8 multibyte char-boundary slicing panics in Rust `rules.rs` (`has_user_profile_path`, SQL/YAML/WebView prefix slices, and `FROM ` check).
- Removed unsafe Windows process DACL (`0x00101401`) and kernel thread anti-debug recommendations from `rules/AGENTS.md`, `agents/runtime-ipc-reviewer.md`, `skills/hardenship-verify/SKILL.md`, `skills/hardenship-plan/references/stack-hardening-matrix.md`, and all three stack planners (Node.js, Python, Rust), replacing them with zero-friction desktop protections, child-worker `OpenProcess(SYNCHRONIZE | PROCESS_DUP_HANDLE)` smoke gates, and throttled periodic background integrity checks (`>= 15 min`).

### Changed
- CLI entrypoint moved from `bin/hardenship.js` to `cli/hardenship.js`; the `hardenship` command name is unchanged.
- Expanded `TB-011` across Node.js, Python, and Rust to detect unguarded `*_AUTH_MODE`, `*_LOCAL_AUTH`, `*_OFFLINE_AUTH`, `*_SKIP_VERIFY`, `*_DISABLE_VERIFY`, `*_NO_VERIFY`, `*_DISABLE_INTEGRITY`, `*_DISABLE_PROTECT`, and `*_SKIP_SEAL` environment overrides, while widening frozen-guard lookback to support multi-line early-return checks.
- Strengthened `hardenship-verify`, `hardenship-plan`, `hardenship-trust-boundary`, `runtime-ipc-reviewer`, `rules/AGENTS.md`, and stack planners with packaged desktop GUI window + child-worker + updater smoke gates, encrypted in-memory UI asset vaults, and WebView2 runtime-override env blocking (`WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`, `WEBVIEW2_USER_DATA_FOLDER`, `WEBVIEW2_RELEASE_CHANNEL_PREFERENCE`).

## [1.2.0] - 2026-12-23

### Added
- Zero-dependency Python package (`python/`, PyPI `hardenship`): full CLI (`map`, `scan`, `dist`, `threat-model`, `plan`, `rules`, `mcp`/`--mcp`), importable Python library API, universal `py3-none-any` wheel, and cross-runtime parity tests against Node.js.
- Zero-dependency native Rust crate (`rust/`, crates.io `hardenship` + `cargo-hardenship` subcommand) with `[profile.release]` hardening (`strip = true`, `lto = true`, `codegen-units = 1`, `panic = "abort"`), full PE32/PE32+ and PyInstaller CArchive inspection, SARIF 2.1.0 output, stdio MCP server, and cross-runtime parity tests.
- JSR package manifest (`jsr.json` -> `@tranhoaiphu/hardenship`).
- Automated multi-registry publishing workflow (`.github/workflows/publish-registries.yml` for JSR OIDC, PyPI Trusted Publishing, and crates.io) and native release binary workflow (`.github/workflows/release-binaries.yml` for Linux x86_64, macOS arm64, and Windows x86_64 with `SHA256SUMS.txt`).
- New source & release-artifact rules: `SEC-005` (plaintext client enrollment/bootstrap key), `TB-011` (unguarded env privilege/security overrides), `PKG-008` (Nuitka anti-RE flags), `PKG-009` (`__compiled__` frozen-host guard), `PKG-010` (PyInstaller `optimize=2`), `RT-006` (WebView2 debug-env sanitization & per-session IPC token), and `DIST-010`..`DIST-015` (PE ASLR/DEP/High-Entropy VA/CFG/RSDS PDB paths, `.pyi` stubs, binary-embedded build user paths, PyInstaller CArchive TOC bytecode, missing Authenticode security directory, and protection blueprint JSON leak).

### Changed
- Expanded `hardenship doctor` to verify version parity across `jsr.json`, `python/pyproject.toml`, and `rust/Cargo.toml`.
- Added Python docstring blanking (`stripPythonDocstrings`), Vite 8 Rolldown drop recognition, and urllib3 `assert_fingerprint` TLS pinning exception to cut false positives.
- Expanded CI (`.github/workflows/ci.yml`) to verify Node.js (9-cell OS/Node matrix), Python (unit tests + wheel/sdist build), and Rust (tests, `clippy -D warnings`, release self-scan).

## [1.1.0] - 2026-12-21

### Added
- Zero-dependency line-delimited JSON-RPC 2.0 stdio MCP server (`hardenship --mcp` / `hardenship mcp`) exposing 5 read-only tools: `hardenship_map`, `hardenship_scan`, `hardenship_dist`, `hardenship_threat_model`, and `hardenship_plan`, with secret redaction preserved across all formats.
- Multi-platform MCP manifests: `.mcp.json`, `mcp.json`, `mcp_config.json`, `server.json` (Official MCP Registry schema `2025-12-11`), `glama.json`, and `smithery.yaml`; wired into `.codex-plugin/plugin.json`, `.cursor-plugin/plugin.json`, and `gemini-extension.json`.
- Composite GitHub Action (`action.yml`) supporting `mode: scan | dist | both`, optional Python `--product-package` checks, and optional SARIF 2.1.0 upload to GitHub Code Scanning.
- `pre-commit` hook definitions (`.pre-commit-hooks.yaml`) for `hardenship-scan` and `hardenship-dist`.
- Non-root Alpine container image (`Dockerfile`, `.dockerignore`) and automated GHCR + Official MCP Registry publishing jobs in `.github/workflows/release.yml`.
- Root `hooks.json` for Antigravity, cross-harness `SessionStart` hook handling (`--cursor`), and complete `.cursor-plugin/plugin.json` metadata.

### Changed
- `hardenship doctor` validates `server.json`, `.mcp.json`, `mcp.json`, and `mcp_config.json`.
- Tightened standing principles in `rules/AGENTS.md` to enforce skill-first workflows and tool-grounded reporting.

## [1.0.1] - 2026-12-04

### Fixed
- CLI entrypoint did nothing when launched through npm bin symlinks (`npx`, global installs on Linux/macOS) or from paths containing spaces or percent-encoded characters.
- Invalid `--fail-on` or `--format` values now exit `2` instead of silently passing; `--flag=value` syntax and missing-value errors are supported.
- Removed quadratic backtracking in `TB-006`, `TB-007`, `TB-009`, `TB-010`, `PKG-006`, `RT-001`, `RT-002`, `RT-003`, and `RT-005` on long minified lines.
- UTF-16-LE secrets at odd byte offsets are detected in source and dist scans; UTF-16-LE BOM files are decoded for every rule.
- SARIF `artifactLocation.uri` values are percent-encoded and results carry `ruleIndex`.
- Claude Code `SessionStart` hook emits `hookSpecificOutput.additionalContext`.
- `hardenship plan` and `threat-model` no longer drop `TB-009`/`TB-010` findings.
- `.hardenshipignore` follows gitignore-style glob semantics (`*.min.js` matches at any depth, `**/` matches zero directories).
- `hardenship install` removes stale files from previously installed skill folders.
- Pi slash commands report failures through the UI instead of failing silently.

### Changed
- Structural rules skip whole-line comments and scan test, fixture, example, template, benchmark, and docs trees for secrets only; `--include-tests` restores full coverage.
- Precision fixes from real-repository triage: `TB-006` (FastAPI-scoped docs URLs, module-level `DEBUG`), `TB-007` (`SafeLoader`, `def eval`, pickle round-trips), `TB-009` (matched quotes, constant suffixes), `SEC-003` (word lists, password hash formats), `SEC-004` (URL paths, placeholder users), `PKG-001` (tsconfig beside a bundler config), `PKG-005` (workspace members, section-scoped `strip`/`lto`).
- Dist audit reports `.git/` and `.dSYM/` once per directory, requires a root-level manifest and signature, avoids `.bak` false positives, and secret-scans sourcemaps, TypeScript, `.pem`, `.asar`, and credential files.
- `hardenship doctor` validates hook script paths, skill name/description limits, and agent/command frontmatter.

## [1.0.0] - 2026-12-03

### Added
- Zero-dependency Node.js CLI (`hardenship`) supporting `map`, `scan`, `dist`, `threat-model`, `plan`, `install`, `rules`, and `doctor`.
- Architectural surface mapper (`hardenship map`) grouping files into trust-boundary zones, extracting HTTP/IPC entry points, and auditing CI/signing/lockfile posture.
- Source-code scanner covering trust-boundary flaws (`TB-001`..`TB-010`), dual-encoding UTF-8/UTF-16-LE secret detection (`SEC-001`..`SEC-004`), build/packaging gaps (`PKG-001`..`PKG-007`), and local runtime/IPC hygiene (`RT-001`..`RT-003`, `RT-005`).
- Release-artifact hygiene gate (`DIST-001`..`DIST-009`) checking sourcemaps, debug symbols, `.env`/keystores, raw source files, backup/log artifacts, `.git` leaks, uncompiled Python product bytecode, and signed SHA-256 manifests.
- Repository-grounded STRIDE threat modeler (`hardenship threat-model`) and stack-aware 5-layer hardening planner (`hardenship plan`) with terminal, JSON, Markdown, and SARIF 2.1.0 reporters.
- Six cross-harness reasoning skills (`hardenship-audit`, `hardenship-threat-model`, `hardenship-plan`, `hardenship-dist-gate`, `hardenship-trust-boundary`, `hardenship-verify`), five read-only reviewer/architect agents, five slash commands, and multi-harness manifests for Claude Code, Antigravity, Codex CLI, Cursor, Gemini CLI, OpenCode, GitHub Copilot, and `skills.sh`.
