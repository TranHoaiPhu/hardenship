# Changelog

All notable changes to HardenShip are documented in this file.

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
