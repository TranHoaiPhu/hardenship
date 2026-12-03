# Changelog

All notable changes to HardenShip are documented in this file.

## [1.0.0] - 2026-12-03

### Added
- Zero-dependency Node.js CLI (`hardenship`) supporting `scan`, `dist`, `plan`, `install`, `rules`, and `doctor`.
- Source-code scanner covering trust-boundary flaws (`TB-001`..`TB-008`), dual-encoding UTF-8/UTF-16-LE secret detection (`SEC-001`..`SEC-004`), build/packaging gaps (`PKG-001`..`PKG-006`), and local runtime/IPC hygiene (`RT-001`..`RT-003`).
- Release-artifact hygiene gate (`DIST-001`..`DIST-009`) checking sourcemaps, debug symbols, `.env`/keystores, raw source files, backup/log artifacts, `.git` leaks, uncompiled Python product bytecode, and signed SHA-256 manifests.
- Stack-aware 5-layer defense-in-depth hardening planner (`hardenship plan`) with terminal, JSON, Markdown, and SARIF 2.1.0 reporters.
- Four cross-harness skills (`hardenship-audit`, `hardenship-plan`, `hardenship-dist-gate`, `hardenship-trust-boundary`), read-only reviewer agents, slash commands, and multi-harness manifests for Claude Code, Antigravity, Codex CLI, Cursor, Gemini CLI, OpenCode, GitHub Copilot, and `skills.sh`.
