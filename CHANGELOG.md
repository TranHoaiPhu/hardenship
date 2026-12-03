# Changelog

All notable changes to HardenShip are documented in this file.

## [1.0.0] - 2026-12-03

### Added
- Zero-dependency Node.js CLI (`hardenship`) supporting `map`, `scan`, `dist`, `threat-model`, `plan`, `install`, `rules`, and `doctor`.
- Architectural surface mapper (`hardenship map`) grouping files into trust-boundary zones, extracting HTTP/IPC entry points, and auditing CI/signing/lockfile posture.
- Source-code scanner covering trust-boundary flaws (`TB-001`..`TB-010`), dual-encoding UTF-8/UTF-16-LE secret detection (`SEC-001`..`SEC-004`), build/packaging gaps (`PKG-001`..`PKG-007`), and local runtime/IPC hygiene (`RT-001`..`RT-003`, `RT-005`).
- Release-artifact hygiene gate (`DIST-001`..`DIST-009`) checking sourcemaps, debug symbols, `.env`/keystores, raw source files, backup/log artifacts, `.git` leaks, uncompiled Python product bytecode, and signed SHA-256 manifests.
- Repository-grounded STRIDE threat modeler (`hardenship threat-model`) and stack-aware 5-layer hardening planner (`hardenship plan`) with terminal, JSON, Markdown, and SARIF 2.1.0 reporters.
- Six cross-harness reasoning skills (`hardenship-audit`, `hardenship-threat-model`, `hardenship-plan`, `hardenship-dist-gate`, `hardenship-trust-boundary`, `hardenship-verify`), five read-only reviewer/architect agents, five slash commands, and multi-harness manifests for Claude Code, Antigravity, Codex CLI, Cursor, Gemini CLI, OpenCode, GitHub Copilot, and `skills.sh`.
