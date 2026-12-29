# HardenShip (Claude Directory Plugin)

Defensive source-code security audit, release-artifact hygiene review, STRIDE threat modeling, trust-boundary refactoring, and 5-layer software hardening workflows for Claude Code and Claude.

## What It Does

Shipping desktop tools, command-line utilities, SDKs, or local-companion web applications fails in the same predictable ways:

1. **Client-side secret custody and trust-boundary gaps** (embedded key material, local privilege hashes, unsigned update manifests, plaintext keystore fallbacks, or unguarded environment overrides).
2. **Release-artifact exposure** (shipped sourcemaps, debug symbols, raw source files, uncompiled Python bytecode or type stubs, backups, version-control metadata, or unhardened native binaries).
3. **Local runtime and IPC exposure** (loopback APIs bound to all interfaces, enabled production API docs or DevTools, session identifiers in URL query parameters, unsafe deserialization, or missing path-traversal checks).

This plugin is 100% self-contained: pure Markdown workflows, slash commands, and read-only reviewer agents using Claude's built-in file reading and search tools plus the project's existing build and test runners.

## Included Components

### Skills (6)
- `hardenship-audit` — 3-pass defensive source and architecture audit across six security invariants.
- `hardenship-threat-model` — Repository-grounded STRIDE threat model, asset custody table, and trust-boundary diagram.
- `hardenship-plan` — Stack-aware 5-layer defense-in-depth hardening roadmap with runnable acceptance checks.
- `hardenship-dist-gate` — Release-folder hygiene review covering sourcemaps, bytecode, debug symbols, binary mitigations, and signatures.
- `hardenship-trust-boundary` — Step-by-step migration of embedded client secrets and local privilege checks behind authoritative server boundaries.
- `hardenship-verify` — Evidence-before-completion verification protocol using fresh test, build, and negative-control checks.

### Slash Commands (5)
- `/audit` — Run a defensive source-code and trust-boundary exposure audit.
- `/dist-gate` — Review a built release or distribution directory for exposed artifacts and missing signatures.
- `/harden-plan` — Generate a stack-specific 5-layer defense-in-depth hardening plan.
- `/threat-model` — Build a codebase-grounded STRIDE threat model and trust-boundary map.
- `/verify` — Verify implemented security fixes with fresh command evidence and before/after deltas.

### Read-Only Reviewer Agents (5)
- `security-auditor` — Defensive source and release-surface auditor with fresh context.
- `trust-boundary-reviewer` — Reviews credential custody, authorization authority, cryptographic fail-closed paths, and anti-rollback controls.
- `packaging-supply-chain-reviewer` — Reviews compilation pipelines, release hygiene, symbol stripping, code signing, and CI gates.
- `runtime-ipc-reviewer` — Reviews loopback APIs, renderer/WebView IPC bridges, token transport, deserializers, and error disclosure.
- `hardening-architect` — Translates verified findings into sequenced 5-layer hardening roadmaps.

## Privacy & Scope

- Runs entirely within the user's project workspace using built-in read and search tools.
- Zero external packages, zero network requests, zero telemetry, zero credentials, and zero machine-wide modifications.
- Never requests real secrets in chat and never prints raw matched secret literals.
- No hooks, no bundled executables, and no local MCP server process are included.

## License

MIT — see [LICENSE](LICENSE).
