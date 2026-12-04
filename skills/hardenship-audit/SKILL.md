---
name: hardenship-audit
description: >-
  Use when auditing a repository for security vulnerabilities, exposed secrets,
  client-side trust-boundary flaws, insecure packaging configs, or reverse-engineering
  exposure before shipping software.
---

# HardenShip Deep Defensive Security Audit

## Overview

Perform a structured, strictly defensive engineering audit of source code, architecture, and build pipelines. Static rules find known patterns fast, but real security defects hide in broken trust assumptions, fail-open fallbacks, and gaps between build scripts and shipped artifacts. Combine deterministic mapping with first-principles code tracing.

## Pass 1: Architectural Cartography & Static Baseline

Run both the surface mapper and static scanner before reading files ad hoc:

```bash
npx hardenship map . --format json
npx hardenship scan . --format json
```

If running inside a local checkout of HardenShip, invoke `node bin/hardenship.js` instead of `npx hardenship`. Test, example, and docs trees are scanned for secrets only by default; add `--include-tests` when the audit scope includes them.

From the output, establish your audit map:
- **Detected stacks** (`python`, `nuitka`, `pyinstaller`, `electron`, `tauri`, `fastapi`, `vite`, `rust`, `go`, `dotnet`, `docker`).
- **Trust-boundary zones**: `auth-and-crypto`, `api-and-ipc`, `packaging-and-build`, `ci-and-supply-chain`, `client-ui`.
- **Entry points**: every discovered HTTP route and IPC handler.
- **Posture gaps**: CI security gate presence, code signing, manifest signing, lockfiles.

## Pass 2: First-Principles Invariant Verification

Open the mapped files in each zone and test six concrete architectural invariants by tracing real execution paths end to end:

1. **Secret Custody Invariant**
   - Trace every API key, token, passphrase, salt, and signing key.
   - If a client binary decrypts an embedded blob at runtime (XOR, PBKDF2/Fernet, AES with static material), classify it as a **Layer 0 trust-boundary defect**: obfuscation raises analysis cost, never secrecy.
2. **Authority Invariant**
   - Trace how roles, admin privileges, license tiers, and blocklists are decided.
   - Flag any authorization decision enforced solely against client-held hashes, unsigned local JSON files, or client-modifiable state.
3. **Fail-Closed Invariant**
   - Inspect every `except` / `catch` / fallback branch in authentication, TLS, keystore (DPAPI/Keychain), and signature verification.
   - Flag plaintext storage fallbacks, disabled TLS verification, and "trusted source" exemptions that accept unsigned manifests.
4. **Build-to-Artifact Parity Invariant**
   - Trace build specs, bundler configs, and release scripts from source to `dist/`.
   - Confirm whether claimed protections actually run in the default release path (native AOT compilation vs wrapper bytecode, `sourcemap: false`, stripped debug symbols, signed executables and manifests).
5. **Input-to-Sink Invariant**
   - Trace untrusted input from mapped HTTP/IPC/CLI routes into SQL queries, shell/subprocess calls, deserializers, archive extractors, and WebView/renderer bridges.
6. **Least-Exposure Invariant**
   - Verify production builds disable OpenAPI/Swagger, debug flags, and DevTools; bind loopback servers to `127.0.0.1`; never pass session tokens in URL query parameters; and never return raw tracebacks to clients.

Consult [Threat Model Catalog](references/threat-model-catalog.md) to classify root causes cleanly.

## Pass 3: Multi-Perspective Cross-Check (Optional Fresh-Eyes Review)

For medium or large repositories, when your host supports isolated read-only subagents, dispatch parallel reviewers from `agents/` so each zone gets fresh-context scrutiny without confirmation bias:
- `trust-boundary-reviewer` -> `auth-and-crypto` zone
- `packaging-supply-chain-reviewer` -> `packaging-and-build` + `ci-and-supply-chain` zones
- `runtime-ipc-reviewer` -> `api-and-ipc` + `client-ui` zones

Deduplicate findings, verify every cited `file:line` directly against source, and discard speculative claims lacking code evidence.

## Output Contract

Deliver the audit strictly in this order:

1. **Verified Controls**: Defenses already proven in code (cite exact files).
2. **Findings Table**: Ordered `CRITICAL` -> `HIGH` -> `MEDIUM` -> `LOW` with Rule/Category, clickable `file:line`, CWE, and concrete impact. Never print raw secret values.
3. **Root-Cause Analysis & Remediations**: Exact code or architectural changes per finding, separating true trust-boundary fixes (Layer 0) from cost-raising build hardening (Layers 1–3).
4. **Next Action**: Offer `hardenship-threat-model` for full STRIDE analysis, `hardenship-plan` for a sequenced 5-layer roadmap, or `hardenship-dist-gate` to audit an existing build folder.

## Red Flags to Never Rationalize Away

| Rationalization | Reality |
| --- | --- |
| "The static scanner returned 0 findings, so the codebase is safe." | Regex rules cannot see broken auth logic, unsigned policy caches, or skipped build flags. Pass 2 manual tracing is mandatory. |
| "The secret is XOR/PBKDF2 encrypted inside a compiled binary." | Any key material decrypted inside an untrusted client exists in memory on the user's host. Classify as a Layer 0 trust-boundary defect. |
| "Runtime anti-debugger checks protect the binary." | Runtime checks never execute during offline inspection of files on disk. Treat them as Layer 3 telemetry/deterrence, never a secret boundary. |
| "It is an internal tool, so OpenAPI docs, query tokens, or plaintext fallbacks do not matter." | Internal packages are copied across hosts and shared; hardening config flags takes minutes and eliminates entire classes of exposure. |
