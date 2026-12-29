---
name: hardenship-audit
description: >-
  Use when auditing a repository for security vulnerabilities, exposed secrets,
  client-side trust-boundary flaws, insecure packaging configs, or reverse-engineering
  exposure before shipping software.
---

# HardenShip Deep Defensive Security Audit

## Overview

Perform a structured, strictly defensive engineering audit of source code, architecture, and build pipelines using built-in file reading and search tools. Real security defects hide in broken trust assumptions, fail-open fallbacks, and gaps between build scripts and shipped artifacts.

Never read personal credentials outside the workspace, never ask for real keys in chat, and never print raw matched secret strings.

## Pass 1: Architectural Cartography

Map the repository directly with built-in listing and search tools before analyzing individual bugs:

- **Detected stacks**: Python, Nuitka, PyInstaller, Electron, Tauri, FastAPI, Vite, Rust, Go, .NET, or Docker.
- **Trust-boundary zones**:
  - Auth & crypto (authentication, authorization, signing, keystore, policy, license checks).
  - API & IPC (route handlers, loopback servers, WebView/renderer bridges, preload scripts).
  - Packaging & build (bundler configs, Cargo/Python packaging manifests, installer scripts, Dockerfiles).
  - CI & supply chain (workflow files, dependency manifests, lockfiles).
  - Client UI (frontend bundles, renderer code, static assets).
- **Entry points**: every discovered HTTP route, IPC channel, and CLI entry point.
- **Posture gaps**: CI security gate presence, OS code signing, manifest signing, and committed lockfiles.

## Pass 2: First-Principles Invariant Verification

Open the mapped files in each zone and test six concrete architectural invariants by tracing real execution paths end to end:

1. **Secret Custody Invariant**
   - Trace every API credential, signing key, passphrase, salt, and enrollment key referenced by code.
   - If a client binary decrypts an embedded blob at runtime (XOR, PBKDF2, Fernet, or AES with static material), classify it as a **Layer 0 trust-boundary defect**: obfuscation raises analysis cost, never secrecy.
2. **Authority Invariant**
   - Trace how roles, privileged modes, license tiers, and blocklists are decided.
   - Flag any authorization decision enforced solely against client-held hashes, unsigned local JSON files, or client-modifiable state.
3. **Fail-Closed Invariant**
   - Inspect every exception and fallback branch in authentication, TLS, OS keystore, and signature verification.
   - Flag plaintext storage fallbacks, disabled TLS certificate verification (without explicit certificate-fingerprint pinning), and unsigned manifest exemptions.
4. **Build-to-Artifact Parity Invariant**
   - Trace build specs, bundler configs, and release scripts from source to release output.
   - Confirm whether claimed protections actually run in the default release path (native AOT compilation vs wrapper bytecode, sourcemaps disabled, debug symbols stripped, signed executables and manifests).
5. **Input-to-Sink Invariant**
   - Trace untrusted input from mapped HTTP, IPC, and CLI routes into SQL queries, shell-interpreted subprocess calls, dynamic code evaluation, unsafe binary or YAML deserialization, archive extraction paths (Zip Slip), and WebView/renderer bridges.
6. **Least-Exposure Invariant**
   - Verify production builds disable API schema/docs endpoints, debug flags, and DevTools; bind loopback servers to `127.0.0.1`; never pass session identifiers in URL query parameters; lock off environment-variable authentication or debug overrides in production/frozen builds; and never return raw stack traces to clients.

Consult [Threat Model Catalog](references/threat-model-catalog.md) to classify root causes cleanly.

## Pass 3: Multi-Perspective Cross-Check

For medium or large repositories, when your host supports isolated read-only subagents, dispatch parallel reviewers so each zone gets fresh-context scrutiny without confirmation bias:

- `trust-boundary-reviewer` -> auth & crypto zone
- `packaging-supply-chain-reviewer` -> packaging/build and CI/supply-chain zones
- `runtime-ipc-reviewer` -> API/IPC and client UI zones

Deduplicate findings, verify every cited `file:line` directly against source, and discard speculative claims lacking code evidence.

## Output Contract

Deliver the audit strictly in this order:

1. **Verified Controls**: Defenses already proven in code (cite exact files).
2. **Findings Table**: Ordered `CRITICAL` -> `HIGH` -> `MEDIUM` -> `LOW` with Rule/Category, clickable `file:line`, CWE, and concrete impact. Never print raw secret values.
3. **Root-Cause Analysis & Remediations**: Exact code or architectural changes per finding, separating true trust-boundary fixes (Layer 0) from cost-raising build hardening (Layers 1–3).
4. **Next Action**: Offer `hardenship-threat-model` for full STRIDE analysis, `hardenship-plan` for a sequenced 5-layer roadmap, or `hardenship-dist-gate` to inspect an existing build folder.

## Red Flags to Never Rationalize Away

| Rationalization | Reality |
| --- | --- |
| "Automated pattern checks returned zero hits, so the codebase is safe." | Pattern checks cannot see broken auth logic, unsigned policy caches, or skipped build flags. Pass 2 manual tracing is mandatory. |
| "The secret is XOR or PBKDF2 encrypted inside a compiled binary." | Any key material decrypted inside an untrusted client exists in memory on the user's host. Classify as a Layer 0 trust-boundary defect. |
| "Runtime anti-debugger checks protect the binary." | Runtime checks never execute during offline inspection of files on disk. Treat them as Layer 3 telemetry/deterrence, never a secret boundary. |
| "It is an internal tool, so OpenAPI docs, query tokens, or plaintext fallbacks do not matter." | Internal packages are copied across hosts and shared; hardening config flags takes minutes and eliminates entire classes of exposure. |
