---
name: hardenship-audit
description: >-
  Use when auditing a repository for security vulnerabilities, exposed secrets,
  client-side trust-boundary flaws, insecure packaging configs, or reverse-engineering
  exposure before shipping software.
---

# HardenShip Source Security & Exposure Audit

## Overview

Run deterministic static analysis first, then trace trust boundaries manually across the codebase so every reported finding is grounded in real files and line numbers. Never rely on static regex output alone and never claim a build is clean without inspecting both configuration and packaging boundaries.

## Step 1: Run Deterministic Static Baseline

Run the bundled CLI scanner against the repository root:

```bash
npx hardenship scan . --format json
```

If auditing inside the plugin checkout itself, invoke it through Node directly:

```bash
node bin/hardenship.js scan . --format json
```

Capture:
- Detected stacks (`python`, `pyinstaller`, `nuitka`, `electron`, `tauri`, `vite`, `rust`, `go`, `dotnet`, `fastapi`, `webview`).
- Hardening score and severity counts.
- Every finding's rule ID, file path, and line number.

## Step 2: Trace the Four High-Impact Exposure Surfaces

Open each flagged file and inspect the surrounding module for architectural issues that regex rules cannot prove alone:

1. **Trust Boundaries (`TB-*`)**
   - Identify every secret, API token, signing key, or license check touched by client code.
   - Flag any routine that decrypts an embedded blob inside an untrusted client binary (XOR, Fernet/PBKDF2, AES with static key material). State clearly that client-side obfuscation raises cost but never creates secrecy.
   - Check whether admin/dev roles or feature flags are decided locally or issued by an authoritative server.
2. **Packaging & Build Pipeline (`PKG-*`)**
   - Inspect bundler and packager configs (`vite.config.*`, `webpack.config.*`, `*.spec`, `Cargo.toml`, `package.json`, `electron-builder`, `pyproject.toml`, `build*.py`).
   - Verify sourcemaps, debug symbols, raw scripts, and `.pyc` product bytecode are excluded from release artifacts.
3. **Local IPC & Runtime Surface (`RT-*`)**
   - Inspect local HTTP servers, WebView launchers, and Electron `BrowserWindow` options.
   - Check interface binding (`127.0.0.1` vs `0.0.0.0`), OpenAPI/Swagger routes in production, URL query token handling, DevTools switches, and archive extraction paths.
4. **Secret Hygiene (`SEC-*`)**
   - Confirm findings are real credentials rather than test placeholders. Never print matched secret values in reports or logs.

Consult [Threat Model Catalog](references/threat-model-catalog.md) when mapping architectural weaknesses to concrete defensive controls.

## Step 3: Deliver the Audit Report

Present findings ordered by severity (`CRITICAL` -> `HIGH` -> `MEDIUM` -> `LOW`) using this exact contract:

1. **Verified Controls**: List protections already proven in code (for example: AOT native compilation, Ed25519 manifest signing, disabled sourcemaps).
2. **Findings Table**: Rule ID, severity, clickable `file:line`, CWE, and concrete impact.
3. **Prioritized Remediations**: Exact file changes or architectural moves per finding. Separate true trust-boundary fixes from cost-raising build hardening.
4. **Next Step**: Offer to generate a full layered roadmap via `hardenship-plan` or audit build output via `hardenship-dist-gate`.

## Red Flags to Never Rationalize Away

| Rationalization | Reality |
| --- | --- |
| "The secret is encrypted with PBKDF2/Fernet inside a compiled binary." | If the client decrypts it at runtime, the key material and plaintext live on the untrusted host. Flag as a trust-boundary flaw. |
| "This tool is internal-only so OpenAPI docs and sourcemaps are fine." | Internal tools leak and get copied across hosts; disabling production introspection and sourcemaps costs one line of config. |
| "We have anti-debugger checks at runtime." | Runtime checks never execute during offline static inspection of files on disk. Treat them as Layer 3 deterrence, never a secret boundary. |
| "The scanner returned 0 findings, so the repo is secure." | Static rules catch known shapes; manual trust-boundary review of auth, packaging, and update verification is mandatory. |
