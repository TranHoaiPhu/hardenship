---
name: hardenship-plan
description: >-
  Use when designing a layered software protection strategy, anti-reverse-engineering
  hardening architecture, build pipeline upgrade, or multi-stage remediation roadmap
  for a codebase.
---

# HardenShip 5-Layer Hardening Planner

## Overview

Design software protection in five explicit layers ordered from strongest security boundary to release automation. Never sell obfuscation as secrecy; anchor every control to an objective verification check that CI can enforce.

## Core Architectural Principle

> **Obfuscation raises analysis cost. Only an authoritative trust boundary keeps a secret.**

Every hardening plan must classify each protected asset into one of two buckets before selecting tools:
- **Must remain secret** (API keys, signing keys, entitlement decisions, proprietary model weights/prompts): move behind an authenticated server API.
- **Must run locally on the user's machine** (offline algorithms, desktop UI, local hardware/tool adapters): harden via native AOT compilation, symbol stripping, cryptographic integrity verification, and strict release gates.

## Step 1: Generate Stack-Aware Baseline Plan

Run the planner against the repository (and release directory if available):

```bash
npx hardenship plan . --dist ./dist --format markdown
```

Review the detected stacks and cross-reference [Stack Hardening Matrix](references/stack-hardening-matrix.md) and [Signing and Integrity Reference](references/signing-and-integrity.md).

## Step 2: Build the 5-Layer Plan

Author the plan with concrete file targets, compiler/packager flags, and acceptance tests across all five layers:

| Layer | Objective | Required Verification |
| --- | --- | --- |
| **Layer 0: Trust Boundaries** | Eliminate static client secrets, local privilege hashes, and client-trusted entitlement checks. | Zero client-side credential blobs; server issues scoped short-lived grants. |
| **Layer 1: Native Compilation & Bundle Hygiene** | Compile proprietary code natively (Nuitka, Cython, NativeAOT, Rust/Go stripped LTO) and disable sourcemaps/debug artifacts. | `product_bytecode == 0`, zero `.map`/`.pdb`/raw source files in `dist/`. |
| **Layer 2: Cryptographic Signing & Integrity** | Sign executables, shared libraries, installers, checksum manifests, and policy payloads; verify fail-closed. | Valid OS signature (Authenticode/codesign) + verified Ed25519/Sigstore manifest. |
| **Layer 3: Runtime & Local IPC Hardening** | Lock loopback APIs (`127.0.0.1`), disable production OpenAPI/DevTools, remove URL query tokens, harden WebView/Electron. | Automated smoke test confirms `/docs` 404, query token rejected, DevTools env stripped. |
| **Layer 4: Automated Release Gates** | Block merges and releases automatically when any prior layer regresses. | CI workflow runs `hardenship scan`, `hardenship dist`, and uploads SARIF. |

## Step 3: Sequence Delivery into Non-Breaking Milestones

Order implementation into safe, independently verifiable steps:
1. **Quick wins (same day)**: Disable production OpenAPI/sourcemaps, strip `console`/`debugger`, remove URL query tokens, remove plaintext fallbacks, add CI `hardenship` gate.
2. **Build & signing upgrades**: Switch wrapper packagers to full AOT standalone compilation, add LTO/strip flags, sign binaries and manifests unconditionally.
3. **Trust-boundary migration**: Move embedded upstream credentials and privileged admin checks behind the authenticated backend service.

Every milestone must end with a runnable verification command and an explicit pass criterion.
