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

Classify every protected asset into one of two buckets before selecting controls:
- **Must remain secret** (upstream API credentials, signing keys, entitlement decisions, proprietary server weights or prompts): move behind an authenticated server API.
- **Must run locally on the user's machine** (offline algorithms, desktop UI, local hardware/tool adapters): harden via native AOT compilation, symbol stripping, cryptographic integrity verification, and strict release gates.

## Step 1: Inventory Stacks & Current Gaps

Inspect repository manifests, build specs, packaging scripts, CI workflows, and any staged release folder. Cross-reference [Stack Hardening Matrix](references/stack-hardening-matrix.md) and [Signing and Integrity Reference](references/signing-and-integrity.md) for stack-specific controls.

## Step 2: Build the 5-Layer Plan

Author the plan with concrete file targets, compiler/packager flags, and acceptance criteria across all five layers:

| Layer | Objective | Required Verification |
| --- | --- | --- |
| **Layer 0: Trust Boundaries** | Eliminate static client secrets, local privilege hashes, and client-trusted entitlement checks. | Zero client-side credential blobs; server issues scoped short-lived grants. |
| **Layer 1: Native Compilation & Bundle Hygiene** | Compile proprietary code natively (Nuitka, Cython, NativeAOT, Rust/Go stripped LTO) and disable sourcemaps and debug artifacts. | Zero product bytecode, sourcemaps, debug symbols, or raw helper source files in release output. |
| **Layer 2: Cryptographic Signing & Integrity** | Sign executables, shared libraries, installers, checksum manifests, and policy payloads; verify fail-closed. | Valid OS signature plus verified Ed25519 or Sigstore manifest signature. |
| **Layer 3: Runtime & Local IPC Hardening** | Lock loopback APIs (`127.0.0.1`), disable production API docs and DevTools, remove URL query tokens, and harden WebView/Electron. | Smoke tests confirm docs routes return 404, query tokens are rejected, and DevTools flags are stripped. |
| **Layer 4: Automated Release Gates** | Block merges and releases automatically when any prior layer regresses. | CI workflow runs blocking source and release-artifact checks with SARIF output. |

## Step 3: Sequence Delivery into Non-Breaking Milestones

Order implementation into safe, independently verifiable steps:
1. **Quick wins (same day)**: Disable production API docs and sourcemaps, strip `console` and `debugger`, remove URL query tokens, remove plaintext fallbacks, and add blocking CI gates.
2. **Build and signing upgrades**: Switch wrapper packagers to full AOT standalone compilation, enable LTO and symbol stripping, and sign binaries and manifests unconditionally.
3. **Trust-boundary migration**: Move embedded upstream credentials and privileged authorization checks behind the authenticated backend service.

Every milestone must end with a concrete verification step and an explicit pass criterion.
