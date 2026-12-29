---
name: hardenship-verify
description: >-
  Use when verifying that implemented security fixes, build hardening changes,
  secret removals, or release-gate controls actually work before claiming a
  hardening task is complete.
---

# HardenShip Verification Before Completion

## Overview

Never declare a security fix or hardening layer complete based on reading modified source files alone. Every defensive claim requires fresh verification evidence proving the vulnerability is closed, the build still passes, and no new exposure slipped into release output.

## Step 1: Re-Audit Modified Source & Staged Release Output

Re-check every edited source file and, when the project builds a release artifact, rebuild cleanly from source and inspect the staged output directory using the `hardenship-dist-gate` checklist:

- Confirm zero uncompiled product bytecode or type stubs remain for AOT-compiled Python apps.
- Confirm zero sourcemaps, debug symbol files, backup files, raw helper source files, or version-control directories landed in output.
- Confirm zero raw credential literals or shared enrollment keys remain in source or output.

## Step 2: Execute Targeted Negative & Regression Proofs

Verify each changed control directly using the repository's own test and build tooling:

- **Disabled introspection**: assert production/frozen app returns `404` on interactive API docs and schema routes.
- **Token transport**: assert API rejects session identifiers supplied in URL query parameters and accepts only the intended header or `HttpOnly` cookie.
- **Fail-closed crypto & signatures**: run a unit test supplying a tampered or unsigned manifest/policy and assert refusal.
- **Production environment-override & host-import locks**: confirm development override environment variables have no effect in frozen/production builds, and external interpreters cannot directly import compiled private extension packages.
- **Packaged desktop GUI, child-worker & updater smoke gate**: for desktop apps (WebView2, Electron, Tauri), never stop at a headless HTTP health check. Launch the real built executable, confirm a visible native window stays alive with zero startup crash logs (catching CLR/managed-runtime init failures), verify same-user child-worker handle duplication succeeds (catching process DACL masks that break worker spawning), confirm periodic integrity checks are throttled (>= 15 minutes), and verify the updater stops and upgrades a live instance cleanly.
- **Secret redaction**: test with a synthetic non-real high-entropy placeholder inside a temporary fixture and confirm any reporting output redacts it completely.
- **Full test suite**: run the project's own unit, build, and smoke test suites to confirm hardening broke zero legitimate behavior.

## Step 3: Report Measured Before/After Evidence

Present verification strictly as measured facts:
1. **Finding & Exposure Delta**: Before vs after counts by severity across source and staged output.
2. **Checks Executed & Outcomes**: Exact check, exit code, and pass/fail counts.
3. **Unverified Items**: Explicitly mark anything not executed in this environment (`NOT VERIFIED` plus exact reason, such as missing hardware signing certificate).
4. **Residual Risk**: Clearly state what remains out of scope (for example, local memory inspection of client-side runtime logic).
