---
name: hardenship-verify
description: >-
  Use when verifying that implemented security fixes, build hardening changes,
  secret removals, or release-gate controls actually work before claiming a
  hardening task is complete.
---

# HardenShip Verification Before Completion

## Overview

Never declare a security fix or hardening layer complete based on reading modified source files alone. Every defensive claim requires fresh command output proving the vulnerability is closed, the build still passes, and no new exposure slipped into `dist/`.

## Step 1: Re-Run Deterministic Source & Release Gates

Execute fresh verification commands after the final edit:

```bash
npx hardenship scan . --fail-on high
```

If the project produces a built release directory, rebuild cleanly and run the release gate:

```bash
npx hardenship dist ./dist --fail-on high
```

For Python AOT builds, pass `--product-package <name>` for every proprietary package to confirm zero uncompiled `.py`/`.pyc` files remain.

## Step 2: Execute Targeted Negative & Regression Proofs

Verify each changed control directly:
- **Disabled introspection**: assert production/frozen app returns `404` on `/docs`, `/api/docs`, and `/openapi.json`.
- **Token transport**: assert API rejects `?k=` / `?token=` query parameters and accepts only the intended header or `HttpOnly` cookie.
- **Fail-closed crypto & signatures**: run a unit test supplying a tampered or unsigned manifest/policy and assert refusal (non-empty error / exception / HTTP 403).
- **Frozen auth-mode & host-import locks**: confirm setting dev override env vars (`*_AUTH_MODE=local`, `*_SKIP_AUTH`) has no effect in frozen builds, and an external `python -I` process cannot directly import compiled `.pyd` packages.
- **Packaged desktop GUI, child-worker & updater smoke gate**: for desktop apps (WebView2/`pywebview`, Electron, Tauri), never stop verification at headless HTTP `GET / -> 200`. Launch the real built executable, wait for a visible native GUI window (`HWND`), confirm it stays alive with zero startup crash logs (catching CLR/`pythonnet`/`Python.Runtime.dll` init failures), verify same-user `OpenProcess(SYNCHRONIZE | PROCESS_DUP_HANDLE)` succeeds on the live GUI PID (catching process DACL masks that break `multiprocessing.spawn` / `ProcessPoolExecutor` with `WinError 5`), confirm background integrity checks do not continuously re-hash the install tree every minute, and verify the installer/updater can cleanly stop and upgrade a live GUI instance.
- **Secret redaction**: run a negative test injecting a synthetic high-entropy test token into a temporary fixture and confirm the scanner exits `1` without printing the token text.
- **Full test suite**: run the project's own unit/build/smoke test suite to confirm hardening broke zero legitimate behavior.

## Step 3: Report Measured Before/After Evidence

Present verification strictly as measured facts:
1. **Score & Finding Delta**: Before vs after `hardenship scan` and `hardenship dist` scores and severity counts.
2. **Commands Run & Exact Outcomes**: Command, exit code, pass/fail counts.
3. **Unverified Items**: Explicitly mark anything not executed in this environment (`NOT VERIFIED` + exact reason, such as missing HSM/Authenticode certificate).
4. **Residual Risk**: Clearly state what remains out of scope (for example, local memory inspection of client-side runtime logic).
