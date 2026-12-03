---
description: Audit a built release or dist directory for leaked sourcemaps, bytecode, debug symbols, secrets, and missing integrity signatures.
---

Use the `hardenship-dist-gate` skill to audit the distribution directory specified in `$ARGUMENTS` (or auto-detect `dist/`, `build/`, or `out/`). Verify every artifact hygiene check, dual-encoding secret scan, and signature/manifest requirement, then report a clear PASS/FAIL verdict with fixes.
