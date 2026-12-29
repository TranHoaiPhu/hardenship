---
description: Audit a built release or distribution directory for leaked sourcemaps, bytecode, debug symbols, secrets, and missing integrity signatures.
---

Use the `hardenship-dist-gate` skill to review the distribution directory specified in `$ARGUMENTS` (or inspect `dist/`, `build/`, or `out/` when present).

Check every artifact hygiene requirement, UTF-8/UTF-16-LE secret exposure (with redaction), binary hardening metadata, and manifest/signature presence, then report a clear PASS/FAIL verdict with concrete fixes.
