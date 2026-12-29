---
description: Run a defensive source-code security and trust-boundary exposure audit.
---

Use the `hardenship-audit` skill to audit this repository (or the path specified in `$ARGUMENTS`) using built-in file listing, search, and reading tools.

Verify trust boundaries, secret custody, runtime/IPC configuration, and packaging configs directly in source files, and return a prioritized report with clickable `file:line` references and concrete remediations. Never quote raw secret literals or read credentials outside the project workspace.
