---
name: hardenship-dist-gate
description: >-
  Use when inspecting a build output, dist directory, installer payload, or release
  archive for leaked sourcemaps, bytecode, debug symbols, credentials, or missing
  integrity signatures before shipping.
---

# HardenShip Release-Artifact Hygiene Gate

## Overview

Packaging regressions happen silently: a build script drops a compile flag, a bundler emits `.js.map` files, a backup file slips into staging, or a secret appears in UTF-16-LE config data. Always verify the **built distribution folder itself**, never just the build script that was supposed to produce it.

## Step 1: Audit the Built Output Directory

Run the release-surface gate directly against the built output folder:

```bash
npx hardenship dist ./dist --fail-on high
```

For Python applications compiled with Nuitka or Cython, pass every proprietary package name so the gate asserts zero uncompiled `.py`/`.pyc`/`.pyo` product files remain:

```bash
npx hardenship dist ./dist/MyApp --product-package myapp --product-package core --fail-on high
```

## Step 2: Inspect Every Release Surface Check

Verify each of the following conditions against the actual files in `dist/`:

1. **Zero Source, Stub & Symbol Leaks**
   - No `.js.map` / `.css.map` sourcemaps (`DIST-001`).
   - No `.pdb`, `.dSYM`, `.dwarf`, or `.dbg` debug symbol files (`DIST-002`).
   - No raw `.ts`, `.cs`, `.go`, `.rs`, `.java`, or `.cpp` files (`DIST-004`).
   - No product `.py`/`.pyc`/`.pyo` files or `.pyi` stubs when native AOT compilation is expected (`DIST-007`, `DIST-011`).
   - No extractable PyInstaller CArchive carrying product modules or oversized unstripped entry scripts (`DIST-013`).
2. **Native PE Mitigations & Binary Hygiene**
   - Confirm shipped `.exe` and compiled `.pyd` binaries enable `ASLR`, `DEP`, `HIGH_ENTROPY_VA`, and `CFG` (`/guard:cf`), carry zero CodeView `RSDS` PDB paths (`DIST-010`), and embed zero build-machine user profile paths (`DIST-012`).
3. **Zero Environment, Backup, Blueprint, or History Leaks**
   - No `.env`, `.key`, `.p12`, `.pfx`, `.bak*`, `.log`, `.sqlite`/`.db`, or `.git/` directories (`DIST-003`, `DIST-005`, `DIST-006`).
   - No shipped build-protection checklists (`protection.json`, `DIST-015`) or build-machine absolute user paths inside `install.json` or generated metadata.
4. **Dual-Encoding Secret Hygiene**
   - Confirm chunked UTF-8 and UTF-16-LE scans complete across every text, JSON, JS, HTML, and config file (including client `enrollment_key` fields) with zero hits and zero silently skipped oversized files.
   - Never print matched secret text into CI logs or reports.
5. **Cryptographic Integrity & Code Signing**
   - Confirm a SHA-256 manifest (`files.sha256` / `SHA256SUMS`) and detached signature (`.sig` / `.asc` / `.minisig`) are present (`DIST-008`, `DIST-009`).
   - Verify OS Authenticode/codesign signatures on shipped root executables (`DIST-014`, `signtool verify /pa`, `codesign --verify --deep --strict`, `cosign verify-blob`).

## Step 3: Wire Blocking CI Enforcement

Add a release gate job that runs after build staging and before publishing:

```yaml
- name: Source security scan (SARIF)
  run: npx hardenship scan . --format sarif -o hardenship.sarif --fail-on high

- name: Release artifact gate
  run: npx hardenship dist ./dist --fail-on high
```

If any check fails, stop the release, fix the staging/build rule at its root cause, rebuild from a clean tree, and re-run the gate until it exits `0`.
