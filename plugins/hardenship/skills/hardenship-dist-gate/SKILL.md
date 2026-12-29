---
name: hardenship-dist-gate
description: >-
  Use when inspecting a build output, dist directory, setup-package payload, or release
  archive for leaked sourcemaps, bytecode, debug symbols, secrets, or missing
  integrity signatures before shipping.
---

# HardenShip Release-Artifact Hygiene Gate

## Overview

Packaging regressions happen silently: a build script drops a compile flag, a bundler emits sourcemaps, a backup file slips into staging, or a secret appears in UTF-16-LE config data. Always inspect the **built distribution folder itself**, never just the build script that was supposed to produce it.

Never print raw matched secret values into reports or CI logs, and never read secrets outside the target release folder.

## Step 1: Inventory the Built Output Directory

List every file in the staged distribution directory (including hidden directories and nested archives) and group counts by file extension. Check whether any release output file exceeds normal text-scanning thresholds.

For Python applications compiled ahead of time (Nuitka or Cython), list every proprietary package name so you can confirm zero uncompiled Python source, bytecode, or type-stub files remain in the staged folder.

## Step 2: Inspect Every Release Surface Check

Verify each condition directly against the files in the staged output directory:

1. **Zero Source, Stub & Symbol Leaks**
   - No JavaScript or CSS sourcemaps (any `*.map` file emitted by the bundler).
   - No debug symbol files (`*.pdb`, `*.dwp`, `*.dwarf`, `*.dbg`, or macOS `*.dSYM/` bundles).
   - No raw auxiliary source files (`.ts`, `.tsx`, `.cs`, `.go`, `.rs`, `.java`, `.kt`, `.cpp`, `.cc`, `.c`; TypeScript declaration files excluded).
   - No product `.py`, `.pyc`, `.pyo`, or `.pyi` stub files when native AOT compilation is expected.
   - No extractable freezer CArchive carrying declared product modules or large unstripped entry scripts (>4 KiB).
2. **Native Binary Mitigations & Hygiene**
   - Confirm shipped Windows executables and compiled extensions enable ASLR, DEP/NX, High-Entropy VA (64-bit), and Control Flow Guard (CFG), carry zero CodeView PDB paths, and embed zero build-machine user profile paths.
3. **Zero Config, Backup, Blueprint, or History Leaks**
   - No environment configuration files, private signing key files, backup files, temporary files, live runtime logs, local SQLite databases, or version-control metadata directories.
   - No shipped build-protection checklists or hardening reports, and no build-machine absolute user paths inside generated metadata.
4. **Dual-Encoding Secret Hygiene**
   - Check text, JSON, JS, HTML, config, and sourcemap files across both UTF-8 and UTF-16-LE (including odd byte offsets) using chunked scanning so oversized files are not silently skipped.
   - Check for shared client-shipped enrollment or bootstrap keys.
   - Report file path, encoding, and category only — never emit raw matched secret text.
5. **Cryptographic Integrity & Code Signing**
   - Confirm a deterministic SHA-256 integrity manifest and a root-level detached signature are present.
   - Confirm OS code signatures exist on shipped executables, setup packages, and compiled native extensions (Authenticode with RFC 3161 timestamp on Windows, Developer ID notarization on macOS, or Sigstore bundles on Linux).

## Step 3: Output Verdict & CI Gate Plan

Return a concise **PASS / FAIL** verdict table ordered by severity with exact staged file paths and root-cause fixes in the build/staging scripts. Recommend blocking CI release gates that fail on high/critical findings, export SARIF 2.1.0 for code scanning, and force a clean rebuild before shipping.
