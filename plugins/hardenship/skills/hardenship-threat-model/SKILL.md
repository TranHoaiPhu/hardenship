---
name: hardenship-threat-model
description: >-
  Use when conducting a structured STRIDE threat model, mapping trust boundaries
  and crown-jewel assets, evaluating software exposure before major architecture
  changes, or justifying defensive hardening priorities.
---

# HardenShip STRIDE & Trust-Boundary Threat Modeling

## Overview

Build a concrete, codebase-grounded threat model before choosing encryption, compilation, signing, or runtime defenses. Good security engineering starts by naming what must stay secret, where trust boundaries sit, and which assumptions fail first.

## Step 1: Map Real Repository Evidence

Inspect files directly across the four core zones (auth & crypto, API & IPC, packaging & build, and client UI) plus any staged release directory before finalizing any threat entry. Identify every HTTP route, IPC handler, CI workflow, lockfile, and signing step.

## Step 2: Classify Crown-Jewel Assets & Trust Boundaries

Produce two concrete tables grounded in the codebase:

1. **Asset Custody Table**:
   - Columns: `Asset` | `Current Location (file)` | `Must Stay Secret?` | `Trusted Authority` | `Current Exposure`.
   - Separate assets that **require true secrecy** (API credentials, signing keys, privileged grants, proprietary server models or prompts) from assets that **must run locally** (desktop UI, offline utilities, local hardware adapters).
2. **Trust-Boundary Map**:
   - Draw a concise Mermaid `flowchart LR` showing trust zones (Untrusted Client Host, Local WebView/Renderer, Loopback API/IPC, Local OS Keystore, Build/CI Authority, Authoritative Backend Server) and every credential or artifact crossing a boundary.

## Step 3: Reason Through STRIDE Against Real Code Paths

For each STRIDE category (`Spoofing`, `Tampering`, `Repudiation`, `Information Disclosure`, `Denial of Service`, `Elevation of Privilege`), answer from verified code rather than generic checklists:
- **Concrete scenario** tied to real files, routes, or packaging artifacts.
- **Broken assumption** (for example: trusting an unsigned local JSON policy, or assuming a wrapper archive hides source code).
- **Primary defensive control** mapped to HardenShip Layers 0–4.
- **Residual risk** honestly stated after mitigation.

## Step 4: Output Testable Security Requirements

End every threat model with a numbered list of falsifiable, CI-verifiable security requirements (for example: *"Production builds return 404 on interactive API documentation routes"*, *"Release gate asserts zero product bytecode, sourcemaps, or debug symbol files"*, *"Update client refuses unsigned manifests across every source"*).
