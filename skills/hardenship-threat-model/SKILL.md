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

## Step 1: Generate Grounded Baseline from Repository Evidence

Run the automated mapper and STRIDE generator against the repository (add `--dist <dir>` if a release build exists):

```bash
npx hardenship map . --format json
npx hardenship threat-model . --format markdown
```

Inspect the actual mapped files in `auth-and-crypto`, `api-and-ipc`, `packaging-and-build`, and `client-ui` before finalizing any threat entry.

## Step 2: Classify Crown-Jewel Assets & Trust Boundaries

Produce two concrete tables grounded in the codebase:

1. **Asset Custody Table**:
   - Columns: `Asset` | `Current Location (file)` | `Must Stay Secret?` | `Trusted Authority` | `Current Exposure`.
   - Separate assets that **require true secrecy** (API keys, signing keys, privileged grants, proprietary server models/prompts) from assets that **must run locally** (desktop UI, offline utilities, local hardware adapters).
2. **Trust-Boundary Map**:
   - Draw a concise Mermaid `flowchart LR` showing trust zones (Untrusted Client Host, Local WebView/Renderer, Loopback API/IPC, Local OS Keystore, Build/CI Authority, Authoritative Backend Server) and every credential or artifact crossing a boundary.

## Step 3: Reason Through STRIDE Against Real Code Paths

For each STRIDE category (`Spoofing`, `Tampering`, `Repudiation`, `Information Disclosure`, `Denial of Service`, `Elevation of Privilege`), answer from verified code rather than generic checklists:
- **Concrete scenario** tied to real files/routes/packaging artifacts.
- **Broken assumption** (for example: assuming a local JSON policy cannot be edited, or assuming a PyInstaller archive hides code).
- **Primary defensive control** mapped to HardenShip Layers 0–4.
- **Residual risk** honestly stated after mitigation.

## Step 4: Output Testable Security Requirements

End every threat model with a numbered list of falsifiable, CI-verifiable security requirements (for example: *"Frozen builds return 404 on `/api/docs` and `/api/openapi.json`"*, *"Release gate asserts `product_bytecode == 0` and 0 `.map`/`.pdb` files"*, *"Update client refuses unsigned `latest.json` across all sources"*).
