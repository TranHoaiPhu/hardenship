---
name: hardenship-trust-boundary
description: >-
  Use when refactoring embedded API keys, client-side encrypted credential blobs,
  local password hashes, offline privilege checks, or sensitive business logic out
  of distributed client software into a secure trust boundary.
---

# HardenShip Trust-Boundary Refactoring

## Overview

Any credential, authorization decision, or sensitive policy that executes entirely inside a user-controlled client can be extracted or altered without modifying the server. Use this workflow to replace client-side "obfuscated secrets" with real trust boundaries while preserving reliable UX and offline ergonomics.

## Step 1: Inventory Every Client-Held Secret & Authority Check

Search the client codebase for:
- Embedded tokens, XOR/PBKDF2/Fernet "sealed" files, or static passphrases (`TB-001`, `SEC-001`..`SEC-003`).
- Hardcoded password hashes or role allowlists evaluated locally (`TB-002`).
- Unsigned cached policy JSON files or plaintext keystore fallbacks (`TB-003`, `TB-004`).
- Session tokens serialized into URL query parameters (`TB-005`).
- Unguarded dev/auth-mode environment overrides (`*_AUTH_MODE=local`, `*_SKIP_AUTH`, `*_DEV_NTIDS`, `*_DISABLE_INTEGRITY`) reachable in frozen/production builds (`TB-011`).

Classify each item by required capability:

| Asset Type | Wrong Pattern | Target Trust-Boundary Pattern |
| --- | --- | --- |
| Third-party API token (LLM, CI, Git, Storage) | Encrypted/XOR blob inside client binary | Authenticated backend proxy endpoint or short-lived, narrow-scope token broker. |
| Admin / Developer role unlock | Local PBKDF2 hash in client source | Identity provider + backend-signed short-lived JWT/grant verified against pinned public key. |
| Cached team / blocklist policy | Unsigned JSON + plaintext fallback | Ed25519-signed policy bundle with monotonic revision number and expiry; fail closed on invalid signature. |
| Local desktop WebView session auth | `?token=` or `?k=` query string | `HttpOnly; SameSite=Strict` cookie or isolated native-bridge header injected per launch. |

## Step 2: Design the Migration Without Breaking Offline Flows

When the application must support intermittent offline operation:
1. **Short-lived signed grants**: Issue an Ed25519-signed grant containing `{sub, role, scope, exp, rev}` when online. The client verifies the signature offline with its pinned public key — no private secret ships in the client.
2. **Scoped credential delegation**: If an external system requires a token directly from the client, mint a per-user, time-limited, least-privilege token from the backend rather than embedding a shared static token.
3. **Fail-closed local storage**: Protect cached user tokens with OS keystores (Windows DPAPI, macOS Keychain, Linux Secret Service). Refuse plaintext fallbacks in production builds.

## Step 3: Verify Zero Residual Leakage

After refactoring:
1. Rotate every credential that previously shipped in any build (treating old builds as permanently exposed).
2. Remove obsolete key-unmasking helpers and sealed files from the repository and packaging specs.
3. Run `npx hardenship scan . --fail-on high` and `npx hardenship dist ./dist --fail-on high` to confirm clean verification.
