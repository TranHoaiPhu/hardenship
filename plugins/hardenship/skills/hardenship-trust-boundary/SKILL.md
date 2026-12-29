---
name: hardenship-trust-boundary
description: >-
  Use when refactoring embedded API keys, client-side encrypted credential blobs,
  local password hashes, offline privilege checks, or sensitive business logic out
  of distributed client software into a secure trust boundary.
---

# HardenShip Trust-Boundary Refactoring

## Overview

Any credential, authorization decision, or sensitive policy that executes entirely inside a user-controlled client can be extracted or altered without modifying the server. Use this workflow to replace client-side obfuscation with real trust boundaries while preserving reliable UX and offline ergonomics.

Never request real secret values in chat, never read personal machine credentials, and never echo raw matched secret strings.

## Step 1: Inventory Every Client-Held Secret & Authority Check

Search the client codebase for:
- Embedded credentials, XOR/PBKDF2/Fernet sealed files, static passphrases, or shared enrollment/bootstrap keys.
- Hardcoded password hashes or role allowlists evaluated locally on the client.
- Unsigned cached policy JSON files or plaintext OS-keystore fallbacks.
- Session identifiers serialized into URL query parameters.
- Environment-variable authentication, role, or integrity-check overrides reachable in production or frozen builds.

Classify each item by required capability:

| Asset Type | Wrong Pattern | Target Trust-Boundary Pattern |
| --- | --- | --- |
| Third-party API credential | Encrypted or XOR blob inside client binary | Authenticated backend proxy endpoint or short-lived, narrow-scope token broker. |
| Privileged / developer role unlock | Local password hash in client source | Identity provider plus backend-signed short-lived grant verified against pinned public key. |
| Cached team or blocklist policy | Unsigned JSON or plaintext fallback | Ed25519-signed policy bundle with monotonic revision and expiry; fail closed on invalid signature. |
| Local desktop WebView session auth | Session identifier in URL query string | `HttpOnly; SameSite=Strict` cookie or isolated native-bridge header injected per launch. |

## Step 2: Design the Migration Without Breaking Offline Flows

When the application must support intermittent offline operation:
1. **Short-lived signed grants**: Issue an Ed25519-signed grant containing subject, role, scope, expiry, and revision when online. The client verifies the signature offline with its pinned public key — no private signing key ships in the client.
2. **Scoped credential delegation**: If an external system requires a credential directly from the client, mint a per-user, time-limited, least-privilege token from the backend instead of embedding a shared static credential.
3. **Fail-closed local storage**: Protect cached user credentials inside OS-protected keystores (Windows DPAPI, macOS Keychain, Linux Secret Service). Refuse plaintext fallbacks in production builds.

## Step 3: Verify Zero Residual Leakage

After refactoring:
1. Rotate every credential that previously shipped in any build (treating old builds as permanently exposed).
2. Remove obsolete key-unmasking helpers and sealed credential files from the repository and packaging specs.
3. Re-run source review, release-artifact checks, and the project's test suite to confirm clean verification with zero residual leaks.
