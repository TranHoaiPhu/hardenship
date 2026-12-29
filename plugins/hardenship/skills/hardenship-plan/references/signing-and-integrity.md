# Signing and Artifact Integrity Reference

## Why Checksums Alone Are Insufficient

A SHA-256 checksum manifest detects accidental corruption, not active tampering: anyone who can modify a download mirror, shared drive, or install folder can rewrite both a binary and its unsigned checksum list.

True tamper resistance requires **asymmetric signing** where the private key never leaves the build authority (HSM, KMS, or OS-sealed keystore) and only the public key is pinned inside the verifier.

## Two Complementary Signing Layers

### 1. OS-Level Executable & Installer Signing

Verifies executable identity **before** application code executes:

- **Windows (Authenticode)**: Sign the main executable, compiled native extensions, shared libraries, and installer with an organizational or EV Authenticode certificate using SHA-256 digest and an RFC 3161 timestamp server so signatures remain valid after certificate expiry. Verify trust offline before publishing.
- **macOS (Developer ID + Notarization)**: Sign application bundles with Developer ID, Hardened Runtime, and timestamping, then submit for Apple notarization and staple the ticket.
- **Linux, Containers & Archives (Sigstore)**: Use keyless OIDC signing or KMS-backed signing to attach verifiable signature bundles to container digests and release tarballs.

### 2. Application-Level Ed25519 Manifest & Policy Sealing

Covers update feeds, asset bundles, and cached server policies:

1. **Canonical serialization**: serialize JSON with sorted keys and compact separators before signing.
2. **Detached manifest signature**: sign the raw bytes of the release SHA-256 manifest with Ed25519 into a detached signature file.
3. **Pinned public key**: embed only the 32-byte public verification key inside the compiled verifier.
4. **Fail-closed enforcement**: once the public key is pinned, reject missing or invalid signatures across **all** update sources without unsigned exemptions.
5. **Monotonic anti-rollback**: include an integer revision or semantic version floor inside signed policy and update manifests so stale signed payloads cannot downgrade protections.

## Key Storage Hygiene

- Never commit private signing keys into version control or bundle them into release outputs.
- In CI, prefer keyless OIDC signing or cloud KMS-backed signing over long-lived static signing files.
- On developer workstations, seal private keys inside hardware-backed or OS-protected keystores (Windows DPAPI, macOS Keychain, or Linux Secret Service), never plaintext files.
