# Signing and Artifact Integrity Reference

## Why Checksums Alone Are Insufficient

A `files.sha256` or `SHA256SUMS` file proves integrity against accidental corruption, not active tampering: anyone who can modify the download mirror, shared drive, or install folder can rewrite both a binary and its SHA-256 manifest.

True tamper resistance requires **asymmetric signing** where the private key never leaves the build authority (HSM, KMS, or OS-sealed developer keystore) and the public key is pinned inside the verifier.

## Two Complementary Signing Layers

### 1. OS-Level Executable & Installer Signing

Verifies executable identity **before** application code executes:

- **Windows (Authenticode)**:
  ```powershell
  signtool sign /sha1 <CERT_THUMBPRINT> /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 app.exe
  signtool verify /pa app.exe
  ```
  Sign the main `.exe`, compiled product `.pyd`/`.dll` extensions, and the installer (`.msi`/NSIS `.exe`).
- **macOS (Developer ID + Notarization)**:
  ```bash
  codesign --deep --force --options runtime --timestamp --sign "Developer ID Application: ..." MyApp.app
  xcrun notarytool submit MyApp.zip --wait
  ```
- **Linux / Containers / Archives (Sigstore Cosign)**:
  ```bash
  cosign sign-blob --bundle release.bundle dist/app.tar.gz
  cosign verify-blob --bundle release.bundle --certificate-identity ... dist/app.tar.gz
  ```

### 2. Application-Level Ed25519 Manifest & Policy Sealing

Covers update feeds (`latest.json`), asset bundles, and cached server policies:

1. **Canonical serialization**: serialize JSON with sorted keys and compact separators before signing.
2. **Detached manifest signature**: sign the raw bytes of `files.sha256` -> `files.sha256.sig` with Ed25519.
3. **Pinned public key**: embed only the 32-byte public key inside the compiled verifier.
4. **Fail-closed enforcement**: once the public key is pinned, reject missing or invalid signatures across **all** update sources (do not keep unsigned exemptions for "trusted" shares or mirrors).
5. **Monotonic anti-rollback**: include an integer `revision` or semantic version floor inside signed policy/update manifests so stale signed payloads cannot downgrade protections.

## Key Storage Hygiene

- Never commit private signing keys (`.pem`, `.pfx`, `.p12`, `.jks`) into git or package them into release outputs.
- On CI, prefer keyless OIDC signing (Sigstore) or cloud KMS-backed signing (AWS KMS, GCP Cloud KMS, Azure Trusted Signing).
- On developer workstations, seal private keys using OS hardware/account protection (Windows DPAPI or macOS Keychain), never plaintext PEM files.
