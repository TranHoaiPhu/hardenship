# Defensive Threat Model Catalog

Use this taxonomy during `hardenship-audit` to classify real exposure surfaces objectively and select proportional defensive controls.

## 1. Static Artifact Extraction (Offline, Zero Execution)

**Attack surface**: Anyone holding a copy of the shipped folder, setup package, wheel, container image, or frontend bundle inspects files on disk without ever running the binary.

**Common root causes**:
- Uncompiled Python product modules or type stubs inside wrapper or archive bundles.
- Production JavaScript/CSS sourcemaps or native debug symbol files.
- Raw helper source files, backup files, runtime logs, local databases, or version-control metadata directories accidentally staged into release outputs.
- Static secrets stored in plaintext, UTF-16-LE config blobs, or XOR/PBKDF2-obfuscated wrappers.

**Primary defenses**: Layer 0 (remove client secrets), Layer 1 (native AOT compilation, symbol stripping, sourcemaps off), Layer 4 (automated release-artifact CI gate).

## 2. Local Process & IPC Inspection (Live Runtime)

**Attack surface**: A local user or third-party process inspects loopback HTTP traffic, WebView DevTools/CDP endpoints, environment flags, or process memory while the application runs.

**Common root causes**:
- Loopback API bound to all network interfaces or missing per-launch session authentication.
- Session identifiers leaked in URL query parameters.
- Inherited Chromium or WebView2 remote-debugging flags left unsanitized in packaged builds.
- FastAPI or Express OpenAPI schemas and interactive docs left enabled in production builds.

**Primary defenses**: Layer 3 (loopback binding, HttpOnly or bridge token injection, disabled production docs, WebView/Electron fuse lockdown) and Layer 0 (never hold long-lived shared secrets in client memory).

## 3. Binary & Policy Tampering

**Attack surface**: Local executables, dynamic libraries, UI JavaScript assets, cached policy JSON files, or update manifests are modified to alter behavior or inject unauthorized code.

**Common root causes**:
- Unsigned executables, shared libraries, setup packages, or checksum/update manifests.
- Unsigned local policy JSON files or plaintext fallbacks for operating-system secret storage.
- Loose frontend assets served from disk without startup integrity verification.

**Primary defenses**: Layer 2 (OS code signing, Ed25519 manifest and policy signatures, fail-closed verification, and verified in-memory asset bundles).

## 4. Supply-Chain & Build Pipeline Drift

**Attack surface**: A future release silently drops a hardening flag, bundles an unverified third-party script, or accidentally includes a developer's local config value.

**Common root causes**:
- Hardening flags only run manually instead of in automated CI.
- Secret scanning skipping large files or UTF-16-LE encodings.
- Unverified remote scripts executed during builds, or floating container/CI action tags.

**Primary defenses**: Layer 4 (automated blocking source-scan and release-artifact checks on every PR and release).
