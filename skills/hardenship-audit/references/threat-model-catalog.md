# Defensive Threat Model Catalog

Use this taxonomy during `hardenship-audit` to classify real exposure surfaces objectively and select proportional defensive controls.

## 1. Static Artifact Extraction (Offline, Zero Execution)

**Attack surface**: Anyone holding a copy of the shipped folder, installer, wheel, container image, or JS bundle inspects files on disk without ever running the binary.

**Common root causes**:
- Uncompiled `.pyc` / `.py` product modules in PyInstaller/zip bundles.
- Production `.js.map` / `.css.map` sourcemaps or `.pdb` / `.dSYM` debug symbols.
- Raw helper source files (`.cs`, `.ts`, `.sh`, `.sql`) or `.bak` / `.log` / `.git` directories accidentally staged into `dist/`.
- Static credentials in plaintext, UTF-16-LE config files, or XOR/PBKDF2-obfuscated blobs.

**Primary defenses**: Layer 0 (remove client secrets), Layer 1 (native AOT compilation + strip + sourcemap off), Layer 4 (`hardenship dist` CI gate).

## 2. Local Process & IPC Inspection (Live Runtime)

**Attack surface**: A local user or third-party process inspects local HTTP traffic, WebView DevTools/CDP endpoints, environment variables, or process memory while the application runs.

**Common root causes**:
- Loopback API bound to `0.0.0.0` or missing per-launch session authentication.
- Session tokens leaked in URL query parameters (`?k=`, `?token=`).
- Inherited Chromium/WebView2 remote-debugging flags (`WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`).
- FastAPI/Express OpenAPI schemas and Swagger UI left enabled in packaged builds.

**Primary defenses**: Layer 3 (127.0.0.1 binding, HttpOnly/bridge token injection, disabled production docs, WebView/Electron fuse lockdown) and Layer 0 (never hold long-lived shared secrets in client memory).

## 3. Binary & Policy Tampering

**Attack surface**: Local executables, dynamic libraries, UI JavaScript assets, cached policy JSON files, or update manifests are modified to alter behavior or inject unauthorized code.

**Common root causes**:
- Unsigned executables/DLLs or unsigned `latest.json` / `files.sha256` manifests.
- Unsigned local policy JSON files (`access-teams.json`, feature flags) or plaintext DPAPI fallbacks.
- Loose JS/HTML assets served from disk without startup integrity verification.

**Primary defenses**: Layer 2 (Authenticode/codesign + Ed25519 manifest and policy signatures + fail-closed verification + verified in-memory asset bundles).

## 4. Supply-Chain & Build Pipeline Drift

**Attack surface**: A future release silently drops a hardening flag, bundles an unverified third-party script, or accidentally includes a developer's local config key.

**Common root causes**:
- Hardening flags only run manually instead of in automated CI.
- Secret scanners skipping large files or UTF-16-LE encodings.
- Unpinned `curl | sh` scripts or floating third-party build actions.

**Primary defenses**: Layer 4 (automated `hardenship scan --format sarif` and `hardenship dist --fail-on high` blocking gates on every PR and release).
