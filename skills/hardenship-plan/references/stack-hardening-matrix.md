# Stack Hardening Matrix

Concrete Layer 1 (build/compilation) and Layer 3 (runtime/IPC) controls per technology stack.

## Python Desktop / CLI (Nuitka, Cython, PyInstaller)

- **Never rely on PyInstaller alone for IP protection.** PyInstaller 6.x removed bytecode encryption; `.pyc` modules inside `PYZ` archives unpack cleanly.
- **Prefer full Nuitka standalone compilation** (`--standalone`, `--no-pyi-file`, `--python-flag=no_docstrings`, `--remove-output`) over a PyInstaller wrapper around Nuitka `.pyd` packages so the entry bootstrapper is also native machine code.
- **Linker & symbol hygiene**:
  - Windows (MSVC): enable `/GL` + `/LTCG` and strip PDB references (`/DEBUG:NONE`) on release builds; archive `.pdb` symbols privately if crash dumps require symbolication.
  - Linux/macOS: compile with `-fvisibility=hidden` and strip non-exported symbols.
- **Move hot proprietary kernels to native C++/Rust** (exposed via `pyo3` or `pybind11`) where Python's runtime reflection metadata (module/function/attribute tables) must be minimized.
- **Release gate assertion**: verify `product_bytecode == 0` and zero `.pyi`/`.py`/`.pyc` files for product packages exist in `dist/`.

## Electron

- **Renderer isolation**: enforce `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, `webSecurity: true`, and a strict `Content-Security-Policy` header.
- **Packaging**: enable `asar: true` and `asarIntegrity`.
- **Electron Fuses** (`@electron/fuses`):
  - `RunAsNode`: `false`
  - `EnableCookieEncryption`: `true`
  - `EnableNodeOptionsEnvironmentVariable`: `false`
  - `EnableNodeCliInspectArguments`: `false`
  - `EnableEmbeddedAsarIntegrityValidation`: `true`
  - `OnlyLoadAppFromAsar`: `true`
- **DevTools**: disable shortcuts and remote debugging flags in packaged builds (`app.isPackaged`).

## Tauri

- **Rust binary hardening** (`Cargo.toml`):
  ```toml
  [profile.release]
  opt-level = "s"
  lto = true
  codegen-units = 1
  strip = true
  panic = "abort"
  ```
- **IPC boundaries**: declare minimal per-window capabilities/permissions in Tauri v2 (`capabilities/*.json`), validate all command inputs in Rust, and disable `devtools` feature in release builds.

## Web Frontends (Vite, Webpack, Next.js)

- Set `build.sourcemap: false` (Vite) or `devtool: false` (Webpack) for distributed bundles.
- Strip debug output: `esbuild: { drop: ["console", "debugger"] }`.
- Treat the entire frontend bundle as public: zero API secrets, zero private prompt templates, zero authorization decisions enforced only in UI routes.

## Go

- Build release binaries with:
  ```bash
  go build -trimpath -ldflags="-s -w" -o dist/app .
  ```
- `-trimpath` removes local filesystem paths; `-s -w` strips the symbol table and DWARF debugging data.

## .NET / C#

- Publish with `PublishAot=true` (NativeAOT) or trimmed ReadyToRun builds (`PublishTrimmed=true`, `DebugType=none`, `DebugSymbols=false`) so `.pdb` files and raw `.cs` helpers do not ship.
- Authenticode-sign executables and satellite DLLs.

## Local WebView / Companion Backends (FastAPI, Express, Go HTTP)

- Bind strictly to `127.0.0.1` on an OS-assigned ephemeral port (`port=0`).
- Disable `/docs`, `/redoc`, and `/openapi.json` in production/frozen builds.
- Authenticate every `/api/*` request with a per-launch random 256-bit token checked in constant time (`hmac.compare_digest` / `crypto.timingSafeEqual`), passed via header or `HttpOnly` cookie — never in URL query strings.
- Strip or block inherited `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, `WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER`, `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`, `WEBVIEW2_USER_DATA_FOLDER`, and `WEBVIEW2_RELEASE_CHANNEL_PREFERENCE` before launching embedded WebView2 windows.
- Package bundled frontend assets into an authenticated in-memory encrypted vault (e.g., `AES-256-GCM` key bound to the pinned release public key, served strictly from RAM with `Cache-Control: no-store`) instead of loose plaintext JS/CSS files on disk.

## Windows Process Hardening, CLR Ordering & Updater Compatibility

- **Thread anti-debug vs process DACL ordering**: `NtSetInformationThread(ThreadHideFromDebugger = 0x11)` may run early during startup, but restrictive process DACL hardening (`SetSecurityInfo` revoking `PROCESS_VM_READ`, `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`, `PROCESS_CREATE_THREAD`, `PROCESS_DUP_HANDLE`, `PROCESS_SUSPEND_RESUME`) MUST run **after** `pywebview`/`pythonnet` (`Python.Runtime.dll`) and `.NET Framework CLR` finish initializing (for example, inside `webview.start(on_start)`). Revoking `PROCESS_VM_READ` before CLR loads breaks `Process.GetCurrentProcess().Modules` inside `PythonEngine.Initialize()` and crashes startup with `RuntimeError: Failed to initialize Python.Runtime.dll`.
- **Updater-safe DACL mask**: Grant `SYSTEM` full access and grant the owning user SID + `BUILTIN\Administrators` `0x00101401` (`SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE`) so OS tooling and atomic installers can identify and cleanly stop running instances without allowing memory reads or thread injection.
- **Atomic installer process detection**: Because restricted-DACL processes return empty `ExecutablePath` in WMI (`Win32_Process`), installers/updaters should fall back to `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION = 0x1000)` + `QueryFullProcessImageNameW`, exclude the installer's own PID/ancestor chain and update staging directory, verify post-swap `--strict` binary integrity + expected version before updating registration, and smoke-test against a real running hardened GUI window.
