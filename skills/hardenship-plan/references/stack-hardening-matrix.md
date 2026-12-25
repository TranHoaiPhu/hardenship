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

## Windows Process Hardening Safety, Multi-Process & Updater Compatibility

- **Do NOT apply invasive Windows process DACLs or kernel thread anti-debug hooks by default on CLR / `pythonnet` / WebView / multi-process desktop apps.** A determined local admin can always bypass user-mode DACLs (`SeDebugPrivilege` / kernel dump), while invasive DACLs cause severe reliability regressions on legitimate user machines:
  1. **`.NET CLR` / `pythonnet` crash (`PROCESS_VM_READ`)**: Revoking `PROCESS_VM_READ` (`0x0010`) before `Python.Runtime.dll` / CLR initializes breaks `Process.GetCurrentProcess().Modules` inside `PythonEngine.Initialize()` and crashes startup with `RuntimeError: Failed to initialize Python.Runtime.dll`.
  2. **`multiprocessing.spawn` / `ProcessPoolExecutor` crash (`PROCESS_DUP_HANDLE`)**: Revoking `PROCESS_DUP_HANDLE` (`0x0040`) — for example via mask `0x00101401` — breaks every Python child worker at `multiprocessing\spawn.py` (`_winapi.OpenProcess(SYNCHRONIZE | PROCESS_DUP_HANDLE, False, parent_pid)`), failing with `PermissionError: [WinError 5] Access is denied` even when applied after CLR startup.
  3. **Undefined behavior & corporate EDR alerts (`GetThreadContext`, `ThreadHideFromDebugger`)**: Calling `GetThreadContext(GetCurrentThread(), ...)` on a running (non-suspended) thread is undefined behavior per Win32 documentation; `NtSetInformationThread(ThreadHideFromDebugger = 0x11)` sets an irreversible kernel flag that degrades crash dumps and risks stability issues on managed runtimes.
  4. **Background integrity I/O stalls**: Re-hashing hundreds of files on disk every 60 seconds causes 10–15s CPU/disk spikes on user laptops. Run full-tree integrity verification at startup and throttle periodic background re-checks to `>= 15 minutes` (or critical binaries only).
- **Prefer zero-friction desktop protections instead**: native AOT compilation (Nuitka/NativeAOT/Rust), MSVC `/guard:cf /DEBUG:NONE`, OS Authenticode signing, Ed25519-signed `files.sha256` manifest verified fail-closed at startup, RAM-only encrypted UI asset vaults, per-session loopback IPC tokens, and WebView2 debug-env stripping.
- **Strict opt-in requirements (native single-process apps only)**: Only if a native app with zero CLR hosting and zero child-worker handle duplication explicitly opts into process DACL restriction, preserve `PROCESS_DUP_HANDLE` (`0x0040`) whenever child workers exist (`0x00101441` instead of `0x00101401`), apply strictly after runtime init, verify `OpenProcess(SYNCHRONIZE | PROCESS_DUP_HANDLE)` in the automated GUI smoke gate, and keep `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION = 0x1000)` + `QueryFullProcessImageNameW` fallback in atomic installers/updaters so running instances are cleanly identified and stopped before upgrade.
