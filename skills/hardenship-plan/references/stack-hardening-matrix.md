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
- Strip inherited `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` and `WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER` before launching embedded WebView2 windows.
