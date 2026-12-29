# Stack Hardening Matrix

Concrete Layer 1 (build/compilation) and Layer 3 (runtime/IPC) controls per technology stack.

## Python Desktop / CLI (Nuitka, Cython, Bytecode-Wrapper Freezers)

- **Never rely on a bytecode-wrapper freezer alone for IP protection.** Current freezers no longer encrypt bytecode; modules inside their archives unpack cleanly.
- **Prefer full Nuitka standalone compilation** (standalone mode with LTO, no stub files, docstrings and asserts removed, intermediate build output deleted) over a wrapper freezer around Nuitka extensions so the entry bootstrapper is also native machine code.
- **Frozen-host import guard**: for compiled package extensions, guard package initialization under a compiled-build check that verifies the host executable is legitimately frozen and passes manifest verification before loading.
- **Linker & symbol hygiene**:
  - Windows (MSVC): enable Control Flow Guard, whole-program optimization with link-time code generation, and unreferenced and identical code folding, and emit no debug information in shipped binaries; archive debug symbols privately if crash dumps need symbolication.
  - Linux/macOS: compile with hidden symbol visibility and strip non-exported symbols.
- **Move hot proprietary kernels to native C++/Rust** (via PyO3 or pybind11) where Python runtime reflection metadata must be minimized.
- **Release gate assertion**: verify zero product `.py`, `.pyc`, `.pyo`, or `.pyi` files exist in release output.

## Electron

- **Renderer isolation**: enforce `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, `webSecurity: true`, and a strict `Content-Security-Policy` header.
- **Packaging**: enable `asar: true` and ASAR integrity checks.
- **Electron Fuses** (set with the official Electron fuses tooling):
  - `RunAsNode`: `false`
  - `EnableCookieEncryption`: `true`
  - `EnableNodeOptionsEnvironmentVariable`: `false`
  - `EnableNodeCliInspectArguments`: `false`
  - `EnableEmbeddedAsarIntegrityValidation`: `true`
  - `OnlyLoadAppFromAsar`: `true`
- **DevTools**: disable shortcuts and remote-debugging flags in packaged builds.

## Tauri

- **Rust binary hardening** (release profile in the crate manifest): optimize for size, enable LTO, use a single codegen unit, strip symbols, and abort on panic.
- **IPC boundaries**: declare minimal per-window capabilities in Tauri v2, validate all command inputs in Rust, and disable DevTools features in release builds.

## Web Frontends (Vite, Webpack, Next)

- Disable production sourcemaps (the Vite build sourcemap option or the Webpack devtool option set to `false`).
- Strip debug statements (`esbuild: { drop: ["console", "debugger"] }`, or Rolldown `dropConsole: true` and `dropDebugger: true` on Vite 8+).
- Treat the entire frontend bundle as public: zero API secrets, zero private prompt templates, and zero authorization decisions enforced only in UI routes.

## Go

- Build release binaries with path trimming and linker stripping enabled so symbol tables, DWARF debugging data, and local build paths do not ship.

## .NET / C#

- Publish with `PublishAot=true` (NativeAOT) or trimmed ReadyToRun builds (`PublishTrimmed=true`, `DebugType=none`, `DebugSymbols=false`) so debug symbols and raw helper source files do not ship.
- Authenticode-sign executables and satellite DLLs.

## Local WebView / Companion Backends (FastAPI, Express, Go HTTP)

- Bind strictly to the loopback interface on an OS-assigned ephemeral port.
- Disable interactive API docs and schema routes in production and frozen builds.
- Authenticate every API request with a per-launch random 256-bit token checked in constant time, passed via header or `HttpOnly` cookie — never in URL query strings.
- Strip or block inherited Chromium and WebView2 remote-debugging, executable-override, user-data-folder, and release-channel environment flags before launching embedded WebView2 windows.
- Package bundled frontend assets into an authenticated in-memory archive served strictly from RAM with `Cache-Control: no-store` instead of loose readable files on disk.

## Windows Process Hardening Safety, Multi-Process & Updater Compatibility

- **Avoid invasive Windows process DACLs or kernel thread anti-debug tricks by default on CLR, pythonnet, WebView, or multi-process desktop apps.** Local administrators can bypass user-mode DACLs, while invasive DACLs break legitimate user deployments:
  1. **CLR / pythonnet startup crash (`PROCESS_VM_READ`)**: Revoking `PROCESS_VM_READ` (`0x0010`) before CLR initialization breaks module enumeration during Python engine initialization and crashes startup.
  2. **Child-worker crash (`PROCESS_DUP_HANDLE`)**: Revoking `PROCESS_DUP_HANDLE` (`0x0040`) breaks Python `multiprocessing` worker startup (`OpenProcess(SYNCHRONIZE | PROCESS_DUP_HANDLE)` fails with access denied).
  3. **Undefined behavior and EDR alerts (`GetThreadContext`, `ThreadHideFromDebugger`)**: Querying thread context on a running thread is undefined behavior; irreversible thread-hiding flags degrade crash dumps and risk managed-runtime instability.
  4. **Background integrity I/O stalls**: Re-hashing hundreds of files every minute causes 10–15s CPU/disk spikes. Run full-tree verification at startup and throttle periodic background re-checks to at least 15 minutes.
- **Prefer zero-friction desktop protections**: native AOT compilation, MSVC Control Flow Guard with no shipped debug information, OS Authenticode signing, Ed25519-signed checksum manifests verified fail-closed at startup, RAM-only UI asset archives, per-session loopback IPC tokens, and WebView2 debug-flag stripping.
- **Strict opt-in rule (native single-process apps only)**: If a native app with zero CLR hosting and zero child-worker handle duplication explicitly opts into process DACL restriction, preserve `PROCESS_DUP_HANDLE` whenever child workers exist, apply strictly after runtime init, verify handle access in GUI smoke tests, and keep `PROCESS_QUERY_LIMITED_INFORMATION` lookup fallbacks in setup programs and updaters so running instances upgrade cleanly.
