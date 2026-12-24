# HardenShip Defensive Engineering Principles

Standing rules when auditing security, modeling threats, hardening codebases, or gating release outputs:

- **Load the matching skill first.** Use `hardenship-audit`, `hardenship-threat-model`, `hardenship-plan`, `hardenship-dist-gate`, `hardenship-trust-boundary`, or `hardenship-verify` instead of ad-hoc checklists.
- **Ground findings in tool output.** Run `npx hardenship map .` and `npx hardenship scan .` (or `npx hardenship dist <dir> --fail-on high`) before reporting; cite concrete `file:line` paths and re-run scans to prove fixes (`hardenship-verify`).
- **Obfuscation is not secrecy.** Never embed shared API keys, signing keys, or privileged credentials in client binaries, frontend bundles, or obfuscated local files; move secrets and authorization behind an authenticated server boundary.
- **Verify the built output, not just source.** Audit the actual `dist/` or release folder to confirm zero sourcemaps, debug symbols, uncompiled product bytecode, backups, or secrets shipped.
- **Fail closed on integrity and crypto.** Never fall back to plaintext when OS keystores fail, never disable TLS verification, and never exempt update manifests from signature checks once a public key is pinned.
- **Lock down local IPC and production metadata.** Bind companion servers to `127.0.0.1`, disable production OpenAPI/Swagger and DevTools in frozen builds, block inherited WebView2 runtime/debug env overrides, never pass session tokens in URL query strings, and never honor dev/auth-mode env overrides (`*_AUTH_MODE`, `*_SKIP_AUTH`) in frozen builds.
- **Verify packaged GUI runtime end-to-end.** Never stop desktop verification at headless HTTP `/ -> 200`; launch the real built executable until its native GUI window is visible with zero startup crash logs, apply restrictive Windows process DACLs (`SetSecurityInfo` revoking `PROCESS_VM_READ`) strictly after `.NET CLR`/`pythonnet`/WebView2 init, and verify updaters can cleanly stop and upgrade a running hardened instance.
- **Never print matched secrets.** Report file path, line or byte offset, rule ID, and encoding — never raw secret material.
