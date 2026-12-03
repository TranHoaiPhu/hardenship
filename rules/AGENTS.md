# HardenShip Defensive Engineering Principles

Standing security and release-hardening defaults when working with HardenShip:

1. **Obfuscation is not secrecy.** Never embed shared API keys, signing keys, or privileged credentials in client binaries, frontend bundles, or obfuscated local files. Move secrets and authorization decisions behind an authenticated server boundary.
2. **Verify the built output, not just the spec.** Always audit the actual `dist/` or release folder (`npx hardenship dist <dir> --fail-on high`) to prove zero sourcemaps, debug symbols, product bytecode, backups, or secrets shipped.
3. **Fail closed on integrity and crypto.** Never fall back to plaintext storage when OS keystores fail, never disable TLS certificate verification, and never exempt update manifests from signature checks once a public key is pinned.
4. **Lock down local IPC and production metadata.** Bind companion servers to `127.0.0.1`, disable production OpenAPI/Swagger and DevTools in frozen builds, and never pass session tokens in URL query strings.
5. **Never print matched secrets.** Report file path, line/byte offset, rule ID, and encoding — never raw secret material.
