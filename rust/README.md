# hardenship

Zero-dependency native Rust CLI, cargo subcommand (`cargo hardenship`), library, and stdio MCP server for defensive source-code security scanning, UTF-8/UTF-16-LE secret detection (matched values redacted), `dist/` release-artifact gating (including Windows PE32/PE32+ and PyInstaller CArchive inspection), STRIDE threat modeling, and 5-layer hardening plans.

No third-party runtime crates required.

## Install

```bash
cargo install hardenship
```

Or download a prebuilt binary from GitHub Releases: https://github.com/TranHoaiPhu/hardenship/releases

## CLI Usage

```bash
hardenship map .
hardenship scan . --fail-on high
cargo hardenship scan . --fail-on high
hardenship scan . --format sarif -o hardenship.sarif --fail-on high
hardenship dist ./dist --fail-on high
hardenship dist ./dist/MyApp --product-package myapp --fail-on high
hardenship threat-model . --dist ./dist -o THREAT-MODEL.md
hardenship plan . --dist ./dist -o HARDENING-PLAN.md
hardenship rules --format json
hardenship --mcp
```

Full documentation, rule catalog, GitHub Action, and multi-harness plugin manifests: https://github.com/TranHoaiPhu/hardenship
