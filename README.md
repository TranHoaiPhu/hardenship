<p align="center">
  <img src="assets/logo.svg" alt="HardenShip" width="88" height="88" />
</p>

<h1 align="center">HardenShip</h1>

<p align="center">
  <strong>Zero-dependency SAST &amp; secret scanner, release-artifact gate, STRIDE threat modeler, and 5-layer code hardening plugin for Claude Code, Pi Agent, Antigravity, Codex, Cursor, Gemini CLI, and OpenCode.</strong>
</p>

<p align="center">
  <a href="https://github.com/TranHoaiPhu/hardenship/actions/workflows/ci.yml"><img src="https://github.com/TranHoaiPhu/hardenship/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://www.npmjs.com/package/hardenship"><img src="https://img.shields.io/npm/v/hardenship?color=ea580c" alt="npm version" /></a>
  <a href="https://pypi.org/project/hardenship/"><img src="https://img.shields.io/pypi/v/hardenship?color=ea580c&amp;label=pypi" alt="PyPI version" /></a>
  <a href="https://crates.io/crates/hardenship"><img src="https://img.shields.io/crates/v/hardenship?color=ea580c" alt="crates.io version" /></a>
  <a href="https://jsr.io/@tranhoaiphu/hardenship"><img src="https://jsr.io/badges/@tranhoaiphu/hardenship" alt="JSR version" /></a>
  <a href="https://www.npmjs.com/package/hardenship#provenance"><img src="https://img.shields.io/badge/npm-provenance-ea580c?logo=npm" alt="npm provenance" /></a>
  <a href="https://www.npmjs.com/package/hardenship"><img src="https://img.shields.io/npm/dm/hardenship?color=ea580c" alt="npm monthly downloads" /></a>
  <a href="https://github.com/TranHoaiPhu/hardenship"><img src="https://img.shields.io/github/stars/TranHoaiPhu/hardenship?style=social" alt="Star HardenShip on GitHub" /></a>
  <a href="https://github.com/sponsors/TranHoaiPhu"><img src="https://img.shields.io/badge/sponsor-GitHub%20Sponsors-ea4aaa?logo=githubsponsors&amp;logoColor=white" alt="Sponsor on GitHub" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-ea580c" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20-ea580c" alt="Node.js >= 20" />
  <img src="https://img.shields.io/badge/dependencies-0-ea580c" alt="Zero Dependencies" />
</p>

<p align="center">
  <a href="#install">Install</a> &ensp;&middot;&ensp;
  <a href="#ci-pre-commit--mcp">CI / Hooks / MCP</a> &ensp;&middot;&ensp;
  <a href="#how-it-works">Workflow</a> &ensp;&middot;&ensp;
  <a href="#cli-quickstart">CLI Quickstart</a> &ensp;&middot;&ensp;
  <a href="#5-layer-hardening-model">5-Layer Model</a> &ensp;&middot;&ensp;
  <a href="docs/harnesses.md">Harnesses</a> &ensp;&middot;&ensp;
  <a href="docs/rules-catalog.md">Rules</a>
</p>

---

## Why HardenShip?

Shipping desktop tools, CLIs, SDKs, or local-companion web apps fails in the same quiet ways:

- A bundler leaves `.js.map` sourcemaps or `console` logs inside `dist/`.
- A PyInstaller build ships `.pyc` product modules when an AOT Nuitka/Cython step was skipped.
- A "sealed" client config embeds XOR/PBKDF2 key material right beside the ciphertext it decrypts.
- A local FastAPI/Express server leaves `/docs` and `/openapi.json` enabled in production or passes session tokens in `?k=` query strings.
- A secret hides in UTF-16-LE config data or inside a file larger than a naive scanner's size cutoff.

**HardenShip** combines a **zero-dependency Node.js CLI** (source scanner, release-folder gate, stack-aware 5-layer planner, SARIF 2.1.0 exporter) with **cross-harness agent skills** so both your CI pipeline and your coding agent enforce the same defensive engineering bar before anything ships.

> **Core rule:** Obfuscation raises reverse-engineering cost. Only an authoritative trust boundary keeps a secret.

---

## How It Works

```mermaid
flowchart LR
  Repo["Source & Build Tree"] --> Map["1. Surface Map\nhardenship map ."]
  Repo --> Scan["2. Static & Secret Scan\nhardenship scan .\n(UTF-8 + UTF-16-LE)"]
  Map --> Audit["3. 3-Pass Invariant Audit\n& Fresh-Eyes Reviewers"]
  Scan --> Audit
  Audit --> Model["4. STRIDE Threat Model\n& 5-Layer Hardening Plan"]
  Model --> Dist["5. Release Artifact Gate\nhardenship dist ./dist"]
  Dist --> Verify["6. Verify & CI SARIF Gate\nGitHub Code Scanning"]
```

---

## Install

Use HardenShip natively in your coding agent, through `skills.sh`, or directly via `npx`.

### Claude Code

```bash
claude plugin marketplace add TranHoaiPhu/hardenship
claude plugin install hardenship@hardenship
```

### Pi Coding Agent (`pi.dev/packages`)

Includes native Pi extension tools (`hardenship_map`, `hardenship_scan`, `hardenship_dist`, `hardenship_plan`), TUI commands (`/hardenship-scan`, `/hardenship-map`, `/hardenship-dist`), prompt templates, and all six skills:

```bash
# Install from npm
pi install npm:hardenship

# Or install directly from GitHub
pi install git:github.com/TranHoaiPhu/hardenship

# Try once without adding to settings
pi -e npm:hardenship
```

### Antigravity

```bash
agy plugin install https://github.com/TranHoaiPhu/hardenship
```

### OpenAI Codex CLI

```bash
codex plugin marketplace add TranHoaiPhu/hardenship
codex plugin add hardenship@hardenship
```

### Gemini CLI

```bash
gemini extensions install https://github.com/TranHoaiPhu/hardenship
```

### Vercel Agent Skills (`skills.sh`)

```bash
npx skills add TranHoaiPhu/hardenship
```

### npm / Multi-Harness CLI Installer (Cursor, OpenCode, Copilot, Project-Scoped `.agents/skills`)

```bash
# Install skills into the current project (.agents/skills by default)
npx hardenship install

# Target specific harnesses (claude, antigravity, cursor, codex, gemini, opencode, copilot, pi, agents, all)
npx hardenship install --agent claude --agent cursor --scope project

# List every supported harness and native command
npx hardenship install --list
```

### PyPI (Python CLI, Library & MCP — Zero Dependencies)

```bash
uvx hardenship scan .
pipx install hardenship
pip install hardenship
```

```python
from hardenship import scan_source, audit_dist, format_sarif

report = scan_source(".")
print(report["score"], report["summary"])
```

### crates.io (Native Rust Binary & `cargo hardenship` — Zero Dependencies)

```bash
cargo install hardenship
hardenship scan . --fail-on high
cargo hardenship dist ./dist --fail-on high
```

Prebuilt native archives for Linux (`x86_64`), macOS (`aarch64`), and Windows (`x86_64`) with `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/TranHoaiPhu/hardenship/releases).

### JSR (Deno / TypeScript / Node.js)

```bash
npx jsr add @tranhoaiphu/hardenship
deno add jsr:@tranhoaiphu/hardenship
```

### Homebrew & Docker

```bash
# macOS / Linux via Homebrew
brew install TranHoaiPhu/tap/hardenship

# Container image (no local Node.js required)
docker run --rm -v "$PWD:/workspace" ghcr.io/tranhoaiphu/hardenship scan /workspace --fail-on high
```

See [docs/harnesses.md](docs/harnesses.md) for the complete support matrix and verification details.

---

## CLI Quickstart

Zero runtime dependencies. Requires Node.js 20+.

```bash
# 1. Map trust-boundary zones, API/IPC routes, and signing/CI posture
npx hardenship map .

# 2. Scan source code for trust-boundary flaws, secret leaks (UTF-8 + UTF-16-LE), and build gaps
npx hardenship scan .

# 3. Generate a repository-grounded STRIDE threat model
npx hardenship threat-model . --dist ./dist -o THREAT-MODEL.md

# 4. Gate a built release directory against sourcemaps, debug symbols, raw source, bytecode, and secrets
npx hardenship dist ./dist --fail-on high

# 5. Check Python AOT builds to assert zero uncompiled product .py/.pyc files remain
npx hardenship dist ./dist/MyApp --product-package myapp --fail-on high

# 6. Generate a stack-aware 5-layer defense-in-depth hardening plan
npx hardenship plan . --dist ./dist -o HARDENING-PLAN.md

# 7. Export SARIF 2.1.0 for GitHub Code Scanning
npx hardenship scan . --format sarif -o hardenship.sarif --fail-on high
```

### Example Output

```text
HardenShip Source Security Scan v1.2.0
Target: /workspace/my-desktop-app
Detected stacks: fastapi, python, pyinstaller, vite
Scanned 84 file(s) in 38ms
Score: 54/100 | Critical: 0 | High: 2 | Medium: 2 | Low: 1

Findings:
  [HIGH] TB-001 src/app/sealed.py:29 - Client-side embedded key derivation or obfuscated secret unpacking
    Detail: Key derivation/decryption routine paired with embedded static key/salt material in client code.
    Fix:    Obfuscating key material in client code does not create a secret boundary. Move credentials to an authenticated server API or use user-supplied short-lived tokens.
  [HIGH] PKG-001 web/vite.config.ts:14 - Frontend sourcemaps enabled in production bundler config
    Detail: Shipping JavaScript/TypeScript sourcemaps reconstructs full original frontend source code directly from production assets.
    Fix:    Set sourcemap: false (or devtool: false) for shipped builds; if crash symbolication is needed, upload private sourcemaps to an internal collector and strip them from dist/.
```

---

## Agent Skills, Commands & Fresh-Eyes Reviewers

When installed as a plugin, coding agents load skills progressively and reason from verified repository maps, six architectural invariants, and isolated fresh-eyes review passes:

| Skill | Command | Purpose |
| --- | --- | --- |
| [`hardenship-audit`](skills/hardenship-audit/SKILL.md) | `/hardenship:audit` | 3-pass source audit: surface cartography, first-principles invariant tracing, and multi-perspective cross-check. |
| [`hardenship-threat-model`](skills/hardenship-threat-model/SKILL.md) | `/hardenship:threat-model` | Codebase-grounded STRIDE matrix, asset custody table, Mermaid trust-boundary map, and falsifiable CI requirements. |
| [`hardenship-plan`](skills/hardenship-plan/SKILL.md) | `/hardenship:harden-plan` | Stack-specific 5-layer defense-in-depth hardening roadmap with runnable acceptance checks. |
| [`hardenship-dist-gate`](skills/hardenship-dist-gate/SKILL.md) | `/hardenship:dist-gate` | Release-folder inspection for leaked sourcemaps, bytecode, `.pdb`, `.env`, backups, secrets, and signatures. |
| [`hardenship-trust-boundary`](skills/hardenship-trust-boundary/SKILL.md) | — | Step-by-step migration of embedded client secrets and local privilege checks behind server authority. |
| [`hardenship-verify`](skills/hardenship-verify/SKILL.md) | `/hardenship:verify` | Evidence-before-completion gate proving every implemented fix with fresh scans, negative tests, and score deltas. |

Read-only reviewer personas in `agents/`: [`security-auditor.md`](agents/security-auditor.md), [`trust-boundary-reviewer.md`](agents/trust-boundary-reviewer.md), [`packaging-supply-chain-reviewer.md`](agents/packaging-supply-chain-reviewer.md), [`runtime-ipc-reviewer.md`](agents/runtime-ipc-reviewer.md), and [`hardening-architect.md`](agents/hardening-architect.md).

---

## 5-Layer Hardening Model

HardenShip organizes recommendations from strongest security boundary to automated verification:

| Layer | Focus | Concrete Controls |
| --- | --- | --- |
| **Layer 0: Trust Boundaries** | True secrecy & authorization | Move static API keys, tokens, and admin/entitlement checks to an authenticated server; issue short-lived signed grants. |
| **Layer 1: Compilation & Bundle Hygiene** | Raise offline inspection cost | Native AOT compilation (Nuitka, Cython, NativeAOT, stripped Rust/Go LTO), `sourcemap: false`, `esbuild.drop`, Electron Fuses, zero raw helper source or `.pdb` in `dist/`. |
| **Layer 2: Signing & Integrity** | Tamper resistance | OS code signing (Authenticode / Apple notarization / Sigstore), Ed25519-signed `files.sha256` and update/policy manifests verified fail-closed. |
| **Layer 3: Runtime & Local IPC** | Shrink local attack surface | Bind loopback APIs to `127.0.0.1`, disable production OpenAPI/Swagger and DevTools, eliminate URL query tokens (`?k=`), validate archive extraction paths. |
| **Layer 4: CI/CD Release Gates** | Stop regressions automatically | Block PRs and releases on `hardenship scan --format sarif` and `hardenship dist --fail-on high`. |

---

## CI, Pre-Commit & MCP

### GitHub Action

```yaml
name: HardenShip Security Gate
on: [push, pull_request]

jobs:
  hardenship:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - uses: TranHoaiPhu/hardenship@v1
        with:
          mode: both
          path: .
          dist-path: ./dist
          fail-on: high
          upload-sarif: true
```

Use `mode: scan` when no release directory is built yet, or pass `product-package: myapp` to enforce zero uncompiled `.py`/`.pyc` files inside a Python AOT bundle. Leave `upload-sarif: false` (default) when running without `security-events: write`.

### pre-commit Hook

Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/TranHoaiPhu/hardenship
    rev: v1.2.0
    hooks:
      - id: hardenship-scan
```

To gate built artifacts on demand, add `- id: hardenship-dist` and run `pre-commit run hardenship-dist --hook-stage manual`.

### Stdio MCP Server

HardenShip exposes five read-only MCP tools (`hardenship_map`, `hardenship_scan`, `hardenship_dist`, `hardenship_threat_model`, `hardenship_plan`) over newline-delimited JSON-RPC 2.0 stdio with zero external dependencies:

```json
{
  "mcpServers": {
    "hardenship": {
      "command": "npx",
      "args": ["-y", "hardenship", "--mcp"]
    }
  }
}
```

---

## Suppressing Known Exceptions

- **File/directory exclusions**: create `.hardenshipignore` at the repository root using gitignore-style globs (one per line, `#` for comments). Patterns without a slash match at any depth (`*.min.js`), a leading `/` anchors to the root (`/legacy`), and `**` matches zero or more directories (`docs/**/generated`). Negation (`!pattern`) is not supported.
- **Single-line suppression**: append `hardenship-ignore: RULE-ID` in a comment on the specific line (for example, `# hardenship-ignore: TB-003`).
- **Non-shipped trees**: files under test, fixture, example, template, benchmark, and docs directories (and `*_test.go`, `test_*.py`, `*.test.ts`, `*.spec.js`) are scanned for leaked secrets only. Pass `--include-tests` to apply every rule there.
- **Comments**: structural rules skip whole-line comments; secret patterns (`SEC-001`..`SEC-003`) still scan them.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success; no finding met the `--fail-on` threshold (default `none`). |
| `1` | At least one finding met or exceeded `--fail-on`, or `doctor` validation failed. |
| `2` | Usage or runtime error (unknown option, invalid `--format`/`--fail-on`, missing directory). |

Options accept both `--flag value` and `--flag=value`.

---

## Scope & Honest Limits

- HardenShip is strictly a **defensive** static analyzer, release-surface auditor, and architecture guide. It does not disassemble binaries, run exploit payloads, or attempt to bypass software protections.
- Zero findings from a static scan is not a formal proof of security; use `hardenship scan` and `hardenship dist` alongside code review, dependency auditing, and signed release pipelines.
- Secret scanning never prints matched credential values to stdout, stderr, JSON, Markdown, or SARIF output.

---

## Development

```bash
npm run validate   # Verify all 8 multi-harness manifests, skills, and relative links
npm test           # Run Node.js unit and CLI integration test suite
npm run self-scan  # Dogfood HardenShip against itself
npm run check      # Run all checks in sequence
```

## Support

If `hardenship` caught a leak or tightened a release pipeline for your team, consider giving it a star on [GitHub](https://github.com/TranHoaiPhu/hardenship) so other engineers can discover it, opening ideas in [GitHub Discussions](https://github.com/TranHoaiPhu/hardenship/discussions), or supporting ongoing maintenance via [GitHub Sponsors](https://github.com/sponsors/TranHoaiPhu).

<p>
  <a href="https://github.com/TranHoaiPhu/hardenship"><img src="https://img.shields.io/badge/Star_on_GitHub-TranHoaiPhu%2Fhardenship-ea580c?style=for-the-badge&logo=github&logoColor=white" alt="Star HardenShip on GitHub" /></a>
  <a href="https://github.com/sponsors/TranHoaiPhu"><img src="https://img.shields.io/badge/Sponsor-GitHub_Sponsors-ea4aaa?style=for-the-badge&logo=githubsponsors&logoColor=white" alt="Sponsor on GitHub" /></a>
</p>

## License

[MIT](LICENSE) &copy; Tran Hoai Phu
