# Contributing to HardenShip

Contributions that add defensive static rules, stack hardening guidance, harness support, or false-positive fixes are welcome.

## Principles

1. **Strictly defensive.** Rules and skills must help engineers audit their own source code, build outputs, and architecture. Do not submit exploit payloads, binary cracking scripts, or bypass tooling.
2. **Zero runtime dependencies.** The CLI and scanner (`src/`, `bin/`) run on Node.js 20+ standard libraries only so `npx hardenship` executes immediately in offline and air-gapped CI environments.
3. **Never emit raw secret values.** Any new secret rule must redact the matched string and include a test asserting the raw token does not appear anywhere in JSON or SARIF output.
4. **Evidence over speculation.** New harness manifests or install commands require documented schema checks in `src/validator/plugin-check.js` and tests in `tests/`.

## Local Verification

Run all quality gates before opening a pull request:

```bash
npm run check
npm pack --dry-run
```

## Adding a Rule

1. Define the rule in `src/scanner/rules.js` (or `src/scanner/dist-audit.js`) with a unique ID, CWE, OWASP mapping, and concrete remediation.
2. Document it in `docs/rules-catalog.md`.
3. Add positive and negative (false-positive guard) test cases in `tests/`.
