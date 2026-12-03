# HardenShip Extension Guidance

When the user asks to audit security, build a threat model, check for secret leaks, harden source code or build pipelines, protect shipped artifacts, review a `dist/` release folder, or verify security fixes, read and apply the matching HardenShip skill under `skills/`:

- `skills/hardenship-audit/SKILL.md`: 3-pass source security and trust-boundary audit.
- `skills/hardenship-threat-model/SKILL.md`: Codebase-grounded STRIDE and crown-jewel threat model.
- `skills/hardenship-plan/SKILL.md`: Stack-aware 5-layer defense-in-depth hardening roadmap.
- `skills/hardenship-dist-gate/SKILL.md`: Release artifact hygiene gate for built outputs.
- `skills/hardenship-trust-boundary/SKILL.md`: Migrating client-side secrets and privilege checks behind authoritative server boundaries.
- `skills/hardenship-verify/SKILL.md`: Evidence-before-completion verification for implemented fixes.

Follow the defensive principles in `rules/AGENTS.md`. Never print raw secret values in logs or reports.
