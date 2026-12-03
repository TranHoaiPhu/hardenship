# HardenShip Extension Guidance

When the user asks to audit security, check for secret leaks, harden source code or build pipelines, protect shipped artifacts, or review a `dist/` release folder, read and apply the matching HardenShip skill under `skills/`:

- `skills/hardenship-audit/SKILL.md`: Source code security and trust-boundary audit.
- `skills/hardenship-plan/SKILL.md`: Stack-aware 5-layer defense-in-depth hardening roadmap.
- `skills/hardenship-dist-gate/SKILL.md`: Release artifact hygiene gate for built outputs.
- `skills/hardenship-trust-boundary/SKILL.md`: Migrating client-side secrets and privilege checks behind authoritative server boundaries.

Follow the defensive principles in `rules/AGENTS.md`. Never print raw secret values in logs or reports.
