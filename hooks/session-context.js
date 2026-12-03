#!/usr/bin/env node
import process from "node:process";

const payload = {
  additional_context:
    "HardenShip is active. For security audits, secret/packaging exposure checks, release dist gating, or layered hardening plans, load the matching skill (hardenship-audit, hardenship-dist-gate, hardenship-plan, or hardenship-trust-boundary) and run deterministic checks via `npx hardenship`.",
};

process.stdout.write(`${JSON.stringify(payload)}\n`);
