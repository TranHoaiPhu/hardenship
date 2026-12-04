#!/usr/bin/env node
import process from "node:process";

// SessionStart hook output contract: hookSpecificOutput.additionalContext is injected into the session.
const additionalContext =
  "HardenShip is active. For defensive security audits, STRIDE threat modeling, release dist gating, 5-layer hardening plans, trust-boundary refactoring, or fix verification, load the matching skill (hardenship-audit, hardenship-threat-model, hardenship-plan, hardenship-dist-gate, hardenship-trust-boundary, or hardenship-verify) and ground every finding with `npx hardenship map`, `scan`, `dist`, or `threat-model`.";

const payload = {
  hookSpecificOutput: {
    hookEventName: "SessionStart",
    additionalContext,
  },
};

process.stdout.write(`${JSON.stringify(payload)}\n`);
