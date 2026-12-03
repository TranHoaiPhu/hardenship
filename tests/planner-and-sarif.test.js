import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildHardeningPlan } from "../src/planner/hardening-plan.js";
import { scanSource } from "../src/scanner/source-scan.js";
import {
  formatPlanMarkdown,
  formatReportMarkdown,
  formatReportTerminal,
  formatSarif,
} from "../src/reporters/formatters.js";

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hardenship-plan-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("generates 5-layer plan and valid SARIF 2.1.0 output", () => {
  withTempDir((dir) => {
    fs.writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "demo", dependencies: { electron: "^32.0.0", vite: "^6.0.0" } })
    );
    fs.writeFileSync(
      path.join(dir, "vite.config.ts"),
      "export default { build: { sourcemap: true } };"
    );

    const report = scanSource(dir);
    const sarif = JSON.parse(formatSarif(report));
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs.length, 1);
    assert.equal(sarif.runs[0].tool.driver.name, "hardenship");
    assert.ok(sarif.runs[0].results.length >= 1);
    assert.equal(sarif.runs[0].results[0].ruleId, "PKG-001");

    const plan = buildHardeningPlan(dir, { sourceReport: report });
    assert.equal(plan.layers.length, 5);
    assert.ok(plan.stacks.includes("electron"));
    assert.ok(plan.stacks.includes("vite"));

    const md = formatPlanMarkdown(plan);
    assert.ok(md.includes("Layer 0: Trust Boundaries"));
    assert.ok(md.includes("Electron Fuses"));

    const reportMd = formatReportMarkdown(report);
    assert.ok(reportMd.includes("| Severity | Rule |"));

    const term = formatReportTerminal(report);
    assert.ok(term.includes("PKG-001"));
  });
});
