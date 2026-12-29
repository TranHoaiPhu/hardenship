import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { PACKAGE_ROOT, installSkills, listBundledSkills } from "../src/installer/harnesses.js";
import { DIRECTORY_TEXT_RULES, validatePluginRepository } from "../src/validator/plugin-check.js";

const CLI = path.join(PACKAGE_ROOT, "cli", "hardenship.js");

test("plugin repository passes doctor validation with zero errors", () => {
  const result = validatePluginRepository(PACKAGE_ROOT);
  assert.equal(result.ok, true, `Doctor failed:\n${result.errors.join("\n")}`);
  assert.ok(result.checks.length >= 12);
});

test("community bundle text rules catch the wording the directory portal refuses", () => {
  const flagged = (line) => DIRECTORY_TEXT_RULES.some(([, re]) => re.test(line));
  const refused = ["run npm ci", "sign the installer", "macOS Keychain", "use $TOKEN", "dispatch parallel reviewers",
    "read CLAUDE.md", "pass --allowedTools", "check window.top", "it&#39;s", "a SessionStart hook"];
  for (const line of refused) {
    assert.ok(flagged(line), line);
  }
  assert.ok(!flagged("Trace secret custody, loopback APIs, and code signing."));
});

test("installer copies all bundled skills cleanly into target harness directories", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hardenship-install-"));
  try {
    const skills = listBundledSkills(PACKAGE_ROOT);
    assert.ok(skills.length >= 4);

    const dry = installSkills({ agents: ["claude", "cursor"], scope: "project", cwd: dir, dryRun: true });
    assert.equal(dry.actions.length, skills.length * 2);
    assert.equal(fs.existsSync(path.join(dir, ".claude")), false, "dry-run must not write files");

    installSkills({ agents: ["claude", "cursor"], scope: "project", cwd: dir, dryRun: false });
    for (const s of skills) {
      assert.ok(fs.existsSync(path.join(dir, ".claude", "skills", s, "SKILL.md")));
      assert.ok(fs.existsSync(path.join(dir, ".cursor", "skills", s, "SKILL.md")));
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI commands execute cleanly end-to-end", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PACKAGE_ROOT, "package.json"), "utf8"));
  const versionOut = execFileSync(process.execPath, [CLI, "--version"], { encoding: "utf8" }).trim();
  assert.equal(versionOut, pkg.version);

  const doctorOut = execFileSync(process.execPath, [CLI, "doctor", PACKAGE_ROOT], { encoding: "utf8" });
  assert.ok(doctorOut.includes("Status: PASS"));

  const rulesOut = execFileSync(process.execPath, [CLI, "rules", "--format", "json"], { encoding: "utf8" });
  const parsedRules = JSON.parse(rulesOut);
  assert.ok(Array.isArray(parsedRules) && parsedRules.length >= 15);

  const selfScanOut = execFileSync(process.execPath, [CLI, "scan", PACKAGE_ROOT, "--fail-on", "high"], {
    encoding: "utf8",
  });
  assert.ok(selfScanOut.includes("Result: PASS") || selfScanOut.includes("High: 0"));
});
