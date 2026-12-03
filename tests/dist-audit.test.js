import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { auditDist } from "../src/scanner/dist-audit.js";

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hardenship-dist-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("flags leaked sourcemaps, pdb, env, raw source, backups, product bytecode, and missing signature", () => {
  withTempDir((dir) => {
    fs.mkdirSync(path.join(dir, "_internal", "myproduct"), { recursive: true });
    fs.mkdirSync(path.join(dir, "assets"), { recursive: true });

    fs.writeFileSync(path.join(dir, "assets", "index.js.map"), "{}");
    fs.writeFileSync(path.join(dir, "app.pdb"), "debug");
    fs.writeFileSync(path.join(dir, ".env.production"), "API_URL=https://example.com\n");
    fs.writeFileSync(path.join(dir, "helper.cs"), "class Helper {}");
    fs.writeFileSync(path.join(dir, "welcome.json.bak-old"), "{}");
    fs.writeFileSync(path.join(dir, "_internal", "myproduct", "core.pyc"), "bytecode");
    fs.writeFileSync(path.join(dir, "files.sha256"), "abc123  app.exe\n");

    const syntheticSecret = ["gh", "p_", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4"].join("");
    fs.writeFileSync(
      path.join(dir, "config.json"),
      Buffer.from(`{"token":"${syntheticSecret}"}`, "utf16le")
    );

    const report = auditDist(dir, { productPackages: ["myproduct"] });
    const ids = new Set(report.findings.map((f) => f.ruleId));

    assert.ok(ids.has("DIST-001"), "expected DIST-001 sourcemap leak");
    assert.ok(ids.has("DIST-002"), "expected DIST-002 pdb leak");
    assert.ok(ids.has("DIST-003"), "expected DIST-003 .env leak");
    assert.ok(ids.has("DIST-004"), "expected DIST-004 raw .cs source leak");
    assert.ok(ids.has("DIST-005"), "expected DIST-005 backup leak");
    assert.ok(ids.has("DIST-007"), "expected DIST-007 product .pyc leak");
    assert.ok(ids.has("DIST-009"), "expected DIST-009 unsigned manifest");
    assert.ok(ids.has("SEC-001"), "expected SEC-001 UTF-16-LE secret hit");
    assert.equal(JSON.stringify(report).includes(syntheticSecret), false, "must redact secret");
  });
});

test("passes cleanly on hardened signed distribution folder", () => {
  withTempDir((dir) => {
    fs.mkdirSync(path.join(dir, "assets"), { recursive: true });
    fs.writeFileSync(path.join(dir, "app.bin"), "binary");
    fs.writeFileSync(path.join(dir, "assets", "app.js"), "console.info('ok');");
    fs.writeFileSync(path.join(dir, "files.sha256"), "deadbeef  app.bin\n");
    fs.writeFileSync(path.join(dir, "files.sha256.sig"), "signaturebytes\n");

    const report = auditDist(dir, { productPackages: ["myproduct"] });
    assert.equal(report.findings.length, 0);
    assert.equal(report.score, 100);
    assert.equal(report.stats.hasIntegrityManifest, true);
    assert.equal(report.stats.hasDetachedSignature, true);
  });
});
