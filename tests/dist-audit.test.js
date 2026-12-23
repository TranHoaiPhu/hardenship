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

function buildSyntheticPe({ dllChars = 0x4160, pdbPath = "" } = {}) {
  const buf = Buffer.alloc(1024, 0);
  buf.write("MZ", 0, "ascii");
  buf.writeUInt32LE(0x80, 0x3c); // e_lfanew
  buf.write("PE\0\0", 0x80, "ascii");
  buf.writeUInt16LE(0x8664, 0x84); // AMD64
  buf.writeUInt16LE(1, 0x86); // NumberOfSections
  buf.writeUInt16LE(240, 0x94); // SizeOfOptionalHeader (PE32+)
  const opt = 0x98;
  buf.writeUInt16LE(0x20b, opt); // PE32+
  buf.writeUInt16LE(dllChars, opt + 70);
  buf.writeUInt32LE(16, opt + 108); // NumberOfRvaAndSizes
  // Section table starts at opt + 240 = 0x188
  const sec = opt + 240;
  buf.write(".rdata\0\0", sec, "ascii");
  buf.writeUInt32LE(0x200, sec + 8); // VirtualSize
  buf.writeUInt32LE(0x1000, sec + 12); // VirtualAddress
  buf.writeUInt32LE(0x200, sec + 16); // SizeOfRawData
  buf.writeUInt32LE(0x200, sec + 20); // PointerToRawData
  if (pdbPath) {
    // Debug directory at RVA 0x1000 -> file offset 0x200
    buf.writeUInt32LE(0x1000, opt + 112 + 6 * 8);
    buf.writeUInt32LE(28, opt + 112 + 6 * 8 + 4);
    buf.writeUInt32LE(2, 0x200 + 12); // IMAGE_DEBUG_TYPE_CODEVIEW
    const cvLen = 24 + Buffer.byteLength(pdbPath) + 1;
    buf.writeUInt32LE(cvLen, 0x200 + 16);
    buf.writeUInt32LE(0x240, 0x200 + 24);
    buf.write("RSDS", 0x240, "ascii");
    buf.write(pdbPath, 0x240 + 24, "utf8");
  }
  return buf;
}

test("detects PE missing CFG/ASLR, leaked CodeView PDB path, and shipped .pyi stub", () => {
  withTempDir((dir) => {
    fs.mkdirSync(path.join(dir, "_internal"), { recursive: true });
    // Weak PE missing CFG (0x4000) and embedding a CodeView PDB path
    fs.writeFileSync(
      path.join(dir, "_internal", "myproduct.cp312-win_amd64.pyd"),
      buildSyntheticPe({ dllChars: 0x0160, pdbPath: "C:\\Users\\alice\\repo\\myproduct.pdb" }),
    );
    fs.writeFileSync(path.join(dir, "_internal", "myproduct.pyi"), "SECRET_CONST = 1\n");
    fs.writeFileSync(path.join(dir, "files.sha256"), "deadbeef  x\n");
    fs.writeFileSync(path.join(dir, "files.sha256.sig"), "sig\n");

    const report = auditDist(dir, { productPackages: ["myproduct"] });
    const ids = new Set(report.findings.map((f) => f.ruleId));
    assert.ok(ids.has("DIST-010"), "expected DIST-010 for missing CFG and CodeView PDB leak");
    assert.ok(ids.has("DIST-011"), "expected DIST-011 for .pyi stub");
    assert.ok(ids.has("DIST-012"), "expected DIST-012 for embedded build user path");
    assert.equal(report.stats.peBinariesInspected, 1);
  });

  withTempDir((dir) => {
    fs.mkdirSync(path.join(dir, "_internal"), { recursive: true });
    fs.writeFileSync(
      path.join(dir, "_internal", "myproduct.cp312-win_amd64.pyd"),
      buildSyntheticPe({ dllChars: 0x4160, pdbPath: "" }),
    );
    fs.writeFileSync(path.join(dir, "files.sha256"), "deadbeef  x\n");
    fs.writeFileSync(path.join(dir, "files.sha256.sig"), "sig\n");

    const report = auditDist(dir, { productPackages: ["myproduct"] });
    assert.equal(report.findings.length, 0);
    assert.equal(report.score, 100);
  });
});

function buildSyntheticPyInstallerExe({ scriptName = "run_frozen", scriptSize = 10000, signed = false } = {}) {
  const pe = buildSyntheticPe({ dllChars: 0x4160, pdbPath: "" });
  if (signed) {
    // Populate IMAGE_DIRECTORY_ENTRY_SECURITY (index 4) in PE32+ optional header (0x98 + 112 + 4*8)
    pe.writeUInt32LE(0x380, 0x98 + 112 + 4 * 8);
    pe.writeUInt32LE(64, 0x98 + 112 + 4 * 8 + 4);
  }
  const nameBuf = Buffer.from(scriptName + "\0", "utf8");
  const entryLen = 18 + nameBuf.length;
  const toc = Buffer.alloc(entryLen, 0);
  toc.writeUInt32BE(entryLen, 0);
  toc.writeUInt32BE(0, 4);
  toc.writeUInt32BE(128, 8);
  toc.writeUInt32BE(scriptSize, 12);
  toc[16] = 1;
  toc[17] = "s".charCodeAt(0);
  nameBuf.copy(toc, 18);

  const cookie = Buffer.alloc(88, 0);
  Buffer.from([0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e]).copy(cookie, 0);
  const pkgLength = toc.length + cookie.length;
  cookie.writeUInt32BE(pkgLength, 8);
  cookie.writeUInt32BE(0, 12);
  cookie.writeUInt32BE(toc.length, 16);
  cookie.writeUInt32BE(311, 20);

  return Buffer.concat([pe, toc, cookie]);
}

test("detects PyInstaller CArchive exposure, unsigned root exe, protection blueprint, and enrollment_key", () => {
  withTempDir((dir) => {
    fs.writeFileSync(path.join(dir, "App.exe"), buildSyntheticPyInstallerExe({ scriptName: "run_frozen", scriptSize: 11000, signed: false }));
    fs.writeFileSync(path.join(dir, "protection.json"), JSON.stringify({ protected: true }));
    const syntheticEnroll = ["k9X", "4mQ8zP2wR7nL5vB1cT6yF3hJ0dS8uA4e"].join("");
    fs.writeFileSync(path.join(dir, "telemetry-default.json"), JSON.stringify({ enrollment_key: syntheticEnroll }));
    fs.writeFileSync(path.join(dir, "files.sha256"), "deadbeef  App.exe\n");
    fs.writeFileSync(path.join(dir, "files.sha256.sig"), "sig\n");

    const report = auditDist(dir, { productPackages: ["myproduct"] });
    const ids = new Set(report.findings.map((f) => f.ruleId));
    assert.ok(ids.has("DIST-013"), "expected DIST-013 for oversized PyInstaller entry script");
    assert.ok(ids.has("DIST-014"), "expected DIST-014 for unsigned root exe");
    assert.ok(ids.has("DIST-015"), "expected DIST-015 for shipped protection.json blueprint");
    assert.ok(ids.has("SEC-005"), "expected SEC-005 for plaintext enrollment_key");
    assert.equal(JSON.stringify(report).includes(syntheticEnroll), false, "must redact enrollment_key");
  });
});
