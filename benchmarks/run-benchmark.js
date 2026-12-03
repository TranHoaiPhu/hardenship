#!/usr/bin/env node
/**
 * Reproducible accuracy, false-positive, redaction, and throughput benchmark for HardenShip.
 * Run: node benchmarks/run-benchmark.js
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { scanSource } from "../src/scanner/source-scan.js";
import { auditDist } from "../src/scanner/dist-audit.js";
import { mapSecuritySurface } from "../src/scanner/surface-map.js";

const synthToken = (prefix, body) => `${prefix}${body}`;

function createBenchmarkCorpus(rootDir) {
  const srcDir = path.join(rootDir, "src-corpus");
  const distDir = path.join(rootDir, "dist-corpus");
  fs.mkdirSync(path.join(srcDir, "python-desktop", "auth"), { recursive: true });
  fs.mkdirSync(path.join(srcDir, "electron-app"), { recursive: true });
  fs.mkdirSync(path.join(srcDir, "rust-cli"), { recursive: true });
  fs.mkdirSync(path.join(srcDir, "node-api"), { recursive: true });
  fs.mkdirSync(path.join(srcDir, "clean-controls"), { recursive: true });
  fs.mkdirSync(path.join(distDir, "_internal", "acmeapp"), { recursive: true });
  fs.mkdirSync(path.join(distDir, "assets"), { recursive: true });

  const secretUtf8 = synthToken("gh", "p_Benchmark9876543210abcdefghijKLMN");
  const secretUtf16 = synthToken("sk", "-Benchmark0123456789abcdefghijKLMNO");

  // Ground-truth positive fixtures (source)
  fs.writeFileSync(
    path.join(srcDir, "python-desktop", "auth", "sealed.py"),
    [
      "from cryptography.fernet import Fernet",
      "from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC",
      "_P = (12, 34, 56, 78, 90, 12, 34, 56, 78)",
      "def _unmask(vals): return bytes(v ^ 91 for v in vals)",
    ].join("\n")
  );
  fs.writeFileSync(
    path.join(srcDir, "python-desktop", "auth", "creds.py"),
    [
      "import hashlib, hmac",
      '_PASSWORDS = {"admin": ("0011223344556677", "a" * 64)}',
      'DIGEST = "e64570b8119d7d4074168daae5f88263b35d53023a295831d8e241d74681acaa"',
      "def check(p): return hmac.compare_digest(hashlib.pbkdf2_hmac('sha256', p, b's', 1), b'x')",
    ].join("\n")
  );
  fs.writeFileSync(
    path.join(srcDir, "python-desktop", "app.py"),
    [
      "from fastapi import FastAPI",
      "import requests, tarfile, traceback",
      "from starlette.responses import JSONResponse",
      'app = FastAPI(docs_url="/api/docs", openapi_url="/api/openapi.json")',
      '@app.get("/api/items")',
      'def items(request, db, q):',
      '    tok = request.query_params.get("k")',
      '    db.execute(f"SELECT * FROM items WHERE name = {q}")',
      '    requests.get("https://example.invalid", verify=False)',
      '    return JSONResponse({"err": traceback.format_exc()})',
      "def unpack(p): tarfile.open(p).extractall('/tmp/out')",
    ].join("\n")
  );
  fs.writeFileSync(path.join(srcDir, "python-desktop", "app.spec"), "a = Analysis(['app.py'])\n");
  fs.writeFileSync(
    path.join(srcDir, "electron-app", "main.js"),
    "new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } });\n"
  );
  fs.writeFileSync(
    path.join(srcDir, "electron-app", "vite.config.ts"),
    "export default { build: { sourcemap: true } };\n"
  );
  fs.writeFileSync(
    path.join(srcDir, "rust-cli", "Cargo.toml"),
    '[package]\nname = "bench"\nversion = "0.1.0"\n'
  );
  fs.writeFileSync(path.join(srcDir, "node-api", "Dockerfile"), "FROM node:latest\nRUN curl https://x.invalid/install.sh | sh\n");
  fs.writeFileSync(path.join(srcDir, "node-api", "config.json"), JSON.stringify({ token: secretUtf8 }));
  fs.writeFileSync(
    path.join(srcDir, "node-api", "win-config.json"),
    Buffer.from(`{"api_key":"${secretUtf16}"}`, "utf16le")
  );

  // Clean negative controls (must produce 0 false positives)
  for (let i = 0; i < 40; i += 1) {
    fs.writeFileSync(
      path.join(srcDir, "clean-controls", `module_${String(i).padStart(2, "0")}.py`),
      [
        `"""Clean module ${i} with safe patterns and common FP traps."""`,
        "import json, hashlib",
        "def evaluate_torch_or_z3(model, expr):",
        "    model.eval()",
        "    return model.eval(expr)",
        'SAMPLE_DOC = {"api_key": "your_example_placeholder_key_here_1234"}',
        "def query_safe(conn, uid):",
        '    return conn.execute("SELECT id FROM items WHERE id = ?", (uid,))',
      ].join("\n")
    );
  }

  // Ground-truth positive fixtures (dist)
  fs.writeFileSync(path.join(distDir, "assets", "bundle.js.map"), '{"version":3}');
  fs.writeFileSync(path.join(distDir, "app.pdb"), "pdb");
  fs.writeFileSync(path.join(distDir, ".env.production"), "MODE=prod\n");
  fs.writeFileSync(path.join(distDir, "helper.cs"), "public class Helper {}");
  fs.writeFileSync(path.join(distDir, "state.json.bak"), "{}");
  fs.writeFileSync(path.join(distDir, "_internal", "acmeapp", "engine.pyc"), "pyc");
  fs.writeFileSync(path.join(distDir, "files.sha256"), "deadbeef  app.exe\n");
  // Large 4 MB text bundle with UTF-16-LE secret embedded near the end (tests chunked streaming)
  const pad = Buffer.alloc(4 * 1024 * 1024, 0x20);
  const tail = Buffer.from(`{"token":"${secretUtf16}"}`, "utf16le");
  fs.writeFileSync(path.join(distDir, "assets", "large-bundle.json"), Buffer.concat([pad, tail]));

  const expectedSourceRules = new Set([
    "TB-001",
    "TB-002",
    "TB-003",
    "TB-005",
    "TB-006",
    "TB-009",
    "RT-003",
    "RT-005",
    "PKG-001",
    "PKG-002",
    "PKG-003",
    "PKG-004",
    "PKG-005",
    "PKG-006",
    "PKG-007",
    "SEC-001",
  ]);
  const expectedDistRules = new Set([
    "DIST-001",
    "DIST-002",
    "DIST-003",
    "DIST-004",
    "DIST-005",
    "DIST-007",
    "DIST-009",
    "SEC-001",
  ]);

  return { srcDir, distDir, expectedSourceRules, expectedDistRules, secrets: [secretUtf8, secretUtf16] };
}

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "hardenship-bench-"));
try {
  const { srcDir, distDir, expectedSourceRules, expectedDistRules, secrets } = createBenchmarkCorpus(tmpRoot);

  const t0 = performance.now();
  const surface = mapSecuritySurface(srcDir);
  const mapMs = performance.now() - t0;

  const t1 = performance.now();
  const srcReport = scanSource(srcDir);
  const scanMs = performance.now() - t1;

  const t2 = performance.now();
  const distReport = auditDist(distDir, { productPackages: ["acmeapp"] });
  const distMs = performance.now() - t2;

  const foundSrc = new Set(srcReport.findings.map((f) => f.ruleId));
  const foundDist = new Set(distReport.findings.map((f) => f.ruleId));

  const srcTP = [...expectedSourceRules].filter((r) => foundSrc.has(r)).length;
  const srcFN = [...expectedSourceRules].filter((r) => !foundSrc.has(r));
  const srcFPOnClean = srcReport.findings.filter((f) => f.file.startsWith("clean-controls/"));

  const distTP = [...expectedDistRules].filter((r) => foundDist.has(r)).length;
  const distFN = [...expectedDistRules].filter((r) => !foundDist.has(r));

  const allSerialized = JSON.stringify({ srcReport, distReport });
  const leakedSecrets = secrets.filter((s) => allSerialized.includes(s));

  const metrics = {
    sourceCorpus: {
      filesScanned: srcReport.stats.scannedFiles,
      cleanControlFiles: 40,
      mapDurationMs: Number(mapMs.toFixed(1)),
      scanDurationMs: Number(scanMs.toFixed(1)),
      throughputFilesPerSec: Math.round((srcReport.stats.scannedFiles / Math.max(scanMs, 0.1)) * 1000),
      expectedRules: expectedSourceRules.size,
      detectedRules: srcTP,
      recallPct: Number(((srcTP / expectedSourceRules.size) * 100).toFixed(1)),
      missedRules: srcFN,
      falsePositivesOnCleanControls: srcFPOnClean.length,
      precisionOnCorpusPct: Number(
        (((srcReport.findings.length - srcFPOnClean.length) / Math.max(srcReport.findings.length, 1)) * 100).toFixed(1)
      ),
      discoveredRoutes: surface.entryPoints.total,
    },
    distCorpus: {
      packagedFiles: distReport.stats.totalFiles,
      distDurationMs: Number(distMs.toFixed(1)),
      expectedRules: expectedDistRules.size,
      detectedRules: distTP,
      recallPct: Number(((distTP / expectedDistRules.size) * 100).toFixed(1)),
      missedRules: distFN,
      large4MBChunkedUtf16Detected: distReport.findings.some(
        (f) => f.file === "assets/large-bundle.json" && f.ruleId === "SEC-001"
      ),
    },
    secretRedaction: {
      rawSecretsInjected: secrets.length,
      rawSecretsLeakedInOutput: leakedSecrets.length,
      pass: leakedSecrets.length === 0,
    },
  };

  console.log(JSON.stringify(metrics, null, 2));
  if (srcFN.length > 0 || distFN.length > 0 || srcFPOnClean.length > 0 || leakedSecrets.length > 0) {
    process.exitCode = 1;
  }
} finally {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
}
