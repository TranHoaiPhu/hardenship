import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { mapSecuritySurface } from "../src/scanner/surface-map.js";
import { scanSource } from "../src/scanner/source-scan.js";
import { buildThreatModel } from "../src/planner/threat-model.js";
import { formatSurfaceMapTerminal, formatThreatModelMarkdown } from "../src/reporters/formatters.js";
import { PACKAGE_ROOT } from "../src/installer/harnesses.js";

const CLI = path.join(PACKAGE_ROOT, "bin", "hardenship.js");

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hardenship-tm-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("maps trust-boundary zones, API routes, posture, and STRIDE threat model", () => {
  withTempDir((dir) => {
    fs.mkdirSync(path.join(dir, "api"), { recursive: true });
    fs.mkdirSync(path.join(dir, "auth"), { recursive: true });
    fs.mkdirSync(path.join(dir, "web"), { recursive: true });

    fs.writeFileSync(
      path.join(dir, "api", "routes.py"),
      [
        "from fastapi import FastAPI",
        "from starlette.responses import JSONResponse",
        "import traceback",
        "app = FastAPI()",
        '@app.get("/api/users")',
        'def get_users(conn, uid): return conn.execute(f"SELECT * FROM users WHERE id = {uid}")',
        '@app.post("/api/fail")',
        'def fail(): return JSONResponse({"trace": traceback.format_exc()})',
      ].join("\n")
    );
    fs.writeFileSync(
      path.join(dir, "auth", "crypto.py"),
      [
        "import hashlib",
        "def weak_hash(password): return hashlib.md5(password.encode()).hexdigest()",
      ].join("\n")
    );
    fs.writeFileSync(path.join(dir, "Dockerfile"), "FROM python:latest\nCOPY . /app\n");
    fs.writeFileSync(path.join(dir, "web", "app.tsx"), "export function App() { return null; }\n");

    const surface = mapSecuritySurface(dir);
    assert.ok(surface.zones["auth-and-crypto"].count >= 1);
    assert.ok(surface.zones["api-and-ipc"].count >= 1);
    assert.ok(surface.zones["packaging-and-build"].count >= 1);
    assert.ok(surface.zones["client-ui"].count >= 1);
    assert.equal(surface.entryPoints.total, 2);
    assert.ok(surface.entryPoints.items.some((e) => e.path === "/api/users" && e.method === "GET"));

    const scan = scanSource(dir);
    const ids = new Set(scan.findings.map((f) => f.ruleId));
    assert.ok(ids.has("TB-009"), "expected TB-009 for SQL f-string interpolation");
    assert.ok(ids.has("TB-010"), "expected TB-010 for md5(password)");
    assert.ok(ids.has("PKG-007"), "expected PKG-007 for Dockerfile :latest");
    assert.ok(ids.has("RT-005"), "expected RT-005 for raw traceback in JSONResponse");

    const tm = buildThreatModel(dir, { surface, sourceReport: scan });
    assert.equal(tm.stride.length, 6);
    const eop = tm.stride.find((s) => s.category === "Elevation of Privilege");
    assert.ok(eop && eop.findings.some((f) => f.ruleId === "TB-009"));

    const term = formatSurfaceMapTerminal(surface);
    assert.ok(term.includes("Trust-Boundary Zones:"));
    const md = formatThreatModelMarkdown(tm);
    assert.ok(md.includes("## STRIDE Matrix"));
    assert.ok(md.includes("TB-009"));

    const cliMap = execFileSync(process.execPath, [CLI, "map", dir], { encoding: "utf8" });
    assert.ok(cliMap.includes("Discovered API/IPC entry points: 2"));
    const cliTm = execFileSync(process.execPath, [CLI, "threat-model", dir], { encoding: "utf8" });
    assert.ok(cliTm.includes("# HardenShip STRIDE & Trust-Boundary Threat Model"));
  });
});
