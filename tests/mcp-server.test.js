import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { TOOL_VERSION } from "../src/constants.js";
import { PACKAGE_ROOT } from "../src/installer/harnesses.js";
import { MCP_TOOLS, handleMcpRequest } from "../src/mcp/server.js";

const CLI = path.join(PACKAGE_ROOT, "bin", "hardenship.js");
const GH_TOKEN = ["gh", "p_", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"].join("");

function withTempFixture(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hardenship-mcp-"));
  const distDir = path.join(dir, "dist");
  try {
    fs.mkdirSync(distDir, { recursive: true });
    fs.writeFileSync(path.join(dir, "vite.config.ts"), "export default { build: { sourcemap: true } };\n");
    fs.writeFileSync(path.join(dir, "config.py"), `TOKEN = "${GH_TOKEN}"\n`);
    fs.writeFileSync(path.join(distDir, "bundle.js.map"), "{}");
    return fn(dir, distDir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("MCP server handles initialize, ping, notifications, and tools/list", () => {
  const init = handleMcpRequest({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2025-06-18" },
  });
  assert.equal(init.result.protocolVersion, "2025-06-18");
  assert.equal(init.result.serverInfo.name, "hardenship");
  assert.equal(init.result.serverInfo.version, TOOL_VERSION);

  const fallbackInit = handleMcpRequest({
    jsonrpc: "2.0",
    id: 2,
    method: "initialize",
    params: { protocolVersion: "1999-01-01" },
  });
  assert.equal(fallbackInit.result.protocolVersion, "2025-06-18");

  assert.deepEqual(handleMcpRequest({ jsonrpc: "2.0", id: 3, method: "ping" }).result, {});
  assert.equal(handleMcpRequest({ jsonrpc: "2.0", method: "notifications/initialized" }), null);

  const list = handleMcpRequest({ jsonrpc: "2.0", id: 4, method: "tools/list" });
  const names = list.result.tools.map((t) => t.name).sort();
  assert.deepEqual(names, [
    "hardenship_dist",
    "hardenship_map",
    "hardenship_plan",
    "hardenship_scan",
    "hardenship_threat_model",
  ]);
  for (const tool of MCP_TOOLS) {
    assert.equal(tool.annotations.readOnlyHint, true);
    assert.equal(tool.inputSchema.type, "object");
    assert.equal(tool.inputSchema.additionalProperties, false);
  }
});

test("MCP tools execute cleanly, redact secrets, and report errors cleanly", () => {
  withTempFixture((dir, distDir) => {
    const mapRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "hardenship_map", arguments: { path: dir } },
    });
    assert.ok(mapRes.result.content[0].text.includes("HardenShip Security Surface Map"));

    const scanRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "hardenship_scan", arguments: { path: dir, format: "sarif" } },
    });
    const scanText = scanRes.result.content[0].text;
    assert.equal(scanText.includes(GH_TOKEN), false);
    assert.equal(JSON.stringify(scanRes.result.structuredContent).includes(GH_TOKEN), false);
    assert.ok(JSON.parse(scanText).runs[0].results.length >= 2);

    const distRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "hardenship_dist", arguments: { path: distDir } },
    });
    assert.ok(distRes.result.content[0].text.includes("DIST-001"));

    const tmRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "hardenship_threat_model", arguments: { path: dir, distPath: distDir } },
    });
    assert.ok(tmRes.result.content[0].text.includes("## STRIDE Matrix"));

    const planRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "hardenship_plan", arguments: { path: dir, distPath: distDir } },
    });
    assert.ok(planRes.result.content[0].text.includes("Layer 0: Trust Boundaries"));

    const unknownTool = handleMcpRequest({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "nonexistent_tool", arguments: {} },
    });
    assert.equal(unknownTool.error.code, -32601);

    const missingDir = handleMcpRequest({
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: { name: "hardenship_scan", arguments: { path: path.join(dir, "does-not-exist") } },
    });
    assert.equal(missingDir.result.isError, true);
    assert.match(missingDir.result.content[0].text, /does not exist/i);

    const missingDistArg = handleMcpRequest({
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: { name: "hardenship_dist", arguments: {} },
    });
    assert.equal(missingDistArg.result.isError, true);
  });
});

test("CLI --mcp serves newline-delimited JSON-RPC over stdio", () => {
  withTempFixture((dir) => {
    const input = [
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25" } }),
      JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
      JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "hardenship_scan", arguments: { path: dir } } }),
      "{not valid json",
    ].join("\n") + "\n";

    const res = spawnSync(process.execPath, [CLI, "--mcp"], { input, encoding: "utf8" });
    assert.equal(res.status, 0, res.stderr);
    const lines = res.stdout.trim().split(/\r?\n/).map((line) => JSON.parse(line));
    assert.equal(lines.length, 4);
    assert.equal(lines[0].result.protocolVersion, "2025-11-25");
    assert.equal(lines[1].result.tools.length, 5);
    assert.equal(JSON.stringify(lines[2]).includes(GH_TOKEN), false);
    assert.ok(lines[2].result.content[0].text.includes("SEC-001"));
    assert.equal(lines[3].error.code, -32700);
  });
});
