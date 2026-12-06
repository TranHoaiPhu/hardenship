import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import hardenshipPiExtension from "../extensions/pi-hardenship.js";
import { PACKAGE_ROOT } from "../src/installer/harnesses.js";

test("Pi extension registers 4 tools and 3 commands and executes cleanly", async () => {
  const tools = new Map();
  const commands = new Map();
  const fakePi = {
    registerTool(tool) {
      tools.set(tool.name, tool);
    },
    registerCommand(name, cmd) {
      commands.set(name, cmd);
    },
  };

  hardenshipPiExtension(fakePi);

  assert.deepEqual(
    [...tools.keys()].sort(),
    ["hardenship_dist", "hardenship_map", "hardenship_plan", "hardenship_scan"]
  );
  assert.deepEqual(
    [...commands.keys()].sort(),
    ["hardenship-dist", "hardenship-map", "hardenship-scan"]
  );

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "hardenship-pi-"));
  const distDir = path.join(tmp, "dist");
  try {
    fs.mkdirSync(distDir, { recursive: true });
    fs.writeFileSync(path.join(tmp, "vite.config.ts"), "export default { build: { sourcemap: true } };");
    fs.writeFileSync(path.join(distDir, "app.js.map"), "{}");

    const ctx = { cwd: tmp, ui: { notifications: [], notify(msg, lvl) { this.notifications.push({ msg, lvl }); } } };

    const mapRes = await tools.get("hardenship_map").execute("1", {}, null, null, ctx);
    assert.ok(mapRes.content[0].text.includes("HardenShip Security Surface Map"));

    const scanRes = await tools.get("hardenship_scan").execute("2", {}, null, null, ctx);
    assert.ok(scanRes.content[0].text.includes("PKG-001"));
    assert.equal(scanRes.details.summary.high, 1);

    const distRes = await tools.get("hardenship_dist").execute("3", { path: "dist" }, null, null, ctx);
    assert.ok(distRes.content[0].text.includes("DIST-001"));

    const planRes = await tools.get("hardenship_plan").execute("4", { distPath: "dist" }, null, null, ctx);
    assert.ok(planRes.content[0].text.includes("Layer 0: Trust Boundaries"));

    const tmRes = await tools.get("hardenship_plan").execute("5", { mode: "threat-model" }, null, null, ctx);
    assert.ok(tmRes.content[0].text.includes("## STRIDE Matrix"));

    await commands.get("hardenship-scan").handler("", ctx);
    await commands.get("hardenship-map").handler("", ctx);
    await commands.get("hardenship-dist").handler("dist", ctx);
    assert.equal(ctx.ui.notifications.length, 3);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Claude Code SessionStart hook prints hookSpecificOutput JSON context", () => {
  const hookPath = path.join(PACKAGE_ROOT, "hooks", "session-context.js");
  const env = { ...process.env };
  delete env.PLUGIN_ROOT;
  delete env.CURSOR_PLUGIN_ROOT;
  const out = execFileSync(process.execPath, [hookPath], { encoding: "utf8", env });
  const parsed = JSON.parse(out);
  assert.deepEqual(Object.keys(parsed), ["hookSpecificOutput"]);
  assert.equal(parsed.hookSpecificOutput.hookEventName, "SessionStart");
  assert.equal(typeof parsed.hookSpecificOutput.additionalContext, "string");
  assert.ok(parsed.hookSpecificOutput.additionalContext.includes("hardenship-audit"));
});

test("Antigravity SessionStart hook stays quiet on unrelated repos and injects steps when markers exist", () => {
  const hookPath = path.join(PACKAGE_ROOT, "hooks", "session-context.js");
  const env = { ...process.env, PLUGIN_ROOT: PACKAGE_ROOT };
  delete env.CLAUDE_PLUGIN_ROOT;
  delete env.CURSOR_PLUGIN_ROOT;

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "hardenship-agy-hook-"));
  try {
    const cleanOut = execFileSync(process.execPath, [hookPath], {
      encoding: "utf8",
      env,
      input: JSON.stringify({ cwd: tmp }),
    });
    assert.deepEqual(JSON.parse(cleanOut), {});

    fs.writeFileSync(path.join(tmp, ".hardenshipignore"), "dist/\n");
    const activeOut = execFileSync(process.execPath, [hookPath], {
      encoding: "utf8",
      env,
      input: JSON.stringify({ workspacePaths: [tmp] }),
    });
    const active = JSON.parse(activeOut);
    assert.ok(Array.isArray(active.injectSteps) && active.injectSteps.length === 1);
    assert.match(active.injectSteps[0].systemMessage.systemMessage, /\.hardenshipignore/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Cursor SessionStart hook prints additional_context JSON", () => {
  const hookPath = path.join(PACKAGE_ROOT, "hooks", "session-context.js");
  const out = execFileSync(process.execPath, [hookPath, "--cursor"], { encoding: "utf8" });
  const parsed = JSON.parse(out);
  assert.deepEqual(Object.keys(parsed), ["additional_context"]);
  assert.ok(parsed.additional_context.includes("hardenship-audit"));
});
