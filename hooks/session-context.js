#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import process from "node:process";

const BASE_CONTEXT =
  "HardenShip is active. For defensive security audits, STRIDE threat modeling, release dist gating, 5-layer hardening plans, trust-boundary refactoring, or fix verification, load the matching skill (hardenship-audit, hardenship-threat-model, hardenship-plan, hardenship-dist-gate, hardenship-trust-boundary, or hardenship-verify) and ground every finding with `npx hardenship map`, `scan`, `dist`, or `threat-model`.";

const WORKSPACE_MARKERS = [
  ".hardenshipignore",
  "HARDENING-PLAN.md",
  "THREAT-MODEL.md",
  "hardenship.sarif",
];

function readStdinJsonSafe(timeoutMs = 150) {
  if (process.stdin.isTTY) {
    return Promise.resolve(null);
  }
  return new Promise((resolve) => {
    let settled = false;
    let buffer = "";
    const finish = (raw) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      process.stdin.removeListener("data", onData);
      process.stdin.removeListener("end", onEnd);
      process.stdin.removeListener("error", onError);
      process.stdin.pause();
      if (typeof process.stdin.unref === "function") {
        process.stdin.unref();
      }
      const trimmed = raw.trim();
      if (!trimmed) {
        resolve(null);
        return;
      }
      try {
        resolve(JSON.parse(trimmed));
      } catch {
        resolve(null);
      }
    };
    const onData = (chunk) => {
      buffer += chunk;
      const trimmed = buffer.trim();
      if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
        try {
          JSON.parse(trimmed);
          finish(trimmed);
        } catch {
          // Incomplete JSON payload; wait for remaining chunks or timeout.
        }
      }
    };
    const onEnd = () => finish(buffer);
    const onError = () => finish("");
    const timer = setTimeout(() => finish(buffer), timeoutMs);
    if (typeof timer.unref === "function") {
      timer.unref();
    }
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", onData);
    process.stdin.on("end", onEnd);
    process.stdin.on("error", onError);
    process.stdin.resume();
  });
}

function resolveWorkspaceDir(stdinPayload) {
  if (stdinPayload && typeof stdinPayload === "object") {
    if (typeof stdinPayload.cwd === "string" && stdinPayload.cwd.trim()) {
      return stdinPayload.cwd.trim();
    }
    if (Array.isArray(stdinPayload.workspacePaths) && typeof stdinPayload.workspacePaths[0] === "string") {
      return stdinPayload.workspacePaths[0];
    }
  }
  return process.cwd();
}

function findWorkspaceMarkers(workspaceDir) {
  const found = [];
  for (const name of WORKSPACE_MARKERS) {
    try {
      if (fs.existsSync(path.join(workspaceDir, name))) {
        found.push(name);
      }
    } catch {
      // Ignore unreadable paths.
    }
  }
  return found;
}

const isCursorFlag = process.argv.includes("--cursor");
const isAntigravity =
  !isCursorFlag &&
  Boolean(process.env.PLUGIN_ROOT) &&
  !process.env.CLAUDE_PLUGIN_ROOT &&
  !process.env.CURSOR_PLUGIN_ROOT;
const isCursorOnly = isCursorFlag || (Boolean(process.env.CURSOR_PLUGIN_ROOT) && !process.env.CLAUDE_PLUGIN_ROOT);

if (isAntigravity) {
  const stdinPayload = await readStdinJsonSafe();
  const workspaceDir = resolveWorkspaceDir(stdinPayload);
  const markers = findWorkspaceMarkers(workspaceDir);
  if (markers.length === 0) {
    process.stdout.write("{}\n");
  } else {
    const msg = `HardenShip artifacts detected in this workspace (${markers.join(", ")}). Re-run \`npx hardenship scan .\` or \`npx hardenship dist <dir> --fail-on high\` before shipping changes.`;
    process.stdout.write(
      `${JSON.stringify({
        injectSteps: [
          {
            systemMessage: {
              systemMessage: msg,
            },
          },
        ],
      })}\n`
    );
  }
} else if (isCursorOnly) {
  process.stdout.write(`${JSON.stringify({ additional_context: BASE_CONTEXT })}\n`);
} else {
  process.stdout.write(
    `${JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "SessionStart",
        additionalContext: BASE_CONTEXT,
      },
    })}\n`
  );
}
