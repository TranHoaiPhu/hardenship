import path from "node:path";
import { mapSecuritySurface } from "../src/scanner/surface-map.js";
import { scanSource } from "../src/scanner/source-scan.js";
import { auditDist } from "../src/scanner/dist-audit.js";
import { buildHardeningPlan } from "../src/planner/hardening-plan.js";
import { buildThreatModel } from "../src/planner/threat-model.js";
import {
  formatPlanMarkdown,
  formatReportTerminal,
  formatSurfaceMapTerminal,
  formatThreatModelMarkdown,
} from "../src/reporters/formatters.js";

function resolveTarget(inputPath, ctx) {
  const base = (ctx && ctx.cwd) || process.cwd();
  if (!inputPath || !String(inputPath).trim()) {
    return base;
  }
  return path.resolve(base, String(inputPath).trim());
}

// Command handler failures are only logged by the host, so surface them to the user directly.
function safeCommand(handler) {
  return async (args, ctx) => {
    try {
      await handler(typeof args === "string" ? args : "", ctx);
    } catch (err) {
      ctx?.ui?.notify?.(`HardenShip error: ${err && err.message ? err.message : String(err)}`, "error");
    }
  };
}

/**
 * Native Pi coding agent extension for HardenShip.
 * Exposes defensive static-analysis tools directly to the model and slash commands to the TUI.
 */
export default function hardenshipPiExtension(pi) {
  pi.registerTool({
    name: "hardenship_map",
    label: "HardenShip Map",
    description:
      "Map a repository's security surface: trust-boundary zones (auth/crypto, API/IPC, packaging, CI, client UI), HTTP/IPC routes, and signing/CI posture.",
    parameters: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Target repository directory (defaults to current working directory).",
        },
      },
      additionalProperties: false,
    },
    async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
      const target = resolveTarget(params?.path, ctx);
      const surface = mapSecuritySurface(target);
      return {
        content: [{ type: "text", text: formatSurfaceMapTerminal(surface) }],
        details: {
          target: surface.target,
          stacks: surface.stacks,
          entryPoints: surface.entryPoints.total,
          posture: surface.posture,
        },
      };
    },
  });

  pi.registerTool({
    name: "hardenship_scan",
    label: "HardenShip Scan",
    description:
      "Scan source code for trust-boundary flaws, UTF-8/UTF-16-LE secret leaks (redacted), build/packaging gaps, and local IPC/runtime risks.",
    parameters: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Target source directory (defaults to current working directory).",
        },
        format: {
          type: "string",
          enum: ["text", "json"],
          description: "Output format (text or json).",
        },
        includeTests: {
          type: "boolean",
          description: "Apply all rules to test, example, and docs trees (default: secrets only).",
        },
      },
      additionalProperties: false,
    },
    async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
      const target = resolveTarget(params?.path, ctx);
      const report = scanSource(target, { includeTests: params?.includeTests === true });
      const text = params?.format === "json"
        ? JSON.stringify(report, null, 2)
        : formatReportTerminal(report);
      return {
        content: [{ type: "text", text }],
        details: {
          target: report.target,
          score: report.score,
          summary: report.summary,
          stacks: report.stacks,
        },
      };
    },
  });

  pi.registerTool({
    name: "hardenship_dist",
    label: "HardenShip Dist Gate",
    description:
      "Audit a built release/dist directory for leaked sourcemaps, debug symbols, .env/keystores, raw source, backups, uncompiled product bytecode, secrets, and missing integrity signatures.",
    parameters: {
      type: "object",
      required: ["path"],
      properties: {
        path: {
          type: "string",
          description: "Path to the built dist/ or release directory to audit.",
        },
        productPackages: {
          type: "array",
          items: { type: "string" },
          description: "Optional Python product package names to verify zero uncompiled .py/.pyc bytecode shipped.",
        },
      },
      additionalProperties: false,
    },
    async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
      const target = resolveTarget(params?.path, ctx);
      const report = auditDist(target, {
        productPackages: Array.isArray(params?.productPackages)
          ? params.productPackages.filter((p) => typeof p === "string" && p.trim()).map((p) => p.trim())
          : [],
      });
      return {
        content: [{ type: "text", text: formatReportTerminal(report) }],
        details: {
          target: report.target,
          score: report.score,
          summary: report.summary,
          hasIntegrityManifest: report.stats.hasIntegrityManifest,
          hasDetachedSignature: report.stats.hasDetachedSignature,
        },
      };
    },
  });

  pi.registerTool({
    name: "hardenship_plan",
    label: "HardenShip Plan",
    description:
      "Generate either a stack-aware 5-layer defense-in-depth hardening plan or a codebase-grounded STRIDE threat model.",
    parameters: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Target repository directory (defaults to current working directory).",
        },
        distPath: {
          type: "string",
          description: "Optional built release directory to include in the plan or threat model.",
        },
        mode: {
          type: "string",
          enum: ["plan", "threat-model"],
          description: "Generate a 5-layer hardening plan (default) or a STRIDE threat model.",
        },
      },
      additionalProperties: false,
    },
    async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
      const target = resolveTarget(params?.path, ctx);
      const distDir = params?.distPath ? resolveTarget(params.distPath, ctx) : undefined;
      if (params?.mode === "threat-model") {
        const model = buildThreatModel(target, { distDir });
        return {
          content: [{ type: "text", text: formatThreatModelMarkdown(model) }],
          details: { mode: "threat-model", score: model.sourceScore, stacks: model.stacks },
        };
      }
      const plan = buildHardeningPlan(target, { distDir });
      return {
        content: [{ type: "text", text: formatPlanMarkdown(plan) }],
        details: { mode: "plan", score: plan.sourceScore, stacks: plan.stacks },
      };
    },
  });

  pi.registerCommand("hardenship-scan", {
    description: "Run HardenShip defensive source scan on the workspace or given directory",
    handler: safeCommand(async (args, ctx) => {
      const target = resolveTarget(args, ctx);
      const report = scanSource(target);
      const level = report.summary.critical > 0 || report.summary.high > 0 ? "warning" : "info";
      ctx.ui.notify(
        `HardenShip scan (${report.score}/100): ${report.summary.critical} critical, ${report.summary.high} high, ${report.summary.medium} medium, ${report.summary.low} low (${report.stats.scannedFiles} files)`,
        level
      );
    }),
  });

  pi.registerCommand("hardenship-map", {
    description: "Map trust-boundary zones and API/IPC entry points for the workspace",
    handler: safeCommand(async (args, ctx) => {
      const target = resolveTarget(args, ctx);
      const surface = mapSecuritySurface(target);
      ctx.ui.notify(
        `HardenShip map: stacks=[${surface.stacks.join(", ") || "generic"}], routes=${surface.entryPoints.total}, auth=${surface.zones["auth-and-crypto"].count}, build=${surface.zones["packaging-and-build"].count}`,
        "info"
      );
    }),
  });

  pi.registerCommand("hardenship-dist", {
    description: "Audit a release/dist directory for packaging leaks and secrets",
    handler: safeCommand(async (args, ctx) => {
      if (!args.trim()) {
        ctx.ui.notify("Usage: /hardenship-dist <dist-dir>", "warning");
        return;
      }
      const target = resolveTarget(args, ctx);
      const report = auditDist(target);
      const level = report.summary.critical > 0 || report.summary.high > 0 ? "warning" : "info";
      ctx.ui.notify(
        `HardenShip dist (${report.score}/100): ${report.findings.length} finding(s) across ${report.stats.totalFiles} packaged file(s)`,
        level
      );
    }),
  });
}
