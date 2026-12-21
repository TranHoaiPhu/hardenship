import path from "node:path";
import process from "node:process";
import { createInterface } from "node:readline";
import { TOOL_NAME, TOOL_VERSION } from "../constants.js";
import { scanSource } from "../scanner/source-scan.js";
import { mapSecuritySurface } from "../scanner/surface-map.js";
import { auditDist } from "../scanner/dist-audit.js";
import { buildHardeningPlan } from "../planner/hardening-plan.js";
import { buildThreatModel } from "../planner/threat-model.js";
import {
  formatJson,
  formatPlanMarkdown,
  formatReportMarkdown,
  formatReportTerminal,
  formatSarif,
  formatSurfaceMapTerminal,
  formatThreatModelMarkdown,
} from "../reporters/formatters.js";

const SUPPORTED_PROTOCOL_VERSIONS = [
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
];
const DEFAULT_PROTOCOL_VERSION = "2025-06-18";
const SERVER_INFO = { name: TOOL_NAME, version: TOOL_VERSION };

const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export const MCP_TOOLS = [
  {
    name: "hardenship_map",
    description:
      "Map a repository's security surface: trust-boundary zones (auth/crypto, API/IPC, packaging, CI, client UI), HTTP/IPC entry points, and signing/CI posture.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Target repository directory (defaults to current working directory).",
        },
        ignore: {
          type: "array",
          items: { type: "string" },
          description: "Optional extra ignore glob patterns.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "hardenship_scan",
    description:
      "Scan source code for client-side trust-boundary flaws, UTF-8/UTF-16-LE secret leaks (matched values redacted), packaging gaps, and local IPC/runtime risks.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Target source directory (defaults to current working directory).",
        },
        format: {
          type: "string",
          enum: ["text", "json", "markdown", "sarif"],
          description: "Text rendering format (default: text).",
        },
        includeTests: {
          type: "boolean",
          description: "Apply all rules to test, fixture, example, and docs trees (default: secrets only).",
        },
        ignore: {
          type: "array",
          items: { type: "string" },
          description: "Optional extra ignore glob patterns.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "hardenship_dist",
    description:
      "Audit a built release or dist directory for leaked sourcemaps, debug symbols, credentials, raw source, backups, uncompiled product bytecode, and missing integrity signatures.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      required: ["path"],
      properties: {
        path: {
          type: "string",
          description: "Path to the built distribution or release directory.",
        },
        productPackages: {
          type: "array",
          items: { type: "string" },
          description: "Optional Python product package names to verify zero uncompiled .py/.pyc bytecode shipped.",
        },
        skipIntegrityCheck: {
          type: "boolean",
          description: "Skip DIST-008/DIST-009 integrity manifest and detached signature checks.",
        },
        format: {
          type: "string",
          enum: ["text", "json", "markdown", "sarif"],
          description: "Text rendering format (default: text).",
        },
        ignore: {
          type: "array",
          items: { type: "string" },
          description: "Optional extra ignore glob patterns.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "hardenship_threat_model",
    description:
      "Generate a repository-grounded STRIDE threat model, crown-jewel asset table, trust-boundary diagram, and testable CI security requirements.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Target repository directory (defaults to current working directory).",
        },
        distPath: {
          type: "string",
          description: "Optional built release directory to include in the threat model.",
        },
        includeTests: {
          type: "boolean",
          description: "Apply all source rules to test, example, and docs trees.",
        },
        productPackages: {
          type: "array",
          items: { type: "string" },
          description: "Optional Python product package names for dist bytecode checks.",
        },
        ignore: {
          type: "array",
          items: { type: "string" },
          description: "Optional extra ignore glob patterns.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "hardenship_plan",
    description:
      "Generate a stack-aware 5-layer defense-in-depth hardening plan with concrete compiler flags, boundary refactors, and runnable verification gates.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Target repository directory (defaults to current working directory).",
        },
        distPath: {
          type: "string",
          description: "Optional built release directory to include in the hardening plan.",
        },
        includeTests: {
          type: "boolean",
          description: "Apply all source rules to test, example, and docs trees.",
        },
        productPackages: {
          type: "array",
          items: { type: "string" },
          description: "Optional Python product package names for dist bytecode checks.",
        },
        ignore: {
          type: "array",
          items: { type: "string" },
          description: "Optional extra ignore glob patterns.",
        },
      },
      additionalProperties: false,
    },
  },
];

function normalizeStringArray(raw) {
  if (!Array.isArray(raw)) {
    return [];
  }
  return raw
    .filter((entry) => typeof entry === "string" && entry.trim())
    .map((entry) => entry.trim());
}

function resolveTarget(rawPath) {
  if (typeof rawPath === "string" && rawPath.trim()) {
    return path.resolve(process.cwd(), rawPath.trim());
  }
  return process.cwd();
}

function renderReport(report, format) {
  switch (format) {
    case "json":
      return formatJson(report);
    case "markdown":
      return formatReportMarkdown(report);
    case "sarif":
      return formatSarif(report);
    default:
      return formatReportTerminal(report);
  }
}

export function handleMcpRequest(request) {
  if (!request || typeof request !== "object") {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid Request" },
    };
  }
  const { id, method, params } = request;
  if (id === undefined) {
    return null;
  }

  if (method === "initialize") {
    const requested = typeof params?.protocolVersion === "string" ? params.protocolVersion : "";
    const negotiated = SUPPORTED_PROTOCOL_VERSIONS.includes(requested)
      ? requested
      : DEFAULT_PROTOCOL_VERSION;
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: negotiated,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    };
  }

  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (method === "tools/list") {
    return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
  }

  if (method === "tools/call") {
    const toolName = typeof params?.name === "string" ? params.name : "";
    const args = params?.arguments && typeof params.arguments === "object" ? params.arguments : {};

    try {
      if (toolName === "hardenship_map") {
        const target = resolveTarget(args.path);
        const surface = mapSecuritySurface(target, { ignore: normalizeStringArray(args.ignore) });
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: formatSurfaceMapTerminal(surface) }],
            structuredContent: surface,
          },
        };
      }

      if (toolName === "hardenship_scan") {
        const target = resolveTarget(args.path);
        const report = scanSource(target, {
          includeTests: args.includeTests === true,
          ignore: normalizeStringArray(args.ignore),
        });
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: renderReport(report, args.format) }],
            structuredContent: report,
          },
        };
      }

      if (toolName === "hardenship_dist") {
        if (typeof args.path !== "string" || !args.path.trim()) {
          throw new Error("hardenship_dist requires a non-empty 'path' argument.");
        }
        const target = resolveTarget(args.path);
        const report = auditDist(target, {
          ignore: normalizeStringArray(args.ignore),
          productPackages: normalizeStringArray(args.productPackages),
          skipIntegrityCheck: args.skipIntegrityCheck === true,
        });
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: renderReport(report, args.format) }],
            structuredContent: report,
          },
        };
      }

      if (toolName === "hardenship_threat_model") {
        const target = resolveTarget(args.path);
        const distDir =
          typeof args.distPath === "string" && args.distPath.trim()
            ? resolveTarget(args.distPath)
            : undefined;
        const model = buildThreatModel(target, {
          ignore: normalizeStringArray(args.ignore),
          includeTests: args.includeTests === true,
          distDir,
          productPackages: normalizeStringArray(args.productPackages),
        });
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: formatThreatModelMarkdown(model) }],
            structuredContent: model,
          },
        };
      }

      if (toolName === "hardenship_plan") {
        const target = resolveTarget(args.path);
        const distDir =
          typeof args.distPath === "string" && args.distPath.trim()
            ? resolveTarget(args.distPath)
            : undefined;
        const plan = buildHardeningPlan(target, {
          ignore: normalizeStringArray(args.ignore),
          includeTests: args.includeTests === true,
          distDir,
          productPackages: normalizeStringArray(args.productPackages),
        });
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: formatPlanMarkdown(plan) }],
            structuredContent: plan,
          },
        };
      }

      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Unknown tool: ${toolName}` },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: err instanceof Error ? err.message : String(err) }],
        },
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${String(method)}` },
  };
}

/** Run HardenShip as a line-delimited JSON-RPC 2.0 stdio MCP server. */
export function startMcpServer() {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) {
      return;
    }
    let request;
    try {
      request = JSON.parse(trimmed);
    } catch {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } })}\n`
      );
      return;
    }
    const response = handleMcpRequest(request);
    if (response) {
      process.stdout.write(`${JSON.stringify(response)}\n`);
    }
  });
}
