#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { TOOL_VERSION } from "../src/constants.js";
import { scanSource, exceedsThreshold } from "../src/scanner/source-scan.js";
import { mapSecuritySurface } from "../src/scanner/surface-map.js";
import { auditDist } from "../src/scanner/dist-audit.js";
import { SECRET_PATTERNS, SOURCE_RULES } from "../src/scanner/rules.js";
import { buildHardeningPlan } from "../src/planner/hardening-plan.js";
import { buildThreatModel } from "../src/planner/threat-model.js";
import {
  formatJson,
  formatPlanMarkdown,
  formatReportMarkdown,
  formatReportTerminal,
  formatSarif,
  formatSurfaceMapTerminal,
  formatThreatModelMarkdown,
} from "../src/reporters/formatters.js";
import {
  HARNESS_TARGETS,
  PACKAGE_ROOT,
  installSkills,
} from "../src/installer/harnesses.js";
import { validatePluginRepository } from "../src/validator/plugin-check.js";
import { startMcpServer } from "../src/mcp/server.js";

const HELP_TEXT = `hardenship v${TOOL_VERSION}
Defensive source-code security scanner, release-artifact gate, and layered hardening planner.

Usage:
  hardenship map [dir] [options]         Map trust-boundary zones, API/IPC routes, and posture
  hardenship scan [dir] [options]        Scan source code for trust-boundary, secret, and build gaps
  hardenship dist <dir> [options]        Audit a release/dist folder for leaked artifacts and secrets
  hardenship threat-model [dir] [opts]   Generate a repository-grounded STRIDE threat model
  hardenship plan [dir] [options]        Generate a stack-aware 5-layer defense-in-depth hardening plan
  hardenship install [options]           Install agent skills into supported coding-agent harnesses
  hardenship rules [--format json]       List all built-in static rules and CWE mappings
  hardenship doctor [dir]                Validate multi-harness plugin manifests and skills
  hardenship mcp                         Run as a line-delimited JSON-RPC 2.0 stdio MCP server

Common options:
  --format <text|json|markdown|sarif>    Output format (default: text)
  -o, --out <file>                       Write report output to a file
  --fail-on <critical|high|medium|low|none>
                                         Exit code 1 if findings meet/exceed severity (default: none)
  --ignore <glob>                        Extra ignore glob pattern (repeatable)
  --product-package <name>               Python product package name for dist bytecode check (repeatable)
  --dist <dir>                           Include dist audit when generating a hardening plan
  --skip-integrity-check                 Skip DIST-008/DIST-009 checksum manifest checks on dist
  --include-tests                        Apply all rules to test/example/docs trees (default: secrets only)
  --agent <name>                         Harness target for install (repeatable; or "all")
  --scope <project|user>                 Install destination scope (default: project)
  --dry-run                              Preview skill installation paths without writing files
  --list                                 List supported harnesses and native install commands
  --mcp                                  Run as a stdio MCP server
  -v, --version                          Show version
  -h, --help                             Show help
`;

const FAIL_ON_LEVELS = ["critical", "high", "medium", "low", "none"];

const COMMAND_FORMATS = {
  map: ["text", "json"],
  scan: ["text", "json", "markdown", "md", "sarif"],
  dist: ["text", "json", "markdown", "md", "sarif"],
  "threat-model": ["text", "markdown", "md", "json"],
  plan: ["text", "markdown", "md", "json"],
  install: ["text", "json"],
  rules: ["text", "json"],
  doctor: ["text", "json"],
  mcp: ["text", "json"],
};

const VALUE_FLAGS = new Map([
  ["--format", "format"],
  ["-o", "out"],
  ["--out", "out"],
  ["--fail-on", "failOn"],
  ["--ignore", "ignore"],
  ["--product-package", "productPackages"],
  ["--dist", "dist"],
  ["--agent", "agents"],
  ["--scope", "scope"],
]);

const LOWERCASE_FLAGS = new Set(["format", "failOn", "agents", "scope"]);

export function parseArgs(argv) {
  const positionals = [];
  const flags = {
    format: "text",
    out: "",
    failOn: "none",
    ignore: [],
    productPackages: [],
    dist: "",
    skipIntegrityCheck: false,
    includeTests: false,
    agents: [],
    scope: "project",
    dryRun: false,
    list: false,
    mcp: false,
    help: false,
    version: false,
  };

  let formatSet = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--") {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    const eq = arg.startsWith("--") ? arg.indexOf("=") : -1;
    const name = eq > 0 ? arg.slice(0, eq) : arg;

    if (VALUE_FLAGS.has(name)) {
      let value;
      if (eq > 0) {
        value = arg.slice(eq + 1);
      } else if (i + 1 < argv.length && !argv[i + 1].startsWith("-")) {
        value = argv[++i];
      }
      if (value === undefined || value === "") {
        throw new Error(`Option ${name} requires a value.`);
      }
      const key = VALUE_FLAGS.get(name);
      const normalized = LOWERCASE_FLAGS.has(key) ? value.toLowerCase() : value;
      if (Array.isArray(flags[key])) {
        flags[key].push(normalized);
      } else {
        flags[key] = normalized;
      }
      if (key === "format") {
        formatSet = true;
      }
      continue;
    }
    if (eq > 0) {
      throw new Error(`Option ${name} does not take a value.`);
    }

    if (arg === "-h" || arg === "--help") {
      flags.help = true;
    } else if (arg === "-v" || arg === "--version") {
      flags.version = true;
    } else if (arg === "--skip-integrity-check") {
      flags.skipIntegrityCheck = true;
    } else if (arg === "--include-tests") {
      flags.includeTests = true;
    } else if (arg === "--dry-run") {
      flags.dryRun = true;
    } else if (arg === "--list") {
      flags.list = true;
    } else if (arg === "--mcp") {
      flags.mcp = true;
    } else if (arg.startsWith("-") && arg !== "-") {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }

  const command = positionals[0] || "";
  if (!FAIL_ON_LEVELS.includes(flags.failOn)) {
    throw new Error(`Invalid --fail-on "${flags.failOn}". Use one of: ${FAIL_ON_LEVELS.join(", ")}.`);
  }
  const allowedFormats = COMMAND_FORMATS[command];
  if (formatSet && allowedFormats && !allowedFormats.includes(flags.format)) {
    throw new Error(`Invalid --format "${flags.format}" for "${command}". Use one of: ${allowedFormats.join(", ")}.`);
  }

  return { command, args: positionals.slice(1), flags };
}

function writeOutput(text, outPath) {
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, text, "utf8");
    process.stderr.write(`Written report to ${resolved}\n`);
    return;
  }
  process.stdout.write(text);
}

function renderReport(report, format) {
  switch (format) {
    case "json":
      return formatJson(report);
    case "markdown":
    case "md":
      return formatReportMarkdown(report);
    case "sarif":
      return formatSarif(report);
    default:
      return formatReportTerminal(report);
  }
}

function runRulesCommand(format) {
  const seen = new Set();
  const catalog = [];
  for (const s of SECRET_PATTERNS) {
    if (!seen.has(`${s.id}:${s.name}`)) {
      seen.add(`${s.id}:${s.name}`);
      catalog.push({ id: s.id, severity: s.severity, category: "secrets", cwe: s.cwe, title: s.name });
    }
  }
  for (const r of SOURCE_RULES) {
    catalog.push({ id: r.id, severity: r.severity, category: r.category, cwe: r.cwe, title: r.title });
  }
  if (format === "json") {
    return formatJson(catalog);
  }
  const lines = ["Rule ID  | Severity | Category       | CWE     | Description", "---------|----------|----------------|---------|------------"];
  for (const row of catalog) {
    lines.push(
      `${row.id.padEnd(8)} | ${row.severity.toUpperCase().padEnd(8)} | ${row.category.padEnd(14)} | ${(row.cwe || "-").padEnd(7)} | ${row.title}`
    );
  }
  return `${lines.join("\n")}\n`;
}

function runInstallCommand(flags) {
  if (flags.list) {
    const lines = ["Supported coding-agent harnesses:", ""];
    for (const [key, info] of Object.entries(HARNESS_TARGETS)) {
      lines.push(`  ${key.padEnd(12)} ${info.name}`);
      lines.push(`               Project dir: ${info.projectDir}`);
      lines.push(`               Native:      ${info.nativeInstall}`);
    }
    return `${lines.join("\n")}\n`;
  }

  let selected = flags.agents.length > 0 ? flags.agents : ["agents"];
  if (selected.includes("all")) {
    selected = Object.keys(HARNESS_TARGETS);
  }
  if (!["project", "user"].includes(flags.scope)) {
    throw new Error(`Invalid --scope "${flags.scope}". Use "project" or "user".`);
  }

  const result = installSkills({
    agents: selected,
    scope: flags.scope,
    dryRun: flags.dryRun,
  });

  if (flags.format === "json") {
    return formatJson(result);
  }

  const lines = [
    flags.dryRun
      ? `Dry run (${result.scope} scope): would install ${result.skills.length} skill(s)`
      : `Installed ${result.skills.length} HardenShip skill(s) (${result.scope} scope):`,
  ];
  for (const act of result.actions) {
    lines.push(`  [${act.agent}] ${act.skill} -> ${act.destDir}`);
  }
  return `${lines.join("\n")}\n`;
}

export function main(argv = process.argv.slice(2)) {
  try {
    const { command, args, flags } = parseArgs(argv);

    if (flags.version) {
      process.stdout.write(`${TOOL_VERSION}\n`);
      return 0;
    }
    if (flags.mcp || command === "mcp") {
      startMcpServer();
      return 0;
    }
    if (flags.help || !command) {
      process.stdout.write(HELP_TEXT);
      return 0;
    }

    if (command === "map") {
      const target = args[0] || ".";
      const surface = mapSecuritySurface(target, { ignore: flags.ignore });
      const rendered = flags.format === "json" ? formatJson(surface) : formatSurfaceMapTerminal(surface);
      writeOutput(rendered, flags.out);
      return 0;
    }

    if (command === "scan") {
      const target = args[0] || ".";
      const report = scanSource(target, { ignore: flags.ignore, includeTests: flags.includeTests });
      writeOutput(renderReport(report, flags.format), flags.out);
      return exceedsThreshold(report.findings, flags.failOn) ? 1 : 0;
    }

    if (command === "threat-model") {
      const target = args[0] || ".";
      const model = buildThreatModel(target, {
        ignore: flags.ignore,
        includeTests: flags.includeTests,
        distDir: flags.dist || undefined,
        productPackages: flags.productPackages,
      });
      const rendered = flags.format === "json" ? formatJson(model) : formatThreatModelMarkdown(model);
      writeOutput(rendered, flags.out);
      return 0;
    }

    if (command === "dist") {
      if (!args[0]) {
        throw new Error("`hardenship dist <dir>` requires a distribution directory path.");
      }
      const report = auditDist(args[0], {
        ignore: flags.ignore,
        productPackages: flags.productPackages,
        skipIntegrityCheck: flags.skipIntegrityCheck,
      });
      writeOutput(renderReport(report, flags.format), flags.out);
      return exceedsThreshold(report.findings, flags.failOn) ? 1 : 0;
    }

    if (command === "plan") {
      const target = args[0] || ".";
      const plan = buildHardeningPlan(target, {
        ignore: flags.ignore,
        includeTests: flags.includeTests,
        distDir: flags.dist || undefined,
        productPackages: flags.productPackages,
      });
      const rendered = flags.format === "json" ? formatJson(plan) : formatPlanMarkdown(plan);
      writeOutput(rendered, flags.out);
      return 0;
    }

    if (command === "install") {
      writeOutput(runInstallCommand(flags), flags.out);
      return 0;
    }

    if (command === "rules") {
      writeOutput(runRulesCommand(flags.format), flags.out);
      return 0;
    }

    if (command === "doctor") {
      const target = args[0] || PACKAGE_ROOT;
      const result = validatePluginRepository(target);
      if (flags.format === "json") {
        writeOutput(formatJson(result), flags.out);
      } else {
        const lines = [
          `HardenShip Plugin Doctor (${result.name || "unknown"}@${result.version || "0.0.0"})`,
          `Verified ${result.checks.length} contract(s).`,
        ];
        if (result.ok) {
          lines.push("Status: PASS");
        } else {
          lines.push(`Status: FAIL (${result.errors.length} error(s))`);
          for (const err of result.errors) {
            lines.push(`  - ${err}`);
          }
        }
        writeOutput(`${lines.join("\n")}\n`, flags.out);
      }
      return result.ok ? 0 : 1;
    }

    throw new Error(`Unknown command "${command}". Run "hardenship --help" for usage.`);
  } catch (err) {
    process.stderr.write(`hardenship error: ${err.message}\n`);
    return 2;
  }
}

function canonicalPath(filePath) {
  try {
    return fs.realpathSync(filePath);
  } catch {
    return path.resolve(filePath);
  }
}

// npm installs bins as symlinks (POSIX) or shims (Windows), and paths may contain spaces or
// percent-encoded characters, so compare canonical filesystem paths, not URL pathnames.
export function isMainModule(argv1, moduleUrl = import.meta.url) {
  if (!argv1) {
    return false;
  }
  const selfPath = canonicalPath(fileURLToPath(moduleUrl));
  const invoked = canonicalPath(path.resolve(argv1));
  if (process.platform === "win32") {
    return invoked.toLowerCase() === selfPath.toLowerCase();
  }
  return invoked === selfPath;
}

if (isMainModule(process.argv[1])) {
  process.stdout.on("error", (err) => {
    if (err.code !== "EPIPE") {
      throw err;
    }
  });
  process.exitCode = main();
}
