#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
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

Common options:
  --format <text|json|markdown|sarif>    Output format (default: text)
  -o, --out <file>                       Write report output to a file
  --fail-on <critical|high|medium|low|none>
                                         Exit code 1 if findings meet/exceed severity (default: none)
  --ignore <glob>                        Extra ignore glob pattern (repeatable)
  --product-package <name>               Python product package name for dist bytecode check (repeatable)
  --dist <dir>                           Include dist audit when generating a hardening plan
  --skip-integrity-check                 Skip DIST-008/DIST-009 checksum manifest checks on dist
  --agent <name>                         Harness target for install (repeatable; or "all")
  --scope <project|user>                 Install destination scope (default: project)
  --dry-run                              Preview skill installation paths without writing files
  --list                                 List supported harnesses and native install commands
  -v, --version                          Show version
  -h, --help                             Show help
`;

function parseArgs(argv) {
  const positionals = [];
  const flags = {
    format: "text",
    out: "",
    failOn: "none",
    ignore: [],
    productPackages: [],
    dist: "",
    skipIntegrityCheck: false,
    agents: [],
    scope: "project",
    dryRun: false,
    list: false,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      flags.help = true;
    } else if (arg === "-v" || arg === "--version") {
      flags.version = true;
    } else if (arg === "--format" && argv[i + 1]) {
      flags.format = argv[++i].toLowerCase();
    } else if ((arg === "-o" || arg === "--out") && argv[i + 1]) {
      flags.out = argv[++i];
    } else if (arg === "--fail-on" && argv[i + 1]) {
      flags.failOn = argv[++i].toLowerCase();
    } else if (arg === "--ignore" && argv[i + 1]) {
      flags.ignore.push(argv[++i]);
    } else if (arg === "--product-package" && argv[i + 1]) {
      flags.productPackages.push(argv[++i]);
    } else if (arg === "--dist" && argv[i + 1]) {
      flags.dist = argv[++i];
    } else if (arg === "--skip-integrity-check") {
      flags.skipIntegrityCheck = true;
    } else if (arg === "--agent" && argv[i + 1]) {
      flags.agents.push(argv[++i].toLowerCase());
    } else if (arg === "--scope" && argv[i + 1]) {
      flags.scope = argv[++i].toLowerCase();
    } else if (arg === "--dry-run") {
      flags.dryRun = true;
    } else if (arg === "--list") {
      flags.list = true;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }

  return { command: positionals[0] || "", args: positionals.slice(1), flags };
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
    case "text":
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
      const report = scanSource(target, { ignore: flags.ignore });
      writeOutput(renderReport(report, flags.format), flags.out);
      return exceedsThreshold(report.findings, flags.failOn) ? 1 : 0;
    }

    if (command === "threat-model") {
      const target = args[0] || ".";
      const model = buildThreatModel(target, {
        ignore: flags.ignore,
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

const invokedPath = process.argv[1] ? path.resolve(process.argv[1]) : "";
const selfPath = path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"));
if (invokedPath === selfPath) {
  process.exitCode = main();
}
