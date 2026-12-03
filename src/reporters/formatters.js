import { TOOL_NAME, TOOL_URI, TOOL_VERSION } from "../constants.js";

function sarifLevel(severity) {
  if (severity === "critical" || severity === "high") {
    return "error";
  }
  if (severity === "medium") {
    return "warning";
  }
  return "note";
}

function sarifSecuritySeverity(severity) {
  switch (severity) {
    case "critical":
      return "9.5";
    case "high":
      return "8.0";
    case "medium":
      return "5.5";
    case "low":
      return "3.0";
    default:
      return "1.0";
  }
}

export function formatSarif(report) {
  const rulesMap = new Map();
  for (const item of report.findings) {
    if (!rulesMap.has(item.ruleId)) {
      rulesMap.set(item.ruleId, {
        id: item.ruleId,
        name: item.ruleId,
        shortDescription: { text: item.title },
        fullDescription: { text: item.remediation || item.title },
        help: {
          text: item.remediation || item.title,
          markdown: `**${item.title}**\n\n${item.remediation || ""}`,
        },
        defaultConfiguration: {
          level: sarifLevel(item.severity),
        },
        properties: {
          tags: [
            "security",
            item.category,
            item.cwe ? `external/cwe/${item.cwe.toLowerCase()}` : null,
            item.owasp ? `owasp/${item.owasp}` : null,
          ].filter(Boolean),
          "security-severity": sarifSecuritySeverity(item.severity),
        },
      });
    }
  }

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: TOOL_VERSION,
            informationUri: TOOL_URI,
            rules: [...rulesMap.values()],
          },
        },
        results: report.findings.map((item) => ({
          ruleId: item.ruleId,
          level: sarifLevel(item.severity),
          message: { text: `${item.detail} Remediation: ${item.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: item.file },
                region: { startLine: Math.max(1, item.line || 1) },
              },
            },
          ],
        })),
      },
    ],
  };

  return `${JSON.stringify(sarif, null, 2)}\n`;
}

export function formatJson(data) {
  return `${JSON.stringify(data, null, 2)}\n`;
}

export function formatReportTerminal(report) {
  const lines = [];
  const header = report.mode === "dist-audit" ? "HardenShip Release Artifact Audit" : "HardenShip Source Security Scan";
  lines.push(`${header} v${report.version}`);
  lines.push(`Target: ${report.target}`);
  if (report.stacks && report.stacks.length > 0) {
    lines.push(`Detected stacks: ${report.stacks.join(", ")}`);
  }
  if (report.mode === "source-scan") {
    lines.push(`Scanned ${report.stats.scannedFiles} file(s) in ${report.stats.durationMs}ms`);
  } else {
    lines.push(
      `Audited ${report.stats.totalFiles} packaged file(s) (${report.stats.textFilesScanned} text/config scanned) in ${report.stats.durationMs}ms`
    );
    lines.push(
      `Integrity manifest: ${report.stats.hasIntegrityManifest ? "present" : "missing"} | Detached signature: ${report.stats.hasDetachedSignature ? "present" : "missing"}`
    );
  }
  lines.push(
    `Score: ${report.score}/100 | Critical: ${report.summary.critical} | High: ${report.summary.high} | Medium: ${report.summary.medium} | Low: ${report.summary.low}`
  );

  if (report.findings.length === 0) {
    lines.push("");
    lines.push("Result: PASS (0 findings).");
    return `${lines.join("\n")}\n`;
  }

  lines.push("");
  lines.push("Findings:");
  for (const f of report.findings) {
    const loc = f.line > 1 ? `${f.file}:${f.line}` : f.file;
    lines.push(`  [${f.severity.toUpperCase()}] ${f.ruleId} ${loc} - ${f.title}`);
    lines.push(`    Detail: ${f.detail}`);
    lines.push(`    Fix:    ${f.remediation}`);
  }
  return `${lines.join("\n")}\n`;
}

export function formatReportMarkdown(report) {
  const lines = [];
  const title = report.mode === "dist-audit" ? "# HardenShip Release Artifact Audit" : "# HardenShip Source Security Scan";
  lines.push(title);
  lines.push("");
  lines.push(`- **Target**: \`${report.target}\``);
  if (report.stacks && report.stacks.length > 0) {
    lines.push(`- **Detected Stacks**: ${report.stacks.map((s) => `\`${s}\``).join(", ")}`);
  }
  lines.push(`- **Hardening Score**: **${report.score}/100**`);
  lines.push(
    `- **Findings**: ${report.summary.critical} critical, ${report.summary.high} high, ${report.summary.medium} medium, ${report.summary.low} low`
  );
  lines.push("");

  if (report.findings.length === 0) {
    lines.push("No issues detected.");
    return `${lines.join("\n")}\n`;
  }

  lines.push("| Severity | Rule | Location | Issue | CWE |");
  lines.push("| --- | --- | --- | --- | --- |");
  for (const f of report.findings) {
    const loc = f.line > 1 ? `\`${f.file}:${f.line}\`` : `\`${f.file}\``;
    lines.push(`| ${f.severity.toUpperCase()} | \`${f.ruleId}\` | ${loc} | ${f.title} | ${f.cwe || "-"} |`);
  }

  lines.push("");
  lines.push("## Remediation Details");
  lines.push("");
  for (const f of report.findings) {
    const loc = f.line > 1 ? `${f.file}:${f.line}` : f.file;
    lines.push(`- **${f.ruleId}** (\`${loc}\`, ${f.severity.toUpperCase()}): ${f.detail} **Fix:** ${f.remediation}`);
  }

  return `${lines.join("\n")}\n`;
}

export function formatPlanMarkdown(plan) {
  const lines = [];
  lines.push("# HardenShip 5-Layer Hardening Plan");
  lines.push("");
  lines.push(`- **Repository**: \`${plan.target}\``);
  lines.push(`- **Detected Stacks**: ${plan.stacks.length > 0 ? plan.stacks.map((s) => `\`${s}\``).join(", ") : "generic"}`);
  lines.push(`- **Source Hardening Score**: **${plan.sourceScore}/100**`);
  if (plan.distScore !== null) {
    lines.push(`- **Release Artifact Score**: **${plan.distScore}/100**`);
  }
  lines.push("");
  lines.push("> **Core Rule:** Obfuscation raises reverse-engineering cost; only a trust boundary keeps a secret.");
  lines.push("");

  for (const layer of plan.layers) {
    lines.push(`## ${layer.name}`);
    lines.push("");
    lines.push(`*${layer.principle}*`);
    lines.push("");
    if (layer.findingsCount > 0) {
      lines.push(`### Active Findings (${layer.findingsCount})`);
      lines.push("");
      for (const f of layer.findings) {
        const loc = f.line > 1 ? `${f.file}:${f.line}` : f.file;
        lines.push(`- **[${f.severity.toUpperCase()}] ${f.ruleId}** \`${loc}\`: ${f.title}`);
      }
      lines.push("");
    }
    lines.push("### Planned Controls");
    lines.push("");
    for (const action of layer.actions) {
      lines.push(`- [ ] ${action}`);
    }
    lines.push("");
  }

  return `${lines.join("\n")}\n`;
}
