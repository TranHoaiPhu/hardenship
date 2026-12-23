from __future__ import annotations

import json
import urllib.parse
from typing import Any

from .constants import TOOL_NAME, TOOL_URI, TOOL_VERSION


def _sarif_level(severity: str) -> str:
    if severity in ("critical", "high"):
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def _sarif_security_severity(severity: str) -> str:
    return {
        "critical": "9.5",
        "high": "8.0",
        "medium": "5.5",
        "low": "3.0",
    }.get(severity, "1.0")


def to_sarif_uri(rel_posix: str) -> str:
    value = str(rel_posix or ".").replace("\\", "/")
    return "/".join(urllib.parse.quote(seg, safe="-_.~") for seg in value.split("/"))


def _md_cell(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\r\n", " ").replace("\n", " ")


def format_json(data: Any) -> str:
    return f"{json.dumps(data, indent=2)}\n"


def format_sarif(report: dict[str, Any]) -> str:
    rules_map: dict[str, dict[str, Any]] = {}
    for item in report["findings"]:
        rid = item["ruleId"]
        if rid not in rules_map:
            tags = ["security", item["category"]]
            if item.get("cwe"):
                tags.append(f"external/cwe/{item['cwe'].lower()}")
            if item.get("owasp"):
                tags.append(f"owasp/{item['owasp']}")
            remediation = item.get("remediation") or item["title"]
            rules_map[rid] = {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": item["title"]},
                "fullDescription": {"text": remediation},
                "help": {
                    "text": remediation,
                    "markdown": f"**{item['title']}**\n\n{item.get('remediation', '')}",
                },
                "defaultConfiguration": {"level": _sarif_level(item["severity"])},
                "properties": {
                    "tags": tags,
                    "security-severity": _sarif_security_severity(item["severity"]),
                },
            }

    rules = list(rules_map.values())
    rule_index = {rule["id"]: idx for idx, rule in enumerate(rules)}
    results = [
        {
            "ruleId": item["ruleId"],
            "ruleIndex": rule_index[item["ruleId"]],
            "level": _sarif_level(item["severity"]),
            "message": {"text": f"{item['detail']} Remediation: {item['remediation']}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": to_sarif_uri(item["file"]), "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": max(1, int(item.get("line") or 1))},
                    }
                }
            ],
        }
        for item in report["findings"]
    ]

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "semanticVersion": TOOL_VERSION,
                        "informationUri": TOOL_URI,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return f"{json.dumps(sarif, indent=2)}\n"


def format_report_terminal(report: dict[str, Any]) -> str:
    header = "HardenShip Release Artifact Audit" if report["mode"] == "dist-audit" else "HardenShip Source Security Scan"
    lines = [f"{header} v{report['version']}", f"Target: {report['target']}"]
    stacks = report.get("stacks") or []
    if stacks:
        lines.append(f"Detected stacks: {', '.join(stacks)}")
    stats = report["stats"]
    if report["mode"] == "source-scan":
        secrets_only = f" ({stats['secretsOnlyFiles']} test/example/docs file(s) secrets-only)" if stats.get("secretsOnlyFiles") else ""
        lines.append(f"Scanned {stats['scannedFiles']} file(s){secrets_only} in {stats['durationMs']}ms")
    else:
        lines.append(
            f"Audited {stats['totalFiles']} packaged file(s) ({stats['textFilesScanned']} text/config scanned) in {stats['durationMs']}ms"
        )
        lines.append(
            f"Integrity manifest: {'present' if stats['hasIntegrityManifest'] else 'missing'} | Detached signature: {'present' if stats['hasDetachedSignature'] else 'missing'}"
        )
    s = report["summary"]
    lines.append(
        f"Score: {report['score']}/100 | Critical: {s['critical']} | High: {s['high']} | Medium: {s['medium']} | Low: {s['low']}"
    )
    if not report["findings"]:
        lines.append("")
        lines.append("Result: PASS (0 findings).")
        return "\n".join(lines) + "\n"

    lines.append("")
    lines.append("Findings:")
    for f in report["findings"]:
        loc = f"{f['file']}:{f['line']}" if f["line"] > 1 else f["file"]
        lines.append(f"  [{f['severity'].upper()}] {f['ruleId']} {loc} - {f['title']}")
        lines.append(f"    Detail: {f['detail']}")
        lines.append(f"    Fix:    {f['remediation']}")
    return "\n".join(lines) + "\n"


def format_report_markdown(report: dict[str, Any]) -> str:
    title = "# HardenShip Release Artifact Audit" if report["mode"] == "dist-audit" else "# HardenShip Source Security Scan"
    lines = [title, "", f"- **Target**: `{report['target']}`"]
    stacks = report.get("stacks") or []
    if stacks:
        lines.append(f"- **Detected Stacks**: {', '.join(f'`{s}`' for s in stacks)}")
    s = report["summary"]
    lines.append(f"- **Hardening Score**: **{report['score']}/100**")
    lines.append(f"- **Findings**: {s['critical']} critical, {s['high']} high, {s['medium']} medium, {s['low']} low")
    lines.append("")
    if not report["findings"]:
        lines.append("No issues detected.")
        return "\n".join(lines) + "\n"

    lines.append("| Severity | Rule | Location | Issue | CWE |")
    lines.append("| --- | --- | --- | --- | --- |")
    for f in report["findings"]:
        loc = f"`{f['file']}:{f['line']}`" if f["line"] > 1 else f"`{f['file']}`"
        lines.append(f"| {f['severity'].upper()} | `{f['ruleId']}` | {_md_cell(loc)} | {_md_cell(f['title'])} | {f.get('cwe') or '-'} |")

    lines.append("")
    lines.append("## Remediation Details")
    lines.append("")
    for f in report["findings"]:
        loc = f"{f['file']}:{f['line']}" if f["line"] > 1 else f["file"]
        lines.append(f"- **{f['ruleId']}** (`{loc}`, {f['severity'].upper()}): {f['detail']} **Fix:** {f['remediation']}")
    return "\n".join(lines) + "\n"


def format_plan_markdown(plan: dict[str, Any]) -> str:
    stacks_str = ", ".join(f"`{s}`" for s in plan["stacks"]) if plan["stacks"] else "generic"
    lines = [
        "# HardenShip 5-Layer Hardening Plan",
        "",
        f"- **Repository**: `{plan['target']}`",
        f"- **Detected Stacks**: {stacks_str}",
        f"- **Source Hardening Score**: **{plan['sourceScore']}/100**",
    ]
    if plan["distScore"] is not None:
        lines.append(f"- **Release Artifact Score**: **{plan['distScore']}/100**")
    lines.extend([
        "",
        "> **Core Rule:** Obfuscation raises reverse-engineering cost; only a trust boundary keeps a secret.",
        "",
    ])
    for layer in plan["layers"]:
        lines.extend([f"## {layer['name']}", "", f"*{layer['principle']}*", ""])
        if layer["findingsCount"] > 0:
            lines.extend([f"### Active Findings ({layer['findingsCount']})", ""])
            for f in layer["findings"]:
                loc = f"{f['file']}:{f['line']}" if f["line"] > 1 else f["file"]
                lines.append(f"- **[{f['severity'].upper()}] {f['ruleId']}** `{loc}`: {f['title']}")
            lines.append("")
        lines.extend(["### Planned Controls", ""])
        for action in layer["actions"]:
            lines.append(f"- [ ] {action}")
        lines.append("")
    return "\n".join(lines) + "\n"


def format_surface_map_terminal(surface: dict[str, Any]) -> str:
    p = surface["posture"]
    lines = [
        f"HardenShip Security Surface Map v{surface['version']}",
        f"Target: {surface['target']}",
        f"Detected stacks: {', '.join(surface['stacks']) if surface['stacks'] else 'generic'}",
        (
            f"Posture: CI={'yes' if p['hasCiWorkflow'] else 'no'} | SecurityGate={'yes' if p['hasSecurityGateInCi'] else 'no'} "
            f"| CodeSigning={'yes' if p['hasCodeSigning'] else 'no'} | ManifestSigning={'yes' if p['hasManifestSigning'] else 'no'} "
            f"| Lockfiles={len(p['lockfiles'])}"
        ),
        f"Discovered API/IPC entry points: {surface['entryPoints']['total']} ({surface['stats']['durationMs']}ms)",
        "",
        "Trust-Boundary Zones:",
    ]
    for key, zone in surface["zones"].items():
        lines.append(f"  - {key} ({zone['count']} file(s)): {zone['label']}")
        for f in zone["files"][:6]:
            lines.append(f"      {f}")
        if zone["count"] > 6:
            lines.append(f"      ... +{zone['count'] - 6} more")
    if surface["architecturalQuestions"]:
        lines.extend(["", "Architectural Verification Prompts:"])
        for q in surface["architecturalQuestions"]:
            lines.append(f"  - {q}")
    return "\n".join(lines) + "\n"


def format_threat_model_markdown(model: dict[str, Any]) -> str:
    p = model["posture"]
    stacks_str = ", ".join(f"`{s}`" for s in model["stacks"]) if model["stacks"] else "generic"
    lines = [
        "# HardenShip STRIDE & Trust-Boundary Threat Model",
        "",
        f"- **Target**: `{model['target']}`",
        f"- **Detected Stacks**: {stacks_str}",
        f"- **Source Score**: **{model['sourceScore']}/100**",
    ]
    if model["distScore"] is not None:
        lines.append(f"- **Release Artifact Score**: **{model['distScore']}/100**")
    lines.extend([
        f"- **Mapped Entry Points**: {model['entryPointsCount']}",
        (
            f"- **Security Posture**: CI={'present' if p['hasCiWorkflow'] else 'missing'}, "
            f"CI Security Gate={'present' if p['hasSecurityGateInCi'] else 'missing'}, "
            f"Code Signing={'present' if p['hasCodeSigning'] else 'missing'}, "
            f"Manifest Signing={'present' if p['hasManifestSigning'] else 'missing'}"
        ),
        "",
    ])
    if model["architecturalQuestions"]:
        lines.extend(["## Priority Architectural Questions", ""])
        for q in model["architecturalQuestions"]:
            lines.append(f"- {q}")
        lines.append("")
    lines.extend(["## STRIDE Matrix", ""])
    for row in model["stride"]:
        lines.extend([f"### {row['category']}", "", f"**Key Question:** {row['question']}", ""])
        if row["evidenceFiles"]:
            lines.extend([f"**Mapped Files:** {', '.join(f'`{f}`' for f in row['evidenceFiles'])}", ""])
        if row["findings"]:
            lines.append(f"**Active Findings ({len(row['findings'])}):**")
            for f in row["findings"][:12]:
                loc = f"{f['file']}:{f['line']}" if f["line"] > 1 else f["file"]
                lines.append(f"- `{f['ruleId']}` [{f['severity'].upper()}] `{loc}`: {f['title']}")
            lines.append("")
        else:
            lines.extend(["**Active Findings:** None flagged by static rules; verify architectural invariants manually.", ""])
        lines.append("**Recommended Mitigations:**")
        for m in row["mitigations"]:
            lines.append(f"- {m}")
        lines.append("")
    return "\n".join(lines) + "\n"
