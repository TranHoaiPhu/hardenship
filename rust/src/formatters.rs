use std::collections::HashMap;

use crate::constants::{TOOL_NAME, TOOL_URI, TOOL_VERSION};
use crate::json::Json;
use crate::planner::{HardeningPlan, ThreatModel};
use crate::rules::Finding;
use crate::source_scan::{ScanReport, SeveritySummary};
use crate::surface_map::SurfaceMap;

fn sarif_level(sev: &str) -> &'static str {
    match sev {
        "critical" | "high" => "error",
        "medium" => "warning",
        _ => "note",
    }
}

fn sarif_security_severity(sev: &str) -> &'static str {
    match sev {
        "critical" => "9.5",
        "high" => "8.0",
        "medium" => "5.5",
        "low" => "3.0",
        _ => "1.0",
    }
}

pub fn to_sarif_uri(rel_posix: &str) -> String {
    let val = if rel_posix.is_empty() { "." } else { rel_posix };
    let val = val.replace('\\', "/");
    val.split('/')
        .map(|seg| {
            let mut out = String::new();
            for b in seg.bytes() {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    out.push(b as char);
                } else {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            out
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn md_cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn summary_to_json(s: &SeveritySummary) -> Json {
    Json::obj(vec![
        ("critical", Json::n(s.critical)),
        ("high", Json::n(s.high)),
        ("medium", Json::n(s.medium)),
        ("low", Json::n(s.low)),
        ("info", Json::n(s.info)),
    ])
}

fn finding_to_json(f: &Finding) -> Json {
    Json::obj(vec![
        ("ruleId", Json::s(&f.rule_id)),
        ("title", Json::s(&f.title)),
        ("category", Json::s(&f.category)),
        ("severity", Json::s(&f.severity)),
        ("cwe", Json::s(&f.cwe)),
        ("owasp", Json::s(&f.owasp)),
        ("file", Json::s(&f.file)),
        ("line", Json::n(f.line)),
        ("detail", Json::s(&f.detail)),
        ("remediation", Json::s(&f.remediation)),
    ])
}

pub fn report_to_json(report: &ScanReport) -> Json {
    let stats = if report.mode == "source-scan" {
        Json::obj(vec![
            ("totalFilesDiscovered", Json::n(report.total_files_discovered)),
            ("scannedFiles", Json::n(report.scanned_files)),
            ("skippedLargeFiles", Json::n(report.skipped_large_files)),
            ("secretsOnlyFiles", Json::n(report.secrets_only_files)),
            ("durationMs", Json::Number(report.duration_ms as f64)),
        ])
    } else {
        Json::obj(vec![
            ("totalFiles", Json::n(report.total_files_discovered)),
            ("textFilesScanned", Json::n(report.text_files_scanned)),
            ("peBinariesInspected", Json::n(report.pe_binaries_inspected)),
            ("skippedOversized", Json::n(report.skipped_oversized)),
            ("hasIntegrityManifest", Json::Bool(report.has_integrity_manifest)),
            ("hasDetachedSignature", Json::Bool(report.has_detached_signature)),
            ("durationMs", Json::Number(report.duration_ms as f64)),
        ])
    };
    let mut entries = vec![
        ("mode", Json::s(&report.mode)),
        ("tool", Json::s(TOOL_NAME)),
        ("version", Json::s(TOOL_VERSION)),
        ("target", Json::s(&report.target)),
    ];
    if report.mode == "source-scan" {
        entries.push(("stacks", Json::Array(report.stacks.iter().map(Json::s).collect())));
    }
    entries.extend([
        ("stats", stats),
        ("score", Json::n(report.score as usize)),
        ("summary", summary_to_json(&report.summary)),
        ("findings", Json::Array(report.findings.iter().map(finding_to_json).collect())),
    ]);
    Json::obj(entries)
}

pub fn surface_to_json(surface: &SurfaceMap) -> Json {
    let zones = surface
        .zones
        .iter()
        .map(|(k, z)| {
            (
                k.clone(),
                Json::obj(vec![
                    ("label", Json::s(&z.label)),
                    ("count", Json::n(z.count)),
                    ("files", Json::Array(z.files.iter().map(Json::s).collect())),
                ]),
            )
        })
        .collect();
    Json::obj(vec![
        ("mode", Json::s("surface-map")),
        ("tool", Json::s(TOOL_NAME)),
        ("version", Json::s(TOOL_VERSION)),
        ("target", Json::s(&surface.target)),
        ("stacks", Json::Array(surface.stacks.iter().map(Json::s).collect())),
        (
            "posture",
            Json::obj(vec![
                ("hasCiWorkflow", Json::Bool(surface.posture.has_ci_workflow)),
                ("hasSecurityGateInCi", Json::Bool(surface.posture.has_security_gate_in_ci)),
                ("hasCodeSigning", Json::Bool(surface.posture.has_code_signing)),
                ("hasManifestSigning", Json::Bool(surface.posture.has_manifest_signing)),
                ("lockfiles", Json::Array(surface.posture.lockfiles.iter().map(Json::s).collect())),
                ("manifests", Json::Array(surface.posture.manifests.iter().map(Json::s).collect())),
            ]),
        ),
        ("zones", Json::Object(zones)),
        (
            "entryPoints",
            Json::obj(vec![
                ("total", Json::n(surface.entry_points_total)),
                (
                    "items",
                    Json::Array(
                        surface
                            .entry_points
                            .iter()
                            .map(|ep| {
                                Json::obj(vec![
                                    ("kind", Json::s(&ep.kind)),
                                    ("method", Json::s(&ep.method)),
                                    ("path", Json::s(&ep.path)),
                                    ("file", Json::s(&ep.file)),
                                    ("line", Json::n(ep.line)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]),
        ),
        (
            "architecturalQuestions",
            Json::Array(surface.architectural_questions.iter().map(Json::s).collect()),
        ),
        (
            "stats",
            Json::obj(vec![
                ("totalFilesDiscovered", Json::n(surface.total_files_discovered)),
                ("durationMs", Json::Number(surface.duration_ms as f64)),
            ]),
        ),
    ])
}

pub fn threat_model_to_json(model: &ThreatModel) -> Json {
    Json::obj(vec![
        ("mode", Json::s("threat-model")),
        ("tool", Json::s(TOOL_NAME)),
        ("version", Json::s(TOOL_VERSION)),
        ("target", Json::s(&model.target)),
        ("stacks", Json::Array(model.stacks.iter().map(Json::s).collect())),
        ("sourceScore", Json::n(model.source_score as usize)),
        (
            "distScore",
            model.dist_score.map_or(Json::Null, |s| Json::n(s as usize)),
        ),
        ("entryPointsCount", Json::n(model.entry_points_count)),
        (
            "architecturalQuestions",
            Json::Array(model.architectural_questions.iter().map(Json::s).collect()),
        ),
        (
            "stride",
            Json::Array(
                model
                    .stride
                    .iter()
                    .map(|row| {
                        Json::obj(vec![
                            ("category", Json::s(&row.category)),
                            ("question", Json::s(&row.question)),
                            ("evidenceFiles", Json::Array(row.evidence_files.iter().map(Json::s).collect())),
                            ("findings", Json::Array(row.findings.iter().map(finding_to_json).collect())),
                            ("mitigations", Json::Array(row.mitigations.iter().map(Json::s).collect())),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

pub fn plan_to_json(plan: &HardeningPlan) -> Json {
    Json::obj(vec![
        ("tool", Json::s(TOOL_NAME)),
        ("version", Json::s(TOOL_VERSION)),
        ("target", Json::s(&plan.target)),
        ("stacks", Json::Array(plan.stacks.iter().map(Json::s).collect())),
        ("sourceScore", Json::n(plan.source_score as usize)),
        (
            "distScore",
            plan.dist_score.map_or(Json::Null, |s| Json::n(s as usize)),
        ),
        ("summary", summary_to_json(&plan.summary)),
        (
            "distSummary",
            plan.dist_summary
                .as_ref()
                .map_or(Json::Null, summary_to_json),
        ),
        (
            "layers",
            Json::Array(
                plan.layers
                    .iter()
                    .map(|layer| {
                        Json::obj(vec![
                            ("id", Json::s(&layer.id)),
                            ("name", Json::s(&layer.name)),
                            ("principle", Json::s(&layer.principle)),
                            ("findingsCount", Json::n(layer.findings_count)),
                            ("findings", Json::Array(layer.findings.iter().map(finding_to_json).collect())),
                            ("actions", Json::Array(layer.actions.iter().map(Json::s).collect())),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

pub fn format_sarif(report: &ScanReport) -> String {
    let mut rule_index: HashMap<String, usize> = HashMap::new();
    let mut rules = Vec::new();
    for item in &report.findings {
        if !rule_index.contains_key(&item.rule_id) {
            let idx = rules.len();
            rule_index.insert(item.rule_id.clone(), idx);
            let mut tags = vec![Json::s("security"), Json::s(&item.category)];
            if !item.cwe.is_empty() {
                tags.push(Json::s(format!("external/cwe/{}", item.cwe.to_ascii_lowercase())));
            }
            if !item.owasp.is_empty() {
                tags.push(Json::s(format!("owasp/{}", item.owasp)));
            }
            let rem = if item.remediation.is_empty() {
                item.title.as_str()
            } else {
                item.remediation.as_str()
            };
            rules.push(Json::obj(vec![
                ("id", Json::s(&item.rule_id)),
                ("name", Json::s(&item.rule_id)),
                ("shortDescription", Json::obj(vec![("text", Json::s(&item.title))])),
                ("fullDescription", Json::obj(vec![("text", Json::s(rem))])),
                (
                    "help",
                    Json::obj(vec![
                        ("text", Json::s(rem)),
                        ("markdown", Json::s(format!("**{}**\n\n{}", item.title, item.remediation))),
                    ]),
                ),
                (
                    "defaultConfiguration",
                    Json::obj(vec![("level", Json::s(sarif_level(&item.severity)))]),
                ),
                (
                    "properties",
                    Json::obj(vec![
                        ("tags", Json::Array(tags)),
                        ("security-severity", Json::s(sarif_security_severity(&item.severity))),
                    ]),
                ),
            ]));
        }
    }

    let results: Vec<Json> = report
        .findings
        .iter()
        .map(|item| {
            let r_idx = *rule_index.get(&item.rule_id).unwrap_or(&0);
            Json::obj(vec![
                ("ruleId", Json::s(&item.rule_id)),
                ("ruleIndex", Json::n(r_idx)),
                ("level", Json::s(sarif_level(&item.severity))),
                (
                    "message",
                    Json::obj(vec![(
                        "text",
                        Json::s(format!("{} Remediation: {}", item.detail, item.remediation)),
                    )]),
                ),
                (
                    "locations",
                    Json::Array(vec![Json::obj(vec![(
                        "physicalLocation",
                        Json::obj(vec![
                            (
                                "artifactLocation",
                                Json::obj(vec![
                                    ("uri", Json::s(to_sarif_uri(&item.file))),
                                    ("uriBaseId", Json::s("%SRCROOT%")),
                                ]),
                            ),
                            ("region", Json::obj(vec![("startLine", Json::n(item.line.max(1)))])),
                        ]),
                    )])]),
                ),
            ])
        })
        .collect();

    let sarif = Json::obj(vec![
        ("$schema", Json::s("https://json.schemastore.org/sarif-2.1.0.json")),
        ("version", Json::s("2.1.0")),
        (
            "runs",
            Json::Array(vec![Json::obj(vec![
                (
                    "tool",
                    Json::obj(vec![(
                        "driver",
                        Json::obj(vec![
                            ("name", Json::s(TOOL_NAME)),
                            ("version", Json::s(TOOL_VERSION)),
                            ("semanticVersion", Json::s(TOOL_VERSION)),
                            ("informationUri", Json::s(TOOL_URI)),
                            ("rules", Json::Array(rules)),
                        ]),
                    )]),
                ),
                ("results", Json::Array(results)),
            ])]),
        ),
    ]);
    format!("{}\n", sarif.to_pretty())
}

pub fn format_report_terminal(report: &ScanReport) -> String {
    let header = if report.mode == "dist-audit" {
        "HardenShip Release Artifact Audit"
    } else {
        "HardenShip Source Security Scan"
    };
    let mut lines = vec![
        format!("{header} v{TOOL_VERSION}"),
        format!("Target: {}", report.target),
    ];
    if !report.stacks.is_empty() {
        lines.push(format!("Detected stacks: {}", report.stacks.join(", ")));
    }
    if report.mode == "source-scan" {
        let extra = if report.secrets_only_files > 0 {
            format!(" ({} test/example/docs file(s) secrets-only)", report.secrets_only_files)
        } else {
            String::new()
        };
        lines.push(format!(
            "Scanned {} file(s){} in {}ms",
            report.scanned_files, extra, report.duration_ms
        ));
    } else {
        lines.push(format!(
            "Audited {} packaged file(s) ({} text/config scanned) in {}ms",
            report.total_files_discovered, report.text_files_scanned, report.duration_ms
        ));
        lines.push(format!(
            "Integrity manifest: {} | Detached signature: {}",
            if report.has_integrity_manifest { "present" } else { "missing" },
            if report.has_detached_signature { "present" } else { "missing" }
        ));
    }
    let s = &report.summary;
    lines.push(format!(
        "Score: {}/100 | Critical: {} | High: {} | Medium: {} | Low: {}",
        report.score, s.critical, s.high, s.medium, s.low
    ));
    if report.findings.is_empty() {
        lines.push(String::new());
        lines.push("Result: PASS (0 findings).".into());
        return format!("{}\n", lines.join("\n"));
    }
    lines.push(String::new());
    lines.push("Findings:".into());
    for f in &report.findings {
        let loc = if f.line > 1 {
            format!("{}:{}", f.file, f.line)
        } else {
            f.file.clone()
        };
        lines.push(format!("  [{}] {} {} - {}", f.severity.to_ascii_uppercase(), f.rule_id, loc, f.title));
        lines.push(format!("    Detail: {}", f.detail));
        lines.push(format!("    Fix:    {}", f.remediation));
    }
    format!("{}\n", lines.join("\n"))
}

pub fn format_report_markdown(report: &ScanReport) -> String {
    let title = if report.mode == "dist-audit" {
        "# HardenShip Release Artifact Audit"
    } else {
        "# HardenShip Source Security Scan"
    };
    let mut lines = vec![title.to_string(), String::new(), format!("- **Target**: `{}`", report.target)];
    if !report.stacks.is_empty() {
        let joined = report.stacks.iter().map(|s| format!("`{s}`")).collect::<Vec<_>>().join(", ");
        lines.push(format!("- **Detected Stacks**: {joined}"));
    }
    let s = &report.summary;
    lines.push(format!("- **Hardening Score**: **{}/100**", report.score));
    lines.push(format!(
        "- **Findings**: {} critical, {} high, {} medium, {} low",
        s.critical, s.high, s.medium, s.low
    ));
    lines.push(String::new());
    if report.findings.is_empty() {
        lines.push("No issues detected.".into());
        return format!("{}\n", lines.join("\n"));
    }
    lines.push("| Severity | Rule | Location | Issue | CWE |".into());
    lines.push("| --- | --- | --- | --- | --- |".into());
    for f in &report.findings {
        let loc = if f.line > 1 { format!("`{}:{}`", f.file, f.line) } else { format!("`{}`", f.file) };
        lines.push(format!(
            "| {} | `{}` | {} | {} | {} |",
            f.severity.to_ascii_uppercase(),
            f.rule_id,
            md_cell(&loc),
            md_cell(&f.title),
            if f.cwe.is_empty() { "-" } else { &f.cwe }
        ));
    }
    lines.push(String::new());
    lines.push("## Remediation Details".into());
    lines.push(String::new());
    for f in &report.findings {
        let loc = if f.line > 1 { format!("{}:{}", f.file, f.line) } else { f.file.clone() };
        lines.push(format!(
            "- **{}** (`{}`, {}): {} **Fix:** {}",
            f.rule_id,
            loc,
            f.severity.to_ascii_uppercase(),
            f.detail,
            f.remediation
        ));
    }
    format!("{}\n", lines.join("\n"))
}

pub fn format_surface_map_terminal(surface: &SurfaceMap) -> String {
    let p = &surface.posture;
    let mut lines = vec![
        format!("HardenShip Security Surface Map v{TOOL_VERSION}"),
        format!("Target: {}", surface.target),
        format!(
            "Detected stacks: {}",
            if surface.stacks.is_empty() {
                "generic".to_string()
            } else {
                surface.stacks.join(", ")
            }
        ),
        format!(
            "Posture: CI={} | SecurityGate={} | CodeSigning={} | ManifestSigning={} | Lockfiles={}",
            if p.has_ci_workflow { "yes" } else { "no" },
            if p.has_security_gate_in_ci { "yes" } else { "no" },
            if p.has_code_signing { "yes" } else { "no" },
            if p.has_manifest_signing { "yes" } else { "no" },
            p.lockfiles.len()
        ),
        format!(
            "Discovered API/IPC entry points: {} ({}ms)",
            surface.entry_points_total, surface.duration_ms
        ),
        String::new(),
        "Trust-Boundary Zones:".into(),
    ];
    for (k, z) in &surface.zones {
        lines.push(format!("  - {} ({} file(s)): {}", k, z.count, z.label));
        for f in z.files.iter().take(6) {
            lines.push(format!("      {f}"));
        }
        if z.count > 6 {
            lines.push(format!("      ... +{} more", z.count - 6));
        }
    }
    if !surface.architectural_questions.is_empty() {
        lines.push(String::new());
        lines.push("Architectural Verification Prompts:".into());
        for q in &surface.architectural_questions {
            lines.push(format!("  - {q}"));
        }
    }
    format!("{}\n", lines.join("\n"))
}

pub fn format_threat_model_markdown(model: &ThreatModel) -> String {
    let p = &model.posture;
    let stacks = if model.stacks.is_empty() {
        "generic".to_string()
    } else {
        model.stacks.iter().map(|s| format!("`{s}`")).collect::<Vec<_>>().join(", ")
    };
    let mut lines = vec![
        "# HardenShip STRIDE & Trust-Boundary Threat Model".into(),
        String::new(),
        format!("- **Target**: `{}`", model.target),
        format!("- **Detected Stacks**: {stacks}"),
        format!("- **Source Score**: **{}/100**", model.source_score),
    ];
    if let Some(ds) = model.dist_score {
        lines.push(format!("- **Release Artifact Score**: **{ds}/100**"));
    }
    lines.push(format!("- **Mapped Entry Points**: {}", model.entry_points_count));
    lines.push(format!(
        "- **Security Posture**: CI={}, CI Security Gate={}, Code Signing={}, Manifest Signing={}",
        if p.has_ci_workflow { "present" } else { "missing" },
        if p.has_security_gate_in_ci { "present" } else { "missing" },
        if p.has_code_signing { "present" } else { "missing" },
        if p.has_manifest_signing { "present" } else { "missing" }
    ));
    lines.push(String::new());
    if !model.architectural_questions.is_empty() {
        lines.push("## Priority Architectural Questions".into());
        lines.push(String::new());
        for q in &model.architectural_questions {
            lines.push(format!("- {q}"));
        }
        lines.push(String::new());
    }
    lines.push("## STRIDE Matrix".into());
    lines.push(String::new());
    for row in &model.stride {
        lines.push(format!("### {}", row.category));
        lines.push(String::new());
        lines.push(format!("**Key Question:** {}", row.question));
        lines.push(String::new());
        if !row.evidence_files.is_empty() {
            let files = row.evidence_files.iter().map(|f| format!("`{f}`")).collect::<Vec<_>>().join(", ");
            lines.push(format!("**Mapped Files:** {files}"));
            lines.push(String::new());
        }
        if !row.findings.is_empty() {
            lines.push(format!("**Active Findings ({}):**", row.findings.len()));
            for f in row.findings.iter().take(12) {
                let loc = if f.line > 1 { format!("{}:{}", f.file, f.line) } else { f.file.clone() };
                lines.push(format!("- `{}` [{}] `{}`: {}", f.rule_id, f.severity.to_ascii_uppercase(), loc, f.title));
            }
            lines.push(String::new());
        } else {
            lines.push("**Active Findings:** None flagged by static rules; verify architectural invariants manually.".into());
            lines.push(String::new());
        }
        lines.push("**Recommended Mitigations:**".into());
        for m in &row.mitigations {
            lines.push(format!("- {m}"));
        }
        lines.push(String::new());
    }
    format!("{}\n", lines.join("\n"))
}

pub fn format_plan_markdown(plan: &HardeningPlan) -> String {
    let stacks = if plan.stacks.is_empty() {
        "generic".to_string()
    } else {
        plan.stacks.iter().map(|s| format!("`{s}`")).collect::<Vec<_>>().join(", ")
    };
    let mut lines = vec![
        "# HardenShip 5-Layer Hardening Plan".into(),
        String::new(),
        format!("- **Repository**: `{}`", plan.target),
        format!("- **Detected Stacks**: {stacks}"),
        format!("- **Source Hardening Score**: **{}/100**", plan.source_score),
    ];
    if let Some(ds) = plan.dist_score {
        lines.push(format!("- **Release Artifact Score**: **{ds}/100**"));
    }
    lines.push(String::new());
    lines.push("> **Core Rule:** Obfuscation raises reverse-engineering cost; only a trust boundary keeps a secret.".into());
    lines.push(String::new());
    for layer in &plan.layers {
        lines.push(format!("## {}", layer.name));
        lines.push(String::new());
        lines.push(format!("*{}*", layer.principle));
        lines.push(String::new());
        if layer.findings_count > 0 {
            lines.push(format!("### Active Findings ({})", layer.findings_count));
            lines.push(String::new());
            for f in &layer.findings {
                let loc = if f.line > 1 { format!("{}:{}", f.file, f.line) } else { f.file.clone() };
                lines.push(format!("- **[{}] {}** `{}`: {}", f.severity.to_ascii_uppercase(), f.rule_id, loc, f.title));
            }
            lines.push(String::new());
        }
        lines.push("### Planned Controls".into());
        lines.push(String::new());
        for a in &layer.actions {
            lines.push(format!("- [ ] {a}"));
        }
        lines.push(String::new());
    }
    format!("{}\n", lines.join("\n"))
}
