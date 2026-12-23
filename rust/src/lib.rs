pub mod constants;
pub mod dist_audit;
pub mod formatters;
pub mod fs_walk;
pub mod json;
pub mod mcp;
pub mod pe_inspect;
pub mod planner;
pub mod rules;
pub mod source_scan;
pub mod surface_map;

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::constants::TOOL_VERSION;
use crate::dist_audit::audit_dist;
use crate::formatters::{
    format_plan_markdown, format_report_markdown, format_report_terminal, format_sarif,
    format_surface_map_terminal, format_threat_model_markdown, plan_to_json, report_to_json,
    surface_to_json, threat_model_to_json,
};
use crate::json::Json;
use crate::mcp::start_mcp_server;
use crate::planner::{build_hardening_plan, build_threat_model};
use crate::rules::rules_catalog;
use crate::source_scan::{exceeds_threshold, scan_source, ScanReport};
use crate::surface_map::map_security_surface;

const FAIL_ON_LEVELS: &[&str] = &["critical", "high", "medium", "low", "none"];

fn help_text() -> String {
    format!(
        "hardenship v{TOOL_VERSION}
Defensive source-code security scanner, release-artifact gate, and layered hardening planner.

Usage:
  hardenship map [dir] [options]         Map trust-boundary zones, API/IPC routes, and posture
  hardenship scan [dir] [options]        Scan source code for trust-boundary, secret, and build gaps
  hardenship dist <dir> [options]        Audit a release/dist folder for leaked artifacts and secrets
  hardenship threat-model [dir] [opts]   Generate a repository-grounded STRIDE threat model
  hardenship plan [dir] [options]        Generate a stack-aware 5-layer defense-in-depth hardening plan
  hardenship rules [--format json]       List all built-in static rules and CWE mappings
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
  --mcp                                  Run as a stdio MCP server
  -v, --version                          Show version
  -h, --help                             Show help
"
    )
}

fn allowed_formats(cmd: &str) -> Option<&'static [&'static str]> {
    match cmd {
        "map" | "rules" | "mcp" => Some(&["text", "json"]),
        "scan" | "dist" => Some(&["text", "json", "markdown", "md", "sarif"]),
        "threat-model" | "plan" => Some(&["text", "markdown", "md", "json"]),
        _ => None,
    }
}

fn write_output(text: &str, out_path: &str) -> Result<(), String> {
    if !out_path.is_empty() {
        let resolved = PathBuf::from(out_path);
        if let Some(parent) = resolved.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        fs::write(&resolved, text).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stderr(), "Written report to {}", resolved.display());
        return Ok(());
    }
    let _ = io::stdout().write_all(text.as_bytes());
    let _ = io::stdout().flush();
    Ok(())
}

fn render_report(report: &ScanReport, format: &str) -> String {
    match format {
        "json" => format!("{}\n", report_to_json(report).to_pretty()),
        "markdown" | "md" => format_report_markdown(report),
        "sarif" => format_sarif(report),
        _ => format_report_terminal(report),
    }
}

fn render_rules(format: &str) -> String {
    let catalog = rules_catalog();
    if format == "json" {
        let arr = catalog
            .iter()
            .map(|r| {
                Json::obj(vec![
                    ("id", Json::s(r.id)),
                    ("severity", Json::s(r.severity)),
                    ("category", Json::s(r.category)),
                    ("cwe", Json::s(r.cwe)),
                    ("title", Json::s(r.title)),
                ])
            })
            .collect();
        return format!("{}\n", Json::Array(arr).to_pretty());
    }
    let mut lines = vec![
        "Rule ID  | Severity | Category       | CWE     | Description".to_string(),
        "---------|----------|----------------|---------|------------".to_string(),
    ];
    for r in catalog {
        lines.push(format!(
            "{:<8} | {:<8} | {:<14} | {:<7} | {}",
            r.id,
            r.severity.to_ascii_uppercase(),
            r.category,
            r.cwe,
            r.title
        ));
    }
    format!("{}\n", lines.join("\n"))
}

pub fn run_cli<I>(iter: I) -> i32
where
    I: IntoIterator<Item = String>,
{
    match run_cli_inner(iter) {
        Ok(code) => code,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "hardenship error: {msg}");
            2
        }
    }
}

fn run_cli_inner<I>(iter: I) -> Result<i32, String>
where
    I: IntoIterator<Item = String>,
{
    let raw_args: Vec<String> = iter.into_iter().collect();
    let mut positionals = Vec::new();
    let mut format = "text".to_string();
    let mut format_set = false;
    let mut out_path = String::new();
    let mut fail_on = "none".to_string();
    let mut ignore = Vec::new();
    let mut product_packages = Vec::new();
    let mut dist_dir = String::new();
    let mut skip_integrity_check = false;
    let mut include_tests = false;
    let mut mcp = false;
    let mut help = false;
    let mut version = false;

    let mut i = 0usize;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            positionals.extend(raw_args[i + 1..].iter().cloned());
            break;
        }
        let eq = if arg.starts_with("--") { arg.find('=') } else { None };
        let name = eq.map_or(arg.as_str(), |idx| &arg[..idx]);

        if matches!(
            name,
            "--format" | "-o" | "--out" | "--fail-on" | "--ignore" | "--product-package" | "--dist"
        ) {
            let val = if let Some(idx) = eq {
                Some(arg[idx + 1..].to_string())
            } else if i + 1 < raw_args.len() && !raw_args[i + 1].starts_with('-') {
                i += 1;
                Some(raw_args[i].clone())
            } else {
                None
            };
            let Some(v) = val.filter(|s| !s.is_empty()) else {
                return Err(format!("Option {name} requires a value."));
            };
            match name {
                "--format" => {
                    format = v.to_ascii_lowercase();
                    format_set = true;
                }
                "-o" | "--out" => out_path = v,
                "--fail-on" => fail_on = v.to_ascii_lowercase(),
                "--ignore" => ignore.push(v),
                "--product-package" => product_packages.push(v),
                "--dist" => dist_dir = v,
                _ => {}
            }
            i += 1;
            continue;
        }
        if eq.is_some() {
            return Err(format!("Option {name} does not take a value."));
        }
        match arg.as_str() {
            "-h" | "--help" => help = true,
            "-v" | "--version" => version = true,
            "--skip-integrity-check" => skip_integrity_check = true,
            "--include-tests" => include_tests = true,
            "--mcp" => mcp = true,
            s if s.starts_with('-') && s != "-" => return Err(format!("Unknown option: {s}")),
            _ => positionals.push(arg.clone()),
        }
        i += 1;
    }

    let command = positionals.first().map(String::as_str).unwrap_or("");
    if !FAIL_ON_LEVELS.contains(&fail_on.as_str()) {
        return Err(format!(
            "Invalid --fail-on \"{fail_on}\". Use one of: {}.",
            FAIL_ON_LEVELS.join(", ")
        ));
    }
    if format_set {
        if let Some(allowed) = allowed_formats(command) {
            if !allowed.contains(&format.as_str()) {
                return Err(format!(
                    "Invalid --format \"{format}\" for \"{command}\". Use one of: {}.",
                    allowed.join(", ")
                ));
            }
        }
    }

    if version {
        write_output(&format!("{TOOL_VERSION}\n"), "")?;
        return Ok(0);
    }
    if mcp || command == "mcp" {
        start_mcp_server();
        return Ok(0);
    }
    if help || command.is_empty() {
        write_output(&help_text(), "")?;
        return Ok(0);
    }

    let target = positionals.get(1).map(String::as_str).unwrap_or(".");
    match command {
        "map" => {
            let surf = map_security_surface(Path::new(target), &ignore)?;
            let rendered = if format == "json" {
                format!("{}\n", surface_to_json(&surf).to_pretty())
            } else {
                format_surface_map_terminal(&surf)
            };
            write_output(&rendered, &out_path)?;
            Ok(0)
        }
        "scan" => {
            let report = scan_source(Path::new(target), &ignore, include_tests)?;
            write_output(&render_report(&report, &format), &out_path)?;
            Ok(if exceeds_threshold(&report.findings, &fail_on) { 1 } else { 0 })
        }
        "dist" => {
            let Some(dist_target) = positionals.get(1) else {
                return Err("`hardenship dist <dir>` requires a distribution directory path.".into());
            };
            let report = audit_dist(
                Path::new(dist_target),
                &ignore,
                &product_packages,
                skip_integrity_check,
            )?;
            write_output(&render_report(&report, &format), &out_path)?;
            Ok(if exceeds_threshold(&report.findings, &fail_on) { 1 } else { 0 })
        }
        "threat-model" => {
            let dist_opt = if dist_dir.is_empty() { None } else { Some(Path::new(&dist_dir)) };
            let model = build_threat_model(
                Path::new(target),
                &ignore,
                include_tests,
                dist_opt,
                &product_packages,
            )?;
            let rendered = if format == "json" {
                format!("{}\n", threat_model_to_json(&model).to_pretty())
            } else {
                format_threat_model_markdown(&model)
            };
            write_output(&rendered, &out_path)?;
            Ok(0)
        }
        "plan" => {
            let dist_opt = if dist_dir.is_empty() { None } else { Some(Path::new(&dist_dir)) };
            let plan = build_hardening_plan(
                Path::new(target),
                &ignore,
                include_tests,
                dist_opt,
                &product_packages,
            )?;
            let rendered = if format == "json" {
                format!("{}\n", plan_to_json(&plan).to_pretty())
            } else {
                format_plan_markdown(&plan)
            };
            write_output(&rendered, &out_path)?;
            Ok(0)
        }
        "rules" => {
            write_output(&render_rules(&format), &out_path)?;
            Ok(0)
        }
        other => Err(format!("Unknown command \"{other}\". Run \"hardenship --help\" for usage.")),
    }
}
