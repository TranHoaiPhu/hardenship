use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use crate::constants::{TOOL_NAME, TOOL_VERSION};
use crate::dist_audit::audit_dist;
use crate::formatters::{
    format_plan_markdown, format_report_markdown, format_report_terminal, format_sarif,
    format_surface_map_terminal, format_threat_model_markdown, plan_to_json, report_to_json,
    surface_to_json, threat_model_to_json,
};
use crate::json::{parse_json, Json};
use crate::planner::{build_hardening_plan, build_threat_model};
use crate::source_scan::scan_source;
use crate::surface_map::map_security_surface;

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";

fn read_only_annotations() -> Json {
    Json::obj(vec![
        ("readOnlyHint", Json::Bool(true)),
        ("destructiveHint", Json::Bool(false)),
        ("idempotentHint", Json::Bool(true)),
        ("openWorldHint", Json::Bool(false)),
    ])
}

pub fn mcp_tools() -> Json {
    let ignore_prop = Json::obj(vec![
        ("type", Json::s("array")),
        ("items", Json::obj(vec![("type", Json::s("string"))])),
        ("description", Json::s("Optional extra ignore glob patterns.")),
    ]);
    let format_prop = Json::obj(vec![
        ("type", Json::s("string")),
        (
            "enum",
            Json::Array(vec![Json::s("text"), Json::s("json"), Json::s("markdown"), Json::s("sarif")]),
        ),
        ("description", Json::s("Text rendering format (default: text).")),
    ]);
    let pkg_prop = Json::obj(vec![
        ("type", Json::s("array")),
        ("items", Json::obj(vec![("type", Json::s("string"))])),
        ("description", Json::s("Optional Python product package names for dist bytecode checks.")),
    ]);
    let include_tests_prop = Json::obj(vec![
        ("type", Json::s("boolean")),
        ("description", Json::s("Apply all source rules to test, example, and docs trees.")),
    ]);

    Json::Array(vec![
        Json::obj(vec![
            ("name", Json::s("hardenship_map")),
            ("description", Json::s("Map a repository's security surface: trust-boundary zones, HTTP/IPC entry points, and signing/CI posture.")),
            ("annotations", read_only_annotations()),
            ("inputSchema", Json::obj(vec![
                ("type", Json::s("object")),
                ("properties", Json::obj(vec![
                    ("path", Json::obj(vec![("type", Json::s("string"))])),
                    ("ignore", ignore_prop.clone()),
                ])),
                ("additionalProperties", Json::Bool(false)),
            ])),
        ]),
        Json::obj(vec![
            ("name", Json::s("hardenship_scan")),
            ("description", Json::s("Scan source code for trust-boundary flaws, UTF-8/UTF-16-LE secret leaks (redacted), packaging gaps, and IPC risks.")),
            ("annotations", read_only_annotations()),
            ("inputSchema", Json::obj(vec![
                ("type", Json::s("object")),
                ("properties", Json::obj(vec![
                    ("path", Json::obj(vec![("type", Json::s("string"))])),
                    ("format", format_prop.clone()),
                    ("includeTests", include_tests_prop.clone()),
                    ("ignore", ignore_prop.clone()),
                ])),
                ("additionalProperties", Json::Bool(false)),
            ])),
        ]),
        Json::obj(vec![
            ("name", Json::s("hardenship_dist")),
            ("description", Json::s("Audit a release/dist directory for leaked sourcemaps, debug symbols, credentials, raw source, bytecode, PE flaws, and missing signatures.")),
            ("annotations", read_only_annotations()),
            ("inputSchema", Json::obj(vec![
                ("type", Json::s("object")),
                ("required", Json::Array(vec![Json::s("path")])),
                ("properties", Json::obj(vec![
                    ("path", Json::obj(vec![("type", Json::s("string"))])),
                    ("productPackages", pkg_prop.clone()),
                    ("skipIntegrityCheck", Json::obj(vec![("type", Json::s("boolean"))])),
                    ("format", format_prop),
                    ("ignore", ignore_prop.clone()),
                ])),
                ("additionalProperties", Json::Bool(false)),
            ])),
        ]),
        Json::obj(vec![
            ("name", Json::s("hardenship_threat_model")),
            ("description", Json::s("Generate a repository-grounded STRIDE threat model and testable CI security requirements.")),
            ("annotations", read_only_annotations()),
            ("inputSchema", Json::obj(vec![
                ("type", Json::s("object")),
                ("properties", Json::obj(vec![
                    ("path", Json::obj(vec![("type", Json::s("string"))])),
                    ("distPath", Json::obj(vec![("type", Json::s("string"))])),
                    ("includeTests", include_tests_prop.clone()),
                    ("productPackages", pkg_prop.clone()),
                    ("ignore", ignore_prop.clone()),
                ])),
                ("additionalProperties", Json::Bool(false)),
            ])),
        ]),
        Json::obj(vec![
            ("name", Json::s("hardenship_plan")),
            ("description", Json::s("Generate a stack-aware 5-layer defense-in-depth hardening plan with concrete compiler flags and verification gates.")),
            ("annotations", read_only_annotations()),
            ("inputSchema", Json::obj(vec![
                ("type", Json::s("object")),
                ("properties", Json::obj(vec![
                    ("path", Json::obj(vec![("type", Json::s("string"))])),
                    ("distPath", Json::obj(vec![("type", Json::s("string"))])),
                    ("includeTests", include_tests_prop),
                    ("productPackages", pkg_prop),
                    ("ignore", ignore_prop),
                ])),
                ("additionalProperties", Json::Bool(false)),
            ])),
        ]),
    ])
}

fn str_list(val: Option<&Json>) -> Vec<String> {
    val.and_then(Json::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Json::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn resolve_target(val: Option<&Json>) -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    match val.and_then(Json::as_str).map(str::trim) {
        Some(s) if !s.is_empty() => cwd.join(s),
        _ => cwd,
    }
}

pub fn handle_mcp_request(req: &Json) -> Option<Json> {
    let id = req.get("id")?.clone();
    let method = req.get("method").and_then(Json::as_str).unwrap_or("");
    let params = req.get("params");

    if method == "initialize" {
        let requested = params
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Json::as_str)
            .unwrap_or("");
        let negotiated = if SUPPORTED_PROTOCOL_VERSIONS.contains(&requested) {
            requested
        } else {
            DEFAULT_PROTOCOL_VERSION
        };
        return Some(Json::obj(vec![
            ("jsonrpc", Json::s("2.0")),
            ("id", id),
            (
                "result",
                Json::obj(vec![
                    ("protocolVersion", Json::s(negotiated)),
                    ("capabilities", Json::obj(vec![("tools", Json::obj(vec![]))])),
                    (
                        "serverInfo",
                        Json::obj(vec![
                            ("name", Json::s(TOOL_NAME)),
                            ("version", Json::s(TOOL_VERSION)),
                        ]),
                    ),
                ]),
            ),
        ]));
    }

    if method == "ping" {
        return Some(Json::obj(vec![
            ("jsonrpc", Json::s("2.0")),
            ("id", id),
            ("result", Json::obj(vec![])),
        ]));
    }

    if method == "tools/list" {
        return Some(Json::obj(vec![
            ("jsonrpc", Json::s("2.0")),
            ("id", id),
            ("result", Json::obj(vec![("tools", mcp_tools())])),
        ]));
    }

    if method == "tools/call" {
        let name = params
            .and_then(|p| p.get("name"))
            .and_then(Json::as_str)
            .unwrap_or("");
        let args = params.and_then(|p| p.get("arguments"));
        let res = match name {
            "hardenship_map" => {
                let target = resolve_target(args.and_then(|a| a.get("path")));
                let ignore = str_list(args.and_then(|a| a.get("ignore")));
                map_security_surface(&target, &ignore)
                    .map(|s| (format_surface_map_terminal(&s), surface_to_json(&s)))
            }
            "hardenship_scan" => {
                let target = resolve_target(args.and_then(|a| a.get("path")));
                let ignore = str_list(args.and_then(|a| a.get("ignore")));
                let inc = args.and_then(|a| a.get("includeTests")).and_then(Json::as_bool) == Some(true);
                let fmt = args.and_then(|a| a.get("format")).and_then(Json::as_str).unwrap_or("text");
                scan_source(&target, &ignore, inc).map(|r| {
                    let txt = match fmt {
                        "json" => format!("{}\n", report_to_json(&r).to_pretty()),
                        "markdown" => format_report_markdown(&r),
                        "sarif" => format_sarif(&r),
                        _ => format_report_terminal(&r),
                    };
                    (txt, report_to_json(&r))
                })
            }
            "hardenship_dist" => {
                let raw_path = args.and_then(|a| a.get("path")).and_then(Json::as_str).map(str::trim);
                if raw_path.is_none_or(str::is_empty) {
                    Err("hardenship_dist requires a non-empty 'path' argument.".to_string())
                } else {
                    let target = resolve_target(args.and_then(|a| a.get("path")));
                    let ignore = str_list(args.and_then(|a| a.get("ignore")));
                    let pkgs = str_list(args.and_then(|a| a.get("productPackages")));
                    let skip = args.and_then(|a| a.get("skipIntegrityCheck")).and_then(Json::as_bool) == Some(true);
                    let fmt = args.and_then(|a| a.get("format")).and_then(Json::as_str).unwrap_or("text");
                    audit_dist(&target, &ignore, &pkgs, skip).map(|r| {
                        let txt = match fmt {
                            "json" => format!("{}\n", report_to_json(&r).to_pretty()),
                            "markdown" => format_report_markdown(&r),
                            "sarif" => format_sarif(&r),
                            _ => format_report_terminal(&r),
                        };
                        (txt, report_to_json(&r))
                    })
                }
            }
            "hardenship_threat_model" => {
                let target = resolve_target(args.and_then(|a| a.get("path")));
                let dist_opt = args.and_then(|a| a.get("distPath")).and_then(Json::as_str).map(str::trim).filter(|s| !s.is_empty()).map(|s| resolve_target(Some(&Json::s(s))));
                let ignore = str_list(args.and_then(|a| a.get("ignore")));
                let pkgs = str_list(args.and_then(|a| a.get("productPackages")));
                let inc = args.and_then(|a| a.get("includeTests")).and_then(Json::as_bool) == Some(true);
                build_threat_model(&target, &ignore, inc, dist_opt.as_deref(), &pkgs)
                    .map(|m| (format_threat_model_markdown(&m), threat_model_to_json(&m)))
            }
            "hardenship_plan" => {
                let target = resolve_target(args.and_then(|a| a.get("path")));
                let dist_opt = args.and_then(|a| a.get("distPath")).and_then(Json::as_str).map(str::trim).filter(|s| !s.is_empty()).map(|s| resolve_target(Some(&Json::s(s))));
                let ignore = str_list(args.and_then(|a| a.get("ignore")));
                let pkgs = str_list(args.and_then(|a| a.get("productPackages")));
                let inc = args.and_then(|a| a.get("includeTests")).and_then(Json::as_bool) == Some(true);
                build_hardening_plan(&target, &ignore, inc, dist_opt.as_deref(), &pkgs)
                    .map(|p| (format_plan_markdown(&p), plan_to_json(&p)))
            }
            _ => {
                return Some(Json::obj(vec![
                    ("jsonrpc", Json::s("2.0")),
                    ("id", id),
                    (
                        "error",
                        Json::obj(vec![
                            ("code", Json::Number(-32601.0)),
                            ("message", Json::s(format!("Unknown tool: {name}"))),
                        ]),
                    ),
                ]));
            }
        };

        return Some(match res {
            Ok((text, structured)) => Json::obj(vec![
                ("jsonrpc", Json::s("2.0")),
                ("id", id),
                (
                    "result",
                    Json::obj(vec![
                        ("content", Json::Array(vec![Json::obj(vec![("type", Json::s("text")), ("text", Json::s(text))])])),
                        ("structuredContent", structured),
                    ]),
                ),
            ]),
            Err(msg) => Json::obj(vec![
                ("jsonrpc", Json::s("2.0")),
                ("id", id),
                (
                    "result",
                    Json::obj(vec![
                        ("isError", Json::Bool(true)),
                        ("content", Json::Array(vec![Json::obj(vec![("type", Json::s("text")), ("text", Json::s(msg))])])),
                    ]),
                ),
            ]),
        });
    }

    Some(Json::obj(vec![
        ("jsonrpc", Json::s("2.0")),
        ("id", id),
        (
            "error",
            Json::obj(vec![
                ("code", Json::Number(-32601.0)),
                ("message", Json::s(format!("Method not found: {method}"))),
            ]),
        ),
    ]))
}

pub fn start_mcp_server() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req = match parse_json(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let err = Json::obj(vec![
                    ("jsonrpc", Json::s("2.0")),
                    ("id", Json::Null),
                    (
                        "error",
                        Json::obj(vec![
                            ("code", Json::Number(-32700.0)),
                            ("message", Json::s("Parse error")),
                        ]),
                    ),
                ]);
                let _ = writeln!(out, "{}", err.to_compact());
                let _ = out.flush();
                continue;
            }
        };
        if let Some(resp) = handle_mcp_request(&req) {
            let _ = writeln!(out, "{}", resp.to_compact());
            let _ = out.flush();
        }
    }
}
