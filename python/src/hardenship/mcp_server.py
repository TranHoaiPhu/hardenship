from __future__ import annotations

import json
import os
import sys
from typing import Any

from .constants import TOOL_NAME, TOOL_VERSION
from .dist_audit import audit_dist
from .formatters import (
    format_json,
    format_plan_markdown,
    format_report_markdown,
    format_report_terminal,
    format_sarif,
    format_surface_map_terminal,
    format_threat_model_markdown,
)
from .hardening_plan import build_hardening_plan
from .source_scan import scan_source
from .surface_map import map_security_surface
from .threat_model import build_threat_model

SUPPORTED_PROTOCOL_VERSIONS = (
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)
DEFAULT_PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": TOOL_NAME, "version": TOOL_VERSION}

_READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "hardenship_map",
        "description": "Map a repository's security surface: trust-boundary zones (auth/crypto, API/IPC, packaging, CI, client UI), HTTP/IPC entry points, and signing/CI posture.",
        "annotations": _READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Target repository directory (defaults to current working directory)."},
                "ignore": {"type": "array", "items": {"type": "string"}, "description": "Optional extra ignore glob patterns."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "hardenship_scan",
        "description": "Scan source code for client-side trust-boundary flaws, UTF-8/UTF-16-LE secret leaks (matched values redacted), packaging gaps, and local IPC/runtime risks.",
        "annotations": _READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Target source directory (defaults to current working directory)."},
                "format": {"type": "string", "enum": ["text", "json", "markdown", "sarif"], "description": "Text rendering format (default: text)."},
                "includeTests": {"type": "boolean", "description": "Apply all rules to test, fixture, example, and docs trees (default: secrets only)."},
                "ignore": {"type": "array", "items": {"type": "string"}, "description": "Optional extra ignore glob patterns."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "hardenship_dist",
        "description": "Audit a built release or dist directory for leaked sourcemaps, debug symbols, credentials, raw source, backups, uncompiled product bytecode, and missing integrity signatures.",
        "annotations": _READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": {"type": "string", "description": "Path to the built distribution or release directory."},
                "productPackages": {"type": "array", "items": {"type": "string"}, "description": "Optional Python product package names to verify zero uncompiled .py/.pyc bytecode shipped."},
                "skipIntegrityCheck": {"type": "boolean", "description": "Skip DIST-008/DIST-009 integrity manifest and detached signature checks."},
                "format": {"type": "string", "enum": ["text", "json", "markdown", "sarif"], "description": "Text rendering format (default: text)."},
                "ignore": {"type": "array", "items": {"type": "string"}, "description": "Optional extra ignore glob patterns."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "hardenship_threat_model",
        "description": "Generate a repository-grounded STRIDE threat model, crown-jewel asset table, trust-boundary diagram, and testable CI security requirements.",
        "annotations": _READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Target repository directory (defaults to current working directory)."},
                "distPath": {"type": "string", "description": "Optional built release directory to include in the threat model."},
                "includeTests": {"type": "boolean", "description": "Apply all source rules to test, example, and docs trees."},
                "productPackages": {"type": "array", "items": {"type": "string"}, "description": "Optional Python product package names for dist bytecode checks."},
                "ignore": {"type": "array", "items": {"type": "string"}, "description": "Optional extra ignore glob patterns."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "hardenship_plan",
        "description": "Generate a stack-aware 5-layer defense-in-depth hardening plan with concrete compiler flags, boundary refactors, and runnable verification gates.",
        "annotations": _READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Target repository directory (defaults to current working directory)."},
                "distPath": {"type": "string", "description": "Optional built release directory to include in the hardening plan."},
                "includeTests": {"type": "boolean", "description": "Apply all source rules to test, example, and docs trees."},
                "productPackages": {"type": "array", "items": {"type": "string"}, "description": "Optional Python product package names for dist bytecode checks."},
                "ignore": {"type": "array", "items": {"type": "string"}, "description": "Optional extra ignore glob patterns."},
            },
            "additionalProperties": False,
        },
    },
]


def _normalize_str_list(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    return [entry.strip() for entry in raw if isinstance(entry, str) and entry.strip()]


def _resolve_target(raw_path: Any) -> str:
    if isinstance(raw_path, str) and raw_path.strip():
        return os.path.abspath(os.path.join(os.getcwd(), raw_path.strip()))
    return os.getcwd()


def _render_report(report: dict[str, Any], fmt: str | None) -> str:
    if fmt == "json":
        return format_json(report)
    if fmt == "markdown":
        return format_report_markdown(report)
    if fmt == "sarif":
        return format_sarif(report)
    return format_report_terminal(report)


def handle_mcp_request(request: Any) -> dict[str, Any] | None:
    if not isinstance(request, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    if "id" not in request:
        return None
    req_id = request["id"]
    method = request.get("method")
    params = request.get("params") if isinstance(request.get("params"), dict) else {}

    if method == "initialize":
        requested = params.get("protocolVersion") if isinstance(params.get("protocolVersion"), str) else ""
        negotiated = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        tool_name = params.get("name") if isinstance(params.get("name"), str) else ""
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        try:
            if tool_name == "hardenship_map":
                surface = map_security_surface(_resolve_target(args.get("path")), ignore=_normalize_str_list(args.get("ignore")))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": format_surface_map_terminal(surface)}], "structuredContent": surface},
                }
            if tool_name == "hardenship_scan":
                report = scan_source(
                    _resolve_target(args.get("path")),
                    ignore=_normalize_str_list(args.get("ignore")),
                    include_tests=args.get("includeTests") is True,
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": _render_report(report, args.get("format"))}], "structuredContent": report},
                }
            if tool_name == "hardenship_dist":
                raw_path = args.get("path")
                if not isinstance(raw_path, str) or not raw_path.strip():
                    raise ValueError("hardenship_dist requires a non-empty 'path' argument.")
                report = audit_dist(
                    _resolve_target(raw_path),
                    ignore=_normalize_str_list(args.get("ignore")),
                    product_packages=_normalize_str_list(args.get("productPackages")),
                    skip_integrity_check=args.get("skipIntegrityCheck") is True,
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": _render_report(report, args.get("format"))}], "structuredContent": report},
                }
            if tool_name == "hardenship_threat_model":
                dist_raw = args.get("distPath")
                dist_dir = _resolve_target(dist_raw) if isinstance(dist_raw, str) and dist_raw.strip() else None
                model = build_threat_model(
                    _resolve_target(args.get("path")),
                    ignore=_normalize_str_list(args.get("ignore")),
                    include_tests=args.get("includeTests") is True,
                    dist_dir=dist_dir,
                    product_packages=_normalize_str_list(args.get("productPackages")),
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": format_threat_model_markdown(model)}], "structuredContent": model},
                }
            if tool_name == "hardenship_plan":
                dist_raw = args.get("distPath")
                dist_dir = _resolve_target(dist_raw) if isinstance(dist_raw, str) and dist_raw.strip() else None
                plan = build_hardening_plan(
                    _resolve_target(args.get("path")),
                    ignore=_normalize_str_list(args.get("ignore")),
                    include_tests=args.get("includeTests") is True,
                    dist_dir=dist_dir,
                    product_packages=_normalize_str_list(args.get("productPackages")),
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": format_plan_markdown(plan)}], "structuredContent": plan},
                }
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"}}
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
            }

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def start_mcp_server() -> None:
    for line in sys.stdin:
        trimmed = line.strip()
        if not trimmed:
            continue
        try:
            request = json.loads(trimmed)
        except ValueError:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + "\n")
            sys.stdout.flush()
            continue
        response = handle_mcp_request(request)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()
