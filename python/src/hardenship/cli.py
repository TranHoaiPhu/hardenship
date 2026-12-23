from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

from .constants import TOOL_VERSION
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
from .mcp_server import start_mcp_server
from .rules import SECRET_PATTERNS, SOURCE_RULES
from .source_scan import exceeds_threshold, scan_source
from .surface_map import map_security_surface
from .threat_model import build_threat_model

HELP_TEXT = f"""hardenship v{TOOL_VERSION}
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
"""

FAIL_ON_LEVELS = ("critical", "high", "medium", "low", "none")

COMMAND_FORMATS = {
    "map": ("text", "json"),
    "scan": ("text", "json", "markdown", "md", "sarif"),
    "dist": ("text", "json", "markdown", "md", "sarif"),
    "threat-model": ("text", "markdown", "md", "json"),
    "plan": ("text", "markdown", "md", "json"),
    "rules": ("text", "json"),
    "mcp": ("text", "json"),
}

VALUE_FLAGS = {
    "--format": "format",
    "-o": "out",
    "--out": "out",
    "--fail-on": "failOn",
    "--ignore": "ignore",
    "--product-package": "productPackages",
    "--dist": "dist",
}

LOWERCASE_FLAGS = {"format", "failOn"}


def parse_args(argv: list[str]) -> tuple[str, list[str], dict[str, Any]]:
    positionals: list[str] = []
    flags: dict[str, Any] = {
        "format": "text",
        "out": "",
        "failOn": "none",
        "ignore": [],
        "productPackages": [],
        "dist": "",
        "skipIntegrityCheck": False,
        "includeTests": False,
        "mcp": False,
        "help": False,
        "version": False,
    }
    format_set = False
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--":
            positionals.extend(argv[i + 1 :])
            break
        eq = arg.find("=") if arg.startswith("--") else -1
        name = arg[:eq] if eq > 0 else arg
        if name in VALUE_FLAGS:
            value: str | None
            if eq > 0:
                value = arg[eq + 1 :]
            elif i + 1 < len(argv) and not argv[i + 1].startswith("-"):
                i += 1
                value = argv[i]
            else:
                value = None
            if not value:
                raise ValueError(f"Option {name} requires a value.")
            key = VALUE_FLAGS[name]
            normalized = value.lower() if key in LOWERCASE_FLAGS else value
            if isinstance(flags[key], list):
                flags[key].append(normalized)
            else:
                flags[key] = normalized
            if key == "format":
                format_set = True
            i += 1
            continue
        if eq > 0:
            raise ValueError(f"Option {name} does not take a value.")
        if arg in ("-h", "--help"):
            flags["help"] = True
        elif arg in ("-v", "--version"):
            flags["version"] = True
        elif arg == "--skip-integrity-check":
            flags["skipIntegrityCheck"] = True
        elif arg == "--include-tests":
            flags["includeTests"] = True
        elif arg == "--mcp":
            flags["mcp"] = True
        elif arg.startswith("-") and arg != "-":
            raise ValueError(f"Unknown option: {arg}")
        else:
            positionals.append(arg)
        i += 1

    command = positionals[0] if positionals else ""
    if flags["failOn"] not in FAIL_ON_LEVELS:
        raise ValueError(f'Invalid --fail-on "{flags["failOn"]}". Use one of: {", ".join(FAIL_ON_LEVELS)}.')
    allowed = COMMAND_FORMATS.get(command)
    if format_set and allowed and flags["format"] not in allowed:
        raise ValueError(f'Invalid --format "{flags["format"]}" for "{command}". Use one of: {", ".join(allowed)}.')
    return command, positionals[1:], flags


def _write_output(text: str, out_path: str) -> None:
    if out_path:
        resolved = os.path.abspath(out_path)
        Path(resolved).parent.mkdir(parents=True, exist_ok=True)
        Path(resolved).write_text(text, encoding="utf-8")
        sys.stderr.write(f"Written report to {resolved}\n")
        return
    sys.stdout.write(text)


def _render_report(report: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return format_json(report)
    if fmt in ("markdown", "md"):
        return format_report_markdown(report)
    if fmt == "sarif":
        return format_sarif(report)
    return format_report_terminal(report)


def _run_rules_command(fmt: str) -> str:
    seen: set[str] = set()
    catalog: list[dict[str, str]] = []
    for s in SECRET_PATTERNS:
        key = f"{s['id']}:{s['name']}"
        if key not in seen:
            seen.add(key)
            catalog.append({
                "id": s["id"],
                "severity": s["severity"],
                "category": "secrets",
                "cwe": s["cwe"],
                "title": s["name"],
            })
    for r in SOURCE_RULES:
        catalog.append({
            "id": r["id"],
            "severity": r["severity"],
            "category": r["category"],
            "cwe": r["cwe"],
            "title": r["title"],
        })
    if fmt == "json":
        return format_json(catalog)
    lines = [
        "Rule ID  | Severity | Category       | CWE     | Description",
        "---------|----------|----------------|---------|------------",
    ]
    for row in catalog:
        lines.append(
            f"{row['id']:<8} | {row['severity'].upper():<8} | {row['category']:<14} | {(row['cwe'] or '-'):<7} | {row['title']}"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    try:
        command, args, flags = parse_args(args_list)
        if flags["version"]:
            sys.stdout.write(f"{TOOL_VERSION}\n")
            return 0
        if flags["mcp"] or command == "mcp":
            start_mcp_server()
            return 0
        if flags["help"] or not command:
            sys.stdout.write(HELP_TEXT)
            return 0

        if command == "map":
            surface = map_security_surface(args[0] if args else ".", ignore=flags["ignore"])
            rendered = format_json(surface) if flags["format"] == "json" else format_surface_map_terminal(surface)
            _write_output(rendered, flags["out"])
            return 0

        if command == "scan":
            report = scan_source(args[0] if args else ".", ignore=flags["ignore"], include_tests=flags["includeTests"])
            _write_output(_render_report(report, flags["format"]), flags["out"])
            return 1 if exceeds_threshold(report["findings"], flags["failOn"]) else 0

        if command == "threat-model":
            model = build_threat_model(
                args[0] if args else ".",
                ignore=flags["ignore"],
                include_tests=flags["includeTests"],
                dist_dir=flags["dist"] or None,
                product_packages=flags["productPackages"],
            )
            rendered = format_json(model) if flags["format"] == "json" else format_threat_model_markdown(model)
            _write_output(rendered, flags["out"])
            return 0

        if command == "dist":
            if not args:
                raise ValueError("`hardenship dist <dir>` requires a distribution directory path.")
            report = audit_dist(
                args[0],
                ignore=flags["ignore"],
                product_packages=flags["productPackages"],
                skip_integrity_check=flags["skipIntegrityCheck"],
            )
            _write_output(_render_report(report, flags["format"]), flags["out"])
            return 1 if exceeds_threshold(report["findings"], flags["failOn"]) else 0

        if command == "plan":
            plan = build_hardening_plan(
                args[0] if args else ".",
                ignore=flags["ignore"],
                include_tests=flags["includeTests"],
                dist_dir=flags["dist"] or None,
                product_packages=flags["productPackages"],
            )
            rendered = format_json(plan) if flags["format"] == "json" else format_plan_markdown(plan)
            _write_output(rendered, flags["out"])
            return 0

        if command == "rules":
            _write_output(_run_rules_command(flags["format"]), flags["out"])
            return 0

        raise ValueError(f'Unknown command "{command}". Run "hardenship --help" for usage.')
    except Exception as exc:
        sys.stderr.write(f"hardenship error: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
