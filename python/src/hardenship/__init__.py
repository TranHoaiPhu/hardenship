from .constants import TOOL_NAME, TOOL_URI, TOOL_VERSION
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
from .mcp_server import MCP_TOOLS, handle_mcp_request, start_mcp_server
from .source_scan import (
    compute_hardening_score,
    detect_stacks,
    exceeds_threshold,
    scan_source,
    summarize_by_severity,
)
from .surface_map import map_security_surface
from .threat_model import build_threat_model

__version__ = TOOL_VERSION

__all__ = [
    "__version__",
    "TOOL_NAME",
    "TOOL_URI",
    "TOOL_VERSION",
    "MCP_TOOLS",
    "audit_dist",
    "build_hardening_plan",
    "build_threat_model",
    "compute_hardening_score",
    "detect_stacks",
    "exceeds_threshold",
    "format_json",
    "format_plan_markdown",
    "format_report_markdown",
    "format_report_terminal",
    "format_sarif",
    "format_surface_map_terminal",
    "format_threat_model_markdown",
    "handle_mcp_request",
    "map_security_surface",
    "scan_source",
    "start_mcp_server",
    "summarize_by_severity",
]
