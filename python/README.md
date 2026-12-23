# hardenship

Zero-dependency Python CLI, library, and stdio MCP server for defensive source-code security scanning, UTF-8/UTF-16-LE secret detection (matched values redacted), `dist/` release-artifact gating (including Windows PE32/PE32+ and PyInstaller CArchive inspection), STRIDE threat modeling, and 5-layer hardening plans.

Requires Python 3.10+. No third-party runtime dependencies.

## Install

```bash
uvx hardenship scan .
pipx install hardenship
pip install hardenship
```

## CLI Usage

```bash
hardenship map .
hardenship scan . --fail-on high
hardenship scan . --format sarif -o hardenship.sarif --fail-on high
hardenship dist ./dist --fail-on high
hardenship dist ./dist/MyApp --product-package myapp --fail-on high
hardenship threat-model . --dist ./dist -o THREAT-MODEL.md
hardenship plan . --dist ./dist -o HARDENING-PLAN.md
hardenship rules --format json
hardenship --mcp
```

## Python Library API

```python
from hardenship import (
    audit_dist,
    build_hardening_plan,
    build_threat_model,
    format_sarif,
    map_security_surface,
    scan_source,
)

report = scan_source(".")
print(report["score"], report["summary"])
sarif_json = format_sarif(report)
```

Full documentation, rule catalog, GitHub Action, and multi-harness plugin manifests: https://github.com/TranHoaiPhu/hardenship
