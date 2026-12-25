from __future__ import annotations

from pathlib import Path
from typing import Any

from .constants import TOOL_VERSION
from .dist_audit import audit_dist
from .source_scan import scan_source


def _stack_recommendations(stacks: list[str]) -> dict[str, list[str]]:
    recs: dict[str, list[str]] = {
        "layer0": [
            "Audit every secret or credential referenced by client-side code; move upstream API keys and privileged tokens behind an authenticated backend token broker.",
            "Enforce authorization and entitlement checks server-side using signed, short-lived claims instead of client-verified password hashes or local flags.",
        ],
        "layer1": [],
        "layer2": [
            "Generate a deterministic SHA-256 manifest covering every shipped file and sign it with an offline or KMS-backed Ed25519 / Sigstore key.",
            "Pin the public verification key inside the compiled verifier and reject unsigned or mismatched manifests fail-closed.",
        ],
        "layer3": [
            "Bind local companion APIs strictly to 127.0.0.1 with an ephemeral port and per-session token delivered via HttpOnly cookie or isolated IPC header (never URL query parameters).",
            "Disable interactive API schema/docs endpoints and verbose tracebacks in production builds.",
        ],
        "layer4": [
            "Wire `hardenship scan . --format sarif -o hardenship.sarif --fail-on high` into pull-request CI and upload to GitHub Code Scanning.",
            "Run `hardenship dist <dist-dir> --fail-on high` as a blocking release gate before packaging installers or publishing artifacts.",
        ],
    }

    if any(s in stacks for s in ("python", "pyinstaller", "nuitka")):
        recs["layer1"].append(
            "Compile proprietary Python packages with Nuitka (`--standalone --lto=yes --no-pyi-file --python-flag=no_docstrings --python-flag=no_asserts`) so zero product `.py`/`.pyc` bytecode ships in release archives."
        )
        recs["layer1"].append(
            "Enable compiler/linker hardening (MSVC `/guard:cf /OPT:REF /OPT:ICF /DEBUG:NONE` or `-fvisibility=hidden -s`), enforce an import-time `__compiled__` frozen-host guard on Nuitka package `.pyd` extensions, and assert `product_bytecode == 0` in the release gate."
        )
        recs["layer2"].append(
            "Sign the Windows executable, compiled `.pyd` extensions, and installer with an organizational Authenticode certificate and RFC 3161 timestamp."
        )

    if "fastapi" in stacks:
        recs["layer3"].append(
            "Set `docs_url=None, redoc_url=None, openapi_url=None` when running in packaged/production mode so OpenAPI schemas are not exposed."
        )

    if "webview" in stacks:
        recs["layer3"].append(
            "Clear or block inherited `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, `WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER`, `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`, `WEBVIEW2_USER_DATA_FOLDER`, and `WEBVIEW2_RELEASE_CHANNEL_PREFERENCE` before creating the WebView window in packaged builds."
        )
        recs["layer3"].append(
            "Serve bundled web assets from an authenticated in-memory encrypted archive (e.g., AES-256-GCM bound to the pinned release public key with `Cache-Control: no-store`) instead of loose readable JS/CSS files on disk."
        )
        recs["layer3"].append(
            "Avoid invasive Windows process DACL restrictions (`SetSecurityInfo` revoking `PROCESS_VM_READ`/`PROCESS_DUP_HANDLE`) and kernel thread anti-debug hooks (`ThreadHideFromDebugger`) on CLR/`pythonnet`/multi-process desktop apps — they crash `Python.Runtime.dll` init and `multiprocessing.spawn` (`WinError 5`); verify the packaged GUI opens cleanly, child-worker handle duplication (`OpenProcess(SYNCHRONIZE | PROCESS_DUP_HANDLE)`) succeeds, and periodic full-tree integrity re-hashing is throttled (`>= 15 min`)."
        )

    if "electron" in stacks:
        recs["layer1"].append(
            "Enable ASAR packaging with integrity verification and configure Electron Fuses (`RunAsNode=false`, `EnableNodeCliInspectArguments=false`, `EnableEmbeddedAsarIntegrityValidation=true`, `OnlyLoadAppFromAsar=true`)."
        )
        recs["layer3"].append(
            "Lock every `BrowserWindow` to `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, and strict `Content-Security-Policy`."
        )

    if "tauri" in stacks:
        recs["layer1"].append(
            'Configure Cargo `[profile.release]` with `strip = true`, `lto = true`, `codegen-units = 1`, and `panic = "abort"`.'
        )
        recs["layer3"].append(
            "Restrict Tauri capabilities and IPC allowlists to the minimal command set required per window and enforce strict CSP in `tauri.conf.json`."
        )

    if "vite" in stacks or "frontend" in stacks:
        recs["layer1"].append(
            "Disable production sourcemaps (`build.sourcemap: false`) and drop debug logs (`esbuild: { drop: ['console', 'debugger'] }`). Keep sensitive algorithms and prompts out of frontend bundles."
        )

    if "rust" in stacks:
        recs["layer1"].append(
            'Configure `[profile.release]` with `strip = "symbols"`, `lto = true`, `codegen-units = 1`, and `panic = "abort"`.'
        )

    if "go" in stacks:
        recs["layer1"].append(
            'Build Go release binaries with `-trimpath -ldflags="-s -w"` to strip symbol tables, DWARF info, and local build paths.'
        )

    if "dotnet" in stacks:
        recs["layer1"].append(
            "Publish .NET assemblies with NativeAOT (`PublishAot=true`) or trimmed ReadyToRun builds, omit `.pdb` files from shipped bundles, and Authenticode-sign assemblies."
        )

    if "docker" in stacks:
        recs["layer1"].append(
            "Use multi-stage distroless or minimal runtime images, run as a non-root UID, and exclude build toolchains, `.git`, and secrets from final layers."
        )

    if not recs["layer1"]:
        recs["layer1"].append(
            "Strip debug symbols, sourcemaps, development comments, and unused build artifacts before staging release packages."
        )

    return recs


def build_hardening_plan(
    target_dir: str | Path,
    ignore: list[str] | None = None,
    include_tests: bool = False,
    dist_dir: str | Path | None = None,
    product_packages: list[str] | None = None,
    source_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    src_report = source_report or scan_source(target_dir, ignore=ignore, include_tests=include_tests)
    dst_report = (
        audit_dist(dist_dir, ignore=ignore, product_packages=product_packages)
        if dist_dir
        else None
    )
    all_findings = [*src_report["findings"], *(dst_report["findings"] if dst_report else [])]
    recs = _stack_recommendations(src_report["stacks"])

    by_layer: dict[str, list[dict[str, Any]]] = {
        "layer0": [f for f in all_findings if f["category"] == "secrets" or f["ruleId"] in ("TB-001", "TB-002", "TB-008", "TB-011")],
        "layer1": [f for f in all_findings if f["category"] == "packaging"],
        "layer2": [f for f in all_findings if f["category"] == "integrity" or f["ruleId"] in ("TB-003", "TB-004", "TB-010", "PKG-006", "PKG-009")],
        "layer3": [f for f in all_findings if f["category"] == "runtime" or f["ruleId"] in ("TB-005", "TB-006", "TB-007", "TB-009", "RT-006", "RT-007")],
        "layer4": [],
    }
    placed = {id(item) for bucket in by_layer.values() for item in bucket}
    for finding in all_findings:
        if id(finding) not in placed:
            by_layer["layer3"].append(finding)

    return {
        "tool": "hardenship",
        "version": TOOL_VERSION,
        "target": src_report["target"],
        "stacks": src_report["stacks"],
        "sourceScore": src_report["score"],
        "distScore": dst_report["score"] if dst_report else None,
        "summary": src_report["summary"],
        "distSummary": dst_report["summary"] if dst_report else None,
        "layers": [
            {
                "id": "layer-0",
                "name": "Layer 0: Trust Boundaries & Server Authority",
                "principle": "Obfuscation raises analysis cost; only an authoritative trust boundary keeps a secret.",
                "findingsCount": len(by_layer["layer0"]),
                "findings": by_layer["layer0"][:15],
                "actions": recs["layer0"],
            },
            {
                "id": "layer-1",
                "name": "Layer 1: Build Compilation, Symbol Stripping & Bundle Hygiene",
                "principle": "Never ship raw source, bytecode, sourcemaps, or debug symbols in production artifacts.",
                "findingsCount": len(by_layer["layer1"]),
                "findings": by_layer["layer1"][:15],
                "actions": recs["layer1"],
            },
            {
                "id": "layer-2",
                "name": "Layer 2: Cryptographic Signing & Artifact Integrity",
                "principle": "Verify executable and manifest authenticity fail-closed before trusting local state.",
                "findingsCount": len(by_layer["layer2"]),
                "findings": by_layer["layer2"][:15],
                "actions": recs["layer2"],
            },
            {
                "id": "layer-3",
                "name": "Layer 3: Runtime, Session & Local IPC Hardening",
                "principle": "Minimize local attack surface across loopback APIs, WebViews, headers, and deserializers.",
                "findingsCount": len(by_layer["layer3"]),
                "findings": by_layer["layer3"][:15],
                "actions": recs["layer3"],
            },
            {
                "id": "layer-4",
                "name": "Layer 4: Automated CI/CD Release Gates",
                "principle": "Prevent hardening regressions automatically on every pull request and release cut.",
                "findingsCount": len(by_layer["layer4"]),
                "findings": [],
                "actions": recs["layer4"],
            },
        ],
    }
