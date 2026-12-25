from __future__ import annotations

from pathlib import Path
from typing import Any

from .constants import TOOL_VERSION
from .dist_audit import audit_dist
from .source_scan import scan_source
from .surface_map import map_security_surface


def build_threat_model(
    target_dir: str | Path,
    ignore: list[str] | None = None,
    include_tests: bool = False,
    dist_dir: str | Path | None = None,
    product_packages: list[str] | None = None,
    surface: dict[str, Any] | None = None,
    source_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    surf = surface or map_security_surface(target_dir, ignore=ignore)
    scan = source_report or scan_source(target_dir, ignore=ignore, include_tests=include_tests)
    dist = (
        audit_dist(dist_dir, ignore=ignore, product_packages=product_packages)
        if dist_dir
        else None
    )
    all_findings = [*scan["findings"], *(dist["findings"] if dist else [])]

    def by_cat(ids: tuple[str, ...]) -> list[dict[str, Any]]:
        return [f for f in all_findings if f["ruleId"] in ids]

    stride = [
        {
            "category": "Spoofing",
            "question": "Can an untrusted local process or client forge identity, roles, or update publisher authenticity?",
            "evidenceFiles": surf["zones"]["auth-and-crypto"]["files"][:10],
            "findings": by_cat(("TB-002", "TB-004", "TB-005", "TB-011", "DIST-009", "DIST-014")),
            "mitigations": [
                "Verify privileged roles on an authoritative backend and issue short-lived signed claims rather than local password hashes.",
                "Pin Ed25519 / OS code-signing public keys and remove unsigned manifest exemptions.",
                "Deliver local IPC session tokens via HttpOnly cookie or isolated native bridge header, never URL query parameters.",
            ],
        },
        {
            "category": "Tampering",
            "question": "Can shipped binaries, JS bundles, cached policies, or update archives be modified on disk or in transit?",
            "evidenceFiles": surf["zones"]["packaging-and-build"]["files"][:10],
            "findings": by_cat(("TB-003", "TB-004", "PKG-004", "PKG-006", "PKG-009", "RT-003", "DIST-008", "DIST-009", "DIST-014")),
            "mitigations": [
                "Sign executables, native extensions, and installers with OS code signing plus RFC 3161 timestamps.",
                "Sign SHA-256 manifests and cached policy JSONs with Ed25519 and fail closed on verification errors.",
                "Validate every archive extraction target resolves inside the intended directory before writing files.",
            ],
        },
        {
            "category": "Repudiation",
            "question": "Are security-relevant failures, tampered artifacts, and auth refusals logged cleanly without leaking secrets?",
            "evidenceFiles": surf["zones"]["auth-and-crypto"]["files"][:10],
            "findings": by_cat(("DIST-005", "PKG-002")),
            "mitigations": [
                "Emit structured audit logs for authentication, integrity verification, and privilege denials with secret redaction.",
                "Keep runtime logs strictly under user-local data directories excluded from packaged releases.",
            ],
        },
        {
            "category": "Information Disclosure",
            "question": "What secrets, source code, schemas, or debug metadata can be read offline from dist/ or at runtime?",
            "evidenceFiles": [
                *surf["zones"]["packaging-and-build"]["files"][:5],
                *surf["zones"]["client-ui"]["files"][:5],
            ],
            "findings": by_cat((
                "SEC-001", "SEC-002", "SEC-003", "SEC-004", "SEC-005",
                "TB-001", "TB-006", "TB-008", "TB-010",
                "PKG-001", "PKG-003", "PKG-005", "PKG-008", "PKG-010",
                "RT-001", "RT-002", "RT-005",
                "DIST-001", "DIST-002", "DIST-003", "DIST-004", "DIST-006", "DIST-007",
                "DIST-010", "DIST-011", "DIST-012", "DIST-013", "DIST-015",
            )),
            "mitigations": [
                "Move all static third-party API keys and tokens behind an authenticated server broker (zero embedded client secrets).",
                "Compile proprietary packages natively (Nuitka/Cython/NativeAOT/stripped Rust/Go) and disable sourcemaps, PDBs, and production OpenAPI schemas.",
                "Run dual-encoding (UTF-8 + UTF-16-LE) secret scans and release-folder hygiene gates on every build.",
            ],
        },
        {
            "category": "Denial of Service",
            "question": "Can malformed inputs, untrusted archives, or missing lockfiles break startup, builds, or availability?",
            "evidenceFiles": surf["zones"]["api-and-ipc"]["files"][:10],
            "findings": by_cat(("RT-003", "RT-007", "PKG-007")),
            "mitigations": [
                "Enforce bounded input sizes, strict schema validation, and explicit timeouts on external tool/network calls.",
                "Commit lockfiles and pin CI actions/container digests for reproducible, tamper-resistant builds.",
            ],
        },
        {
            "category": "Elevation of Privilege",
            "question": "Can untrusted input reach dynamic code execution, shell commands, SQL strings, or unsandboxed renderer APIs?",
            "evidenceFiles": surf["zones"]["api-and-ipc"]["files"][:10],
            "findings": by_cat(("TB-007", "TB-009", "TB-011", "PKG-004", "RT-002", "RT-006")),
            "mitigations": [
                "Eliminate eval, new Function, unsafe pickle/yaml.load, shell=True, and string-interpolated SQL queries.",
                "Enforce Electron sandbox/contextIsolation/Fuses and strip inherited WebView2 remote-debugging arguments.",
            ],
        },
    ]

    return {
        "mode": "threat-model",
        "tool": "hardenship",
        "version": TOOL_VERSION,
        "target": surf["target"],
        "stacks": surf["stacks"],
        "sourceScore": scan["score"],
        "distScore": dist["score"] if dist else None,
        "posture": surf["posture"],
        "entryPointsCount": surf["entryPoints"]["total"],
        "zones": surf["zones"],
        "architecturalQuestions": surf["architecturalQuestions"],
        "stride": stride,
    }
