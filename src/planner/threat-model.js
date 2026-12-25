import { TOOL_VERSION } from "../constants.js";
import { scanSource } from "../scanner/source-scan.js";
import { mapSecuritySurface } from "../scanner/surface-map.js";
import { auditDist } from "../scanner/dist-audit.js";

/**
 * Generate a repository-grounded STRIDE & Trust-Boundary Threat Model combining
 * static surface mapping, source findings, and optional release-artifact evidence.
 */
export function buildThreatModel(targetDir, options = {}) {
  const surface = options.surface || mapSecuritySurface(targetDir, options);
  const scan = options.sourceReport || scanSource(targetDir, options);
  const dist = options.distDir ? auditDist(options.distDir, options) : null;

  const allFindings = [...scan.findings, ...(dist ? dist.findings : [])];
  const byCategory = (ids) => allFindings.filter((f) => ids.includes(f.ruleId));

  const stride = [
    {
      category: "Spoofing",
      question: "Can an untrusted local process or client forge identity, roles, or update publisher authenticity?",
      evidenceFiles: surface.zones["auth-and-crypto"].files.slice(0, 10),
      findings: byCategory(["TB-002", "TB-004", "TB-005", "TB-011", "DIST-009", "DIST-014"]),
      mitigations: [
        "Verify privileged roles on an authoritative backend and issue short-lived signed claims rather than local password hashes.",
        "Pin Ed25519 / OS code-signing public keys and remove unsigned manifest exemptions.",
        "Deliver local IPC session tokens via HttpOnly cookie or isolated native bridge header, never URL query parameters.",
      ],
    },
    {
      category: "Tampering",
      question: "Can shipped binaries, JS bundles, cached policies, or update archives be modified on disk or in transit?",
      evidenceFiles: surface.zones["packaging-and-build"].files.slice(0, 10),
      findings: byCategory(["TB-003", "TB-004", "PKG-004", "PKG-006", "PKG-009", "RT-003", "DIST-008", "DIST-009", "DIST-014"]),
      mitigations: [
        "Sign executables, native extensions, and installers with OS code signing plus RFC 3161 timestamps.",
        "Sign SHA-256 manifests and cached policy JSONs with Ed25519 and fail closed on verification errors.",
        "Validate every archive extraction target resolves inside the intended directory before writing files.",
      ],
    },
    {
      category: "Repudiation",
      question: "Are security-relevant failures, tampered artifacts, and auth refusals logged cleanly without leaking secrets?",
      evidenceFiles: surface.zones["auth-and-crypto"].files.slice(0, 10),
      findings: byCategory(["DIST-005", "PKG-002"]),
      mitigations: [
        "Emit structured audit logs for authentication, integrity verification, and privilege denials with secret redaction.",
        "Keep runtime logs strictly under user-local data directories excluded from packaged releases.",
      ],
    },
    {
      category: "Information Disclosure",
      question: "What secrets, source code, schemas, or debug metadata can be read offline from dist/ or at runtime?",
      evidenceFiles: [
        ...surface.zones["packaging-and-build"].files.slice(0, 5),
        ...surface.zones["client-ui"].files.slice(0, 5),
      ],
      findings: byCategory([
        "SEC-001", "SEC-002", "SEC-003", "SEC-004", "SEC-005",
        "TB-001", "TB-006", "TB-008", "TB-010",
        "PKG-001", "PKG-003", "PKG-005", "PKG-008", "PKG-010",
        "RT-001", "RT-002", "RT-005",
        "DIST-001", "DIST-002", "DIST-003", "DIST-004", "DIST-006", "DIST-007",
        "DIST-010", "DIST-011", "DIST-012", "DIST-013", "DIST-015",
      ]),
      mitigations: [
        "Move all static third-party API keys and tokens behind an authenticated server broker (zero embedded client secrets).",
        "Compile proprietary packages natively (Nuitka/Cython/NativeAOT/stripped Rust/Go) and disable sourcemaps, PDBs, and production OpenAPI schemas.",
        "Run dual-encoding (UTF-8 + UTF-16-LE) secret scans and release-folder hygiene gates on every build.",
      ],
    },
    {
      category: "Denial of Service",
      question: "Can malformed inputs, untrusted archives, or missing lockfiles break startup, builds, or availability?",
      evidenceFiles: surface.zones["api-and-ipc"].files.slice(0, 10),
      findings: byCategory(["RT-003", "RT-007", "PKG-007"]),
      mitigations: [
        "Enforce bounded input sizes, strict schema validation, and explicit timeouts on external tool/network calls.",
        "Commit lockfiles and pin CI actions/container digests for reproducible, tamper-resistant builds.",
      ],
    },
    {
      category: "Elevation of Privilege",
      question: "Can untrusted input reach dynamic code execution, shell commands, SQL strings, or unsandboxed renderer APIs?",
      evidenceFiles: surface.zones["api-and-ipc"].files.slice(0, 10),
      findings: byCategory(["TB-007", "TB-009", "TB-011", "PKG-004", "RT-002", "RT-006"]),
      mitigations: [
        "Eliminate eval, new Function, unsafe pickle/yaml.load, shell=True, and string-interpolated SQL queries.",
        "Enforce Electron sandbox/contextIsolation/Fuses and strip inherited WebView2 remote-debugging arguments.",
      ],
    },
  ];

  return {
    mode: "threat-model",
    tool: "hardenship",
    version: TOOL_VERSION,
    target: surface.target,
    stacks: surface.stacks,
    sourceScore: scan.score,
    distScore: dist ? dist.score : null,
    posture: surface.posture,
    entryPointsCount: surface.entryPoints.total,
    zones: surface.zones,
    architecturalQuestions: surface.architecturalQuestions,
    stride,
  };
}
