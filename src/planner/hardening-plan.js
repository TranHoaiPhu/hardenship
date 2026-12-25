import { TOOL_VERSION } from "../constants.js";
import { scanSource } from "../scanner/source-scan.js";
import { auditDist } from "../scanner/dist-audit.js";

function stackRecommendations(stacks) {
  const recs = {
    layer0: [
      "Audit every secret or credential referenced by client-side code; move upstream API keys and privileged tokens behind an authenticated backend token broker.",
      "Enforce authorization and entitlement checks server-side using signed, short-lived claims instead of client-verified password hashes or local flags.",
    ],
    layer1: [],
    layer2: [
      "Generate a deterministic SHA-256 manifest covering every shipped file and sign it with an offline or KMS-backed Ed25519 / Sigstore key.",
      "Pin the public verification key inside the compiled verifier and reject unsigned or mismatched manifests fail-closed.",
    ],
    layer3: [
      "Bind local companion APIs strictly to 127.0.0.1 with an ephemeral port and per-session token delivered via HttpOnly cookie or isolated IPC header (never URL query parameters).",
      "Disable interactive API schema/docs endpoints and verbose tracebacks in production builds.",
    ],
    layer4: [
      "Wire `npx hardenship scan . --format sarif -o hardenship.sarif --fail-on high` into pull-request CI and upload to GitHub Code Scanning.",
      "Run `npx hardenship dist <dist-dir> --fail-on high` as a blocking release gate before packaging installers or publishing artifacts.",
    ],
  };

  if (stacks.includes("python") || stacks.includes("pyinstaller") || stacks.includes("nuitka")) {
    recs.layer1.push(
      "Compile proprietary Python packages with Nuitka (`--standalone --lto=yes --no-pyi-file --python-flag=no_docstrings --python-flag=no_asserts`) so zero product `.py`/`.pyc` bytecode ships in release archives.",
      "Enable compiler/linker hardening (MSVC `/guard:cf /OPT:REF /OPT:ICF /DEBUG:NONE` or `-fvisibility=hidden -s`), enforce an import-time `__compiled__` frozen-host guard on Nuitka package `.pyd` extensions, and assert `product_bytecode == 0` in the release gate."
    );
    recs.layer2.push(
      "Sign the Windows executable, compiled `.pyd` extensions, and installer with an organizational Authenticode certificate and RFC 3161 timestamp."
    );
  }

  if (stacks.includes("fastapi")) {
    recs.layer3.push(
      "Set `docs_url=None, redoc_url=None, openapi_url=None` when running in packaged/production mode so OpenAPI schemas are not exposed."
    );
  }

  if (stacks.includes("webview")) {
    recs.layer3.push(
      "Clear or block inherited `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, `WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER`, `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`, `WEBVIEW2_USER_DATA_FOLDER`, and `WEBVIEW2_RELEASE_CHANNEL_PREFERENCE` before creating the WebView window in packaged builds.",
      "Serve bundled web assets from an authenticated in-memory encrypted archive (e.g., AES-256-GCM bound to the pinned release public key with `Cache-Control: no-store`) instead of loose readable JS/CSS files on disk.",
      "Avoid invasive Windows process DACL restrictions (`SetSecurityInfo` revoking `PROCESS_VM_READ`/`PROCESS_DUP_HANDLE`) and kernel thread anti-debug hooks (`ThreadHideFromDebugger`) on CLR/`pythonnet`/multi-process desktop apps — they crash `Python.Runtime.dll` init and `multiprocessing.spawn` (`WinError 5`); verify the packaged GUI opens cleanly, child-worker handle duplication (`OpenProcess(SYNCHRONIZE | PROCESS_DUP_HANDLE)`) succeeds, and periodic full-tree integrity re-hashing is throttled (`>= 15 min`)."
    );
  }

  if (stacks.includes("electron")) {
    recs.layer1.push(
      "Enable ASAR packaging with integrity verification and configure Electron Fuses (`RunAsNode=false`, `EnableNodeCliInspectArguments=false`, `EnableEmbeddedAsarIntegrityValidation=true`, `OnlyLoadAppFromAsar=true`)."
    );
    recs.layer3.push(
      "Lock every `BrowserWindow` to `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, and strict `Content-Security-Policy`."
    );
  }

  if (stacks.includes("tauri")) {
    recs.layer1.push(
      "Configure Cargo `[profile.release]` with `strip = true`, `lto = true`, `codegen-units = 1`, and `panic = \"abort\"`."
    );
    recs.layer3.push(
      "Restrict Tauri capabilities and IPC allowlists to the minimal command set required per window and enforce strict CSP in `tauri.conf.json`."
    );
  }

  if (stacks.includes("vite") || stacks.includes("frontend")) {
    recs.layer1.push(
      "Disable production sourcemaps (`build.sourcemap: false`) and drop debug logs (`esbuild: { drop: ['console', 'debugger'] }`). Keep sensitive algorithms and prompts out of frontend bundles."
    );
  }

  if (stacks.includes("rust")) {
    recs.layer1.push(
      "Configure `[profile.release]` with `strip = \"symbols\"`, `lto = true`, `codegen-units = 1`, and `panic = \"abort\"`."
    );
  }

  if (stacks.includes("go")) {
    recs.layer1.push(
      "Build Go release binaries with `-trimpath -ldflags=\"-s -w\"` to strip symbol tables, DWARF info, and local build paths."
    );
  }

  if (stacks.includes("dotnet")) {
    recs.layer1.push(
      "Publish .NET assemblies with NativeAOT (`PublishAot=true`) or trimmed ReadyToRun builds, omit `.pdb` files from shipped bundles, and Authenticode-sign assemblies."
    );
  }

  if (stacks.includes("docker")) {
    recs.layer1.push(
      "Use multi-stage distroless or minimal runtime images, run as a non-root UID, and exclude build toolchains, `.git`, and secrets from final layers."
    );
  }

  if (recs.layer1.length === 0) {
    recs.layer1.push(
      "Strip debug symbols, sourcemaps, development comments, and unused build artifacts before staging release packages."
    );
  }

  return recs;
}

/**
 * Build a 5-layer defense-in-depth hardening plan grounded in actual scan results.
 */
export function buildHardeningPlan(targetDir, options = {}) {
  const sourceReport = options.sourceReport || scanSource(targetDir, options);
  const distReport = options.distDir ? auditDist(options.distDir, options) : null;
  const allFindings = [
    ...sourceReport.findings,
    ...(distReport ? distReport.findings : []),
  ];

  const stacks = sourceReport.stacks;
  const recs = stackRecommendations(stacks);

  const byLayer = {
    layer0: allFindings.filter((f) => f.category === "secrets" || ["TB-001", "TB-002", "TB-008", "TB-011"].includes(f.ruleId)),
    layer1: allFindings.filter((f) => f.category === "packaging"),
    layer2: allFindings.filter((f) => f.category === "integrity" || ["TB-003", "TB-004", "TB-010", "PKG-006", "PKG-009"].includes(f.ruleId)),
    layer3: allFindings.filter((f) => f.category === "runtime" || ["TB-005", "TB-006", "TB-007", "TB-009", "RT-006", "RT-007"].includes(f.ruleId)),
    layer4: [],
  };
  // Every finding must land in at least one layer; unmapped rules default to runtime hardening.
  const placed = new Set(Object.values(byLayer).flat());
  for (const finding of allFindings) {
    if (!placed.has(finding)) {
      byLayer.layer3.push(finding);
    }
  }

  return {
    tool: "hardenship",
    version: TOOL_VERSION,
    target: sourceReport.target,
    stacks,
    sourceScore: sourceReport.score,
    distScore: distReport ? distReport.score : null,
    summary: sourceReport.summary,
    distSummary: distReport ? distReport.summary : null,
    layers: [
      {
        id: "layer-0",
        name: "Layer 0: Trust Boundaries & Server Authority",
        principle: "Obfuscation raises analysis cost; only an authoritative trust boundary keeps a secret.",
        findingsCount: byLayer.layer0.length,
        findings: byLayer.layer0.slice(0, 15),
        actions: recs.layer0,
      },
      {
        id: "layer-1",
        name: "Layer 1: Build Compilation, Symbol Stripping & Bundle Hygiene",
        principle: "Never ship raw source, bytecode, sourcemaps, or debug symbols in production artifacts.",
        findingsCount: byLayer.layer1.length,
        findings: byLayer.layer1.slice(0, 15),
        actions: recs.layer1,
      },
      {
        id: "layer-2",
        name: "Layer 2: Cryptographic Signing & Artifact Integrity",
        principle: "Verify executable and manifest authenticity fail-closed before trusting local state.",
        findingsCount: byLayer.layer2.length,
        findings: byLayer.layer2.slice(0, 15),
        actions: recs.layer2,
      },
      {
        id: "layer-3",
        name: "Layer 3: Runtime, Session & Local IPC Hardening",
        principle: "Minimize local attack surface across loopback APIs, WebViews, headers, and deserializers.",
        findingsCount: byLayer.layer3.length,
        findings: byLayer.layer3.slice(0, 15),
        actions: recs.layer3,
      },
      {
        id: "layer-4",
        name: "Layer 4: Automated CI/CD Release Gates",
        principle: "Prevent hardening regressions automatically on every pull request and release cut.",
        findingsCount: byLayer.layer4.length,
        findings: [],
        actions: recs.layer4,
      },
    ],
  };
}
