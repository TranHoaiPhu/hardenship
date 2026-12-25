use std::path::Path;

use crate::dist_audit::audit_dist;
use crate::rules::Finding;
use crate::source_scan::{scan_source, SeveritySummary};
use crate::surface_map::{map_security_surface, Posture, SurfaceMap, ZoneInfo};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct StrideRow {
    pub category: String,
    pub question: String,
    pub evidence_files: Vec<String>,
    pub findings: Vec<Finding>,
    pub mitigations: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ThreatModel {
    pub target: String,
    pub stacks: Vec<String>,
    pub source_score: u32,
    pub dist_score: Option<u32>,
    pub posture: Posture,
    pub entry_points_count: usize,
    pub zones: BTreeMap<String, ZoneInfo>,
    pub architectural_questions: Vec<String>,
    pub stride: Vec<StrideRow>,
}

#[derive(Debug, Clone)]
pub struct PlanLayer {
    pub id: String,
    pub name: String,
    pub principle: String,
    pub findings_count: usize,
    pub findings: Vec<Finding>,
    pub actions: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct HardeningPlan {
    pub target: String,
    pub stacks: Vec<String>,
    pub source_score: u32,
    pub dist_score: Option<u32>,
    pub summary: SeveritySummary,
    pub dist_summary: Option<SeveritySummary>,
    pub layers: Vec<PlanLayer>,
}

fn by_ids(findings: &[Finding], ids: &[&str]) -> Vec<Finding> {
    findings
        .iter()
        .filter(|f| ids.contains(&f.rule_id.as_str()))
        .cloned()
        .collect()
}

pub fn build_threat_model(
    target_dir: &Path,
    extra_ignore: &[String],
    include_tests: bool,
    dist_dir: Option<&Path>,
    product_packages: &[String],
) -> Result<ThreatModel, String> {
    let surf: SurfaceMap = map_security_surface(target_dir, extra_ignore)?;
    let scan = scan_source(target_dir, extra_ignore, include_tests)?;
    let dist = match dist_dir {
        Some(d) => Some(audit_dist(d, extra_ignore, product_packages, false)?),
        None => None,
    };

    let mut all_findings = scan.findings.clone();
    if let Some(ref d) = dist {
        all_findings.extend(d.findings.clone());
    }

    let zfiles = |k: &str, n: usize| -> Vec<String> {
        surf.zones
            .get(k)
            .map(|z| z.files.iter().take(n).cloned().collect())
            .unwrap_or_default()
    };
    let mut info_ev = zfiles("packaging-and-build", 5);
    info_ev.extend(zfiles("client-ui", 5));

    let stride = vec![
        StrideRow {
            category: "Spoofing".into(),
            question: "Can an untrusted local process or client forge identity, roles, or update publisher authenticity?".into(),
            evidence_files: zfiles("auth-and-crypto", 10),
            findings: by_ids(&all_findings, &["TB-002", "TB-004", "TB-005", "TB-011", "DIST-009", "DIST-014"]),
            mitigations: vec![
                "Verify privileged roles on an authoritative backend and issue short-lived signed claims rather than local password hashes.".into(),
                "Pin Ed25519 / OS code-signing public keys and remove unsigned manifest exemptions.".into(),
                "Deliver local IPC session tokens via HttpOnly cookie or isolated native bridge header, never URL query parameters.".into(),
            ],
        },
        StrideRow {
            category: "Tampering".into(),
            question: "Can shipped binaries, JS bundles, cached policies, or update archives be modified on disk or in transit?".into(),
            evidence_files: zfiles("packaging-and-build", 10),
            findings: by_ids(&all_findings, &["TB-003", "TB-004", "PKG-004", "PKG-006", "PKG-009", "RT-003", "DIST-008", "DIST-009", "DIST-014"]),
            mitigations: vec![
                "Sign executables, native extensions, and installers with OS code signing plus RFC 3161 timestamps.".into(),
                "Sign SHA-256 manifests and cached policy JSONs with Ed25519 and fail closed on verification errors.".into(),
                "Validate every archive extraction target resolves inside the intended directory before writing files.".into(),
            ],
        },
        StrideRow {
            category: "Repudiation".into(),
            question: "Are security-relevant failures, tampered artifacts, and auth refusals logged cleanly without leaking secrets?".into(),
            evidence_files: zfiles("auth-and-crypto", 10),
            findings: by_ids(&all_findings, &["DIST-005", "PKG-002"]),
            mitigations: vec![
                "Emit structured audit logs for authentication, integrity verification, and privilege denials with secret redaction.".into(),
                "Keep runtime logs strictly under user-local data directories excluded from packaged releases.".into(),
            ],
        },
        StrideRow {
            category: "Information Disclosure".into(),
            question: "What secrets, source code, schemas, or debug metadata can be read offline from dist/ or at runtime?".into(),
            evidence_files: info_ev,
            findings: by_ids(
                &all_findings,
                &[
                    "SEC-001", "SEC-002", "SEC-003", "SEC-004", "SEC-005",
                    "TB-001", "TB-006", "TB-008", "TB-010",
                    "PKG-001", "PKG-003", "PKG-005", "PKG-008", "PKG-010",
                    "RT-001", "RT-002", "RT-005",
                    "DIST-001", "DIST-002", "DIST-003", "DIST-004", "DIST-006", "DIST-007",
                    "DIST-010", "DIST-011", "DIST-012", "DIST-013", "DIST-015",
                ],
            ),
            mitigations: vec![
                "Move all static third-party API keys and tokens behind an authenticated server broker (zero embedded client secrets).".into(),
                "Compile proprietary packages natively (Nuitka/Cython/NativeAOT/stripped Rust/Go) and disable sourcemaps, PDBs, and production OpenAPI schemas.".into(),
                "Run dual-encoding (UTF-8 + UTF-16-LE) secret scans and release-folder hygiene gates on every build.".into(),
            ],
        },
        StrideRow {
            category: "Denial of Service".into(),
            question: "Can malformed inputs, untrusted archives, or missing lockfiles break startup, builds, or availability?".into(),
            evidence_files: zfiles("api-and-ipc", 10),
            findings: by_ids(&all_findings, &["RT-003", "RT-007", "PKG-007"]),
            mitigations: vec![
                "Enforce bounded input sizes, strict schema validation, and explicit timeouts on external tool/network calls.".into(),
                "Commit lockfiles and pin CI actions/container digests for reproducible, tamper-resistant builds.".into(),
            ],
        },
        StrideRow {
            category: "Elevation of Privilege".into(),
            question: "Can untrusted input reach dynamic code execution, shell commands, SQL strings, or unsandboxed renderer APIs?".into(),
            evidence_files: zfiles("api-and-ipc", 10),
            findings: by_ids(&all_findings, &["TB-007", "TB-009", "TB-011", "PKG-004", "RT-002", "RT-006"]),
            mitigations: vec![
                "Eliminate eval, new Function, unsafe pickle/yaml.load, shell=True, and string-interpolated SQL queries.".into(),
                "Enforce Electron sandbox/contextIsolation/Fuses and strip inherited WebView2 remote-debugging arguments.".into(),
            ],
        },
    ];

    Ok(ThreatModel {
        target: surf.target,
        stacks: surf.stacks,
        source_score: scan.score,
        dist_score: dist.map(|d| d.score),
        posture: surf.posture,
        entry_points_count: surf.entry_points_total,
        zones: surf.zones,
        architectural_questions: surf.architectural_questions,
        stride,
    })
}

pub fn build_hardening_plan(
    target_dir: &Path,
    extra_ignore: &[String],
    include_tests: bool,
    dist_dir: Option<&Path>,
    product_packages: &[String],
) -> Result<HardeningPlan, String> {
    let scan = scan_source(target_dir, extra_ignore, include_tests)?;
    let dist = match dist_dir {
        Some(d) => Some(audit_dist(d, extra_ignore, product_packages, false)?),
        None => None,
    };
    let mut all_findings = scan.findings.clone();
    if let Some(ref d) = dist {
        all_findings.extend(d.findings.clone());
    }

    let stacks = &scan.stacks;
    let has = |s: &str| stacks.iter().any(|x| x == s);

    let l0_actions = vec![
        "Audit every secret or credential referenced by client-side code; move upstream API keys and privileged tokens behind an authenticated backend token broker.".into(),
        "Enforce authorization and entitlement checks server-side using signed, short-lived claims instead of client-verified password hashes or local flags.".into(),
    ];
    let mut l1_actions = Vec::new();
    let mut l2_actions = vec![
        "Generate a deterministic SHA-256 manifest covering every shipped file and sign it with an offline or KMS-backed Ed25519 / Sigstore key.".into(),
        "Pin the public verification key inside the compiled verifier and reject unsigned or mismatched manifests fail-closed.".into(),
    ];
    let mut l3_actions = vec![
        "Bind local companion APIs strictly to 127.0.0.1 with an ephemeral port and per-session token delivered via HttpOnly cookie or isolated IPC header (never URL query parameters).".into(),
        "Disable interactive API schema/docs endpoints and verbose tracebacks in production builds.".into(),
    ];
    let l4_actions = vec![
        "Wire `hardenship scan . --format sarif -o hardenship.sarif --fail-on high` into pull-request CI and upload to GitHub Code Scanning.".into(),
        "Run `hardenship dist <dist-dir> --fail-on high` as a blocking release gate before packaging installers or publishing artifacts.".into(),
    ];

    if has("python") || has("pyinstaller") || has("nuitka") {
        l1_actions.push("Compile proprietary Python packages with Nuitka (`--standalone --lto=yes --no-pyi-file --python-flag=no_docstrings --python-flag=no_asserts`) so zero product `.py`/`.pyc` bytecode ships in release archives.".into());
        l1_actions.push("Enable compiler/linker hardening (MSVC `/guard:cf /OPT:REF /OPT:ICF /DEBUG:NONE` or `-fvisibility=hidden -s`), enforce an import-time `__compiled__` frozen-host guard on Nuitka package `.pyd` extensions, and assert `product_bytecode == 0` in the release gate.".into());
        l2_actions.push("Sign the Windows executable, compiled `.pyd` extensions, and installer with an organizational Authenticode certificate and RFC 3161 timestamp.".into());
    }
    if has("fastapi") {
        l3_actions.push("Set `docs_url=None, redoc_url=None, openapi_url=None` when running in packaged/production mode so OpenAPI schemas are not exposed.".into());
    }
    if has("webview") {
        l3_actions.push("Clear or block inherited `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, `WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER`, `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`, `WEBVIEW2_USER_DATA_FOLDER`, and `WEBVIEW2_RELEASE_CHANNEL_PREFERENCE` before creating the WebView window in packaged builds.".into());
        l3_actions.push("Serve bundled web assets from an authenticated in-memory encrypted archive (e.g., AES-256-GCM bound to the pinned release public key with `Cache-Control: no-store`) instead of loose readable JS/CSS files on disk.".into());
        l3_actions.push("Avoid invasive Windows process DACL restrictions (`SetSecurityInfo` revoking `PROCESS_VM_READ`/`PROCESS_DUP_HANDLE`) and kernel thread anti-debug hooks (`ThreadHideFromDebugger`) on CLR/`pythonnet`/multi-process desktop apps — they crash `Python.Runtime.dll` init and `multiprocessing.spawn` (`WinError 5`); verify the packaged GUI opens cleanly, child-worker handle duplication (`OpenProcess(SYNCHRONIZE | PROCESS_DUP_HANDLE)`) succeeds, and periodic full-tree integrity re-hashing is throttled (`>= 15 min`).".into());
    }
    if has("electron") {
        l1_actions.push("Enable ASAR packaging with integrity verification and configure Electron Fuses (`RunAsNode=false`, `EnableNodeCliInspectArguments=false`, `EnableEmbeddedAsarIntegrityValidation=true`, `OnlyLoadAppFromAsar=true`).".into());
        l3_actions.push("Lock every `BrowserWindow` to `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, and strict `Content-Security-Policy`.".into());
    }
    if has("tauri") {
        l1_actions.push("Configure Cargo `[profile.release]` with `strip = true`, `lto = true`, `codegen-units = 1`, and `panic = \"abort\"`.".into());
        l3_actions.push("Restrict Tauri capabilities and IPC allowlists to the minimal command set required per window and enforce strict CSP in `tauri.conf.json`.".into());
    }
    if has("vite") || has("frontend") {
        l1_actions.push("Disable production sourcemaps (`build.sourcemap: false`) and drop debug logs (`esbuild: { drop: ['console', 'debugger'] }`). Keep sensitive algorithms and prompts out of frontend bundles.".into());
    }
    if has("rust") {
        l1_actions.push("Configure `[profile.release]` with `strip = \"symbols\"`, `lto = true`, `codegen-units = 1`, and `panic = \"abort\"`.".into());
    }
    if has("go") {
        l1_actions.push("Build Go release binaries with `-trimpath -ldflags=\"-s -w\"` to strip symbol tables, DWARF info, and local build paths.".into());
    }
    if has("dotnet") {
        l1_actions.push("Publish .NET assemblies with NativeAOT (`PublishAot=true`) or trimmed ReadyToRun builds, omit `.pdb` files from shipped bundles, and Authenticode-sign assemblies.".into());
    }
    if has("docker") {
        l1_actions.push("Use multi-stage distroless or minimal runtime images, run as a non-root UID, and exclude build toolchains, `.git`, and secrets from final layers.".into());
    }
    if l1_actions.is_empty() {
        l1_actions.push("Strip debug symbols, sourcemaps, development comments, and unused build artifacts before staging release packages.".into());
    }

    let mut l0 = Vec::new();
    let mut l1 = Vec::new();
    let mut l2 = Vec::new();
    let mut l3 = Vec::new();
    for f in &all_findings {
        let mut placed = false;
        if f.category == "secrets" || matches!(f.rule_id.as_str(), "TB-001" | "TB-002" | "TB-008" | "TB-011") {
            l0.push(f.clone());
            placed = true;
        }
        if f.category == "packaging" {
            l1.push(f.clone());
            placed = true;
        }
        if f.category == "integrity" || matches!(f.rule_id.as_str(), "TB-003" | "TB-004" | "TB-010" | "PKG-006" | "PKG-009") {
            l2.push(f.clone());
            placed = true;
        }
        if f.category == "runtime" || matches!(f.rule_id.as_str(), "TB-005" | "TB-006" | "TB-007" | "TB-009" | "RT-006" | "RT-007") {
            l3.push(f.clone());
            placed = true;
        }
        if !placed {
            l3.push(f.clone());
        }
    }

    let mk = |id: &str, name: &str, principle: &str, list: Vec<Finding>, actions: Vec<String>| PlanLayer {
        id: id.into(),
        name: name.into(),
        principle: principle.into(),
        findings_count: list.len(),
        findings: list.into_iter().take(15).collect(),
        actions,
    };

    Ok(HardeningPlan {
        target: scan.target,
        stacks: scan.stacks,
        source_score: scan.score,
        dist_score: dist.as_ref().map(|d| d.score),
        summary: scan.summary,
        dist_summary: dist.map(|d| d.summary),
        layers: vec![
            mk("layer-0", "Layer 0: Trust Boundaries & Server Authority", "Obfuscation raises analysis cost; only an authoritative trust boundary keeps a secret.", l0, l0_actions),
            mk("layer-1", "Layer 1: Build Compilation, Symbol Stripping & Bundle Hygiene", "Never ship raw source, bytecode, sourcemaps, or debug symbols in production artifacts.", l1, l1_actions),
            mk("layer-2", "Layer 2: Cryptographic Signing & Artifact Integrity", "Verify executable and manifest authenticity fail-closed before trusting local state.", l2, l2_actions),
            mk("layer-3", "Layer 3: Runtime, Session & Local IPC Hardening", "Minimize local attack surface across loopback APIs, WebViews, headers, and deserializers.", l3, l3_actions),
            mk("layer-4", "Layer 4: Automated CI/CD Release Gates", "Prevent hardening regressions automatically on every pull request and release cut.", Vec::new(), l4_actions),
        ],
    })
}
