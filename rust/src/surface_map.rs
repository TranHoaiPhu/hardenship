use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Instant;

use crate::constants::MAX_SOURCE_FILE_BYTES;
use crate::fs_walk::{
    basename_lower, ext_lower, is_source_candidate, load_ignore_patterns, walk_files,
};
use crate::source_scan::detect_stacks;

#[derive(Debug, Clone)]
pub struct ZoneInfo {
    pub label: String,
    pub count: usize,
    pub files: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct EntryPoint {
    pub kind: String,
    pub method: String,
    pub path: String,
    pub file: String,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub struct Posture {
    pub has_ci_workflow: bool,
    pub has_security_gate_in_ci: bool,
    pub has_code_signing: bool,
    pub has_manifest_signing: bool,
    pub lockfiles: Vec<String>,
    pub manifests: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SurfaceMap {
    pub target: String,
    pub stacks: Vec<String>,
    pub posture: Posture,
    pub zones: BTreeMap<String, ZoneInfo>,
    pub entry_points: Vec<EntryPoint>,
    pub entry_points_total: usize,
    pub architectural_questions: Vec<String>,
    pub total_files_discovered: usize,
    pub duration_ms: u128,
}

const LOCKFILES: &[&str] = &[
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "poetry.lock",
    "uv.lock",
    "pdm.lock",
    "pipfile.lock",
    "cargo.lock",
    "go.sum",
];

fn path_has_token(rel: &str, tokens: &[&str]) -> bool {
    let low = rel.to_ascii_lowercase();
    for seg in low.split(|c: char| matches!(c, '/' | '_' | '.' | '-')) {
        if tokens.contains(&seg) {
            return true;
        }
    }
    false
}

fn extract_quoted_arg(s: &str) -> Option<&str> {
    let t = s.trim_start();
    let q = t.chars().next()?;
    if q != '"' && q != '\'' {
        return None;
    }
    let end = t[1..].find(q)?;
    Some(&t[1..1 + end])
}

pub fn map_security_surface(target_dir: &Path, extra_ignore: &[String]) -> Result<SurfaceMap, String> {
    let started = Instant::now();
    let root_dir = fs::canonicalize(target_dir)
        .map_err(|_| format!("Target directory does not exist: {}", target_dir.display()))?;
    if !root_dir.is_dir() {
        return Err(format!("Target directory does not exist: {}", root_dir.display()));
    }

    let mut ignore_patterns = load_ignore_patterns(&root_dir);
    ignore_patterns.extend(extra_ignore.iter().cloned());
    let all_files = walk_files(&root_dir, true, &[], &ignore_patterns, true);
    let stacks = detect_stacks(&root_dir, &all_files);

    let zone_defs: [(&str, &str); 5] = [
        ("auth-and-crypto", "Authentication, Authorization & Cryptography"),
        ("api-and-ipc", "API Endpoints, Local Servers & IPC Bridges"),
        ("packaging-and-build", "Build, Compilation, Packaging & Installers"),
        ("ci-and-supply-chain", "CI/CD Pipelines & Dependency Manifests"),
        ("client-ui", "Frontend & Client UI Surface"),
    ];
    let mut zone_sets: BTreeMap<String, BTreeSet<String>> = zone_defs
        .iter()
        .map(|(k, _)| ((*k).to_string(), BTreeSet::new()))
        .collect();

    let mut entry_points = Vec::new();
    let mut lockfiles = Vec::new();
    let mut manifests = Vec::new();
    let mut has_ci_workflow = false;
    let mut has_security_gate_in_ci = false;
    let mut has_code_signing = false;
    let mut has_manifest_signing = false;

    for file in &all_files {
        let rel = &file.rel_posix;
        let base = basename_lower(rel);
        let ext = ext_lower(rel);
        if LOCKFILES.contains(&base.as_str()) {
            lockfiles.push(rel.clone());
        }
        if matches!(
            base.as_str(),
            "package.json" | "pyproject.toml" | "requirements.txt" | "cargo.toml" | "go.mod"
        ) {
            manifests.push(rel.clone());
        }
        let is_ci = rel.starts_with(".github/workflows/") || base == ".gitlab-ci.yml";
        if is_ci {
            has_ci_workflow = true;
            zone_sets.get_mut("ci-and-supply-chain").unwrap().insert(rel.clone());
        }
        if !is_source_candidate(rel) {
            continue;
        }
        if let Ok(meta) = fs::metadata(&file.abs_path) {
            if meta.len() > MAX_SOURCE_FILE_BYTES {
                continue;
            }
        }
        let Ok(content) = fs::read_to_string(&file.abs_path) else {
            continue;
        };
        let low = content.to_ascii_lowercase();

        if is_ci
            && ["hardenship", "codeql", "semgrep", "gitleaks", "trivy", "bandit", "sarif"]
                .iter()
                .any(|k| low.contains(k))
        {
            has_security_gate_in_ci = true;
        }
        if ["signtool", "codesign", "cosign", "notarytool"]
            .iter()
            .any(|k| low.contains(k))
        {
            has_code_signing = true;
        }
        if ["ed25519", "verify_manifest_signature", "files.sha256.sig", "sha256sums"]
            .iter()
            .any(|k| low.contains(k))
        {
            has_manifest_signing = true;
        }

        if path_has_token(
            rel,
            &[
                "auth", "authz", "cred", "credentials", "login", "session", "token", "jwt",
                "oauth", "ldap", "rbac", "policy", "seal", "sealed", "storeseal", "manifestsign",
                "signing", "crypto", "keystore", "secret", "license", "protect", "selfprotect",
                "security",
            ],
        ) || [
            "pbkdf2", "ed25519", ["fer", "net"].concat().as_str(), "aesgcm", "jwt.",
            "bcrypt", "argon2", "cryptprotectdata", "compare_digest", "timingsafeequal",
            "verify_password",
        ]
        .iter()
        .any(|k| low.contains(k))
        {
            zone_sets.get_mut("auth-and-crypto").unwrap().insert(rel.clone());
        }

        if path_has_token(
            rel,
            &[
                "route", "routes", "router", "api", "server", "endpoint", "endpoints",
                "controller", "ipc", "bridge", "webview", "window", "preload",
            ],
        ) || [
            "@app.get(", "@app.post(", "@router.get(", "@router.post(", "app.get(", "app.post(",
            "ipcmain.handle", "contextbridge.exposeinmainworld", "tauri::command", "http.handlefunc",
        ]
        .iter()
        .any(|k| low.contains(k))
        {
            zone_sets.get_mut("api-and-ipc").unwrap().insert(rel.clone());
        }

        if ext == ".nsi"
            || ext == ".spec"
            || path_has_token(
                rel,
                &[
                    "build", "packaging", "package", "setup", "installer", "release", "signing",
                    "obfuscate", "compiled", "bundlecheck", "secretscan", "dockerfile",
                ],
            )
            || ["vite.config", "webpack.config", "electron-builder", "tauri.conf", "cargo.toml", "pyproject.toml"]
                .iter()
                .any(|k| rel.to_ascii_lowercase().contains(k))
            || [
                "pyinstaller", ["nui", "tka"].concat().as_str(), "electron-builder", "makensis",
                "signtool", "codesign", "sourcemap", "profile.release",
            ]
            .iter()
            .any(|k| low.contains(k))
        {
            zone_sets.get_mut("packaging-and-build").unwrap().insert(rel.clone());
        }

        if LOCKFILES.contains(&base.as_str())
            || base == "package.json"
            || base.starts_with("requirements") && base.ends_with(".txt")
        {
            zone_sets.get_mut("ci-and-supply-chain").unwrap().insert(rel.clone());
        }

        let rl = rel.to_ascii_lowercase();
        if ["web/", "frontend/", "client/", "ui/", "renderer/", "pages/", "components/"]
            .iter()
            .any(|p| rl.starts_with(p) || rl.contains(&format!("/{p}")))
        {
            zone_sets.get_mut("client-ui").unwrap().insert(rel.clone());
        }

        if ext == ".py" || ext == ".pyw" {
            for (i, line) in content.lines().enumerate() {
                for owner in ["@app.", "@router.", "@bp."] {
                    if let Some(pos) = line.find(owner) {
                        let rest = &line[pos + owner.len()..];
                        for method in ["get", "post", "put", "delete", "patch", "api_route"] {
                            if let Some(after) = rest.strip_prefix(&format!("{method}(")) {
                                if let Some(path) = extract_quoted_arg(after) {
                                    entry_points.push(EntryPoint {
                                        kind: "python-fastapi-flask".into(),
                                        method: method.to_ascii_uppercase(),
                                        path: path.into(),
                                        file: rel.clone(),
                                        line: i + 1,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        } else if [".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"].contains(&ext.as_str()) {
            for (i, line) in content.lines().enumerate() {
                for owner in ["app.", "router.", "fastify."] {
                    if let Some(pos) = line.find(owner) {
                        let rest = &line[pos + owner.len()..];
                        for method in ["get", "post", "put", "delete", "patch"] {
                            if let Some(after) = rest.strip_prefix(&format!("{method}(")) {
                                if let Some(path) = extract_quoted_arg(after) {
                                    entry_points.push(EntryPoint {
                                        kind: "node-express-hono".into(),
                                        method: method.to_ascii_uppercase(),
                                        path: path.into(),
                                        file: rel.clone(),
                                        line: i + 1,
                                    });
                                }
                            }
                        }
                    }
                }
                for method in ["handle", "on"] {
                    if let Some(pos) = line.find(&format!("ipcMain.{method}(")) {
                        let after = &line[pos + 9 + method.len()..];
                        if let Some(path) = extract_quoted_arg(after) {
                            entry_points.push(EntryPoint {
                                kind: "electron-ipc".into(),
                                method: method.to_ascii_uppercase(),
                                path: path.into(),
                                file: rel.clone(),
                                line: i + 1,
                            });
                        }
                    }
                }
            }
        } else if ext == ".go" {
            for (i, line) in content.lines().enumerate() {
                for fn_name in ["HandleFunc(", "GET(", "POST(", "PUT(", "DELETE("] {
                    if let Some(pos) = line.find(fn_name) {
                        let after = &line[pos + fn_name.len()..];
                        if let Some(path) = extract_quoted_arg(after) {
                            entry_points.push(EntryPoint {
                                kind: "go-http".into(),
                                method: "ROUTE".into(),
                                path: path.into(),
                                file: rel.clone(),
                                line: i + 1,
                            });
                        }
                    }
                }
            }
        }
    }

    let mut zones = BTreeMap::new();
    for (key, label) in zone_defs {
        let set = zone_sets.remove(key).unwrap_or_default();
        let count = set.len();
        let files: Vec<String> = set.into_iter().take(40).collect();
        zones.insert(
            key.to_string(),
            ZoneInfo {
                label: label.to_string(),
                count,
                files,
            },
        );
    }

    let mut questions = Vec::new();
    if zones.get("auth-and-crypto").is_some_and(|z| z.count > 0) {
        questions.push("Verify whether every secret, hash, and role decision in auth-and-crypto executes inside an authoritative server boundary or on an untrusted client host.".into());
    }
    if !entry_points.is_empty() {
        questions.push(format!(
            "Trace authentication, authorization, and input validation across all {} discovered HTTP/IPC entry point(s), including default/fallback routes.",
            entry_points.len()
        ));
    }
    if stacks
        .iter()
        .any(|s| matches!(s.as_str(), "pyinstaller" | "electron" | "tauri" | "webview"))
    {
        questions.push("Audit the full source-to-artifact build pipeline: confirm what ships as native code vs readable scripts/assets, how local IPC tokens cross the WebView/renderer boundary, and how offline tampering is detected.".into());
    }
    if !manifests.is_empty() && lockfiles.is_empty() {
        questions.push("Dependency manifest(s) detected without a committed lockfile; verify reproducible dependency pinning in CI.".into());
    }
    if has_ci_workflow && !has_security_gate_in_ci {
        questions.push("CI workflow exists without an automated security or release-artifact gate; wire SARIF and dist checks into CI.".into());
    }

    let total_ep = entry_points.len();
    entry_points.truncate(80);

    Ok(SurfaceMap {
        target: root_dir.to_string_lossy().into_owned(),
        stacks,
        posture: Posture {
            has_ci_workflow,
            has_security_gate_in_ci,
            has_code_signing,
            has_manifest_signing,
            lockfiles,
            manifests,
        },
        zones,
        entry_points,
        entry_points_total: total_ep,
        architectural_questions: questions,
        total_files_discovered: all_files.len(),
        duration_ms: started.elapsed().as_millis(),
    })
}
