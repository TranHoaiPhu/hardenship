use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::Instant;

use crate::constants::severity_order;
use crate::fs_walk::{
    basename_lower, ext_lower, load_ignore_patterns, scan_file_chunks_dual_encoding, walk_files,
    ChunkScanStatus,
};
use crate::pe_inspect::{
    find_build_user_paths_in_binary, inspect_pe_binary, inspect_pyinstaller_archive,
};
use crate::rules::{scan_line_secrets, Finding};
use crate::source_scan::{compute_hardening_score, summarize_by_severity, ScanReport};

const PRIVATE_KEY_FILENAMES: &[&str] = &["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];

const TEXT_SCAN_EXTENSIONS: &[&str] = &[
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".map",
    ".json", ".jsonc", ".html", ".htm", ".css", ".xml", ".yml", ".yaml", ".toml", ".ini", ".cfg",
    ".conf", ".txt", ".md", ".env", ".py", ".cs", ".sh", ".ps1", ".bat", ".cmd", ".config",
    ".properties", ".pem", ".asar",
];

const TEXT_SCAN_FILENAMES: &[&str] = &[
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    ".dockercfg",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
];

const MANIFEST_NAMES: &[&str] = &[
    "files.sha256",
    "sha256sums",
    "sha256sums.txt",
    "checksums.txt",
    "manifest.sha256",
];

const SIGNATURE_EXTENSIONS: &[&str] = &[".sig", ".asc", ".minisig", ".p7s"];

fn is_bak_name(base: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = base[start..].find(".bak") {
        let end = start + rel + 4;
        if end == base.len()
            || matches!(
                base.as_bytes()[end],
                b'0'..=b'9' | b'.' | b'_' | b'-'
            )
        {
            return true;
        }
        start = start + rel + 1;
    }
    false
}

fn is_audited_pe_binary(rel_posix: &str, pkg_lower: &[String]) -> bool {
    let base = basename_lower(rel_posix);
    let ext = ext_lower(rel_posix);
    let at_root = !rel_posix.contains('/');
    if ext == ".exe" && at_root {
        return true;
    }
    if ext == ".pyd" {
        if pkg_lower.is_empty() {
            return true;
        }
        return pkg_lower
            .iter()
            .any(|p| base == format!("{p}.pyd") || base.starts_with(&format!("{p}.")));
    }
    false
}

pub fn audit_dist(
    dist_dir: &Path,
    extra_ignore: &[String],
    product_packages: &[String],
    skip_integrity_check: bool,
) -> Result<ScanReport, String> {
    let started = Instant::now();
    let root_dir = fs::canonicalize(dist_dir)
        .map_err(|_| format!("Distribution directory does not exist: {}", dist_dir.display()))?;
    if !root_dir.is_dir() {
        return Err(format!(
            "Distribution directory does not exist: {}",
            root_dir.display()
        ));
    }

    let pkg_lower: Vec<String> = product_packages
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut ignore_patterns = load_ignore_patterns(&root_dir);
    ignore_patterns.extend(extra_ignore.iter().cloned());

    let files = walk_files(&root_dir, false, &[], &ignore_patterns, true);

    let mut findings = Vec::new();
    let mut reported_groups = HashSet::new();
    let mut has_integrity_manifest = false;
    let mut has_detached_signature = false;
    let mut text_files_scanned = 0usize;
    let mut skipped_oversized = 0usize;
    let mut pe_binaries_inspected = 0usize;

    let push_group = |findings: &mut Vec<Finding>,
                          reported_groups: &mut HashSet<String>,
                          id: &str,
                          title: &str,
                          severity: &str,
                          cwe: &str,
                          loc: String,
                          remediation: &str| {
        let key = format!("{id}:{loc}");
        if reported_groups.insert(key) {
            findings.push(Finding {
                rule_id: id.to_string(),
                title: title.to_string(),
                category: "packaging".to_string(),
                severity: severity.to_string(),
                cwe: cwe.to_string(),
                owasp: "A05:2021".to_string(),
                file: loc.clone(),
                line: 1,
                detail: format!("Packaged artifact matched {id}: {loc}"),
                remediation: remediation.to_string(),
            });
        }
    };

    for file in &files {
        let rel = &file.rel_posix;
        let lower = rel.to_ascii_lowercase();
        let base = basename_lower(rel);
        let ext = ext_lower(rel);
        let at_root = !rel.contains('/');

        if at_root && MANIFEST_NAMES.contains(&base.as_str()) {
            has_integrity_manifest = true;
        }
        if at_root && SIGNATURE_EXTENSIONS.contains(&ext.as_str()) {
            has_detached_signature = true;
        }

        if [".js.map", ".mjs.map", ".cjs.map", ".css.map"]
            .iter()
            .any(|s| lower.ends_with(s))
        {
            push_group(
                &mut findings,
                &mut reported_groups,
                "DIST-001",
                "JavaScript/CSS sourcemap shipped in release output",
                "high",
                "CWE-540",
                rel.clone(),
                "Disable sourcemaps in production bundler configs or move .map files to an internal symbol server excluded from dist/.",
            );
        }

        if [".pdb", ".dwp", ".dwarf", ".dbg"]
            .iter()
            .any(|s| lower.ends_with(s))
        {
            push_group(
                &mut findings,
                &mut reported_groups,
                "DIST-002",
                "Debug symbol file shipped in release output",
                "high",
                "CWE-489",
                rel.clone(),
                "Strip debug symbols during release builds and archive .pdb/.dSYM files outside the distributed package.",
            );
        } else if let Some(idx) = lower.find(".dsym/") {
            push_group(
                &mut findings,
                &mut reported_groups,
                "DIST-002",
                "Debug symbol file shipped in release output",
                "high",
                "CWE-489",
                rel[..idx + 5].to_string(),
                "Strip debug symbols during release builds and archive .pdb/.dSYM files outside the distributed package.",
            );
        }

        let is_env = base == ".env"
            || (base.starts_with(".env.")
                && ![".example", ".sample", ".template", ".dist"]
                    .iter()
                    .any(|s| base.ends_with(s)));
        let is_key = PRIVATE_KEY_FILENAMES.contains(&base.as_str())
            || [".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk"]
                .iter()
                .any(|s| base.ends_with(s));
        if is_env || is_key {
            push_group(
                &mut findings,
                &mut reported_groups,
                "DIST-003",
                "Environment or secret configuration file shipped in release output",
                "critical",
                "CWE-200",
                rel.clone(),
                "Never bundle .env files or private keystores inside release artifacts; configure runtime secrets via host secret stores.",
            );
        }

        if !lower.ends_with(".d.ts")
            && [".ts", ".tsx", ".cs", ".go", ".rs", ".java", ".kt", ".cpp", ".cc", ".c"]
                .contains(&ext.as_str())
        {
            push_group(
                &mut findings,
                &mut reported_groups,
                "DIST-004",
                "Raw source code file shipped in release output",
                "medium",
                "CWE-540",
                rel.clone(),
                "Compile auxiliary source files into binaries/assemblies during CI and exclude raw source extensions from release staging.",
            );
        }

        if is_bak_name(&base)
            || base.ends_with('~')
            || [".orig", ".tmp", ".swp", ".log", ".sqlite", ".sqlite3", ".db"]
                .iter()
                .any(|s| base.ends_with(s))
        {
            push_group(
                &mut findings,
                &mut reported_groups,
                "DIST-005",
                "Backup, temporary, or live log artifact leaked into release output",
                "medium",
                "CWE-530",
                rel.clone(),
                "Build release artifacts from a clean git checkout in an isolated staging directory; never package live install or data folders.",
            );
        }

        if let Some(git_pos) = if lower.starts_with(".git/") {
            Some(4usize)
        } else {
            lower.find("/.git/").map(|i| i + 5)
        } {
            push_group(
                &mut findings,
                &mut reported_groups,
                "DIST-006",
                "Version-control metadata directory shipped in release output",
                "high",
                "CWE-527",
                rel[..git_pos].to_string(),
                "Exclude .git/ from distribution archives so full repository history and metadata are never shipped.",
            );
        }

        if !pkg_lower.is_empty() && [".py", ".pyc", ".pyo"].contains(&ext.as_str()) {
            let matched = pkg_lower.iter().any(|p| {
                lower.starts_with(&format!("{p}/"))
                    || lower.contains(&format!("/{p}/"))
                    || lower.ends_with(&format!("/{p}.py"))
                    || lower.ends_with(&format!("/{p}.pyc"))
            });
            if matched {
                push_group(
                    &mut findings,
                    &mut reported_groups,
                    "DIST-007",
                    "Product Python bytecode or source files shipped uncompiled",
                    "high",
                    "CWE-656",
                    rel.clone(),
                    "Compile product packages with Nuitka or Cython before staging and assert zero product .py/.pyc files remain in dist/.",
                );
            }
        }

        if ext == ".pyi" {
            let matched = if pkg_lower.is_empty() {
                at_root
            } else {
                pkg_lower.iter().any(|p| {
                    base == format!("{p}.pyi")
                        || base.starts_with(&format!("{p}."))
                        || lower.starts_with(&format!("{p}/"))
                        || lower.contains(&format!("/{p}/"))
                })
            };
            if matched {
                push_group(
                    &mut findings,
                    &mut reported_groups,
                    "DIST-011",
                    "Python type stub (.pyi) shipped in release output",
                    "high",
                    "CWE-540",
                    rel.clone(),
                    "Compile Nuitka extensions with `--no-pyi-file` and exclude all `.pyi` stubs from release staging so module constants and signatures do not ship.",
                );
            }
        }

        if base == "protection.json" || base == "hardening-report.json" {
            push_group(
                &mut findings,
                &mut reported_groups,
                "DIST-015",
                "Build protection blueprint metadata shipped in release output",
                "low",
                "CWE-200",
                rel.clone(),
                "Keep build protection checklists in CI/release metadata outside the shipped application directory so reverse engineers are not handed an inventory of compiled extensions and checks.",
            );
        }

        if TEXT_SCAN_EXTENSIONS.contains(&ext.as_str())
            || TEXT_SCAN_FILENAMES.contains(&base.as_str())
            || base.starts_with(".env")
        {
            let mut seen_for_file = HashSet::new();
            let status = scan_file_chunks_dual_encoding(&file.abs_path, |text, enc, byte_off| {
                for hit in scan_line_secrets(text) {
                    let key = format!("{}:{}:{}", hit.id, hit.name, enc);
                    if seen_for_file.insert(key) {
                        findings.push(Finding {
                            rule_id: hit.id.to_string(),
                            title: format!("{} in packaged artifact", hit.name),
                            category: "secrets".to_string(),
                            severity: hit.severity.to_string(),
                            cwe: hit.cwe.to_string(),
                            owasp: hit.owasp.to_string(),
                            file: rel.clone(),
                            line: 1,
                            detail: format!(
                                "{} found in release file ({}, chunk at byte {}, value redacted).",
                                hit.name, enc, byte_off
                            ),
                            remediation: hit.remediation.to_string(),
                        });
                    }
                }
                false
            });
            match status {
                ChunkScanStatus::Scanned => text_files_scanned += 1,
                ChunkScanStatus::SkippedOversized => skipped_oversized += 1,
                ChunkScanStatus::Unreadable => {}
            }
        }

        if is_audited_pe_binary(rel, &pkg_lower) {
            if let Some(pe) = inspect_pe_binary(&file.abs_path) {
                pe_binaries_inspected += 1;
                let mut missing = Vec::new();
                if !pe.aslr {
                    missing.push("ASLR/DYNAMIC_BASE");
                }
                if !pe.dep {
                    missing.push("DEP/NX_COMPAT");
                }
                if pe.is_64 && !pe.high_entropy_va {
                    missing.push("HIGH_ENTROPY_VA");
                }
                if !pe.cfg {
                    missing.push("CFG/GUARD_CF");
                }
                if !missing.is_empty() {
                    findings.push(Finding {
                        rule_id: "DIST-010".to_string(),
                        title: "PE binary missing native exploit/RE hardening mitigations".to_string(),
                        category: "packaging".to_string(),
                        severity: if !pe.aslr || !pe.dep { "high" } else { "medium" }.to_string(),
                        cwe: "CWE-693".to_string(),
                        owasp: "A05:2021".to_string(),
                        file: rel.clone(),
                        line: 1,
                        detail: format!(
                            "PE binary is missing DllCharacteristics mitigation(s): {}.",
                            missing.join(", ")
                        ),
                        remediation: "Compile and link Windows binaries with ASLR (/DYNAMICBASE /HIGHENTROPYVA), DEP (/NXCOMPAT), Control Flow Guard (/guard:cf), and strip debug records (/DEBUG:NONE).".to_string(),
                    });
                }
                if !pe.pdb_paths.is_empty() {
                    findings.push(Finding {
                        rule_id: "DIST-010".to_string(),
                        title: "PE binary leaks CodeView PDB debug path".to_string(),
                        category: "packaging".to_string(),
                        severity: "medium".to_string(),
                        cwe: "CWE-489".to_string(),
                        owasp: "A05:2021".to_string(),
                        file: rel.clone(),
                        line: 1,
                        detail: format!(
                            "PE CodeView RSDS debug record embeds local PDB path(s) ({} entry).",
                            pe.pdb_paths.len()
                        ),
                        remediation: "Link release binaries with `/DEBUG:NONE` (or `/PDBALTPATH:%_PDB%`) so developer workstation paths are not embedded in PE headers.".to_string(),
                    });
                }
                let leaked_paths = find_build_user_paths_in_binary(&file.abs_path);
                if !leaked_paths.is_empty() {
                    findings.push(Finding {
                        rule_id: "DIST-012".to_string(),
                        title: "Packaged native binary embeds build-machine user profile paths".to_string(),
                        category: "packaging".to_string(),
                        severity: "low".to_string(),
                        cwe: "CWE-538".to_string(),
                        owasp: "A05:2021".to_string(),
                        file: rel.clone(),
                        line: 1,
                        detail: format!(
                            "Found {} machine-specific user path string(s) inside native binary.",
                            leaked_paths.len()
                        ),
                        remediation: "Build from a neutral path or strip debug/source path strings with compiler path-remapping flags (`/d1trimfile`, `-fmacro-prefix-map`, `--lto=yes`).".to_string(),
                    });
                }
                if at_root && ext == ".exe" && !pe.has_authenticode {
                    findings.push(Finding {
                        rule_id: "DIST-014".to_string(),
                        title: "Packaged Windows executable lacks OS Authenticode signature".to_string(),
                        category: "integrity".to_string(),
                        severity: "low".to_string(),
                        cwe: "CWE-345".to_string(),
                        owasp: "A08:2021".to_string(),
                        file: rel.clone(),
                        line: 1,
                        detail: "PE IMAGE_DIRECTORY_ENTRY_SECURITY is empty; Windows OS trust cannot detect offline binary patching.".to_string(),
                        remediation: "Sign shipped executables and installers with an enterprise PKI or EV Authenticode certificate plus RFC 3161 timestamp (`signtool sign /fd SHA256 /tr ...`).".to_string(),
                    });
                }
            }

            if at_root && ext == ".exe" {
                if let Some(pyi) = inspect_pyinstaller_archive(&file.abs_path) {
                    if pyi.has_archive {
                        let product_hits: Vec<String> = if pkg_lower.is_empty() {
                            Vec::new()
                        } else {
                            pyi.entry_names
                                .iter()
                                .filter(|name| {
                                    let nl = name.to_ascii_lowercase();
                                    pkg_lower.iter().any(|p| {
                                        nl == *p
                                            || nl.starts_with(&format!("{p}."))
                                            || nl.starts_with(&format!("{p}/"))
                                    })
                                })
                                .cloned()
                                .collect()
                        };
                        let oversized: Vec<_> = pyi
                            .scripts
                            .iter()
                            .filter(|s| {
                                let nl = s.name.to_ascii_lowercase();
                                !nl.starts_with("pyiboot")
                                    && !nl.starts_with("pyimod")
                                    && !nl.starts_with("pyirth")
                                    && s.uncompressed_bytes > 4096
                            })
                            .collect();
                        if !product_hits.is_empty() {
                            let sample: Vec<&str> =
                                product_hits.iter().take(4).map(String::as_str).collect();
                            findings.push(Finding {
                                rule_id: "DIST-013".to_string(),
                                title: "PyInstaller CArchive embeds extractable product bytecode".to_string(),
                                category: "packaging".to_string(),
                                severity: "high".to_string(),
                                cwe: "CWE-656".to_string(),
                                owasp: "A05:2021".to_string(),
                                file: rel.clone(),
                                line: 1,
                                detail: format!(
                                    "PyInstaller CArchive ({} entries) contains declared product module(s): {}.",
                                    pyi.entry_count,
                                    sample.join(", ")
                                ),
                                remediation: "Compile product packages to native machine code (e.g. Nuitka standalone or package mode) and verify zero product modules remain inside the PyInstaller CArchive or PYZ.".to_string(),
                            });
                        } else if !oversized.is_empty() {
                            let names = oversized
                                .iter()
                                .map(|s| format!("{} ({} B)", s.name, s.uncompressed_bytes))
                                .collect::<Vec<_>>()
                                .join(", ");
                            findings.push(Finding {
                                rule_id: "DIST-013".to_string(),
                                title: "PyInstaller CArchive ships large extractable entry script bytecode".to_string(),
                                category: "packaging".to_string(),
                                severity: "medium".to_string(),
                                cwe: "CWE-656".to_string(),
                                owasp: "A05:2021".to_string(),
                                file: rel.clone(),
                                line: 1,
                                detail: format!(
                                    "PyInstaller CArchive carries extractable entry script(s) >4 KiB: {names}."
                                ),
                                remediation: "Move startup security/bootstrap logic into the compiled native extension, keep the PyInstaller entry stub minimal, and build the spec with `optimize=2` (or migrate to pure Nuitka standalone builds).".to_string(),
                            });
                        }
                    }
                }
            }
        }
    }

    if !files.is_empty() && !skip_integrity_check {
        if !has_integrity_manifest {
            findings.push(Finding {
                rule_id: "DIST-008".to_string(),
                title: "Missing SHA-256 release integrity manifest".to_string(),
                category: "integrity".to_string(),
                severity: "medium".to_string(),
                cwe: "CWE-354".to_string(),
                owasp: "A08:2021".to_string(),
                file: ".".to_string(),
                line: 1,
                detail: "No SHA-256 checksum manifest (e.g., files.sha256 or SHA256SUMS) found at distribution root.".to_string(),
                remediation: "Generate a deterministic SHA-256 manifest covering every shipped file during CI packaging.".to_string(),
            });
        }
        if has_integrity_manifest && !has_detached_signature {
            findings.push(Finding {
                rule_id: "DIST-009".to_string(),
                title: "Integrity manifest lacks cryptographic signature".to_string(),
                category: "integrity".to_string(),
                severity: "medium".to_string(),
                cwe: "CWE-345".to_string(),
                owasp: "A08:2021".to_string(),
                file: ".".to_string(),
                line: 1,
                detail: "Found checksum manifest without a detached signature (.sig/.asc/.minisig); an attacker who modifies the host can rewrite unsigned hashes.".to_string(),
                remediation: "Sign the checksum manifest with an offline/HSM-backed Ed25519 or Sigstore key and pin the public key inside the verifier.".to_string(),
            });
        }
    }

    findings.sort_by(|a, b| {
        severity_order(&b.severity)
            .cmp(&severity_order(&a.severity))
            .then_with(|| a.file.cmp(&b.file))
    });

    let score = compute_hardening_score(&findings);
    let summary = summarize_by_severity(&findings);

    Ok(ScanReport {
        mode: "dist-audit".to_string(),
        target: root_dir.to_string_lossy().into_owned(),
        stacks: Vec::new(),
        scanned_files: files.len(),
        total_files_discovered: files.len(),
        skipped_large_files: 0,
        secrets_only_files: 0,
        text_files_scanned,
        pe_binaries_inspected,
        skipped_oversized,
        has_integrity_manifest,
        has_detached_signature,
        duration_ms: started.elapsed().as_millis(),
        score,
        summary,
        findings,
    })
}
