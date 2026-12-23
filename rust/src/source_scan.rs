use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::time::Instant;

use crate::constants::{severity_order, severity_weight, MAX_SOURCE_FILE_BYTES, TOOL_VERSION};
use crate::fs_walk::{
    basename_lower, decode_utf16_le_bytes, decode_utf16_variants, is_source_candidate,
    load_ignore_patterns, walk_files, WalkEntry,
};
use crate::json::parse_json;
use crate::rules::{
    evaluate_source_rules, scan_line_secrets, strip_python_docstrings, Finding, RuleContext,
};

#[derive(Debug, Clone)]
pub struct SeveritySummary {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub mode: String,
    pub target: String,
    pub stacks: Vec<String>,
    pub scanned_files: usize,
    pub total_files_discovered: usize,
    pub skipped_large_files: usize,
    pub secrets_only_files: usize,
    pub text_files_scanned: usize,
    pub pe_binaries_inspected: usize,
    pub skipped_oversized: usize,
    pub has_integrity_manifest: bool,
    pub has_detached_signature: bool,
    pub duration_ms: u128,
    pub score: u32,
    pub summary: SeveritySummary,
    pub findings: Vec<Finding>,
}

pub fn compute_hardening_score(findings: &[Finding]) -> u32 {
    let penalty: u32 = findings.iter().map(|f| severity_weight(&f.severity)).sum();
    100u32.saturating_sub(penalty.min(100))
}

pub fn summarize_by_severity(findings: &[Finding]) -> SeveritySummary {
    let mut s = SeveritySummary {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
    };
    for f in findings {
        match f.severity.as_str() {
            "critical" => s.critical += 1,
            "high" => s.high += 1,
            "medium" => s.medium += 1,
            "low" => s.low += 1,
            _ => s.info += 1,
        }
    }
    s
}

pub fn exceeds_threshold(findings: &[Finding], fail_on: &str) -> bool {
    let level = fail_on.to_ascii_lowercase();
    if level.is_empty() || level == "none" {
        return false;
    }
    let min_rank = match level.as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => return false,
    };
    findings.iter().any(|f| severity_order(&f.severity) >= min_rank)
}

pub fn is_non_shipped_path(rel_posix: &str) -> bool {
    const DIRS: &[&str] = &[
        "test", "tests", "__tests__", "__mocks__", "spec", "specs", "testing", "testdata",
        "fixture", "fixtures", "example", "examples", "sample", "samples", "template",
        "templates", "doc", "docs", "docs_src", "benchmark", "benchmarks", "fuzz", "e2e",
    ];
    let parts: Vec<&str> = rel_posix.split('/').collect();
    if parts.len() > 1 {
        for dir in &parts[..parts.len() - 1] {
            let dl = dir.to_ascii_lowercase();
            if DIRS.contains(&dl.as_str())
                || dl.starts_with("__example")
                || dl.starts_with("__examples")
            {
                return true;
            }
        }
    }
    let base = basename_lower(rel_posix);
    (base.starts_with("test_") && base.ends_with(".py"))
        || base.ends_with("_test.py")
        || base.ends_with("_test.go")
        || base.ends_with("_test.rs")
        || base == "conftest.py"
        || base.contains(".test.")
        || base.contains(".spec.")
}

pub fn is_inline_ignored(line: &str, rule_id: &str) -> bool {
    let low = line.to_ascii_lowercase();
    let Some(pos) = low.find("hardenship-ignore") else {
        return false;
    };
    let rest = &line[pos + "hardenship-ignore".len()..];
    let Some(after_colon) = rest.strip_prefix(':') else {
        return true;
    };
    let target = rule_id.to_ascii_uppercase();
    after_colon
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|s| !s.is_empty())
        .any(|id| id.to_ascii_uppercase() == target)
}

pub fn detect_stacks(root_dir: &Path, files: &[WalkEntry]) -> Vec<String> {
    let mut stacks = BTreeSet::new();
    let bases: BTreeSet<String> = files.iter().map(|f| basename_lower(&f.rel_posix)).collect();
    if bases.contains("pyproject.toml")
        || bases.contains("requirements.txt")
        || bases.contains("setup.py")
        || files.iter().any(|f| f.rel_posix.ends_with(".py"))
    {
        stacks.insert("python".to_string());
    }
    if files.iter().any(|f| f.rel_posix.ends_with(".spec")) {
        stacks.insert("pyinstaller".to_string());
    }
    if bases.contains("package.json") {
        stacks.insert("node".to_string());
        if let Ok(raw) = fs::read_to_string(root_dir.join("package.json")) {
            if let Ok(pkg) = parse_json(&raw) {
                let mut deps = BTreeSet::new();
                for field in ["dependencies", "devDependencies"] {
                    if let Some(map) = pkg.get(field).and_then(|v| v.as_object_map()) {
                        for k in map.keys() {
                            deps.insert(k.clone());
                        }
                    }
                }
                if deps.contains("electron")
                    || deps.contains("electron-builder")
                    || deps.contains("@electron-forge/cli")
                {
                    stacks.insert("electron".to_string());
                }
                if deps.contains("@tauri-apps/api") || deps.contains("@tauri-apps/cli") {
                    stacks.insert("tauri".to_string());
                }
                if deps.contains("vite") {
                    stacks.insert("vite".to_string());
                }
                if ["react", "next", "vue", "svelte"]
                    .iter()
                    .any(|k| deps.contains(*k))
                {
                    stacks.insert("frontend".to_string());
                }
                if ["express", "fastify", "koa", "hono"]
                    .iter()
                    .any(|k| deps.contains(*k))
                {
                    stacks.insert("node-api".to_string());
                }
            }
        }
    }
    if bases.contains("cargo.toml") {
        stacks.insert("rust".to_string());
    }
    if bases.contains("go.mod") {
        stacks.insert("go".to_string());
    }
    if files
        .iter()
        .any(|f| f.rel_posix.ends_with(".csproj") || f.rel_posix.ends_with(".sln"))
    {
        stacks.insert("dotnet".to_string());
    }
    if bases.contains("cmakelists.txt") {
        stacks.insert("cpp".to_string());
    }
    if bases.contains("dockerfile") || files.iter().any(|f| f.rel_posix.ends_with(".dockerfile")) {
        stacks.insert("docker".to_string());
    }
    if files
        .iter()
        .any(|f| f.rel_posix.to_ascii_lowercase().contains("vite.config."))
    {
        stacks.insert("vite".to_string());
    }
    if files
        .iter()
        .any(|f| f.rel_posix.to_ascii_lowercase().contains("tauri.conf.json"))
    {
        stacks.insert("tauri".to_string());
    }

    let n_word = ["nui", "tka"].concat();
    for f in files {
        if !f.rel_posix.ends_with(".py") {
            continue;
        }
        if stacks.contains("fastapi") && stacks.contains("nuitka") && stacks.contains("webview") {
            break;
        }
        if let Ok(meta) = fs::metadata(&f.abs_path) {
            if meta.len() > 256 * 1024 {
                continue;
            }
        }
        let Ok(text) = fs::read_to_string(&f.abs_path) else {
            continue;
        };
        let low = text.to_ascii_lowercase();
        if !stacks.contains("fastapi")
            && (text.contains("from fastapi") || text.contains("import fastapi"))
        {
            stacks.insert("fastapi".to_string());
        }
        if !stacks.contains("nuitka") && low.contains(&n_word) {
            stacks.insert("nuitka".to_string());
        }
        if !stacks.contains("webview")
            && (low.contains("import webview") || low.contains("pywebview"))
        {
            stacks.insert("webview".to_string());
        }
    }

    stacks.into_iter().collect()
}

pub fn scan_source(
    target_dir: &Path,
    extra_ignore: &[String],
    include_tests: bool,
) -> Result<ScanReport, String> {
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

    let file_list: Vec<String> = all_files.iter().map(|f| f.rel_posix.clone()).collect();
    let cache = std::cell::RefCell::new(HashMap::<String, Option<String>>::new());
    let read_text = |rel: &str| -> Option<String> {
        let mut map = cache.borrow_mut();
        if let Some(cached) = map.get(rel) {
            return cached.clone();
        }
        let abs = rel.split('/').fold(root_dir.clone(), |p, s| p.join(s));
        let val = fs::metadata(&abs)
            .ok()
            .filter(|m| m.len() <= MAX_SOURCE_FILE_BYTES)
            .and_then(|_| fs::read_to_string(&abs).ok());
        map.insert(rel.to_string(), val.clone());
        val
    };
    let rule_ctx = RuleContext {
        file_list: &file_list,
        read_text: &read_text,
    };

    let mut findings = Vec::new();
    let mut scanned_files = 0usize;
    let mut skipped_large_files = 0usize;
    let mut secrets_only_files = 0usize;

    for file in &all_files {
        if !is_source_candidate(&file.rel_posix) {
            continue;
        }
        let Ok(meta) = fs::metadata(&file.abs_path) else {
            continue;
        };
        if meta.len() > MAX_SOURCE_FILE_BYTES {
            skipped_large_files += 1;
            continue;
        }
        let Ok(raw) = fs::read(&file.abs_path) else {
            continue;
        };
        scanned_files += 1;
        let secrets_only = !include_tests && is_non_shipped_path(&file.rel_posix);
        if secrets_only {
            secrets_only_files += 1;
        }

        let has_utf16_bom = raw.len() >= 2 && raw[0] == 0xff && raw[1] == 0xfe;
        let mut encodings: Vec<(&str, String)> = Vec::new();
        if has_utf16_bom {
            let usable = (raw.len() - 2) & !1;
            encodings.push(("utf-16-le", decode_utf16_le_bytes(&raw[2..2 + usable])));
        } else {
            let utf8 = String::from_utf8_lossy(&raw);
            let clean = utf8.strip_prefix('\u{feff}').unwrap_or(&utf8).to_string();
            encodings.push(("utf-8", clean));
            if raw.contains(&0) {
                for variant in decode_utf16_variants(&raw) {
                    encodings.push(("utf-16-le", variant));
                }
            }
        }

        for (enc_label, enc_text) in &encodings {
            for (idx, line) in enc_text.split('\n').enumerate() {
                let line = line.strip_suffix('\r').unwrap_or(line);
                for hit in scan_line_secrets(line) {
                    if is_inline_ignored(line, hit.id) {
                        continue;
                    }
                    findings.push(Finding {
                        rule_id: hit.id.to_string(),
                        title: hit.name.to_string(),
                        category: "secrets".to_string(),
                        severity: hit.severity.to_string(),
                        cwe: hit.cwe.to_string(),
                        owasp: hit.owasp.to_string(),
                        file: file.rel_posix.clone(),
                        line: idx + 1,
                        detail: format!("{} detected ({}, value redacted).", hit.name, enc_label),
                        remediation: hit.remediation.to_string(),
                    });
                }
            }
        }

        let primary = &encodings[0].1;
        let primary_lines: Vec<&str> = primary
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect();
        let lower_rel = file.rel_posix.to_ascii_lowercase();
        let is_py = lower_rel.ends_with(".py") || lower_rel.ends_with(".spec");
        let structural = if is_py {
            strip_python_docstrings(primary)
        } else {
            primary.clone()
        };

        let first_line = primary_lines.first().copied().unwrap_or("");
        for f in evaluate_source_rules(&file.rel_posix, &structural, &rule_ctx, secrets_only) {
            let hit_line = primary_lines.get(f.line.saturating_sub(1)).copied().unwrap_or("");
            if is_inline_ignored(hit_line, &f.rule_id)
                || (first_line.contains("hardenship-ignore:")
                    && is_inline_ignored(first_line, &f.rule_id))
            {
                continue;
            }
            findings.push(f);
        }
    }

    findings.sort_by(|a, b| {
        severity_order(&b.severity)
            .cmp(&severity_order(&a.severity))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    let score = compute_hardening_score(&findings);
    let summary = summarize_by_severity(&findings);
    let _ = TOOL_VERSION;

    Ok(ScanReport {
        mode: "source-scan".to_string(),
        target: root_dir.to_string_lossy().into_owned(),
        stacks,
        scanned_files,
        total_files_discovered: all_files.len(),
        skipped_large_files,
        secrets_only_files,
        text_files_scanned: 0,
        pe_binaries_inspected: 0,
        skipped_oversized: 0,
        has_integrity_manifest: false,
        has_detached_signature: false,
        duration_ms: started.elapsed().as_millis(),
        score,
        summary,
        findings,
    })
}
