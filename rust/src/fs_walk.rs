use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::constants::{
    CHUNK_OVERLAP_BYTES, CHUNK_SCAN_BYTES, DEFAULT_SKIP_DIRS, MAX_DIST_SCAN_FILE_BYTES,
    SOURCE_EXTENSIONS, SPECIAL_FILENAMES,
};

#[derive(Debug, Clone)]
pub struct WalkEntry {
    pub abs_path: PathBuf,
    pub rel_posix: String,
}

pub fn load_ignore_patterns(root_dir: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(root_dir.join(".hardenshipignore")) else {
        return Vec::new();
    };
    let clean = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    clean
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
        .map(|l| l.to_string())
        .collect()
}

fn glob_segment_matches(pat: &str, text: &str) -> bool {
    let pb = pat.as_bytes();
    let tb = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None::<usize>, 0usize);
    while ti < tb.len() {
        if pi < pb.len() && (pb[pi] == b'?' || pb[pi].eq_ignore_ascii_case(&tb[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < pb.len() && pb[pi] == b'*' {
            while pi + 1 < pb.len() && pb[pi + 1] == b'*' {
                pi += 1;
            }
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < pb.len() && pb[pi] == b'*' {
        pi += 1;
    }
    pi == pb.len()
}

fn match_segments(pat: &[&str], path: &[&str], pi: usize, si: usize) -> bool {
    if pi == pat.len() {
        return true; // Allow directory prefix match: foo matches foo/bar
    }
    if pat[pi] == "**" {
        if pi + 1 == pat.len() {
            return true;
        }
        for k in si..=path.len() {
            if match_segments(pat, path, pi + 1, k) {
                return true;
            }
        }
        return false;
    }
    if si >= path.len() {
        return false;
    }
    if glob_segment_matches(pat[pi], path[si]) {
        return match_segments(pat, path, pi + 1, si + 1);
    }
    false
}

pub fn glob_matches(pattern: &str, rel_posix: &str) -> bool {
    let norm = pattern.replace('\\', "/");
    let norm = norm.trim_end_matches('/');
    let stripped = norm.trim_start_matches('/');
    let anchored = stripped.len() != norm.len() || stripped.contains('/');
    if stripped.is_empty() {
        return rel_posix.is_empty();
    }
    let mut pat_segs = Vec::new();
    for seg in stripped.split('/') {
        if seg == "**" && pat_segs.last() == Some(&"**") {
            continue;
        }
        pat_segs.push(seg);
    }
    let path_segs: Vec<&str> = rel_posix.split('/').filter(|s| !s.is_empty()).collect();
    if anchored {
        match_segments(&pat_segs, &path_segs, 0, 0)
    } else {
        for start in 0..path_segs.len() {
            if match_segments(&pat_segs, &path_segs, 0, start) {
                return true;
            }
        }
        false
    }
}

pub fn is_ignored(rel_posix: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| glob_matches(p, rel_posix))
}

pub fn basename_lower(rel_posix: &str) -> String {
    rel_posix
        .rsplit('/')
        .next()
        .unwrap_or(rel_posix)
        .to_ascii_lowercase()
}

pub fn ext_lower(rel_posix: &str) -> String {
    let base = basename_lower(rel_posix);
    match base.rfind('.') {
        Some(idx) if idx > 0 => base[idx..].to_string(),
        _ => String::new(),
    }
}

pub fn is_source_candidate(rel_posix: &str) -> bool {
    let base = basename_lower(rel_posix);
    if SPECIAL_FILENAMES.contains(&base.as_str()) || base.starts_with(".env.") {
        return true;
    }
    let ext = ext_lower(rel_posix);
    SOURCE_EXTENSIONS.contains(&ext.as_str())
}

pub fn walk_files(
    root_dir: &Path,
    skip_default_dirs: bool,
    extra_skip_dirs: &[String],
    ignore_patterns: &[String],
    include_hidden_dirs: bool,
) -> Vec<WalkEntry> {
    let mut skipped: HashSet<&str> = HashSet::new();
    if skip_default_dirs {
        for d in DEFAULT_SKIP_DIRS {
            skipped.insert(*d);
        }
    }
    let extra: HashSet<&str> = extra_skip_dirs.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    visit_dir(
        root_dir,
        root_dir,
        &skipped,
        &extra,
        ignore_patterns,
        include_hidden_dirs,
        &mut out,
    );
    out
}

fn visit_dir(
    root: &Path,
    current: &Path,
    skipped: &HashSet<&str>,
    extra: &HashSet<&str>,
    ignore_patterns: &[String],
    include_hidden_dirs: bool,
    out: &mut Vec<WalkEntry>,
) {
    let Ok(rd) = fs::read_dir(current) else {
        return;
    };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let abs = entry.path();
        let Ok(rel) = abs.strip_prefix(root) else {
            continue;
        };
        let rel_posix = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        if is_ignored(&rel_posix, ignore_patterns) {
            continue;
        }
        if ft.is_dir() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if skipped.contains(name_str.as_ref()) || extra.contains(name_str.as_ref()) {
                continue;
            }
            if !include_hidden_dirs && name_str.starts_with('.') {
                continue;
            }
            visit_dir(
                root,
                &abs,
                skipped,
                extra,
                ignore_patterns,
                include_hidden_dirs,
                out,
            );
        } else if ft.is_file() {
            out.push(WalkEntry {
                abs_path: abs,
                rel_posix,
            });
        }
    }
}

pub fn decode_utf16_le_bytes(data: &[u8]) -> String {
    let pairs = data.len() / 2;
    let mut units = Vec::with_capacity(pairs);
    for i in 0..pairs {
        units.push(u16::from_le_bytes([data[2 * i], data[2 * i + 1]]));
    }
    String::from_utf16_lossy(&units)
}

pub fn decode_utf16_variants(data: &[u8]) -> Vec<String> {
    let mut variants = Vec::new();
    for start in [0usize, 1usize] {
        if data.len() >= start + 4 {
            variants.push(decode_utf16_le_bytes(&data[start..]));
        }
    }
    variants
}

pub enum ChunkScanStatus {
    Scanned,
    SkippedOversized,
    Unreadable,
}

pub fn scan_file_chunks_dual_encoding<F>(path: &Path, mut on_chunk: F) -> ChunkScanStatus
where
    F: FnMut(&str, &str, u64) -> bool,
{
    let Ok(meta) = fs::metadata(path) else {
        return ChunkScanStatus::Unreadable;
    };
    let size = meta.len();
    if size == 0 {
        return ChunkScanStatus::Scanned;
    }
    if size > MAX_DIST_SCAN_FILE_BYTES {
        return ChunkScanStatus::SkippedOversized;
    }
    let Ok(mut file) = File::open(path) else {
        return ChunkScanStatus::Unreadable;
    };

    let step = (CHUNK_SCAN_BYTES - CHUNK_OVERLAP_BYTES) as u64;
    let mut buf = vec![0u8; std::cmp::min(CHUNK_SCAN_BYTES as u64, size) as usize];
    let mut offset = 0u64;

    while offset < size {
        if file.seek(SeekFrom::Start(offset)).is_err() {
            break;
        }
        let Ok(n) = file.read(&mut buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        let utf8 = String::from_utf8_lossy(slice);
        if on_chunk(&utf8, "utf-8", offset) {
            break;
        }
        if slice.contains(&0) {
            let mut stop = false;
            for variant in decode_utf16_variants(slice) {
                if on_chunk(&variant, "utf-16-le", offset) {
                    stop = true;
                    break;
                }
            }
            if stop {
                break;
            }
        }
        if offset + n as u64 >= size {
            break;
        }
        offset += step;
    }

    ChunkScanStatus::Scanned
}

pub fn shannon_entropy(value: &str) -> f64 {
    if value.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut len = 0usize;
    for ch in value.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        len += 1;
    }
    let len_f = len as f64;
    let mut ent = 0.0;
    for count in counts.values() {
        let p = *count as f64 / len_f;
        ent -= p * p.log2();
    }
    ent
}
