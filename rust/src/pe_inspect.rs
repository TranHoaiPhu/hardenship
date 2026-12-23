use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA: u16 = 0x0020;
const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;
const IMAGE_DLLCHARACTERISTICS_GUARD_CF: u16 = 0x4000;
const IMAGE_DEBUG_TYPE_CODEVIEW: u32 = 2;
const IMAGE_GUARD_CF_INSTRUMENTED: u32 = 0x0000_0100;

const PYINSTALLER_COOKIE_MAGIC: &[u8] = &[0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e];

#[derive(Debug, Clone)]
pub struct PeInfo {
    pub is_64: bool,
    pub aslr: bool,
    pub dep: bool,
    pub high_entropy_va: bool,
    pub cfg: bool,
    pub cfg_instrumented: Option<bool>,
    pub has_authenticode: bool,
    pub pdb_paths: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PyiScript {
    pub name: String,
    pub uncompressed_bytes: u32,
}

#[derive(Debug, Clone)]
pub struct PyiInfo {
    pub has_archive: bool,
    pub entry_count: usize,
    pub has_pyz: bool,
    pub scripts: Vec<PyiScript>,
    pub entry_names: Vec<String>,
}

struct Section {
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_pointer: u32,
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off + 4)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn rva_to_offset(rva: u32, sections: &[Section]) -> Option<u64> {
    for sec in sections {
        let span = sec.virtual_size.max(sec.raw_size);
        if rva >= sec.virtual_address && rva < sec.virtual_address.saturating_add(span) {
            let delta = rva - sec.virtual_address;
            if delta < sec.raw_size {
                return Some(sec.raw_pointer as u64 + delta as u64);
            }
            return None;
        }
    }
    None
}

pub fn inspect_pe_binary(path: &Path) -> Option<PeInfo> {
    let mut file = File::open(path).ok()?;
    let size = file.metadata().ok()?.len();
    if size < 0x100 {
        return None;
    }
    let header_cap = size.min(65536) as usize;
    let mut hdr = vec![0u8; header_cap];
    let read_n = file.read(&mut hdr).ok()?;
    hdr.truncate(read_n);
    if hdr.len() < 0x40 || hdr[0] != 0x4d || hdr[1] != 0x5a {
        return None;
    }
    let pe_off = read_u32_le(&hdr, 0x3c)? as usize;
    if pe_off + 0x18 > hdr.len() || &hdr[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let num_sections = read_u16_le(&hdr, pe_off + 6)? as usize;
    let opt_size = read_u16_le(&hdr, pe_off + 20)? as usize;
    let opt_off = pe_off + 24;
    if opt_off + opt_size > hdr.len() || opt_size < 96 {
        return None;
    }
    let magic = read_u16_le(&hdr, opt_off)?;
    let is_64 = match magic {
        0x20b => true,
        0x10b => false,
        _ => return None,
    };
    let dll_chars = read_u16_le(&hdr, opt_off + 70)?;
    let dd_off = opt_off + if is_64 { 112 } else { 96 };
    let num_rva = read_u32_le(&hdr, opt_off + if is_64 { 108 } else { 92 })?;
    let sec_table_off = opt_off + opt_size;

    let mut sections = Vec::new();
    for i in 0..num_sections {
        let off = sec_table_off + i * 40;
        if off + 40 > hdr.len() {
            break;
        }
        sections.push(Section {
            virtual_size: read_u32_le(&hdr, off + 8)?,
            virtual_address: read_u32_le(&hdr, off + 12)?,
            raw_size: read_u32_le(&hdr, off + 16)?,
            raw_pointer: read_u32_le(&hdr, off + 20)?,
        });
    }

    let (cert_off, cert_size) = if num_rva > 4 && dd_off + 40 <= opt_off + opt_size {
        (
            read_u32_le(&hdr, dd_off + 4 * 8)?,
            read_u32_le(&hdr, dd_off + 4 * 8 + 4)?,
        )
    } else {
        (0, 0)
    };

    let (debug_rva, debug_size) = if num_rva > 6 && dd_off + 56 <= opt_off + opt_size {
        (
            read_u32_le(&hdr, dd_off + 6 * 8)?,
            read_u32_le(&hdr, dd_off + 6 * 8 + 4)?,
        )
    } else {
        (0, 0)
    };

    let mut cfg_instrumented = None;
    if num_rva > 10 && dd_off + 88 <= opt_off + opt_size {
        let lc_rva = read_u32_le(&hdr, dd_off + 10 * 8)?;
        let lc_size = read_u32_le(&hdr, dd_off + 10 * 8 + 4)?;
        let guard_flags_off = if is_64 { 144 } else { 88 };
        if lc_rva > 0 && lc_size as usize >= guard_flags_off + 4 {
            if let Some(lc_file_off) = rva_to_offset(lc_rva, &sections) {
                if lc_file_off + (guard_flags_off + 4) as u64 <= size
                    && file.seek(SeekFrom::Start(lc_file_off)).is_ok()
                {
                    let mut lc_buf = vec![0u8; guard_flags_off + 4];
                    if file.read_exact(&mut lc_buf).is_ok() {
                        if let (Some(struct_size), Some(guard_flags)) =
                            (read_u32_le(&lc_buf, 0), read_u32_le(&lc_buf, guard_flags_off))
                        {
                            if struct_size as usize >= guard_flags_off + 4 {
                                cfg_instrumented =
                                    Some((guard_flags & IMAGE_GUARD_CF_INSTRUMENTED) != 0);
                            }
                        }
                    }
                }
            }
        }
    }

    let mut pdb_paths = Vec::new();
    if debug_rva > 0 && debug_size >= 28 {
        if let Some(dbg_off) = rva_to_offset(debug_rva, &sections) {
            if dbg_off + debug_size as u64 <= size && file.seek(SeekFrom::Start(dbg_off)).is_ok() {
                let entry_count = (debug_size as usize / 28).min(16);
                let mut dbg_buf = vec![0u8; entry_count * 28];
                if file.read_exact(&mut dbg_buf).is_ok() {
                    for i in 0..entry_count {
                        let base = i * 28;
                        let dbg_type = read_u32_le(&dbg_buf, base + 12).unwrap_or(0);
                        let data_size = read_u32_le(&dbg_buf, base + 16).unwrap_or(0);
                        let raw_ptr = read_u32_le(&dbg_buf, base + 24).unwrap_or(0);
                        if dbg_type == IMAGE_DEBUG_TYPE_CODEVIEW
                            && data_size > 24
                            && data_size <= 4096
                            && raw_ptr > 0
                            && (raw_ptr as u64) + (data_size as u64) <= size
                            && file.seek(SeekFrom::Start(raw_ptr as u64)).is_ok()
                        {
                            let mut cv_buf = vec![0u8; data_size as usize];
                            if file.read_exact(&mut cv_buf).is_ok() && cv_buf.starts_with(b"RSDS") {
                                let tail = &cv_buf[24..];
                                let end = tail.iter().position(|b| *b == 0).unwrap_or(tail.len());
                                let pdb = String::from_utf8_lossy(&tail[..end]).trim().to_string();
                                if !pdb.is_empty() {
                                    pdb_paths.push(pdb);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Some(PeInfo {
        is_64,
        aslr: (dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0,
        dep: (dll_chars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0,
        high_entropy_va: (dll_chars & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA) != 0,
        cfg: (dll_chars & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0,
        cfg_instrumented,
        has_authenticode: cert_off > 0 && cert_size > 0,
        pdb_paths,
    })
}

pub fn inspect_pyinstaller_archive(path: &Path) -> Option<PyiInfo> {
    let mut file = File::open(path).ok()?;
    let size = file.metadata().ok()?.len();
    if size < 24 {
        return None;
    }
    let tail_len = size.min(256 * 1024);
    let tail_off = size - tail_len;
    file.seek(SeekFrom::Start(tail_off)).ok()?;
    let mut tail = vec![0u8; tail_len as usize];
    file.read_exact(&mut tail).ok()?;

    let rel_magic = tail
        .windows(PYINSTALLER_COOKIE_MAGIC.len())
        .rposition(|w| w == PYINSTALLER_COOKIE_MAGIC)?;
    let cookie_off = tail_off + rel_magic as u64;
    let remaining = size - cookie_off;
    if remaining < 24 {
        return None;
    }
    let cookie_size: u64 = if remaining >= 88 { 88 } else { 24 };
    let cookie = &tail[rel_magic..rel_magic + cookie_size as usize];
    let pkg_length = read_u32_be(cookie, 8)? as u64;
    let toc_offset = read_u32_be(cookie, 12)? as u64;
    let toc_length = read_u32_be(cookie, 16)? as usize;

    let pkg_start_i = (cookie_off + cookie_size) as i64 - pkg_length as i64;
    if pkg_length < cookie_size
        || pkg_start_i < 0
        || toc_length == 0
        || toc_length > 8 * 1024 * 1024
        || toc_offset + toc_length as u64 > pkg_length
    {
        return Some(PyiInfo {
            has_archive: true,
            entry_count: 0,
            has_pyz: false,
            scripts: Vec::new(),
            entry_names: Vec::new(),
        });
    }

    file.seek(SeekFrom::Start(pkg_start_i as u64 + toc_offset))
        .ok()?;
    let mut toc_buf = vec![0u8; toc_length];
    file.read_exact(&mut toc_buf).ok()?;

    let mut scripts = Vec::new();
    let mut entry_names = Vec::new();
    let mut has_pyz = false;
    let mut pos = 0usize;
    let mut entry_count = 0usize;
    while pos + 18 <= toc_buf.len() && entry_count < 4096 {
        let entry_len = read_u32_be(&toc_buf, pos).unwrap_or(0) as usize;
        if entry_len < 19 || pos + entry_len > toc_buf.len() {
            break;
        }
        let uncompressed_bytes = read_u32_be(&toc_buf, pos + 12).unwrap_or(0);
        let typecode = toc_buf[pos + 17];
        let raw_name = &toc_buf[pos + 18..pos + entry_len];
        let end = raw_name
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(raw_name.len());
        let name = String::from_utf8_lossy(&raw_name[..end]).trim().to_string();
        entry_count += 1;
        if !name.is_empty() {
            entry_names.push(name.clone());
        }
        if typecode == b'z' || typecode == b'Z' {
            has_pyz = true;
        } else if typecode == b's' {
            scripts.push(PyiScript {
                name,
                uncompressed_bytes,
            });
        }
        pos += entry_len;
    }

    Some(PyiInfo {
        has_archive: true,
        entry_count,
        has_pyz,
        scripts,
        entry_names,
    })
}

fn is_placeholder_user(user: &str) -> bool {
    matches!(
        user.to_ascii_lowercase().as_str(),
        "user"
            | "username"
            | "users"
            | "foo"
            | "bar"
            | "baz"
            | "public"
            | "default"
            | "runner"
            | "admin"
            | "example"
            | "test"
            | "shared"
    )
}

pub fn find_build_user_paths_in_binary(path: &Path) -> Vec<String> {
    let max_bytes: u64 = 512 * 1024 * 1024;
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    let size = meta.len();
    if size == 0 || size > max_bytes {
        return Vec::new();
    }
    let chunk_size = 2 * 1024 * 1024;
    let overlap = 512usize;
    let mut buf = vec![0u8; (size as usize).min(chunk_size)];
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut offset = 0u64;

    let win_pat = [":\\", "User", "s\\"].concat();
    let mac_pat = ["/", "User", "s/"].concat();
    let lin_pat = ["/", "ho", "me/"].concat();

    while offset < size && found.len() < 5 {
        if file.seek(SeekFrom::Start(offset)).is_err() {
            break;
        }
        let Ok(n) = file.read(&mut buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        let bytes = &buf[..n];
        let mut i = 0usize;
        while i < bytes.len() && found.len() < 5 {
            let mut prefix_len = 0usize;
            if bytes[i].is_ascii_alphabetic()
                && bytes[i + 1..].len() >= win_pat.len()
                && bytes[i + 1..i + 1 + win_pat.len()].eq_ignore_ascii_case(win_pat.as_bytes())
            {
                prefix_len = 1 + win_pat.len();
            } else if bytes[i..].len() >= mac_pat.len()
                && bytes[i..i + mac_pat.len()].eq_ignore_ascii_case(mac_pat.as_bytes())
            {
                prefix_len = mac_pat.len();
            } else if bytes[i..].len() >= lin_pat.len()
                && bytes[i..i + lin_pat.len()].eq_ignore_ascii_case(lin_pat.as_bytes())
            {
                prefix_len = lin_pat.len();
            }
            if prefix_len > 0 {
                let start_user = i + prefix_len;
                let mut u_end = start_user;
                while u_end < bytes.len()
                    && u_end - start_user < 32
                    && (bytes[u_end].is_ascii_alphanumeric()
                        || matches!(bytes[u_end], b'.' | b'_' | b'-'))
                {
                    u_end += 1;
                }
                let u_len = u_end - start_user;
                if u_len >= 2 && u_end < bytes.len() && matches!(bytes[u_end], b'\\' | b'/') {
                    let user = String::from_utf8_lossy(&bytes[start_user..u_end]);
                    if !is_placeholder_user(&user) {
                        let mut p_end = u_end + 1;
                        while p_end < bytes.len()
                            && p_end - (u_end + 1) < 100
                            && (bytes[p_end].is_ascii_alphanumeric()
                                || matches!(bytes[p_end], b'.' | b'_' | b'\\' | b'/' | b'-' | b' '))
                        {
                            p_end += 1;
                        }
                        if p_end - (u_end + 1) >= 2 {
                            let val = String::from_utf8_lossy(&bytes[i..p_end]).into_owned();
                            if seen.insert(val.clone()) {
                                found.push(val);
                            }
                        }
                    }
                }
                i = start_user;
                continue;
            }
            i += 1;
        }
        if offset + n as u64 >= size {
            break;
        }
        offset += (n.saturating_sub(overlap)).max(1) as u64;
    }

    found
}
