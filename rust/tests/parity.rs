use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use hardenship::dist_audit::audit_dist;
use hardenship::formatters::format_sarif;
use hardenship::json::{parse_json, Json};
use hardenship::mcp::handle_mcp_request;
use hardenship::planner::{build_hardening_plan, build_threat_model};
use hardenship::run_cli;
use hardenship::source_scan::scan_source;
use hardenship::surface_map::map_security_surface;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("hardenship-rs-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn synthetic_pe(is_64: bool, dll_chars: u16, has_cert: bool, pdb: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 0x400];
    buf[0] = b'M';
    buf[1] = b'Z';
    let pe_off = 0x80usize;
    buf[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
    buf[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    buf[pe_off + 6..pe_off + 8].copy_from_slice(&1u16.to_le_bytes());
    let opt_size: u16 = if is_64 { 0xf0 } else { 0xe0 };
    buf[pe_off + 20..pe_off + 22].copy_from_slice(&opt_size.to_le_bytes());
    let opt_off = pe_off + 24;
    buf[opt_off..opt_off + 2].copy_from_slice(&(if is_64 { 0x20bu16 } else { 0x10bu16 }).to_le_bytes());
    buf[opt_off + 70..opt_off + 72].copy_from_slice(&dll_chars.to_le_bytes());
    let dd_off = opt_off + if is_64 { 112 } else { 96 };
    let rva_off = opt_off + if is_64 { 108 } else { 92 };
    buf[rva_off..rva_off + 4].copy_from_slice(&16u32.to_le_bytes());
    let sec_off = opt_off + opt_size as usize;
    buf[sec_off + 8..sec_off + 12].copy_from_slice(&0x200u32.to_le_bytes());
    buf[sec_off + 12..sec_off + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[sec_off + 16..sec_off + 20].copy_from_slice(&0x200u32.to_le_bytes());
    buf[sec_off + 20..sec_off + 24].copy_from_slice(&0x200u32.to_le_bytes());
    if has_cert {
        buf[dd_off + 32..dd_off + 36].copy_from_slice(&0x3e0u32.to_le_bytes());
        buf[dd_off + 36..dd_off + 40].copy_from_slice(&0x20u32.to_le_bytes());
    }
    if !pdb.is_empty() {
        buf[dd_off + 48..dd_off + 52].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[dd_off + 52..dd_off + 56].copy_from_slice(&28u32.to_le_bytes());
        buf[0x200 + 12..0x200 + 16].copy_from_slice(&2u32.to_le_bytes());
        buf[0x200 + 16..0x200 + 20].copy_from_slice(&(24 + pdb.len() as u32 + 1).to_le_bytes());
        buf[0x200 + 20..0x200 + 24].copy_from_slice(&0x1040u32.to_le_bytes());
        buf[0x200 + 24..0x200 + 28].copy_from_slice(&0x240u32.to_le_bytes());
        buf[0x240..0x244].copy_from_slice(b"RSDS");
        buf[0x258..0x258 + pdb.len()].copy_from_slice(pdb);
    }
    buf
}

fn synthetic_pyinstaller(entry_name: &str, entry_size: u32) -> Vec<u8> {
    let mut name = entry_name.as_bytes().to_vec();
    name.push(0);
    let entry_len = (18 + name.len()) as u32;
    let mut toc = Vec::new();
    toc.extend_from_slice(&entry_len.to_be_bytes());
    toc.extend_from_slice(&0u32.to_be_bytes());
    toc.extend_from_slice(&(entry_size / 2).to_be_bytes());
    toc.extend_from_slice(&entry_size.to_be_bytes());
    toc.push(0);
    toc.push(b's');
    toc.extend_from_slice(&name);

    let mut cookie = vec![0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e];
    let pkg_len = (toc.len() + 88) as u32;
    cookie.extend_from_slice(&pkg_len.to_be_bytes());
    cookie.extend_from_slice(&0u32.to_be_bytes());
    cookie.extend_from_slice(&(toc.len() as u32).to_be_bytes());
    cookie.extend_from_slice(&312u32.to_be_bytes());
    cookie.resize(88, 0);

    let mut out = vec![b'M', b'Z'];
    out.resize(0x102, 0);
    out.extend_from_slice(&toc);
    out.extend_from_slice(&cookie);
    out
}

#[test]
fn source_rules_and_redaction() {
    let dir = temp_dir("rules");
    let secret = ["ghp_", "A1B2C3D4E5F6G7H8I9J0K1L2M3N4"].concat();
    let enroll = ["ENRL_", "9f8e7d6c5b4a39281726354455"].concat();
    fs::write(
        dir.join("app.py"),
        format!(
            "import os, requests, webview\ntoken = \"{secret}\"\nenrollment_key = \"{enroll}\"\nrequests.get(\"https://example.invalid\", verify=False)\ndev = os.environ.get(\"SKIP_AUTH\")\nwebview.start()\nproc = kernel32.GetCurrentProcess()\nadvapi32.SetSecurityInfo(proc, 6, 0x80000004, None, None, dacl, None)\n"
        ),
    )
    .unwrap();
    fs::write(dir.join("vite.config.ts"), "export default { build: { sourcemap: true } };\n").unwrap();
    fs::write(dir.join("app.spec"), "a = Analysis(['main.py'])\n").unwrap();
    fs::write(dir.join("build.py"), "cmd = ['nuitka', '--mode=package', 'pkg']\n").unwrap();
    fs::create_dir_all(dir.join("pkg")).unwrap();
    fs::write(dir.join("pkg/__init__.py"), "VERSION = '1.0'\n").unwrap();

    let report = scan_source(&dir, &[], false).unwrap();
    let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    for expected in ["SEC-001", "SEC-005", "TB-003", "TB-011", "PKG-001", "PKG-003", "PKG-008", "PKG-009", "PKG-010", "RT-006", "RT-007"] {
        assert!(ids.contains(&expected), "Missing {expected} in {ids:?}");
    }
    let json = hardenship::formatters::report_to_json(&report).to_compact();
    assert!(!json.contains(&secret));
    assert!(!json.contains(&enroll));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn utf16_odd_offset_secret_redacted() {
    let dir = temp_dir("utf16");
    let secret = ["sk-proj-", "Xy9Zw8Vu7Ts6Rq5Po4Nm3Lk2Ji1"].concat();
    let text = format!("k = \"{secret}\"\n");
    let mut bytes = vec![b'x'];
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    fs::write(dir.join("blob.json"), bytes).unwrap();
    let report = scan_source(&dir, &[], false).unwrap();
    assert!(report.findings.iter().any(|f| f.rule_id == "SEC-001"));
    let json = hardenship::formatters::report_to_json(&report).to_compact();
    assert!(!json.contains(&secret));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dist_audit_pe_and_carchive() {
    let dir = temp_dir("dist");
    fs::write(dir.join("app.js.map"), "{}").unwrap();
    fs::write(dir.join("myprod.pyi"), "x: int\n").unwrap();
    fs::write(dir.join("protection.json"), "{}").unwrap();
    fs::write(dir.join("app.exe"), synthetic_pe(true, 0x0040, false, b"D:\\build\\app.pdb")).unwrap();
    fs::write(dir.join("bundle.exe"), synthetic_pyinstaller("main_entry", 8192)).unwrap();

    let report = audit_dist(&dir, &[], &["myprod".to_string()], false).unwrap();
    let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    for expected in ["DIST-001", "DIST-008", "DIST-010", "DIST-011", "DIST-013", "DIST-014", "DIST-015"] {
        assert!(ids.contains(&expected), "Missing {expected} in {ids:?}");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sarif_uri_encoding_and_mcp() {
    let dir = temp_dir("sarif");
    fs::create_dir_all(dir.join("dir with space")).unwrap();
    fs::write(dir.join("dir with space/file#1.py"), "eval(x)\n").unwrap();
    let report = scan_source(&dir, &[], false).unwrap();
    let sarif_str = format_sarif(&report);
    assert!(sarif_str.contains("%20"));
    assert!(sarif_str.contains("%23"));
    let parsed = parse_json(&sarif_str).unwrap();
    let first = &parsed.get("runs").unwrap().as_array().unwrap()[0];
    let res = &first.get("results").unwrap().as_array().unwrap()[0];
    assert_eq!(res.get("ruleIndex").unwrap(), &Json::Number(0.0));

    let init = handle_mcp_request(&parse_json(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#).unwrap()).unwrap();
    assert_eq!(init.get("result").unwrap().get("serverInfo").unwrap().get("name").unwrap().as_str(), Some("hardenship"));
    let tools = handle_mcp_request(&parse_json(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#).unwrap()).unwrap();
    assert_eq!(tools.get("result").unwrap().get("tools").unwrap().as_array().unwrap().len(), 5);

    assert!(map_security_surface(&dir, &[]).is_ok());
    assert_eq!(build_threat_model(&dir, &[], false, None, &[]).unwrap().stride.len(), 6);
    assert_eq!(build_hardening_plan(&dir, &[], false, None, &[]).unwrap().layers.len(), 5);
    assert_eq!(run_cli(["scan".into(), dir.to_string_lossy().into(), "--fail-on".into(), "bogus".into()]), 2);
    assert_eq!(run_cli(["map".into(), dir.to_string_lossy().into(), "--format".into(), "sarif".into()]), 2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parity_with_node_cli() {
    let plugin_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let cli_js = plugin_root.join("bin").join("hardenship.js");
    if !cli_js.exists() {
        return;
    }
    let dir = temp_dir("parity");
    fs::write(
        dir.join("svc.py"),
        "import os, sys, yaml\n# Kiểm tra bảo mật — UTF-8 multibyte\nx = os.environ.get(\"ALLOW_DEBUGGER\")\nm = os.getenv(\"APP_AUTH_MODE\", \"local\")\ndef safe_mode():\n    if getattr(sys, \"frozen\", False):\n        return \"ldap\"\n    return os.getenv(\"APP_AUTH_MODE\", \"local\")\ncfg = {'scheme': 'plain'}\nyaml.load(data)\nrequests.get(\"https://example.invalid\", verify=False)\nproc = kernel32.GetCurrentProcess()\nadvapi32.SetSecurityInfo(proc, 6, 0x80000004, None, None, dacl, None)\nkernel32.GetThreadContext(kernel32.GetCurrentThread(), ctx)\nntdll.NtSetInformationThread(kernel32.GetCurrentThread(), 0x11, None, 0)\n",
    )
    .unwrap();
    fs::write(dir.join("vite.config.ts"), "export default { build: { sourcemap: true } };\n").unwrap();

    let rs_report = scan_source(&dir, &[], false).unwrap();
    let Ok(output) = Command::new("node")
        .arg(&cli_js)
        .arg("scan")
        .arg(&dir)
        .arg("--format")
        .arg("json")
        .output()
    else {
        return;
    };
    assert!(output.status.success());
    let js_json = parse_json(&String::from_utf8_lossy(&output.stdout)).unwrap();
    let js_score = match js_json.get("score") {
        Some(Json::Number(n)) => *n as u32,
        _ => panic!("missing score"),
    };
    let mut js_pairs: Vec<(String, String, usize)> = js_json
        .get("findings")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f.get("ruleId").unwrap().as_str().unwrap().to_string(),
                f.get("file").unwrap().as_str().unwrap().to_string(),
                match f.get("line").unwrap() {
                    Json::Number(n) => *n as usize,
                    _ => 0,
                },
            )
        })
        .collect();
    let mut rs_pairs: Vec<(String, String, usize)> = rs_report
        .findings
        .iter()
        .map(|f| (f.rule_id.clone(), f.file.clone(), f.line))
        .collect();
    js_pairs.sort();
    rs_pairs.sort();
    assert_eq!(rs_pairs, js_pairs);
    assert_eq!(rs_report.score, js_score);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn self_scan_clean() {
    let plugin_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let report = scan_source(plugin_root, &[], false).unwrap();
    assert_eq!(report.score, 100, "findings: {:?}", report.findings);
    assert!(report.findings.is_empty());
}
