from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PLUGIN_ROOT / "python" / "src"))

from hardenship import (
    audit_dist,
    build_hardening_plan,
    build_threat_model,
    format_sarif,
    handle_mcp_request,
    map_security_surface,
    scan_source,
)
from hardenship.cli import main as cli_main


def _build_synthetic_pe(is64: bool = True, dll_chars: int = 0x0000, has_cert: bool = False, pdb_path: bytes = b"") -> bytes:
    buf = bytearray(0x400)
    buf[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, pe_off + 6, 1)
    opt_size = 0xF0 if is64 else 0xE0
    struct.pack_into("<H", buf, pe_off + 20, opt_size)
    opt_off = pe_off + 24
    struct.pack_into("<H", buf, opt_off, 0x20B if is64 else 0x10B)
    struct.pack_into("<H", buf, opt_off + 70, dll_chars)
    dd_off = opt_off + (112 if is64 else 96)
    struct.pack_into("<I", buf, opt_off + (108 if is64 else 92), 16)
    sec_off = opt_off + opt_size
    struct.pack_into("<IIII", buf, sec_off + 8, 0x200, 0x1000, 0x200, 0x200)
    if has_cert:
        struct.pack_into("<II", buf, dd_off + 4 * 8, 0x3E0, 0x20)
    if pdb_path:
        struct.pack_into("<II", buf, dd_off + 6 * 8, 0x1000, 28)
        struct.pack_into("<IIII", buf, 0x200 + 12, 2, 24 + len(pdb_path) + 1, 0x1040, 0x240)
        buf[0x240 : 0x244] = b"RSDS"
        buf[0x258 : 0x258 + len(pdb_path)] = pdb_path
    return bytes(buf)


def _build_synthetic_pyinstaller(entry_name: str, entry_size: int) -> bytes:
    name_bytes = entry_name.encode("utf-8") + b"\x00"
    entry_len = 18 + len(name_bytes)
    toc = struct.pack(">IIIIBB", entry_len, 0, entry_size // 2, entry_size, 0, ord("s")) + name_bytes
    cookie_magic = bytes([0x4D, 0x45, 0x49, 0x0C, 0x0B, 0x0A, 0x0B, 0x0E])
    pkg_length = len(toc) + 88
    cookie = cookie_magic + struct.pack(">IIII", pkg_length, 0, len(toc), 312) + b"\x00" * (88 - 24)
    return b"MZ" + b"\x00" * 0x100 + toc + cookie


class HardenShipPythonTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hardenship-py-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_source_rules_and_secret_redaction(self) -> None:
        secret = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4"
        enroll = "ENRL_" + "9f8e7d6c5b4a39281726354455"
        (self.tmp / "app.py").write_text(
            "\n".join([
                "import os, requests, webview",
                f'token = "{secret}"',
                f'enrollment_key = "{enroll}"',
                'requests.get("https://example.invalid", verify=False)',
                'dev = os.environ.get("SKIP_AUTH")',
                "webview.start()",
                "proc = kernel32.GetCurrentProcess()",
                "advapi32.SetSecurityInfo(proc, 6, 0x80000004, None, None, dacl, None)",
            ]),
            encoding="utf-8",
        )
        (self.tmp / "vite.config.ts").write_text("export default { build: { sourcemap: true } };\n", encoding="utf-8")
        (self.tmp / "app.spec").write_text("a = Analysis(['main.py'])\n", encoding="utf-8")
        (self.tmp / "build.py").write_text("cmd = ['nuitka', '--mode=package', 'pkg']\n", encoding="utf-8")
        pkg = self.tmp / "pkg"
        pkg.mkdir()
        (pkg / "__init__.py").write_text("VERSION = '1.0'\n", encoding="utf-8")

        report = scan_source(self.tmp)
        rule_ids = {f["ruleId"] for f in report["findings"]}
        for expected in ("SEC-001", "SEC-005", "TB-003", "TB-011", "PKG-001", "PKG-003", "PKG-008", "PKG-009", "PKG-010", "RT-006", "RT-007"):
            self.assertIn(expected, rule_ids)

        serialized = json.dumps(report)
        self.assertNotIn(secret, serialized)
        self.assertNotIn(enroll, serialized)

    def test_utf16_odd_offset_secret_redacted(self) -> None:
        secret = "sk-proj-" + "Xy9Zw8Vu7Ts6Rq5Po4Nm3Lk2Ji1"
        payload = b"x" + f'k = "{secret}"\n'.encode("utf-16-le")
        (self.tmp / "blob.json").write_bytes(payload)
        report = scan_source(self.tmp)
        self.assertTrue(any(f["ruleId"] == "SEC-001" for f in report["findings"]))
        self.assertNotIn(secret, json.dumps(report))

    def test_docstring_and_tls_pin_false_positive_filters(self) -> None:
        (self.tmp / "doc.py").write_text(
            '"""\nrequests.get("https://x.invalid", verify=False)\neval(user_input)\n"""\n'
            "import requests\n"
            "s = requests.Session()\n"
            "adapter = HTTPAdapter(assert_fingerprint='ab' * 32)\n"
            "s.verify = False\n",
            encoding="utf-8",
        )
        report = scan_source(self.tmp)
        self.assertEqual(report["findings"], [])

    def test_dist_audit_pe_carchive_and_artifacts(self) -> None:
        dist = self.tmp / "dist"
        dist.mkdir()
        (dist / "app.js.map").write_text("{}", encoding="utf-8")
        (dist / "myprod.pyi").write_text("x: int\n", encoding="utf-8")
        (dist / "protection.json").write_text("{}", encoding="utf-8")
        (dist / "app.exe").write_bytes(_build_synthetic_pe(is64=True, dll_chars=0x0040, has_cert=False, pdb_path=b"D:\\build\\app.pdb"))
        (dist / "bundle.exe").write_bytes(_build_synthetic_pyinstaller("main_entry", 8192))

        report = audit_dist(dist, product_packages=["myprod"])
        rule_ids = {f["ruleId"] for f in report["findings"]}
        for expected in ("DIST-001", "DIST-008", "DIST-010", "DIST-011", "DIST-013", "DIST-014", "DIST-015"):
            self.assertIn(expected, rule_ids)

    def test_sarif_encoding_and_rule_index(self) -> None:
        space_dir = self.tmp / "dir with space"
        space_dir.mkdir()
        (space_dir / "file#1.py").write_text("eval(x)\n", encoding="utf-8")
        sarif = json.loads(format_sarif(scan_source(self.tmp)))
        res = sarif["runs"][0]["results"][0]
        self.assertEqual(res["ruleIndex"], 0)
        uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertIn("%20", uri)
        self.assertIn("%23", uri)

    def test_surface_map_threat_model_plan_and_mcp(self) -> None:
        (self.tmp / "server.py").write_text(
            "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/health')\ndef health(): return {}\n",
            encoding="utf-8",
        )
        surface = map_security_surface(self.tmp)
        self.assertEqual(surface["entryPoints"]["total"], 1)
        tm = build_threat_model(self.tmp)
        self.assertEqual(len(tm["stride"]), 6)
        plan = build_hardening_plan(self.tmp)
        self.assertEqual(len(plan["layers"]), 5)

        init_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "hardenship")
        list_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(len(list_resp["result"]["tools"]), 5)
        call_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "hardenship_scan", "arguments": {"path": str(self.tmp)}}})
        self.assertIn("structuredContent", call_resp["result"])

    def test_cli_validation_exit_codes(self) -> None:
        self.assertEqual(cli_main(["scan", str(self.tmp), "--fail-on", "bogus"]), 2)
        self.assertEqual(cli_main(["map", str(self.tmp), "--format", "sarif"]), 2)

    def test_cross_runtime_parity_with_node(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        (self.tmp / "svc.py").write_text(
            'import os, sys, yaml\n'
            'x = os.environ.get("ALLOW_DEBUGGER")\n'
            'm = os.getenv("APP_AUTH_MODE", "local")\n'
            'def safe_mode():\n'
            '    if getattr(sys, "frozen", False):\n'
            '        return "ldap"\n'
            '    return os.getenv("APP_AUTH_MODE", "local")\n'
            'cfg = {"scheme": "plain"}\n'
            "cfg2 = {'scheme': 'plain'}\n"
            'yaml.load(data)\n'
            'requests.get("https://example.invalid", verify=False)\n'
            'proc = kernel32.GetCurrentProcess()\n'
            'advapi32.SetSecurityInfo(proc, 6, 0x80000004, None, None, dacl, None)\n'
            'kernel32.GetThreadContext(kernel32.GetCurrentThread(), ctx)\n'
            'ntdll.NtSetInformationThread(kernel32.GetCurrentThread(), 0x11, None, 0)\n',
            encoding="utf-8",
        )
        (self.tmp / "vite.config.ts").write_text("export default { build: { sourcemap: true } };\n", encoding="utf-8")

        py_report = scan_source(self.tmp)
        proc = subprocess.run(
            [node, str(PLUGIN_ROOT / "bin" / "hardenship.js"), "scan", str(self.tmp), "--format", "json"],
            capture_output=True,
            text=True,
            check=True,
        )
        js_report = json.loads(proc.stdout)
        py_pairs = sorted((f["ruleId"], f["severity"], f["file"], f["line"]) for f in py_report["findings"])
        js_pairs = sorted((f["ruleId"], f["severity"], f["file"], f["line"]) for f in js_report["findings"])
        self.assertEqual(py_pairs, js_pairs)
        self.assertEqual(py_report["score"], js_report["score"])

    def test_self_scan_clean(self) -> None:
        report = scan_source(PLUGIN_ROOT)
        self.assertEqual(report["score"], 100, f"Unexpected self-scan findings: {report['findings']}")
        self.assertEqual(report["findings"], [])


if __name__ == "__main__":
    unittest.main()
