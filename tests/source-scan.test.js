import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanSource, exceedsThreshold } from "../src/scanner/source-scan.js";

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hardenship-src-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("detects client-side embedded key derivation, query tokens, OpenAPI, and TLS bypass", () => {
  withTempDir((dir) => {
    fs.writeFileSync(
      path.join(dir, "sealed.py"),
      [
        "from cryptography.fernet import Fernet",
        "from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC",
        "_P = (10, 20, 30, 40, 50, 60, 70, 80, 90)",
        "_S = (1, 2, 3, 4, 5, 6, 7, 8)",
        "def _unmask(v): return bytes(x ^ 42 for x in v)",
      ].join("\n")
    );

    fs.writeFileSync(
      path.join(dir, "app.py"),
      [
        "from fastapi import FastAPI",
        "import requests",
        'app = FastAPI(docs_url="/api/docs", openapi_url="/api/openapi.json")',
        'def auth(request): return request.query_params.get("k")',
        'requests.get("https://internal.example/api", verify=False)',
      ].join("\n")
    );

    const report = scanSource(dir);
    const ids = new Set(report.findings.map((f) => f.ruleId));

    assert.ok(ids.has("TB-001"), "expected TB-001 for embedded PBKDF2/XOR material");
    assert.ok(ids.has("TB-003"), "expected TB-003 for verify=False");
    assert.ok(ids.has("TB-005"), "expected TB-005 for query_params.get('k')");
    assert.ok(ids.has("TB-006"), "expected TB-006 for unconditional docs_url/openapi_url");
    assert.ok(report.stacks.includes("python"));
    assert.ok(report.stacks.includes("fastapi"));
    assert.equal(exceedsThreshold(report.findings, "high"), true);
    assert.equal(exceedsThreshold(report.findings, "critical"), false);
  });
});

test("detects secrets in UTF-8 and UTF-16-LE without printing raw secret values", () => {
  withTempDir((dir) => {
    // Construct synthetic high-entropy test token dynamically so test source has no literal token.
    const syntheticGh = ["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"].join("");
    const syntheticUtf16 = ["sk", "-", "9876543210abcdefghijKLMNOPQRST"].join("");

    fs.writeFileSync(path.join(dir, "config.json"), JSON.stringify({ token: syntheticGh }));
    fs.writeFileSync(
      path.join(dir, "settings.utf16.json"),
      Buffer.from(`{"api_key": "${syntheticUtf16}"}`, "utf16le")
    );
    fs.writeFileSync(
      path.join(dir, "example.json"),
      JSON.stringify({ api_key: "your_example_placeholder_key_here_1234" })
    );

    const report = scanSource(dir);
    const secHits = report.findings.filter((f) => f.ruleId === "SEC-001");
    assert.equal(secHits.length, 2, "expected both UTF-8 and UTF-16-LE synthetic tokens to match");
    assert.ok(secHits.some((h) => h.detail.includes("utf-8")));
    assert.ok(secHits.some((h) => h.detail.includes("utf-16-le")));

    const serialized = JSON.stringify(report);
    assert.equal(serialized.includes(syntheticGh), false, "must never leak UTF-8 secret value");
    assert.equal(serialized.includes(syntheticUtf16), false, "must never leak UTF-16 secret value");
    assert.equal(
      report.findings.some((f) => f.file === "example.json"),
      false,
      "placeholder example should not trigger false positive"
    );
  });
});

test("detects Electron, Vite, Cargo, and PyInstaller packaging gaps", () => {
  withTempDir((dir) => {
    fs.writeFileSync(
      path.join(dir, "main.js"),
      "new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } });"
    );
    fs.writeFileSync(
      path.join(dir, "vite.config.ts"),
      "export default { build: { sourcemap: true } };"
    );
    fs.writeFileSync(
      path.join(dir, "Cargo.toml"),
      '[package]\nname = "demo"\nversion = "0.1.0"\n'
    );
    fs.writeFileSync(
      path.join(dir, "app.spec"),
      "a = Analysis(['main.py'])\n"
    );

    const report = scanSource(dir);
    const ids = new Set(report.findings.map((f) => f.ruleId));

    assert.ok(ids.has("PKG-001"));
    assert.ok(ids.has("PKG-002"));
    assert.ok(ids.has("PKG-003"));
    assert.ok(ids.has("PKG-004"));
    assert.ok(ids.has("PKG-005"));
  });
});

test("respects inline hardenship-ignore, .hardenshipignore, and method .eval() non-matches", () => {
  withTempDir((dir) => {
    fs.writeFileSync(path.join(dir, ".hardenshipignore"), "ignored/**\n");
    fs.mkdirSync(path.join(dir, "ignored"));
    fs.writeFileSync(path.join(dir, "ignored", "dev.py"), 'requests.get("https://x", verify=False)\n');
    fs.writeFileSync(
      path.join(dir, "clean.py"),
      [
        'requests.get("https://x", verify=False)  # hardenship-ignore: TB-003',
        "model.eval()",
        "z3_model.eval(expr, model_completion=True)",
      ].join("\n")
    );

    const report = scanSource(dir);
    assert.equal(report.findings.length, 0);
    assert.equal(report.score, 100);
  });
});

test("detects unguarded env auth overrides, Nuitka anti-RE gaps, missing host guard, and WebView IPC gaps", () => {
  withTempDir((dir) => {
    fs.mkdirSync(path.join(dir, "mytool"), { recursive: true });
    fs.writeFileSync(path.join(dir, "mytool", "__init__.py"), '__version__ = "1.0"\n');
    fs.writeFileSync(
      path.join(dir, "mytool", "auth.py"),
      [
        "import os, sys",
        'def user(): return os.environ.get("MYTOOL_JENKINS_NTID", "")',
        'def unguarded_mode(): return os.getenv("MYTOOL_AUTH_MODE", "local")',
        "def guarded_mode():",
        '    if getattr(sys, "frozen", False):',
        '        return "ldap"',
        '    # fallback for source checkouts',
        '    return os.getenv("MYTOOL_AUTH_MODE", "local")',
      ].join("\n"),
    );
    fs.writeFileSync(
      path.join(dir, "build_nuitka.py"),
      'argv = ["python", "-m", "nuitka", "--mode=package", "mytool", "--include-package=mytool"]\n',
    );
    fs.writeFileSync(
      path.join(dir, "desktop.py"),
      'import webview\nwebview.start(gui="edgechromium", debug=False)\n',
    );

    const report = scanSource(dir);
    const ids = new Set(report.findings.map((f) => f.ruleId));
    const tb11Lines = report.findings.filter((f) => f.ruleId === "TB-011").map((f) => f.line);

    assert.ok(ids.has("TB-011"), "expected TB-011 for unguarded env privilege override");
    assert.deepEqual(tb11Lines, [2, 3], "expected TB-011 on unguarded lines only, not frozen-guarded line 8");
    assert.ok(ids.has("PKG-008"), "expected PKG-008 for Nuitka missing anti-RE flags");
    assert.ok(ids.has("PKG-009"), "expected PKG-009 for compiled package missing frozen-host guard");
    assert.ok(ids.has("RT-006"), "expected RT-006 for desktop WebView missing debug-env strip and session token");
  });
});

test("recognizes Vite 8 Rolldown drop flags, pinned TLS adapters, Python docstrings, and spec optimize=2", () => {
  withTempDir((dir) => {
    fs.writeFileSync(
      path.join(dir, "vite.config.ts"),
      "export default { build: { sourcemap: false, rolldownOptions: { output: { minify: { compress: { dropConsole: true, dropDebugger: true } } } } } };\n",
    );
    fs.writeFileSync(
      path.join(dir, "pinned.py"),
      [
        '"""Never pass verify=False without pinning; run nuitka --standalone for release."""',
        "class PinnedAdapter:",
        "    def init_poolmanager(self, *a, **k):",
        "        k['assert_fingerprint'] = 'aa' * 32",
        "        return k",
        "def make():",
        "    s = Session()",
        "    s.verify = False",
        "    return s",
      ].join("\n"),
    );
    fs.writeFileSync(
      path.join(dir, "dialog.py"),
      [
        "import webview",
        "def show():",
        "    window_module.allow_autoplay()",
        "    webview.create_window('Setup', html='<p>ok</p>')",
        "    webview.start(gui='edgechromium', debug=False)",
      ].join("\n"),
    );
    fs.writeFileSync(
      path.join(dir, "app.spec"),
      "a = Analysis(['run.py'], pathex=['compiled'], optimize=2)\n",
    );

    const report = scanSource(dir);
    assert.equal(report.findings.length, 0, `unexpected findings: ${JSON.stringify(report.findings)}`);
    assert.equal(report.score, 100);
  });

  withTempDir((dir) => {
    fs.writeFileSync(
      path.join(dir, "unoptimized.spec"),
      "a = Analysis(['run.py'], pathex=['compiled'])\n",
    );
    const report = scanSource(dir);
    assert.ok(report.findings.some((f) => f.ruleId === "PKG-010"), "expected PKG-010 for missing optimize=2");
  });
});

test("detects RT-007 invasive Windows process DACL and unsafe thread anti-debug calls without false positives", () => {
  withTempDir((dir) => {
    fs.writeFileSync(
      path.join(dir, "win_protect.py"),
      [
        "import ctypes",
        "def lock_down(advapi32, kernel32, ntdll, dacl, ctx):",
        "    proc = kernel32.GetCurrentProcess()",
        "    advapi32.SetSecurityInfo(proc, 6, 0x80000004, None, None, dacl, None)",
        "    kernel32.GetThreadContext(kernel32.GetCurrentThread(), ctx)",
        "    ntdll.NtSetInformationThread(kernel32.GetCurrentThread(), 0x11, None, 0)",
      ].join("\n"),
    );
    fs.writeFileSync(
      path.join(dir, "safe_acl.py"),
      [
        '"""Avoid SetSecurityInfo(GetCurrentProcess()) in desktop apps."""',
        "# advapi32.SetSecurityInfo(proc, 6, 0x80000004, None, None, dacl, None)",
        "def set_file_acl(advapi32, file_handle, dacl):",
        "    return advapi32.SetSecurityInfo(file_handle, 1, 4, None, None, dacl, None)",
        "def inspect_suspended_thread(kernel32, suspended_handle, ctx):",
        "    return kernel32.GetThreadContext(suspended_handle, ctx)",
      ].join("\n"),
    );

    const report = scanSource(dir);
    const rt7 = report.findings.filter((f) => f.ruleId === "RT-007");
    assert.deepEqual(
      rt7.map((f) => [f.file, f.line]),
      [
        ["win_protect.py", 4],
        ["win_protect.py", 5],
        ["win_protect.py", 6],
      ],
    );
  });
});
