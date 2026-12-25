import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { TOOL_VERSION } from "../src/constants.js";
import { PACKAGE_ROOT, installSkills } from "../src/installer/harnesses.js";
import { scanSource } from "../src/scanner/source-scan.js";
import { auditDist } from "../src/scanner/dist-audit.js";
import { SECRET_PATTERNS, SOURCE_RULES } from "../src/scanner/rules.js";
import { buildHardeningPlan } from "../src/planner/hardening-plan.js";
import { buildThreatModel } from "../src/planner/threat-model.js";
import { createIgnoreMatcher } from "../src/utils/fs-walk.js";
import {
  formatJson,
  formatReportMarkdown,
  formatReportTerminal,
  formatSarif,
} from "../src/reporters/formatters.js";
import hardenshipPiExtension from "../extensions/pi-hardenship.js";

const CLI = path.join(PACKAGE_ROOT, "bin", "hardenship.js");
const GH_TOKEN = ["gh", "p_", "Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6J7k8"].join("");

function withTempDir(fn, prefix = "hardenship-reg-") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function write(root, rel, content) {
  const full = path.join(root, ...rel.split("/"));
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

function runCli(args, cliPath = CLI) {
  return spawnSync(process.execPath, [cliPath, ...args], { encoding: "utf8" });
}

function copyCliTree(destRoot) {
  for (const entry of ["bin", "src"]) {
    fs.cpSync(path.join(PACKAGE_ROOT, entry), path.join(destRoot, entry), { recursive: true });
  }
  fs.copyFileSync(path.join(PACKAGE_ROOT, "package.json"), path.join(destRoot, "package.json"));
}

test("CLI runs when its path contains spaces and percent-encoded characters", () => {
  withTempDir((dir) => {
    const root = path.join(dir, "with space %20 dir");
    copyCliTree(root);
    const res = runCli(["--version"], path.join(root, "bin", "hardenship.js"));
    assert.equal(res.status, 0);
    assert.equal(res.stdout.trim(), TOOL_VERSION);
  });
});

test("CLI runs when invoked through a symlink or junction (npm bin shims)", () => {
  withTempDir((dir) => {
    const real = path.join(dir, "real");
    copyCliTree(real);
    let linkedCli;
    try {
      fs.symlinkSync(path.join(real, "bin", "hardenship.js"), path.join(dir, "hardenship"), "file");
      linkedCli = path.join(dir, "hardenship");
    } catch {
      fs.symlinkSync(real, path.join(dir, "linked"), "junction");
      linkedCli = path.join(dir, "linked", "bin", "hardenship.js");
    }
    const res = runCli(["--version"], linkedCli);
    assert.equal(res.status, 0, res.stderr);
    assert.equal(res.stdout.trim(), TOOL_VERSION);
  });
});

test("CLI argument parsing rejects invalid values and supports --flag=value", () => {
  withTempDir((dir) => {
    write(dir, "a.py", "import pickle\npickle.loads(blob)\n");

    const eq = runCli(["rules", "--format=json"]);
    assert.equal(eq.status, 0);
    assert.ok(Array.isArray(JSON.parse(eq.stdout)));

    const missing = runCli(["scan", dir, "--format"]);
    assert.equal(missing.status, 2);
    assert.match(missing.stderr, /--format requires a value/);

    const badFormat = runCli(["scan", dir, "--format", "xml"]);
    assert.equal(badFormat.status, 2);
    assert.match(badFormat.stderr, /Invalid --format "xml"/);

    const badMapFormat = runCli(["map", dir, "--format", "sarif"]);
    assert.equal(badMapFormat.status, 2);

    const badFailOn = runCli(["scan", dir, "--fail-on", "hgh"]);
    assert.equal(badFailOn.status, 2, "a typo in --fail-on must not silently pass a CI gate");
    assert.match(badFailOn.stderr, /Invalid --fail-on/);

    assert.equal(runCli(["scan", dir, "--fail-on=high"]).status, 1);
    assert.equal(runCli(["scan", dir, "--fail-on", "critical"]).status, 0);
    assert.equal(runCli(["scan", path.join(dir, "missing")]).status, 2);
    assert.equal(runCli(["bogus"]).status, 2);
    assert.equal(runCli(["scan", dir, "--unknown"]).status, 2);
    assert.equal(runCli(["plan", dir, "--format", "markdown"]).status, 0);
    assert.equal(runCli(["threat-model", dir, "--format", "md"]).status, 0);
  });
});

test("line rules stay linear on huge single-line minified input", () => {
  const unit = [
    "yaml.load(", "curl ", "\t", "app.run(", "--remote-debugging-port ", "subprocess.run(",
    "zipfile.", "JSONResponse(", "listen(", ".query(`SELECT ", ".execute(\"SELECT ", "md5(",
  ].join("a,b ");
  const payload = unit.repeat(Math.ceil(400000 / unit.length));
  const slow = [];
  for (const rule of [...SOURCE_RULES, ...SECRET_PATTERNS]) {
    if (!rule.regex) {
      continue;
    }
    for (const filler of [payload, `yaml.load(${"a".repeat(200000)}`, `curl${" ".repeat(200000)}x`, `--remote-debugging-port${" ".repeat(200000)}x`]) {
      const started = performance.now();
      rule.regex.lastIndex = 0;
      rule.regex.test(filler);
      rule.regex.lastIndex = 0;
      const elapsed = performance.now() - started;
      if (elapsed > 500) {
        slow.push(`${rule.id} ${elapsed.toFixed(0)}ms`);
      }
    }
  }
  assert.deepEqual(slow, []);

  withTempDir((dir) => {
    write(dir, "bundle.min.js", payload);
    const started = Date.now();
    scanSource(dir);
    assert.ok(Date.now() - started < 5000, "scan of a 400 KB single-line bundle must stay fast");
  });
});

test("UTF-16-LE secrets are found at odd byte offsets and BOM files get line rules", () => {
  withTempDir((dir) => {
    const src = path.join(dir, "src");
    const dist = path.join(dir, "dist");
    write(src, "odd.json", Buffer.concat([Buffer.from([0x00]), Buffer.from(GH_TOKEN, "utf16le")]));
    write(src, "setup.ps1", Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from("$x = 1\r\n[System.Net.ServicePointManager]::x\r\n$env:NODE_TLS_REJECT_UNAUTHORIZED = '0'\r\n", "utf16le")]));
    write(dist, "odd.txt", Buffer.concat([Buffer.from([0x41]), Buffer.from(GH_TOKEN, "utf16le")]));

    const report = scanSource(src);
    assert.ok(report.findings.some((f) => f.ruleId === "SEC-001" && f.file === "odd.json"));
    const tls = report.findings.find((f) => f.ruleId === "TB-003" && f.file === "setup.ps1");
    assert.ok(tls, "UTF-16 BOM script must be decoded for line rules");
    assert.equal(tls.line, 3);

    const distReport = auditDist(dist, { skipIntegrityCheck: true });
    assert.ok(distReport.findings.some((f) => f.ruleId === "SEC-001" && f.file === "odd.txt"));
  });
});

test("secret values never leak through any output format", () => {
  withTempDir((dir) => {
    write(dir, "src/config.py", `API_TOKEN = "${GH_TOKEN}"\n`);
    write(dir, "src/wide.json", Buffer.from(`{"t":"${GH_TOKEN}"}`, "utf16le"));
    write(dir, "dist/app.js", `var t="${GH_TOKEN}";`);
    write(dir, "dist/.npmrc", `//registry.npmjs.org/:_authToken=${GH_TOKEN}\n`);

    const source = scanSource(path.join(dir, "src"));
    const dist = auditDist(path.join(dir, "dist"));
    assert.ok(source.findings.filter((f) => f.ruleId === "SEC-001").length >= 2);
    assert.ok(dist.findings.some((f) => f.ruleId === "SEC-001" && f.file === ".npmrc"));
    for (const report of [source, dist]) {
      for (const out of [formatJson(report), formatReportTerminal(report), formatReportMarkdown(report), formatSarif(report)]) {
        assert.equal(out.includes(GH_TOKEN), false);
        assert.equal(out.includes(GH_TOKEN.slice(4, 20)), false);
      }
    }
    const cli = runCli(["scan", path.join(dir, "src"), "--format", "sarif"]);
    assert.equal(`${cli.stdout}${cli.stderr}`.includes(GH_TOKEN), false);
  });
});

test("SARIF output satisfies GitHub code scanning location and rule contracts", () => {
  withTempDir((dir) => {
    write(dir, "my dir/a 100%#.py", "import pickle\npickle.loads(blob)\n");
    write(dir, "db.py", 'cur.execute(f"SELECT * FROM t WHERE id={uid}")\n');
    const sarif = JSON.parse(formatSarif(scanSource(dir)));
    const run = sarif.runs[0];
    const ruleIds = run.tool.driver.rules.map((r) => r.id);
    assert.equal(new Set(ruleIds).size, ruleIds.length);
    for (const rule of run.tool.driver.rules) {
      assert.match(rule.properties["security-severity"], /^\d+\.\d$/);
      assert.ok(rule.shortDescription.text);
    }
    for (const result of run.results) {
      assert.equal(run.tool.driver.rules[result.ruleIndex].id, result.ruleId);
      const loc = result.locations[0].physicalLocation;
      assert.ok(loc.region.startLine >= 1);
      assert.equal(/[\s#?\\]/.test(loc.artifactLocation.uri), false);
      assert.doesNotThrow(() => new URL(loc.artifactLocation.uri, "file:///repo/"));
    }
    const uris = run.results.map((r) => r.locations[0].physicalLocation.artifactLocation.uri);
    assert.ok(uris.includes("my%20dir/a%20100%25%23.py"));
  });
});

test("hardening plan and threat model account for every finding", () => {
  withTempDir((dir) => {
    write(
      dir,
      "db.py",
      [
        "import os, hashlib, webview",
        'cur.execute(f"SELECT * FROM t WHERE id={uid}")',
        "h = hashlib.md5(password)",
        'mode = os.getenv("APP_AUTH_MODE", "local")',
        "webview.start()",
        "proc = kernel32.GetCurrentProcess()",
        "advapi32.SetSecurityInfo(proc, 6, 0x80000004, None, None, dacl, None)",
      ].join("\n"),
    );
    const scan = scanSource(dir);
    const scanIds = [...new Set(scan.findings.map((f) => f.ruleId))].sort();
    assert.deepEqual(scanIds, ["RT-006", "RT-007", "TB-009", "TB-010", "TB-011"]);
    const plan = buildHardeningPlan(dir, { sourceReport: scan });
    const planned = new Set(plan.layers.flatMap((l) => l.findings.map((f) => f.ruleId)));
    for (const id of scanIds) {
      assert.ok(planned.has(id), `plan missing ${id}`);
    }
    const model = buildThreatModel(dir, { sourceReport: scan });
    const modeled = new Set(model.stride.flatMap((r) => r.findings.map((f) => f.ruleId)));
    for (const id of scanIds) {
      assert.ok(modeled.has(id), `threat model missing ${id}`);
    }
  });
});

test(".hardenshipignore follows gitignore-style glob semantics", () => {
  const match = createIgnoreMatcher(["*.min.js", "**/generated.py", "/rootonly.py", "docs/**/api", "build-*/"]);
  assert.equal(match("vendor/lib/x.min.js"), true);
  assert.equal(match("x.min.js"), true);
  assert.equal(match("generated.py"), true);
  assert.equal(match("a/b/generated.py"), true);
  assert.equal(match("rootonly.py"), true);
  assert.equal(match("sub/rootonly.py"), false);
  assert.equal(match("docs/api"), true);
  assert.equal(match("docs/v1/v2/api/index.md"), true);
  assert.equal(match("build-x/out.js"), true);
  assert.equal(match("src/app.js"), false);
});

test("installer replaces stale files on re-install", () => {
  withTempDir((dir) => {
    installSkills({ agents: ["claude"], scope: "project", cwd: dir });
    const stale = path.join(dir, ".claude", "skills", "hardenship-audit", "references", "removed-upstream.md");
    fs.writeFileSync(stale, "old");
    installSkills({ agents: ["claude"], scope: "project", cwd: dir });
    assert.equal(fs.existsSync(stale), false);
    assert.ok(fs.existsSync(path.join(dir, ".claude", "skills", "hardenship-audit", "SKILL.md")));
  });
});

test("Pi tools throw clean errors and commands report failures to the UI", async () => {
  const tools = new Map();
  const commands = new Map();
  hardenshipPiExtension({
    registerTool: (tool) => tools.set(tool.name, tool),
    registerCommand: (name, cmd) => commands.set(name, cmd),
  });
  for (const tool of tools.values()) {
    assert.equal(tool.parameters.type, "object");
    assert.equal(tool.parameters.additionalProperties, false);
    JSON.parse(JSON.stringify(tool.parameters));
  }
  const notes = [];
  const ctx = { cwd: os.tmpdir(), ui: { notify: (msg, level) => notes.push({ msg, level }) } };
  await assert.rejects(
    tools.get("hardenship_scan").execute("1", { path: "definitely-missing-dir-xyz" }, null, null, ctx),
    /Target directory does not exist/
  );
  await commands.get("hardenship-dist").handler("definitely-missing-dir-xyz", ctx);
  assert.equal(notes.length, 1);
  assert.equal(notes[0].level, "error");
  assert.match(notes[0].msg, /Distribution directory does not exist/);
});

test("comment lines and non-shipped trees do not produce structural false positives", () => {
  withTempDir((dir) => {
    write(dir, "main.js", "// mainWindow.webContents.openDevTools()\n * eval(x) in a JSDoc block\n");
    write(dir, "tests/test_api.py", 'requests.get("https://x", verify=False)\n');
    write(dir, "examples/demo/app.py", "app.run(debug=True)\n");
    write(dir, "tests/fixtures/leak.json", JSON.stringify({ token: GH_TOKEN }));

    const report = scanSource(dir);
    assert.deepEqual(report.findings.map((f) => `${f.ruleId}:${f.file}`), ["SEC-001:tests/fixtures/leak.json"]);
    assert.equal(report.stats.secretsOnlyFiles, 3);

    const full = scanSource(dir, { includeTests: true });
    const ids = new Set(full.findings.map((f) => f.ruleId));
    assert.ok(ids.has("TB-003") && ids.has("TB-006"));
  });
});

test("rule precision regressions observed on real open-source repositories", () => {
  withTempDir((dir) => {
    write(dir, "safe.py", [
      "data = yaml.load(stream, Loader=yaml.SafeLoader)",
      "data2 = yaml.load(stream, Loader=CSafeLoader)",
      "    def eval(self, context):",
      "clone = pickle.loads(pickle.dumps(obj))",
      "cursor.execute(\"select strftime('%s', date('now'))\")",
      "cursor.execute(\"SELECT 1\" + BARE_SELECT_SUFFIX)",
      "@override_settings(DEBUG=True)",
      "html = get_swagger_ui_html(openapi_url=\"/docs\", title=\"t\")",
      "SECRET_KEY = \"django_tests_secret_key_value\"",
      "password = \"md5$salt$0123456789abcdef0123456789abcdef\"",
      "url = \"https://example.edu/bens/home/reproducible_research/emnist\"",
      "client.get(\"/files/home/johndoe/myfile.txt\")",
      "src = convertFileSrc(\"C:\\\\Users\\\\user\\\\file.txt\")",
    ].join("\n"));
    write(dir, "web/tsconfig.json", '{ "compilerOptions": { "sourceMap": true } }');
    write(dir, "web/vite.config.ts", "export default { build: { sourcemap: false }, esbuild: { drop: ['console', 'debugger'] } };");
    write(dir, "Cargo.toml", '[workspace]\nmembers = ["crates/*"]\n\n[profile.release]\nstrip = true\nlto = true\n');
    write(dir, "crates/core/Cargo.toml", '[package]\nname = "core"\nversion = "0.1.0"\n');

    const report = scanSource(dir);
    assert.deepEqual(report.findings.map((f) => `${f.ruleId}:${f.file}:${f.line}`), []);
  });

  withTempDir((dir) => {
    write(dir, "risky.py", [
      "data = yaml.load(stream)",
      "obj = pickle.loads(blob)",
      "cursor.execute(\"SELECT * FROM t WHERE id=\" + uid)",
      "DEBUG = True",
      "home = \"/home/alice/projects/app\"",
    ].join("\n"));
    write(dir, "api.py", "from fastapi import FastAPI\napp = FastAPI(\n    docs_url=\"/docs\",\n)\n");
    write(dir, "Cargo.toml", '[package]\nname = "app"\nversion = "0.1.0"\n\n[profile.release-lto]\nstrip = true\nlto = true\n');

    const report = scanSource(dir);
    const hits = report.findings.map((f) => `${f.ruleId}:${f.file}:${f.line}`).sort();
    assert.deepEqual(hits, [
      "PKG-005:Cargo.toml:1",
      "SEC-004:risky.py:5",
      "TB-006:api.py:3",
      "TB-006:risky.py:4",
      "TB-007:risky.py:1",
      "TB-007:risky.py:2",
      "TB-009:risky.py:3",
    ]);
  });
});

test("dist audit groups directory leaks, avoids backup false positives, and requires a root manifest", () => {
  withTempDir((dir) => {
    write(dir, ".git/config", "[core]\n");
    write(dir, ".git/HEAD", "ref: refs/heads/main\n");
    write(dir, ".git/objects/ab/cdef", "x");
    write(dir, "assets/bakery.css", "body{}");
    write(dir, "assets/cake.baked.png", "png");
    write(dir, "settings.json.bak-2026", "{}");
    write(dir, "vendor/lib/checksums.txt", "deadbeef  lib.js\n");

    const report = auditDist(dir);
    const byRule = (id) => report.findings.filter((f) => f.ruleId === id);
    assert.equal(byRule("DIST-006").length, 1);
    assert.equal(byRule("DIST-006")[0].file, ".git");
    assert.deepEqual(byRule("DIST-005").map((f) => f.file), ["settings.json.bak-2026"]);
    assert.equal(byRule("DIST-008").length, 1, "a nested dependency checksum file is not a release manifest");
  });
});
