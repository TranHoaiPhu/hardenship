import fs from "node:fs";
import path from "node:path";
import {
  MAX_SOURCE_FILE_BYTES,
  SEVERITY_ORDER,
  SEVERITY_WEIGHT,
  TOOL_VERSION,
} from "../constants.js";
import {
  createIgnoreMatcher,
  decodeUtf16Variants,
  isSourceCandidate,
  loadIgnorePatterns,
  walkFiles,
} from "../utils/fs-walk.js";
import { SECRET_PATTERNS, SOURCE_RULES, isCommentLine, stripPythonDocstrings } from "./rules.js";

const NON_SHIPPED_DIR_RE = /(?:^|\/)(?:tests?|__tests__|__mocks__|spec|specs|testing|testdata|fixtures?|examples?|__examples?[^/]*|samples?|templates?|docs?|docs_src|benchmarks?|fuzz|e2e)\//i;
const NON_SHIPPED_FILE_RE = /(?:^test_[^/]*\.py|_test\.(?:py|go|rs)|\.(?:test|spec)\.[cm]?[jt]sx?|^conftest\.py)$/i;

/**
 * True for paths under test, fixture, example, benchmark, or documentation trees.
 */
export function isNonShippedPath(relPosix) {
  return NON_SHIPPED_DIR_RE.test(relPosix) || NON_SHIPPED_FILE_RE.test(path.posix.basename(relPosix));
}

const INLINE_IGNORE_RE = /hardenship-ignore(?::\s*([A-Z0-9,\-\s]+))?/i;

function isInlineIgnored(lineText, ruleId) {
  const match = INLINE_IGNORE_RE.exec(lineText);
  if (!match) {
    return false;
  }
  if (!match[1]) {
    return true;
  }
  const ids = match[1]
    .split(/[,\s]+/)
    .map((s) => s.trim().toUpperCase())
    .filter(Boolean);
  return ids.includes(ruleId.toUpperCase());
}

function isRuleApplicableToFile(rule, relPosix) {
  const base = path.basename(relPosix);
  const ext = path.extname(base).toLowerCase();
  const hasFilenameRule = Boolean(rule.filenameRegex);
  const hasExtRule = Array.isArray(rule.extensions) && rule.extensions.length > 0;

  if (hasFilenameRule && hasExtRule) {
    return rule.filenameRegex.test(base) || rule.extensions.includes(ext);
  }
  if (hasFilenameRule) {
    return rule.filenameRegex.test(base);
  }
  if (hasExtRule) {
    return rule.extensions.includes(ext);
  }
  return true;
}

/**
 * Detect technology stacks present in the repository so planners and reports stay stack-aware.
 */
export function detectStacks(rootDir, files) {
  const stacks = new Set();
  const relSet = new Set(files.map((f) => f.relPosix.toLowerCase()));
  const bases = new Set(files.map((f) => path.basename(f.relPosix).toLowerCase()));

  if (bases.has("pyproject.toml") || bases.has("requirements.txt") || bases.has("setup.py") || files.some((f) => f.relPosix.endsWith(".py"))) {
    stacks.add("python");
  }
  if (files.some((f) => f.relPosix.endsWith(".spec"))) {
    stacks.add("pyinstaller");
  }
  if (bases.has("package.json")) {
    stacks.add("node");
    try {
      const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, "package.json"), "utf8"));
      const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
      if (allDeps.electron || allDeps["electron-builder"] || allDeps["@electron-forge/cli"]) {
        stacks.add("electron");
      }
      if (allDeps["@tauri-apps/api"] || allDeps["@tauri-apps/cli"]) {
        stacks.add("tauri");
      }
      if (allDeps.vite) {
        stacks.add("vite");
      }
      if (allDeps.react || allDeps.next || allDeps.vue || allDeps.svelte) {
        stacks.add("frontend");
      }
      if (allDeps.express || allDeps.fastify || allDeps.koa || allDeps.hono) {
        stacks.add("node-api");
      }
    } catch {
      // Ignore malformed package.json during heuristic detection.
    }
  }
  if (bases.has("cargo.toml")) {
    stacks.add("rust");
  }
  if (bases.has("go.mod")) {
    stacks.add("go");
  }
  if (files.some((f) => f.relPosix.endsWith(".csproj") || f.relPosix.endsWith(".sln"))) {
    stacks.add("dotnet");
  }
  if (bases.has("cmakelists.txt")) {
    stacks.add("cpp");
  }
  if (bases.has("dockerfile") || files.some((f) => f.relPosix.endsWith(".dockerfile"))) {
    stacks.add("docker");
  }
  if ([...relSet].some((p) => p.includes("vite.config."))) {
    stacks.add("vite");
  }
  if ([...relSet].some((p) => p.includes("tauri.conf.json"))) {
    stacks.add("tauri");
  }

  // Scan top-level Python files for FastAPI/Nuitka/WebView indicators.
  for (const file of files) {
    if (!file.relPosix.endsWith(".py")) {
      continue;
    }
    if (stacks.has("fastapi") && stacks.has("nuitka") && stacks.has("webview")) {
      break;
    }
    try {
      const stat = fs.statSync(file.absPath);
      if (stat.size > 256 * 1024) {
        continue;
      }
      const text = fs.readFileSync(file.absPath, "utf8");
      if (!stacks.has("fastapi") && /\bfrom\s+fastapi\b|\bimport\s+fastapi\b/.test(text)) {
        stacks.add("fastapi");
      }
      if (!stacks.has("nuitka") && /\bnuitka\b/i.test(text)) {
        stacks.add("nuitka");
      }
      if (!stacks.has("webview") && /\bimport\s+webview\b|\bpywebview\b/i.test(text)) {
        stacks.add("webview");
      }
    } catch {
      continue;
    }
  }

  return [...stacks].sort();
}

export function computeHardeningScore(findings) {
  let penalty = 0;
  for (const item of findings) {
    penalty += SEVERITY_WEIGHT[item.severity] ?? 0;
  }
  return Math.max(0, 100 - Math.min(100, penalty));
}

export function summarizeBySeverity(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    if (counts[f.severity] !== undefined) {
      counts[f.severity] += 1;
    }
  }
  return counts;
}

export function exceedsThreshold(findings, failOn) {
  if (!failOn || failOn === "none") {
    return false;
  }
  const minRank = SEVERITY_ORDER[failOn.toLowerCase()];
  if (minRank === undefined) {
    return false;
  }
  return findings.some((f) => (SEVERITY_ORDER[f.severity] ?? 0) >= minRank);
}

/**
 * Scan a source repository for defensive security weaknesses, secret leaks, and build hardening gaps.
 */
export function scanSource(targetDir, options = {}) {
  const startedAt = Date.now();
  const rootDir = path.resolve(targetDir);
  if (!fs.existsSync(rootDir) || !fs.statSync(rootDir).isDirectory()) {
    throw new Error(`Target directory does not exist: ${rootDir}`);
  }

  const ignorePatterns = [
    ...loadIgnorePatterns(rootDir),
    ...(options.ignore || []),
  ];
  const ignoreMatcher = createIgnoreMatcher(ignorePatterns);
  const allFiles = walkFiles(rootDir, {
    ignoreMatcher,
    extraSkipDirs: options.excludeDirs || [],
  });
  const stacks = detectStacks(rootDir, allFiles);

  const textCache = new Map();
  const ruleContext = {
    rootDir,
    fileList: allFiles.map((f) => f.relPosix),
    readText(relPosix) {
      if (!textCache.has(relPosix)) {
        let text = null;
        try {
          const abs = path.join(rootDir, ...relPosix.split("/"));
          if (fs.statSync(abs).size <= MAX_SOURCE_FILE_BYTES) {
            text = fs.readFileSync(abs, "utf8");
          }
        } catch {
          text = null;
        }
        textCache.set(relPosix, text);
      }
      return textCache.get(relPosix);
    },
  };

  const findings = [];
  let scannedFiles = 0;
  let skippedLargeFiles = 0;
  let secretsOnlyFiles = 0;

  for (const file of allFiles) {
    if (!isSourceCandidate(file.absPath)) {
      continue;
    }
    let stat;
    try {
      stat = fs.statSync(file.absPath);
    } catch {
      continue;
    }
    if (stat.size > MAX_SOURCE_FILE_BYTES) {
      skippedLargeFiles += 1;
      continue;
    }

    let rawBuffer;
    try {
      rawBuffer = fs.readFileSync(file.absPath);
    } catch {
      continue;
    }
    scannedFiles += 1;
    // Test, fixture, example, and docs trees are not shipped: scan them for leaked secrets only.
    const secretsOnly = !options.includeTests && isNonShippedPath(file.relPosix);
    if (secretsOnly) {
      secretsOnlyFiles += 1;
    }

    // A UTF-16-LE BOM marks the decoded wide text as the primary source for every rule.
    const hasUtf16Bom = rawBuffer.length >= 2 && rawBuffer[0] === 0xff && rawBuffer[1] === 0xfe;
    const encodings = hasUtf16Bom
      ? [{ label: "utf-16-le", text: rawBuffer.subarray(2, 2 + ((rawBuffer.length - 2) & ~1)).toString("utf16le") }]
      : [{ label: "utf-8", text: rawBuffer.toString("utf8").replace(/^\uFEFF/, "") }];
    if (!hasUtf16Bom && rawBuffer.includes(0)) {
      for (const text of decodeUtf16Variants(rawBuffer)) {
        encodings.push({ label: "utf-16-le", text });
      }
    }

    for (const enc of encodings) {
      const lines = enc.text.split(/\r\n|\r|\n/);
      for (const secretPattern of SECRET_PATTERNS) {
        for (let idx = 0; idx < lines.length; idx += 1) {
          const lineText = lines[idx];
          if (isInlineIgnored(lineText, secretPattern.id)) {
            continue;
          }
          secretPattern.regex.lastIndex = 0;
          let match;
          while ((match = secretPattern.regex.exec(lineText)) !== null) {
            if (secretPattern.validateMatch && !secretPattern.validateMatch(match)) {
              continue;
            }
            findings.push({
              ruleId: secretPattern.id,
              title: secretPattern.name,
              category: "secrets",
              severity: secretPattern.severity,
              cwe: secretPattern.cwe,
              owasp: secretPattern.owasp,
              file: file.relPosix,
              line: idx + 1,
              detail: `${secretPattern.name} detected (${enc.label}, value redacted).`,
              remediation: secretPattern.remediation,
            });
            break;
          }
        }
      }
    }

    const utf8Text = encodings[0].text;
    const utf8Lines = utf8Text.split(/\r\n|\r|\n/);
    const isPyFile = file.relPosix.toLowerCase().endsWith(".py") || file.relPosix.toLowerCase().endsWith(".spec");
    const structuralText = isPyFile ? stripPythonDocstrings(utf8Text) : utf8Text;
    const structuralLines = isPyFile ? structuralText.split("\n") : utf8Lines;

    for (const rule of SOURCE_RULES) {
      if (secretsOnly && rule.category !== "secrets") {
        continue;
      }
      if (!isRuleApplicableToFile(rule, file.relPosix)) {
        continue;
      }
      if (rule.applies && !rule.applies(file.relPosix, structuralText, ruleContext)) {
        continue;
      }

      if (rule.mode === "file") {
        if (INLINE_IGNORE_RE.test(utf8Lines[0] || "") && isInlineIgnored(utf8Lines[0], rule.id)) {
          continue;
        }
        const hits = rule.check(structuralText, file.relPosix, ruleContext);
        for (const hit of hits) {
          const hitLineText = utf8Lines[(hit.line || 1) - 1] || "";
          if (isInlineIgnored(hitLineText, rule.id)) {
            continue;
          }
          findings.push({
            ruleId: rule.id,
            title: rule.title,
            category: rule.category,
            severity: rule.severity,
            cwe: rule.cwe,
            owasp: rule.owasp,
            file: file.relPosix,
            line: hit.line || 1,
            detail: hit.detail,
            remediation: rule.remediation,
          });
        }
      } else if (rule.mode === "line") {
        for (let idx = 0; idx < structuralLines.length; idx += 1) {
          const lineText = structuralLines[idx];
          if (isCommentLine(lineText) || isInlineIgnored(utf8Lines[idx] || "", rule.id)) {
            continue;
          }
          rule.regex.lastIndex = 0;
          if (rule.regex.test(lineText)) {
            findings.push({
              ruleId: rule.id,
              title: rule.title,
              category: rule.category,
              severity: rule.severity,
              cwe: rule.cwe,
              owasp: rule.owasp,
              file: file.relPosix,
              line: idx + 1,
              detail: rule.detail,
              remediation: rule.remediation,
            });
          }
        }
      }
    }
  }

  findings.sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0);
    if (sevDiff !== 0) {
      return sevDiff;
    }
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) {
      return fileDiff;
    }
    return a.line - b.line;
  });

  return {
    mode: "source-scan",
    tool: "hardenship",
    version: TOOL_VERSION,
    target: rootDir,
    stacks,
    stats: {
      totalFilesDiscovered: allFiles.length,
      scannedFiles,
      skippedLargeFiles,
      secretsOnlyFiles,
      durationMs: Date.now() - startedAt,
    },
    score: computeHardeningScore(findings),
    summary: summarizeBySeverity(findings),
    findings,
  };
}
