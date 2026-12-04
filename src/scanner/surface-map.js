import fs from "node:fs";
import path from "node:path";
import { MAX_SOURCE_FILE_BYTES, TOOL_VERSION } from "../constants.js";
import {
  createIgnoreMatcher,
  isSourceCandidate,
  loadIgnorePatterns,
  walkFiles,
} from "../utils/fs-walk.js";
import { detectStacks } from "./source-scan.js";

const ZONE_PATTERNS = [
  {
    zone: "auth-and-crypto",
    label: "Authentication, Authorization & Cryptography",
    pathRe: /(?:^|[/_.-])(?:auth|authz|cred|credentials|login|session|token|jwt|oauth|ldap|rbac|policy|seal|sealed|storeseal|manifestsign|signing|crypto|keystore|secret|license|protect|selfprotect|security)(?:[/_.-]|$)/i,
    contentRe: /\b(?:PBKDF2|Ed25519|Fernet|AESGCM|jwt\.|bcrypt|argon2|CryptProtectData|compare_digest|timingSafeEqual|verify_password)\b/,
  },
  {
    zone: "api-and-ipc",
    label: "API Endpoints, Local Servers & IPC Bridges",
    pathRe: /(?:^|[/_.-])(?:routes?|router|api|server|endpoints?|controller|ipc|bridge|webview|window|preload)(?:[/_.-]|$)/i,
    contentRe: /(?:@(?:app|router)\.(?:get|post|put|delete|patch|api_route)|app\.(?:get|post|put|delete|use)\(|ipcMain\.handle|contextBridge\.exposeInMainWorld|tauri::command|http\.HandleFunc)/,
  },
  {
    zone: "packaging-and-build",
    label: "Build, Compilation, Packaging & Installers",
    pathRe: /(?:^|[/_.-])(?:build|packaging|package|setup|installer|release|signing|obfuscate|compiled|bundlecheck|secretscan|vite\.config|webpack\.config|electron-builder|tauri\.conf|cargo\.toml|pyproject\.toml|dockerfile)(?:[/_.-]|$)|\.(?:nsi|spec)$/i,
    contentRe: /(?:PyInstaller|nuitka|electron-builder|makensis|signtool|codesign|sourcemap|profile\.release)/i,
  },
  {
    zone: "ci-and-supply-chain",
    label: "CI/CD Pipelines & Dependency Manifests",
    pathRe: /(?:\.github\/workflows\/|\.gitlab-ci|jenkinsfile|package\.json$|package-lock\.json$|pnpm-lock\.yaml$|requirements.*\.txt$|poetry\.lock$|cargo\.lock$|go\.sum$)/i,
    contentRe: null,
  },
  {
    zone: "client-ui",
    label: "Frontend & Client UI Surface",
    pathRe: /(?:^|\/)(?:web|frontend|client|ui|renderer|pages|components)\//i,
    contentRe: null,
  },
];

const ROUTE_EXTRACTORS = [
  {
    stack: "python-fastapi-flask",
    extensions: new Set([".py", ".pyw"]),
    regex: /@(?:app|router|bp)\.(get|post|put|delete|patch|api_route)\(\s*["']([^"']+)["']/gi,
  },
  {
    stack: "node-express-hono",
    extensions: new Set([".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"]),
    regex: /\b(?:app|router|fastify)\.(get|post|put|delete|patch)\(\s*["']([^"']+)["']/gi,
  },
  {
    stack: "electron-ipc",
    extensions: new Set([".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"]),
    regex: /\bipcMain\.(handle|on)\(\s*["']([^"']+)["']/gi,
  },
  {
    stack: "go-http",
    extensions: new Set([".go"]),
    regex: /\b(?:HandleFunc|GET|POST|PUT|DELETE)\(\s*["']([^"']+)["']/g,
  },
];

const LOCKFILES = new Set([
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
]);

/**
 * Map a repository's security architecture: trust-boundary zones, API/IPC entry points,
 * crypto/auth modules, build pipelines, and structural invariants for deep agent reasoning.
 */
export function mapSecuritySurface(targetDir, options = {}) {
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

  const zones = {};
  for (const z of ZONE_PATTERNS) {
    zones[z.zone] = { label: z.label, files: [] };
  }

  const entryPoints = [];
  const lockfilesFound = [];
  const manifestFiles = [];
  let hasCiWorkflow = false;
  let hasSecurityGateInCi = false;
  let hasCodeSigning = false;
  let hasManifestSigning = false;

  for (const file of allFiles) {
    const base = path.basename(file.relPosix).toLowerCase();
    if (LOCKFILES.has(base)) {
      lockfilesFound.push(file.relPosix);
    }
    if (["package.json", "pyproject.toml", "requirements.txt", "cargo.toml", "go.mod"].includes(base)) {
      manifestFiles.push(file.relPosix);
    }
    if (file.relPosix.startsWith(".github/workflows/") || base === ".gitlab-ci.yml") {
      hasCiWorkflow = true;
    }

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
      continue;
    }

    let content = "";
    try {
      content = fs.readFileSync(file.absPath, "utf8");
    } catch {
      continue;
    }

    if (file.relPosix.startsWith(".github/workflows/") || base === ".gitlab-ci.yml") {
      if (/(?:hardenship|codeql|semgrep|gitleaks|trivy|bandit|sarif)/i.test(content)) {
        hasSecurityGateInCi = true;
      }
    }
    if (/(?:signtool|codesign|cosign|notarytool)/i.test(content)) {
      hasCodeSigning = true;
    }
    if (/(?:Ed25519|verify_manifest_signature|files\.sha256\.sig|SHA256SUMS)/i.test(content)) {
      hasManifestSigning = true;
    }

    for (const z of ZONE_PATTERNS) {
      const pathHit = z.pathRe.test(file.relPosix);
      const contentHit = z.contentRe ? z.contentRe.test(content) : false;
      if (pathHit || contentHit) {
        zones[z.zone].files.push(file.relPosix);
      }
    }

    // Extract concrete HTTP/IPC entry points matching this file's language.
    const fileExt = path.extname(file.relPosix).toLowerCase();
    const activeExtractors = ROUTE_EXTRACTORS.filter((ext) => ext.extensions.has(fileExt));
    if (activeExtractors.length > 0) {
      const lines = content.split(/\r\n|\r|\n/);
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        for (const ext of activeExtractors) {
          ext.regex.lastIndex = 0;
          let match;
          while ((match = ext.regex.exec(line)) !== null) {
            const method = match.length >= 3 ? match[1].toUpperCase() : "ROUTE";
            const routePath = match.length >= 3 ? match[2] : match[1];
            entryPoints.push({
              kind: ext.stack,
              method,
              path: routePath,
              file: file.relPosix,
              line: i + 1,
            });
          }
        }
      }
    }
  }

  // Deduplicate and bound zone lists cleanly.
  const zoneSummary = {};
  for (const [key, data] of Object.entries(zones)) {
    const unique = [...new Set(data.files)].sort();
    zoneSummary[key] = {
      label: data.label,
      count: unique.length,
      files: unique.slice(0, 40),
    };
  }

  // Surface architectural hypotheses the agent must verify through logical code reading.
  const architecturalQuestions = [];
  if (zoneSummary["auth-and-crypto"].count > 0) {
    architecturalQuestions.push(
      "Verify whether every secret, hash, and role decision in auth-and-crypto executes inside an authoritative server boundary or on an untrusted client host."
    );
  }
  if (entryPoints.length > 0) {
    architecturalQuestions.push(
      `Trace authentication, authorization, and input validation across all ${entryPoints.length} discovered HTTP/IPC entry point(s), including default/fallback routes.`
    );
  }
  if (stacks.includes("pyinstaller") || stacks.includes("electron") || stacks.includes("tauri") || stacks.includes("webview")) {
    architecturalQuestions.push(
      "Audit the full source-to-artifact build pipeline: confirm what ships as native code vs readable scripts/assets, how local IPC tokens cross the WebView/renderer boundary, and how offline tampering is detected."
    );
  }
  if (manifestFiles.length > 0 && lockfilesFound.length === 0) {
    architecturalQuestions.push(
      "Dependency manifest(s) detected without a committed lockfile; verify reproducible dependency pinning in CI."
    );
  }
  if (hasCiWorkflow && !hasSecurityGateInCi) {
    architecturalQuestions.push(
      "CI workflow exists without an automated security or release-artifact gate; wire SARIF and dist checks into CI."
    );
  }

  return {
    mode: "surface-map",
    tool: "hardenship",
    version: TOOL_VERSION,
    target: rootDir,
    stacks,
    posture: {
      hasCiWorkflow,
      hasSecurityGateInCi,
      hasCodeSigning,
      hasManifestSigning,
      lockfiles: lockfilesFound,
      manifests: manifestFiles,
    },
    zones: zoneSummary,
    entryPoints: {
      total: entryPoints.length,
      items: entryPoints.slice(0, 80),
    },
    architecturalQuestions,
    stats: {
      totalFilesDiscovered: allFiles.length,
      durationMs: Date.now() - startedAt,
    },
  };
}
