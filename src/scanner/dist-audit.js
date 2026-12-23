import fs from "node:fs";
import path from "node:path";
import { SEVERITY_ORDER, TOOL_VERSION } from "../constants.js";
import {
  createIgnoreMatcher,
  loadIgnorePatterns,
  scanFileChunksDualEncoding,
  walkFiles,
} from "../utils/fs-walk.js";
import {
  findBuildUserPathsInBinary,
  inspectPeBinary,
  inspectPyInstallerArchive,
} from "../utils/pe-inspect.js";
import { SECRET_PATTERNS } from "./rules.js";
import { computeHardeningScore, summarizeBySeverity } from "./source-scan.js";

const ARTIFACT_CHECKS = [
  {
    id: "DIST-001",
    title: "JavaScript/CSS sourcemap shipped in release output",
    severity: "high",
    cwe: "CWE-540",
    owasp: "A05:2021",
    test: (rel) => /\.(?:js|mjs|cjs|css)\.map$/i.test(rel),
    remediation: "Disable sourcemaps in production bundler configs or move .map files to an internal symbol server excluded from dist/.",
  },
  {
    id: "DIST-002",
    title: "Debug symbol file shipped in release output",
    severity: "high",
    cwe: "CWE-489",
    owasp: "A05:2021",
    test: (rel) => /\.(?:pdb|dwp|dwarf|dbg)$/i.test(rel) || /\.dsym\//i.test(rel),
    groupBy: (rel) => {
      const idx = rel.search(/\.dsym\//i);
      return idx >= 0 ? rel.slice(0, idx + 5) : rel;
    },
    remediation: "Strip debug symbols during release builds and archive .pdb/.dSYM files outside the distributed package.",
  },
  {
    id: "DIST-003",
    title: "Environment or secret configuration file shipped in release output",
    severity: "critical",
    cwe: "CWE-200",
    owasp: "A02:2021",
    test: (rel) => {
      const base = path.basename(rel).toLowerCase();
      return (base === ".env" || (base.startsWith(".env.") && !/\.(?:example|sample|template|dist)$/.test(base)))
        || PRIVATE_KEY_FILENAMES.has(base)
        || /\.(?:key|p12|pfx|jks|keystore|ppk)$/i.test(base);
    },
    remediation: "Never bundle .env files or private keystores inside release artifacts; configure runtime secrets via host secret stores.",
  },
  {
    id: "DIST-004",
    title: "Raw source code file shipped in release output",
    severity: "medium",
    cwe: "CWE-540",
    owasp: "A05:2021",
    test: (rel) => /\.(?:ts|tsx|cs|go|rs|java|kt|cpp|cc|c)$/i.test(rel) && !rel.endsWith(".d.ts"),
    remediation: "Compile auxiliary source files into binaries/assemblies during CI and exclude raw source extensions from release staging.",
  },
  {
    id: "DIST-005",
    title: "Backup, temporary, or live log artifact leaked into release output",
    severity: "medium",
    cwe: "CWE-530",
    owasp: "A05:2021",
    test: (rel) => {
      const base = path.basename(rel).toLowerCase();
      return /\.bak(?:$|[\d._-])/i.test(base) || base.endsWith("~") || /\.(?:orig|tmp|swp|log|sqlite|sqlite3|db)$/i.test(base);
    },
    remediation: "Build release artifacts from a clean git checkout in an isolated staging directory; never package live install or data folders.",
  },
  {
    id: "DIST-006",
    title: "Version-control metadata directory shipped in release output",
    severity: "high",
    cwe: "CWE-527",
    owasp: "A05:2021",
    test: (rel) => /(?:^|\/)\.git\//i.test(rel),
    groupBy: (rel) => {
      const m = /(?:^|\/)\.git\//i.exec(rel);
      return rel.slice(0, m.index + m[0].length - 1);
    },
    remediation: "Exclude .git/ from distribution archives so full repository history and metadata are never shipped.",
  },
  {
    id: "DIST-007",
    title: "Product Python bytecode or source files shipped uncompiled",
    severity: "high",
    cwe: "CWE-656",
    owasp: "A05:2021",
    test: (rel, options) => {
      const productPackages = options.productPackages || [];
      if (productPackages.length === 0) {
        return false;
      }
      if (!/\.(?:py|pyc|pyo)$/i.test(rel)) {
        return false;
      }
      const lower = rel.toLowerCase();
      return productPackages.some((pkg) => {
        const p = pkg.toLowerCase();
        return lower.startsWith(`${p}/`) || lower.includes(`/${p}/`) || lower.endsWith(`/${p}.py`) || lower.endsWith(`/${p}.pyc`);
      });
    },
    remediation: "Compile product packages with Nuitka or Cython before staging and assert zero product .py/.pyc files remain in dist/.",
  },
  {
    id: "DIST-011",
    title: "Python type stub (.pyi) shipped in release output",
    severity: "high",
    cwe: "CWE-540",
    owasp: "A05:2021",
    test: (rel, options) => {
      if (!/\.pyi$/i.test(rel)) {
        return false;
      }
      const productPackages = options.productPackages || [];
      if (productPackages.length === 0) {
        return !rel.includes("/");
      }
      const base = path.basename(rel).toLowerCase();
      const lower = rel.toLowerCase();
      return productPackages.some((pkg) => {
        const p = pkg.toLowerCase();
        return base === `${p}.pyi` || base.startsWith(`${p}.`) || lower.startsWith(`${p}/`) || lower.includes(`/${p}/`);
      });
    },
    remediation: "Compile Nuitka extensions with `--no-pyi-file` and exclude all `.pyi` stubs from release staging so module constants and signatures do not ship.",
  },
  {
    id: "DIST-015",
    title: "Build protection blueprint metadata shipped in release output",
    severity: "low",
    cwe: "CWE-200",
    owasp: "A05:2021",
    test: (rel) => {
      const base = path.basename(rel).toLowerCase();
      return base === "protection.json" || base === "hardening-report.json";
    },
    remediation: "Keep build protection checklists in CI/release metadata outside the shipped application directory so reverse engineers are not handed an inventory of compiled extensions and checks.",
  },
];

function isAuditedPeBinary(relPosix, options) {
  const base = path.basename(relPosix).toLowerCase();
  const ext = path.extname(base);
  const atRoot = !relPosix.includes("/");
  if (ext === ".exe" && atRoot) {
    return true;
  }
  if (ext === ".pyd") {
    const productPackages = options.productPackages || [];
    if (productPackages.length === 0) {
      return true;
    }
    return productPackages.some((pkg) => {
      const p = pkg.toLowerCase();
      return base === `${p}.pyd` || base.startsWith(`${p}.`);
    });
  }
  return false;
}

const PRIVATE_KEY_FILENAMES = new Set(["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]);

const TEXT_SCAN_EXTENSIONS = new Set([
  ".js",
  ".mjs",
  ".cjs",
  ".jsx",
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".vue",
  ".svelte",
  ".map",
  ".json",
  ".jsonc",
  ".html",
  ".htm",
  ".css",
  ".xml",
  ".yml",
  ".yaml",
  ".toml",
  ".ini",
  ".cfg",
  ".conf",
  ".txt",
  ".md",
  ".env",
  ".py",
  ".cs",
  ".sh",
  ".ps1",
  ".bat",
  ".cmd",
  ".config",
  ".properties",
  ".pem",
  ".asar",
]);

const TEXT_SCAN_FILENAMES = new Set([
  ".npmrc",
  ".pypirc",
  ".netrc",
  ".git-credentials",
  ".dockercfg",
  ...PRIVATE_KEY_FILENAMES,
]);

const MANIFEST_NAMES = new Set([
  "files.sha256",
  "sha256sums",
  "sha256sums.txt",
  "checksums.txt",
  "manifest.sha256",
]);

const SIGNATURE_EXTENSIONS = new Set([".sig", ".asc", ".minisig", ".p7s"]);

/**
 * Audit a release/dist directory for packaging exposure, leaked secrets, and missing integrity artifacts.
 * Purely defensive surface inspection: does not disassemble or decompile binaries.
 */
export function auditDist(distDir, options = {}) {
  const startedAt = Date.now();
  const rootDir = path.resolve(distDir);
  if (!fs.existsSync(rootDir) || !fs.statSync(rootDir).isDirectory()) {
    throw new Error(`Distribution directory does not exist: ${rootDir}`);
  }

  const ignorePatterns = [
    ...loadIgnorePatterns(rootDir),
    ...(options.ignore || []),
  ];
  const ignoreMatcher = createIgnoreMatcher(ignorePatterns);

  // Do NOT skip dist/build/out/.git inside the target dist folder; inspect everything packaged.
  const files = walkFiles(rootDir, {
    skipDirs: new Set(),
    ignoreMatcher,
    includeHiddenDirs: true,
  });

  const findings = [];
  const extensionCounts = {};
  const reportedGroups = new Set();
  let hasIntegrityManifest = false;
  let hasDetachedSignature = false;
  let textFilesScanned = 0;
  let skippedOversized = 0;
  let peBinariesInspected = 0;

  for (const file of files) {
    const base = path.basename(file.relPosix).toLowerCase();
    const ext = path.extname(base) || "(none)";
    const atRoot = !file.relPosix.includes("/");
    extensionCounts[ext] = (extensionCounts[ext] || 0) + 1;

    if (atRoot && MANIFEST_NAMES.has(base)) {
      hasIntegrityManifest = true;
    }
    if (atRoot && SIGNATURE_EXTENSIONS.has(ext)) {
      hasDetachedSignature = true;
    }

    // Directory-level leaks (.git/, .dSYM/) emit once per directory.
    for (const check of ARTIFACT_CHECKS) {
      if (check.test(file.relPosix, options)) {
        const location = check.groupBy ? check.groupBy(file.relPosix) : file.relPosix;
        const groupKey = `${check.id}:${location}`;
        if (reportedGroups.has(groupKey)) {
          continue;
        }
        reportedGroups.add(groupKey);
        findings.push({
          ruleId: check.id,
          title: check.title,
          category: "packaging",
          severity: check.severity,
          cwe: check.cwe,
          owasp: check.owasp,
          file: location,
          line: 1,
          detail: `Packaged artifact matched ${check.id}: ${location}`,
          remediation: check.remediation,
        });
      }
    }

    if (TEXT_SCAN_EXTENSIONS.has(ext) || TEXT_SCAN_FILENAMES.has(base) || base.startsWith(".env")) {
      const seenForFile = new Set();
      const result = scanFileChunksDualEncoding(file.absPath, (text, encoding, byteOffset) => {
        for (const pattern of SECRET_PATTERNS) {
          const dedupeKey = `${pattern.id}:${pattern.name}:${encoding}`;
          if (seenForFile.has(dedupeKey)) {
            continue;
          }
          pattern.regex.lastIndex = 0;
          let match;
          while ((match = pattern.regex.exec(text)) !== null) {
            if (pattern.validateMatch && !pattern.validateMatch(match)) {
              continue;
            }
            seenForFile.add(dedupeKey);
            findings.push({
              ruleId: pattern.id,
              title: `${pattern.name} in packaged artifact`,
              category: "secrets",
              severity: pattern.severity,
              cwe: pattern.cwe,
              owasp: pattern.owasp,
              file: file.relPosix,
              line: 1,
              detail: `${pattern.name} found in release file (${encoding}, chunk at byte ${byteOffset}, value redacted).`,
              remediation: pattern.remediation,
            });
            break;
          }
        }
        return false;
      });
      if (result.scanned) {
        textFilesScanned += 1;
      } else if (result.reason === "exceeds_limit") {
        skippedOversized += 1;
      }
    }

    if (isAuditedPeBinary(file.relPosix, options)) {
      const pe = inspectPeBinary(file.absPath);
      if (pe) {
        peBinariesInspected += 1;
        const missingMitigations = [];
        if (!pe.aslr) missingMitigations.push("ASLR/DYNAMIC_BASE");
        if (!pe.dep) missingMitigations.push("DEP/NX_COMPAT");
        if (pe.is64 && !pe.highEntropyVa) missingMitigations.push("HIGH_ENTROPY_VA");
        if (!pe.cfg) missingMitigations.push("CFG/GUARD_CF");
        if (missingMitigations.length > 0) {
          const criticalMissing = !pe.aslr || !pe.dep;
          findings.push({
            ruleId: "DIST-010",
            title: "PE binary missing native exploit/RE hardening mitigations",
            category: "packaging",
            severity: criticalMissing ? "high" : "medium",
            cwe: "CWE-693",
            owasp: "A05:2021",
            file: file.relPosix,
            line: 1,
            detail: `PE binary is missing DllCharacteristics mitigation(s): ${missingMitigations.join(", ")}.`,
            remediation: "Compile and link Windows binaries with ASLR (/DYNAMICBASE /HIGHENTROPYVA), DEP (/NXCOMPAT), Control Flow Guard (/guard:cf), and strip debug records (/DEBUG:NONE).",
          });
        }
        if (pe.pdbPaths.length > 0) {
          findings.push({
            ruleId: "DIST-010",
            title: "PE binary leaks CodeView PDB debug path",
            category: "packaging",
            severity: "medium",
            cwe: "CWE-489",
            owasp: "A05:2021",
            file: file.relPosix,
            line: 1,
            detail: `PE CodeView RSDS debug record embeds local PDB path(s) (${pe.pdbPaths.length} entry).`,
            remediation: "Link release binaries with `/DEBUG:NONE` (or `/PDBALTPATH:%_PDB%`) so developer workstation paths are not embedded in PE headers.",
          });
        }
        const leakedPaths = findBuildUserPathsInBinary(file.absPath);
        if (leakedPaths.length > 0) {
          findings.push({
            ruleId: "DIST-012",
            title: "Packaged native binary embeds build-machine user profile paths",
            category: "packaging",
            severity: "low",
            cwe: "CWE-538",
            owasp: "A05:2021",
            file: file.relPosix,
            line: 1,
            detail: `Found ${leakedPaths.length} machine-specific user path string(s) inside native binary.`,
            remediation: "Build from a neutral path or strip debug/source path strings with compiler path-remapping flags (`/d1trimfile`, `-fmacro-prefix-map`, `--lto=yes`).",
          });
        }
        if (atRoot && ext === ".exe" && !pe.hasAuthenticode) {
          findings.push({
            ruleId: "DIST-014",
            title: "Packaged Windows executable lacks OS Authenticode signature",
            category: "integrity",
            severity: "low",
            cwe: "CWE-345",
            owasp: "A08:2021",
            file: file.relPosix,
            line: 1,
            detail: "PE IMAGE_DIRECTORY_ENTRY_SECURITY is empty; Windows OS trust cannot detect offline binary patching.",
            remediation: "Sign shipped executables and installers with an enterprise PKI or EV Authenticode certificate plus RFC 3161 timestamp (`signtool sign /fd SHA256 /tr ...`).",
          });
        }
      }

      if (atRoot && ext === ".exe") {
        const pyi = inspectPyInstallerArchive(file.absPath);
        if (pyi && pyi.hasArchive) {
          const productPackages = (options.productPackages || []).map((p) => p.toLowerCase());
          const productHits = productPackages.length > 0
            ? pyi.entryNames.filter((name) => {
              const lower = name.toLowerCase();
              return productPackages.some((pkg) => lower === pkg || lower.startsWith(`${pkg}.`) || lower.startsWith(`${pkg}/`));
            })
            : [];
          const oversizedScripts = pyi.scripts.filter(
            (s) => !/^pyi(?:boot|mod|rth)/i.test(s.name) && s.uncompressedBytes > 4096,
          );
          if (productHits.length > 0) {
            findings.push({
              ruleId: "DIST-013",
              title: "PyInstaller CArchive embeds extractable product bytecode",
              category: "packaging",
              severity: "high",
              cwe: "CWE-656",
              owasp: "A05:2021",
              file: file.relPosix,
              line: 1,
              detail: `PyInstaller CArchive (${pyi.entryCount} entries) contains declared product module(s): ${productHits.slice(0, 4).join(", ")}.`,
              remediation: "Compile product packages to native machine code (Nuitka --standalone or --mode=package) and verify zero product modules remain inside the PyInstaller CArchive or PYZ.",
            });
          } else if (oversizedScripts.length > 0) {
            const names = oversizedScripts.map((s) => `${s.name} (${s.uncompressedBytes} B)`).join(", ");
            findings.push({
              ruleId: "DIST-013",
              title: "PyInstaller CArchive ships large extractable entry script bytecode",
              category: "packaging",
              severity: "medium",
              cwe: "CWE-656",
              owasp: "A05:2021",
              file: file.relPosix,
              line: 1,
              detail: `PyInstaller CArchive carries extractable entry script(s) >4 KiB: ${names}.`,
              remediation: "Move startup security/bootstrap logic into the compiled native extension, keep the PyInstaller entry stub minimal, and build the spec with `optimize=2` (or migrate to pure Nuitka --standalone).",
            });
          }
        }
      }
    }
  }

  if (files.length > 0 && !options.skipIntegrityCheck) {
    if (!hasIntegrityManifest) {
      findings.push({
        ruleId: "DIST-008",
        title: "Missing SHA-256 release integrity manifest",
        category: "integrity",
        severity: "medium",
        cwe: "CWE-354",
        owasp: "A08:2021",
        file: ".",
        line: 1,
        detail: "No SHA-256 checksum manifest (e.g., files.sha256 or SHA256SUMS) found at distribution root.",
        remediation: "Generate a deterministic SHA-256 manifest covering every shipped file during CI packaging.",
      });
    }
    if (hasIntegrityManifest && !hasDetachedSignature) {
      findings.push({
        ruleId: "DIST-009",
        title: "Integrity manifest lacks cryptographic signature",
        category: "integrity",
        severity: "medium",
        cwe: "CWE-345",
        owasp: "A08:2021",
        file: ".",
        line: 1,
        detail: "Found checksum manifest without a detached signature (.sig/.asc/.minisig); an attacker who modifies the host can rewrite unsigned hashes.",
        remediation: "Sign the checksum manifest with an offline/HSM-backed Ed25519 or Sigstore key and pin the public key inside the verifier.",
      });
    }
  }

  findings.sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0);
    if (sevDiff !== 0) {
      return sevDiff;
    }
    return a.file.localeCompare(b.file);
  });

  return {
    mode: "dist-audit",
    tool: "hardenship",
    version: TOOL_VERSION,
    target: rootDir,
    stats: {
      totalFiles: files.length,
      textFilesScanned,
      peBinariesInspected,
      skippedOversized,
      hasIntegrityManifest,
      hasDetachedSignature,
      extensionCounts,
      durationMs: Date.now() - startedAt,
    },
    score: computeHardeningScore(findings),
    summary: summarizeBySeverity(findings),
    findings,
  };
}
