import { shannonEntropy } from "../utils/fs-walk.js";

// Pattern fragments are joined dynamically so rule definitions do not match themselves.
const P = (...parts) => parts.join("");

const PLACEHOLDER_RE = /(?:example|sample|placeholder|changeme|your[_-]|dummy|fake|test[_-]?key|tests?[_-]|insecure|not[_-]?secret|redacted|xxxx|000000|123456|abcdef)/i;
const WORD_LIST_RE = /^[a-z]+(?:[_.-][a-z]+)+$/i;
const PASSWORD_HASH_RE = /^(?:(?:md5|sha1|sha256|sha512|pbkdf2_sha1|pbkdf2_sha256|argon2\w*|bcrypt\w*|scrypt)\$|\$(?:2[abxy]?|argon2\w*|scrypt|[156])\$)/i;

function isLikelySecretValue(value) {
  if (!value || value.length < 16) {
    return false;
  }
  if (PLACEHOLDER_RE.test(value) || WORD_LIST_RE.test(value) || PASSWORD_HASH_RE.test(value)) {
    return false;
  }
  if (!/[0-9_\-./+=~]/.test(value)) {
    return false;
  }
  return shannonEntropy(value) >= 3.2;
}

/**
 * Secret signatures used across both source scans and release artifact audits.
 * Matched raw values are never emitted in reports.
 */
export const SECRET_PATTERNS = [
  {
    id: "SEC-001",
    name: "GitHub Personal Access Token",
    severity: "critical",
    cwe: "CWE-798",
    owasp: "A02:2021",
    regex: new RegExp(P("(?<![A-Za-z0-9_])(?:gh", "p_|gh", "o_|gh", "u_|gh", "s_|github_", "pat_)[A-Za-z0-9_]{20,}"), "g"),
    remediation: "Revoke the token immediately, remove it from git history, and inject credentials at runtime from a secret manager or CI environment.",
  },
  {
    id: "SEC-001",
    name: "GitLab Personal Access Token",
    severity: "critical",
    cwe: "CWE-798",
    owasp: "A02:2021",
    regex: new RegExp(P("(?<![A-Za-z0-9_])gl", "pat-[A-Za-z0-9_\\-]{20,}"), "g"),
    remediation: "Revoke the GitLab token immediately and load tokens exclusively from protected CI/CD variables.",
  },
  {
    id: "SEC-001",
    name: "Cloud / LLM Provider API Key",
    severity: "critical",
    cwe: "CWE-798",
    owasp: "A02:2021",
    regex: new RegExp(P("(?<![A-Za-z0-9_\\-])(?:sk", "-(?:proj-|ant-)?[A-Za-z0-9_\\-]{20,}|AK", "IA[0-9A-Z]{16}|AI", "za[0-9A-Za-z_\\-]{30,}|xox", "[baprs]-[0-9A-Za-z\\-]{18,}|npm", "_[A-Za-z0-9]{30,}|pypi", "-[A-Za-z0-9_\\-]{30,})"), "g"),
    remediation: "Rotate the exposed API key immediately and broker upstream API access through an authenticated backend service.",
  },
  {
    id: "SEC-002",
    name: "Embedded Private Key Block",
    severity: "critical",
    cwe: "CWE-321",
    owasp: "A02:2021",
    regex: new RegExp(P("-----BEGIN ", "(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"), "g"),
    remediation: "Remove private key material from source and build outputs; store signing keys in HSM, KMS, or OS-protected keystores (DPAPI/Keychain).",
  },
  {
    id: "SEC-003",
    name: "Hardcoded Credential Literal",
    severity: "high",
    cwe: "CWE-798",
    owasp: "A02:2021",
    regex: /(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?token|secret[_-]?key|db[_-]?password|passwd|password)["']?\s*[:=]\s*["']([^"'\s]{16,128})["']/gi,
    validateMatch: (match) => isLikelySecretValue(match[1]),
    remediation: "Move secrets out of source code and static configs into runtime environment variables or a server-side token broker.",
  },
  {
    id: "SEC-005",
    name: "Plaintext Client Enrollment / Bootstrap Key",
    severity: "medium",
    cwe: "CWE-798",
    owasp: "A02:2021",
    regex: /(?:enrollment[_-]?key|enrol[_-]?key|bootstrap[_-]?key|registration[_-]?key)["']?\s*[:=]\s*["']([^"'\s]{16,128})["']/gi,
    validateMatch: (match) => isLikelySecretValue(match[1]),
    remediation: "Replace shared client-shipped enrollment keys with authenticated per-user directory/Kerberos/mTLS onboarding on the server, and block privileged/reserved accounts from shared-key enrollment.",
  },
];

/**
 * Line-oriented and file-oriented defensive security & hardening rules.
 */
export const SOURCE_RULES = [
  // Trust Boundaries (TB)
  {
    id: "TB-001",
    title: "Client-side embedded key derivation or obfuscated secret unpacking",
    category: "trust-boundary",
    severity: "high",
    cwe: "CWE-321",
    owasp: "A02:2021",
    extensions: [".py", ".js", ".ts", ".mjs", ".cjs", ".cs", ".go", ".rs"],
    mode: "file",
    check(content) {
      const kdfRe = new RegExp(P("(?:PBKDF", "2HMAC|pbkdf", "2_hmac|Fer", "net\\(|AES", "GCM\\(|createDecipher", "iv|CryptoJS\\.AES\\.decrypt)"), "i");
      const materialRe = new RegExp(P("(?:_(?:P|S|B|KEY|SALT|BLOB|PASSPHRASE)\\s*=\\s*(?:\\(\\s*\\d+(?:\\s*,\\s*\\d+){7,}\\s*\\)|b[\"'][^\"']{12,}[\"']|[\"'][0-9a-f]{24,}[\"'])|def\\s+_un", "mask\\b|function\\s+un", "mask\\b)"), "i");
      if (kdfRe.test(content) && materialRe.test(content)) {
        const line = findFirstLine(content, kdfRe);
        return [{ line, detail: "Key derivation/decryption routine paired with embedded static key/salt material in client code." }];
      }
      return [];
    },
    remediation: "Obfuscating key material in client code does not create a secret boundary. Move credentials to an authenticated server API or use user-supplied short-lived tokens.",
  },
  {
    id: "TB-002",
    title: "Client-side hardcoded password digest or local privilege hash",
    category: "trust-boundary",
    severity: "high",
    cwe: "CWE-259",
    owasp: "A07:2021",
    extensions: [".py", ".js", ".ts", ".cs", ".go", ".rs", ".java"],
    mode: "file",
    check(content) {
      const hasHashFunc = /(?:pbkdf2_hmac|scrypt|bcrypt\.checkpw|argon2|compare_digest|timingSafeEqual)/i.test(content);
      const hasHardcodedHexHash = /["'][0-9a-f]{64}["']/i.test(content);
      const passwordDeclRe = /\b(?:_PASSWORDS|PASSWORD_HASH|ADMIN_HASH|DEV_PASSWORD)\b\s*[:=]/;
      if (hasHashFunc && hasHardcodedHexHash && passwordDeclRe.test(content)) {
        const line = findFirstLine(content, passwordDeclRe);
        return [{ line, detail: "Hardcoded password digest verified locally on the client." }];
      }
      return [];
    },
    remediation: "Verify privileged roles on an authoritative backend and issue signed, short-lived session claims rather than verifying local password hashes inside client binaries.",
  },
  {
    id: "TB-003",
    title: "TLS certificate verification disabled or insecure plaintext crypto fallback",
    category: "trust-boundary",
    severity: "high",
    cwe: "CWE-295",
    owasp: "A02:2021",
    extensions: [".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".rs", ".cs", ".java", ".sh", ".ps1"],
    mode: "file",
    check(content) {
      const verifyFalseRe = /\bverify\s*=\s*False\b/;
      const otherRe = /(?:rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|scheme['"]?\s*[:=]\s*['"]plain['"])/;
      const lines = content.split(/\r\n|\r|\n/);
      const hits = [];
      for (let i = 0; i < lines.length; i += 1) {
        const lineText = lines[i];
        if (isCommentLine(lineText)) {
          continue;
        }
        if (otherRe.test(lineText)) {
          hits.push({
            line: i + 1,
            detail: "TLS verification bypass or plaintext fallback weakens transport/storage confidentiality and integrity.",
          });
          continue;
        }
        if (verifyFalseRe.test(lineText)) {
          // Requests + urllib3 certificate pinning sets session.verify = False paired with assert_fingerprint.
          const nearby = lines.slice(Math.max(0, i - 12), Math.min(lines.length, i + 4)).join("\n");
          if (/\bassert_fingerprint\b/.test(nearby)) {
            continue;
          }
          hits.push({
            line: i + 1,
            detail: "TLS verification bypass or plaintext fallback weakens transport/storage confidentiality and integrity.",
          });
        }
      }
      return hits;
    },
    remediation: "Enforce strict TLS certificate verification and fail closed instead of falling back to plaintext storage when OS keystores (DPAPI/Keychain) are unavailable.",
  },
  {
    id: "TB-004",
    title: "Unsigned release manifest or update bypass permitted",
    category: "trust-boundary",
    severity: "high",
    cwe: "CWE-494",
    owasp: "A08:2021",
    extensions: [".py", ".js", ".ts", ".go", ".rs", ".cs"],
    mode: "line",
    regex: new RegExp(P("(?:accepting\\s+unsigned", "\\s+manifest|skip", "Signature\\s*[:=]\\s*true|verify", "Signature\\s*[:=]\\s*false|allow", "Unsigned\\s*[:=]\\s*true)"), "i"),
    detail: "Updater or manifest loader explicitly permits unsigned artifacts.",
    remediation: "Require cryptographic signature verification (Ed25519 / Authenticode / Sigstore) unconditionally on every update feed and remove unsigned exemptions.",
  },
  {
    id: "TB-005",
    title: "Session or API token passed in URL query parameter",
    category: "trust-boundary",
    severity: "medium",
    cwe: "CWE-598",
    owasp: "A07:2021",
    extensions: [".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".cs"],
    mode: "line",
    regex: /(?:query_params\.get\(\s*["'](?:k|token|api_key|auth|secret)["']\s*\)|req\.query\.(?:token|api_key|apiKey|auth)\b|[?&](?:k|token|api_key|access_token)=\$\{|[?&](?:k|token|api_key|access_token)=\{)/,
    detail: "Credentials in URL query strings leak into browser history, WebView profiles, Referer headers, and access logs.",
    remediation: "Pass session tokens exclusively via HttpOnly SameSite=Strict cookies or Authorization/custom headers injected over an isolated bridge.",
  },
  {
    id: "TB-006",
    title: "API documentation / OpenAPI schema or debug server enabled unconditionally",
    category: "trust-boundary",
    severity: "medium",
    cwe: "CWE-215",
    owasp: "A05:2021",
    extensions: [".py", ".js", ".ts", ".mjs", ".cjs"],
    mode: "file",
    check(content) {
      const isFastApi = /\bFastAPI\s*\(/.test(content);
      const docsRe = /(?<![\w.])(?:docs_url|openapi_url|redoc_url)\s*=\s*["'][^"']+["']/;
      const debugRe = /(?:^DEBUG\s*=\s*True\b|\bapp\.run\([^)]{0,400}\bdebug\s*=\s*True)/;
      return collectLineHits(content, (line) =>
        debugRe.test(line) || (isFastApi && docsRe.test(line) && !/get_(?:swagger_ui|redoc)_html\s*\(/.test(line)),
      "Production builds that expose OpenAPI/Swagger or debug mode disclose full route contracts, schemas, and internal stack traces.");
    },
    remediation: "Gate docs_url, openapi_url, and debug flags behind an explicit development-only environment check and force them off in frozen/production builds.",
  },
  {
    id: "TB-007",
    title: "Unsafe deserialization or dynamic code execution",
    category: "trust-boundary",
    severity: "high",
    cwe: "CWE-502",
    owasp: "A08:2021",
    extensions: [".py", ".js", ".ts", ".mjs", ".cjs"],
    mode: "line",
    regex: /(?:\bpickle\.loads?\((?!\s*pickle\.dumps\()|\byaml\.load\((?![^)]{0,400}\bLoader\s*=\s*(?:yaml\.)?C?(?:Safe|Base)Loader\b)|\bmarshal\.loads\(|(?<![.\w:])(?<!\b(?:def|function)\s{1,8})eval\((?!["']use strict["'])|\bnew\s+Function\(|subprocess\.(?:run|Popen|call|check_output|check_call)\([^)]{0,400}shell\s*=\s*True)/,
    detail: "Unsafe deserialization, eval, or shell=True enables arbitrary code/command execution on untrusted input.",
    remediation: "Use JSON or yaml.safe_load, pass argument arrays to subprocess with shell=False, and remove eval/new Function calls.",
  },
  {
    id: "TB-008",
    title: "Wildcard CORS origin combined with credentials",
    category: "trust-boundary",
    severity: "high",
    cwe: "CWE-942",
    owasp: "A05:2021",
    extensions: [".py", ".js", ".ts", ".go", ".rs", ".cs"],
    mode: "file",
    check(content) {
      if (/(?:allow_origins\s*=\s*\[\s*["']\*["']\s*\]|origin\s*:\s*["']\*["'])/.test(content) &&
          /(?:allow_credentials\s*=\s*True|credentials\s*:\s*true)/.test(content)) {
        const line = findFirstLine(content, /(?:allow_origins|origin\s*:)/);
        return [{ line, detail: "Wildcard CORS policy paired with credentials enabled exposes authenticated endpoints to cross-origin callers." }];
      }
      return [];
    },
    remediation: "Restrict CORS origins to an explicit allowlist of trusted origins and disable credentials for public endpoints.",
  },
  {
    id: "TB-009",
    title: "Dynamic SQL query constructed via string interpolation or formatting",
    category: "trust-boundary",
    severity: "high",
    cwe: "CWE-89",
    owasp: "A03:2021",
    extensions: [".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".cs", ".java"],
    mode: "line",
    regex: /\.(?:execute|executemany|query|raw)\(\s*(?:[fF]["'](?:SELECT|INSERT|UPDATE|DELETE|select|insert|update|delete)\b|`(?:SELECT|INSERT|UPDATE|DELETE|select|insert|update|delete)\b[^`]{0,400}\$\{|(["'])(?:SELECT|INSERT|UPDATE|DELETE|select|insert|update|delete)\b(?:(?!\1).){0,400}\1\s*(?:\+(?!\s*[A-Z][A-Z0-9_]*\b(?!\s*\())|%\s*\(?|\.format\())/,
    detail: "Interpolating variables directly into SQL statements risks SQL injection.",
    remediation: "Use parameterized queries/prepared statements (`?`, `%s`, `$1`) and never concatenate untrusted values into SQL text.",
  },
  {
    id: "TB-010",
    title: "Weak cryptographic primitive (MD5/SHA-1 password hash or AES-ECB mode)",
    category: "trust-boundary",
    severity: "medium",
    cwe: "CWE-327",
    owasp: "A02:2021",
    extensions: [".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".rs", ".cs", ".java"],
    mode: "line",
    regex: new RegExp(P("(?:MODE_", "ECB|modes\\.", "ECB|aes-\\d+-", "ecb|CipherMode\\.", "ECB|(?:md5|sha1)\\([^)]{0,200}(?:password|passwd|secret|token))"), "i"),
    detail: "AES-ECB leaks plaintext block patterns and unsalted MD5/SHA-1 is broken for password or secret hashing.",
    remediation: "Use authenticated encryption (AES-GCM or ChaCha20-Poly1305) and memory-hard KDFs (Argon2id or scrypt/PBKDF2-HMAC-SHA256) for credentials.",
  },
  {
    id: "TB-011",
    title: "Environment variable privilege or security override not gated off in production builds",
    category: "trust-boundary",
    severity: "high",
    cwe: "CWE-807",
    owasp: "A07:2021",
    extensions: [".py", ".js", ".ts", ".mjs", ".cjs"],
    mode: "file",
    check(content) {
      const overrideRe = new RegExp(
        P("(?:os\\.environ\\.get|os\\.getenv|process\\.env\\[)\\s*\\(?\\s*[\"'][A-Z0-9_]*(?:DEV_NTIDS|ADMIN_NTIDS|SKIP_AUTH|DISABLE_AUTH|BYPASS_AUTH|AUTH_MODE|LOCAL_AUTH|OFFLINE_AUTH|ALLOW_DEBUGGER|JENKINS_NTID|NO_JENKINS|FAKE_USER|IMPERSONATE|SKIP_VERIFY|DISABLE_VERIFY|NO_VERIFY|DISABLE_INTEGRITY|DISABLE_PROTECT|SKIP_SEAL)[\"']"),
        "i",
      );
      const frozenGateRe = /\b(?:frozen|is_frozen|IS_PROD|NODE_ENV|production)\b/i;
      const lines = content.split(/\r\n|\r|\n/);
      const hits = [];
      for (let i = 0; i < lines.length; i += 1) {
        if (isCommentLine(lines[i]) || !overrideRe.test(lines[i])) {
          continue;
        }
        const windowText = lines.slice(Math.max(0, i - 4), Math.min(lines.length, i + 2)).join("\n");
        if (!frozenGateRe.test(windowText)) {
          hits.push({
            line: i + 1,
            detail: "Security-sensitive environment override is read without gating it off in frozen/production builds.",
          });
        }
      }
      return hits;
    },
    remediation: "Guard developer/test environment overrides behind `not paths.frozen()` / `not getattr(sys, 'frozen', False)` (or `NODE_ENV !== 'production'`) so end users cannot spoof roles or disable controls.",
  },

  // Packaging & Build Hardening (PKG)
  {
    id: "PKG-001",
    title: "Frontend sourcemaps enabled in production bundler config",
    category: "packaging",
    severity: "high",
    cwe: "CWE-540",
    owasp: "A05:2021",
    filenameRegex: /(?:vite|webpack|rollup|esbuild|next|nuxt|tsconfig)\.config\.|^tsconfig.*\.json$/i,
    applies(relPosix, content, ctx) {
      const base = relPosix.split("/").pop();
      if (!/^tsconfig.*\.json$/i.test(base)) {
        return true;
      }
      // tsconfig sourcemaps only ship when tsc emits the bundle itself.
      if (/"noEmit"\s*:\s*true/.test(content)) {
        return false;
      }
      const dir = relPosix.includes("/") ? relPosix.slice(0, relPosix.lastIndexOf("/") + 1) : "";
      return !ctx.fileList.some((rel) => rel.startsWith(dir)
        && !rel.slice(dir.length).includes("/")
        && /^(?:vite|webpack|rollup|esbuild|next|nuxt|rspack|tsup)\.config\./i.test(rel.slice(dir.length)));
    },
    mode: "line",
    regex: /(?:"?sourcemap"?\s*:\s*(?:true|["'](?:inline|both|hidden)["'])|"?sourceMap"?\s*:\s*true|\bdevtool\s*:\s*["'](?:source-map|inline-source-map|eval-source-map)["'])/,
    detail: "Shipping JavaScript/TypeScript sourcemaps reconstructs full original frontend source code directly from production assets.",
    remediation: "Set sourcemap: false (or devtool: false) for shipped builds; if crash symbolication is needed, upload private sourcemaps to an internal collector and strip them from dist/.",
  },
  {
    id: "PKG-002",
    title: "Vite/esbuild production config does not strip console or debugger statements",
    category: "packaging",
    severity: "low",
    cwe: "CWE-489",
    owasp: "A05:2021",
    filenameRegex: /^vite\.config\.(?:js|ts|mjs|cjs)$/i,
    mode: "file",
    check(content) {
      const hasEsbuildDrop = /drop\s*:\s*\[[^\]]{0,200}debugger/i.test(content);
      const hasTerserDrop = /drop_console\s*:\s*true/i.test(content);
      const hasRolldownDrop = /dropConsole\s*:\s*true/.test(content) && /dropDebugger\s*:\s*true/.test(content);
      if (!hasEsbuildDrop && !hasTerserDrop && !hasRolldownDrop) {
        return [{ line: 1, detail: "Vite production build retains console logs and debugger statements unless esbuild.drop or Rolldown minify.compress.dropConsole/dropDebugger is configured." }];
      }
      return [];
    },
    remediation: "Configure `esbuild: { drop: ['console', 'debugger'] }` (or `rolldownOptions.output.minify.compress: { dropConsole: true, dropDebugger: true }` on Vite 8+) to strip noisy diagnostics from production bundles.",
  },
  {
    id: "PKG-003",
    title: "PyInstaller build spec without native AOT compilation gate",
    category: "packaging",
    severity: "medium",
    cwe: "CWE-656",
    owasp: "A05:2021",
    extensions: [".spec"],
    mode: "file",
    check(content) {
      if (/\bAnalysis\s*\(/.test(content) && !/(?:nuitka|cython|\.pyd|compiled)/i.test(content)) {
        const line = findFirstLine(content, /\bAnalysis\s*\(/);
        return [{ line, detail: "PyInstaller bundles Python modules as readable .pyc bytecode archives (PyInstaller 6+ removed bytecode encryption)." }];
      }
      return [];
    },
    remediation: "Compile proprietary Python packages to native extensions or standalone binaries via Nuitka (--standalone --no-pyi-file --python-flag=no_docstrings) or Cython, and gate releases on product_bytecode == 0.",
  },
  {
    id: "PKG-004",
    title: "Insecure Electron BrowserWindow or packaging configuration",
    category: "packaging",
    severity: "critical",
    cwe: "CWE-749",
    owasp: "A05:2021",
    extensions: [".js", ".ts", ".mjs", ".cjs", ".json"],
    mode: "line",
    regex: /(?:\bnodeIntegration\s*:\s*true\b|\bcontextIsolation\s*:\s*false\b|\bwebSecurity\s*:\s*false\b|\ballowRunningInsecureContent\s*:\s*true\b|"asar"\s*:\s*false)/,
    detail: "Weak Electron webPreferences or disabled ASAR exposes Node.js primitives to renderer XSS and ships unpackaged source.",
    remediation: "Enforce contextIsolation: true, nodeIntegration: false, sandbox: true, webSecurity: true, ASAR integrity checks, and Electron Fuses in production builds.",
  },
  {
    id: "PKG-005",
    title: "Rust Cargo.toml release profile missing symbol strip or LTO hardening",
    category: "packaging",
    severity: "low",
    cwe: "CWE-489",
    owasp: "A05:2021",
    filenameRegex: /^cargo\.toml$/i,
    mode: "file",
    check(content, relPosix, ctx) {
      if (!/^\s*\[package\]/m.test(content) && !/^\s*\[workspace\]/m.test(content)) {
        return [];
      }
      // Cargo ignores [profile.*] in workspace members, so only evaluate the workspace root.
      if (!/^\s*\[workspace\]/m.test(content) && ctx && isCargoWorkspaceMember(relPosix, ctx)) {
        return [];
      }
      const section = tomlSection(content, "profile.release");
      const hasStrip = section !== null && /^\s*strip\s*=/m.test(section.body);
      const hasLto = section !== null && /^\s*lto\s*=/m.test(section.body);
      if (hasStrip && hasLto) {
        return [];
      }
      const missing = [!hasStrip ? "`strip`" : null, !hasLto ? "`lto`" : null].filter(Boolean).join(" and ");
      return [{
        line: section ? section.line : findFirstLine(content, /^\s*\[(?:package|workspace)\]/),
        detail: `Cargo.toml \`[profile.release]\` does not set ${missing}, shipping full symbol tables or unoptimized release binaries.`,
      }];
    },
    remediation: "Configure `[profile.release]` with `strip = true`, `lto = true`, `codegen-units = 1`, and `panic = \"abort\"` for hardened release builds.",
  },
  {
    id: "PKG-006",
    title: "Unverified curl-pipe-shell supply-chain command in scripts or CI",
    category: "packaging",
    severity: "high",
    cwe: "CWE-494",
    owasp: "A08:2021",
    extensions: [".sh", ".bash", ".yml", ".yaml", ".dockerfile", ".ps1"],
    filenameRegex: /^(?:dockerfile|makefile)$/i,
    mode: "line",
    regex: /(?:\bcurl\s[^\n|]{0,400}\|\s*(?:sudo\s+)?(?:sh|bash)\b|\bwget\s[^\n|]{0,400}\|\s*(?:sudo\s+)?(?:sh|bash)\b|Invoke-Expression\s*\(\s*\(New-Object|\biwr\s[^\n|]{0,400}\|\s*iex\b)/i,
    detail: "Piping remote network scripts straight into a shell skips checksum and signature verification.",
    remediation: "Download version-pinned release artifacts, verify SHA-256 digests or signatures, and then execute.",
  },
  {
    id: "PKG-007",
    title: "Floating container base image tag (:latest) in Dockerfile",
    category: "packaging",
    severity: "low",
    cwe: "CWE-1104",
    owasp: "A08:2021",
    extensions: [".dockerfile"],
    filenameRegex: /^dockerfile(?:\..+)?$/i,
    mode: "line",
    regex: /^\s*FROM\s+[^\s]+:latest(?:\s|$)/i,
    detail: "Using `:latest` breaks build reproducibility and can pull unreviewed upstream changes into release images.",
    remediation: "Pin container base images to an explicit version tag and immutable SHA-256 digest (`image:tag@sha256:...`).",
  },
  {
    id: "PKG-008",
    title: "Nuitka build invocation missing anti-reverse-engineering flags",
    category: "packaging",
    severity: "medium",
    cwe: "CWE-489",
    owasp: "A05:2021",
    extensions: [".py", ".sh", ".ps1", ".cmd", ".bat", ".yml", ".yaml"],
    mode: "file",
    check(content) {
      const invokesNuitka = /(?:["']nuitka["']|\b-m\s+nuitka\b|\bnuitka\s+--)/i.test(content);
      const buildsRelease = /--(?:mode=package|standalone|module|onefile)\b/i.test(content);
      if (!invokesNuitka || !buildsRelease) {
        return [];
      }
      const missing = [];
      if (!/--no-pyi-file\b/.test(content)) {
        missing.push("--no-pyi-file");
      }
      if (!/--python-flag=[^\s"']*no_docstrings/.test(content)) {
        missing.push("--python-flag=no_docstrings");
      }
      if (!/--python-flag=[^\s"']*no_asserts/.test(content)) {
        missing.push("--python-flag=no_asserts");
      }
      if (!/--lto=yes\b/.test(content)) {
        missing.push("--lto=yes");
      }
      if (missing.length === 0) {
        return [];
      }
      const line = findFirstLine(content, /--(?:mode=package|standalone|module|onefile)\b/i);
      return [{
        line,
        detail: `Nuitka build omits recommended hardening flag(s): ${missing.join(", ")}.`,
      }];
    },
    remediation: "Pass `--lto=yes --no-pyi-file --python-flag=no_docstrings --python-flag=no_asserts` to Nuitka (plus MSVC `/guard:cf /OPT:REF /OPT:ICF /DEBUG:NONE`) to strip metadata and flatten native call graphs without breaking runtime dataclass/FastAPI annotations.",
  },
  {
    id: "PKG-009",
    title: "Nuitka-compiled Python package missing frozen-host import guard",
    category: "packaging",
    severity: "high",
    cwe: "CWE-656",
    owasp: "A05:2021",
    filenameRegex: /^__init__\.py$/i,
    mode: "file",
    check(content, relPosix, ctx) {
      if (!ctx || !Array.isArray(ctx.fileList)) {
        return [];
      }
      const parts = relPosix.split("/");
      if (parts.length < 2 || parts.length > 3) {
        return [];
      }
      if (parts.length === 3 && !/^(?:src|server|packages|lib)$/i.test(parts[0])) {
        return [];
      }
      const pkgName = parts[parts.length - 2];
      const pkgDir = parts.slice(0, -1).join("/");
      const builder = ctx.fileList.find((rel) => {
        if (!rel.endsWith(".py") && !rel.endsWith(".sh") && !rel.endsWith(".ps1")) {
          return false;
        }
        const txt = ctx.readText(rel);
        if (!txt || !/--mode=package\b/.test(txt)) {
          return false;
        }
        return txt.includes(`"${pkgDir}"`) || txt.includes(`'${pkgDir}'`) || txt.includes(`--include-package=${pkgName}`);
      });
      if (!builder) {
        return [];
      }
      if (/__compiled__/.test(content) && /(?:enforce_compiled_host|sys\.frozen|getattr\(\s*sys\s*,\s*["']frozen["']|_MEIPASS)/.test(content)) {
        return [];
      }
      return [{
        line: 1,
        detail: `Compiled package '${pkgName}' (${relPosix}) lacks a __compiled__ frozen-host guard, allowing external Python processes to import its .pyd directly.`,
      }];
    },
    remediation: "Guard compiled package `__init__.py` under `if \"__compiled__\" in globals():` to verify `sys.frozen`, PyInstaller's `FrozenImporter`, real executable path (`GetModuleFileNameW`), and Ed25519 manifest integrity before initializing.",
  },

  {
    id: "PKG-010",
    title: "PyInstaller build spec does not enable optimize=2 bytecode stripping",
    category: "packaging",
    severity: "low",
    cwe: "CWE-489",
    owasp: "A05:2021",
    extensions: [".spec"],
    mode: "file",
    check(content) {
      if (!/\bAnalysis\s*\(/.test(content)) {
        return [];
      }
      if (/\boptimize\s*=\s*2\b/.test(content)) {
        return [];
      }
      const line = findFirstLine(content, /\bAnalysis\s*\(/);
      return [{
        line,
        detail: "PyInstaller Analysis() omits `optimize=2`, leaving docstrings and assert statements inside bundled entry scripts and PYZ bytecode.",
      }];
    },
    remediation: "Set `optimize=2` in `Analysis(...)` to strip docstrings and asserts from bundled entry scripts and PYZ archives.",
  },

  // Runtime & IPC Hygiene (RT)
  {
    id: "RT-001",
    title: "Local backend bound to all network interfaces (0.0.0.0)",
    category: "runtime",
    severity: "medium",
    cwe: "CWE-668",
    owasp: "A05:2021",
    extensions: [".py", ".js", ".ts", ".go", ".rs"],
    mode: "line",
    regex: /(?:host\s*[:=]\s*["']0\.0\.0\.0["']|listen\([^)]{0,200}["']0\.0\.0\.0["']|uvicorn\.run\([^)]{0,400}["']0\.0\.0\.0["'])/,
    detail: "Binding a local tool or desktop companion API to 0.0.0.0 exposes it to the LAN instead of loopback only.",
    remediation: "Bind local desktop/CLI services strictly to 127.0.0.1 with an ephemeral port and per-session authentication header.",
  },
  {
    id: "RT-002",
    title: "Remote debugging or DevTools flag enabled in application code",
    category: "runtime",
    severity: "high",
    cwe: "CWE-489",
    owasp: "A05:2021",
    extensions: [".py", ".js", ".ts", ".mjs", ".cjs", ".cs", ".rs"],
    mode: "line",
    regex: /(?:openDevTools\s*\(|--remote-debugging-port(?:\s*=\s*|\s+)\d+|webContents\.openDevTools|devTools\s*:\s*true)/,
    detail: "Exposed DevTools/CDP endpoints allow local processes to attach, inspect runtime state, and capture session credentials.",
    remediation: "Disable DevTools and strip inherited Chromium/WebView2 remote-debugging environment arguments in packaged production builds.",
  },
  {
    id: "RT-003",
    title: "Archive extraction without explicit path-traversal validation",
    category: "runtime",
    severity: "high",
    cwe: "CWE-22",
    owasp: "A01:2021",
    extensions: [".py"],
    mode: "line",
    regex: /\b(?:tarfile|zipfile)\b[^\n]{0,400}\.extractall\(/,
    detail: "Calling extractall() without validating resolved destination paths can allow Zip Slip directory traversal.",
    remediation: "Validate every archive member path resolves inside the target root (or pass filter='data' on Python 3.12+ tarfile) before extracting.",
  },
  {
    id: "RT-005",
    title: "Raw exception stack trace returned in HTTP response body",
    category: "runtime",
    severity: "medium",
    cwe: "CWE-209",
    owasp: "A05:2021",
    extensions: [".py", ".js", ".ts", ".mjs", ".cjs"],
    mode: "line",
    regex: /(?:JSONResponse\([^)]{0,400}traceback\.format_exc|res\.(?:send|json)\([^)]{0,200}(?:err|error)\.stack\b)/,
    detail: "Returning raw stack traces to API callers leaks internal file paths, framework versions, and code structure.",
    remediation: "Write full stack traces only to local server logs and return a generic error identifier or concise user-safe message.",
  },
  {
    id: "RT-006",
    title: "Desktop WebView launcher missing remote-debugging env sanitization or per-session IPC token",
    category: "runtime",
    severity: "medium",
    cwe: "CWE-306",
    owasp: "A07:2021",
    extensions: [".py"],
    mode: "file",
    check(content) {
      if (!/\bwebview\.start\s*\(/.test(content)) {
        return [];
      }
      const line = findFirstLine(content, /\bwebview\.start\s*\(/);
      const hits = [];
      if (/\bwebview\.start\([^)]{0,200}\bdebug\s*=\s*True\b/.test(content)) {
        hits.push({
          line,
          detail: "pywebview started with debug=True, enabling WebView2 DevTools in packaged runs.",
        });
      }
      const sanitizesWebviewEnv = /WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS|allow_autoplay\s*\(|sanitize_webview/i.test(content);
      if (!sanitizesWebviewEnv) {
        hits.push({
          line,
          detail: "Desktop WebView launcher does not sanitize inherited WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS remote-debugging flags.",
        });
      }
      const servesLocalApi = /(?:uvicorn|create_app|start_in_background|127\.0\.0\.1|localhost|http:\/\/)/i.test(content);
      const usesStaticHtmlOnly = /\bwebview\.create_window\([^)]{0,300}\bhtml\s*=/.test(content) && !servesLocalApi;
      if (!usesStaticHtmlOnly && !/(?:session_token|token_urlsafe|token_hex)/.test(content)) {
        hits.push({
          line,
          detail: "Desktop WebView launcher starts a local API without minting a per-session IPC token.",
        });
      }
      return hits;
    },
    remediation: "Force `webview.start(..., debug=False)`, strip inherited `--remote-debugging-port/--remote-debugging-pipe` from `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, and mint a random per-launch session token validated via header or HttpOnly cookie.",
  },
  {
    id: "RT-007",
    title: "Invasive Windows process DACL restriction or unsafe anti-debug kernel call",
    category: "runtime",
    severity: "medium",
    cwe: "CWE-703",
    owasp: "A04:2021",
    extensions: [".py", ".cs", ".cpp", ".c", ".rs", ".go"],
    mode: "file",
    check(content) {
      const lines = content.split(/\r\n|\r|\n/);
      const activeLines = [];
      for (let i = 0; i < lines.length; i += 1) {
        if (!isCommentLine(lines[i])) {
          activeLines.push({ line: i + 1, text: lines[i] });
        }
      }
      if (activeLines.length === 0) {
        return [];
      }
      const activeText = activeLines.map((x) => x.text).join("\n");
      const activeLow = activeText.toLowerCase();
      const hits = [];

      const daclCallRx = new RegExp(P("\\b(?:SetSecurity", "Info|SetKernelObject", "Security)\\s*\\("));
      const daclCtx =
        activeText.includes(P("GetCurrent", "Process")) ||
        activeText.includes(P("SE_KERNEL_", "OBJECT")) ||
        activeText.includes(P("DACL_SECURITY_", "INFORMATION")) ||
        activeText.includes(P("GetSecurityDescriptor", "Dacl")) ||
        activeLow.includes("0x80000004") ||
        activeLow.includes("0x00101401");
      if (daclCtx) {
        const hit = activeLines.find((x) => daclCallRx.test(x.text));
        if (hit) {
          hits.push({
            line: hit.line,
            detail:
              "Restricting the current Windows process DACL via SetSecurityInfo / SetKernelObjectSecurity risks crashing .NET CLR/pythonnet initialization (PROCESS_VM_READ) and breaking multiprocessing/child-worker handle duplication with WinError 5 (PROCESS_DUP_HANDLE).",
          });
        }
      }

      const gtcRx = new RegExp(P("\\bGetThread", "Context\\s*\\("));
      const gctRx = new RegExp(P("\\bGetCurrent", "Thread\\s*\\("));
      const gtcHit = activeLines.find((x) => gtcRx.test(x.text) && gctRx.test(x.text));
      if (gtcHit) {
        hits.push({
          line: gtcHit.line,
          detail:
            "Calling GetThreadContext on the running current thread via GetCurrentThread is undefined behavior per Win32 docs and risks corporate EDR false positives.",
        });
      }

      const ntSitRx = new RegExp(P("\\bNtSetInformation", "Thread\\s*\\("));
      const hideFlag = P("ThreadHide", "FromDebugger");
      const ntSitHit = activeLines.find(
        (x) =>
          ntSitRx.test(x.text) &&
          (x.text.toLowerCase().includes("0x11") ||
            x.text.includes(hideFlag) ||
            /,\s*17\s*,/.test(x.text))
      );
      if (ntSitHit) {
        hits.push({
          line: ntSitHit.line,
          detail:
            "Calling NtSetInformationThread with ThreadHideFromDebugger (0x11) sets an irreversible kernel thread flag that degrades crash diagnostics and risks stability issues on managed CLR/WebView desktop apps.",
        });
      }

      return hits;
    },
    remediation:
      "Remove invasive Windows process DACL restrictions and kernel anti-debug thread hooks from CLR/WebView/multi-process desktop apps. Prefer native AOT compilation, signed SHA-256 manifests, loopback per-session tokens, and Authenticode signing; if a native-only app explicitly opts into DACL hardening, preserve PROCESS_DUP_HANDLE (0x0040) and PROCESS_QUERY_LIMITED_INFORMATION (0x1000), apply strictly after runtime init, and smoke-test live GUI + child-worker spawn + updater shutdown.",
  },
  {
    id: "SEC-004",
    title: "Machine-specific user profile path hardcoded in repository",
    category: "secrets",
    severity: "low",
    cwe: "CWE-538",
    owasp: "A05:2021",
    extensions: [".py", ".js", ".ts", ".json", ".yml", ".yaml", ".toml", ".ps1", ".sh", ".cmd", ".bat", ".spec"],
    mode: "line",
    regex: new RegExp(P("(?<![\\w/:.\\\\-])(?:[A-Za-z]:(?:\\\\\\\\|\\\\|/)User", "s(?:\\\\\\\\|\\\\|/)|/User", "s/|/home/)(?!(?:user|username|users|foo|bar|baz|me|you|john|jane|johndoe|janedoe|runner|name|someone|example|admin|test|shared|public|default)(?:[\\\\/\"'`\\s]|$))[A-Za-z0-9._-]{2,}"), "g"),
    detail: "Personal user paths leak operator usernames and break reproducible builds across machines.",
    remediation: "Resolve paths dynamically from environment variables, OS user directories, or project-relative roots.",
  },
];

function findFirstLine(content, rx) {
  const lines = content.split(/\r\n|\r|\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (rx.test(lines[i])) {
      return i + 1;
    }
  }
  return 1;
}

/**
 * Blank out standalone Python triple-quoted docstrings while preserving line count
 * so structural rules never false-positive on documentation examples.
 * Never used for SECRET_PATTERNS (secrets in docstrings are still reported).
 */
export function stripPythonDocstrings(content) {
  const lines = content.split(/\r\n|\r|\n/);
  const out = [];
  let inQuote = null;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (inQuote) {
      out.push("");
      if (line.includes(inQuote)) {
        inQuote = null;
      }
      continue;
    }
    const trimmed = line.trimStart();
    const startMatch = /^(?:[rRuUbBfF]{0,2})("""|''')/.exec(trimmed);
    if (startMatch) {
      const q = startMatch[1];
      const after = trimmed.slice(startMatch[0].length);
      out.push("");
      if (!after.includes(q)) {
        inQuote = q;
      }
      continue;
    }
    out.push(line);
  }
  return out.join("\n");
}

/**
 * True when a line is a whole-line comment in common source languages (#, //, /*, *, <!--).
 */
export function isCommentLine(lineText) {
  return /^\s*(?:#(?!!)|\/\/|\/\*|\*(?!\*?\s*[=(])|<!--)/.test(lineText);
}

function collectLineHits(content, predicate, detail) {
  const hits = [];
  const lines = content.split(/\r\n|\r|\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (!isCommentLine(lines[i]) && predicate(lines[i])) {
      hits.push({ line: i + 1, detail });
    }
  }
  return hits;
}

function tomlSection(content, name) {
  const lines = content.split(/\r\n|\r|\n/);
  const header = new RegExp(`^\\s*\\[\\s*${name.replace(/\./g, "\\.")}\\s*\\]\\s*(?:#.*)?$`);
  for (let i = 0; i < lines.length; i += 1) {
    if (header.test(lines[i])) {
      const body = [];
      for (let j = i + 1; j < lines.length && !/^\s*\[/.test(lines[j]); j += 1) {
        body.push(lines[j]);
      }
      return { line: i + 1, body: body.join("\n") };
    }
  }
  return null;
}

function isCargoWorkspaceMember(relPosix, ctx) {
  const parts = relPosix.split("/");
  for (let depth = parts.length - 2; depth >= 0; depth -= 1) {
    const candidate = [...parts.slice(0, depth), "Cargo.toml"].join("/");
    const match = ctx.fileList.find((rel) => rel.toLowerCase() === candidate.toLowerCase());
    if (match && match !== relPosix) {
      const text = ctx.readText(match);
      if (text && /^\s*\[workspace\]/m.test(text)) {
        return true;
      }
    }
  }
  return false;
}
