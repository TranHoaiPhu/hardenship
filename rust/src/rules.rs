use crate::fs_walk::{basename_lower, ext_lower, shannon_entropy};

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub category: String,
    pub severity: String,
    pub cwe: String,
    pub owasp: String,
    pub file: String,
    pub line: usize,
    pub detail: String,
    pub remediation: String,
}

#[derive(Debug, Clone)]
pub struct CatalogEntry {
    pub id: &'static str,
    pub severity: &'static str,
    pub category: &'static str,
    pub cwe: &'static str,
    pub title: &'static str,
}

#[derive(Debug, Clone)]
pub struct SecretHit {
    pub id: &'static str,
    pub name: &'static str,
    pub severity: &'static str,
    pub cwe: &'static str,
    pub owasp: &'static str,
    pub remediation: &'static str,
}

pub struct RuleContext<'a> {
    pub file_list: &'a [String],
    pub read_text: &'a dyn Fn(&str) -> Option<String>,
}

pub fn rules_catalog() -> Vec<CatalogEntry> {
    vec![
        CatalogEntry { id: "SEC-001", severity: "critical", category: "secrets", cwe: "CWE-798", title: "GitHub Personal Access Token" },
        CatalogEntry { id: "SEC-001", severity: "critical", category: "secrets", cwe: "CWE-798", title: "GitLab Personal Access Token" },
        CatalogEntry { id: "SEC-001", severity: "critical", category: "secrets", cwe: "CWE-798", title: "Cloud / LLM Provider API Key" },
        CatalogEntry { id: "SEC-002", severity: "critical", category: "secrets", cwe: "CWE-321", title: "Embedded Private Key Block" },
        CatalogEntry { id: "SEC-003", severity: "high", category: "secrets", cwe: "CWE-798", title: "Hardcoded Credential Literal" },
        CatalogEntry { id: "SEC-005", severity: "medium", category: "secrets", cwe: "CWE-798", title: "Plaintext Client Enrollment / Bootstrap Key" },
        CatalogEntry { id: "TB-001", severity: "high", category: "trust-boundary", cwe: "CWE-321", title: "Client-side embedded key derivation or obfuscated secret unpacking" },
        CatalogEntry { id: "TB-002", severity: "high", category: "trust-boundary", cwe: "CWE-259", title: "Client-side hardcoded password digest or local privilege hash" },
        CatalogEntry { id: "TB-003", severity: "high", category: "trust-boundary", cwe: "CWE-295", title: "TLS certificate verification disabled or insecure plaintext crypto fallback" },
        CatalogEntry { id: "TB-004", severity: "high", category: "trust-boundary", cwe: "CWE-494", title: "Unsigned release manifest or update bypass permitted" },
        CatalogEntry { id: "TB-005", severity: "medium", category: "trust-boundary", cwe: "CWE-598", title: "Session or API token passed in URL query parameter" },
        CatalogEntry { id: "TB-006", severity: "medium", category: "trust-boundary", cwe: "CWE-215", title: "API documentation / OpenAPI schema or debug server enabled unconditionally" },
        CatalogEntry { id: "TB-007", severity: "high", category: "trust-boundary", cwe: "CWE-502", title: "Unsafe deserialization or dynamic code execution" },
        CatalogEntry { id: "TB-008", severity: "high", category: "trust-boundary", cwe: "CWE-942", title: "Wildcard CORS origin combined with credentials" },
        CatalogEntry { id: "TB-009", severity: "high", category: "trust-boundary", cwe: "CWE-89", title: "Dynamic SQL query constructed via string interpolation or formatting" },
        CatalogEntry { id: "TB-010", severity: "medium", category: "trust-boundary", cwe: "CWE-327", title: "Weak cryptographic primitive (MD5/SHA-1 password hash or AES-ECB mode)" },
        CatalogEntry { id: "TB-011", severity: "high", category: "trust-boundary", cwe: "CWE-807", title: "Environment variable privilege or security override not gated off in production builds" },
        CatalogEntry { id: "PKG-001", severity: "high", category: "packaging", cwe: "CWE-540", title: "Frontend sourcemaps enabled in production bundler config" },
        CatalogEntry { id: "PKG-002", severity: "low", category: "packaging", cwe: "CWE-489", title: "Vite/esbuild production config does not strip console or debugger statements" },
        CatalogEntry { id: "PKG-003", severity: "medium", category: "packaging", cwe: "CWE-656", title: "PyInstaller build spec without native AOT compilation gate" },
        CatalogEntry { id: "PKG-004", severity: "critical", category: "packaging", cwe: "CWE-749", title: "Insecure Electron BrowserWindow or packaging configuration" },
        CatalogEntry { id: "PKG-005", severity: "low", category: "packaging", cwe: "CWE-489", title: "Rust Cargo.toml release profile missing symbol strip or LTO hardening" },
        CatalogEntry { id: "PKG-006", severity: "high", category: "packaging", cwe: "CWE-494", title: "Unverified curl-pipe-shell supply-chain command in scripts or CI" },
        CatalogEntry { id: "PKG-007", severity: "low", category: "packaging", cwe: "CWE-1104", title: "Floating container base image tag (:latest) in Dockerfile" },
        CatalogEntry { id: "PKG-008", severity: "medium", category: "packaging", cwe: "CWE-489", title: "Nuitka build invocation missing anti-reverse-engineering flags" },
        CatalogEntry { id: "PKG-009", severity: "high", category: "packaging", cwe: "CWE-656", title: "Nuitka-compiled Python package missing frozen-host import guard" },
        CatalogEntry { id: "PKG-010", severity: "low", category: "packaging", cwe: "CWE-489", title: "PyInstaller build spec does not enable optimize=2 bytecode stripping" },
        CatalogEntry { id: "RT-001", severity: "medium", category: "runtime", cwe: "CWE-668", title: "Local backend bound to all network interfaces (0.0.0.0)" },
        CatalogEntry { id: "RT-002", severity: "high", category: "runtime", cwe: "CWE-489", title: "Remote debugging or DevTools flag enabled in application code" },
        CatalogEntry { id: "RT-003", severity: "high", category: "runtime", cwe: "CWE-22", title: "Archive extraction without explicit path-traversal validation" },
        CatalogEntry { id: "RT-005", severity: "medium", category: "runtime", cwe: "CWE-209", title: "Raw exception stack trace returned in HTTP response body" },
        CatalogEntry { id: "RT-006", severity: "medium", category: "runtime", cwe: "CWE-306", title: "Desktop WebView launcher missing remote-debugging env sanitization or per-session IPC token" },
        CatalogEntry { id: "RT-007", severity: "medium", category: "runtime", cwe: "CWE-703", title: "Invasive Windows process DACL restriction or unsafe anti-debug kernel call" },
        CatalogEntry { id: "SEC-004", severity: "low", category: "secrets", cwe: "CWE-538", title: "Machine-specific user profile path hardcoded in repository" },
    ]
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_word_list(val: &str) -> bool {
    let mut parts = val.split(['_', '.', '-']);
    let mut count = 0usize;
    for part in &mut parts {
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_alphabetic()) {
            return false;
        }
        count += 1;
    }
    count >= 2
}

fn is_placeholder_secret(val: &str) -> bool {
    let low = val.to_ascii_lowercase();
    const WORDS: &[&str] = &[
        "example", "sample", "placeholder", "changeme", "your_", "your-", "dummy", "fake",
        "testkey", "test_key", "test-key", "test_", "test-", "tests_", "tests-", "insecure",
        "notsecret", "not_secret", "not-secret", "redacted", "xxxx", "000000", "123456", "abcdef",
    ];
    WORDS.iter().any(|w| low.contains(w))
}

fn is_password_hash(val: &str) -> bool {
    let low = val.to_ascii_lowercase();
    const PREFIXES: &[&str] = &[
        "md5$", "sha1$", "sha256$", "sha512$", "pbkdf2_sha1$", "pbkdf2_sha256$",
        "argon2", "bcrypt", "scrypt$", "$2a$", "$2b$", "$2x$", "$2y$", "$1$", "$5$", "$6$",
    ];
    if low.starts_with("$argon2") || low.starts_with("$scrypt") {
        return true;
    }
    PREFIXES.iter().any(|p| {
        if *p == "argon2" || *p == "bcrypt" {
            low.starts_with(p) && low[p.len()..].contains('$')
        } else {
            low.starts_with(p)
        }
    })
}

pub fn is_likely_secret_value(val: &str) -> bool {
    if val.len() < 16 {
        return false;
    }
    if is_placeholder_secret(val) || is_word_list(val) || is_password_hash(val) {
        return false;
    }
    if !val
        .bytes()
        .any(|b| b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+' | b'=' | b'~'))
    {
        return false;
    }
    shannon_entropy(val) >= 3.2
}

pub fn is_comment_line(line: &str) -> bool {
    let t = line.trim_start();
    (t.starts_with('#') && !t.starts_with("#!"))
        || t.starts_with("//")
        || t.starts_with("/*")
        || (t.starts_with('*')
            && !t.starts_with("**=")
            && !t.starts_with("*=")
            && !t.starts_with("* (")
            && !t.starts_with("*("))
        || t.starts_with("<!--")
}

pub fn strip_python_docstrings(content: &str) -> String {
    let mut out = Vec::new();
    let mut in_quote: Option<&str> = None;
    for line in content.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(q) = in_quote {
            out.push("");
            if line.contains(q) {
                in_quote = None;
            }
            continue;
        }
        let mut t = line.trim_start();
        for _ in 0..2 {
            if let Some(first) = t.chars().next() {
                if matches!(first, 'r' | 'R' | 'u' | 'U' | 'b' | 'B' | 'f' | 'F') {
                    t = &t[1..];
                }
            }
        }
        if let Some(rest) = t.strip_prefix("\"\"\"") {
            out.push("");
            if !rest.contains("\"\"\"") {
                in_quote = Some("\"\"\"");
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix("'''") {
            out.push("");
            if !rest.contains("'''") {
                in_quote = Some("'''");
            }
            continue;
        }
        out.push(line);
    }
    out.join("\n")
}

fn match_prefixed_token(line: &str, prefixes: &[String], min_tail: usize, allow_dash_before: bool, allow_dash_in_tail: bool) -> bool {
    let bytes = line.as_bytes();
    for prefix in prefixes {
        let pb = prefix.as_bytes();
        let mut start = 0usize;
        while let Some(pos) = line[start..].find(prefix.as_str()) {
            let abs = start + pos;
            let left_ok = if abs == 0 {
                true
            } else {
                let prev = bytes[abs - 1];
                !is_ident_char(prev) && (allow_dash_before || prev != b'-')
            };
            if left_ok {
                let tail_start = abs + pb.len();
                let mut t = tail_start;
                while t < bytes.len()
                    && (is_ident_char(bytes[t]) || (allow_dash_in_tail && bytes[t] == b'-'))
                {
                    t += 1;
                }
                if t - tail_start >= min_tail {
                    return true;
                }
            }
            start = abs + 1;
        }
    }
    false
}

fn match_assignment_secret(line: &str, keys: &[&str]) -> bool {
    let low = line.to_ascii_lowercase();
    for key in keys {
        let mut start = 0usize;
        while let Some(rel) = low[start..].find(key) {
            let abs = start + rel;
            let mut idx = abs + key.len();
            let bytes = line.as_bytes();
            if idx < bytes.len() && (bytes[idx] == b'"' || bytes[idx] == b'\'') {
                idx += 1;
            }
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            if idx < bytes.len() && (bytes[idx] == b':' || bytes[idx] == b'=') {
                idx += 1;
                while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                    idx += 1;
                }
                if idx < bytes.len() && (bytes[idx] == b'"' || bytes[idx] == b'\'') {
                    let q = bytes[idx];
                    idx += 1;
                    let val_start = idx;
                    while idx < bytes.len() && bytes[idx] != q && !bytes[idx].is_ascii_whitespace() {
                        idx += 1;
                    }
                    if idx < bytes.len() && bytes[idx] == q {
                        let val_len = idx - val_start;
                        if (16..=128).contains(&val_len) {
                            if let Some(val) = line.get(val_start..idx) {
                                if is_likely_secret_value(val) {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
            start = abs + 1;
        }
    }
    false
}

pub fn scan_line_secrets(line: &str) -> Vec<SecretHit> {
    let mut hits = Vec::new();
    let gh_prefixes = vec![
        ["gh", "p_"].concat(),
        ["gh", "o_"].concat(),
        ["gh", "u_"].concat(),
        ["gh", "s_"].concat(),
        ["github", "_pat_"].concat(),
    ];
    if match_prefixed_token(line, &gh_prefixes, 20, true, false) {
        hits.push(SecretHit {
            id: "SEC-001",
            name: "GitHub Personal Access Token",
            severity: "critical",
            cwe: "CWE-798",
            owasp: "A02:2021",
            remediation: "Revoke the token immediately, remove it from git history, and inject credentials at runtime from a secret manager or CI environment.",
        });
    }
    let gl_prefixes = vec![["gl", "pat-"].concat()];
    if match_prefixed_token(line, &gl_prefixes, 20, true, true) {
        hits.push(SecretHit {
            id: "SEC-001",
            name: "GitLab Personal Access Token",
            severity: "critical",
            cwe: "CWE-798",
            owasp: "A02:2021",
            remediation: "Revoke the GitLab token immediately and load tokens exclusively from protected CI/CD variables.",
        });
    }
    let cloud_20 = vec![
        ["sk", "-proj-"].concat(),
        ["sk", "-ant-"].concat(),
        ["sk", "-"].concat(),
    ];
    let aws_16 = vec![["AK", "IA"].concat()];
    let gcp_30 = vec![["AI", "za"].concat(), ["npm", "_"].concat(), ["pypi", "-"].concat()];
    let slack_18 = vec![
        ["xox", "b-"].concat(),
        ["xox", "a-"].concat(),
        ["xox", "p-"].concat(),
        ["xox", "r-"].concat(),
        ["xox", "s-"].concat(),
    ];
    if match_prefixed_token(line, &cloud_20, 20, false, true)
        || match_prefixed_token(line, &aws_16, 16, false, false)
        || match_prefixed_token(line, &gcp_30, 30, false, true)
        || match_prefixed_token(line, &slack_18, 18, false, true)
    {
        hits.push(SecretHit {
            id: "SEC-001",
            name: "Cloud / LLM Provider API Key",
            severity: "critical",
            cwe: "CWE-798",
            owasp: "A02:2021",
            remediation: "Rotate the exposed API key immediately and broker upstream API access through an authenticated backend service.",
        });
    }

    let pem_headers = [
        ["-----BEGIN ", "PRIVATE KEY-----"].concat(),
        ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat(),
        ["-----BEGIN ", "EC PRIVATE KEY-----"].concat(),
        ["-----BEGIN ", "DSA PRIVATE KEY-----"].concat(),
        ["-----BEGIN ", "OPENSSH PRIVATE KEY-----"].concat(),
        ["-----BEGIN ", "ENCRYPTED PRIVATE KEY-----"].concat(),
    ];
    if pem_headers.iter().any(|h| line.contains(h.as_str())) {
        hits.push(SecretHit {
            id: "SEC-002",
            name: "Embedded Private Key Block",
            severity: "critical",
            cwe: "CWE-321",
            owasp: "A02:2021",
            remediation: "Remove private key material from source and build outputs; store signing keys in HSM, KMS, or OS-protected keystores (DPAPI/Keychain).",
        });
    }

    let cred_keys = [
        "api_key", "api-key", "apikey", "access_token", "access-token", "accesstoken",
        "auth_token", "auth-token", "authtoken", "client_secret", "client-secret", "clientsecret",
        "private_token", "private-token", "privatetoken", "secret_key", "secret-key", "secretkey",
        "db_password", "db-password", "dbpassword", "passwd", "password",
    ];
    if match_assignment_secret(line, &cred_keys) {
        hits.push(SecretHit {
            id: "SEC-003",
            name: "Hardcoded Credential Literal",
            severity: "high",
            cwe: "CWE-798",
            owasp: "A02:2021",
            remediation: "Move secrets out of source code and static configs into runtime environment variables or a server-side token broker.",
        });
    }

    let enroll_keys = [
        "enrollment_key", "enrollment-key", "enrollmentkey", "enrol_key", "enrol-key",
        "bootstrap_key", "bootstrap-key", "bootstrapkey", "registration_key", "registration-key",
    ];
    if match_assignment_secret(line, &enroll_keys) {
        hits.push(SecretHit {
            id: "SEC-005",
            name: "Plaintext Client Enrollment / Bootstrap Key",
            severity: "medium",
            cwe: "CWE-798",
            owasp: "A02:2021",
            remediation: "Replace shared client-shipped enrollment keys with authenticated per-user directory/Kerberos/mTLS onboarding on the server, and block privileged/reserved accounts from shared-key enrollment.",
        });
    }

    hits
}

fn contains_word_ci(text: &str, needle: &str) -> bool {
    let tl = text.to_ascii_lowercase();
    let nl = needle.to_ascii_lowercase();
    let mut start = 0usize;
    while let Some(rel) = tl[start..].find(&nl) {
        let abs = start + rel;
        let left_ok = abs == 0 || !is_ident_char(tl.as_bytes()[abs - 1]);
        let right = abs + nl.len();
        let right_ok = right >= tl.len() || !is_ident_char(tl.as_bytes()[right]);
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn has_call(line: &str, name: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = line[start..].find(name) {
        let abs = start + rel;
        let left_ok = abs == 0 || !is_ident_char(line.as_bytes()[abs - 1]);
        let mut idx = abs + name.len();
        while idx < line.len() && line.as_bytes()[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if left_ok && line.as_bytes().get(idx) == Some(&b'(') {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn has_kv_flag(line: &str, key: &str, val: &str, ci: bool) -> bool {
    let h = if ci { line.to_ascii_lowercase() } else { line.to_string() };
    let k = if ci { key.to_ascii_lowercase() } else { key.to_string() };
    let v = if ci { val.to_ascii_lowercase() } else { val.to_string() };
    let mut start = 0usize;
    while let Some(rel) = h[start..].find(&k) {
        let abs = start + rel;
        let left_ok = abs == 0 || !is_ident_char(h.as_bytes()[abs - 1]);
        if left_ok {
            let mut idx = abs + k.len();
            while idx < h.len() && h.as_bytes()[idx].is_ascii_whitespace() {
                idx += 1;
            }
            if matches!(h.as_bytes().get(idx), Some(b':') | Some(b'=')) {
                idx += 1;
                while idx < h.len() && h.as_bytes()[idx].is_ascii_whitespace() {
                    idx += 1;
                }
                if h[idx..].starts_with(&v) {
                    let end = idx + v.len();
                    if end >= h.len() || !is_ident_char(h.as_bytes()[end]) {
                        return true;
                    }
                }
            }
        }
        start = abs + 1;
    }
    false
}

fn has_ext(ext: &str, allowed: &[&str]) -> bool {
    allowed.contains(&ext)
}

fn first_line_matching<F>(lines: &[&str], pred: F) -> usize
where
    F: Fn(&str) -> bool,
{
    lines
        .iter()
        .position(|l| pred(l))
        .map(|i| i + 1)
        .unwrap_or(1)
}

fn toml_section(content: &str, name: &str) -> Option<(usize, String)> {
    let lines: Vec<&str> = content.split('\n').collect();
    let target = format!("[{name}]");
    for (idx, raw) in lines.iter().enumerate() {
        let t = raw.trim().split('#').next().unwrap_or("").trim();
        let compact: String = t.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if compact == target {
            let mut body = Vec::new();
            for next in &lines[idx + 1..] {
                if next.trim_start().starts_with('[') {
                    break;
                }
                body.push(next.strip_suffix('\r').unwrap_or(next));
            }
            return Some((idx + 1, body.join("\n")));
        }
    }
    None
}

fn is_cargo_workspace_member(rel_posix: &str, ctx: &RuleContext<'_>) -> bool {
    let parts: Vec<&str> = rel_posix.split('/').collect();
    if parts.len() < 2 {
        return false;
    }
    for depth in (0..parts.len() - 1).rev() {
        let mut prefix = parts[..depth].to_vec();
        prefix.push("Cargo.toml");
        let candidate = prefix.join("/");
        if let Some(found) = ctx
            .file_list
            .iter()
            .find(|rel| rel.eq_ignore_ascii_case(&candidate))
        {
            if found != rel_posix {
                if let Some(txt) = (ctx.read_text)(found) {
                    if txt.lines().any(|l| l.trim_start().starts_with("[workspace]")) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn is_hex64_literal(content: &str) -> bool {
    let bytes = content.as_bytes();
    let mut i = 0usize;
    while i + 66 <= bytes.len() {
        let q = bytes[i];
        if (q == b'"' || q == b'\'')
            && bytes[i + 65] == q
            && bytes[i + 1..i + 65].iter().all(|b| b.is_ascii_hexdigit())
        {
            return true;
        }
        i += 1;
    }
    false
}

fn slice_prefix_bytes(s: &str, max_bytes: usize) -> &str {
    let mut end = max_bytes.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn has_user_profile_path(line: &str) -> bool {
    let win_pat = [":\\", "User", "s\\"].concat();
    let win_pat_d = [":\\\\", "User", "s\\\\"].concat();
    let win_pat_s = [":/", "User", "s/"].concat();
    let mac_pat = ["/", "User", "s/"].concat();
    let lin_pat = ["/", "ho", "me/"].concat();
    let bytes = line.as_bytes();
    const PLACEHOLDERS: &[&str] = &[
        "user", "username", "users", "foo", "bar", "baz", "me", "you", "john", "jane",
        "johndoe", "janedoe", "runner", "name", "someone", "example", "admin", "test",
        "shared", "public", "default",
    ];
    let mut i = 0usize;
    while i < bytes.len() {
        let prev_bad = i > 0
            && (bytes[i - 1].is_ascii_alphanumeric()
                || matches!(bytes[i - 1], b'_' | b'/' | b':' | b'.' | b'\\' | b'-'));
        if !prev_bad {
            let mut prefix_len = 0usize;
            if bytes[i].is_ascii_alphabetic() {
                for wp in [&win_pat_d, &win_pat, &win_pat_s] {
                    if bytes[i + 1..].starts_with(wp.as_bytes()) {
                        prefix_len = 1 + wp.len();
                        break;
                    }
                }
            }
            if prefix_len == 0 && bytes[i..].starts_with(mac_pat.as_bytes()) {
                prefix_len = mac_pat.len();
            } else if prefix_len == 0 && bytes[i..].starts_with(lin_pat.as_bytes()) {
                prefix_len = lin_pat.len();
            }
            if prefix_len > 0 {
                let start = i + prefix_len;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || matches!(bytes[end], b'.' | b'_' | b'-'))
                {
                    end += 1;
                }
                if end - start >= 2 {
                    let user = String::from_utf8_lossy(&bytes[start..end]).to_ascii_lowercase();
                    if !PLACEHOLDERS.contains(&user.as_str()) {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn has_sql_interpolation(line: &str) -> bool {
    const CALLS: &[&str] = &[".execute(", ".executemany(", ".query(", ".raw("];
    const VERBS: &[&str] = &["select", "insert", "update", "delete"];
    for call in CALLS {
        let mut start = 0usize;
        while let Some(rel) = line[start..].find(call) {
            let after = line[start + rel + call.len()..].trim_start();
            let ab = after.as_bytes();
            if ab.len() >= 2
                && (ab[0] == b'f' || ab[0] == b'F')
                && (ab[1] == b'"' || ab[1] == b'\'')
            {
                let rest = after[2..].to_ascii_lowercase();
                if VERBS.iter().any(|v| {
                    rest.starts_with(v)
                        && !rest.as_bytes().get(v.len()).copied().is_some_and(is_ident_char)
                }) {
                    return true;
                }
            } else if ab.first() == Some(&b'`') {
                let tail = &after[1..];
                let end = tail.find('`').unwrap_or(tail.len()).min(400);
                let body = slice_prefix_bytes(tail, end);
                let low = body.to_ascii_lowercase();
                if body.contains("${")
                    && VERBS.iter().any(|v| {
                        low.starts_with(v)
                            && !low.as_bytes().get(v.len()).copied().is_some_and(is_ident_char)
                    })
                {
                    return true;
                }
            } else if matches!(ab.first(), Some(b'"') | Some(b'\'')) {
                let q = ab[0] as char;
                if let Some(close) = after[1..].find(q) {
                    if close <= 400 {
                        let body = &after[1..1 + close];
                        let low = body.to_ascii_lowercase();
                        let tail = after[2 + close..].trim_start();
                        if VERBS.iter().any(|v| {
                            low.starts_with(v)
                                && !low.as_bytes().get(v.len()).copied().is_some_and(is_ident_char)
                        }) && (tail.starts_with(".format(")
                            || tail.starts_with('%')
                            || (tail.starts_with('+') && !is_upper_const_only(&tail[1..])))
                        {
                            return true;
                        }
                    }
                }
            }
            start = start + rel + 1;
        }
    }
    false
}

fn is_upper_const_only(s: &str) -> bool {
    let t = s.trim_start();
    let end = t
        .bytes()
        .position(|b| !(b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'))
        .unwrap_or(t.len());
    if end == 0 || !t.as_bytes()[0].is_ascii_uppercase() {
        return false;
    }
    !t[end..].trim_start().starts_with('(')
}

fn is_unsafe_yaml_load(line: &str) -> bool {
    let needle = ["ya", "ml.load("].concat();
    let mut start = 0usize;
    while let Some(rel) = line[start..].find(&needle) {
        let abs = start + rel;
        let left_ok = abs == 0 || !is_ident_char(line.as_bytes()[abs - 1]);
        if left_ok {
            let after = &line[abs + needle.len()..];
            let end = after.find(')').unwrap_or(after.len()).min(400);
            let args = slice_prefix_bytes(after, end);
            let safe = args.contains("SafeLoader")
                || args.contains("CSafeLoader")
                || args.contains("BaseLoader")
                || args.contains("CBaseLoader");
            if !safe {
                return true;
            }
        }
        start = abs + 1;
    }
    false
}

fn is_unsafe_eval_call(line: &str) -> bool {
    let needle = ["ev", "al("].concat();
    let mut start = 0usize;
    while let Some(rel) = line[start..].find(&needle) {
        let abs = start + rel;
        let prev = if abs > 0 { line.as_bytes()[abs - 1] } else { b' ' };
        if !matches!(prev, b'.' | b':') && !is_ident_char(prev) {
            let before = line[..abs].trim_end();
            let is_decl = before.ends_with("def")
                && before.len() >= 3
                && (before.len() == 3 || !is_ident_char(before.as_bytes()[before.len() - 4]))
                || before.ends_with("function")
                    && before.len() >= 8
                    && (before.len() == 8 || !is_ident_char(before.as_bytes()[before.len() - 9]));
            let after = &line[abs + needle.len()..];
            let strict_lit = after.starts_with("\"use strict\"") || after.starts_with("'use strict'");
            if !is_decl && !strict_lit {
                return true;
            }
        }
        start = abs + 1;
    }
    false
}

pub fn evaluate_source_rules(
    rel_posix: &str,
    content: &str,
    ctx: &RuleContext<'_>,
    secrets_only: bool,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let base = basename_lower(rel_posix);
    let ext = ext_lower(rel_posix);
    let lines: Vec<&str> = content
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();

    // SEC-004 runs even in secrets-only test/docs trees.
    if has_ext(
        &ext,
        &[
            ".py", ".js", ".ts", ".json", ".yml", ".yaml", ".toml", ".ps1", ".sh", ".cmd", ".bat",
            ".spec",
        ],
    ) {
        for (i, line) in lines.iter().enumerate() {
            if !is_comment_line(line) && has_user_profile_path(line) {
                findings.push(Finding {
                    rule_id: "SEC-004".into(),
                    title: "Machine-specific user profile path hardcoded in repository".into(),
                    category: "secrets".into(),
                    severity: "low".into(),
                    cwe: "CWE-538".into(),
                    owasp: "A05:2021".into(),
                    file: rel_posix.into(),
                    line: i + 1,
                    detail: "Personal user paths leak operator usernames and break reproducible builds across machines.".into(),
                    remediation: "Resolve paths dynamically from environment variables, OS user directories, or project-relative roots.".into(),
                });
            }
        }
    }

    if secrets_only {
        return findings;
    }

    let push_finding = |out: &mut Vec<Finding>,
                        id: &str,
                        title: &str,
                        cat: &str,
                        sev: &str,
                        cwe: &str,
                        owasp: &str,
                        line: usize,
                        detail: String,
                        remediation: &str| {
        out.push(Finding {
            rule_id: id.into(),
            title: title.into(),
            category: cat.into(),
            severity: sev.into(),
            cwe: cwe.into(),
            owasp: owasp.into(),
            file: rel_posix.into(),
            line,
            detail,
            remediation: remediation.into(),
        });
    };

    // TB-001
    if has_ext(&ext, &[".py", ".js", ".ts", ".mjs", ".cjs", ".cs", ".go", ".rs"]) {
        let low = content.to_ascii_lowercase();
        let kdfs = [
            ["pbkdf", "2hmac"].concat(),
            ["pbkdf", "2_hmac"].concat(),
            ["fer", "net("].concat(),
            ["aes", "gcm("].concat(),
            ["createdecipher", "iv"].concat(),
            ["cryptojs.aes.", "decrypt"].concat(),
        ];
        let mats = [
            ["def _un", "mask"].concat(),
            ["function un", "mask"].concat(),
            ["_key", " = b"].concat(),
            ["_key", "=b"].concat(),
            ["_salt", " = b"].concat(),
            ["_salt", "=b"].concat(),
            ["_key", " = ("].concat(),
            ["_salt", " = ("].concat(),
        ];
        if kdfs.iter().any(|k| low.contains(k.as_str()))
            && mats.iter().any(|m| low.contains(m.as_str()))
        {
            let line = first_line_matching(&lines, |l| {
                let ll = l.to_ascii_lowercase();
                kdfs.iter().any(|k| ll.contains(k.as_str()))
            });
            push_finding(
                &mut findings, "TB-001",
                "Client-side embedded key derivation or obfuscated secret unpacking",
                "trust-boundary", "high", "CWE-321", "A02:2021", line,
                "Key derivation/decryption routine paired with embedded static key/salt material in client code.".into(),
                "Obfuscating key material in client code does not create a secret boundary. Move credentials to an authenticated server API or use user-supplied short-lived tokens.",
            );
        }
    }

    // TB-002
    if has_ext(&ext, &[".py", ".js", ".ts", ".cs", ".go", ".rs", ".java"]) {
        let low = content.to_ascii_lowercase();
        let has_hash = [
            ["pbkdf", "2_hmac"].concat(),
            "scrypt".into(),
            "bcrypt.checkpw".into(),
            "argon2".into(),
            "compare_digest".into(),
            "timingsafeequal".into(),
        ]
        .iter()
        .any(|k| low.contains(k.as_str()));
        let decls = [
            ["_pass", "words"].concat(),
            ["password_", "hash"].concat(),
            ["admin_", "hash"].concat(),
            ["dev_", "password"].concat(),
        ];
        if has_hash && is_hex64_literal(content) && decls.iter().any(|d| contains_word_ci(content, d)) {
            let line = first_line_matching(&lines, |l| decls.iter().any(|d| contains_word_ci(l, d)));
            push_finding(
                &mut findings, "TB-002",
                "Client-side hardcoded password digest or local privilege hash",
                "trust-boundary", "high", "CWE-259", "A07:2021", line,
                "Hardcoded password digest verified locally on the client.".into(),
                "Verify privileged roles on an authoritative backend and issue signed, short-lived session claims rather than verifying local password hashes inside client binaries.",
            );
        }
    }

    // TB-003
    if has_ext(&ext, &[".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".rs", ".cs", ".java", ".sh", ".ps1"]) {
        let v_key = ["ver", "ify"].concat();
        let rej_key = ["reject", "Unauthorized"].concat();
        let isv_key = ["Insecure", "SkipVerify"].concat();
        let node_tls = ["NODE_TLS_REJECT_", "UNAUTHORIZED"].concat();
        let fp = ["assert_", "fingerprint"].concat();
        for (i, line) in lines.iter().enumerate() {
            if is_comment_line(line) {
                continue;
            }
            let compact_line: String = line.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            let plain_scheme = compact_line.contains(&["scheme", "='plain'"].concat())
                || compact_line.contains(&["scheme", "=\"plain\""].concat())
                || compact_line.contains(&["scheme", ":'plain'"].concat())
                || compact_line.contains(&["scheme", ":\"plain\""].concat())
                || compact_line.contains(&["'scheme'", ":'plain'"].concat())
                || compact_line.contains(&["'scheme'", ":\"plain\""].concat())
                || compact_line.contains(&["\"scheme\"", ":\"plain\""].concat())
                || compact_line.contains(&["\"scheme\"", ":'plain'"].concat());
            let other = has_kv_flag(line, &rej_key, "false", false)
                || has_kv_flag(line, &isv_key, "true", false)
                || line.contains(&format!("{node_tls}=0"))
                || line.contains(&format!("{node_tls}=\"0\""))
                || line.contains(&format!("{node_tls}='0'"))
                || plain_scheme;
            let vfalse = has_kv_flag(line, &v_key, "False", false);
            if other {
                push_finding(
                    &mut findings, "TB-003",
                    "TLS certificate verification disabled or insecure plaintext crypto fallback",
                    "trust-boundary", "high", "CWE-295", "A02:2021", i + 1,
                    "TLS verification bypass or plaintext fallback weakens transport/storage confidentiality and integrity.".into(),
                    "Enforce strict TLS certificate verification and fail closed instead of falling back to plaintext storage when OS keystores (DPAPI/Keychain) are unavailable.",
                );
            } else if vfalse {
                let start = i.saturating_sub(12);
                let end = (i + 4).min(lines.len());
                if !lines[start..end].iter().any(|l| contains_word_ci(l, &fp)) {
                    push_finding(
                        &mut findings, "TB-003",
                        "TLS certificate verification disabled or insecure plaintext crypto fallback",
                        "trust-boundary", "high", "CWE-295", "A02:2021", i + 1,
                        "TLS verification bypass or plaintext fallback weakens transport/storage confidentiality and integrity.".into(),
                        "Enforce strict TLS certificate verification and fail closed instead of falling back to plaintext storage when OS keystores (DPAPI/Keychain) are unavailable.",
                    );
                }
            }
        }
    }

    // TB-004
    if has_ext(&ext, &[".py", ".js", ".ts", ".go", ".rs", ".cs"]) {
        let accept = ["accepting unsigned", " manifest"].concat();
        let skip_s = ["skip", "Signature"].concat();
        let ver_s = ["verify", "Signature"].concat();
        let allow_u = ["allow", "Unsigned"].concat();
        for (i, line) in lines.iter().enumerate() {
            if is_comment_line(line) {
                continue;
            }
            if line.to_ascii_lowercase().contains(&accept)
                || has_kv_flag(line, &skip_s, "true", true)
                || has_kv_flag(line, &ver_s, "false", true)
                || has_kv_flag(line, &allow_u, "true", true)
            {
                push_finding(
                    &mut findings, "TB-004",
                    "Unsigned release manifest or update bypass permitted",
                    "trust-boundary", "high", "CWE-494", "A08:2021", i + 1,
                    "Updater or manifest loader explicitly permits unsigned artifacts.".into(),
                    "Require cryptographic signature verification (Ed25519 / Authenticode / Sigstore) unconditionally on every update feed and remove unsigned exemptions.",
                );
            }
        }
    }

    // TB-005
    if has_ext(&ext, &[".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".cs"]) {
        let qp = ["query_params", ".get("].concat();
        let rq = ["req.query", "."].concat();
        let needles = [
            format!("{qp}\"k\")"), format!("{qp}'k')"),
            format!("{qp}\"token\")"), format!("{qp}'token')"),
            format!("{qp}\"api_key\")"), format!("{qp}'api_key')"),
            format!("{qp}\"auth\")"), format!("{qp}'auth')"),
            format!("{qp}\"secret\")"), format!("{qp}'secret')"),
            format!("{rq}token"), format!("{rq}api_key"), format!("{rq}apiKey"), format!("{rq}auth"),
            ["?k=", "${"].concat(), ["&k=", "${"].concat(),
            ["?token=", "${"].concat(), ["&token=", "${"].concat(),
            ["?api_key=", "${"].concat(), ["&api_key=", "${"].concat(),
            ["?access_token=", "${"].concat(), ["&access_token=", "${"].concat(),
            ["?k=", "{"].concat(), ["&k=", "{"].concat(),
            ["?token=", "{"].concat(), ["&token=", "{"].concat(),
        ];
        for (i, line) in lines.iter().enumerate() {
            if !is_comment_line(line) && needles.iter().any(|n| line.contains(n.as_str())) {
                push_finding(
                    &mut findings, "TB-005",
                    "Session or API token passed in URL query parameter",
                    "trust-boundary", "medium", "CWE-598", "A07:2021", i + 1,
                    "Credentials in URL query strings leak into browser history, WebView profiles, Referer headers, and access logs.".into(),
                    "Pass session tokens exclusively via HttpOnly SameSite=Strict cookies or Authorization/custom headers injected over an isolated bridge.",
                );
            }
        }
    }

    // TB-006
    if has_ext(&ext, &[".py", ".js", ".ts", ".mjs", ".cjs"]) {
        let is_fastapi = has_call(content, &["Fast", "API"].concat());
        let docs_keys = [["docs_", "url"].concat(), ["openapi_", "url"].concat(), ["redoc_", "url"].concat()];
        let dbg_decl = ["DEB", "UG"].concat();
        for (i, line) in lines.iter().enumerate() {
            if is_comment_line(line) {
                continue;
            }
            let dbg_assign = line.starts_with(&dbg_decl) && has_kv_flag(line, &dbg_decl, "True", false);
            let app_run = line.contains("app.run(") && has_kv_flag(line, &["deb", "ug"].concat(), "True", false);
            let docs_hit = is_fastapi
                && !line.contains("get_swagger_ui_html(")
                && !line.contains("get_redoc_html(")
                && docs_keys.iter().any(|k| {
                    line.contains(&format!("{k}=\""))
                        || line.contains(&format!("{k} = \""))
                        || line.contains(&format!("{k}='"))
                        || line.contains(&format!("{k} = '"))
                });
            if dbg_assign || app_run || docs_hit {
                push_finding(
                    &mut findings, "TB-006",
                    "API documentation / OpenAPI schema or debug server enabled unconditionally",
                    "trust-boundary", "medium", "CWE-215", "A05:2021", i + 1,
                    "Production builds that expose OpenAPI/Swagger or debug mode disclose full route contracts, schemas, and internal stack traces.".into(),
                    "Gate docs_url, openapi_url, and debug flags behind an explicit development-only environment check and force them off in frozen/production builds.",
                );
            }
        }
    }

    // TB-007
    if has_ext(&ext, &[".py", ".js", ".ts", ".mjs", ".cjs"]) {
        let p_load = ["pic", "kle.load("].concat();
        let p_loads = ["pic", "kle.loads("].concat();
        let p_dumps = ["pic", "kle.dumps("].concat();
        let m_loads = ["mar", "shal.loads("].concat();
        let new_fn = ["new Func", "tion("].concat();
        let sub_prefix = ["subpro", "cess."].concat();
        let shell_true = ["sh", "ell"].concat();
        for (i, line) in lines.iter().enumerate() {
            if is_comment_line(line) {
                continue;
            }
            let pickle_hit = (line.contains(&p_load) || line.contains(&p_loads)) && !line.contains(&p_dumps);
            let sub_hit = line.contains(&sub_prefix) && has_kv_flag(line, &shell_true, "True", false);
            if pickle_hit
                || is_unsafe_yaml_load(line)
                || line.contains(&m_loads)
                || is_unsafe_eval_call(line)
                || line.contains(&new_fn)
                || sub_hit
            {
                push_finding(
                    &mut findings, "TB-007",
                    "Unsafe deserialization or dynamic code execution",
                    "trust-boundary", "high", "CWE-502", "A08:2021", i + 1,
                    "Unsafe deserialization, eval, or shell=True enables arbitrary code/command execution on untrusted input.".into(),
                    "Use JSON or yaml.safe_load, pass argument arrays to subprocess with shell=False, and remove eval/new Function calls.",
                );
            }
        }
    }

    // TB-008
    if has_ext(&ext, &[".py", ".js", ".ts", ".go", ".rs", ".cs"]) {
        let compact: String = content.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let ao = ["allow_", "origins"].concat();
        let ac = ["allow_", "credentials"].concat();
        let wild = compact.contains(&format!("{ao}=[\"*\"]"))
            || compact.contains(&format!("{ao}=['*']"))
            || compact.contains(&["ori", "gin:\"*\""].concat())
            || compact.contains(&["ori", "gin:'*'"].concat());
        let creds = compact.contains(&format!("{ac}=True"))
            || compact.contains(&["cred", "entials:true"].concat());
        if wild && creds {
            let line = first_line_matching(&lines, |l| l.contains("allow_origins") || l.contains("origin:"));
            push_finding(
                &mut findings, "TB-008",
                "Wildcard CORS origin combined with credentials",
                "trust-boundary", "high", "CWE-942", "A05:2021", line,
                "Wildcard CORS policy paired with credentials enabled exposes authenticated endpoints to cross-origin callers.".into(),
                "Restrict CORS origins to an explicit allowlist of trusted origins and disable credentials for public endpoints.",
            );
        }
    }

    // TB-009
    if has_ext(&ext, &[".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".cs", ".java"]) {
        for (i, line) in lines.iter().enumerate() {
            if !is_comment_line(line) && has_sql_interpolation(line) {
                push_finding(
                    &mut findings, "TB-009",
                    "Dynamic SQL query constructed via string interpolation or formatting",
                    "trust-boundary", "high", "CWE-89", "A03:2021", i + 1,
                    "Interpolating variables directly into SQL statements risks SQL injection.".into(),
                    "Use parameterized queries/prepared statements (`?`, `%s`, `$1`) and never concatenate untrusted values into SQL text.",
                );
            }
        }
    }

    // TB-010
    if has_ext(&ext, &[".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".rs", ".cs", ".java"]) {
        let weak_pats = [
            ["mode_", "ecb"].concat(),
            ["modes.", "ecb"].concat(),
            ["ciphermode.", "ecb"].concat(),
            ["aes-128-", "ecb"].concat(),
            ["aes-192-", "ecb"].concat(),
            ["aes-256-", "ecb"].concat(),
        ];
        for (i, line) in lines.iter().enumerate() {
            if is_comment_line(line) {
                continue;
            }
            let low = line.to_ascii_lowercase();
            let ecb = weak_pats.iter().any(|p| low.contains(p.as_str()));
            let weak_hash = (low.contains("md5(") || low.contains("sha1("))
                && ["password", "passwd", "secret", "token"].iter().any(|w| low.contains(w));
            if ecb || weak_hash {
                push_finding(
                    &mut findings, "TB-010",
                    "Weak cryptographic primitive (MD5/SHA-1 password hash or AES-ECB mode)",
                    "trust-boundary", "medium", "CWE-327", "A02:2021", i + 1,
                    "AES-ECB leaks plaintext block patterns and unsalted MD5/SHA-1 is broken for password or secret hashing.".into(),
                    "Use authenticated encryption (AES-GCM or ChaCha20-Poly1305) and memory-hard KDFs (Argon2id or scrypt/PBKDF2-HMAC-SHA256) for credentials.",
                );
            }
        }
    }

    // TB-011
    if has_ext(&ext, &[".py", ".js", ".ts", ".mjs", ".cjs"]) {
        let env_calls = [
            ["os.env", "iron.get"].concat(),
            ["os.get", "env"].concat(),
            "process.env[".into(),
        ];
        const FLAGS: &[&str] = &[
            "dev_ntids", "admin_ntids", "skip_auth", "disable_auth", "bypass_auth",
            "auth_mode", "local_auth", "offline_auth", "allow_debugger", "jenkins_ntid",
            "no_jenkins", "fake_user", "impersonate", "skip_verify", "disable_verify",
            "no_verify", "disable_integrity", "disable_protect", "skip_seal",
        ];
        for (i, line) in lines.iter().enumerate() {
            if is_comment_line(line) {
                continue;
            }
            let low = line.to_ascii_lowercase();
            if env_calls.iter().any(|c| low.contains(c.as_str()))
                && FLAGS.iter().any(|f| low.contains(f))
            {
                let start = i.saturating_sub(4);
                let end = (i + 2).min(lines.len());
                let gated = lines[start..end].iter().any(|w| {
                    let wl = w.to_ascii_lowercase();
                    contains_word_ci(&wl, "frozen")
                        || contains_word_ci(&wl, "is_frozen")
                        || contains_word_ci(&wl, "is_prod")
                        || contains_word_ci(&wl, "node_env")
                        || contains_word_ci(&wl, "production")
                });
                if !gated {
                    push_finding(
                        &mut findings, "TB-011",
                        "Environment variable privilege or security override not gated off in production builds",
                        "trust-boundary", "high", "CWE-807", "A07:2021", i + 1,
                        "Security-sensitive environment override is read without gating it off in frozen/production builds.".into(),
                        "Guard developer/test environment overrides behind `not paths.frozen()` / `not getattr(sys, 'frozen', False)` (or `NODE_ENV !== 'production'`) so end users cannot spoof roles or disable controls.",
                    );
                }
            }
        }
    }

    // PKG-001
    let is_bundler_cfg = [
        "vite.config.", "webpack.config.", "rollup.config.", "esbuild.config.",
        "next.config.", "nuxt.config.", "tsconfig.config.",
    ]
    .iter()
    .any(|p| base.contains(p));
    let is_tsconfig = base.starts_with("tsconfig") && base.ends_with(".json");
    if is_bundler_cfg || is_tsconfig {
        let mut applies = true;
        if is_tsconfig {
            let compact: String = content.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            if compact.contains("\"noEmit\":true") {
                applies = false;
            } else {
                let dir = rel_posix.rfind('/').map(|p| &rel_posix[..=p]).unwrap_or("");
                if ctx.file_list.iter().any(|rel| {
                    if let Some(rest) = rel.strip_prefix(dir) {
                        if !rest.contains('/') {
                            let rl = rest.to_ascii_lowercase();
                            return [
                                "vite.config.", "webpack.config.", "rollup.config.",
                                "esbuild.config.", "next.config.", "nuxt.config.",
                                "rspack.config.", "tsup.config.",
                            ]
                            .iter()
                            .any(|b| rl.starts_with(b));
                        }
                    }
                    false
                }) {
                    applies = false;
                }
            }
        }
        if applies {
            for (i, line) in lines.iter().enumerate() {
                if is_comment_line(line) {
                    continue;
                }
                let compact: String = line.chars().filter(|c| !c.is_ascii_whitespace()).collect();
                let hit = compact.contains("sourcemap:true")
                    || compact.contains("\"sourcemap\":true")
                    || compact.contains("\"sourceMap\":true")
                    || compact.contains("sourceMap:true")
                    || compact.contains("sourcemap:'inline'")
                    || compact.contains("sourcemap:\"inline\"")
                    || compact.contains("sourcemap:'both'")
                    || compact.contains("sourcemap:\"both\"")
                    || compact.contains("sourcemap:'hidden'")
                    || compact.contains("sourcemap:\"hidden\"")
                    || compact.contains("devtool:'source-map'")
                    || compact.contains("devtool:\"source-map\"")
                    || compact.contains("devtool:'inline-source-map'")
                    || compact.contains("devtool:\"inline-source-map\"")
                    || compact.contains("devtool:'eval-source-map'")
                    || compact.contains("devtool:\"eval-source-map\"");
                if hit {
                    push_finding(
                        &mut findings, "PKG-001",
                        "Frontend sourcemaps enabled in production bundler config",
                        "packaging", "high", "CWE-540", "A05:2021", i + 1,
                        "Shipping JavaScript/TypeScript sourcemaps reconstructs full original frontend source code directly from production assets.".into(),
                        "Set sourcemap: false (or devtool: false) for shipped builds; if crash symbolication is needed, upload private sourcemaps to an internal collector and strip them from dist/.",
                    );
                }
            }
        }
    }

    // PKG-002
    if base.starts_with("vite.config.")
        && has_ext(&ext, &[".js", ".ts", ".mjs", ".cjs"])
    {
        let low = content.to_ascii_lowercase();
        let has_esbuild = low.contains("drop:") && low.contains("debugger");
        let has_terser = low.contains("drop_console:true") || low.contains("drop_console: true");
        let has_rolldown = (content.contains("dropConsole: true") || content.contains("dropConsole:true"))
            && (content.contains("dropDebugger: true") || content.contains("dropDebugger:true"));
        if !has_esbuild && !has_terser && !has_rolldown {
            push_finding(
                &mut findings, "PKG-002",
                "Vite/esbuild production config does not strip console or debugger statements",
                "packaging", "low", "CWE-489", "A05:2021", 1,
                "Vite production build retains console logs and debugger statements unless esbuild.drop or Rolldown minify.compress.dropConsole/dropDebugger is configured.".into(),
                "Configure `esbuild: { drop: ['console', 'debugger'] }` (or `rolldownOptions.output.minify.compress: { dropConsole: true, dropDebugger: true }` on Vite 8+) to strip noisy diagnostics from production bundles.",
            );
        }
    }

    // PKG-003 & PKG-010
    if ext == ".spec" && has_call(content, "Analysis") {
        let line = first_line_matching(&lines, |l| has_call(l, "Analysis"));
        let low = content.to_ascii_lowercase();
        let aot = [
            ["nui", "tka"].concat(),
            ["cyt", "hon"].concat(),
            ".pyd".into(),
            "compiled".into(),
        ];
        if !aot.iter().any(|k| low.contains(k.as_str())) {
            push_finding(
                &mut findings, "PKG-003",
                "PyInstaller build spec without native AOT compilation gate",
                "packaging", "medium", "CWE-656", "A05:2021", line,
                "PyInstaller bundles Python modules as readable .pyc bytecode archives (PyInstaller 6+ removed bytecode encryption).".into(),
                "Compile proprietary Python packages to native extensions or standalone binaries via Nuitka (--standalone --no-pyi-file --python-flag=no_docstrings) or Cython, and gate releases on product_bytecode == 0.",
            );
        }
        if !has_kv_flag(content, "optimize", "2", false) {
            push_finding(
                &mut findings, "PKG-010",
                "PyInstaller build spec does not enable optimize=2 bytecode stripping",
                "packaging", "low", "CWE-489", "A05:2021", line,
                "PyInstaller Analysis() omits `optimize=2`, leaving docstrings and assert statements inside bundled entry scripts and PYZ bytecode.".into(),
                "Set `optimize=2` in `Analysis(...)` to strip docstrings and asserts from bundled entry scripts and PYZ archives.",
            );
        }
    }

    // PKG-004
    if has_ext(&ext, &[".js", ".ts", ".mjs", ".cjs", ".json"]) {
        let ni = ["node", "Integration"].concat();
        let ci = ["context", "Isolation"].concat();
        let ws = ["web", "Security"].concat();
        let ar = ["allowRunning", "InsecureContent"].concat();
        let asar = ["\"as", "ar\""].concat();
        for (i, line) in lines.iter().enumerate() {
            if is_comment_line(line) {
                continue;
            }
            let compact: String = line.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            if has_kv_flag(line, &ni, "true", false)
                || has_kv_flag(line, &ci, "false", false)
                || has_kv_flag(line, &ws, "false", false)
                || has_kv_flag(line, &ar, "true", false)
                || compact.contains(&format!("{asar}:false"))
            {
                push_finding(
                    &mut findings, "PKG-004",
                    "Insecure Electron BrowserWindow or packaging configuration",
                    "packaging", "critical", "CWE-749", "A05:2021", i + 1,
                    "Weak Electron webPreferences or disabled ASAR exposes Node.js primitives to renderer XSS and ships unpackaged source.".into(),
                    "Enforce contextIsolation: true, nodeIntegration: false, sandbox: true, webSecurity: true, ASAR integrity checks, and Electron Fuses in production builds.",
                );
            }
        }
    }

    // PKG-005
    if base == "cargo.toml" {
        let has_pkg = content.lines().any(|l| l.trim_start().starts_with("[package]"));
        let has_ws = content.lines().any(|l| l.trim_start().starts_with("[workspace]"));
        if (has_pkg || has_ws) && (has_ws || !is_cargo_workspace_member(rel_posix, ctx)) {
            let sec = toml_section(content, "profile.release");
            let has_strip = sec
                .as_ref()
                .is_some_and(|(_, b)| b.lines().any(|l| l.trim_start().starts_with("strip") && l.contains('=')));
            let has_lto = sec
                .as_ref()
                .is_some_and(|(_, b)| b.lines().any(|l| l.trim_start().starts_with("lto") && l.contains('=')));
            if !(has_strip && has_lto) {
                let mut missing = Vec::new();
                if !has_strip {
                    missing.push("`strip`");
                }
                if !has_lto {
                    missing.push("`lto`");
                }
                let line = sec
                    .map(|(ln, _)| ln)
                    .unwrap_or_else(|| first_line_matching(&lines, |l| l.trim_start().starts_with("[package]") || l.trim_start().starts_with("[workspace]")));
                push_finding(
                    &mut findings, "PKG-005",
                    "Rust Cargo.toml release profile missing symbol strip or LTO hardening",
                    "packaging", "low", "CWE-489", "A05:2021", line,
                    format!("Cargo.toml `[profile.release]` does not set {}, shipping full symbol tables or unoptimized release binaries.", missing.join(" and ")),
                    "Configure `[profile.release]` with `strip = true`, `lto = true`, `codegen-units = 1`, and `panic = \"abort\"` for hardened release builds.",
                );
            }
        }
    }

    // PKG-006
    if has_ext(&ext, &[".sh", ".bash", ".yml", ".yaml", ".dockerfile", ".ps1"])
        || base == "dockerfile"
        || base == "makefile"
    {
        let curl = ["cu", "rl "].concat();
        let wget = ["wg", "et "].concat();
        let iwr = ["iw", "r "].concat();
        for (i, line) in lines.iter().enumerate() {
            if is_comment_line(line) {
                continue;
            }
            let low = line.to_ascii_lowercase();
            let pipe_sh = (low.contains(&curl) || low.contains(&wget))
                && low.split('|').skip(1).any(|rhs| {
                    let t = rhs.trim_start();
                    let t = t.strip_prefix("sudo ").unwrap_or(t).trim_start();
                    t == "sh" || t.starts_with("sh ") || t == "bash" || t.starts_with("bash ")
                });
            let iwr_iex = low.contains(&iwr) && low.contains("| iex");
            let iex_obj = low.contains("invoke-expression((new-object")
                || low.contains("invoke-expression ((new-object");
            if pipe_sh || iwr_iex || iex_obj {
                push_finding(
                    &mut findings, "PKG-006",
                    "Unverified curl-pipe-shell supply-chain command in scripts or CI",
                    "packaging", "high", "CWE-494", "A08:2021", i + 1,
                    "Piping remote network scripts straight into a shell skips checksum and signature verification.".into(),
                    "Download version-pinned release artifacts, verify SHA-256 digests or signatures, and then execute.",
                );
            }
        }
    }

    // PKG-007
    if ext == ".dockerfile" || base == "dockerfile" || base.starts_with("dockerfile.") {
        for (i, line) in lines.iter().enumerate() {
            let t = line.trim_start();
            if t.len() > 5 && t.as_bytes()[..5].eq_ignore_ascii_case(b"FROM ") {
                let img = t[5..].split_whitespace().next().unwrap_or("");
                if img.to_ascii_lowercase().ends_with(":latest") {
                    push_finding(
                        &mut findings, "PKG-007",
                        "Floating container base image tag (:latest) in Dockerfile",
                        "packaging", "low", "CWE-1104", "A08:2021", i + 1,
                        "Using `:latest` breaks build reproducibility and can pull unreviewed upstream changes into release images.".into(),
                        "Pin container base images to an explicit version tag and immutable SHA-256 digest (`image:tag@sha256:...`).",
                    );
                }
            }
        }
    }

    // PKG-008
    if has_ext(&ext, &[".py", ".sh", ".ps1", ".cmd", ".bat", ".yml", ".yaml"]) {
        let low = content.to_ascii_lowercase();
        let n_word = ["nui", "tka"].concat();
        let invokes = low.contains(&format!("\"{n_word}\""))
            || low.contains(&format!("'{n_word}'"))
            || low.contains(&format!("-m {n_word}"))
            || low.contains(&format!("{n_word} --"));
        let rel_flags = [
            ["--mo", "de=package"].concat(),
            ["--stand", "alone"].concat(),
            ["--mod", "ule"].concat(),
            ["--one", "file"].concat(),
        ];
        if invokes && rel_flags.iter().any(|f| low.contains(f.as_str())) {
            let mut missing = Vec::new();
            if !content.contains("--no-pyi-file") {
                missing.push("--no-pyi-file");
            }
            if !content.contains("no_docstrings") {
                missing.push("--python-flag=no_docstrings");
            }
            if !content.contains("no_asserts") {
                missing.push("--python-flag=no_asserts");
            }
            if !content.contains("--lto=yes") {
                missing.push("--lto=yes");
            }
            if !missing.is_empty() {
                let line = first_line_matching(&lines, |l| {
                    let ll = l.to_ascii_lowercase();
                    rel_flags.iter().any(|f| ll.contains(f.as_str()))
                });
                push_finding(
                    &mut findings, "PKG-008",
                    "Nuitka build invocation missing anti-reverse-engineering flags",
                    "packaging", "medium", "CWE-489", "A05:2021", line,
                    format!("Nuitka build omits recommended hardening flag(s): {}.", missing.join(", ")),
                    "Pass `--lto=yes --no-pyi-file --python-flag=no_docstrings --python-flag=no_asserts` to Nuitka (plus MSVC `/guard:cf /OPT:REF /OPT:ICF /DEBUG:NONE`) to strip metadata and flatten native call graphs without breaking runtime dataclass/FastAPI annotations.",
                );
            }
        }
    }

    // PKG-009
    if base == "__init__.py" {
        let parts: Vec<&str> = rel_posix.split('/').collect();
        let depth_ok = parts.len() == 2
            || (parts.len() == 3
                && matches!(
                    parts[0].to_ascii_lowercase().as_str(),
                    "src" | "server" | "packages" | "lib"
                ));
        if depth_ok {
            let pkg_name = parts[parts.len() - 2];
            let pkg_dir = parts[..parts.len() - 1].join("/");
            let mode_flag = ["--mo", "de=package"].concat();
            let has_builder = ctx.file_list.iter().any(|rel| {
                if !(rel.ends_with(".py") || rel.ends_with(".sh") || rel.ends_with(".ps1")) {
                    return false;
                }
                let Some(txt) = (ctx.read_text)(rel) else {
                    return false;
                };
                if !txt.contains(&mode_flag) {
                    return false;
                }
                txt.contains(&format!("\"{pkg_dir}\""))
                    || txt.contains(&format!("'{pkg_dir}'"))
                    || txt.contains(&format!("--include-package={pkg_name}"))
            });
            if has_builder {
                let guarded = content.contains("__compiled__")
                    && (content.contains("enforce_compiled_host")
                        || content.contains("sys.frozen")
                        || content.contains("_MEIPASS")
                        || (content.contains("getattr(") && content.contains("frozen")));
                if !guarded {
                    push_finding(
                        &mut findings, "PKG-009",
                        "Nuitka-compiled Python package missing frozen-host import guard",
                        "packaging", "high", "CWE-656", "A05:2021", 1,
                        format!("Compiled package '{pkg_name}' ({rel_posix}) lacks a __compiled__ frozen-host guard, allowing external Python processes to import its .pyd directly."),
                        "Guard compiled package `__init__.py` under `if \"__compiled__\" in globals():` to verify `sys.frozen`, PyInstaller's `FrozenImporter`, real executable path (`GetModuleFileNameW`), and Ed25519 manifest integrity before initializing.",
                    );
                }
            }
        }
    }

    // RT-001
    if has_ext(&ext, &[".py", ".js", ".ts", ".go", ".rs"]) {
        let zero_ip = ["0.0.", "0.0"].concat();
        for (i, line) in lines.iter().enumerate() {
            if is_comment_line(line) || !line.contains(&zero_ip) {
                continue;
            }
            if has_kv_flag(line, "host", &format!("\"{zero_ip}\""), false)
                || has_kv_flag(line, "host", &format!("'{zero_ip}'"), false)
                || line.contains("listen(")
                || line.contains("uvicorn.run(")
            {
                push_finding(
                    &mut findings, "RT-001",
                    "Local backend bound to all network interfaces (0.0.0.0)",
                    "runtime", "medium", "CWE-668", "A05:2021", i + 1,
                    "Binding a local tool or desktop companion API to 0.0.0.0 exposes it to the LAN instead of loopback only.".into(),
                    "Bind local desktop/CLI services strictly to 127.0.0.1 with an ephemeral port and per-session authentication header.",
                );
            }
        }
    }

    // RT-002
    if has_ext(&ext, &[".py", ".js", ".ts", ".mjs", ".cjs", ".cs", ".rs"]) {
        let open_dt = ["openDev", "Tools"].concat();
        let rdp = ["--remote-debugging-", "port"].concat();
        let dt_key = ["dev", "Tools"].concat();
        for (i, line) in lines.iter().enumerate() {
            if is_comment_line(line) {
                continue;
            }
            let rdp_hit = line.find(&rdp).is_some_and(|p| {
                let tail = line[p + rdp.len()..].trim_start();
                let tail = tail.strip_prefix('=').unwrap_or(tail).trim_start();
                tail.as_bytes().first().is_some_and(u8::is_ascii_digit)
            });
            if has_call(line, &open_dt)
                || line.contains(&format!("webContents.{open_dt}"))
                || rdp_hit
                || has_kv_flag(line, &dt_key, "true", false)
            {
                push_finding(
                    &mut findings, "RT-002",
                    "Remote debugging or DevTools flag enabled in application code",
                    "runtime", "high", "CWE-489", "A05:2021", i + 1,
                    "Exposed DevTools/CDP endpoints allow local processes to attach, inspect runtime state, and capture session credentials.".into(),
                    "Disable DevTools and strip inherited Chromium/WebView2 remote-debugging environment arguments in packaged production builds.",
                );
            }
        }
    }

    // RT-003
    if ext == ".py" {
        let tf = ["tar", "file"].concat();
        let zf = ["zip", "file"].concat();
        let ea = [".extract", "all("].concat();
        for (i, line) in lines.iter().enumerate() {
            if !is_comment_line(line)
                && (contains_word_ci(line, &tf) || contains_word_ci(line, &zf))
                && line.contains(&ea)
            {
                push_finding(
                    &mut findings, "RT-003",
                    "Archive extraction without explicit path-traversal validation",
                    "runtime", "high", "CWE-22", "A01:2021", i + 1,
                    "Calling extractall() without validating resolved destination paths can allow Zip Slip directory traversal.".into(),
                    "Validate every archive member path resolves inside the target root (or pass filter='data' on Python 3.12+ tarfile) before extracting.",
                );
            }
        }
    }

    // RT-005
    if has_ext(&ext, &[".py", ".js", ".ts", ".mjs", ".cjs"]) {
        let jr = ["JSON", "Response("].concat();
        let tb = ["trace", "back.format_exc"].concat();
        for (i, line) in lines.iter().enumerate() {
            if is_comment_line(line) {
                continue;
            }
            let py_hit = line.contains(&jr) && line.contains(&tb);
            let js_hit = (line.contains("res.send(") || line.contains("res.json("))
                && (line.contains("err.stack") || line.contains("error.stack"));
            if py_hit || js_hit {
                push_finding(
                    &mut findings, "RT-005",
                    "Raw exception stack trace returned in HTTP response body",
                    "runtime", "medium", "CWE-209", "A05:2021", i + 1,
                    "Returning raw stack traces to API callers leaks internal file paths, framework versions, and code structure.".into(),
                    "Write full stack traces only to local server logs and return a generic error identifier or concise user-safe message.",
                );
            }
        }
    }

    // RT-006
    if ext == ".py" {
        let wv_start = ["web", "view.start"].concat();
        let wv_win = ["web", "view.create_window"].concat();
        if has_call(content, &wv_start) {
            let line = first_line_matching(&lines, |l| has_call(l, &wv_start));
            if let Some(pos) = content.find(&format!("{wv_start}(")) {
                let after = &content[pos + wv_start.len() + 1..];
                let end = after.find(')').unwrap_or(after.len()).min(200);
                if has_kv_flag(slice_prefix_bytes(after, end), &["deb", "ug"].concat(), "True", false) {
                    push_finding(
                        &mut findings, "RT-006",
                        "Desktop WebView launcher missing remote-debugging env sanitization or per-session IPC token",
                        "runtime", "medium", "CWE-306", "A07:2021", line,
                        "pywebview started with debug=True, enabling WebView2 DevTools in packaged runs.".into(),
                        "Force `webview.start(..., debug=False)`, strip inherited `--remote-debugging-port/--remote-debugging-pipe` from `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, and mint a random per-launch session token validated via header or HttpOnly cookie.",
                    );
                }
            }
            let low = content.to_ascii_lowercase();
            let sanitizes = content.contains("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS")
                || has_call(content, "allow_autoplay")
                || low.contains("sanitize_webview");
            if !sanitizes {
                push_finding(
                    &mut findings, "RT-006",
                    "Desktop WebView launcher missing remote-debugging env sanitization or per-session IPC token",
                    "runtime", "medium", "CWE-306", "A07:2021", line,
                    "Desktop WebView launcher does not sanitize inherited WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS remote-debugging flags.".into(),
                    "Force `webview.start(..., debug=False)`, strip inherited `--remote-debugging-port/--remote-debugging-pipe` from `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, and mint a random per-launch session token validated via header or HttpOnly cookie.",
                );
            }
            let serves_api = ["uvicorn", "create_app", "start_in_background", "127.0.0.1", "localhost", "http://"]
                .iter()
                .any(|k| low.contains(k));
            let static_html_only = !serves_api
                && content.find(&format!("{wv_win}(")).is_some_and(|p| {
                    let after = &content[p + wv_win.len() + 1..];
                    let end = after.find(')').unwrap_or(after.len()).min(300);
                    let window_args = slice_prefix_bytes(after, end);
                    window_args.contains("html=") || window_args.contains("html =")
                });
            let has_token = content.contains("session_token")
                || content.contains("token_urlsafe")
                || content.contains("token_hex");
            if !static_html_only && !has_token {
                push_finding(
                    &mut findings, "RT-006",
                    "Desktop WebView launcher missing remote-debugging env sanitization or per-session IPC token",
                    "runtime", "medium", "CWE-306", "A07:2021", line,
                    "Desktop WebView launcher starts a local API without minting a per-session IPC token.".into(),
                    "Force `webview.start(..., debug=False)`, strip inherited `--remote-debugging-port/--remote-debugging-pipe` from `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, and mint a random per-launch session token validated via header or HttpOnly cookie.",
                );
            }
        }
    }

    // RT-007
    if has_ext(&ext, &[".py", ".cs", ".cpp", ".c", ".rs", ".go"]) {
        let active_lines: Vec<(usize, &str)> = lines
            .iter()
            .enumerate()
            .filter(|(_, l)| !is_comment_line(l))
            .map(|(i, l)| (i + 1, *l))
            .collect();
        if !active_lines.is_empty() {
            let active_text = active_lines
                .iter()
                .map(|(_, l)| *l)
                .collect::<Vec<&str>>()
                .join("\n");
            let active_low = active_text.to_ascii_lowercase();
            let rt7_title = "Invasive Windows process DACL restriction or unsafe anti-debug kernel call";
            let rt7_rem = "Remove invasive Windows process DACL restrictions and kernel anti-debug thread hooks from CLR/WebView/multi-process desktop apps. Prefer native AOT compilation, signed SHA-256 manifests, loopback per-session tokens, and Authenticode signing; if a native-only app explicitly opts into DACL hardening, preserve PROCESS_DUP_HANDLE (0x0040) and PROCESS_QUERY_LIMITED_INFORMATION (0x1000), apply strictly after runtime init, and smoke-test live GUI + child-worker spawn + updater shutdown.";

            let ssi = ["SetSecurity", "Info"].concat();
            let skos = ["SetKernelObject", "Security"].concat();
            let dacl_ctx = active_text.contains(&["GetCurrent", "Process"].concat())
                || active_text.contains(&["SE_KERNEL_", "OBJECT"].concat())
                || active_text.contains(&["DACL_SECURITY_", "INFORMATION"].concat())
                || active_text.contains(&["GetSecurityDescriptor", "Dacl"].concat())
                || active_low.contains("0x80000004")
                || active_low.contains("0x00101401");
            if dacl_ctx {
                if let Some((line_no, _)) = active_lines
                    .iter()
                    .find(|(_, l)| has_call(l, &ssi) || has_call(l, &skos))
                {
                    push_finding(
                        &mut findings, "RT-007", rt7_title,
                        "runtime", "medium", "CWE-703", "A04:2021", *line_no,
                        "Restricting the current Windows process DACL via SetSecurityInfo / SetKernelObjectSecurity risks crashing .NET CLR/pythonnet initialization (PROCESS_VM_READ) and breaking multiprocessing/child-worker handle duplication with WinError 5 (PROCESS_DUP_HANDLE).".into(),
                        rt7_rem,
                    );
                }
            }

            let gtc = ["GetThread", "Context"].concat();
            let gct = ["GetCurrent", "Thread"].concat();
            if let Some((line_no, _)) = active_lines
                .iter()
                .find(|(_, l)| has_call(l, &gtc) && has_call(l, &gct))
            {
                push_finding(
                    &mut findings, "RT-007", rt7_title,
                    "runtime", "medium", "CWE-703", "A04:2021", *line_no,
                    "Calling GetThreadContext on the running current thread via GetCurrentThread is undefined behavior per Win32 docs and risks corporate EDR false positives.".into(),
                    rt7_rem,
                );
            }

            let ntsit = ["NtSetInformation", "Thread"].concat();
            let hide_flag = ["ThreadHide", "FromDebugger"].concat();
            if let Some((line_no, _)) = active_lines.iter().find(|(_, l)| {
                if !has_call(l, &ntsit) {
                    return false;
                }
                let ll = l.to_ascii_lowercase();
                if ll.contains("0x11") || l.contains(&hide_flag) {
                    return true;
                }
                l.split(',').skip(1).any(|seg| seg.trim() == "17")
            }) {
                push_finding(
                    &mut findings, "RT-007", rt7_title,
                    "runtime", "medium", "CWE-703", "A04:2021", *line_no,
                    "Calling NtSetInformationThread with ThreadHideFromDebugger (0x11) sets an irreversible kernel thread flag that degrades crash diagnostics and risks stability issues on managed CLR/WebView desktop apps.".into(),
                    rt7_rem,
                );
            }
        }
    }

    findings
}
