import fs from "node:fs";
import path from "node:path";

const DIRECT_MANIFESTS = [
  "package.json",
  "plugin.json",
  "gemini-extension.json",
  ".claude-plugin/plugin.json",
  ".codex-plugin/plugin.json",
  ".cursor-plugin/plugin.json",
];

const MARKETPLACE_MANIFESTS = [
  ".claude-plugin/marketplace.json",
  ".agents/plugins/marketplace.json",
];

const SKILL_NAME_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const MD_LINK_RE = /!?\[[^\]]*\]\(([^)]+)\)/g;

function parseFrontmatter(markdown) {
  const lines = markdown.split(/\r?\n/);
  if (lines[0]?.trim() !== "---") {
    return { error: "missing opening --- frontmatter delimiter" };
  }
  let end = -1;
  for (let i = 1; i < lines.length; i += 1) {
    if (lines[i].trim() === "---") {
      end = i;
      break;
    }
  }
  if (end === -1) {
    return { error: "missing closing --- frontmatter delimiter" };
  }
  const fields = {};
  let currentKey = null;
  for (let i = 1; i < end; i += 1) {
    const line = lines[i];
    const match = /^([a-zA-Z0-9_-]+):\s*(.*)$/.exec(line);
    if (match) {
      currentKey = match[1];
      const val = match[2].trim();
      fields[currentKey] = val === ">-" || val === "|" ? "" : val.replace(/^["']|["']$/g, "");
    } else if (currentKey && /^\s+/.test(line)) {
      fields[currentKey] = `${fields[currentKey]} ${line.trim()}`.trim();
    }
  }
  return { fields, bodyLines: lines.slice(end + 1) };
}

function stripCodeFences(lines) {
  const out = [];
  let inFence = false;
  for (const line of lines) {
    const trimmed = line.trimStart();
    if (trimmed.startsWith("```") || trimmed.startsWith("~~~")) {
      inFence = !inFence;
      continue;
    }
    if (!inFence) {
      out.push(line);
    }
  }
  return out;
}

/**
 * Validate multi-harness manifests, skill frontmatter, Markdown links, and hooks JSON.
 */
// The directory portal refuses bundle text by word match; `claude plugin validate` does not reproduce that check.
export const DIRECTORY_TEXT_RULES = [
  ["install or download step", /install|download/i],
  ["package manager or shell tool", /\b(?:npm|npx|pnpm|yarn|bunx?|pip|pipx|uvx?|cargo|brew|apt|winget|choco|nuget|conda|curl|wget|git|docker\w*|shell)\b/i],
  ["variable", /\$[\w{(]/],
  ["settings or credentials name", /credential|keystore|keychain|secret service|dpapi|\bsettings\b/i],
  ["hook, MCP or AI agent wording", /\b(?:hooks?|mcp|agents?|sub-?agents?|dispatch\w*|spawn\w*)\b|SessionStart|PreToolUse|PostToolUse/i],
  ["command option", /(?:^|[\s`("])(?:--?[a-z][\w-]*|\/(?:[A-Z]{2,}|guard:)|@[\w-]+\/)/],
  ["character code", /&#?\w+;/],
  ["file name or address-like code", /\b[a-z][\w-]*\.[a-z]{2,}\b|\b(?:\d{1,3}\.){3}\d{1,3}\b|https?:\/\//i],
];

export function validatePluginRepository(rootDir) {
  const root = path.resolve(rootDir);
  const errors = [];
  const checks = [];

  const pkgPath = path.join(root, "package.json");
  if (!fs.existsSync(pkgPath)) {
    return { ok: false, checks: [], errors: ["package.json not found"] };
  }

  let pkg;
  try {
    pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  } catch (err) {
    return { ok: false, checks: [], errors: [`package.json invalid JSON: ${err.message}`] };
  }

  const expectedName = pkg.name;
  const expectedVersion = pkg.version;

  for (const rel of DIRECT_MANIFESTS) {
    const full = path.join(root, rel);
    if (!fs.existsSync(full)) {
      errors.push(`Missing manifest: ${rel}`);
      continue;
    }
    try {
      const data = JSON.parse(fs.readFileSync(full, "utf8"));
      if (data.name !== expectedName) {
        errors.push(`${rel}: name "${data.name}" does not match package.json "${expectedName}"`);
      }
      if (data.version !== expectedVersion) {
        errors.push(`${rel}: version "${data.version}" does not match package.json "${expectedVersion}"`);
      }
      if (data.logo && !fs.existsSync(path.join(root, data.logo))) {
        errors.push(`${rel}: referenced logo missing (${data.logo})`);
      }
      if (data.contextFileName && !fs.existsSync(path.join(root, data.contextFileName))) {
        errors.push(`${rel}: referenced contextFileName missing (${data.contextFileName})`);
      }
      checks.push(`manifest:${rel}`);
    } catch (err) {
      errors.push(`${rel}: invalid JSON (${err.message})`);
    }
  }

  if (pkg.pi && typeof pkg.pi === "object") {
    for (const field of ["extensions", "skills", "prompts", "themes"]) {
      const entries = pkg.pi[field];
      if (!Array.isArray(entries)) {
        continue;
      }
      for (const rel of entries) {
        if (typeof rel !== "string" || rel.startsWith("!") || rel.includes("*")) {
          continue;
        }
        if (!fs.existsSync(path.join(root, rel))) {
          errors.push(`package.json: pi.${field} path missing (${rel})`);
        } else {
          checks.push(`pi:${field}:${rel}`);
        }
      }
    }
    if (pkg.pi.changelogPath && !fs.existsSync(path.join(root, pkg.pi.changelogPath))) {
      errors.push(`package.json: pi.changelogPath missing (${pkg.pi.changelogPath})`);
    }
  }

  for (const rel of MARKETPLACE_MANIFESTS) {
    const full = path.join(root, rel);
    if (!fs.existsSync(full)) {
      errors.push(`Missing marketplace manifest: ${rel}`);
      continue;
    }
    try {
      const data = JSON.parse(fs.readFileSync(full, "utf8"));
      if (!Array.isArray(data.plugins) || data.plugins.length === 0) {
        errors.push(`${rel}: plugins array is missing or empty`);
      } else {
        const entry = data.plugins.find((p) => p.name === expectedName);
        if (!entry) {
          errors.push(`${rel}: no plugin entry named "${expectedName}"`);
        } else if (entry.version !== expectedVersion) {
          errors.push(`${rel}: entry version "${entry.version}" != "${expectedVersion}"`);
        }
      }
      checks.push(`marketplace:${rel}`);
    } catch (err) {
      errors.push(`${rel}: invalid JSON (${err.message})`);
    }
  }

  const hooksPath = path.join(root, "hooks", "hooks.json");
  if (fs.existsSync(hooksPath)) {
    try {
      const hooks = JSON.parse(fs.readFileSync(hooksPath, "utf8"));
      if (!hooks || typeof hooks.hooks !== "object" || hooks.hooks === null) {
        errors.push("hooks/hooks.json: missing top-level 'hooks' object");
      } else {
        for (const [event, groups] of Object.entries(hooks.hooks)) {
          if (!Array.isArray(groups)) {
            errors.push(`hooks/hooks.json: ${event} must be an array`);
            continue;
          }
          for (const group of groups) {
            for (const hook of Array.isArray(group?.hooks) ? group.hooks : []) {
              if (hook?.type !== "command" || typeof hook.command !== "string") {
                continue;
              }
              for (const ref of hook.command.matchAll(/\$\{CLAUDE_PLUGIN_ROOT\}\/([^"'\s]+)/g)) {
                if (!fs.existsSync(path.join(root, ref[1]))) {
                  errors.push(`hooks/hooks.json: ${event} command references missing file (${ref[1]})`);
                }
              }
            }
          }
        }
        checks.push("hooks:hooks/hooks.json");
      }
    } catch (err) {
      errors.push(`hooks/hooks.json: invalid JSON (${err.message})`);
    }
  }

  const rootHooksPath = path.join(root, "hooks.json");
  if (fs.existsSync(rootHooksPath)) {
    try {
      const rootHooks = JSON.parse(fs.readFileSync(rootHooksPath, "utf8"));
      if (!rootHooks || typeof rootHooks !== "object" || Array.isArray(rootHooks)) {
        errors.push("hooks.json: expected a top-level object mapping hook names to event configs");
      } else {
        for (const [hookName, cfg] of Object.entries(rootHooks)) {
          const startHooks = Array.isArray(cfg?.SessionStart) ? cfg.SessionStart : [];
          for (const entry of startHooks) {
            if (typeof entry?.command === "string") {
              for (const ref of entry.command.matchAll(/\.\/([^\s"']+)/g)) {
                if (!fs.existsSync(path.join(root, ref[1]))) {
                  errors.push(`hooks.json: ${hookName} command references missing file (${ref[1]})`);
                }
              }
            }
          }
        }
        checks.push("hooks:hooks.json");
      }
    } catch (err) {
      errors.push(`hooks.json: invalid JSON (${err.message})`);
    }
  }

  const cursorHooksPath = path.join(root, "hooks", "hooks-cursor.json");
  if (fs.existsSync(cursorHooksPath)) {
    try {
      const ch = JSON.parse(fs.readFileSync(cursorHooksPath, "utf8"));
      if (!ch || typeof ch.hooks !== "object" || !Array.isArray(ch.hooks.sessionStart)) {
        errors.push("hooks/hooks-cursor.json: missing hooks.sessionStart array");
      } else {
        for (const entry of ch.hooks.sessionStart) {
          if (typeof entry?.command === "string") {
            for (const ref of entry.command.matchAll(/\.\/([^\s"']+)/g)) {
              if (!fs.existsSync(path.join(root, ref[1]))) {
                errors.push(`hooks/hooks-cursor.json: command references missing file (${ref[1]})`);
              }
            }
          }
        }
        checks.push("hooks:hooks/hooks-cursor.json");
      }
    } catch (err) {
      errors.push(`hooks/hooks-cursor.json: invalid JSON (${err.message})`);
    }
  }

  const skillsDir = path.join(root, "skills");
  if (!fs.existsSync(skillsDir)) {
    errors.push("Missing skills/ directory");
  } else {
    const entries = fs.readdirSync(skillsDir, { withFileTypes: true }).filter((e) => e.isDirectory());
    if (entries.length === 0) {
      errors.push("skills/ contains no skill directories");
    }
    for (const entry of entries) {
      const skillFile = path.join(skillsDir, entry.name, "SKILL.md");
      if (!fs.existsSync(skillFile)) {
        errors.push(`skills/${entry.name}: missing SKILL.md`);
        continue;
      }
      const content = fs.readFileSync(skillFile, "utf8");
      const lineCount = content.split(/\r?\n/).length;
      if (lineCount > 500) {
        errors.push(`skills/${entry.name}/SKILL.md: ${lineCount} lines exceeds 500-line budget`);
      }
      const parsed = parseFrontmatter(content);
      if (parsed.error) {
        errors.push(`skills/${entry.name}/SKILL.md: ${parsed.error}`);
        continue;
      }
      const { name, description } = parsed.fields;
      if (name !== entry.name) {
        errors.push(`skills/${entry.name}/SKILL.md: frontmatter name "${name}" does not match folder "${entry.name}"`);
      }
      if (!SKILL_NAME_RE.test(name || "") || (name || "").length > 64) {
        errors.push(`skills/${entry.name}/SKILL.md: invalid kebab-case name "${name}" (max 64 chars)`);
      }
      if (!description || !description.startsWith("Use when")) {
        errors.push(`skills/${entry.name}/SKILL.md: description should start with "Use when..."`);
      } else if (description.length > 1024) {
        errors.push(`skills/${entry.name}/SKILL.md: description is ${description.length} chars (max 1024)`);
      }

      // Check relative Markdown links outside code fences.
      const prose = stripCodeFences(parsed.bodyLines).join("\n");
      let match;
      MD_LINK_RE.lastIndex = 0;
      while ((match = MD_LINK_RE.exec(prose)) !== null) {
        const target = match[1].trim().split("#")[0];
        if (!target || /^(?:https?:|mailto:|#)/i.test(target)) {
          continue;
        }
        const resolved = path.resolve(path.dirname(skillFile), target);
        if (!fs.existsSync(resolved)) {
          errors.push(`skills/${entry.name}/SKILL.md: broken link "${target}"`);
        }
      }
      checks.push(`skill:${entry.name}`);
    }
  }

  for (const dirName of ["agents", "commands"]) {
    const dir = path.join(root, dirName);
    if (!fs.existsSync(dir)) {
      continue;
    }
    for (const file of fs.readdirSync(dir).filter((f) => f.endsWith(".md")).sort()) {
      const parsed = parseFrontmatter(fs.readFileSync(path.join(dir, file), "utf8"));
      if (parsed.error) {
        errors.push(`${dirName}/${file}: ${parsed.error}`);
        continue;
      }
      if (!parsed.fields.description) {
        errors.push(`${dirName}/${file}: frontmatter description is missing`);
      }
      if (dirName === "agents" && parsed.fields.name !== file.replace(/\.md$/, "")) {
        errors.push(`${dirName}/${file}: frontmatter name "${parsed.fields.name}" does not match file name`);
      }
      checks.push(`${dirName}:${file}`);
    }
  }

  const serverJsonPath = path.join(root, "server.json");
  if (fs.existsSync(serverJsonPath)) {
    try {
      const srv = JSON.parse(fs.readFileSync(serverJsonPath, "utf8"));
      if (pkg.mcpName && srv.name !== pkg.mcpName) {
        errors.push(`server.json: name "${srv.name}" does not match package.json mcpName "${pkg.mcpName}"`);
      }
      if (srv.version !== expectedVersion) {
        errors.push(`server.json: version "${srv.version}" does not match package.json "${expectedVersion}"`);
      }
      if (typeof srv.description === "string" && srv.description.length > 100) {
        errors.push(`server.json: description is ${srv.description.length} chars (max 100 for MCP Registry)`);
      }
      if (!Array.isArray(srv.packages) || srv.packages.length === 0 || srv.packages[0]?.version !== expectedVersion) {
        errors.push(`server.json: packages[0].version must match package.json "${expectedVersion}"`);
      }
      checks.push("mcp:server.json");
    } catch (err) {
      errors.push(`server.json: invalid JSON (${err.message})`);
    }
  }

  for (const rel of [".mcp.json", "mcp.json", "mcp_config.json"]) {
    const full = path.join(root, rel);
    if (!fs.existsSync(full)) {
      continue;
    }
    try {
      const cfg = JSON.parse(fs.readFileSync(full, "utf8"));
      if (!cfg?.mcpServers?.[expectedName]) {
        errors.push(`${rel}: missing mcpServers.${expectedName} entry`);
      } else {
        checks.push(`mcp:${rel}`);
      }
    } catch (err) {
      errors.push(`${rel}: invalid JSON (${err.message})`);
    }
  }

  for (const rel of ["action.yml", ".pre-commit-hooks.yaml"]) {
    if (fs.existsSync(path.join(root, rel))) {
      checks.push(`dist:${rel}`);
    }
  }

  const jsrPath = path.join(root, "jsr.json");
  if (fs.existsSync(jsrPath)) {
    try {
      const jsr = JSON.parse(fs.readFileSync(jsrPath, "utf8"));
      if (jsr.version !== expectedVersion) {
        errors.push(`jsr.json: version "${jsr.version}" does not match package.json "${expectedVersion}"`);
      }
      checks.push("registry:jsr.json");
    } catch (err) {
      errors.push(`jsr.json: invalid JSON (${err.message})`);
    }
  }

  for (const [rel, label] of [
    ["python/pyproject.toml", "registry:python/pyproject.toml"],
    ["rust/Cargo.toml", "registry:rust/Cargo.toml"],
  ]) {
    const full = path.join(root, ...rel.split("/"));
    if (!fs.existsSync(full)) {
      continue;
    }
    const text = fs.readFileSync(full, "utf8");
    const match = /^\s*version\s*=\s*"([^"]+)"/m.exec(text);
    if (!match) {
      errors.push(`${rel}: missing version field`);
    } else if (match[1] !== expectedVersion) {
      errors.push(`${rel}: version "${match[1]}" does not match package.json "${expectedVersion}"`);
    }
    checks.push(label);
  }

  // Optional community-directory pure-Markdown bundle (plugins/<name>)
  const dirBundleRel = path.join("plugins", expectedName);
  const dirBundleRoot = path.join(root, dirBundleRel);
  const dirBundleManifest = path.join(dirBundleRoot, ".claude-plugin", "plugin.json");
  if (fs.existsSync(dirBundleManifest)) {
    try {
      const dirData = JSON.parse(fs.readFileSync(dirBundleManifest, "utf8"));
      if (dirData.name !== expectedName) {
        errors.push(`${dirBundleRel}/.claude-plugin/plugin.json: name "${dirData.name}" does not match package.json "${expectedName}"`);
      }
      if (dirData.version !== expectedVersion) {
        errors.push(`${dirBundleRel}/.claude-plugin/plugin.json: version "${dirData.version}" does not match package.json "${expectedVersion}"`);
      }
      for (const required of ["LICENSE", "README.md", ".claude-plugin/icon.png"]) {
        if (!fs.existsSync(path.join(dirBundleRoot, ...required.split("/")))) {
          errors.push(`${dirBundleRel}: missing required file "${required}"`);
        }
      }
      for (const forbidden of ["bin", "cli", "hooks", ".mcp.json", "package.json", "AGENTS.md", "CLAUDE.md"]) {
        if (fs.existsSync(path.join(dirBundleRoot, forbidden))) {
          errors.push(`${dirBundleRel}: forbidden entry "${forbidden}" in community directory bundle`);
        }
      }

      let nonImageBytes = 0;
      const walkBundle = (dir) => {
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
          const full = path.join(dir, entry.name);
          if (entry.isDirectory()) {
            walkBundle(full);
            continue;
          }
          const rel = path.relative(dirBundleRoot, full).split(path.sep).join("/");
          const ext = path.extname(entry.name).toLowerCase();
          if (entry.name !== "LICENSE" && ![".md", ".json", ".png"].includes(ext)) {
            errors.push(`${dirBundleRel}: disallowed file type "${rel}"`);
          }
          const stat = fs.statSync(full);
          if (ext !== ".png") {
            nonImageBytes += stat.size;
            const buf = fs.readFileSync(full);
            if (buf.includes(0)) {
              errors.push(`${dirBundleRel}: NUL byte detected in "${rel}"`);
            }
            const text = buf.toString("utf8");
            if (text.startsWith("#!")) {
              errors.push(`${dirBundleRel}: shebang not allowed in "${rel}"`);
            }
            text.split(/\r?\n/).forEach((line, index) => {
              // Relative link targets and manifest link fields are accepted by the portal.
              const probe = line.replace(/\]\([^)\s]+\)/g, "]").replace(/"(?:homepage|repository|url)":\s*"[^"]*",?/, "");
              for (const [label, re] of DIRECTORY_TEXT_RULES) {
                const hit = probe.match(re);
                if (hit) {
                  errors.push(`${dirBundleRel}/${rel}:${index + 1}: directory policy, ${label}: "${hit[0].trim()}"`);
                }
              }
            });
          }
        }
      };
      walkBundle(dirBundleRoot);
      if (nonImageBytes > 500 * 1024) {
        errors.push(`${dirBundleRel}: non-image size ${nonImageBytes} bytes exceeds 500 KiB limit`);
      }

      const bundleSkillsDir = path.join(dirBundleRoot, "skills");
      if (fs.existsSync(bundleSkillsDir)) {
        for (const entry of fs.readdirSync(bundleSkillsDir, { withFileTypes: true }).filter((e) => e.isDirectory())) {
          const skillFile = path.join(bundleSkillsDir, entry.name, "SKILL.md");
          if (!fs.existsSync(skillFile)) {
            errors.push(`${dirBundleRel}/skills/${entry.name}: missing SKILL.md`);
            continue;
          }
          const content = fs.readFileSync(skillFile, "utf8");
          if (content.split(/\r?\n/).length > 500) {
            errors.push(`${dirBundleRel}/skills/${entry.name}/SKILL.md: exceeds 500-line budget`);
          }
          const parsed = parseFrontmatter(content);
          if (parsed.error) {
            errors.push(`${dirBundleRel}/skills/${entry.name}/SKILL.md: ${parsed.error}`);
            continue;
          }
          const { name, description } = parsed.fields;
          if (name !== entry.name) {
            errors.push(`${dirBundleRel}/skills/${entry.name}/SKILL.md: frontmatter name "${name}" != folder "${entry.name}"`);
          }
          if (!description || !description.startsWith("Use when") || description.length > 1024) {
            errors.push(`${dirBundleRel}/skills/${entry.name}/SKILL.md: description must start with "Use when" and be <= 1024 chars`);
          }
          const prose = stripCodeFences(parsed.bodyLines).join("\n");
          let match;
          MD_LINK_RE.lastIndex = 0;
          while ((match = MD_LINK_RE.exec(prose)) !== null) {
            const target = match[1].trim().split("#")[0];
            if (!target || /^(?:https?:|mailto:|#)/i.test(target)) {
              continue;
            }
            if (!fs.existsSync(path.resolve(path.dirname(skillFile), target))) {
              errors.push(`${dirBundleRel}/skills/${entry.name}/SKILL.md: broken link "${target}"`);
            }
          }
        }
      }
      checks.push(`claude-directory:plugins/${expectedName}`);
    } catch (err) {
      errors.push(`${dirBundleRel}/.claude-plugin/plugin.json: invalid JSON (${err.message})`);
    }
  }

  return {
    ok: errors.length === 0,
    name: expectedName,
    version: expectedVersion,
    checks,
    errors,
  };
}
