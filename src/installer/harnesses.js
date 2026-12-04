import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const PACKAGE_ROOT = path.resolve(__dirname, "..", "..");

export const HARNESS_TARGETS = Object.freeze({
  agents: {
    name: "Agent Skills Standard (.agents/skills)",
    projectDir: ".agents/skills",
    userDir: () => path.join(os.homedir(), ".agents", "skills"),
    nativeInstall: "npx skills add TranHoaiPhu/hardenship",
  },
  claude: {
    name: "Claude Code",
    projectDir: ".claude/skills",
    userDir: () => path.join(os.homedir(), ".claude", "skills"),
    nativeInstall: "claude plugin marketplace add TranHoaiPhu/hardenship && claude plugin install hardenship@hardenship",
  },
  antigravity: {
    name: "Antigravity",
    projectDir: ".agents/skills",
    userDir: () => path.join(os.homedir(), ".gemini", "config", "skills"),
    nativeInstall: "agy plugin install https://github.com/TranHoaiPhu/hardenship",
  },
  cursor: {
    name: "Cursor",
    projectDir: ".cursor/skills",
    userDir: () => path.join(os.homedir(), ".cursor", "skills"),
    nativeInstall: "npx hardenship install --agent cursor",
  },
  codex: {
    name: "OpenAI Codex CLI",
    projectDir: ".agents/skills",
    userDir: () => path.join(os.homedir(), ".agents", "skills"),
    nativeInstall: "codex plugin marketplace add TranHoaiPhu/hardenship && codex plugin add hardenship@hardenship",
  },
  gemini: {
    name: "Gemini CLI",
    projectDir: ".gemini/skills",
    userDir: () => path.join(os.homedir(), ".gemini", "skills"),
    nativeInstall: "gemini extensions install https://github.com/TranHoaiPhu/hardenship",
  },
  opencode: {
    name: "OpenCode",
    projectDir: ".opencode/skills",
    userDir: () => path.join(os.homedir(), ".config", "opencode", "skills"),
    nativeInstall: "npx hardenship install --agent opencode",
  },
  copilot: {
    name: "GitHub Copilot",
    projectDir: ".github/skills",
    userDir: () => path.join(os.homedir(), ".copilot", "skills"),
    nativeInstall: "npx hardenship install --agent copilot",
  },
  pi: {
    name: "Pi Coding Agent",
    projectDir: ".pi/skills",
    userDir: () => path.join(os.homedir(), ".pi", "agent", "skills"),
    nativeInstall: "pi install npm:hardenship  # or: pi install git:github.com/TranHoaiPhu/hardenship",
  },
});

export function listBundledSkills(packageRoot = PACKAGE_ROOT) {
  const skillsDir = path.join(packageRoot, "skills");
  if (!fs.existsSync(skillsDir)) {
    return [];
  }
  return fs
    .readdirSync(skillsDir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory()
      && /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(entry.name)
      && fs.existsSync(path.join(skillsDir, entry.name, "SKILL.md")))
    .map((entry) => entry.name)
    .sort();
}

function copyDirRecursive(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursive(srcPath, destPath);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

/**
 * Copy bundled HardenShip skills into the requested harness skills folder.
 * Never mutates global agent settings, hooks, or unrelated user files.
 */
export function installSkills(options = {}) {
  const {
    agents = ["agents"],
    scope = "project",
    cwd = process.cwd(),
    dryRun = false,
    packageRoot = PACKAGE_ROOT,
  } = options;

  const skillNames = listBundledSkills(packageRoot);
  if (skillNames.length === 0) {
    throw new Error(`No bundled skills found under ${path.join(packageRoot, "skills")}`);
  }

  const actions = [];
  const seenDestinations = new Set();

  for (const agentKey of agents) {
    const target = HARNESS_TARGETS[agentKey];
    if (!target) {
      throw new Error(`Unknown agent harness "${agentKey}". Supported: ${Object.keys(HARNESS_TARGETS).join(", ")}`);
    }

    const baseDest = scope === "user"
      ? target.userDir()
      : path.resolve(cwd, target.projectDir);

    if (seenDestinations.has(baseDest)) {
      continue;
    }
    seenDestinations.add(baseDest);

    for (const skill of skillNames) {
      const srcDir = path.join(packageRoot, "skills", skill);
      const destDir = path.join(baseDest, skill);
      if (path.resolve(srcDir).toLowerCase() === path.resolve(destDir).toLowerCase()) {
        continue;
      }
      actions.push({ agent: agentKey, skill, srcDir, destDir, dryRun });
      if (!dryRun) {
        // Replace the whole skill folder so files removed upstream do not linger after upgrades.
        fs.rmSync(destDir, { recursive: true, force: true });
        copyDirRecursive(srcDir, destDir);
      }
    }
  }

  return { scope, skills: skillNames, actions };
}
