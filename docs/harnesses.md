# Supported Coding-Agent Harnesses

HardenShip shares one canonical set of skills (`skills/`), agent definitions (`agents/`), standing rules (`rules/AGENTS.md`), and zero-dependency CLI (`bin/hardenship.js`) across every supported platform.

## Support Matrix

| Harness / Ecosystem | Manifest / Format | Install Command | Notes |
| --- | --- | --- | --- |
| **Claude Code** | `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `hooks/hooks.json`, `commands/`, `agents/`, `skills/` | `claude plugin marketplace add TranHoaiPhu/hardenship && claude plugin install hardenship@hardenship` | Native slash commands (`/hardenship:audit`, `/hardenship:dist-gate`, `/hardenship:harden-plan`) and session hook. |
| **Antigravity** | `plugin.json`, `rules/AGENTS.md`, `skills/`, `agents/` | `agy plugin install https://github.com/TranHoaiPhu/hardenship` | Full skill progressive disclosure, standing rules, and subagent personas. |
| **OpenAI Codex CLI** | `.codex-plugin/plugin.json`, `.agents/plugins/marketplace.json`, `skills/` | `codex plugin marketplace add TranHoaiPhu/hardenship && codex plugin add hardenship@hardenship` | Skills discovered from `./skills/`. |
| **Cursor** | `.cursor-plugin/plugin.json`, `skills/` | `npx hardenship install --agent cursor` | Copies skills into `.cursor/skills/` (project) or `~/.cursor/skills/` (user). |
| **Gemini CLI** | `gemini-extension.json`, `GEMINI.md`, `skills/` | `gemini extensions install https://github.com/TranHoaiPhu/hardenship` | Loads `GEMINI.md` via `contextFileName` plus bundled skills. |
| **Vercel `skills.sh`** | Agent Skills Open Standard (`skills/*/SKILL.md`) | `npx skills add TranHoaiPhu/hardenship` | Cross-agent standard installer targeting `.agents/skills/`. |
| **OpenCode** | `skills/` + `.opencode/skills/` | `npx hardenship install --agent opencode` | Project or user skill directory install. |
| **GitHub Copilot** | `.github/skills/` | `npx hardenship install --agent copilot` | Workspace skill discovery. |
| **Pi Coding Agent** | `package.json` (`pi-package`, `pi.extensions`, `pi.skills`, `pi.prompts`) + `extensions/pi-hardenship.js` | `pi install npm:hardenship` or `pi install git:github.com/TranHoaiPhu/hardenship` | Native tools (`hardenship_map`, `hardenship_scan`, `hardenship_dist`, `hardenship_plan`), TUI slash commands, skills, and prompt templates. Indexed on `pi.dev/packages` via `pi-package`. |
| **Standalone CI / Shell** | npm binary (`bin/hardenship.js`) | `npx hardenship scan .` / `npx hardenship dist ./dist` | Works on Linux, macOS, and Windows with Node.js 20+. |

## Non-Invasive Installation Guarantee

`npx hardenship install` writes **only** into the selected harness's documented skills directory (for example `.agents/skills/hardenship-*` or `.claude/skills/hardenship-*`). It never modifies global editor settings, shell profiles, or unrelated `AGENTS.md` files. Pass `--dry-run` first to inspect every target path.

## Manifest Parity Verification

Run the built-in validator after any version or skill change:

```bash
npm run validate
```

The validator checks JSON syntax, name/version parity across all eight manifests (`package.json`, `plugin.json`, `gemini-extension.json`, `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `.codex-plugin/plugin.json`, `.cursor-plugin/plugin.json`, `.agents/plugins/marketplace.json`), YAML frontmatter on every `SKILL.md`, 500-line skill budgets, and relative Markdown links.
