export const TOOL_NAME = "hardenship";
export const TOOL_VERSION = "1.0.1";
export const TOOL_URI = "https://github.com/TranHoaiPhu/hardenship";

export const SEVERITY_ORDER = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
});

export const SEVERITY_WEIGHT = Object.freeze({
  critical: 25,
  high: 15,
  medium: 7,
  low: 3,
  info: 0,
});

export const DEFAULT_SKIP_DIRS = new Set([
  ".git",
  ".hg",
  ".svn",
  "node_modules",
  "__pycache__",
  ".pytest_cache",
  ".mypy_cache",
  ".ruff_cache",
  ".venv",
  "venv",
  ".tox",
  ".nox",
  "dist",
  "build",
  "out",
  "target",
  ".next",
  ".nuxt",
  ".svelte-kit",
  "coverage",
  ".idea",
  ".vscode",
  "vendor",
  "third_party",
]);

export const SOURCE_EXTENSIONS = new Set([
  ".py",
  ".pyw",
  ".spec",
  ".js",
  ".mjs",
  ".cjs",
  ".jsx",
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".json",
  ".jsonc",
  ".yaml",
  ".yml",
  ".toml",
  ".ini",
  ".cfg",
  ".conf",
  ".env",
  ".go",
  ".rs",
  ".cs",
  ".csproj",
  ".java",
  ".kt",
  ".gradle",
  ".c",
  ".cc",
  ".cpp",
  ".h",
  ".hpp",
  ".cmake",
  ".sh",
  ".bash",
  ".zsh",
  ".ps1",
  ".cmd",
  ".bat",
  ".nsi",
  ".iss",
  ".dockerfile",
  ".xml",
  ".html",
  ".htm",
]);

export const SPECIAL_FILENAMES = new Set([
  "dockerfile",
  "makefile",
  "cmakelists.txt",
  "cargo.toml",
  "go.mod",
  "pyproject.toml",
  "package.json",
  ".env",
  ".env.local",
  ".env.production",
  ".env.development",
  ".npmrc",
  ".pypirc",
]);

export const MAX_SOURCE_FILE_BYTES = 2 * 1024 * 1024;
export const CHUNK_SCAN_BYTES = 1024 * 1024;
export const CHUNK_OVERLAP_BYTES = 512;
export const MAX_DIST_SCAN_FILE_BYTES = 128 * 1024 * 1024;
