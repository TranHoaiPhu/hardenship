TOOL_NAME = "hardenship"
TOOL_VERSION = "1.2.0"
TOOL_URI = "https://github.com/TranHoaiPhu/hardenship"

SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

SEVERITY_WEIGHT = {
    "critical": 25,
    "high": 15,
    "medium": 7,
    "low": 3,
    "info": 0,
}

DEFAULT_SKIP_DIRS = frozenset({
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
})

SOURCE_EXTENSIONS = frozenset({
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
})

SPECIAL_FILENAMES = frozenset({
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
})

MAX_SOURCE_FILE_BYTES = 2 * 1024 * 1024
CHUNK_SCAN_BYTES = 1024 * 1024
CHUNK_OVERLAP_BYTES = 512
MAX_DIST_SCAN_FILE_BYTES = 128 * 1024 * 1024
