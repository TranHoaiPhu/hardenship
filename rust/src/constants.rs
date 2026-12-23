pub const TOOL_NAME: &str = "hardenship";
pub const TOOL_VERSION: &str = "1.2.0";
pub const TOOL_URI: &str = "https://github.com/TranHoaiPhu/hardenship";

pub const MAX_SOURCE_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub const CHUNK_SCAN_BYTES: usize = 1024 * 1024;
pub const CHUNK_OVERLAP_BYTES: usize = 512;
pub const MAX_DIST_SCAN_FILE_BYTES: u64 = 128 * 1024 * 1024;

pub fn severity_order(sev: &str) -> i32 {
    match sev {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        "info" => 0,
        _ => 0,
    }
}

pub fn severity_weight(sev: &str) -> u32 {
    match sev {
        "critical" => 25,
        "high" => 15,
        "medium" => 7,
        "low" => 3,
        _ => 0,
    }
}

pub const DEFAULT_SKIP_DIRS: &[&str] = &[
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
];

pub const SOURCE_EXTENSIONS: &[&str] = &[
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
];

pub const SPECIAL_FILENAMES: &[&str] = &[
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
];
