import fs from "node:fs";
import path from "node:path";
import {
  CHUNK_OVERLAP_BYTES,
  CHUNK_SCAN_BYTES,
  DEFAULT_SKIP_DIRS,
  MAX_DIST_SCAN_FILE_BYTES,
  SOURCE_EXTENSIONS,
  SPECIAL_FILENAMES,
} from "../constants.js";

/**
 * Normalize a relative file path to forward slashes for deterministic reports.
 */
export function toPosixPath(relPath) {
  return relPath.split(path.sep).join("/");
}

/**
 * Load simple glob/prefix patterns from `.hardenshipignore` if present.
 */
export function loadIgnorePatterns(rootDir) {
  const ignoreFile = path.join(rootDir, ".hardenshipignore");
  if (!fs.existsSync(ignoreFile)) {
    return [];
  }
  const raw = fs.readFileSync(ignoreFile, "utf8");
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"));
}

function globToRegExp(pattern) {
  const normalized = pattern.replace(/\\/g, "/").replace(/\/+$/, "");
  const escaped = normalized
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, "__GLOBSTAR__")
    .replace(/\*/g, "[^/]*")
    .replace(/\?/g, "[^/]")
    .replace(/__GLOBSTAR__/g, ".*");
  return new RegExp(`^(?:${escaped})(?:/.*)?$`, "i");
}

export function createIgnoreMatcher(patterns) {
  const compiled = (patterns || []).map(globToRegExp);
  return (relPosix) => compiled.some((rx) => rx.test(relPosix));
}

export function isSourceCandidate(filePath) {
  const base = path.basename(filePath).toLowerCase();
  if (SPECIAL_FILENAMES.has(base)) {
    return true;
  }
  if (base.startsWith(".env.")) {
    return true;
  }
  const ext = path.extname(base);
  return SOURCE_EXTENSIONS.has(ext);
}

/**
 * Recursively walk a directory without following symlinks outside the root.
 */
export function walkFiles(rootDir, options = {}) {
  const {
    skipDirs = DEFAULT_SKIP_DIRS,
    extraSkipDirs = [],
    ignoreMatcher = () => false,
    includeHiddenDirs = true,
  } = options;

  const skipped = new Set([...skipDirs, ...extraSkipDirs]);
  const results = [];
  const rootAbs = path.resolve(rootDir);

  function visit(currentDir) {
    let entries;
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        continue;
      }
      const absPath = path.join(currentDir, entry.name);
      const relPosix = toPosixPath(path.relative(rootAbs, absPath));

      if (ignoreMatcher(relPosix)) {
        continue;
      }

      if (entry.isDirectory()) {
        if (skipped.has(entry.name)) {
          continue;
        }
        if (!includeHiddenDirs && entry.name.startsWith(".")) {
          continue;
        }
        visit(absPath);
      } else if (entry.isFile()) {
        results.push({ absPath, relPosix });
      }
    }
  }

  visit(rootAbs);
  return results;
}

/**
 * Stream a file in overlapping chunks and invoke `onChunk(text, encoding, byteOffset)`
 * for both UTF-8 and UTF-16-LE representations so large files are scanned without silent skips.
 */
export function scanFileChunksDualEncoding(filePath, onChunk, options = {}) {
  const maxBytes = options.maxBytes ?? MAX_DIST_SCAN_FILE_BYTES;
  const chunkSize = options.chunkSize ?? CHUNK_SCAN_BYTES;
  const overlap = options.overlap ?? CHUNK_OVERLAP_BYTES;

  let stat;
  try {
    stat = fs.statSync(filePath);
  } catch {
    return { scanned: false, reason: "unreadable", size: 0 };
  }

  if (stat.size === 0) {
    return { scanned: true, reason: "empty", size: 0 };
  }
  if (stat.size > maxBytes) {
    return { scanned: false, reason: "exceeds_limit", size: stat.size };
  }

  const fd = fs.openSync(filePath, "r");
  try {
    const step = Math.max(1024, chunkSize - overlap);
    let offset = 0;
    const buffer = Buffer.allocUnsafe(Math.min(chunkSize, stat.size));

    while (offset < stat.size) {
      const toRead = Math.min(buffer.length, stat.size - offset);
      const bytesRead = fs.readSync(fd, buffer, 0, toRead, offset);
      if (bytesRead <= 0) {
        break;
      }
      const slice = buffer.subarray(0, bytesRead);
      const stopUtf8 = onChunk(slice.toString("utf8"), "utf-8", offset);
      if (stopUtf8 === true) {
        break;
      }
      // Scan UTF-16-LE only when NUL bytes are present, avoiding pointless double work on ASCII files.
      if (slice.includes(0)) {
        const evenLen = bytesRead - (bytesRead % 2);
        if (evenLen >= 4) {
          const stopU16 = onChunk(slice.subarray(0, evenLen).toString("utf16le"), "utf-16-le", offset);
          if (stopU16 === true) {
            break;
          }
        }
      }
      if (offset + bytesRead >= stat.size) {
        break;
      }
      offset += step;
    }
  } finally {
    fs.closeSync(fd);
  }

  return { scanned: true, reason: "ok", size: stat.size };
}

/**
 * Compute Shannon entropy (bits per char) to filter placeholder words from real secrets.
 */
export function shannonEntropy(value) {
  if (!value) {
    return 0;
  }
  const counts = new Map();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = value.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}
