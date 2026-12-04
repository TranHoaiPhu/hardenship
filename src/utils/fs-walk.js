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
 * Load gitignore-style glob patterns from `.hardenshipignore` if present.
 * Negation (`!pattern`) is not supported and such lines are skipped.
 */
export function loadIgnorePatterns(rootDir) {
  const ignoreFile = path.join(rootDir, ".hardenshipignore");
  let raw;
  try {
    raw = fs.readFileSync(ignoreFile, "utf8");
  } catch {
    return [];
  }
  return raw
    .replace(/^\uFEFF/, "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#") && !line.startsWith("!"));
}

function escapeGlobSegment(text) {
  let out = "";
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "*") {
      while (text[i + 1] === "*") {
        i += 1;
      }
      out += "[^/]*";
    } else if (ch === "?") {
      out += "[^/]";
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  return out;
}

/**
 * Convert a gitignore-style glob to a RegExp. Patterns without an inner slash match at any
 * depth (`*.min.js`), a leading slash anchors to the root, and `**` matches zero or more directories.
 */
export function globToRegExp(pattern) {
  let normalized = pattern.replace(/\\/g, "/").replace(/\/+$/, "");
  const anchored = normalized.replace(/^\/+/, "") !== normalized || normalized.includes("/");
  normalized = normalized.replace(/^\/+/, "");
  if (!normalized) {
    return /^$/;
  }

  const segments = normalized.split("/").filter((segment, idx, all) => segment !== "**" || all[idx - 1] !== "**");
  let body = "";
  segments.forEach((segment, idx) => {
    const isLast = idx === segments.length - 1;
    if (segment === "**") {
      if (!isLast) {
        body += "(?:[^/]+/)*";
      } else if (body.endsWith("/")) {
        body = body.slice(0, -1);
      } else {
        body += ".*";
      }
      return;
    }
    body += escapeGlobSegment(segment);
    if (!isLast) {
      body += "/";
    }
  });

  const prefix = anchored ? "" : "(?:[^/]+/)*";
  return new RegExp(`^${prefix}${body}(?:/.*)?$`, "i");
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

    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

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
 * Decode UTF-16-LE text at both byte alignments so wide strings stored at odd offsets
 * (binary blobs, resource sections, concatenated archives) are not missed.
 */
export function decodeUtf16Variants(buffer) {
  const variants = [];
  for (const start of [0, 1]) {
    const usable = buffer.length - start;
    const evenLen = usable - (usable % 2);
    if (evenLen >= 4) {
      variants.push(buffer.subarray(start, start + evenLen).toString("utf16le"));
    }
  }
  return variants;
}

/**
 * Stream a file in overlapping chunks and invoke `onChunk(text, encoding, byteOffset)`
 * for both UTF-8 and UTF-16-LE representations so large files are scanned without silent skips.
 */
export function scanFileChunksDualEncoding(filePath, onChunk, options = {}) {
  const maxBytes = options.maxBytes ?? MAX_DIST_SCAN_FILE_BYTES;
  const chunkSize = Math.max(2048, options.chunkSize ?? CHUNK_SCAN_BYTES);
  const overlap = Math.min(Math.max(0, options.overlap ?? CHUNK_OVERLAP_BYTES), Math.floor(chunkSize / 2));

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

  let fd;
  try {
    fd = fs.openSync(filePath, "r");
  } catch {
    return { scanned: false, reason: "unreadable", size: stat.size };
  }
  try {
    const step = chunkSize - overlap;
    let offset = 0;
    const buffer = Buffer.allocUnsafe(Math.min(chunkSize, stat.size));

    while (offset < stat.size) {
      const toRead = Math.min(buffer.length, stat.size - offset);
      const bytesRead = fs.readSync(fd, buffer, 0, toRead, offset);
      if (bytesRead <= 0) {
        break;
      }
      const slice = buffer.subarray(0, bytesRead);
      if (onChunk(slice.toString("utf8"), "utf-8", offset) === true) {
        break;
      }
      // UTF-16-LE ASCII text always contains NUL bytes; skip the extra decode otherwise.
      if (slice.includes(0)) {
        let stop = false;
        for (const text of decodeUtf16Variants(slice)) {
          if (onChunk(text, "utf-16-le", offset) === true) {
            stop = true;
            break;
          }
        }
        if (stop) {
          break;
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
