import fs from "node:fs";

const IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020;
const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040;
const IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100;
const IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000;
const IMAGE_DEBUG_TYPE_CODEVIEW = 2;
const IMAGE_GUARD_CF_INSTRUMENTED = 0x00000100;

const PYINSTALLER_COOKIE_MAGIC = Buffer.from([
  0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e,
]);

function rvaToOffset(rva, sections) {
  for (const sec of sections) {
    const size = Math.max(sec.virtualSize, sec.rawSize);
    if (rva >= sec.virtualAddress && rva < sec.virtualAddress + size) {
      const delta = rva - sec.virtualAddress;
      if (delta < sec.rawSize) {
        return sec.rawPointer + delta;
      }
      return -1;
    }
  }
  return -1;
}

/**
 * Inspect Windows PE32/PE32+ security mitigations (ASLR, DEP/NX, High-Entropy VA, CFG,
 * LoadConfig CFG instrumentation), Authenticode security directory presence, and CodeView
 * RSDS PDB path exposure without external tools.
 */
export function inspectPeBinary(filePath) {
  let fd;
  try {
    fd = fs.openSync(filePath, "r");
    const stat = fs.fstatSync(fd);
    if (stat.size < 0x100) {
      return null;
    }
    const headerCap = Math.min(stat.size, 65536);
    const hdr = Buffer.alloc(headerCap);
    fs.readSync(fd, hdr, 0, headerCap, 0);

    if (hdr[0] !== 0x4d || hdr[1] !== 0x5a) {
      return null;
    }
    const peOff = hdr.readUInt32LE(0x3c);
    if (peOff + 0x18 > hdr.length || hdr.toString("ascii", peOff, peOff + 4) !== "PE\0\0") {
      return null;
    }

    const numSections = hdr.readUInt16LE(peOff + 6);
    const optSize = hdr.readUInt16LE(peOff + 20);
    const characteristics = hdr.readUInt16LE(peOff + 22);
    const optOff = peOff + 24;
    if (optOff + optSize > hdr.length || optSize < 96) {
      return null;
    }

    const magic = hdr.readUInt16LE(optOff);
    const is64 = magic === 0x20b;
    if (!is64 && magic !== 0x10b) {
      return null;
    }

    const dllChars = hdr.readUInt16LE(optOff + 70);
    const ddOff = optOff + (is64 ? 112 : 96);
    const numRva = hdr.readUInt32LE(optOff + (is64 ? 108 : 92));
    const secTableOff = optOff + optSize;

    const sections = [];
    for (let i = 0; i < numSections; i += 1) {
      const off = secTableOff + i * 40;
      if (off + 40 > hdr.length) {
        break;
      }
      sections.push({
        virtualSize: hdr.readUInt32LE(off + 8),
        virtualAddress: hdr.readUInt32LE(off + 12),
        rawSize: hdr.readUInt32LE(off + 16),
        rawPointer: hdr.readUInt32LE(off + 20),
      });
    }

    // Data Directory #4: IMAGE_DIRECTORY_ENTRY_SECURITY (Authenticode certificate table)
    let certDirOffset = 0;
    let certDirSize = 0;
    if (numRva > 4 && ddOff + 40 <= optOff + optSize) {
      certDirOffset = hdr.readUInt32LE(ddOff + 4 * 8);
      certDirSize = hdr.readUInt32LE(ddOff + 4 * 8 + 4);
    }

    // Data Directory #6: IMAGE_DIRECTORY_ENTRY_DEBUG (CodeView RSDS PDB paths)
    let debugDirRva = 0;
    let debugDirSize = 0;
    if (numRva > 6 && ddOff + 56 <= optOff + optSize) {
      debugDirRva = hdr.readUInt32LE(ddOff + 6 * 8);
      debugDirSize = hdr.readUInt32LE(ddOff + 6 * 8 + 4);
    }

    // Data Directory #10: IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG (GuardFlags)
    let cfgInstrumented = null;
    if (numRva > 10 && ddOff + 88 <= optOff + optSize) {
      const lcRva = hdr.readUInt32LE(ddOff + 10 * 8);
      const lcSize = hdr.readUInt32LE(ddOff + 10 * 8 + 4);
      const guardFlagsOffset = is64 ? 144 : 88;
      if (lcRva > 0 && lcSize >= guardFlagsOffset + 4) {
        const lcFileOff = rvaToOffset(lcRva, sections);
        if (lcFileOff >= 0 && lcFileOff + guardFlagsOffset + 4 <= stat.size) {
          const lcBuf = Buffer.alloc(guardFlagsOffset + 4);
          fs.readSync(fd, lcBuf, 0, lcBuf.length, lcFileOff);
          const structSize = lcBuf.readUInt32LE(0);
          if (structSize >= guardFlagsOffset + 4) {
            const guardFlags = lcBuf.readUInt32LE(guardFlagsOffset);
            cfgInstrumented = Boolean(guardFlags & IMAGE_GUARD_CF_INSTRUMENTED);
          }
        }
      }
    }

    const pdbPaths = [];
    if (debugDirRva > 0 && debugDirSize >= 28) {
      const dbgOff = rvaToOffset(debugDirRva, sections);
      if (dbgOff >= 0 && dbgOff + debugDirSize <= stat.size) {
        const entryCount = Math.min(16, Math.floor(debugDirSize / 28));
        const dbgBuf = Buffer.alloc(entryCount * 28);
        fs.readSync(fd, dbgBuf, 0, dbgBuf.length, dbgOff);
        for (let i = 0; i < entryCount; i += 1) {
          const base = i * 28;
          const dbgType = dbgBuf.readUInt32LE(base + 12);
          const dataSize = dbgBuf.readUInt32LE(base + 16);
          const rawPtr = dbgBuf.readUInt32LE(base + 24);
          if (dbgType === IMAGE_DEBUG_TYPE_CODEVIEW && dataSize > 24 && dataSize <= 4096 && rawPtr > 0 && rawPtr + dataSize <= stat.size) {
            const cvBuf = Buffer.alloc(dataSize);
            fs.readSync(fd, cvBuf, 0, dataSize, rawPtr);
            if (cvBuf.toString("ascii", 0, 4) === "RSDS") {
              const nul = cvBuf.indexOf(0, 24);
              const pdb = cvBuf.toString("utf8", 24, nul > 24 ? nul : dataSize).trim();
              if (pdb) {
                pdbPaths.push(pdb);
              }
            }
          }
        }
      }
    }

    return {
      is64,
      isDll: Boolean(characteristics & 0x2000),
      aslr: Boolean(dllChars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE),
      dep: Boolean(dllChars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT),
      highEntropyVa: Boolean(dllChars & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA),
      cfg: Boolean(dllChars & IMAGE_DLLCHARACTERISTICS_GUARD_CF),
      cfgInstrumented,
      hasAuthenticode: certDirOffset > 0 && certDirSize > 0,
      authenticodeSize: certDirSize,
      hasDebugDir: debugDirRva > 0 && debugDirSize > 0,
      pdbPaths,
    };
  } catch {
    return null;
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close errors.
      }
    }
  }
}

/**
 * Detect an embedded PyInstaller CArchive overlay and parse its TOC metadata
 * (entry scripts, PYZ presence, and member names) without extracting payloads.
 */
export function inspectPyInstallerArchive(filePath) {
  let fd;
  try {
    fd = fs.openSync(filePath, "r");
    const stat = fs.fstatSync(fd);
    if (stat.size < 24) {
      return null;
    }
    const tailLen = Math.min(stat.size, 256 * 1024);
    const tailOffset = stat.size - tailLen;
    const tail = Buffer.alloc(tailLen);
    fs.readSync(fd, tail, 0, tailLen, tailOffset);

    const relMagic = tail.lastIndexOf(PYINSTALLER_COOKIE_MAGIC);
    if (relMagic < 0) {
      return null;
    }
    const cookieOffset = tailOffset + relMagic;
    const remaining = stat.size - cookieOffset;
    if (remaining < 24) {
      return null;
    }

    const cookieSize = remaining >= 88 ? 88 : 24;
    const cookie = tail.subarray(relMagic, relMagic + cookieSize);
    const pkgLength = cookie.readUInt32BE(8);
    const tocOffset = cookie.readUInt32BE(12);
    const tocLength = cookie.readUInt32BE(16);
    const pyver = cookie.readUInt32BE(20);

    const pkgStart = cookieOffset + cookieSize - pkgLength;
    if (
      pkgLength < cookieSize ||
      pkgStart < 0 ||
      tocLength <= 0 ||
      tocLength > 8 * 1024 * 1024 ||
      tocOffset + tocLength > pkgLength
    ) {
      return {
        hasArchive: true,
        cookieOffset,
        pyver,
        entryCount: 0,
        hasPyz: false,
        scripts: [],
        entryNames: [],
      };
    }

    const tocBuf = Buffer.alloc(tocLength);
    fs.readSync(fd, tocBuf, 0, tocLength, pkgStart + tocOffset);

    const scripts = [];
    const entryNames = [];
    let hasPyz = false;
    let pos = 0;
    let entryCount = 0;
    while (pos + 18 <= tocBuf.length && entryCount < 4096) {
      const entryLen = tocBuf.readUInt32BE(pos);
      if (entryLen < 19 || pos + entryLen > tocBuf.length) {
        break;
      }
      const compressedBytes = tocBuf.readUInt32BE(pos + 8);
      const uncompressedBytes = tocBuf.readUInt32BE(pos + 12);
      const typecode = String.fromCharCode(tocBuf[pos + 17]);
      const rawName = tocBuf.subarray(pos + 18, pos + entryLen);
      const nul = rawName.indexOf(0);
      const name = rawName.subarray(0, nul >= 0 ? nul : rawName.length).toString("utf8").trim();
      entryCount += 1;
      if (name) {
        entryNames.push(name);
      }
      if (typecode === "z" || typecode === "Z") {
        hasPyz = true;
      } else if (typecode === "s") {
        scripts.push({ name, compressedBytes, uncompressedBytes });
      }
      pos += entryLen;
    }

    return {
      hasArchive: true,
      cookieOffset,
      pyver,
      entryCount,
      hasPyz,
      scripts,
      entryNames,
    };
  } catch {
    return null;
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close errors.
      }
    }
  }
}

/**
 * Stream-scan a native binary (including >32 MiB AOT extensions) for embedded
 * machine-specific build user profile paths (UTF-8 / ASCII).
 */
export function findBuildUserPathsInBinary(filePath, maxBytes = 512 * 1024 * 1024) {
  let fd;
  try {
    fd = fs.openSync(filePath, "r");
    const stat = fs.fstatSync(fd);
    if (stat.size <= 0 || stat.size > maxBytes) {
      return [];
    }
    const chunkSize = 2 * 1024 * 1024;
    const overlap = 512;
    const buf = Buffer.alloc(Math.min(stat.size, chunkSize));
    const re = /(?:[A-Za-z]:\\Users\\|\/Users\/|\/home\/)(?!(?:user|username|users|public|default|runner|admin|example|test|shared)(?:[\\/\0"'\s]|$))[A-Za-z0-9._-]{2,32}[\\/][A-Za-z0-9._\\/\- ]{2,100}/gi;
    const found = new Set();
    let offset = 0;

    while (offset < stat.size && found.size < 5) {
      const toRead = Math.min(buf.length, stat.size - offset);
      const bytesRead = fs.readSync(fd, buf, 0, toRead, offset);
      if (bytesRead <= 0) {
        break;
      }
      const text = buf.subarray(0, bytesRead).toString("latin1");
      re.lastIndex = 0;
      let match;
      while ((match = re.exec(text)) !== null) {
        found.add(match[0]);
        if (found.size >= 5) {
          break;
        }
      }
      if (offset + bytesRead >= stat.size) {
        break;
      }
      offset += Math.max(1, bytesRead - overlap);
    }

    return [...found];
  } catch {
    return [];
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close errors.
      }
    }
  }
}
