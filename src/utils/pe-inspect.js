import fs from "node:fs";

const IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020;
const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040;
const IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100;
const IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000;
const IMAGE_DEBUG_TYPE_CODEVIEW = 2;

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
 * Inspect Windows PE32/PE32+ security mitigations (ASLR, DEP/NX, High-Entropy VA, CFG)
 * and CodeView RSDS PDB path exposure without external tools.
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

    let debugDirRva = 0;
    let debugDirSize = 0;
    if (numRva > 6 && ddOff + 56 <= optOff + optSize) {
      debugDirRva = hdr.readUInt32LE(ddOff + 6 * 8);
      debugDirSize = hdr.readUInt32LE(ddOff + 6 * 8 + 4);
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
      aslr: Boolean(dllChars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE),
      dep: Boolean(dllChars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT),
      highEntropyVa: Boolean(dllChars & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA),
      cfg: Boolean(dllChars & IMAGE_DLLCHARACTERISTICS_GUARD_CF),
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
 * Scan a native binary for embedded machine-specific build user paths (UTF-8 / ASCII).
 */
export function findBuildUserPathsInBinary(filePath, maxBytes = 32 * 1024 * 1024) {
  let fd;
  try {
    fd = fs.openSync(filePath, "r");
    const stat = fs.fstatSync(fd);
    if (stat.size <= 0 || stat.size > maxBytes) {
      return [];
    }
    const buf = Buffer.alloc(stat.size);
    fs.readSync(fd, buf, 0, stat.size, 0);
    const text = buf.toString("latin1");
    const re = /(?:[A-Za-z]:\\Users\\|\/Users\/|\/home\/)(?!(?:user|username|users|public|default|runner|admin|example|test|shared)(?:[\\/\0"'\s]|$))[A-Za-z0-9._-]{2,32}[\\/][A-Za-z0-9._\\/\- ]{2,100}/gi;
    const found = new Set();
    let match;
    while ((match = re.exec(text)) !== null) {
      found.add(match[0]);
      if (found.size >= 5) {
        break;
      }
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
