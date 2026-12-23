from __future__ import annotations

import os
import re
import struct
from pathlib import Path
from typing import Any

IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100
IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000
IMAGE_DEBUG_TYPE_CODEVIEW = 2
IMAGE_GUARD_CF_INSTRUMENTED = 0x00000100

PYINSTALLER_COOKIE_MAGIC = bytes([0x4D, 0x45, 0x49, 0x0C, 0x0B, 0x0A, 0x0B, 0x0E])

_USER_PREFIX = "".join(("[A-Za-z]:\\\\", "User", "s\\\\"))
_UNIX_USERS = "".join(("/", "User", "s/"))
_UNIX_HOME = "".join(("/", "ho", "me/"))
_BINARY_USER_PATH_RE = re.compile(
    rf"(?:{_USER_PREFIX}|{_UNIX_USERS}|{_UNIX_HOME})"
    r"(?!(?:user|username|users|foo|bar|baz|public|default|runner|admin|example|test|shared)(?:[\\/\0\"'\s]|$))"
    r"[A-Za-z0-9._-]{2,32}[\\/][A-Za-z0-9._\\/\- ]{2,100}",
    re.IGNORECASE,
)


def _rva_to_offset(rva: int, sections: list[tuple[int, int, int, int]]) -> int:
    for virt_size, virt_addr, raw_size, raw_ptr in sections:
        span = max(virt_size, raw_size)
        if virt_addr <= rva < virt_addr + span:
            delta = rva - virt_addr
            if delta < raw_size:
                return raw_ptr + delta
            return -1
    return -1


def inspect_pe_binary(file_path: str | Path) -> dict[str, Any] | None:
    try:
        size = os.path.getsize(str(file_path))
        if size < 0x100:
            return None
        with open(file_path, "rb") as fh:
            hdr = fh.read(min(size, 65536))
            if len(hdr) < 0x40 or hdr[0:2] != b"MZ":
                return None
            pe_off = struct.unpack_from("<I", hdr, 0x3C)[0]
            if pe_off + 0x18 > len(hdr) or hdr[pe_off : pe_off + 4] != b"PE\x00\x00":
                return None

            num_sections = struct.unpack_from("<H", hdr, pe_off + 6)[0]
            opt_size = struct.unpack_from("<H", hdr, pe_off + 20)[0]
            characteristics = struct.unpack_from("<H", hdr, pe_off + 22)[0]
            opt_off = pe_off + 24
            if opt_off + opt_size > len(hdr) or opt_size < 96:
                return None

            magic = struct.unpack_from("<H", hdr, opt_off)[0]
            if magic == 0x20B:
                is_64 = True
            elif magic == 0x10B:
                is_64 = False
            else:
                return None

            dll_chars = struct.unpack_from("<H", hdr, opt_off + 70)[0]
            dd_off = opt_off + (112 if is_64 else 96)
            num_rva = struct.unpack_from("<I", hdr, opt_off + (108 if is_64 else 92))[0]
            sec_table_off = opt_off + opt_size

            sections: list[tuple[int, int, int, int]] = []
            for i in range(num_sections):
                off = sec_table_off + i * 40
                if off + 40 > len(hdr):
                    break
                virt_size, virt_addr, raw_size, raw_ptr = struct.unpack_from("<IIII", hdr, off + 8)
                sections.append((virt_size, virt_addr, raw_size, raw_ptr))

            cert_dir_offset = 0
            cert_dir_size = 0
            if num_rva > 4 and dd_off + 40 <= opt_off + opt_size:
                cert_dir_offset, cert_dir_size = struct.unpack_from("<II", hdr, dd_off + 4 * 8)

            debug_dir_rva = 0
            debug_dir_size = 0
            if num_rva > 6 and dd_off + 56 <= opt_off + opt_size:
                debug_dir_rva, debug_dir_size = struct.unpack_from("<II", hdr, dd_off + 6 * 8)

            cfg_instrumented: bool | None = None
            if num_rva > 10 and dd_off + 88 <= opt_off + opt_size:
                lc_rva, lc_size = struct.unpack_from("<II", hdr, dd_off + 10 * 8)
                guard_flags_offset = 144 if is_64 else 88
                if lc_rva > 0 and lc_size >= guard_flags_offset + 4:
                    lc_file_off = _rva_to_offset(lc_rva, sections)
                    if 0 <= lc_file_off and lc_file_off + guard_flags_offset + 4 <= size:
                        fh.seek(lc_file_off)
                        lc_buf = fh.read(guard_flags_offset + 4)
                        if len(lc_buf) == guard_flags_offset + 4:
                            struct_size = struct.unpack_from("<I", lc_buf, 0)[0]
                            if struct_size >= guard_flags_offset + 4:
                                guard_flags = struct.unpack_from("<I", lc_buf, guard_flags_offset)[0]
                                cfg_instrumented = bool(guard_flags & IMAGE_GUARD_CF_INSTRUMENTED)

            pdb_paths: list[str] = []
            if debug_dir_rva > 0 and debug_dir_size >= 28:
                dbg_off = _rva_to_offset(debug_dir_rva, sections)
                if 0 <= dbg_off and dbg_off + debug_dir_size <= size:
                    entry_count = min(16, debug_dir_size // 28)
                    fh.seek(dbg_off)
                    dbg_buf = fh.read(entry_count * 28)
                    for i in range(entry_count):
                        base = i * 28
                        if base + 28 > len(dbg_buf):
                            break
                        dbg_type, data_size, _rva, raw_ptr = struct.unpack_from("<IIII", dbg_buf, base + 12)
                        if (
                            dbg_type == IMAGE_DEBUG_TYPE_CODEVIEW
                            and 24 < data_size <= 4096
                            and raw_ptr > 0
                            and raw_ptr + data_size <= size
                        ):
                            fh.seek(raw_ptr)
                            cv_buf = fh.read(data_size)
                            if len(cv_buf) >= 24 and cv_buf[:4] == b"RSDS":
                                nul = cv_buf.find(b"\x00", 24)
                                end = nul if nul > 24 else len(cv_buf)
                                pdb = cv_buf[24:end].decode("utf-8", errors="replace").strip()
                                if pdb:
                                    pdb_paths.append(pdb)

            return {
                "is64": is_64,
                "isDll": bool(characteristics & 0x2000),
                "aslr": bool(dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE),
                "dep": bool(dll_chars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT),
                "highEntropyVa": bool(dll_chars & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA),
                "cfg": bool(dll_chars & IMAGE_DLLCHARACTERISTICS_GUARD_CF),
                "cfgInstrumented": cfg_instrumented,
                "hasAuthenticode": cert_dir_offset > 0 and cert_dir_size > 0,
                "authenticodeSize": cert_dir_size,
                "hasDebugDir": debug_dir_rva > 0 and debug_dir_size > 0,
                "pdbPaths": pdb_paths,
            }
    except (OSError, struct.error):
        return None


def inspect_pyinstaller_archive(file_path: str | Path) -> dict[str, Any] | None:
    try:
        size = os.path.getsize(str(file_path))
        if size < 24:
            return None
        tail_len = min(size, 256 * 1024)
        tail_offset = size - tail_len
        with open(file_path, "rb") as fh:
            fh.seek(tail_offset)
            tail = fh.read(tail_len)
            rel_magic = tail.rfind(PYINSTALLER_COOKIE_MAGIC)
            if rel_magic < 0:
                return None
            cookie_offset = tail_offset + rel_magic
            remaining = size - cookie_offset
            if remaining < 24:
                return None

            cookie_size = 88 if remaining >= 88 else 24
            cookie = tail[rel_magic : rel_magic + cookie_size]
            pkg_length, toc_offset, toc_length, pyver = struct.unpack_from(">IIII", cookie, 8)
            pkg_start = cookie_offset + cookie_size - pkg_length
            if (
                pkg_length < cookie_size
                or pkg_start < 0
                or toc_length <= 0
                or toc_length > 8 * 1024 * 1024
                or toc_offset + toc_length > pkg_length
            ):
                return {
                    "hasArchive": True,
                    "cookieOffset": cookie_offset,
                    "pyver": pyver,
                    "entryCount": 0,
                    "hasPyz": False,
                    "scripts": [],
                    "entryNames": [],
                }

            fh.seek(pkg_start + toc_offset)
            toc_buf = fh.read(toc_length)

        scripts: list[dict[str, Any]] = []
        entry_names: list[str] = []
        has_pyz = False
        pos = 0
        entry_count = 0
        while pos + 18 <= len(toc_buf) and entry_count < 4096:
            entry_len = struct.unpack_from(">I", toc_buf, pos)[0]
            if entry_len < 19 or pos + entry_len > len(toc_buf):
                break
            compressed_bytes = struct.unpack_from(">I", toc_buf, pos + 8)[0]
            uncompressed_bytes = struct.unpack_from(">I", toc_buf, pos + 12)[0]
            typecode = chr(toc_buf[pos + 17])
            raw_name = toc_buf[pos + 18 : pos + entry_len]
            nul = raw_name.find(b"\x00")
            name_bytes = raw_name[:nul] if nul >= 0 else raw_name
            name = name_bytes.decode("utf-8", errors="replace").strip()
            entry_count += 1
            if name:
                entry_names.append(name)
            if typecode in ("z", "Z"):
                has_pyz = True
            elif typecode == "s":
                scripts.append({
                    "name": name,
                    "compressedBytes": compressed_bytes,
                    "uncompressedBytes": uncompressed_bytes,
                })
            pos += entry_len

        return {
            "hasArchive": True,
            "cookieOffset": cookie_offset,
            "pyver": pyver,
            "entryCount": entry_count,
            "hasPyz": has_pyz,
            "scripts": scripts,
            "entryNames": entry_names,
        }
    except (OSError, struct.error):
        return None


def find_build_user_paths_in_binary(file_path: str | Path, max_bytes: int = 512 * 1024 * 1024) -> list[str]:
    try:
        size = os.path.getsize(str(file_path))
        if size <= 0 or size > max_bytes:
            return []
        chunk_size = 2 * 1024 * 1024
        overlap = 512
        found: list[str] = []
        seen: set[str] = set()
        offset = 0
        with open(file_path, "rb") as fh:
            while offset < size and len(found) < 5:
                fh.seek(offset)
                buf = fh.read(min(chunk_size, size - offset))
                if not buf:
                    break
                text = buf.decode("latin-1")
                for match in _BINARY_USER_PATH_RE.finditer(text):
                    val = match.group(0)
                    if val not in seen:
                        seen.add(val)
                        found.append(val)
                        if len(found) >= 5:
                            break
                if offset + len(buf) >= size:
                    break
                offset += max(1, len(buf) - overlap)
        return found
    except OSError:
        return []
