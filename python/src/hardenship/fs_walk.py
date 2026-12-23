from __future__ import annotations

import math
import os
import re
from collections import Counter
from pathlib import Path
from typing import Callable

from .constants import (
    CHUNK_OVERLAP_BYTES,
    CHUNK_SCAN_BYTES,
    DEFAULT_SKIP_DIRS,
    MAX_DIST_SCAN_FILE_BYTES,
    SOURCE_EXTENSIONS,
    SPECIAL_FILENAMES,
)

_REGEX_META = re.compile(r"[.+^${}()|\[\]\\]")


def to_posix_path(rel_path: str) -> str:
    return rel_path.replace("\\", "/")


def load_ignore_patterns(root_dir: str | Path) -> list[str]:
    ignore_file = Path(root_dir) / ".hardenshipignore"
    try:
        raw = ignore_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    raw = raw.lstrip("\ufeff")
    patterns: list[str] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and not stripped.startswith("!"):
            patterns.append(stripped)
    return patterns


def _escape_glob_segment(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "*":
            while i + 1 < n and text[i + 1] == "*":
                i += 1
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif _REGEX_META.match(ch):
            out.append(f"\\{ch}")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    normalized = pattern.replace("\\", "/").rstrip("/")
    stripped_lead = normalized.lstrip("/")
    anchored = stripped_lead != normalized or "/" in normalized
    normalized = stripped_lead
    if not normalized:
        return re.compile(r"^$")

    raw_segments = normalized.split("/")
    segments: list[str] = []
    for idx, segment in enumerate(raw_segments):
        if segment == "**" and idx > 0 and raw_segments[idx - 1] == "**":
            continue
        segments.append(segment)

    body = ""
    last_idx = len(segments) - 1
    for idx, segment in enumerate(segments):
        is_last = idx == last_idx
        if segment == "**":
            if not is_last:
                body += "(?:[^/]+/)*"
            elif body.endswith("/"):
                body = body[:-1]
            else:
                body += ".*"
            continue
        body += _escape_glob_segment(segment)
        if not is_last:
            body += "/"

    prefix = "" if anchored else "(?:[^/]+/)*"
    return re.compile(rf"^{prefix}{body}(?:/.*)?$", re.IGNORECASE)


def create_ignore_matcher(patterns: list[str] | None) -> Callable[[str], bool]:
    compiled = [glob_to_regex(p) for p in (patterns or [])]
    return lambda rel_posix: any(rx.search(rel_posix) for rx in compiled)


def is_source_candidate(file_path: str | Path) -> bool:
    base = os.path.basename(str(file_path)).lower()
    if base in SPECIAL_FILENAMES or base.startswith(".env."):
        return True
    _, ext = os.path.splitext(base)
    return ext in SOURCE_EXTENSIONS


def walk_files(
    root_dir: str | Path,
    skip_dirs: frozenset[str] | set[str] | None = None,
    extra_skip_dirs: list[str] | None = None,
    ignore_matcher: Callable[[str], bool] | None = None,
    include_hidden_dirs: bool = True,
) -> list[dict[str, str]]:
    skipped = set(DEFAULT_SKIP_DIRS if skip_dirs is None else skip_dirs)
    if extra_skip_dirs:
        skipped.update(extra_skip_dirs)
    matcher = ignore_matcher or (lambda _rel: False)
    root_abs = os.path.abspath(str(root_dir))
    results: list[dict[str, str]] = []

    def visit(current_dir: str) -> None:
        try:
            with os.scandir(current_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            return

        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                is_dir = entry.is_dir(follow_symlinks=False)
                is_file = entry.is_file(follow_symlinks=False)
            except OSError:
                continue

            abs_path = entry.path
            rel_posix = to_posix_path(os.path.relpath(abs_path, root_abs))
            if matcher(rel_posix):
                continue
            if is_dir:
                if entry.name in skipped:
                    continue
                if not include_hidden_dirs and entry.name.startswith("."):
                    continue
                visit(abs_path)
            elif is_file:
                results.append({"absPath": abs_path, "relPosix": rel_posix})

    visit(root_abs)
    return results


def decode_utf16_variants(data: bytes) -> list[str]:
    variants: list[str] = []
    for start in (0, 1):
        usable = len(data) - start
        even_len = usable - (usable % 2)
        if even_len >= 4:
            variants.append(data[start : start + even_len].decode("utf-16-le", errors="replace"))
    return variants


def scan_file_chunks_dual_encoding(
    file_path: str | Path,
    on_chunk: Callable[[str, str, int], bool],
    max_bytes: int = MAX_DIST_SCAN_FILE_BYTES,
    chunk_size: int = CHUNK_SCAN_BYTES,
    overlap: int = CHUNK_OVERLAP_BYTES,
) -> dict[str, object]:
    effective_chunk = max(2048, chunk_size)
    effective_overlap = min(max(0, overlap), effective_chunk // 2)
    try:
        size = os.path.getsize(str(file_path))
    except OSError:
        return {"scanned": False, "reason": "unreadable", "size": 0}

    if size == 0:
        return {"scanned": True, "reason": "empty", "size": 0}
    if size > max_bytes:
        return {"scanned": False, "reason": "exceeds_limit", "size": size}

    step = effective_chunk - effective_overlap
    offset = 0
    try:
        with open(file_path, "rb") as fh:
            while offset < size:
                fh.seek(offset)
                chunk = fh.read(effective_chunk)
                if not chunk:
                    break
                if on_chunk(chunk.decode("utf-8", errors="replace"), "utf-8", offset) is True:
                    break
                if b"\x00" in chunk:
                    stop = False
                    for variant in decode_utf16_variants(chunk):
                        if on_chunk(variant, "utf-16-le", offset) is True:
                            stop = True
                            break
                    if stop:
                        break
                if offset + len(chunk) >= size:
                    break
                offset += step
    except OSError:
        return {"scanned": False, "reason": "unreadable", "size": size}

    return {"scanned": True, "reason": "ok", "size": size}


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())
