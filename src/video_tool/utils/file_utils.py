"""Filesystem helpers: sizes, streaming hashing, no-overwrite writes, Windows-safe names."""
from __future__ import annotations

import hashlib
import os
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Callable, Iterator

KB = 1024
MB = 1024 * 1024
GB = 1024 * 1024 * 1024

_INVALID_NAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def size_units(size_bytes: int) -> dict[str, float]:
    """1024-based units (documented in README)."""
    return {
        "size_kb": round(size_bytes / KB, 3),
        "size_mb": round(size_bytes / MB, 3),
        "size_gb": round(size_bytes / GB, 6),
    }


def human_size(size_bytes: int) -> str:
    value = float(size_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{value:.2f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{value:.2f} TiB"


def iter_file_chunks(path: Path, chunk_size: int) -> Iterator[bytes]:
    """Stream a file; never load it fully into RAM."""
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            yield chunk


def compute_sha256(
    path: Path,
    chunk_size: int = MB,
    progress: Callable[[int, int], None] | None = None,
    total_size: int | None = None,
    min_interval_seconds: float = 0.5,
) -> str:
    """Streaming SHA-256 with throttled progress callbacks."""
    digest = hashlib.sha256()
    done = 0
    last = 0.0
    total = total_size if total_size is not None else path.stat().st_size
    for chunk in iter_file_chunks(path, chunk_size):
        digest.update(chunk)
        done += len(chunk)
        now = time.monotonic()
        if progress and (now - last >= min_interval_seconds or done == total):
            progress(done, total)
            last = now
    if progress and total == 0:
        progress(0, 0)
    return digest.hexdigest()


def epoch_to_iso(timestamp: float | None) -> str | None:
    if timestamp is None:
        return None
    try:
        return datetime.fromtimestamp(timestamp).astimezone().isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return None


def sanitize_filename_component(name: str, max_length: int = 60) -> str:
    cleaned = _INVALID_NAME_CHARS.sub("_", name).strip().rstrip(". ")
    cleaned = re.sub(r"\s+", "_", cleaned)
    return (cleaned[:max_length] or "file")


def sanitize_text(text: str, limit: int = 300) -> str:
    """Strip control characters and cap length (metadata may contain junk)."""
    cleaned = _CONTROL_CHARS.sub("", str(text)).replace("\r", " ").replace("\n", " ")
    return cleaned if len(cleaned) <= limit else cleaned[:limit] + "..."


def clean_path_input(raw: str) -> str:
    """Accept Windows 'Copy as path' (quoted), env vars and ~."""
    text = raw.strip().strip('"').strip("'").strip()
    return os.path.expandvars(text)


def write_text_no_overwrite(directory: Path, filename: str, content: str) -> Path:
    """Create a NEW file exclusively; if the name exists, append _001, _002, ..."""
    directory.mkdir(parents=True, exist_ok=True)
    stem, suffix = Path(filename).stem, Path(filename).suffix
    for index in range(10_000):
        candidate = directory / (filename if index == 0 else f"{stem}_{index:03d}{suffix}")
        try:
            with candidate.open("x", encoding="utf-8", newline="\n") as fh:
                fh.write(content)
            return candidate
        except FileExistsError:
            continue
    raise FileExistsError(f"Cannot allocate a unique report name in {directory}")


def is_writable_directory(directory: Path) -> tuple[bool, str]:
    """Probe write permission using our own temporary file (never touches user files)."""
    import tempfile

    try:
        directory.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".permcheck_", delete=True) as fh:
            fh.write(b"ok")
            fh.flush()
        return True, "writable"
    except OSError as exc:
        return False, str(exc)