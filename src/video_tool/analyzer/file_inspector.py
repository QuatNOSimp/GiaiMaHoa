"""MODULE 1 - basic file facts and streaming SHA-256. Never opens the file for writing."""
from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from ..models import ERROR, FAILED, INFO, OK, PARTIAL, WARNING, Finding, finding
from ..utils.file_utils import (
    clean_path_input,
    compute_sha256,
    epoch_to_iso,
    human_size,
    size_units,
)
from ..utils.logger import get_logger

log = get_logger("file_inspector")


@dataclass
class FileInspection:
    input_path: str
    resolved_path: str | None = None
    name: str | None = None
    stem: str | None = None
    extension: str | None = None
    exists: bool = False
    is_regular_file: bool = False
    readable: bool = False
    is_empty: bool = False
    size_bytes: int = 0
    size_kb: float = 0.0
    size_mb: float = 0.0
    size_gb: float = 0.0
    size_human: str = "0 B"
    created_at: str | None = None
    modified_at: str | None = None
    accessed_at: str | None = None
    timestamp_note: str = ""
    sha256: str | None = None
    sha256_status: str = "SKIPPED"
    status: str = FAILED
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def inspect_file(
    path_input: str,
    *,
    calculate_sha256: bool = True,
    chunk_size: int = 1_048_576,
    progress: Callable[[int, int], None] | None = None,
) -> FileInspection:
    """Validate the path and collect metadata. Expected problems are reported, not raised."""
    raw = clean_path_input(path_input or "")
    result = FileInspection(input_path=raw)
    if not raw:
        result.errors.append("Empty path supplied.")
        result.findings.append(finding(ERROR, "EMPTY_PATH", "No file path was provided."))
        return result
    if "\x00" in raw:
        result.errors.append("Path contains a NUL character.")
        result.findings.append(finding(ERROR, "INVALID_PATH", "Path contains a NUL character."))
        return result

    path = Path(raw).expanduser()
    try:
        result.resolved_path = str(path.resolve())
    except (OSError, RuntimeError) as exc:
        result.resolved_path = str(path)
        result.errors.append(f"Cannot resolve path: {exc}")

    result.name = path.name
    result.stem = path.stem
    result.extension = path.suffix.lower()

    try:
        stat_result = path.stat()
    except FileNotFoundError:
        result.errors.append("File does not exist.")
        result.findings.append(finding(ERROR, "FILE_NOT_FOUND", f"File not found: {path}"))
        return result
    except PermissionError as exc:
        result.errors.append(f"Permission denied while reading metadata: {exc}")
        result.findings.append(finding(ERROR, "PERMISSION_DENIED", "Cannot stat the file."))
        return result
    except OSError as exc:
        result.errors.append(f"Cannot access file: {exc}")
        result.findings.append(finding(ERROR, "STAT_FAILED", f"Cannot access file: {exc}"))
        return result

    result.exists = True
    import stat as stat_module

    result.is_regular_file = stat_module.S_ISREG(stat_result.st_mode)
    result.size_bytes = int(stat_result.st_size)
    for key, value in size_units(result.size_bytes).items():
        setattr(result, key, value)
    result.size_human = human_size(result.size_bytes)
    result.is_empty = result.size_bytes == 0

    result.modified_at = epoch_to_iso(stat_result.st_mtime)
    result.accessed_at = epoch_to_iso(stat_result.st_atime)
    birthtime = getattr(stat_result, "st_birthtime", None)
    if birthtime is not None:
        result.created_at = epoch_to_iso(birthtime)
        result.timestamp_note = "created_at from st_birthtime."
    elif sys.platform == "win32":
        result.created_at = epoch_to_iso(stat_result.st_ctime)
        result.timestamp_note = "created_at from st_ctime (creation time on Windows)."
    else:
        result.created_at = epoch_to_iso(stat_result.st_ctime)
        result.timestamp_note = "st_ctime is inode-change time on this OS, not creation time."

    if not result.is_regular_file:
        result.errors.append("Path is not a regular file (directory, device or link target).")
        result.findings.append(finding(ERROR, "NOT_REGULAR_FILE", "Target is not a regular file."))
        return result
    if result.is_empty:
        result.findings.append(finding(ERROR, "EMPTY_FILE", "File size is 0 bytes."))

    try:
        with path.open("rb") as fh:
            fh.read(1)
        result.readable = True
    except OSError as exc:
        result.errors.append(f"File is not readable: {exc}")
        result.findings.append(finding(ERROR, "NOT_READABLE", f"Cannot open file for reading: {exc}"))
        return result

    if calculate_sha256:
        try:
            result.sha256 = compute_sha256(
                path, chunk_size=chunk_size, progress=progress, total_size=result.size_bytes
            )
            result.sha256_status = OK
        except OSError as exc:
            result.sha256_status = FAILED
            result.errors.append(f"SHA-256 failed: {exc}")
            result.findings.append(finding(WARNING, "HASH_FAILED", f"Could not compute SHA-256: {exc}"))
    else:
        result.findings.append(finding(INFO, "HASH_SKIPPED", "SHA-256 disabled by configuration."))

    if result.size_bytes >= 1 * 1024 * 1024 * 1024:
        result.findings.append(
            finding(INFO, "LARGE_FILE", "Large file: hashing and decode checks may take a while.",
                    size_human=result.size_human)
        )

    if result.errors:
        result.status = PARTIAL
    else:
        result.status = OK
    log.info("Inspected '%s' (%s)", result.name, result.size_human)
    return result