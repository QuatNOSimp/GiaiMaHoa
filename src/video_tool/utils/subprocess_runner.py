"""Safe subprocess execution: no shell, bounded time, bounded output."""
from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

from .logger import get_logger

log = get_logger("subprocess")


@dataclass
class CommandResult:
    args: list[str] = field(default_factory=list)
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    duration_seconds: float = 0.0
    error: str | None = None
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.error is None and self.returncode == 0


def resolve_executable(configured: str, tool_name: str) -> Path | None:
    """Explicit config path wins; otherwise search PATH. Never hardcode a location."""
    if configured:
        candidate = Path(os.path.expandvars(configured)).expanduser()
        try:
            if candidate.is_file():
                return candidate.resolve()
        except OSError:
            pass
        found = shutil.which(configured)
        return Path(found).resolve() if found else None
    found = shutil.which(tool_name)
    return Path(found).resolve() if found else None


def _decode(data: bytes | None) -> str:
    if not data:
        return ""
    return data.decode("utf-8", errors="replace")


def run_command(
    args: Sequence[str],
    timeout: int,
    *,
    max_output_chars: int = 200_000,
    cwd: Path | None = None,
) -> CommandResult:
    """Run an executable with shell=False. All failure modes are returned, not raised."""
    argv = [str(a) for a in args]
    result = CommandResult(args=argv)
    if not argv or any(not isinstance(a, str) or a == "" for a in argv):
        result.error = "INVALID_ARGUMENTS"
        return result

    creationflags = 0
    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    started = time.perf_counter()
    try:
        completed = subprocess.run(  # noqa: S603 - shell=False, argument list, no interpolation
            argv,
            shell=False,
            capture_output=True,
            timeout=max(1, int(timeout)),
            cwd=str(cwd) if cwd else None,
            creationflags=creationflags,
            check=False,
        )
        result.returncode = completed.returncode
        result.stdout = _decode(completed.stdout)
        result.stderr = _decode(completed.stderr)
    except subprocess.TimeoutExpired as exc:
        result.timed_out = True
        result.error = "TIMEOUT"
        result.stdout = _decode(exc.stdout if isinstance(exc.stdout, bytes) else None)
        result.stderr = _decode(exc.stderr if isinstance(exc.stderr, bytes) else None)
        log.warning("Command timed out after %ss: %s", timeout, argv[0])
    except FileNotFoundError:
        result.error = "EXECUTABLE_NOT_FOUND"
        log.warning("Executable not found: %s", argv[0])
    except PermissionError as exc:
        result.error = f"PERMISSION_DENIED: {exc}"
    except OSError as exc:
        result.error = f"OS_ERROR: {exc}"
    finally:
        result.duration_seconds = round(time.perf_counter() - started, 3)

    for attr in ("stdout", "stderr"):
        text = getattr(result, attr)
        if len(text) > max_output_chars:
            setattr(result, attr, text[:max_output_chars] + "\n...[output truncated]")
            result.truncated = True
    return result