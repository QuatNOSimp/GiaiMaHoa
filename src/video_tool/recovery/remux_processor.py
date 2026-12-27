"""Lossless container repackaging (-c copy). Preferred over transcoding."""
from __future__ import annotations

from pathlib import Path

from ..models import ERROR, INFO, OK, finding
from .ffmpeg_processor import FFmpegProcessor, ProcessingError, ProcessingResult, assert_safe_paths
from ..utils.logger import get_logger
from ..utils.subprocess_runner import run_command

log = get_logger("remux")


class RemuxProcessor:
    def __init__(self, config, ffmpeg: Path | None) -> None:
        self.config = config
        self.ffmpeg = ffmpeg

    def remux(self, source: Path, destination: Path, *, container: str = "mp4",
              tolerant: bool = False) -> ProcessingResult:
        """Repackage without re-encoding. `tolerant` regenerates timestamps for damaged input."""
        result = ProcessingResult(method="REMUX")
        if self.ffmpeg is None:
            result.errors.append("FFmpeg not available.")
            result.findings.append(finding(ERROR, "FFMPEG_MISSING", "FFmpeg executable not found."))
            return result
        try:
            assert_safe_paths(source, destination)
        except ProcessingError as exc:
            result.errors.append(str(exc))
            result.findings.append(finding(ERROR, "UNSAFE_PATH", str(exc)))
            return result

        destination.parent.mkdir(parents=True, exist_ok=True)
        command = [str(self.ffmpeg), "-hide_banner", "-nostdin", "-v", "error", "-n"]
        if tolerant:
            command += ["-err_detect", "ignore_err", "-fflags", "+genpts+igndts"]
            result.warnings.append(
                "Tolerant mode: damaged packets are skipped and timestamps regenerated; data loss is possible.")
        command += ["-i", str(source)]
        command += ["-map", "0"] if self.config.recovery.keep_all_streams else ["-map", "0:v?", "-map", "0:a?"]
        command += ["-c", "copy", "-ignore_unknown"]
        if container.lower() in ("mp4", "mov", "m4a", "m4v"):
            command += ["-movflags", "+faststart"]
        command += ["-f", container.lower(), str(destination)]

        result.command = command
        command_result = run_command(command, timeout=self.config.ffmpeg.timeout_seconds)
        result.executed = True
        result.returncode = command_result.returncode
        result.timed_out = command_result.timed_out
        result.duration_seconds = command_result.duration_seconds
        result.stderr_lines = [line for line in command_result.stderr.splitlines() if line.strip()][:40]

        if command_result.timed_out:
            result.errors.append(f"Remux timed out after {self.config.ffmpeg.timeout_seconds}s.")
            result.findings.append(finding(ERROR, "REMUX_TIMEOUT", result.errors[-1]))
            return result
        if command_result.error:
            result.errors.append(f"FFmpeg could not run: {command_result.error}")
            return result
        if command_result.returncode != 0 or not destination.is_file() or destination.stat().st_size == 0:
            result.errors.append(f"Remux failed (exit {command_result.returncode}); no usable output.")
            result.findings.append(finding(ERROR, "REMUX_FAILED", result.errors[-1],
                                           stderr=result.stderr_lines[:5]))
            return result
        if result.stderr_lines:
            result.warnings.append(f"FFmpeg reported {len(result.stderr_lines)} message(s) while remuxing.")
        result.success = True
        result.status = OK
        result.output_path = destination
        result.findings.append(finding(INFO, "REMUX_DONE",
                                       "Stream copy finished (no re-encoding); validation still required."))
        return result