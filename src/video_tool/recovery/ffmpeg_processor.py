"""FFmpeg transcoding (explicit consent required). Never writes to the source path."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..models import ERROR, FAILED, OK, WARNING, finding
from ..utils.logger import get_logger
from ..utils.subprocess_runner import resolve_executable, run_command

log = get_logger("ffmpeg_processor")


class ProcessingError(Exception):
    """Raised for unsafe requests (e.g. output == input)."""


@dataclass
class ProcessingResult:
    executed: bool = False
    success: bool = False
    method: str = "NONE"
    command: list[str] = field(default_factory=list)
    output_path: Path | None = None
    returncode: int | None = None
    timed_out: bool = False
    duration_seconds: float = 0.0
    stderr_lines: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    findings: list = field(default_factory=list)
    status: str = FAILED


def locate_ffmpeg(configured: str = "") -> Path | None:
    return resolve_executable(configured, "ffmpeg")


def assert_safe_paths(source: Path, destination: Path) -> None:
    """Refuse to write into the source file or the source folder."""
    src, dst = source.resolve(), destination.resolve()
    if src == dst:
        raise ProcessingError("Destination equals the source file.")
    if dst.parent == src.parent:
        raise ProcessingError("Destination is inside the source folder; use the temporary directory.")
    if dst.exists():
        raise ProcessingError("Destination already exists; overwriting is not allowed.")


def encoder_available(ffmpeg: Path, encoder: str, timeout: int = 40) -> bool:
    result = run_command([str(ffmpeg), "-hide_banner", "-encoders"], timeout=timeout)
    return any(f" {encoder} " in f" {line} " for line in result.stdout.splitlines())


class FFmpegProcessor:
    """Transcoding with conservative, quality-preserving defaults."""

    def __init__(self, config, ffmpeg: Path | None) -> None:
        self.config = config
        self.ffmpeg = ffmpeg

    def transcode(self, source: Path, destination: Path, *, video_codec: str | None = None,
                  audio_codec: str | None = None) -> ProcessingResult:
        result = ProcessingResult(method="TRANSCODE")
        if self.ffmpeg is None:
            result.errors.append("FFmpeg not available.")
            result.findings.append(finding(ERROR, "FFMPEG_MISSING", "FFmpeg executable not found."))
            return result
        if not self.config.recovery.allow_transcode:
            result.errors.append("Transcoding is disabled (recovery.allow_transcode = false).")
            result.findings.append(finding(ERROR, "TRANSCODE_NOT_AUTHORISED",
                                           "Re-encoding requires explicit user consent."))
            return result
        try:
            assert_safe_paths(source, destination)
        except ProcessingError as exc:
            result.errors.append(str(exc))
            result.findings.append(finding(ERROR, "UNSAFE_PATH", str(exc)))
            return result

        rec = self.config.recovery
        vcodec = video_codec or rec.transcode_video_codec
        acodec = audio_codec or rec.transcode_audio_codec
        for encoder in (vcodec, acodec):
            if not encoder_available(self.ffmpeg, encoder):
                result.errors.append(f"Encoder '{encoder}' is not available in this FFmpeg build.")
                result.findings.append(finding(ERROR, "ENCODER_MISSING", f"Encoder '{encoder}' not available."))
                return result

        destination.parent.mkdir(parents=True, exist_ok=True)
        command = [
            str(self.ffmpeg), "-hide_banner", "-nostdin", "-v", "error", "-n",
            "-i", str(source),
            "-map", "0:v?", "-map", "0:a?",
            "-c:v", vcodec, "-preset", rec.transcode_preset, "-crf", str(rec.transcode_crf),
            "-pix_fmt", "yuv420p",
            "-c:a", acodec, "-b:a", "192k",
            "-movflags", "+faststart",
            str(destination),
        ]
        result.command = command
        result.warnings.append(
            f"Re-encoding is lossy: {vcodec} CRF {rec.transcode_crf}, preset {rec.transcode_preset}.")
        result.findings.append(finding(WARNING, "LOSSY_REENCODE",
                                       "Transcoding changes the media data; the source file is untouched."))
        command_result = run_command(command, timeout=self.config.ffmpeg.timeout_seconds)
        result.executed = True
        result.returncode = command_result.returncode
        result.timed_out = command_result.timed_out
        result.duration_seconds = command_result.duration_seconds
        result.stderr_lines = [line for line in command_result.stderr.splitlines() if line.strip()][:40]

        if command_result.timed_out:
            result.errors.append(f"FFmpeg timed out after {self.config.ffmpeg.timeout_seconds}s.")
            result.findings.append(finding(ERROR, "FFMPEG_TIMEOUT", result.errors[-1]))
            return result
        if command_result.error:
            result.errors.append(f"FFmpeg could not run: {command_result.error}")
            return result
        if command_result.returncode != 0 or not destination.is_file() or destination.stat().st_size == 0:
            result.errors.append(f"FFmpeg exited with code {command_result.returncode}; no usable output.")
            result.findings.append(finding(ERROR, "TRANSCODE_FAILED", result.errors[-1],
                                           stderr=result.stderr_lines[:5]))
            return result
        result.success = True
        result.status = OK
        result.output_path = destination
        result.findings.append(finding("INFO", "TRANSCODE_DONE", "Transcoding finished; validation still required."))
        return result