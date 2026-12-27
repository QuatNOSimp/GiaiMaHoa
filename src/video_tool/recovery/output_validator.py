"""Mandatory verification: a produced file is NOT proof of recovery."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..analyzer.ffprobe_analyzer import FFprobeResult, analyze_with_ffprobe
from ..analyzer.integrity_checker import classify_ffmpeg_errors
from ..models import CRITICAL, ERROR, INFO, WARNING, finding
from ..utils.file_utils import compute_sha256
from ..utils.logger import get_logger
from ..utils.subprocess_runner import run_command

log = get_logger("output_validator")

RECOVERY_SUCCESS = "RECOVERY_SUCCESS"
RECOVERY_PARTIAL = "RECOVERY_PARTIAL"
RECOVERY_FAILED = "RECOVERY_FAILED"
OUTPUT_INVALID = "OUTPUT_INVALID"
OUTPUT_NOT_CREATED = "OUTPUT_NOT_CREATED"

QUICK_DECODE_SECONDS = 5
DURATION_TOLERANCE_RATIO = 0.02


@dataclass
class ValidationResult:
    overall_status: str = OUTPUT_NOT_CREATED
    container_valid: bool = False
    video_stream_valid: bool = False
    audio_stream_valid: bool = False
    decode_test_passed: bool = False
    decode_scope: str = "not run"
    duration_seconds: float | None = None
    resolution: str | None = None
    video_codec: str | None = None
    audio_codec: str | None = None
    bit_rate: int | None = None
    format_name: str | None = None
    stream_count: int = 0
    metadata: dict = field(default_factory=dict)
    decode_errors: dict = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    findings: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "container_valid": self.container_valid,
            "video_stream_valid": self.video_stream_valid,
            "audio_stream_valid": self.audio_stream_valid,
            "decode_test_passed": self.decode_test_passed,
            "overall_status": self.overall_status,
            "decode_scope": self.decode_scope,
            "duration_seconds": self.duration_seconds,
            "resolution": self.resolution,
            "video_codec": self.video_codec,
            "audio_codec": self.audio_codec,
            "bit_rate": self.bit_rate,
            "format_name": self.format_name,
            "stream_count": self.stream_count,
            "metadata": self.metadata,
            "decode_errors": self.decode_errors,
            "warnings": self.warnings,
            "errors": self.errors,
            "findings": [f.__dict__ if hasattr(f, "__dict__") else f for f in self.findings],
        }


def verify_source_unchanged(source: Path, sha256_before: str | None, size_before: int | None) -> dict:
    """Re-hash the source. Any change is a CRITICAL, process-stopping event."""
    if sha256_before is None:
        return {"checked": False, "unchanged": None, "reason": "no baseline hash"}
    try:
        current_size = source.stat().st_size
        current = compute_sha256(source)
    except OSError as exc:
        return {"checked": False, "unchanged": None, "reason": f"cannot re-read source: {exc}"}
    unchanged = current == sha256_before and (size_before is None or current_size == size_before)
    return {
        "checked": True, "unchanged": unchanged,
        "sha256_before": sha256_before, "sha256_after": current,
        "size_before": size_before, "size_after": current_size,
    }


class OutputValidator:
    def __init__(self, config, *, ffprobe: Path | None, ffmpeg: Path | None) -> None:
        self.config = config
        self.ffprobe = ffprobe
        self.ffmpeg = ffmpeg

    def validate(self, output_path: Path | None, *, source_probe: FFprobeResult | None = None,
                 full_decode: bool | None = None) -> ValidationResult:
        result = ValidationResult()
        if output_path is None or not output_path.is_file() or output_path.stat().st_size == 0:
            result.overall_status = OUTPUT_NOT_CREATED
            result.errors.append("No output file was created.")
            result.findings.append(finding(ERROR, "OUTPUT_NOT_CREATED", result.errors[-1]))
            return result

        probe = analyze_with_ffprobe(output_path, executable=self.ffprobe,
                                     timeout=min(self.config.ffmpeg.timeout_seconds, 300))
        if not probe.executed or probe.error in ("TIMEOUT", "EXECUTABLE_NOT_FOUND"):
            result.overall_status = RECOVERY_FAILED
            result.errors.append(f"Mandatory FFprobe validation could not run ({probe.error}).")
            result.findings.append(finding(ERROR, "VALIDATION_INCOMPLETE", result.errors[-1]))
            return result

        result.format_name = probe.format_name
        result.stream_count = len(probe.streams)
        result.duration_seconds = probe.duration_seconds
        result.bit_rate = probe.bit_rate_bps
        result.metadata = probe.container_tags
        result.container_valid = bool(probe.format_name) and bool(probe.streams)
        if probe.video_streams:
            first = probe.video_streams[0]
            result.video_stream_valid = bool(first.get("codec_name")) and bool(first.get("width"))
            result.resolution = f"{first.get('width')}x{first.get('height')}"
            result.video_codec = first.get("codec_name")
        if probe.audio_streams:
            first = probe.audio_streams[0]
            result.audio_stream_valid = bool(first.get("codec_name")) and bool(first.get("sample_rate"))
            result.audio_codec = first.get("codec_name")

        if not result.container_valid:
            result.overall_status = OUTPUT_INVALID
            result.errors.append("FFprobe does not recognise a valid container with streams.")
            result.findings.append(finding(ERROR, "OUTPUT_INVALID", result.errors[-1],
                                           stderr=probe.stderr_excerpt[:400]))
            return result

        # ---- mandatory decode test -----------------------------------------
        if self.ffmpeg is None:
            result.overall_status = RECOVERY_FAILED
            result.errors.append("Mandatory FFmpeg decode validation could not run (FFmpeg missing).")
            result.findings.append(finding(ERROR, "VALIDATION_INCOMPLETE", result.errors[-1]))
            return result

        full = self.config.recovery.full_decode_validation if full_decode is None else full_decode
        result.decode_scope = "full decode" if full else f"quick decode ({QUICK_DECODE_SECONDS}s)"
        command = [str(self.ffmpeg), "-hide_banner", "-nostdin", "-v", "error", "-i", str(output_path)]
        if not full:
            command += ["-t", str(QUICK_DECODE_SECONDS)]
        command += ["-map", "0:v?", "-map", "0:a?", "-f", "null", "-"]
        decode = run_command(command, timeout=self.config.ffmpeg.timeout_seconds, max_output_chars=120_000)
        lines = [line for line in decode.stderr.splitlines() if line.strip()]
        result.decode_errors = classify_ffmpeg_errors(lines[:2000])
        result.decode_errors["stderr_line_count"] = len(lines)
        result.decode_errors["timed_out"] = decode.timed_out

        if decode.timed_out:
            result.overall_status = RECOVERY_FAILED
            result.errors.append("Decode validation timed out; the output is not fully verified.")
            result.findings.append(finding(ERROR, "DECODE_TIMEOUT", result.errors[-1]))
            return result
        if decode.error:
            result.overall_status = RECOVERY_FAILED
            result.errors.append(f"Decode validation could not run: {decode.error}")
            return result

        blocking = sum(result.decode_errors[k]["count"] for k in ("container", "codec", "decode"))
        result.decode_test_passed = decode.returncode == 0 and blocking == 0
        if not result.decode_test_passed:
            result.warnings.append(f"{blocking} blocking decode error line(s); exit code {decode.returncode}.")

        # ---- compare with the source ---------------------------------------
        partial_reasons: list[str] = []
        if source_probe is not None and source_probe.executed:
            if source_probe.video_streams and not probe.video_streams:
                partial_reasons.append("Video stream present in the source is missing in the output.")
            if source_probe.audio_streams and not probe.audio_streams:
                partial_reasons.append("Audio stream present in the source is missing in the output.")
            if source_probe.duration_seconds and probe.duration_seconds:
                loss = source_probe.duration_seconds - probe.duration_seconds
                if loss > max(0.5, source_probe.duration_seconds * DURATION_TOLERANCE_RATIO):
                    partial_reasons.append(
                        f"Output is {loss:.2f}s shorter than the source (data could not be recovered).")
        if result.decode_errors.get("timestamp", {}).get("count"):
            partial_reasons.append("Timestamp irregularities were reported during decoding.")

        if not result.decode_test_passed:
            result.overall_status = RECOVERY_PARTIAL if (result.video_stream_valid or result.audio_stream_valid) else RECOVERY_FAILED
        elif partial_reasons:
            result.overall_status = RECOVERY_PARTIAL
        else:
            result.overall_status = RECOVERY_SUCCESS

        result.warnings.extend(partial_reasons)
        severity = INFO if result.overall_status == RECOVERY_SUCCESS else WARNING
        result.findings.append(finding(severity, "VALIDATION_RESULT",
                                       f"Output classified as {result.overall_status}.",
                                       scope=result.decode_scope))
        if result.overall_status != RECOVERY_SUCCESS:
            result.findings.append(finding(WARNING, "NOT_FULLY_RECOVERED",
                                           "The output must not be presented as a complete recovery."))
        return result