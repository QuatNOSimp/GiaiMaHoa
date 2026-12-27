"""MODULE 4 - FFprobe integration (JSON output, no shell, no crash on failure)."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from ..models import ERROR, FAILED, INFO, OK, PARTIAL, SKIPPED, WARNING, Finding, finding
from ..utils.logger import get_logger
from ..utils.subprocess_runner import CommandResult, resolve_executable, run_command

log = get_logger("ffprobe")


@dataclass
class FFprobeResult:
    available: bool = False
    executable: str | None = None
    version: str | None = None
    executed: bool = False
    returncode: int | None = None
    timed_out: bool = False
    format_name: str | None = None
    format_long_name: str | None = None
    duration_seconds: float | None = None
    bit_rate_bps: int | None = None
    nb_streams: int | None = None
    container_tags: dict = field(default_factory=dict)
    streams: list[dict] = field(default_factory=list)
    video_streams: list[dict] = field(default_factory=list)
    audio_streams: list[dict] = field(default_factory=list)
    subtitle_streams: list[dict] = field(default_factory=list)
    other_streams: list[dict] = field(default_factory=list)
    raw_format: dict = field(default_factory=dict)
    stderr_excerpt: str = ""
    error: str | None = None
    status: str = SKIPPED
    findings: list[Finding] = field(default_factory=list)


def locate_ffprobe(configured: str = "") -> Path | None:
    return resolve_executable(configured, "ffprobe")


def locate_ffmpeg(configured: str = "") -> Path | None:
    return resolve_executable(configured, "ffmpeg")


def ffprobe_version(executable: Path, timeout: int = 20) -> str | None:
    result = run_command([str(executable), "-version"], timeout=timeout, max_output_chars=4000)
    if result.stdout:
        return result.stdout.splitlines()[0].strip()
    return None


def _to_int(value) -> int | None:
    try:
        if value is None or value == "N/A":
            return None
        return int(value)
    except (TypeError, ValueError):
        return None


def _to_float(value) -> float | None:
    try:
        if value is None or value == "N/A":
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def _rate(value: str | None) -> float | None:
    if not value or value in ("0/0", "N/A"):
        return None
    try:
        if "/" in value:
            num, den = value.split("/", 1)
            den_f = float(den)
            return round(float(num) / den_f, 6) if den_f else None
        return float(value)
    except (ValueError, ZeroDivisionError):
        return None


def normalize_stream(raw: dict) -> dict:
    codec_type = raw.get("codec_type", "unknown")
    return {
        "index": raw.get("index"),
        "codec_type": codec_type,
        "codec_name": raw.get("codec_name"),
        "codec_long_name": raw.get("codec_long_name"),
        "codec_tag_string": raw.get("codec_tag_string"),
        "profile": raw.get("profile"),
        "level": raw.get("level"),
        "width": _to_int(raw.get("width")),
        "height": _to_int(raw.get("height")),
        "coded_width": _to_int(raw.get("coded_width")),
        "coded_height": _to_int(raw.get("coded_height")),
        "pix_fmt": raw.get("pix_fmt"),
        "bits_per_raw_sample": _to_int(raw.get("bits_per_raw_sample")),
        "color_space": raw.get("color_space"),
        "color_transfer": raw.get("color_transfer"),
        "color_primaries": raw.get("color_primaries"),
        "color_range": raw.get("color_range"),
        "field_order": raw.get("field_order"),
        "r_frame_rate": raw.get("r_frame_rate"),
        "avg_frame_rate": raw.get("avg_frame_rate"),
        "fps": _rate(raw.get("r_frame_rate")),
        "avg_fps": _rate(raw.get("avg_frame_rate")),
        "time_base": raw.get("time_base"),
        "start_time": _to_float(raw.get("start_time")),
        "duration": _to_float(raw.get("duration")),
        "bit_rate": _to_int(raw.get("bit_rate")),
        "nb_frames": _to_int(raw.get("nb_frames")),
        "sample_rate": _to_int(raw.get("sample_rate")),
        "sample_fmt": raw.get("sample_fmt"),
        "channels": _to_int(raw.get("channels")),
        "channel_layout": raw.get("channel_layout"),
        "display_aspect_ratio": raw.get("display_aspect_ratio"),
        "tags": raw.get("tags", {}) or {},
        "disposition": raw.get("disposition", {}) or {},
    }


def analyze_with_ffprobe(path: Path, *, executable: Path | None, timeout: int = 120) -> FFprobeResult:
    """Run ffprobe -show_format -show_streams -of json and normalise the answer."""
    result = FFprobeResult()
    if executable is None:
        result.findings.append(finding(WARNING, "FFPROBE_MISSING",
                                       "FFprobe not found (config path or PATH). Stream analysis skipped."))
        result.status = SKIPPED
        result.error = "EXECUTABLE_NOT_FOUND"
        return result

    result.available = True
    result.executable = str(executable)
    result.version = ffprobe_version(executable, timeout=min(timeout, 20))

    command = [str(executable), "-v", "error", "-hide_banner",
               "-show_format", "-show_streams", "-of", "json", str(path)]
    command_result: CommandResult = run_command(command, timeout=timeout)
    result.executed = True
    result.returncode = command_result.returncode
    result.timed_out = command_result.timed_out
    result.stderr_excerpt = command_result.stderr[:4000]

    if command_result.timed_out:
        result.status = FAILED
        result.error = "TIMEOUT"
        result.findings.append(finding(ERROR, "FFPROBE_TIMEOUT",
                                       f"FFprobe exceeded the {timeout}s timeout.", timeout=timeout))
        return result
    if command_result.error:
        result.status = FAILED
        result.error = command_result.error
        result.findings.append(finding(ERROR, "FFPROBE_ERROR", f"FFprobe failed: {command_result.error}"))
        return result

    try:
        payload = json.loads(command_result.stdout or "")
    except ValueError as exc:
        result.status = FAILED
        result.error = "INVALID_JSON"
        result.findings.append(finding(ERROR, "FFPROBE_BAD_JSON",
                                       f"FFprobe returned invalid JSON: {exc}",
                                       stdout_excerpt=command_result.stdout[:400]))
        return result
    if not isinstance(payload, dict):
        result.status = FAILED
        result.error = "UNEXPECTED_JSON"
        return result

    fmt = payload.get("format", {}) or {}
    result.raw_format = fmt
    result.format_name = fmt.get("format_name")
    result.format_long_name = fmt.get("format_long_name")
    result.duration_seconds = _to_float(fmt.get("duration"))
    result.bit_rate_bps = _to_int(fmt.get("bit_rate"))
    result.nb_streams = _to_int(fmt.get("nb_streams"))
    result.container_tags = fmt.get("tags", {}) or {}
    result.streams = [normalize_stream(s) for s in payload.get("streams", []) if isinstance(s, dict)]
    result.video_streams = [s for s in result.streams if s["codec_type"] == "video"]
    result.audio_streams = [s for s in result.streams if s["codec_type"] == "audio"]
    result.subtitle_streams = [s for s in result.streams if s["codec_type"] == "subtitle"]
    result.other_streams = [
        s for s in result.streams if s["codec_type"] not in ("video", "audio", "subtitle")
    ]

    if command_result.returncode != 0:
        result.status = PARTIAL
        result.error = f"NONZERO_EXIT_{command_result.returncode}"
        result.findings.append(finding(ERROR, "FFPROBE_NONZERO",
                                       "FFprobe reported errors while reading the file.",
                                       returncode=command_result.returncode,
                                       stderr_excerpt=result.stderr_excerpt[:1000]))
    else:
        result.status = OK

    if not result.streams:
        result.findings.append(finding(ERROR, "NO_STREAMS", "FFprobe recognised no streams in this file."))
        result.status = PARTIAL
    else:
        if not result.video_streams:
            result.findings.append(finding(INFO, "NO_VIDEO_STREAM",
                                           "No video stream (audio-only or data-only file). This is not corruption."))
        if len(result.video_streams) > 1:
            result.findings.append(finding(INFO, "MULTIPLE_VIDEO_STREAMS",
                                           f"{len(result.video_streams)} video streams present.",
                                           count=len(result.video_streams)))
        attached_pics = [s for s in result.video_streams if s["disposition"].get("attached_pic") == 1]
        if attached_pics and len(result.video_streams) == len(attached_pics):
            result.findings.append(finding(INFO, "COVER_ART_ONLY",
                                           "All video streams are attached pictures (cover art), not real video."))
    return result