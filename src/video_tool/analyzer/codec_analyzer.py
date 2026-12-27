"""MODULE 5 - codec facts and INFORMATIONAL compatibility notes (never guesses incompatibility)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from ..models import INFO, OK, SKIPPED, WARNING, Finding, finding
from ..utils.logger import get_logger
from ..utils.subprocess_runner import run_command
from .ffprobe_analyzer import FFprobeResult

log = get_logger("codec")

PIX_FMT_BITS = {
    "yuv420p": 8, "yuvj420p": 8, "yuv422p": 8, "yuv444p": 8, "nv12": 8, "rgb24": 8, "bgr24": 8,
    "yuv420p10le": 10, "yuv422p10le": 10, "yuv444p10le": 10, "p010le": 10,
    "yuv420p12le": 12, "yuv422p12le": 12, "yuv444p12le": 12,
}

KNOWN_COMPATIBILITY = {
    "h264": "H.264/AVC: broadly supported by players, browsers and Windows 11.",
    "hevc": "H.265/HEVC: supported on modern hardware; Windows may require the HEVC Video Extensions.",
    "av1": "AV1: supported by current browsers/players; older devices may lack hardware decoding.",
    "vp9": "VP9: widely supported in browsers; MP4 carriage is less common than WebM.",
    "vp8": "VP8: usually carried in WebM; MP4 carriage is unusual.",
    "mpeg4": "MPEG-4 Part 2: legacy but widely decodable.",
    "mpeg2video": "MPEG-2: legacy, common in broadcast/DVD workflows.",
    "prores": "Apple ProRes: editing codec, large files, limited consumer-player support.",
    "aac": "AAC: broadly supported audio codec.",
    "mp3": "MP3: universally supported.",
    "ac3": "AC-3 (Dolby Digital): common in broadcast; support varies by player.",
    "eac3": "E-AC-3 (Dolby Digital Plus): streaming/broadcast; support varies by player.",
    "opus": "Opus: modern, well supported in browsers; MP4 carriage is newer.",
    "flac": "FLAC: lossless, supported by most modern players.",
    "alac": "Apple Lossless: native on Apple platforms, supported by FFmpeg.",
    "pcm_s16le": "Uncompressed PCM: universally decodable, large bitrate.",
    "mov_text": "MP4 timed text (tx3g): standard MP4 subtitle format.",
    "subrip": "SubRip text subtitles.",
}


@dataclass
class CodecAnalysis:
    analyzed: bool = False
    video: list[dict] = field(default_factory=list)
    audio: list[dict] = field(default_factory=list)
    subtitle: list[dict] = field(default_factory=list)
    decoder_support: dict[str, str] = field(default_factory=dict)
    compatibility: list[dict] = field(default_factory=list)
    summary: str = ""
    status: str = SKIPPED
    findings: list[Finding] = field(default_factory=list)


def list_ffmpeg_decoders(ffmpeg: Path | None, timeout: int = 40) -> set[str]:
    """Return decoder names known to the local FFmpeg build (empty set if unavailable)."""
    if ffmpeg is None:
        return set()
    result = run_command([str(ffmpeg), "-hide_banner", "-decoders"], timeout=timeout)
    if not result.stdout:
        return set()
    names: set[str] = set()
    for line in result.stdout.splitlines():
        match = re.match(r"^\s*[VAS][.FSXBD]{5}\s+(\S+)", line)
        if match:
            names.add(match.group(1))
    return names


def _bit_depth(stream: dict) -> int | None:
    if stream.get("bits_per_raw_sample"):
        return stream["bits_per_raw_sample"]
    return PIX_FMT_BITS.get(stream.get("pix_fmt") or "")


def analyze_codecs(
    probe: FFprobeResult | None, *, ffmpeg_executable: Path | None = None, timeout: int = 40
) -> CodecAnalysis:
    """Derive codec facts strictly from FFprobe output; mark unknowns as UNKNOWN."""
    analysis = CodecAnalysis()
    if probe is None or not probe.streams:
        analysis.findings.append(finding(INFO, "CODEC_SKIPPED",
                                         "No FFprobe stream data available; codec analysis not performed."))
        return analysis

    analysis.analyzed = True
    analysis.status = OK
    decoders = list_ffmpeg_decoders(ffmpeg_executable, timeout=timeout)

    for stream in probe.video_streams:
        analysis.video.append({
            "stream_index": stream["index"],
            "codec": stream.get("codec_name") or "UNKNOWN",
            "codec_long_name": stream.get("codec_long_name") or "UNKNOWN",
            "profile": stream.get("profile") or "UNKNOWN",
            "level": stream.get("level"),
            "resolution": f"{stream['width']}x{stream['height']}" if stream.get("width") else "UNKNOWN",
            "width": stream.get("width"),
            "height": stream.get("height"),
            "pixel_format": stream.get("pix_fmt") or "UNKNOWN",
            "bit_depth": _bit_depth(stream) or "UNKNOWN",
            "fps": stream.get("fps"),
            "average_frame_rate": stream.get("avg_fps"),
            "r_frame_rate": stream.get("r_frame_rate"),
            "avg_frame_rate": stream.get("avg_frame_rate"),
            "bitrate_bps": stream.get("bit_rate"),
            "color_space": stream.get("color_space") or "UNKNOWN",
            "color_transfer": stream.get("color_transfer") or "UNKNOWN",
            "color_primaries": stream.get("color_primaries") or "UNKNOWN",
            "color_range": stream.get("color_range") or "UNKNOWN",
            "attached_pic": stream["disposition"].get("attached_pic") == 1,
        })

    for stream in probe.audio_streams:
        analysis.audio.append({
            "stream_index": stream["index"],
            "codec": stream.get("codec_name") or "UNKNOWN",
            "codec_long_name": stream.get("codec_long_name") or "UNKNOWN",
            "profile": stream.get("profile") or "UNKNOWN",
            "sample_rate": stream.get("sample_rate"),
            "channels": stream.get("channels"),
            "channel_layout": stream.get("channel_layout") or "UNKNOWN",
            "sample_format": stream.get("sample_fmt") or "UNKNOWN",
            "bitrate_bps": stream.get("bit_rate"),
        })

    for stream in probe.subtitle_streams:
        analysis.subtitle.append({
            "stream_index": stream["index"],
            "codec": stream.get("codec_name") or "UNKNOWN",
            "language": (stream.get("tags") or {}).get("language", "UNKNOWN"),
        })

    for stream in probe.streams:
        name = stream.get("codec_name")
        if not name:
            analysis.decoder_support[f"stream_{stream['index']}"] = "UNKNOWN"
            analysis.findings.append(finding(WARNING, "CODEC_UNIDENTIFIED",
                                             f"Stream {stream['index']} has no identified codec.",
                                             stream_index=stream["index"]))
            continue
        if not decoders:
            state = "UNKNOWN"
        else:
            state = "AVAILABLE" if name in decoders else "NOT_FOUND"
        analysis.decoder_support[name] = state
        if state == "NOT_FOUND":
            analysis.findings.append(
                finding(WARNING, "DECODER_NOT_FOUND",
                        f"FFprobe identifies '{name}' but this FFmpeg build lists no decoder for it. "
                        "This is a local tooling limitation, not proof that the file is broken.",
                        codec=name)
            )
        note = KNOWN_COMPATIBILITY.get(name)
        analysis.compatibility.append({
            "codec": name,
            "codec_type": stream["codec_type"],
            "decoder_in_local_ffmpeg": state,
            "note": note or "No compatibility data available (UNKNOWN). This is not evidence of incompatibility.",
            "assessment": "INFORMATIONAL",
        })

    analysis.findings.append(finding(INFO, "COMPATIBILITY_SCOPE",
                                     "Compatibility notes are informational; playback depends on the target player/device."))
    parts = []
    if analysis.video:
        parts.append("video: " + ", ".join(v["codec"] for v in analysis.video))
    if analysis.audio:
        parts.append("audio: " + ", ".join(a["codec"] for a in analysis.audio))
    if analysis.subtitle:
        parts.append("subtitle: " + ", ".join(s["codec"] for s in analysis.subtitle))
    analysis.summary = "; ".join(parts) if parts else "No streams identified."
    return analysis