from __future__ import annotations

import pytest

from video_tool.analyzer.file_inspector import inspect_file
from video_tool.analyzer.integrity_checker import check_integrity, classify_ffmpeg_errors
from video_tool.analyzer.mp4_structure import analyze_structure
from video_tool.analyzer.signature_detector import detect_signature


def _run(path, ffmpeg=None):
    size = path.stat().st_size
    info = inspect_file(str(path))
    signature = detect_signature(path, file_size=size, extension=path.suffix.lower())
    structure = analyze_structure(path, file_size=size, is_isobmff_hint=signature.is_isobmff)
    return check_integrity(path, info, signature, structure, None,
                           ffmpeg_executable=ffmpeg, timeout=60, decode_sample_seconds=1)


def test_empty_file(empty_mp4):
    result = _run(empty_mp4)
    assert result.verdict == "EMPTY_FILE"


def test_html_payload_is_not_media(html_mp4):
    result = _run(html_mp4)
    assert result.verdict == "NOT_A_MEDIA_FILE"
    assert result.incomplete_download_indicators


def test_truncated_file(truncated_mp4):
    result = _run(truncated_mp4)
    assert result.status in ("ERRORS", "WARNINGS")


def test_decode_skipped_without_ffmpeg(valid_mp4):
    result = _run(valid_mp4, ffmpeg=None)
    decode_check = next(c for c in result.checks if c["check"] == "ffmpeg_decode")
    assert decode_check["result"] == "SKIPPED"


def test_error_classification():
    buckets = classify_ffmpeg_errors([
        "moov atom not found",
        "Decoder not found for codec xyz",
        "error while decoding MB 12 3",
        "non monotonically increasing dts",
        "something else",
    ])
    assert buckets["container"]["count"] == 1
    assert buckets["codec"]["count"] == 1
    assert buckets["decode"]["count"] == 1
    assert buckets["timestamp"]["count"] == 1
    assert buckets["other"]["count"] == 1


def test_real_file_decodes_cleanly(real_mp4, ffmpeg_exe):
    if real_mp4 is None or ffmpeg_exe is None:
        pytest.skip("FFmpeg not available")
    result = _run(real_mp4, ffmpeg=ffmpeg_exe)
    decode_check = next(c for c in result.checks if c["check"] == "ffmpeg_decode")
    assert decode_check["result"] in ("PASS", "WARN")
    assert result.verdict in ("NO_OBVIOUS_DAMAGE", "MINOR_WARNINGS", "INCONCLUSIVE")