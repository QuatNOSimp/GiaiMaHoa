from __future__ import annotations

import pytest

from video_tool.recovery.output_validator import (
    OUTPUT_INVALID, OUTPUT_NOT_CREATED, RECOVERY_FAILED, RECOVERY_SUCCESS, OutputValidator,
    verify_source_unchanged,
)


def _validator(config, ffmpeg=None, ffprobe=None):
    return OutputValidator(config, ffprobe=ffprobe, ffmpeg=ffmpeg)


def test_missing_output(recovery_config):
    result = _validator(recovery_config).validate(None)
    assert result.overall_status == OUTPUT_NOT_CREATED


def test_zero_byte_output(recovery_config, tmp_path):
    empty = tmp_path / "empty.mp4"
    empty.write_bytes(b"")
    assert _validator(recovery_config).validate(empty).overall_status == OUTPUT_NOT_CREATED


def test_garbage_output_is_invalid(recovery_config, html_mp4, ffmpeg_exe, ffprobe_exe):
    if ffmpeg_exe is None or ffprobe_exe is None:
        pytest.skip("FFmpeg/FFprobe not available")
    result = _validator(recovery_config, ffmpeg_exe, ffprobe_exe).validate(html_mp4)
    assert result.overall_status in (OUTPUT_INVALID, RECOVERY_FAILED)


def test_validation_incomplete_without_tools(recovery_config, valid_mp4):
    result = _validator(recovery_config).validate(valid_mp4)
    assert result.overall_status == RECOVERY_FAILED
    assert result.decode_test_passed is False


def test_real_output_success(recovery_config, real_mp4, ffmpeg_exe, ffprobe_exe):
    if real_mp4 is None or ffmpeg_exe is None or ffprobe_exe is None:
        pytest.skip("FFmpeg/FFprobe not available")
    result = _validator(recovery_config, ffmpeg_exe, ffprobe_exe).validate(real_mp4)
    assert result.container_valid and result.video_stream_valid and result.audio_stream_valid
    assert result.decode_test_passed is True
    assert result.overall_status == RECOVERY_SUCCESS


def test_quick_vs_full_scope(recovery_config, real_mp4, ffmpeg_exe, ffprobe_exe):
    if real_mp4 is None or ffmpeg_exe is None or ffprobe_exe is None:
        pytest.skip("FFmpeg/FFprobe not available")
    quick = _validator(recovery_config, ffmpeg_exe, ffprobe_exe).validate(real_mp4, full_decode=False)
    assert "quick" in quick.decode_scope


def test_audio_only_source_marks_partial(recovery_config, real_mp4, audio_only_mp4, ffmpeg_exe, ffprobe_exe):
    if real_mp4 is None or audio_only_mp4 is None or ffmpeg_exe is None:
        pytest.skip("FFmpeg/FFprobe not available")
    from video_tool.analyzer.ffprobe_analyzer import analyze_with_ffprobe

    source_probe = analyze_with_ffprobe(real_mp4, executable=ffprobe_exe, timeout=60)
    result = _validator(recovery_config, ffmpeg_exe, ffprobe_exe).validate(audio_only_mp4, source_probe=source_probe)
    assert result.overall_status == "RECOVERY_PARTIAL"


def test_hash_change_is_detected(valid_mp4):
    from video_tool.utils.file_utils import compute_sha256

    before = compute_sha256(valid_mp4)
    size = valid_mp4.stat().st_size
    assert verify_source_unchanged(valid_mp4, before, size)["unchanged"] is True
    with valid_mp4.open("ab") as handle:  # deliberate test-only mutation of a fixture copy
        handle.write(b"x")
    assert verify_source_unchanged(valid_mp4, before, size)["unchanged"] is False