from __future__ import annotations

import pytest

from video_tool.analyzer import ffprobe_analyzer as fa
from video_tool.utils.subprocess_runner import CommandResult


def test_missing_executable(valid_mp4):
    result = fa.analyze_with_ffprobe(valid_mp4, executable=None)
    assert result.status == "SKIPPED" and result.available is False


def test_timeout_is_handled(valid_mp4, monkeypatch, tmp_path):
    fake = tmp_path / "ffprobe.exe"
    fake.write_bytes(b"")
    monkeypatch.setattr(fa, "ffprobe_version", lambda *a, **k: "ffprobe version test")
    monkeypatch.setattr(fa, "run_command", lambda *a, **k: CommandResult(timed_out=True, error="TIMEOUT"))
    result = fa.analyze_with_ffprobe(valid_mp4, executable=fake, timeout=1)
    assert result.status == "FAILED" and result.timed_out is True


def test_invalid_json_is_handled(valid_mp4, monkeypatch, tmp_path):
    fake = tmp_path / "ffprobe.exe"
    fake.write_bytes(b"")
    monkeypatch.setattr(fa, "ffprobe_version", lambda *a, **k: "ffprobe version test")
    monkeypatch.setattr(fa, "run_command", lambda *a, **k: CommandResult(returncode=0, stdout="not json"))
    result = fa.analyze_with_ffprobe(valid_mp4, executable=fake)
    assert result.error == "INVALID_JSON" and result.status == "FAILED"


def test_nonzero_exit_is_partial(valid_mp4, monkeypatch, tmp_path):
    fake = tmp_path / "ffprobe.exe"
    fake.write_bytes(b"")
    monkeypatch.setattr(fa, "ffprobe_version", lambda *a, **k: "v")
    monkeypatch.setattr(fa, "run_command",
                        lambda *a, **k: CommandResult(returncode=1, stdout='{"streams": []}', stderr="moov atom not found"))
    result = fa.analyze_with_ffprobe(valid_mp4, executable=fake)
    assert result.status == "PARTIAL"


def test_rate_parsing():
    assert fa._rate("30000/1001") == pytest.approx(29.97, abs=0.01)
    assert fa._rate("0/0") is None
    assert fa._rate(None) is None


def test_real_file(real_mp4, ffprobe_exe):
    if real_mp4 is None or ffprobe_exe is None:
        pytest.skip("FFmpeg/FFprobe not available")
    result = fa.analyze_with_ffprobe(real_mp4, executable=ffprobe_exe, timeout=60)
    assert result.status == "OK"
    assert result.video_streams and result.audio_streams
    assert result.video_streams[0]["width"] == 160


def test_audio_only_file(audio_only_mp4, ffprobe_exe):
    if audio_only_mp4 is None or ffprobe_exe is None:
        pytest.skip("FFmpeg/FFprobe not available")
    result = fa.analyze_with_ffprobe(audio_only_mp4, executable=ffprobe_exe, timeout=60)
    assert result.video_streams == [] and result.audio_streams
    assert any(f.code == "NO_VIDEO_STREAM" for f in result.findings)


def test_multiple_streams(multi_stream_mp4, ffprobe_exe):
    if multi_stream_mp4 is None or ffprobe_exe is None:
        pytest.skip("FFmpeg/FFprobe not available")
    result = fa.analyze_with_ffprobe(multi_stream_mp4, executable=ffprobe_exe, timeout=60)
    assert len(result.audio_streams) == 2