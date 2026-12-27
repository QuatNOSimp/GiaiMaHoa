from __future__ import annotations

import hashlib

from video_tool.analyzer.file_inspector import inspect_file


def test_sha256_matches_hashlib(tmp_path):
    path = tmp_path / "abc.mp4"
    path.write_bytes(b"abc")
    result = inspect_file(str(path))
    assert result.sha256 == hashlib.sha256(b"abc").hexdigest()
    assert result.size_bytes == 3
    assert result.status == "OK"


def test_missing_file(tmp_path):
    result = inspect_file(str(tmp_path / "none.mp4"))
    assert result.exists is False and result.status == "FAILED"


def test_empty_path():
    result = inspect_file("")
    assert result.status == "FAILED"


def test_directory_is_rejected(tmp_path):
    result = inspect_file(str(tmp_path))
    assert result.is_regular_file is False


def test_empty_file_flagged(empty_mp4):
    result = inspect_file(str(empty_mp4))
    assert result.is_empty is True
    assert any(f.code == "EMPTY_FILE" for f in result.findings)


def test_quoted_unicode_path(unicode_mp4):
    result = inspect_file(f'"{unicode_mp4}"')
    assert result.readable is True and result.sha256


def test_spaces_path(spaces_mp4):
    assert inspect_file(str(spaces_mp4)).readable is True


def test_hash_can_be_disabled(valid_mp4):
    result = inspect_file(str(valid_mp4), calculate_sha256=False)
    assert result.sha256 is None and result.sha256_status == "SKIPPED"


def test_progress_callback_runs(valid_mp4):
    calls = []
    inspect_file(str(valid_mp4), chunk_size=4096, progress=lambda d, t: calls.append((d, t)))
    assert calls and calls[-1][0] == calls[-1][1]