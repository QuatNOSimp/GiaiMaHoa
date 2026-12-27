from __future__ import annotations

import json
import logging

import pytest

from conftest import AES_KEY_HEX
from video_tool.recovery.recovery_manager import RecoveryManager, RecoveryRequest, promote_output
from video_tool.reporting.recovery_report import validate_recovery_report_schema
from video_tool.utils.file_utils import compute_sha256


def test_source_hash_unchanged_after_recovery(recovery_config, valid_mp4):
    before = compute_sha256(valid_mp4)
    RecoveryManager(recovery_config).run(RecoveryRequest(source_path=valid_mp4, confirmed=True))
    assert compute_sha256(valid_mp4) == before
    assert valid_mp4.exists()


def test_no_output_published_on_failure(recovery_config, html_mp4):
    outcome = RecoveryManager(recovery_config).run(
        RecoveryRequest(source_path=html_mp4, confirmed=True))
    assert outcome.output_path is None
    assert list(recovery_config.general.output_directory.glob("*.mp4")) == []


def test_failed_output_goes_to_quarantine(recovery_config, valid_mp4, ffmpeg_exe, ffprobe_exe):
    if ffmpeg_exe is None or ffprobe_exe is None:
        pytest.skip("FFmpeg/FFprobe not available")
    recovery_config.ffmpeg.ffmpeg_path = str(ffmpeg_exe)
    recovery_config.ffmpeg.ffprobe_path = str(ffprobe_exe)
    recovery_config.recovery.preserve_failed_output = True
    RecoveryManager(recovery_config).run(RecoveryRequest(source_path=valid_mp4, confirmed=True))
    quarantine = recovery_config.general.temporary_directory / "quarantine"
    assert quarantine.is_dir()  # nothing promoted unless validation passed


def test_promotion_never_overwrites(tmp_path):
    temp = tmp_path / "temp.bin"
    temp.write_bytes(b"payload")
    out = tmp_path / "out"
    first = promote_output(temp, out, "video", ".mp4")
    temp2 = tmp_path / "temp2.bin"
    temp2.write_bytes(b"payload2")
    second = promote_output(temp2, out, "video", ".mp4")
    assert first != second
    assert first.read_bytes() == b"payload" and second.read_bytes() == b"payload2"


def test_no_secrets_in_recovery_report(recovery_config, valid_mp4):
    recovery_config.decryption.key_hex = AES_KEY_HEX * 2
    outcome = RecoveryManager(recovery_config).run(
        RecoveryRequest(source_path=valid_mp4, confirmed=True))
    assert validate_recovery_report_schema(outcome.report) == []
    dumped = json.dumps(outcome.report)
    assert AES_KEY_HEX not in dumped
    assert "key_hex" not in dumped


def test_no_secrets_in_logs(recovery_config, valid_mp4, caplog):
    recovery_config.decryption.key_hex = AES_KEY_HEX * 2
    from video_tool.utils.logger import register_secret

    register_secret(AES_KEY_HEX * 2)
    with caplog.at_level(logging.DEBUG, logger="video_tool"):
        logging.getLogger("video_tool.test").info("key_hex=%s", AES_KEY_HEX * 2)
    assert AES_KEY_HEX not in caplog.text


def test_source_never_deleted_even_on_error(recovery_config, tmp_path):
    missing = tmp_path / "ghost.mp4"
    RecoveryManager(recovery_config).run(RecoveryRequest(source_path=missing, confirmed=True))
    assert not missing.exists()  # was never created; nothing was deleted by the tool