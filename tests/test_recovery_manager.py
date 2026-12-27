from __future__ import annotations

import pytest

from video_tool.analyzer.ffprobe_analyzer import locate_ffmpeg, locate_ffprobe
from video_tool.orchestrator import Orchestrator
from video_tool.recovery.recovery_manager import RecoveryManager, RecoveryRequest, find_matching_analysis
from video_tool.recovery.recovery_strategy import (
    CODEC_COMPATIBILITY_ISSUE, CONTAINER_REPACKAGING_REQUIRED, DAMAGED_MEDIA, DRM_PROTECTED,
    NO_RECOVERY_REQUIRED, RECOVERY_NOT_POSSIBLE, UNKNOWN_ENCRYPTION, UNSUPPORTED_FORMAT, classify,
)


def _analyze(config, path):
    return Orchestrator(config).analyze_file(str(path)).report


def test_empty_file_not_recoverable(recovery_config, empty_mp4):
    decision = classify(_analyze(recovery_config, empty_mp4))
    assert decision.status == RECOVERY_NOT_POSSIBLE and decision.available is False


def test_html_payload_unsupported(recovery_config, html_mp4):
    assert classify(_analyze(recovery_config, html_mp4)).status == UNSUPPORTED_FORMAT


def test_drm_is_classified_and_blocked(recovery_config, cenc_mp4):
    decision = classify(_analyze(recovery_config, cenc_mp4))
    assert decision.status == DRM_PROTECTED and decision.available is False


def test_truncated_container_repackaging(recovery_config, truncated_mp4):
    decision = classify(_analyze(recovery_config, truncated_mp4), ffmpeg_available=True)
    assert decision.status in (CONTAINER_REPACKAGING_REQUIRED, DAMAGED_MEDIA, RECOVERY_NOT_POSSIBLE)


def test_unknown_encryption_requires_more_info(recovery_config):
    analysis = {"file": {"size_bytes": 100, "readable": True},
                "signature": {"signature_status": "UNKNOWN", "is_isobmff": False},
                "container": {"structure_status": "UNKNOWN", "boxes": []},
                "integrity_analysis": {"status": "UNKNOWN"},
                "encryption_analysis": {"status": "UNKNOWN", "drm_systems": []},
                "codec_analysis": {}, "streams": []}
    assert classify(analysis).status == UNKNOWN_ENCRYPTION


def test_codec_issue_requires_consent():
    analysis = {"file": {"size_bytes": 100, "readable": True},
                "signature": {"signature_status": "MATCH_MP4", "is_isobmff": True},
                "container": {"structure_status": "VALID_STRUCTURE", "boxes": [], "has_moov": True},
                "integrity_analysis": {"status": "OK"},
                "encryption_analysis": {"status": "NOT_DETECTED", "drm_systems": []},
                "codec_analysis": {"decoder_support": {"prores": "NOT_FOUND"}},
                "streams": [{"codec_type": "video", "codec_name": "prores"}]}
    decision = classify(analysis, allow_transcode=False)
    assert decision.status == CODEC_COMPATIBILITY_ISSUE and decision.available is False
    assert classify(analysis, allow_transcode=True).available is True


def test_healthy_file_is_not_forced_into_failure():
    analysis = {"file": {"size_bytes": 100, "readable": True},
                "signature": {"signature_status": "MATCH_MP4", "is_isobmff": True},
                "container": {"structure_status": "VALID_STRUCTURE", "boxes": [], "has_moov": True},
                "integrity_analysis": {"status": "OK"},
                "encryption_analysis": {"status": "NOT_DETECTED", "drm_systems": []},
                "codec_analysis": {"decoder_support": {"h264": "AVAILABLE"}},
                "streams": [{"codec_type": "video", "codec_name": "h264"}]}
    assert classify(analysis).status == NO_RECOVERY_REQUIRED


def test_ffmpeg_missing_stops_processing(recovery_config, valid_mp4):
    outcome = RecoveryManager(recovery_config).run(
        RecoveryRequest(source_path=valid_mp4, confirmed=True))
    assert outcome.success is False and outcome.output_path is None


def test_confirmation_required(recovery_config, valid_mp4, ffmpeg_exe, ffprobe_exe):
    if ffmpeg_exe is None or ffprobe_exe is None:
        pytest.skip("FFmpeg not available")
    recovery_config.ffmpeg.ffmpeg_path = str(ffmpeg_exe)
    recovery_config.ffmpeg.ffprobe_path = str(ffprobe_exe)
    outcome = RecoveryManager(recovery_config).run(
        RecoveryRequest(source_path=valid_mp4, confirmed=False))
    assert outcome.output_path is None


def test_report_reuse_requires_hash_match(recovery_config, valid_mp4):
    orchestrator = Orchestrator(recovery_config)
    report = orchestrator.analyze_file(str(valid_mp4)).report
    digest = report["file"]["sha256"]
    assert find_matching_analysis(recovery_config.general.report_directory, digest,
                                  report["file"]["size_bytes"]) is not None
    assert find_matching_analysis(recovery_config.general.report_directory, "0" * 64, 1) is None


def test_integration_remux_real_file(recovery_config, real_mp4, ffmpeg_exe, ffprobe_exe):
    if real_mp4 is None or ffmpeg_exe is None or ffprobe_exe is None:
        pytest.skip("FFmpeg/FFprobe not available")
    recovery_config.ffmpeg.ffmpeg_path = str(ffmpeg_exe)
    recovery_config.ffmpeg.ffprobe_path = str(ffprobe_exe)
    outcome = RecoveryManager(recovery_config).run(
        RecoveryRequest(source_path=real_mp4, confirmed=True))
    assert outcome.report["recovery"]["method"] == "REMUX"
    assert outcome.status in ("RECOVERY_SUCCESS", "RECOVERY_PARTIAL", "RECOVERY_FAILED")
    if outcome.status == "RECOVERY_SUCCESS":
        assert outcome.output_path is not None and outcome.output_path.is_file()
        assert outcome.report["validation"]["decode_test_passed"] is True
    assert outcome.report["source_integrity"]["unchanged"] is True


def test_integration_decrypt_then_validate(recovery_config, custom_encrypted_file, ffmpeg_exe, ffprobe_exe):
    pytest.importorskip("cryptography")
    from conftest import AES_IV_HEX, AES_KEY_HEX
    from video_tool.utils.config_loader import DecryptionConfig

    if ffmpeg_exe is None or ffprobe_exe is None:
        pytest.skip("FFmpeg/FFprobe not available")
    recovery_config.ffmpeg.ffmpeg_path = str(ffmpeg_exe)
    recovery_config.ffmpeg.ffprobe_path = str(ffprobe_exe)
    recovery_config.decryption = DecryptionConfig(
        enabled=True, scheme="custom-myfmt-v1", algorithm="AES", mode="CBC",
        key_hex=AES_KEY_HEX * 2, iv_hex=AES_IV_HEX, padding="pkcs7",
        header_length=custom_encrypted_file["header_length"],
        encrypted_offset=custom_encrypted_file["header_length"],
        trailer_length=custom_encrypted_file["trailer_length"],
        specification_source="test fixture spec")
    outcome = RecoveryManager(recovery_config).run(
        RecoveryRequest(source_path=custom_encrypted_file["path"], confirmed=True))
    assert outcome.report["processing"]["method"] == "DECRYPTION"
    assert outcome.report["source_integrity"]["unchanged"] is True
    # Structural MP4 is synthetic (not decodable) -> must NOT be published as success.
    assert outcome.status != "RECOVERY_SUCCESS" or outcome.report["validation"]["decode_test_passed"]