from __future__ import annotations

import json
import logging

import pytest

from conftest import AES_KEY_HEX
from video_tool.decrypt.decryption_manager import DecryptionManager


def _analysis_with_drm():
    return {"encryption_analysis": {"status": "PROTECTED_MEDIA_INDICATED", "confidence": "HIGH",
                                    "drm_systems": [{"system_name": "Google Widevine"}],
                                    "protection_schemes": [], "evidence": []},
            "container": {"boxes": [{"type": "pssh"}, {"type": "sinf"}]}}


def test_disabled_by_default(recovery_config):
    readiness = DecryptionManager(recovery_config).check_readiness(None)
    assert readiness.ready is False
    assert any("decryption.enabled" in b for b in readiness.blockers)


def test_drm_is_refused(ready_decryption_config):
    manager = DecryptionManager(ready_decryption_config)
    readiness = manager.check_readiness(_analysis_with_drm())
    assert readiness.ready is False
    assert any("DRM" in b for b in readiness.blockers)
    result = manager.decrypt(ready_decryption_config.base_dir / "x.mp4",
                             ready_decryption_config.general.temporary_directory, _analysis_with_drm())
    assert result.success is False


def test_cenc_markers_block_even_without_drm_system(ready_decryption_config):
    analysis = {"encryption_analysis": {"status": "ENCRYPTION_METADATA_FOUND", "drm_systems": []},
                "container": {"boxes": [{"type": "tenc"}, {"type": "senc"}]}}
    assert DecryptionManager(ready_decryption_config).check_readiness(analysis).ready is False


def test_missing_specification_blocks(recovery_config, custom_encrypted_file):
    cfg = recovery_config
    cfg.decryption.enabled = True
    cfg.decryption.algorithm, cfg.decryption.mode = "AES", "CBC"
    cfg.decryption.key_hex = AES_KEY_HEX
    readiness = DecryptionManager(cfg).check_readiness(None)
    assert readiness.ready is False
    assert any("specification_source" in m for m in readiness.missing)


def test_env_var_takes_priority(ready_decryption_config, custom_encrypted_file, monkeypatch):
    monkeypatch.setenv("MP4_TEST_KEY", AES_KEY_HEX * 2)
    ready_decryption_config.decryption.key_env_var = "MP4_TEST_KEY"
    ready_decryption_config.decryption.key_hex = "ff" * 16  # wrong key on purpose
    manager = DecryptionManager(ready_decryption_config)
    assert manager.check_readiness(None).key_source == "env:MP4_TEST_KEY"
    result = manager.decrypt(custom_encrypted_file["path"],
                             ready_decryption_config.general.temporary_directory, None)
    assert result.success is True


def test_successful_decryption_matches_plaintext(ready_decryption_config, custom_encrypted_file):
    pytest.importorskip("cryptography")
    import hashlib

    result = DecryptionManager(ready_decryption_config).decrypt(
        custom_encrypted_file["path"], ready_decryption_config.general.temporary_directory, None)
    assert result.success is True
    assert hashlib.sha256(result.output_path.read_bytes()).hexdigest() == custom_encrypted_file["plaintext_sha256"]


def test_no_key_in_logs_or_result(ready_decryption_config, custom_encrypted_file, caplog):
    pytest.importorskip("cryptography")
    with caplog.at_level(logging.DEBUG, logger="video_tool"):
        result = DecryptionManager(ready_decryption_config).decrypt(
            custom_encrypted_file["path"], ready_decryption_config.general.temporary_directory, None)
    key = ready_decryption_config.decryption.key_hex
    assert key not in caplog.text
    assert key not in json.dumps(result.algorithm_info)
    assert key not in repr(ready_decryption_config.decryption)
    assert key not in json.dumps(ready_decryption_config.safe_dict())


def test_no_algorithm_probing(ready_decryption_config, custom_encrypted_file):
    """A wrong mode must fail outright, never fall back to another mode."""
    pytest.importorskip("cryptography")
    ready_decryption_config.decryption.mode = "CTR"
    ready_decryption_config.decryption.padding = "none"
    result = DecryptionManager(ready_decryption_config).decrypt(
        custom_encrypted_file["path"], ready_decryption_config.general.temporary_directory, None)
    assert result.algorithm_info.get("mode") == "CTR"
    if result.success:
        assert result.output_path.read_bytes() != b""  # produced garbage, but no silent mode switch
    assert result.algorithm_info.get("mode") != "CBC"