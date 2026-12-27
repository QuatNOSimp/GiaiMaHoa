from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from conftest import AES_IV_HEX, AES_KEY_HEX, AES_NONCE_HEX, build_mp4, encrypt_fixture
from video_tool.decrypt.base import DataLayout, DecryptionRequest, ParameterError, resolve_layout
from video_tool.decrypt.registry import get_adapter
from video_tool.utils.secrets import Secret, SecretError, secret_from_hex


def _request(tmp_path, payload, *, mode, key_hex, iv=None, nonce=None, tag=None,
             padding="none", ciphertext=None):
    src = tmp_path / "input.bin"
    src.write_bytes(ciphertext if ciphertext is not None else payload)
    return DecryptionRequest(
        input_path=src, output_path=tmp_path / "out.mp4", scheme="test", specification_source="unit test",
        algorithm="AES", mode=mode, key=Secret(bytes.fromhex(key_hex)), layout=DataLayout(),
        iv=bytes.fromhex(iv) if iv else None, nonce=bytes.fromhex(nonce) if nonce else None,
        auth_tag=tag, padding=padding)


@pytest.mark.parametrize("key_hex", [AES_KEY_HEX, AES_KEY_HEX + "1011121314151617", AES_KEY_HEX * 2])
def test_cbc_roundtrip_all_key_sizes(tmp_path, key_hex):
    pytest.importorskip("cryptography")
    plaintext = build_mp4()
    parts = encrypt_fixture(plaintext, mode="CBC", key_hex=key_hex)
    request = _request(tmp_path, plaintext, mode="CBC", key_hex=key_hex, iv=AES_IV_HEX,
                       padding="pkcs7", ciphertext=parts["ciphertext"])
    result = get_adapter("AES", "CBC").decrypt_stream(request)
    assert result.success is True
    assert result.output_path.read_bytes() == plaintext
    assert result.algorithm_info["key_bits"] == len(bytes.fromhex(key_hex)) * 8


def test_ctr_roundtrip(tmp_path):
    pytest.importorskip("cryptography")
    plaintext = build_mp4()
    parts = encrypt_fixture(plaintext, mode="CTR", pad=False)
    request = _request(tmp_path, plaintext, mode="CTR", key_hex=AES_KEY_HEX, iv=AES_IV_HEX,
                       padding="none", ciphertext=parts["ciphertext"])
    result = get_adapter("AES", "CTR").decrypt_stream(request)
    assert result.success and result.output_path.read_bytes() == plaintext


def test_gcm_valid_tag(tmp_path):
    pytest.importorskip("cryptography")
    plaintext = build_mp4()
    parts = encrypt_fixture(plaintext, mode="GCM")
    request = _request(tmp_path, plaintext, mode="GCM", key_hex=AES_KEY_HEX, nonce=AES_NONCE_HEX,
                       tag=parts["tag"], padding="none", ciphertext=parts["ciphertext"])
    result = get_adapter("AES", "GCM").decrypt_stream(request)
    assert result.success and result.authentication_verified is True
    assert result.output_path.read_bytes() == plaintext


def test_gcm_invalid_tag_keeps_no_plaintext(tmp_path):
    pytest.importorskip("cryptography")
    parts = encrypt_fixture(build_mp4(), mode="GCM")
    request = _request(tmp_path, b"", mode="GCM", key_hex=AES_KEY_HEX, nonce=AES_NONCE_HEX,
                       tag=bytes(16), padding="none", ciphertext=parts["ciphertext"])
    result = get_adapter("AES", "GCM").decrypt_stream(request)
    assert result.success is False
    assert any("authentication" in e.lower() for e in result.errors)
    assert not request.output_path.exists()


def test_wrong_key_length(tmp_path):
    pytest.importorskip("cryptography")
    request = _request(tmp_path, b"x" * 32, mode="CBC", key_hex="00112233", iv=AES_IV_HEX, padding="pkcs7")
    problems = get_adapter("AES", "CBC").validate_parameters(request)
    assert any("16/24/32" in p or "not 16" in p for p in problems)


def test_wrong_iv_length(tmp_path):
    pytest.importorskip("cryptography")
    request = _request(tmp_path, b"x" * 32, mode="CBC", key_hex=AES_KEY_HEX, iv="0011", padding="pkcs7")
    assert any("16-byte IV" in p for p in get_adapter("AES", "CBC").validate_parameters(request))


def test_invalid_nonce(tmp_path):
    pytest.importorskip("cryptography")
    request = _request(tmp_path, b"x" * 32, mode="GCM", key_hex=AES_KEY_HEX, nonce="00", tag=bytes(16))
    assert any("nonce" in p for p in get_adapter("AES", "GCM").validate_parameters(request))


def test_missing_parameters(tmp_path):
    pytest.importorskip("cryptography")
    request = _request(tmp_path, b"x" * 32, mode="GCM", key_hex=AES_KEY_HEX)
    problems = get_adapter("AES", "GCM").validate_parameters(request)
    assert len(problems) >= 2


def test_invalid_padding_is_reported(tmp_path):
    pytest.importorskip("cryptography")
    parts = encrypt_fixture(build_mp4(), mode="CBC", pad=False)
    request = _request(tmp_path, b"", mode="CBC", key_hex=AES_KEY_HEX, iv=AES_IV_HEX,
                       padding="pkcs7", ciphertext=parts["ciphertext"])
    result = get_adapter("AES", "CBC").decrypt_stream(request)
    assert result.success is False
    assert not request.output_path.exists()


def test_truncated_ciphertext(tmp_path):
    pytest.importorskip("cryptography")
    parts = encrypt_fixture(build_mp4(), mode="CBC")
    request = _request(tmp_path, b"", mode="CBC", key_hex=AES_KEY_HEX, iv=AES_IV_HEX,
                       padding="pkcs7", ciphertext=parts["ciphertext"][:-7])
    result = get_adapter("AES", "CBC").decrypt_stream(request)
    assert result.success is False and not request.output_path.exists()


def test_ecb_and_unknown_are_refused():
    from video_tool.decrypt.base import UnsupportedAlgorithmError
    for algo, mode in (("AES", "ECB"), ("AES", "XTS"), ("DES", "CBC")):
        with pytest.raises(UnsupportedAlgorithmError):
            get_adapter(algo, mode)


def test_layout_bounds():
    with pytest.raises(ParameterError):
        resolve_layout(DataLayout(encrypted_offset=10, encrypted_length=1000), file_size=50)
    with pytest.raises(ParameterError):
        resolve_layout(DataLayout(header_length=20, encrypted_offset=10), file_size=100)


def test_secret_is_never_printed():
    secret = secret_from_hex(AES_KEY_HEX, field_name="key_hex")
    assert AES_KEY_HEX not in repr(secret) and AES_KEY_HEX not in str(secret)
    assert f"{secret}" == "***REDACTED***"
    with pytest.raises(SecretError) as exc:
        secret_from_hex("zzzz", field_name="key_hex")
    assert "zzzz" not in str(exc.value)


def test_source_file_is_untouched(tmp_path):
    pytest.importorskip("cryptography")
    parts = encrypt_fixture(build_mp4(), mode="CTR")
    request = _request(tmp_path, b"", mode="CTR", key_hex=AES_KEY_HEX, iv=AES_IV_HEX,
                       ciphertext=parts["ciphertext"])
    before = hashlib.sha256(request.input_path.read_bytes()).hexdigest()
    get_adapter("AES", "CTR").decrypt_stream(request)
    assert hashlib.sha256(request.input_path.read_bytes()).hexdigest() == before