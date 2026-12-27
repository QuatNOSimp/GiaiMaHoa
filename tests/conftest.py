"""Synthetic MP4 fixtures built byte-by-byte (no third-party videos)."""
from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from video_tool.utils.config_loader import AppConfig  # noqa: E402
from video_tool.utils.subprocess_runner import resolve_executable, run_command  # noqa: E402


def box(box_type: bytes, payload: bytes = b"", *, force_size: int | None = None,
        large: bool = False, zero_size: bool = False) -> bytes:
    if large:
        return struct.pack(">I", 1) + box_type + struct.pack(">Q", 16 + len(payload)) + payload
    if zero_size:
        return struct.pack(">I", 0) + box_type + payload
    size = force_size if force_size is not None else 8 + len(payload)
    return struct.pack(">I", size) + box_type + payload


def full_box(box_type: bytes, version: int, flags: int, payload: bytes) -> bytes:
    return box(box_type, bytes([version]) + flags.to_bytes(3, "big") + payload)


def _mvhd() -> bytes:
    payload = struct.pack(">IIII", 0, 0, 1000, 5000)          # timescale=1000, duration=5s
    payload += struct.pack(">I", 0x00010000) + struct.pack(">H", 0x0100) + b"\x00" * 10
    payload += struct.pack(">9I", 0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000)
    payload += b"\x00" * 24 + struct.pack(">I", 2)
    return full_box(b"mvhd", 0, 0, payload)


def _tkhd() -> bytes:
    payload = struct.pack(">IIIII", 0, 0, 1, 0, 5000) + b"\x00" * 8
    payload += struct.pack(">HHHH", 0, 0, 0x0100, 0)
    payload += struct.pack(">9I", 0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000)
    payload += struct.pack(">II", 320 << 16, 240 << 16)
    return full_box(b"tkhd", 0, 3, payload)


def _mdhd() -> bytes:
    return full_box(b"mdhd", 0, 0, struct.pack(">IIII", 0, 0, 1000, 5000) + b"\x55\xc4" + b"\x00\x00")


def _hdlr(handler: bytes = b"vide") -> bytes:
    return full_box(b"hdlr", 0, 0, b"\x00" * 4 + handler + b"\x00" * 12 + b"VideoHandler\x00")


def _visual_entry(entry_type: bytes = b"avc1", extra: bytes = b"") -> bytes:
    header = b"\x00" * 6 + struct.pack(">H", 1) + b"\x00" * 16
    header += struct.pack(">HH", 320, 240) + struct.pack(">II", 0x00480000, 0x00480000)
    header += b"\x00" * 4 + struct.pack(">H", 1) + b"\x00" * 32
    header += struct.pack(">H", 24) + struct.pack(">h", -1)
    assert len(header) == 78
    return box(entry_type, header + box(b"avcC", b"\x01\x42\xc0\x1e\xff\xe1\x00\x00") + extra)


def _tenc(is_protected: int = 1, kid: bytes = b"\x11" * 16) -> bytes:
    return full_box(b"tenc", 0, 0, b"\x00\x00" + bytes([is_protected, 8]) + kid)


def _pssh(system_id: bytes = bytes.fromhex("edef8ba979d64acea3c827dcd51d21ed"), data: bytes = b"\x08\x00") -> bytes:
    return full_box(b"pssh", 0, 0, system_id + struct.pack(">I", len(data)) + data)


def _stbl(encrypted: bool = False) -> bytes:
    extra = b""
    entry_type = b"avc1"
    if encrypted:
        entry_type = b"encv"
        sinf = box(b"sinf", box(b"frma", b"avc1")
                   + full_box(b"schm", 0, 0, b"cenc" + struct.pack(">I", 0x00010000))
                   + box(b"schi", _tenc()))
        extra = sinf
    stsd = full_box(b"stsd", 0, 0, struct.pack(">I", 1) + _visual_entry(entry_type, extra))
    return box(b"stbl", stsd
               + full_box(b"stts", 0, 0, struct.pack(">I", 1) + struct.pack(">II", 25, 40))
               + full_box(b"stsc", 0, 0, struct.pack(">I", 1) + struct.pack(">III", 1, 25, 1))
               + full_box(b"stsz", 0, 0, struct.pack(">II", 0, 25) + b"\x00" * 100)
               + full_box(b"stco", 0, 0, struct.pack(">I", 1) + struct.pack(">I", 0)))


def build_moov(*, encrypted: bool = False, fragmented: bool = False) -> bytes:
    trak = box(b"trak", _tkhd() + box(b"mdia", _mdhd() + _hdlr()
                                     + box(b"minf", full_box(b"vmhd", 0, 1, b"\x00" * 8) + _stbl(encrypted))))
    payload = _mvhd() + trak
    if encrypted:
        payload += _pssh()
    if fragmented:
        trex = full_box(b"trex", 0, 0, struct.pack(">IIIII", 1, 1, 40, 0, 0))
        payload += box(b"mvex", trex)
    return box(b"moov", payload)


def build_mp4(*, moov_first: bool = True, fragmented: bool = False, encrypted: bool = False,
              unknown_box: bool = False, mdat_payload: bytes = b"\xa5" * 2048) -> bytes:
    ftyp = box(b"ftyp", b"isom" + struct.pack(">I", 512) + b"isomiso2avc1mp41")
    moov = build_moov(encrypted=encrypted, fragmented=fragmented)
    mdat = box(b"mdat", mdat_payload)
    parts = [ftyp]
    if unknown_box:
        parts.append(box(b"zzzz", b"vendor-extension-data"))
    if fragmented:
        moof = box(b"moof", full_box(b"mfhd", 0, 0, struct.pack(">I", 1))
                   + box(b"traf", full_box(b"tfhd", 0, 0x020000, struct.pack(">I", 1))
                         + full_box(b"tfdt", 0, 0, struct.pack(">I", 0))
                         + full_box(b"trun", 0, 0x000001, struct.pack(">Ii", 25, 0))))
        parts += [moov, moof, mdat]
    else:
        parts += [moov, mdat] if moov_first else [mdat, moov]
    return b"".join(parts)


@pytest.fixture
def valid_mp4(tmp_path: Path) -> Path:
    path = tmp_path / "valid_sample.mp4"
    path.write_bytes(build_mp4())
    return path


@pytest.fixture
def moov_after_mdat_mp4(tmp_path: Path) -> Path:
    path = tmp_path / "moov_last.mp4"
    path.write_bytes(build_mp4(moov_first=False))
    return path


@pytest.fixture
def fragmented_mp4(tmp_path: Path) -> Path:
    path = tmp_path / "fragmented.mp4"
    path.write_bytes(build_mp4(fragmented=True))
    return path


@pytest.fixture
def cenc_mp4(tmp_path: Path) -> Path:
    path = tmp_path / "cenc_metadata.mp4"
    path.write_bytes(build_mp4(encrypted=True))
    return path


@pytest.fixture
def unknown_box_mp4(tmp_path: Path) -> Path:
    path = tmp_path / "unknown_box.mp4"
    path.write_bytes(build_mp4(unknown_box=True))
    return path


@pytest.fixture
def empty_mp4(tmp_path: Path) -> Path:
    path = tmp_path / "empty.mp4"
    path.write_bytes(b"")
    return path


@pytest.fixture
def text_mp4(tmp_path: Path) -> Path:
    path = tmp_path / "fake_text.mp4"
    path.write_text("404 Not Found: the requested video is not available.\n", encoding="utf-8")
    return path


@pytest.fixture
def html_mp4(tmp_path: Path) -> Path:
    path = tmp_path / "fake_html.mp4"
    path.write_text("<!DOCTYPE html><html><head><title>Error</title></head><body>403</body></html>",
                    encoding="utf-8")
    return path


@pytest.fixture
def json_mp4(tmp_path: Path) -> Path:
    path = tmp_path / "fake_json.mp4"
    path.write_text('{"error": "access_denied", "code": 403}', encoding="utf-8")
    return path


@pytest.fixture
def truncated_mp4(tmp_path: Path) -> Path:
    data = build_mp4()
    path = tmp_path / "truncated.mp4"
    path.write_bytes(data[: int(len(data) * 0.6)])
    return path


@pytest.fixture
def bad_size_mp4(tmp_path: Path) -> Path:
    path = tmp_path / "bad_size.mp4"
    path.write_bytes(box(b"ftyp", b"isom" + b"\x00" * 4, force_size=4) + build_moov())
    return path


@pytest.fixture
def unicode_mp4(tmp_path: Path) -> Path:
    folder = tmp_path / "thư mục video"
    folder.mkdir()
    path = folder / "phim kiểm thử.mp4"
    path.write_bytes(build_mp4())
    return path


@pytest.fixture
def spaces_mp4(tmp_path: Path) -> Path:
    folder = tmp_path / "my video folder"
    folder.mkdir()
    path = folder / "my sample video.mp4"
    path.write_bytes(build_mp4())
    return path


@pytest.fixture(scope="session")
def ffmpeg_exe() -> Path | None:
    return resolve_executable("", "ffmpeg")


@pytest.fixture(scope="session")
def ffprobe_exe() -> Path | None:
    return resolve_executable("", "ffprobe")


def _generate(ffmpeg: Path, target: Path, args: list[str]) -> Path | None:
    result = run_command([str(ffmpeg), "-hide_banner", "-nostdin", "-v", "error", "-y",
                          *args, str(target)], timeout=120)
    return target if result.ok and target.exists() else None


@pytest.fixture(scope="session")
def real_mp4(tmp_path_factory, ffmpeg_exe) -> Path | None:
    if ffmpeg_exe is None:
        return None
    target = tmp_path_factory.mktemp("real") / "real_sample.mp4"
    return _generate(ffmpeg_exe, target, [
        "-f", "lavfi", "-i", "testsrc=size=160x120:rate=10:duration=1",
        "-f", "lavfi", "-i", "sine=frequency=440:duration=1",
        "-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p",
        "-c:a", "aac", "-shortest", "-movflags", "+faststart",
    ])


@pytest.fixture(scope="session")
def audio_only_mp4(tmp_path_factory, ffmpeg_exe) -> Path | None:
    if ffmpeg_exe is None:
        return None
    target = tmp_path_factory.mktemp("audio") / "audio_only.mp4"
    return _generate(ffmpeg_exe, target, [
        "-f", "lavfi", "-i", "sine=frequency=330:duration=1", "-c:a", "aac",
    ])


@pytest.fixture(scope="session")
def multi_stream_mp4(tmp_path_factory, ffmpeg_exe) -> Path | None:
    if ffmpeg_exe is None:
        return None
    target = tmp_path_factory.mktemp("multi") / "multi_stream.mp4"
    return _generate(ffmpeg_exe, target, [
        "-f", "lavfi", "-i", "testsrc=size=160x120:rate=10:duration=1",
        "-f", "lavfi", "-i", "sine=frequency=440:duration=1",
        "-f", "lavfi", "-i", "sine=frequency=880:duration=1",
        "-map", "0:v", "-map", "1:a", "-map", "2:a",
        "-c:v", "libx264", "-preset", "ultrafast", "-c:a", "aac", "-shortest",
    ])


@pytest.fixture
def app_config(tmp_path: Path) -> AppConfig:
    """Config with tools deliberately unavailable, so tests are deterministic offline."""
    config = AppConfig(base_dir=tmp_path)
    config.general.output_directory = tmp_path / "output"
    config.general.report_directory = tmp_path / "reports"
    config.general.log_directory = tmp_path / "logs"
    config.ffmpeg.ffmpeg_path = str(tmp_path / "no-ffmpeg.exe")
    config.ffmpeg.ffprobe_path = str(tmp_path / "no-ffprobe.exe")
    config.ffmpeg.timeout_seconds = 20
    config.analysis.decode_sample_seconds = 1
    return config

# ---------------------------------------------------------------- Phase 2 fixtures
import os  # noqa: E402

import pytest  # noqa: E402

from video_tool.utils.config_loader import DecryptionConfig, RecoveryConfig  # noqa: E402

AES_KEY_HEX = "000102030405060708090a0b0c0d0e0f"          # test-only key, never a real secret
AES_IV_HEX = "0f0e0d0c0b0a09080706050403020100"
AES_NONCE_HEX = "cafebabefacedbaddecaf888"


def _crypto():
    return pytest.importorskip("cryptography")


def encrypt_fixture(plaintext: bytes, *, mode: str = "CBC", key_hex: str = AES_KEY_HEX,
                    iv_hex: str = AES_IV_HEX, nonce_hex: str = AES_NONCE_HEX,
                    pad: bool = True) -> dict:
    """Encrypt OUR OWN synthetic data so tests can decrypt it legitimately."""
    crypto = _crypto()
    from cryptography.hazmat.primitives import padding as sym_padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    key, iv, nonce = bytes.fromhex(key_hex), bytes.fromhex(iv_hex), bytes.fromhex(nonce_hex)
    if mode == "CBC":
        data = plaintext
        if pad:
            padder = sym_padding.PKCS7(128).padder()
            data = padder.update(plaintext) + padder.finalize()
        else:
            data += b"\x00" * (-len(data) % 16)
        enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return {"ciphertext": enc.update(data) + enc.finalize(), "tag": None}
    if mode == "CTR":
        enc = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
        return {"ciphertext": enc.update(plaintext) + enc.finalize(), "tag": None}
    enc = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    body = enc.update(plaintext) + enc.finalize()
    return {"ciphertext": body, "tag": enc.tag}


@pytest.fixture
def custom_encrypted_file(tmp_path):
    """Documented layout: 16-byte plain header + AES-256-CBC payload + 8-byte trailer."""
    payload = build_mp4()
    parts = encrypt_fixture(payload, mode="CBC", key_hex=AES_KEY_HEX * 2)
    header, trailer = b"MYFMT\x01\x00" + b"\x00" * 10, b"TRAILER!"
    path = tmp_path / "custom_encrypted.mp4"
    path.write_bytes(header + parts["ciphertext"] + trailer)
    return {"path": path, "header_length": len(header), "trailer_length": len(trailer),
            "plaintext_sha256": __import__("hashlib").sha256(payload).hexdigest()}


@pytest.fixture
def recovery_config(tmp_path):
    config = AppConfig(base_dir=tmp_path)
    config.general.output_directory = tmp_path / "output" / "recovered"
    config.general.temporary_directory = tmp_path / "output" / "temporary"
    config.general.report_directory = tmp_path / "reports"
    config.general.log_directory = tmp_path / "logs"
    config.ffmpeg.ffmpeg_path = str(tmp_path / "no-ffmpeg.exe")
    config.ffmpeg.ffprobe_path = str(tmp_path / "no-ffprobe.exe")
    config.ffmpeg.timeout_seconds = 30
    config.recovery = RecoveryConfig(preserve_failed_output=True)
    config.decryption = DecryptionConfig()
    for directory in (config.general.output_directory, config.general.temporary_directory,
                      config.general.report_directory, config.general.log_directory):
        directory.mkdir(parents=True, exist_ok=True)
    return config


@pytest.fixture
def ready_decryption_config(recovery_config, custom_encrypted_file):
    cfg = recovery_config
    cfg.decryption = DecryptionConfig(
        enabled=True, scheme="custom-myfmt-v1", algorithm="AES", mode="CBC",
        key_hex=AES_KEY_HEX * 2, iv_hex=AES_IV_HEX, padding="pkcs7",
        header_length=custom_encrypted_file["header_length"],
        encrypted_offset=custom_encrypted_file["header_length"],
        encrypted_length=0, trailer_length=custom_encrypted_file["trailer_length"],
        include_header=False, include_trailer=False, output_container_format="mp4",
        specification_source="sender format spec MZFMT v1 (test fixture)")
    return cfg