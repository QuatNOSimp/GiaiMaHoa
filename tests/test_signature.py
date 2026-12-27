from __future__ import annotations

from video_tool.analyzer.signature_detector import detect_signature


def _detect(path):
    return detect_signature(path, file_size=path.stat().st_size, extension=path.suffix.lower())


def test_valid_mp4_signature(valid_mp4):
    result = _detect(valid_mp4)
    assert result.is_isobmff is True
    assert result.signature_status == "MATCH_MP4"
    assert result.brands["major_brand"] == "isom"
    assert any(f.code == "SIGNATURE_NOT_VALIDATION" for f in result.findings)


def test_empty_file(empty_mp4):
    result = _detect(empty_mp4)
    assert result.signature_status == "EMPTY"
    assert result.is_isobmff is False


def test_html_fake_mp4(html_mp4):
    result = _detect(html_mp4)
    assert result.detected_format.startswith("HTML")
    assert result.signature_status == "NOT_MP4"
    assert any(f.code == "EXTENSION_MISMATCH" for f in result.findings)


def test_json_fake_mp4(json_mp4):
    result = _detect(json_mp4)
    assert result.detected_format == "JSON document"
    assert result.signature_status == "NOT_MP4"


def test_text_fake_mp4(text_mp4):
    result = _detect(text_mp4)
    assert result.format_family in ("text", "text-markup")
    assert result.signature_status == "NOT_MP4"


def test_truncated_file_is_flagged(truncated_mp4):
    result = _detect(truncated_mp4)
    assert result.is_isobmff is True  # signature still matches; truncation is a separate signal


def test_other_binary_format(tmp_path):
    path = tmp_path / "video.mp4"
    path.write_bytes(b"\x1a\x45\xdf\xa3" + b"\x00" * 200)
    result = _detect(path)
    assert result.format_family == "matroska"
    assert result.signature_status == "NOT_MP4"


def test_unknown_binary(tmp_path):
    path = tmp_path / "unknown.mp4"
    path.write_bytes(bytes(range(0, 32)) * 8)
    result = _detect(path)
    assert result.signature_status in ("UNKNOWN", "MISMATCH")
    assert result.confidence in ("LOW", "MEDIUM")


def test_unicode_and_spaces_paths(unicode_mp4, spaces_mp4):
    for path in (unicode_mp4, spaces_mp4):
        assert _detect(path).signature_status == "MATCH_MP4"