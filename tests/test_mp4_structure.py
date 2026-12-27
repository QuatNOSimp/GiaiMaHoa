from __future__ import annotations

import struct

from conftest import box, build_mp4, full_box
from video_tool.analyzer.mp4_structure import analyze_structure, boxes_of_type


def _analyze(path, **kwargs):
    return analyze_structure(path, file_size=path.stat().st_size, **kwargs)


def test_valid_structure(valid_mp4):
    result = _analyze(valid_mp4)
    assert result.is_isobmff and result.has_ftyp and result.has_moov and result.has_mdat
    assert result.structure_status in ("VALID_STRUCTURE", "VALID_WITH_WARNINGS")
    assert result.track_count == 1
    assert result.moov_after_mdat is False


def test_moov_after_mdat(moov_after_mdat_mp4):
    result = _analyze(moov_after_mdat_mp4)
    assert result.moov_after_mdat is True
    assert any(f.code == "MOOV_AFTER_MDAT" for f in result.findings)


def test_fragmented(fragmented_mp4):
    result = _analyze(fragmented_mp4)
    assert result.fragmented is True
    assert boxes_of_type(result, "moof") and boxes_of_type(result, "traf")
    assert boxes_of_type(result, "tfhd") and boxes_of_type(result, "trun")


def test_empty_file(empty_mp4):
    result = analyze_structure(empty_mp4, file_size=0)
    assert result.analyzed is False
    assert result.structure_status == "UNKNOWN"


def test_text_file_is_not_isobmff(text_mp4):
    result = _analyze(text_mp4, is_isobmff_hint=False)
    assert result.structure_status == "NOT_ISOBMFF"
    assert result.boxes == []


def test_truncated_file(truncated_mp4):
    result = _analyze(truncated_mp4)
    assert any(b.truncated for b in result.boxes) or result.unparsed_regions
    assert result.structure_status in ("INVALID_STRUCTURE", "VALID_WITH_WARNINGS")


def test_invalid_box_size(bad_size_mp4):
    result = _analyze(bad_size_mp4)
    assert result.structure_status == "INVALID_STRUCTURE"
    assert any(f.code == "INVALID_BOX" for f in result.findings)


def test_unknown_box_is_not_an_error(unknown_box_mp4):
    result = _analyze(unknown_box_mp4)
    assert "zzzz" in result.unknown_box_types
    assert result.structure_status != "INVALID_STRUCTURE"
    assert all(b.valid for b in result.boxes)


def test_extended_size_box(tmp_path):
    payload = b"isom" + struct.pack(">I", 512) + b"isom"
    data = box(b"ftyp", payload, large=True) + build_mp4()[8:]
    path = tmp_path / "large.mp4"
    path.write_bytes(data)
    result = _analyze(path)
    first = result.boxes[0]
    assert first.header_size == 16
    assert first.details.get("largesize") is True


def test_zero_size_box_extends_to_eof(tmp_path):
    data = box(b"ftyp", b"isom" + struct.pack(">I", 0) + b"isom") + box(b"mdat", b"\x01" * 64, zero_size=True)
    path = tmp_path / "zero.mp4"
    path.write_bytes(data)
    result = _analyze(path)
    mdat = boxes_of_type(result, "mdat")[0]
    assert mdat.extends_to_eof is True
    assert mdat.end == path.stat().st_size


def test_depth_limit(tmp_path):
    nested = box(b"udta", box(b"udta", box(b"udta", box(b"udta", full_box(b"mvhd", 0, 0, b"\x00" * 96)))))
    path = tmp_path / "deep.mp4"
    path.write_bytes(box(b"ftyp", b"isom" + struct.pack(">I", 0) + b"isom") + nested)
    result = _analyze(path, max_depth=2)
    assert any(f.code == "MAX_DEPTH" for f in result.findings)


def test_box_count_limit(valid_mp4):
    result = _analyze(valid_mp4, max_boxes=3)
    assert result.box_count <= 3
    assert any(f.code == "BOX_LIMIT" for f in result.findings)


def test_mdat_payload_is_not_parsed(valid_mp4):
    result = _analyze(valid_mp4)
    mdat = boxes_of_type(result, "mdat")[0]
    assert mdat.details == {}
    assert mdat.is_container is False


def test_cenc_boxes_are_found(cenc_mp4):
    result = _analyze(cenc_mp4)
    assert boxes_of_type(result, "sinf")
    assert boxes_of_type(result, "schm")[0].details["scheme_type"] == "cenc"
    assert boxes_of_type(result, "tenc")[0].details["default_is_protected"] == 1
    assert boxes_of_type(result, "pssh")[0].details["system_id"] == "edef8ba979d64acea3c827dcd51d21ed"


def test_missing_file_does_not_raise(tmp_path):
    result = analyze_structure(tmp_path / "nope.mp4", file_size=100)
    assert result.status in ("FAILED", "PARTIAL")