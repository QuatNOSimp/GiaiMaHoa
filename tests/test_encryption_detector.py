from __future__ import annotations

from video_tool.analyzer.encryption_detector import analyze_encryption, shannon_entropy
from video_tool.analyzer.mp4_structure import analyze_structure


def _enc(path):
    size = path.stat().st_size
    structure = analyze_structure(path, file_size=size)
    return analyze_encryption(path, structure, None, file_size=size)


def test_plain_mp4_not_detected(valid_mp4):
    result = _enc(valid_mp4)
    assert result.status == "NOT_DETECTED"
    assert result.algorithm_claim["algorithm"] is None
    assert result.drm_systems == []


def test_cenc_metadata_detected(cenc_mp4):
    result = _enc(cenc_mp4)
    assert result.status == "PROTECTED_MEDIA_INDICATED"
    assert result.confidence == "HIGH"
    assert result.drm_systems[0]["system_name"] == "Google Widevine"
    assert "AES" in result.algorithm_claim["algorithm"]
    assert result.algorithm_claim["certainty"] == "DECLARED_BY_METADATA"
    assert result.key_ids  # identifiers only


def test_no_key_material_is_stored(cenc_mp4):
    result = _enc(cenc_mp4)
    for entry in result.evidence:
        assert "data" not in entry.get("details", {})  # PSSH payload never dumped


def test_entropy_never_claims_encryption(valid_mp4):
    result = _enc(valid_mp4)
    assert result.status == "NOT_DETECTED"
    if result.entropy.get("sampled"):
        assert "does NOT prove encryption" in result.entropy["disclaimer"]


def test_unknown_without_structure(valid_mp4):
    result = analyze_encryption(valid_mp4, None, None, file_size=valid_mp4.stat().st_size)
    assert result.status == "UNKNOWN" and result.confidence == "LOW"


def test_non_mp4_is_unknown(html_mp4):
    result = _enc(html_mp4)
    assert result.status == "UNKNOWN"


def test_recommendations_are_lawful(cenc_mp4):
    result = _enc(cenc_mp4)
    joined = " ".join(result.recommendations).lower()
    assert "valid access" in joined or "licence" in joined
    assert "bypass" in joined  # explicitly states it does NOT bypass


def test_entropy_bounds():
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"\x00" * 1000) == 0.0
    assert 7.9 <= shannon_entropy(bytes(range(256)) * 4) <= 8.0