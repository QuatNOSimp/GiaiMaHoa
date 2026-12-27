"""MODULE 6 - CENC/DRM evidence detection.

 Rules honoured here:
 * entropy is a statistical side-note, NEVER proof of encryption,
 * an algorithm is named only when a protection scheme declares it,
 * PSSH payloads are not parsed for keys; only SystemID/KID identifiers are reported,
 * no key search, no bypass, no decryption of any kind.
"""
from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from ..models import (
    ERROR, HIGH, INFO, LOW, MEDIUM, OK, PARTIAL, WARNING, Finding, finding,
)
from ..utils.logger import get_logger
from .ffprobe_analyzer import FFprobeResult
from .mp4_structure import StructureResult, boxes_of_type

log = get_logger("encryption")

CENC_BOXES = ("sinf", "frma", "schm", "schi", "tenc", "senc", "saiz", "saio", "pssh")
ENCRYPTED_SAMPLE_ENTRIES = ("encv", "enca", "encs", "encm")

DRM_SYSTEMS = {
    "edef8ba979d64acea3c827dcd51d21ed": "Google Widevine",
    "9a04f07998404286ab92e65be0885f95": "Microsoft PlayReady",
    "94ce86fb07ff4f43adb893d2fa968ca2": "Apple FairPlay Streaming",
    "1077efecc0b24d02ace33c1e52e2fb4b": "W3C Clear Key",
}

SCHEME_ALGORITHMS = {
    "cenc": "AES-CTR mode (CENC 'cenc' scheme)",
    "cbc1": "AES-CBC mode (CENC 'cbc1' scheme)",
    "cens": "AES-CTR with pattern encryption (CENC 'cens' scheme)",
    "cbcs": "AES-CBC with pattern encryption (CENC 'cbcs' scheme)",
}

ENTROPY_DISCLAIMER = (
    "High entropy does NOT prove encryption: compressed video/audio is normally high-entropy too. "
    "Entropy cannot reveal an algorithm, a key, or any decryption material."
)


@dataclass
class EncryptionAnalysis:
    status: str = "UNKNOWN"
    confidence: str = LOW
    evidence: list[dict] = field(default_factory=list)
    protection_schemes: list[dict] = field(default_factory=list)
    drm_systems: list[dict] = field(default_factory=list)
    encrypted_sample_entries: list[dict] = field(default_factory=list)
    key_ids: list[str] = field(default_factory=list)
    algorithm_claim: dict = field(default_factory=dict)
    entropy: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    module_status: str = OK
    findings: list[Finding] = field(default_factory=list)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 4)


def sample_entropy(path: Path, structure: StructureResult | None, *, windows: int = 8,
                   window_size: int = 65536) -> dict:
    """Read a few small windows (never the whole mdat) and report byte entropy."""
    mdat = next(iter(boxes_of_type(structure, "mdat")), None)
    if mdat is not None:
        start, end = mdat.offset + mdat.header_size, mdat.end
        region = "mdat payload"
    else:
        start, end = 0, path.stat().st_size if path.exists() else 0
        region = "whole file (no mdat found)"
    span = end - start
    if span <= 0:
        return {"sampled": False, "reason": "no payload region available"}
    windows = max(1, min(windows, 16))
    step = max(1, span // windows)
    values: list[float] = []
    try:
        with path.open("rb") as fh:
            for i in range(windows):
                offset = start + i * step
                if offset >= end:
                    break
                fh.seek(offset)
                chunk = fh.read(min(window_size, end - offset))
                if chunk:
                    values.append(shannon_entropy(chunk))
    except OSError as exc:
        return {"sampled": False, "reason": f"read error: {exc}"}
    if not values:
        return {"sampled": False, "reason": "no data read"}
    return {
        "sampled": True,
        "region": region,
        "windows": len(values),
        "window_size": window_size,
        "mean_bits_per_byte": round(sum(values) / len(values), 4),
        "max_bits_per_byte": max(values),
        "min_bits_per_byte": min(values),
        "interpretation": "Statistical indicator only (max is 8.0).",
        "disclaimer": ENTROPY_DISCLAIMER,
    }


def analyze_encryption(
    path: Path,
    structure: StructureResult | None,
    probe: FFprobeResult | None = None,
    *,
    file_size: int = 0,
    sample_windows: int = 8,
) -> EncryptionAnalysis:
    """Decide an encryption status from observable boxes only."""
    analysis = EncryptionAnalysis()
    analysis.algorithm_claim = {
        "algorithm": None, "basis": "NONE", "certainty": "UNKNOWN",
        "key_length": "UNKNOWN",
        "note": "No algorithm is asserted without protection-scheme metadata.",
    }
    analysis.notes.append(ENTROPY_DISCLAIMER)

    if structure is None or not structure.analyzed:
        analysis.status = "UNKNOWN"
        analysis.confidence = LOW
        analysis.module_status = PARTIAL
        analysis.notes.append("Box structure was not analysed; CENC/DRM markers cannot be evaluated.")
        analysis.findings.append(finding(WARNING, "ENC_NO_STRUCTURE", analysis.notes[-1]))
        return analysis
    if not structure.is_isobmff:
        analysis.status = "UNKNOWN"
        analysis.confidence = LOW
        analysis.notes.append("File is not ISOBMFF; MP4 encryption markers are not applicable.")
        return analysis

    for box_type in CENC_BOXES + ENCRYPTED_SAMPLE_ENTRIES:
        for box in boxes_of_type(structure, box_type):
            entry = {
                "box": box.type, "path": box.path, "offset": box.offset,
                "size": box.size, "details": dict(box.details),
            }
            analysis.evidence.append(entry)
            if box_type == "schm" and box.details.get("scheme_type"):
                analysis.protection_schemes.append({
                    "scheme_type": box.details["scheme_type"],
                    "scheme_version": box.details.get("scheme_version"),
                    "path": box.path,
                })
            if box_type == "pssh" and box.details.get("system_id"):
                sid = box.details["system_id"]
                analysis.drm_systems.append({
                    "system_id": sid,
                    "system_name": DRM_SYSTEMS.get(sid, "UNKNOWN_SYSTEM"),
                    "kid_count": box.details.get("kid_count", 0),
                    "data_size": box.details.get("data_size"),
                    "path": box.path,
                    "note": "PSSH payload is not parsed; no key material is read or stored.",
                })
                analysis.key_ids.extend(box.details.get("key_ids", []))
            if box_type == "tenc" and box.details.get("default_kid"):
                analysis.key_ids.append(box.details["default_kid"])
            if box_type in ENCRYPTED_SAMPLE_ENTRIES:
                analysis.encrypted_sample_entries.append({"path": box.path, "type": box.type})

    if probe is not None:
        for stream in probe.streams:
            tag = (stream.get("codec_tag_string") or "").lower()
            if tag in ENCRYPTED_SAMPLE_ENTRIES:
                analysis.evidence.append({
                    "source": "ffprobe", "stream_index": stream["index"], "codec_tag_string": tag,
                })

    tenc_boxes = boxes_of_type(structure, "tenc")
    protected_flag = any(b.details.get("default_is_protected") == 1 for b in tenc_boxes)
    known_drm = [d for d in analysis.drm_systems if d["system_name"] != "UNKNOWN_SYSTEM"]
    has_sinf = bool(boxes_of_type(structure, "sinf"))
    has_scheme = bool(analysis.protection_schemes)
    has_sample_crypto = any(boxes_of_type(structure, t) for t in ("senc", "saiz", "saio"))

    if known_drm:
        analysis.status = "PROTECTED_MEDIA_INDICATED"
        analysis.confidence = HIGH
        analysis.findings.append(finding(
            ERROR, "DRM_SYSTEM_FOUND",
            "Protection System Specific Header identifies a known content-protection system: "
            + ", ".join(sorted({d["system_name"] for d in known_drm})),
            systems=[d["system_name"] for d in known_drm]))
    elif protected_flag and (has_sinf or has_scheme):
        analysis.status = "PROTECTED_MEDIA_INDICATED"
        analysis.confidence = HIGH
        analysis.findings.append(finding(ERROR, "CENC_PROTECTED_SAMPLES",
                                         "'tenc' declares default_isProtected=1 with a protection scheme present."))
    elif has_sinf or has_scheme or tenc_boxes:
        analysis.status = "ENCRYPTION_METADATA_FOUND"
        analysis.confidence = HIGH
        analysis.findings.append(finding(WARNING, "CENC_METADATA",
                                         "Common Encryption metadata boxes found (sinf/schm/tenc)."))
    elif analysis.drm_systems:
        analysis.status = "PROTECTED_MEDIA_INDICATED"
        analysis.confidence = MEDIUM
        analysis.findings.append(finding(WARNING, "PSSH_UNKNOWN_SYSTEM",
                                         "A 'pssh' box is present but its SystemID is not in the known list."))
    elif analysis.encrypted_sample_entries:
        analysis.status = "ENCRYPTION_METADATA_FOUND"
        analysis.confidence = MEDIUM
    elif has_sample_crypto:
        analysis.status = "INCONCLUSIVE"
        analysis.confidence = LOW
        analysis.findings.append(finding(WARNING, "SAMPLE_CRYPTO_ONLY",
                                         "senc/saiz/saio present without sinf/schm/tenc; not enough to confirm encryption."))
    elif structure.structure_status in ("INVALID_STRUCTURE", "UNKNOWN"):
        analysis.status = "INCONCLUSIVE"
        analysis.confidence = LOW
        analysis.findings.append(finding(WARNING, "ENC_STRUCTURE_DAMAGED",
                                         "Container structure is damaged/incomplete; encryption state cannot be decided."))
    else:
        analysis.status = "NOT_DETECTED"
        analysis.confidence = HIGH if structure.structure_status == "VALID_STRUCTURE" else MEDIUM
        analysis.notes.append(
            "No CENC/DRM markers found in the parsed boxes. This does not exclude protection "
            "applied outside the MP4 container (transport or application level)."
        )

    for scheme in analysis.protection_schemes:
        declared = SCHEME_ALGORITHMS.get((scheme.get("scheme_type") or "").strip())
        if declared:
            analysis.algorithm_claim = {
                "algorithm": declared,
                "basis": f"schm.scheme_type='{scheme['scheme_type']}' at {scheme['path']}",
                "certainty": "DECLARED_BY_METADATA",
                "key_length": "UNKNOWN (CENC commonly uses AES-128; not verifiable from container metadata)",
                "note": "This is what the container declares, not a cryptanalysis result.",
            }
            break

    if file_size > 0:
        analysis.entropy = sample_entropy(path, structure, windows=sample_windows)
        if analysis.entropy.get("sampled"):
            analysis.findings.append(finding(
                INFO, "ENTROPY_INFO",
                f"Mean payload entropy {analysis.entropy['mean_bits_per_byte']} bits/byte. " + ENTROPY_DISCLAIMER,
                **{k: analysis.entropy[k] for k in ("mean_bits_per_byte", "max_bits_per_byte", "windows")}))

    if analysis.key_ids:
        analysis.key_ids = sorted(set(analysis.key_ids))
        analysis.notes.append("Reported KIDs are public key IDENTIFIERS used to request a licence; they are not keys.")
    if analysis.status in ("PROTECTED_MEDIA_INDICATED", "ENCRYPTION_METADATA_FOUND"):
        analysis.recommendations.extend([
            "Ask the sender/content owner for a valid access method (licence, authorised player or an unprotected copy).",
            "Play the file in the authorised application that holds the licence.",
            "This tool performs analysis only: it does not extract keys, bypass DRM or decrypt content.",
        ])
    return analysis