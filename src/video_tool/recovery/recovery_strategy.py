"""Evidence-driven strategy selection. Never invents a method when data is missing."""
from __future__ import annotations

from dataclasses import dataclass, field

CODEC_COMPATIBILITY_ISSUE = "CODEC_COMPATIBILITY_ISSUE"
CONTAINER_REPACKAGING_REQUIRED = "CONTAINER_REPACKAGING_REQUIRED"
DOCUMENTED_AES_ENCRYPTION = "DOCUMENTED_AES_ENCRYPTION"
DAMAGED_MEDIA = "DAMAGED_MEDIA"
DRM_PROTECTED = "DRM_PROTECTED"
UNKNOWN_ENCRYPTION = "UNKNOWN_ENCRYPTION"
UNSUPPORTED_FORMAT = "UNSUPPORTED_FORMAT"
RECOVERY_NOT_POSSIBLE = "RECOVERY_NOT_POSSIBLE"
NO_RECOVERY_REQUIRED = "NO_RECOVERY_REQUIRED"  # documented extension: healthy input

STATUSES = (
    CODEC_COMPATIBILITY_ISSUE, CONTAINER_REPACKAGING_REQUIRED, DOCUMENTED_AES_ENCRYPTION,
    DAMAGED_MEDIA, DRM_PROTECTED, UNKNOWN_ENCRYPTION, UNSUPPORTED_FORMAT,
    RECOVERY_NOT_POSSIBLE, NO_RECOVERY_REQUIRED,
)

METHODS = ("none", "remux", "transcode", "decrypt")
CENC_MARKERS = {"sinf", "schm", "schi", "tenc", "senc", "saiz", "saio", "pssh"}


@dataclass
class StrategyDecision:
    status: str = RECOVERY_NOT_POSSIBLE
    method: str = "none"
    alternatives: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    evidence: list[dict] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    requires_user_choice: bool = False
    requires_confirmation: bool = True
    available: bool = False
    summary: str = ""

    def as_dict(self) -> dict:
        return {
            "status": self.status, "method": self.method, "alternatives": self.alternatives,
            "reasons": self.reasons, "evidence": self.evidence, "warnings": self.warnings,
            "requires_user_choice": self.requires_user_choice, "available": self.available,
            "summary": self.summary,
        }


def _facts(analysis: dict) -> dict:
    file_section = analysis.get("file", {}) or {}
    signature = analysis.get("signature", {}) or {}
    container = analysis.get("container", {}) or {}
    integrity = analysis.get("integrity_analysis", {}) or {}
    enc = analysis.get("encryption_analysis", {}) or {}
    codecs = analysis.get("codec_analysis", {}) or {}
    streams = analysis.get("streams", []) or []
    boxes = container.get("boxes", []) or []
    return {
        "size": file_section.get("size_bytes", 0),
        "readable": file_section.get("readable", False),
        "signature_status": signature.get("signature_status", "UNKNOWN"),
        "is_isobmff": signature.get("is_isobmff", False),
        "structure": container.get("structure_status", "UNKNOWN"),
        "has_moov": container.get("has_moov", False),
        "has_mdat": container.get("has_mdat", False),
        "fragmented": container.get("fragmented", False),
        "integrity_status": integrity.get("status", "UNKNOWN"),
        "verdict": integrity.get("verdict", "UNKNOWN"),
        "enc_status": enc.get("status", "UNKNOWN"),
        "drm_systems": [d.get("system_name") for d in enc.get("drm_systems", []) or []],
        "cenc_markers": sorted({b.get("type") for b in boxes if b.get("type") in CENC_MARKERS}),
        "video_streams": [s for s in streams if s.get("codec_type") == "video"
                          and (s.get("disposition") or {}).get("attached_pic") != 1],
        "audio_streams": [s for s in streams if s.get("codec_type") == "audio"],
        "streams": streams,
        "decoder_support": codecs.get("decoder_support", {}) or {},
        "duration": (analysis.get("format_metadata", {}) or {}).get("duration"),
    }


def classify(analysis: dict | None, *, decryption_ready: bool = False,
             allow_transcode: bool = False, ffmpeg_available: bool = True) -> StrategyDecision:
    """Map Phase 1 evidence to one recovery status and a preferred method."""
    if not analysis:
        return StrategyDecision(status=RECOVERY_NOT_POSSIBLE,
                                reasons=["No Phase 1 analysis available."],
                                summary="Analysis required before any recovery attempt.")
    facts = _facts(analysis)
    decision = StrategyDecision()
    decision.evidence.append({
        "signature": facts["signature_status"], "structure": facts["structure"],
        "integrity": facts["integrity_status"], "encryption": facts["enc_status"],
        "video_streams": len(facts["video_streams"]), "audio_streams": len(facts["audio_streams"]),
    })

    # 1. Unusable input -------------------------------------------------------
    if not facts["readable"] or facts["size"] == 0:
        decision.status = RECOVERY_NOT_POSSIBLE
        decision.reasons.append("Input is empty or unreadable; there is no data to recover.")
        decision.summary = "No recoverable data."
        return decision

    # 2. DRM / CENC -----------------------------------------------------------
    if facts["drm_systems"] or facts["cenc_markers"]:
        decision.status = DRM_PROTECTED
        decision.reasons.append(
            "Content protection detected: "
            + (", ".join(sorted(set(filter(None, facts["drm_systems"])))) if facts["drm_systems"]
               else "CENC boxes " + ", ".join(facts["cenc_markers"])))
        decision.reasons.append("Keys are managed by a licence system; this tool never extracts or bypasses them.")
        decision.warnings.append("Request a licensed playback method or an unprotected copy from the content owner.")
        decision.summary = "Protected content: decryption refused."
        return decision

    # 3. Documented region-level AES -----------------------------------------
    if decryption_ready:
        decision.status = DOCUMENTED_AES_ENCRYPTION
        decision.method = "decrypt"
        decision.available = True
        decision.reasons.append("A documented byte layout, exact algorithm/mode and a valid key were supplied.")
        decision.warnings.append("Decryption output is only accepted after FFprobe + FFmpeg validation.")
        decision.summary = "Documented AES decryption is available."
        return decision

    if (facts["enc_status"] in ("UNKNOWN", "INCONCLUSIVE")
            and not facts["streams"]
            and facts["signature_status"] == "UNKNOWN"):
        decision.status = UNKNOWN_ENCRYPTION
        decision.reasons.append("No readable media streams and the protection method is not identified.")
        decision.warnings.append("Provide the sender's format specification, exact algorithm/mode, key and IV/nonce.")
        decision.summary = "Further encryption specifications required."
        return decision

    # 4. Not a recognised media format ---------------------------------------
    if not facts["streams"]:
        if facts["signature_status"] in ("NOT_MP4", "MISMATCH", "EMPTY"):
            decision.status = UNSUPPORTED_FORMAT
            decision.reasons.append("Payload is not a recognised media container (e.g. an HTML/JSON error page).")
            decision.warnings.append("Re-download the file from the original source.")
        else:
            decision.status = RECOVERY_NOT_POSSIBLE
            decision.reasons.append("FFprobe found no media streams; no playable content can be reconstructed.")
        decision.summary = "No media streams to process."
        return decision

    if not ffmpeg_available:
        decision.status = CONTAINER_REPACKAGING_REQUIRED if facts["structure"] != "VALID_STRUCTURE" else NO_RECOVERY_REQUIRED
        decision.reasons.append("FFmpeg/FFprobe are unavailable, so processing and validation cannot run.")
        decision.warnings.append("Install FFmpeg and re-run.")
        decision.summary = "Tooling missing."
        return decision

    # 5. Damaged but partly readable -----------------------------------------
    decode_failed = facts["integrity_status"] == "ERRORS"
    structurally_bad = facts["structure"] in ("INVALID_STRUCTURE",) or not facts["has_moov"]
    if decode_failed or structurally_bad:
        decision.status = DAMAGED_MEDIA if decode_failed else CONTAINER_REPACKAGING_REQUIRED
        decision.method = "remux"
        decision.alternatives = ["transcode"] if allow_transcode else []
        decision.available = True
        decision.requires_user_choice = bool(decision.alternatives)
        decision.reasons.append("Media data is still readable although errors were reported.")
        decision.warnings.append("Stream-copy remux keeps only intact packets; missing data cannot be recreated.")
        decision.warnings.append("Output may be shorter than the original; it will be reported as PARTIAL.")
        decision.summary = "Attempt lossless remux of the readable data."
        return decision

    # 6. Codec compatibility --------------------------------------------------
    unsupported = [c for c, state in facts["decoder_support"].items() if state == "NOT_FOUND"]
    if unsupported:
        decision.status = CODEC_COMPATIBILITY_ISSUE
        decision.method = "transcode" if allow_transcode else "none"
        decision.available = allow_transcode
        decision.requires_user_choice = True
        decision.reasons.append("No local decoder for: " + ", ".join(unsupported))
        decision.warnings.append("Transcoding re-encodes the media and is lossy; it is never started without consent.")
        decision.summary = "Codec conversion requires explicit user approval."
        return decision

    # 7. Healthy --------------------------------------------------------------
    if facts["integrity_status"] in ("OK", "WARNINGS") and facts["structure"] in ("VALID_STRUCTURE", "VALID_WITH_WARNINGS"):
        decision.status = NO_RECOVERY_REQUIRED
        decision.method = "remux"
        decision.alternatives = ["remux", "transcode"] if allow_transcode else ["remux"]
        decision.available = True
        decision.requires_user_choice = True
        decision.reasons.append("No defect found; an optional lossless remux can normalise the container.")
        decision.warnings.append("Remux with -c copy does not re-encode and does not improve quality.")
        decision.summary = "File appears healthy; processing is optional."
        return decision

    decision.status = CONTAINER_REPACKAGING_REQUIRED
    decision.method = "remux"
    decision.available = True
    decision.reasons.append("Container needs repackaging while the streams remain readable.")
    decision.summary = "Lossless remux recommended."
    return decision