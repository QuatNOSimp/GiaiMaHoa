"""MODULE 2 - file signature detection. A signature match is NOT container validation."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..models import ERROR, HIGH, INFO, LOW, MEDIUM, OK, WARNING, Finding, finding
from ..utils.logger import get_logger

log = get_logger("signature")

ISOBMFF_TOP_TYPES = {
    "ftyp", "moov", "mdat", "free", "skip", "wide", "pnot", "udta",
    "moof", "mfra", "uuid", "styp", "sidx", "ssix", "emsg", "prft", "meta", "pdin",
}
MP4_EXTENSIONS = {".mp4", ".m4v", ".m4a", ".m4b", ".m4p", ".mov", ".3gp", ".3g2", ".mj2"}

BINARY_SIGNATURES: list[tuple[bytes, str, str]] = [
    (b"\x1a\x45\xdf\xa3", "Matroska/WebM", "matroska"),
    (b"RIFF", "RIFF container (AVI/WAV)", "riff"),
    (b"FLV\x01", "Flash Video (FLV)", "flv"),
    (b"\x00\x00\x01\xba", "MPEG Program Stream", "mpeg-ps"),
    (b"\x00\x00\x01\xb3", "MPEG Elementary Stream", "mpeg-es"),
    (b"PK\x03\x04", "ZIP archive", "zip"),
    (b"%PDF", "PDF document", "pdf"),
    (b"\x89PNG\r\n\x1a\n", "PNG image", "png"),
    (b"\xff\xd8\xff", "JPEG image", "jpeg"),
    (b"GIF8", "GIF image", "gif"),
    (b"\x1f\x8b", "GZIP stream", "gzip"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", "7z"),
    (b"Rar!\x1a\x07", "RAR archive", "rar"),
    (b"\x30\x26\xb2\x75\x8e\x66\xcf\x11", "ASF/WMV", "asf"),
    (b"OggS", "Ogg container", "ogg"),
    (b"\x4f\x67\x67\x53", "Ogg container", "ogg"),
]

ERROR_KEYWORDS = (
    "error", "not found", "403", "404", "forbidden", "access denied",
    "expired", "unauthorized", "invalid", "exception", "traceback",
)


@dataclass
class SignatureResult:
    detected_format: str = "UNKNOWN"
    format_family: str = "unknown"
    signature_status: str = "UNKNOWN"  # MATCH_MP4 | MISMATCH | NOT_MP4 | EMPTY | UNKNOWN
    is_isobmff: bool = False
    confidence: str = LOW
    evidence: list[dict] = field(default_factory=list)
    head_hex: str = ""
    head_ascii: str = ""
    first_box: dict | None = None
    brands: dict | None = None
    truncated_hint: bool = False
    diagnostic: str = ""
    status: str = OK
    findings: list[Finding] = field(default_factory=list)


def _printable_type(value: bytes) -> bool:
    return len(value) == 4 and all(0x20 <= b <= 0x7E for b in value)


def _parse_first_box(head: bytes, file_size: int) -> dict | None:
    if len(head) < 8:
        return None
    raw_size = int.from_bytes(head[0:4], "big")
    box_type = head[4:8].decode("latin-1")
    if not _printable_type(head[4:8]):
        return None
    header_size = 8
    size = raw_size
    if raw_size == 1 and len(head) >= 16:
        size = int.from_bytes(head[8:16], "big")
        header_size = 16
    elif raw_size == 0:
        size = file_size
    return {
        "type": box_type,
        "offset": 0,
        "declared_size": size,
        "header_size": header_size,
        "size_field": raw_size,
        "known_type": box_type in ISOBMFF_TOP_TYPES,
        "exceeds_file": size > file_size,
    }


def _brands(head: bytes, first_box: dict | None) -> dict | None:
    if not first_box or first_box["type"] not in ("ftyp", "styp"):
        return None
    start = first_box["header_size"]
    payload = head[start:start + 128]
    if len(payload) < 8:
        return None
    compatible = [
        payload[i:i + 4].decode("latin-1")
        for i in range(8, min(len(payload), 8 + 4 * 24), 4)
        if _printable_type(payload[i:i + 4])
    ]
    return {
        "major_brand": payload[0:4].decode("latin-1"),
        "minor_version": int.from_bytes(payload[4:8], "big"),
        "compatible_brands": compatible,
    }


def _looks_textual(head: bytes) -> bool:
    sample = head[:1024]
    if not sample:
        return False
    printable = sum(1 for b in sample if b in (9, 10, 13) or 0x20 <= b <= 0x7E or b >= 0xC0)
    return printable / len(sample) >= 0.95


def detect_signature(path: Path, *, file_size: int, extension: str = "", head_size: int = 4096) -> SignatureResult:
    """Read only the first bytes and classify the actual content, with explicit evidence."""
    result = SignatureResult()
    try:
        with path.open("rb") as fh:
            head = fh.read(head_size)
    except OSError as exc:
        result.status = "FAILED"
        result.diagnostic = f"Cannot read file header: {exc}"
        result.findings.append(finding(ERROR, "HEADER_READ_FAILED", result.diagnostic))
        return result

    result.head_hex = head[:64].hex(" ")
    result.head_ascii = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in head[:64])
    result.evidence.append({"offset": 0, "hex": result.head_hex, "note": "first 64 bytes"})

    if file_size == 0 or not head:
        result.detected_format = "EMPTY"
        result.signature_status = "EMPTY"
        result.confidence = HIGH
        result.diagnostic = "File is empty; no signature can be evaluated."
        result.findings.append(finding(ERROR, "EMPTY_FILE", result.diagnostic))
        return result

    lowered = head.lstrip(b"\xef\xbb\xbf\x00 \t\r\n").lower()[:2048]

    # 1) HTML / XML error pages saved with an .mp4 name
    if lowered.startswith((b"<!doctype html", b"<html", b"<head", b"<?xml", b"<body")) or b"<html" in lowered[:512]:
        result.detected_format = "HTML/XML document"
        result.format_family = "text-markup"
        result.signature_status = "NOT_MP4"
        result.confidence = HIGH
        result.truncated_hint = True
        result.diagnostic = (
            "Content is HTML/XML, not ISO Base Media. Typical of a saved error/login page "
            "or a failed download."
        )
        result.evidence.append({"offset": 0, "ascii": result.head_ascii, "note": "HTML/XML markup"})
        result.findings.append(finding(ERROR, "HTML_CONTENT", result.diagnostic))

    # 2) JSON payloads
    elif lowered[:1] in (b"{", b"["):
        parsed = None
        try:
            parsed = json.loads(head.decode("utf-8", errors="strict"))
        except (ValueError, UnicodeDecodeError):
            parsed = None
        if parsed is not None:
            result.detected_format = "JSON document"
            result.confidence = HIGH
            result.diagnostic = "File content parses as JSON, not as a media container."
        else:
            result.detected_format = "JSON-like text"
            result.confidence = MEDIUM
            result.diagnostic = (
                "File starts like JSON but the sampled header did not parse "
                "(possibly truncated or larger than the sample)."
            )
        result.format_family = "text-json"
        result.signature_status = "NOT_MP4"
        result.truncated_hint = True
        result.findings.append(finding(ERROR, "JSON_CONTENT", result.diagnostic))

    # 3) ISOBMFF family
    else:
        first_box = _parse_first_box(head, file_size)
        result.first_box = first_box
        if first_box and first_box["known_type"]:
            result.is_isobmff = True
            result.format_family = "isobmff"
            result.brands = _brands(head, first_box)
            major = (result.brands or {}).get("major_brand", "")
            if first_box["type"] == "ftyp":
                result.detected_format = (
                    "QuickTime/MOV (ISOBMFF)" if major.strip() == "qt" else "MP4 / ISO Base Media (ISOBMFF)"
                )
                result.confidence = HIGH
                result.signature_status = "MATCH_MP4"
                result.diagnostic = (
                    f"Top-level 'ftyp' box found (major brand '{major}'). "
                    "Signature matches ISOBMFF; container validity is decided by the structure module."
                )
            else:
                result.detected_format = f"ISOBMFF-family (starts with '{first_box['type']}')"
                result.confidence = MEDIUM
                result.signature_status = "MATCH_MP4"
                result.diagnostic = (
                    f"File starts with a known ISOBMFF box '{first_box['type']}' but no 'ftyp' at offset 0. "
                    "Common for fragmented or edited files; structure analysis required."
                )
            result.evidence.append({"offset": 0, "box": first_box})
            if result.brands:
                result.evidence.append({"offset": first_box["header_size"], "brands": result.brands})
            if first_box["exceeds_file"]:
                result.truncated_hint = True
                result.findings.append(
                    finding(ERROR, "FIRST_BOX_EXCEEDS_FILE",
                            "First box declares more bytes than the file contains (truncated file).",
                            declared_size=first_box["declared_size"], file_size=file_size)
                )
            if file_size <= (first_box["declared_size"] or 0) and first_box["type"] == "ftyp":
                result.truncated_hint = True
                result.findings.append(
                    finding(WARNING, "FTYP_ONLY", "File appears to contain only the 'ftyp' box (no media data).")
                )
            result.findings.append(
                finding(INFO, "SIGNATURE_NOT_VALIDATION",
                        "A matching signature does not prove the container is valid or complete.")
            )
        else:
            matched = next((sig for sig in BINARY_SIGNATURES if head.startswith(sig[0])), None)
            if matched:
                result.detected_format = matched[1]
                result.format_family = matched[2]
                result.signature_status = "NOT_MP4"
                result.confidence = HIGH
                result.diagnostic = f"Known non-MP4 signature: {matched[1]}."
                result.findings.append(finding(ERROR, "OTHER_FORMAT", result.diagnostic))
            elif head[:1] == b"\x47" and file_size >= 376 and all(
                head[i:i + 1] == b"\x47" for i in (188, 376) if i < len(head)
            ):
                result.detected_format = "MPEG Transport Stream"
                result.format_family = "mpeg-ts"
                result.signature_status = "NOT_MP4"
                result.confidence = MEDIUM
                result.diagnostic = "0x47 sync bytes at 188-byte intervals suggest MPEG-TS."
            elif _looks_textual(head):
                text_head = head[:512].decode("utf-8", errors="replace")
                keywords = [k for k in ERROR_KEYWORDS if k in text_head.lower()]
                result.detected_format = "Plain text"
                result.format_family = "text"
                result.signature_status = "NOT_MP4"
                result.confidence = MEDIUM if keywords else LOW
                result.truncated_hint = bool(keywords)
                result.diagnostic = (
                    "Content is plain text"
                    + (f" containing error-like keywords {keywords}" if keywords else "")
                    + "; not a binary media container."
                )
                result.evidence.append({"offset": 0, "text_excerpt": text_head[:200]})
                result.findings.append(finding(ERROR, "TEXT_CONTENT", result.diagnostic))
            else:
                result.detected_format = "UNKNOWN binary data"
                result.signature_status = "UNKNOWN"
                result.confidence = LOW
                result.diagnostic = "No known signature matched in the sampled header."
                result.findings.append(finding(WARNING, "UNKNOWN_SIGNATURE", result.diagnostic))

    if extension in MP4_EXTENSIONS and not result.is_isobmff and result.signature_status != "EMPTY":
        result.findings.append(
            finding(ERROR, "EXTENSION_MISMATCH",
                    f"Extension '{extension}' claims MP4 but the content is '{result.detected_format}'.",
                    extension=extension, detected_format=result.detected_format)
        )
        if result.signature_status == "UNKNOWN":
            result.signature_status = "MISMATCH"
    return result