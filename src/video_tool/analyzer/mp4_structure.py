"""MODULE 3 - bounded, depth-limited ISOBMFF box parser.

 Guarantees:
 * never reads 'mdat' payload,
 * every read is clamped to the file size,
 * recursion depth and total box count are capped,
 * unknown boxes are reported, not treated as errors by themselves.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Callable

from ..models import ERROR, FAILED, INFO, OK, PARTIAL, WARNING, Finding, finding
from ..utils.logger import get_logger

log = get_logger("mp4_structure")

TOP_LEVEL_TYPES = {
    "ftyp", "moov", "mdat", "free", "skip", "wide", "pnot", "udta",
    "moof", "mfra", "uuid", "styp", "sidx", "ssix", "emsg", "prft", "meta", "pdin",
}
PLAIN_CONTAINERS = {
    "moov", "trak", "mdia", "minf", "stbl", "dinf", "edts", "udta", "mvex",
    "moof", "traf", "mfra", "sinf", "schi", "iprp", "ipco", "wave", "meco",
}
VIDEO_SAMPLE_ENTRIES = {
    "avc1", "avc2", "avc3", "avc4", "hvc1", "hev1", "av01", "vp08", "vp09",
    "mp4v", "encv", "s263", "jpeg", "mjpa", "mjpb", "dvh1", "dvhe", "uncv",
}
AUDIO_SAMPLE_ENTRIES = {
    "mp4a", "enca", "ac-3", "ec-3", "ac-4", "alac", "fLaC", "Opus",
    "samr", "sawb", "twos", "sowt", "lpcm", "ima4", "mlpa",
}
OPAQUE_TYPES = {"mdat", "free", "skip", "wide", "uuid", "idat", "iloc", "bxml", "xml "}
LEAF_TYPES = {
    "mvhd", "tkhd", "mdhd", "hdlr", "vmhd", "smhd", "hmhd", "nmhd", "stsd", "stts", "ctts",
    "stsc", "stsz", "stz2", "stco", "co64", "stss", "stsh", "sdtp", "sbgp", "sgpd", "subs",
    "elst", "dref", "esds", "avcC", "hvcC", "av1C", "vpcC", "dac3", "dec3", "dOps", "dfLa",
    "frma", "schm", "tenc", "senc", "saiz", "saio", "pssh", "tfhd", "tfdt", "trun", "mfhd",
    "trex", "mehd", "colr", "pasp", "btrt", "infe", "pitm", "sidx", "ssix", "emsg", "prft",
    "ftyp", "styp", "keys", "ilst", "tref", "cslg", "padb", "stdp",
}
KNOWN_TYPES = (
    TOP_LEVEL_TYPES | PLAIN_CONTAINERS | VIDEO_SAMPLE_ENTRIES | AUDIO_SAMPLE_ENTRIES
    | OPAQUE_TYPES | LEAF_TYPES | {"meta", "iref", "iinf"}
)

MAX_LEAF_READ = 4096


@dataclass
class BoxInfo:
    type: str
    offset: int
    size: int
    header_size: int
    end: int
    parent: str
    path: str
    depth: int
    index: int = 0
    valid: bool = True
    truncated: bool = False
    extends_to_eof: bool = False
    is_container: bool = False
    issues: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)


@dataclass
class StructureResult:
    analyzed: bool = False
    is_isobmff: bool = False
    structure_status: str = "UNKNOWN"
    file_size: int = 0
    boxes: list[BoxInfo] = field(default_factory=list)
    box_count: int = 0
    top_level: list[str] = field(default_factory=list)
    has_ftyp: bool = False
    has_moov: bool = False
    has_mdat: bool = False
    moov_offset: int | None = None
    mdat_offset: int | None = None
    moov_after_mdat: bool = False
    fragmented: bool = False
    track_count: int = 0
    unknown_box_types: list[str] = field(default_factory=list)
    parsed_bytes: int = 0
    unparsed_regions: list[dict] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    limits: dict = field(default_factory=dict)
    status: str = OK
    findings: list[Finding] = field(default_factory=list)


# --------------------------------------------------------------------------- helpers
def _u(data: bytes, offset: int, size: int) -> int | None:
    if offset < 0 or offset + size > len(data):
        return None
    return int.from_bytes(data[offset:offset + size], "big")


def _s(data: bytes, offset: int, size: int) -> str | None:
    if offset < 0 or offset + size > len(data):
        return None
    return data[offset:offset + size].decode("latin-1")


def _printable_type(value: bytes) -> bool:
    return len(value) == 4 and all(0x20 <= b <= 0x7E for b in value)


def _lang(data: bytes, offset: int) -> str | None:
    packed = _u(data, offset, 2)
    if packed is None:
        return None
    chars = [((packed >> shift) & 0x1F) + 0x60 for shift in (10, 5, 0)]
    return "".join(chr(c) if 0x61 <= c <= 0x7A else "-" for c in chars)


# --------------------------------------------------------------------------- leaf parsers
def _p_ftyp(p: bytes) -> dict:
    return {
        "major_brand": _s(p, 0, 4),
        "minor_version": _u(p, 4, 4),
        "compatible_brands": [
            _s(p, i, 4) for i in range(8, min(len(p), 8 + 4 * 24), 4) if _printable_type(p[i:i + 4])
        ],
    }


def _p_mvhd(p: bytes) -> dict:
    version = p[0] if p else 0
    if version == 1:
        timescale, duration = _u(p, 20, 4), _u(p, 24, 8)
    else:
        timescale, duration = _u(p, 12, 4), _u(p, 16, 4)
    return {
        "version": version,
        "timescale": timescale,
        "duration": duration,
        "duration_seconds": round(duration / timescale, 6) if timescale and duration is not None else None,
    }


def _p_tkhd(p: bytes) -> dict:
    version = p[0] if p else 0
    if version == 1:
        track_id, duration, w, h = _u(p, 20, 4), _u(p, 28, 8), _u(p, 88, 4), _u(p, 92, 4)
    else:
        track_id, duration, w, h = _u(p, 12, 4), _u(p, 20, 4), _u(p, 76, 4), _u(p, 80, 4)
    return {
        "version": version,
        "track_id": track_id,
        "duration": duration,
        "width": round(w / 65536, 2) if w is not None else None,
        "height": round(h / 65536, 2) if h is not None else None,
        "enabled": bool(p[3] & 0x01) if len(p) > 3 else None,
    }


def _p_mdhd(p: bytes) -> dict:
    version = p[0] if p else 0
    if version == 1:
        timescale, duration, lang = _u(p, 20, 4), _u(p, 24, 8), _lang(p, 32)
    else:
        timescale, duration, lang = _u(p, 12, 4), _u(p, 16, 4), _lang(p, 20)
    return {
        "version": version, "timescale": timescale, "duration": duration, "language": lang,
        "duration_seconds": round(duration / timescale, 6) if timescale and duration is not None else None,
    }


def _p_hdlr(p: bytes) -> dict:
    handler = _s(p, 8, 4)
    raw_name = p[24:24 + 64].split(b"\x00", 1)[0] if len(p) > 24 else b""
    return {
        "handler_type": handler,
        "name": raw_name.decode("utf-8", errors="replace"),
    }


def _p_count4(p: bytes, offset: int = 4) -> dict:
    return {"entry_count": _u(p, offset, 4)}


def _p_stsd(p: bytes) -> dict:
    return {"entry_count": _u(p, 4, 4)}


def _p_stsz(p: bytes) -> dict:
    return {"sample_size": _u(p, 4, 4), "sample_count": _u(p, 8, 4)}


def _p_frma(p: bytes) -> dict:
    return {"original_format": _s(p, 0, 4)}


def _p_schm(p: bytes) -> dict:
    return {"scheme_type": _s(p, 4, 4), "scheme_version": _u(p, 8, 4)}


def _p_tenc(p: bytes) -> dict:
    version = p[0] if p else 0
    pattern = p[5] if len(p) > 5 and version > 0 else None
    kid = p[8:24].hex() if len(p) >= 24 else None
    return {
        "version": version,
        "default_is_protected": p[6] if len(p) > 6 else None,
        "default_per_sample_iv_size": p[7] if len(p) > 7 else None,
        "default_kid": kid,  # key IDENTIFIER (public), never key material
        "default_crypt_byte_block": (pattern >> 4) if pattern is not None else None,
        "default_skip_byte_block": (pattern & 0x0F) if pattern is not None else None,
    }


def _p_senc(p: bytes) -> dict:
    flags = int.from_bytes(p[1:4], "big") if len(p) >= 4 else 0
    return {"sample_count": _u(p, 4, 4), "subsample_encryption_present": bool(flags & 0x02)}


def _p_saiz(p: bytes) -> dict:
    flags = int.from_bytes(p[1:4], "big") if len(p) >= 4 else 0
    base = 12 if flags & 1 else 4
    return {"default_sample_info_size": _u(p, base, 1), "sample_count": _u(p, base + 1, 4)}


def _p_saio(p: bytes) -> dict:
    flags = int.from_bytes(p[1:4], "big") if len(p) >= 4 else 0
    return {"entry_count": _u(p, 12 if flags & 1 else 4, 4)}


def _p_pssh(p: bytes) -> dict:
    version = p[0] if p else 0
    system_id = p[4:20].hex() if len(p) >= 20 else None
    kid_count, kids, data_size = 0, [], None
    cursor = 20
    if version > 0 and len(p) >= 24:
        kid_count = _u(p, 20, 4) or 0
        cursor = 24
        for i in range(min(kid_count, 32)):
            start = cursor + i * 16
            if start + 16 <= len(p):
                kids.append(p[start:start + 16].hex())
        cursor += min(kid_count, 32) * 16
    if cursor + 4 <= len(p):
        data_size = _u(p, cursor, 4)
    return {
        "version": version,
        "system_id": system_id,
        "kid_count": kid_count,
        "key_ids": kids,
        "data_size": data_size,  # payload intentionally NOT parsed or dumped
    }


def _p_tfhd(p: bytes) -> dict:
    flags = int.from_bytes(p[1:4], "big") if len(p) >= 4 else 0
    return {
        "track_id": _u(p, 4, 4),
        "base_data_offset_present": bool(flags & 0x000001),
        "default_base_is_moof": bool(flags & 0x020000),
        "duration_is_empty": bool(flags & 0x010000),
    }


def _p_tfdt(p: bytes) -> dict:
    version = p[0] if p else 0
    return {"version": version, "base_media_decode_time": _u(p, 4, 8 if version == 1 else 4)}


def _p_trun(p: bytes) -> dict:
    flags = int.from_bytes(p[1:4], "big") if len(p) >= 4 else 0
    return {"sample_count": _u(p, 4, 4), "data_offset_present": bool(flags & 0x000001)}


def _p_trex(p: bytes) -> dict:
    return {"track_id": _u(p, 4, 4), "default_sample_duration": _u(p, 12, 4)}


LEAF_PARSERS: dict[str, Callable[[bytes], dict]] = {
    "ftyp": _p_ftyp, "styp": _p_ftyp, "mvhd": _p_mvhd, "tkhd": _p_tkhd, "mdhd": _p_mdhd,
    "hdlr": _p_hdlr, "stsd": _p_stsd, "stsz": _p_stsz, "stco": _p_count4, "co64": _p_count4,
    "stts": _p_count4, "stsc": _p_count4, "stss": _p_count4, "frma": _p_frma, "schm": _p_schm,
    "tenc": _p_tenc, "senc": _p_senc, "saiz": _p_saiz, "saio": _p_saio, "pssh": _p_pssh,
    "tfhd": _p_tfhd, "tfdt": _p_tfdt, "trun": _p_trun, "trex": _p_trex,
}


# --------------------------------------------------------------------------- parser
class _Parser:
    def __init__(self, fh: BinaryIO, file_size: int, max_depth: int, max_boxes: int) -> None:
        self.fh = fh
        self.file_size = file_size
        self.max_depth = max_depth
        self.max_boxes = max_boxes
        self.boxes: list[BoxInfo] = []
        self.findings: list[Finding] = []
        self.unparsed: list[dict] = []

    def read_at(self, offset: int, length: int) -> bytes:
        if offset < 0 or length <= 0 or offset >= self.file_size:
            return b""
        length = min(length, self.file_size - offset)
        self.fh.seek(offset)
        return self.fh.read(length)

    def _add(self, box: BoxInfo) -> BoxInfo:
        box.index = len(self.boxes)
        self.boxes.append(box)
        return box

    def parse(self) -> None:
        self.parse_level(0, self.file_size, "", 0)

    def parse_level(self, start: int, end: int, parent: str, depth: int) -> None:
        end = min(end, self.file_size)
        offset = start
        while offset < end:
            if len(self.boxes) >= self.max_boxes:
                self.unparsed.append({"start": offset, "end": end, "reason": "max_boxes limit reached"})
                self.findings.append(finding(WARNING, "BOX_LIMIT",
                                             "Box count limit reached; remaining data was not parsed.",
                                             limit=self.max_boxes))
                return
            if end - offset < 8:
                self.unparsed.append({"start": offset, "end": end, "reason": "truncated box header"})
                self.findings.append(finding(WARNING, "TRUNCATED_HEADER",
                                             f"{end - offset} trailing byte(s) cannot form a box header.",
                                             offset=offset, parent=parent or "/"))
                return

            header = self.read_at(offset, 8)
            if len(header) < 8:
                self.unparsed.append({"start": offset, "end": end, "reason": "short read"})
                return
            raw_size = int.from_bytes(header[0:4], "big")
            box_type = header[4:8].decode("latin-1")
            path = f"{parent}/{box_type}"
            issues: list[str] = []
            details: dict = {}
            valid = True
            header_size = 8

            if not _printable_type(header[4:8]):
                self._add(BoxInfo(type=repr(box_type), offset=offset, size=0, header_size=8,
                                  end=offset, parent=parent, path=path, depth=depth, valid=False,
                                  issues=["box type is not 4 printable ASCII characters"]))
                self.findings.append(finding(ERROR, "INVALID_BOX_TYPE",
                                             f"Invalid box type at offset {offset}; parsing of this level stopped.",
                                             offset=offset, hex=header.hex(" ")))
                self.unparsed.append({"start": offset, "end": end, "reason": "invalid box type"})
                return

            size = raw_size
            extends_to_eof = False
            if raw_size == 1:
                ext = self.read_at(offset + 8, 8)
                if len(ext) < 8:
                    self._add(BoxInfo(type=box_type, offset=offset, size=0, header_size=8, end=end,
                                      parent=parent, path=path, depth=depth, valid=False,
                                      truncated=True, issues=["missing 64-bit largesize field"]))
                    self.findings.append(finding(ERROR, "TRUNCATED_LARGESIZE",
                                                 f"Box '{box_type}' at {offset} declares largesize but the field is missing."))
                    return
                size = int.from_bytes(ext, "big")
                header_size = 16
                details["largesize"] = True
                if size < 16:
                    issues.append(f"largesize {size} < 16-byte header")
                    valid = False
            elif raw_size == 0:
                size = end - offset
                extends_to_eof = True
                details["size_zero_to_end"] = True

            if box_type == "uuid":
                usertype = self.read_at(offset + header_size, 16)
                if len(usertype) == 16:
                    header_size += 16
                    details["usertype"] = usertype.hex()
                else:
                    issues.append("uuid box missing 16-byte usertype")
                    valid = False

            if size < header_size:
                issues.append(f"declared size {size} < header size {header_size}")
                valid = False

            declared_end = offset + size
            truncated = declared_end > end
            box_end = min(declared_end, end)
            if truncated:
                issues.append(f"declared end {declared_end} exceeds boundary {end}")
                valid = False

            box = self._add(BoxInfo(
                type=box_type, offset=offset, size=size, header_size=header_size, end=box_end,
                parent=parent, path=path, depth=depth, valid=valid, truncated=truncated,
                extends_to_eof=extends_to_eof, issues=issues, details=details,
            ))

            if not valid:
                self.findings.append(finding(ERROR, "INVALID_BOX",
                                             f"Box '{box_type}' at offset {offset} is invalid: {'; '.join(issues)}",
                                             offset=offset, declared_size=size, boundary=end))
                self.unparsed.append({"start": offset, "end": end, "reason": "invalid box"})
                return

            if box_type not in OPAQUE_TYPES:
                self._read_details(box)

            child_start = self._children_start(box)
            if child_start is not None:
                box.is_container = True
                if depth + 1 > self.max_depth:
                    box.issues.append("depth limit reached; children not parsed")
                    self.findings.append(finding(WARNING, "MAX_DEPTH",
                                                 f"Depth limit {self.max_depth} reached at {path}.",
                                                 offset=box.offset))
                else:
                    self.parse_level(child_start, box_end, path, depth + 1)

            if truncated:
                self.findings.append(finding(ERROR, "TRUNCATED_BOX",
                                             f"Box '{box_type}' at {offset} is cut by the end of file/container.",
                                             offset=offset, declared_size=size, available=box_end - offset))
                return
            offset = box_end

    def _read_details(self, box: BoxInfo) -> None:
        parser = LEAF_PARSERS.get(box.type)
        if parser is None:
            return
        payload_start = box.offset + box.header_size
        length = min(box.end - payload_start, MAX_LEAF_READ)
        if length <= 0:
            return
        data = self.read_at(payload_start, length)
        try:
            box.details.update(parser(data) or {})
        except Exception as exc:  # malformed metadata must never abort the walk
            box.issues.append(f"detail parsing failed: {type(exc).__name__}")
            log.debug("Leaf parse failed for %s at %s: %s", box.type, box.offset, exc)

    def _valid_child_start(self, start: int, end: int) -> bool:
        if start >= end:
            return False
        head = self.read_at(start, 8)
        if len(head) < 8 or not _printable_type(head[4:8]):
            return False
        size = int.from_bytes(head[0:4], "big")
        return size == 0 or size == 1 or 8 <= size <= (end - start)

    def _children_start(self, box: BoxInfo) -> int | None:
        payload = box.offset + box.header_size
        available = box.end - payload
        if available <= 0:
            return None
        t = box.type
        if t in PLAIN_CONTAINERS:
            return payload
        if t == "meta":
            head = self.read_at(payload, 8)
            if len(head) == 8 and _printable_type(head[4:8]) and head[4:8].decode("latin-1") in KNOWN_TYPES:
                box.details["meta_layout"] = "no version/flags (QuickTime style)"
                return payload
            box.details["meta_layout"] = "FullBox (4-byte version/flags skipped)"
            return payload + 4 if available >= 4 else None
        if t == "iref":
            return payload + 4 if available >= 4 else None
        if t == "iinf":
            head = self.read_at(payload, 8)
            if len(head) < 8:
                return None
            return payload + 4 + (2 if head[0] == 0 else 4)
        if t == "stsd":
            return payload + 8 if available >= 8 else None
        if t in VIDEO_SAMPLE_ENTRIES:
            start = payload + 78  # ISO visual sample entry fixed header
            return start if self._valid_child_start(start, box.end) else None
        if t in AUDIO_SAMPLE_ENTRIES:
            version_bytes = self.read_at(payload + 8, 2)
            version = int.from_bytes(version_bytes, "big") if len(version_bytes) == 2 else 0
            layout = {0: 28, 1: 44}.get(version)  # v2/unknown layouts are not recursed
            if layout is None:
                box.details["audio_entry_layout"] = f"version {version} not parsed (heuristic limit)"
                return None
            start = payload + layout
            return start if self._valid_child_start(start, box.end) else None
        return None


# --------------------------------------------------------------------------- public API
def analyze_structure(
    path: Path,
    *,
    file_size: int,
    max_depth: int = 16,
    max_boxes: int = 200_000,
    is_isobmff_hint: bool | None = None,
) -> StructureResult:
    """Walk the box tree with hard limits and return a flat, evidence-rich box list."""
    result = StructureResult(file_size=file_size, limits={"max_depth": max_depth, "max_boxes": max_boxes})

    if file_size == 0:
        result.structure_status = "UNKNOWN"
        result.status = PARTIAL
        result.findings.append(finding(ERROR, "EMPTY_FILE", "Empty file: no box structure exists."))
        return result
    if is_isobmff_hint is False:
        result.structure_status = "NOT_ISOBMFF"
        result.status = OK
        result.findings.append(finding(INFO, "NOT_ISOBMFF",
                                       "Signature analysis says this is not ISOBMFF; box parsing skipped."))
        return result

    try:
        with path.open("rb") as fh:
            parser = _Parser(fh, file_size, max_depth, max_boxes)
            parser.parse()
    except OSError as exc:
        result.status = FAILED
        result.structure_status = "UNKNOWN"
        result.findings.append(finding(ERROR, "STRUCTURE_READ_FAILED", f"Cannot read file: {exc}"))
        return result

    result.analyzed = True
    result.boxes = parser.boxes
    result.findings.extend(parser.findings)
    result.unparsed_regions = parser.unparsed
    result.box_count = len(parser.boxes)

    top = [b for b in parser.boxes if b.depth == 0]
    result.top_level = [b.type for b in top]
    result.is_isobmff = bool(top) and top[0].type in TOP_LEVEL_TYPES
    result.parsed_bytes = sum(b.end - b.offset for b in top)
    result.has_ftyp = any(b.type == "ftyp" for b in parser.boxes)
    moov = next((b for b in parser.boxes if b.type == "moov"), None)
    mdat = next((b for b in parser.boxes if b.type == "mdat"), None)
    result.has_moov, result.has_mdat = moov is not None, mdat is not None
    result.moov_offset = moov.offset if moov else None
    result.mdat_offset = mdat.offset if mdat else None
    result.moov_after_mdat = bool(moov and mdat and moov.offset > mdat.offset)
    result.fragmented = any(b.type in ("moof", "mvex") for b in parser.boxes)
    result.track_count = sum(1 for b in parser.boxes if b.type == "trak")
    result.unknown_box_types = sorted({b.type for b in parser.boxes if b.type not in KNOWN_TYPES})

    invalid = [b for b in parser.boxes if not b.valid]
    if not parser.boxes:
        result.structure_status = "NOT_ISOBMFF"
        result.findings.append(finding(ERROR, "NO_BOXES", "No valid top-level box found; not an ISOBMFF file."))
    elif invalid:
        result.structure_status = "INVALID_STRUCTURE"
    elif parser.findings or parser.unparsed:
        result.structure_status = "VALID_WITH_WARNINGS"
    else:
        result.structure_status = "VALID_STRUCTURE"

    if result.is_isobmff:
        if not result.has_moov and not result.fragmented:
            result.findings.append(finding(ERROR, "MISSING_MOOV",
                                           "No 'moov' box: the movie metadata is missing (unplayable/truncated)."))
        if not result.has_mdat and not result.fragmented:
            result.findings.append(finding(WARNING, "MISSING_MDAT", "No 'mdat' box: no media payload found."))
        if not result.has_ftyp:
            result.findings.append(finding(WARNING, "MISSING_FTYP", "No 'ftyp' box: brand identification missing."))
        if result.moov_after_mdat:
            result.findings.append(finding(INFO, "MOOV_AFTER_MDAT",
                                           "'moov' is placed after 'mdat' (not fast-start; fine for local playback)."))
        if result.fragmented:
            result.findings.append(finding(INFO, "FRAGMENTED",
                                           "Fragmented MP4 indicators found ('moof'/'mvex')."))
    if result.unknown_box_types:
        result.findings.append(finding(INFO, "UNKNOWN_BOXES",
                                       "Unknown box types present; extension boxes are not errors by themselves.",
                                       types=result.unknown_box_types))
    if result.parsed_bytes < file_size:
        result.findings.append(finding(WARNING, "UNPARSED_TAIL",
                                       f"{file_size - result.parsed_bytes} byte(s) not covered by top-level boxes.",
                                       parsed_bytes=result.parsed_bytes, file_size=file_size))

    result.warnings = [f.message for f in result.findings if f.severity in (WARNING, ERROR)]
    result.status = OK if result.structure_status in ("VALID_STRUCTURE", "NOT_ISOBMFF") else PARTIAL
    return result


def boxes_of_type(result: StructureResult | None, box_type: str) -> list[BoxInfo]:
    if result is None:
        return []
    return [b for b in result.boxes if b.type == box_type]