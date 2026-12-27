"""Human-readable TXT report with the 13 required sections (ASCII-safe on Windows)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from ..utils.file_utils import write_text_no_overwrite

LINE = "=" * 78
SUB = "-" * 78
MAX_BOXES_PRINTED = 400

SECTIONS = (
    "GENERAL INFORMATION", "FILE INFORMATION", "SIGNATURE ANALYSIS", "MP4 CONTAINER ANALYSIS",
    "BOX STRUCTURE", "VIDEO STREAM ANALYSIS", "AUDIO STREAM ANALYSIS", "CODEC COMPATIBILITY",
    "ENCRYPTION ANALYSIS", "INTEGRITY ANALYSIS", "ERROR LOG SUMMARY", "FINAL DIAGNOSIS",
    "RECOMMENDED ACTIONS",
)


def _g(data: Any, key: str, default: Any = "UNKNOWN") -> Any:
    if isinstance(data, dict):
        value = data.get(key)
        return default if value is None else value
    return default


def _kv(key: str, value: Any, width: int = 26) -> str:
    return f"  {key:<{width}}: {value if value is not None else 'UNKNOWN'}"


def _findings(items: list[dict]) -> list[str]:
    if not items:
        return ["  (no findings)"]
    lines = []
    for item in items:
        lines.append(f"  [{_g(item, 'severity', 'INFO')}] {_g(item, 'code', '')}: {_g(item, 'message', '')}")
        evidence = item.get("evidence") or {}
        if evidence:
            compact = ", ".join(f"{k}={v}" for k, v in list(evidence.items())[:6])
            lines.append(f"      evidence: {compact[:400]}")
    return lines


def _section(index: int) -> list[str]:
    return ["", LINE, f"{index}. {SECTIONS[index - 1]}", LINE]


def render_text_report(report: dict) -> str:
    out: list[str] = [LINE, "MP4 ANALYZER - PHASE 1 ANALYSIS REPORT".center(78), LINE]
    app, analysis = report.get("application", {}), report.get("analysis", {})
    file_info = report.get("file", {})
    signature = report.get("signature", {})
    container = report.get("container", {})
    codec = report.get("codec_analysis", {})
    enc = report.get("encryption_analysis", {})
    integrity = report.get("integrity_analysis", {})
    diagnosis = report.get("diagnosis", {})

    out += _section(1)
    out += [
        _kv("Application", f"{_g(app, 'name')} v{_g(app, 'version')} (Phase {_g(app, 'phase')})"),
        _kv("Analysis timestamp", _g(analysis, "timestamp")),
        _kv("UTC timestamp", _g(analysis, "timestamp_utc")),
        _kv("Duration (s)", _g(analysis, "duration_seconds")),
        _kv("Overall status", _g(analysis, "status")),
        _kv("Python", _g(report.get("environment", {}), "python_version")),
        _kv("Platform", _g(report.get("environment", {}), "platform")),
        _kv("FFprobe", _g(report.get("environment", {}), "ffprobe")),
        _kv("FFmpeg", _g(report.get("environment", {}), "ffmpeg")),
        _kv("Mode", "READ-ONLY (original file is never modified)"),
        "", "  Module execution:",
    ]
    for module in analysis.get("modules", []):
        out.append(f"    - {_g(module, 'module'):<22} {_g(module, 'status'):<8} "
                   f"{_g(module, 'duration_seconds', 0)}s {_g(module, 'reason', '')}{_g(module, 'error', '')}")

    out += _section(2)
    out += [
        _kv("File name", _g(file_info, "name")),
        _kv("Path", _g(file_info, "path")),
        _kv("Extension", _g(file_info, "extension")),
        _kv("Size (bytes)", _g(file_info, "size_bytes")),
        _kv("Size (human)", _g(file_info, "size_human")),
        _kv("Size (KB/MB/GB)", f"{_g(file_info, 'size_kb')} / {_g(file_info, 'size_mb')} / {_g(file_info, 'size_gb')}"),
        _kv("Created", _g(file_info, "created_at")),
        _kv("Modified", _g(file_info, "modified_at")),
        _kv("Timestamp note", _g(file_info, "timestamp_note", "")),
        _kv("SHA-256", _g(file_info, "sha256")),
        _kv("SHA-256 status", _g(file_info, "sha256_status")),
        _kv("Regular file", _g(file_info, "is_regular_file")),
        _kv("Readable", _g(file_info, "readable")),
        _kv("Empty", _g(file_info, "is_empty")),
    ]
    out += _findings(file_info.get("findings", []))

    out += _section(3)
    out += [
        _kv("Detected format", _g(signature, "detected_format")),
        _kv("Signature status", _g(signature, "signature_status")),
        _kv("ISOBMFF family", _g(signature, "is_isobmff")),
        _kv("Confidence", _g(signature, "confidence")),
        _kv("Truncation hint", _g(signature, "truncated_hint")),
        _kv("First 64 bytes (hex)", _g(signature, "head_hex", "")),
        _kv("First 64 bytes (ascii)", _g(signature, "head_ascii", "")),
        _kv("Diagnostic", _g(signature, "diagnostic", "")),
    ]
    if signature.get("brands"):
        out.append(_kv("Brands", signature["brands"]))
    out += _findings(signature.get("findings", []))

    out += _section(4)
    out += [
        _kv("Container format", _g(container, "format")),
        _kv("Structure status", _g(container, "structure_status")),
        _kv("Box count", _g(container, "box_count", 0)),
        _kv("Top-level order", ", ".join(container.get("top_level", [])) or "UNKNOWN"),
        _kv("ftyp / moov / mdat", f"{_g(container, 'has_ftyp')} / {_g(container, 'has_moov')} / {_g(container, 'has_mdat')}"),
        _kv("moov after mdat", _g(container, "moov_after_mdat")),
        _kv("Fragmented", _g(container, "fragmented")),
        _kv("Track count", _g(container, "track_count", 0)),
        _kv("Unknown box types", ", ".join(container.get("unknown_box_types", [])) or "none"),
        _kv("Parsed bytes", f"{_g(container, 'parsed_bytes', 0)} / {_g(container, 'file_size', 0)}"),
    ]
    if container.get("unparsed_regions"):
        out.append("  Unparsed regions:")
        for region in container["unparsed_regions"][:20]:
            out.append(f"    - {region.get('start')}..{region.get('end')} : {region.get('reason')}")
    out += _findings(container.get("findings", []))

    out += _section(5)
    boxes = container.get("boxes", [])
    if not boxes:
        out.append("  (no box structure available)")
    else:
        out.append(f"  {'TYPE':<10} {'OFFSET':>12} {'SIZE':>12} {'HDR':>4}  FLAGS / PATH")
        out.append("  " + SUB)
        for box in boxes[:MAX_BOXES_PRINTED]:
            flags = []
            if not box.get("valid", True):
                flags.append("INVALID")
            if box.get("truncated"):
                flags.append("TRUNCATED")
            if box.get("extends_to_eof"):
                flags.append("SIZE0->EOF")
            indent = "  " * min(int(box.get("depth", 0)), 8)
            out.append(f"  {str(box.get('type')):<10} {box.get('offset', 0):>12} "
                       f"{box.get('size', 0):>12} {box.get('header_size', 8):>4}  "
                       f"{indent}{box.get('path', '')} {' '.join(flags)}")
            details = box.get("details") or {}
            if details:
                rendered = ", ".join(f"{k}={v}" for k, v in list(details.items())[:8])
                out.append(f"  {'':<10} {'':>12} {'':>12} {'':>4}    {indent}  {rendered[:220]}")
        if len(boxes) > MAX_BOXES_PRINTED:
            out.append(f"  ... {len(boxes) - MAX_BOXES_PRINTED} more boxes (see the JSON report).")

    out += _section(6)
    videos = codec.get("video", [])
    if not videos:
        out.append("  (no video stream reported)")
    for stream in videos:
        out.append(f"  Video stream #{_g(stream, 'stream_index')}")
        for key in ("codec", "codec_long_name", "profile", "level", "resolution", "pixel_format",
                    "bit_depth", "fps", "average_frame_rate", "bitrate_bps", "color_space",
                    "color_transfer", "color_primaries", "color_range", "attached_pic"):
            out.append(_kv(key, _g(stream, key)))
        out.append("  " + SUB)

    out += _section(7)
    audios = codec.get("audio", [])
    if not audios:
        out.append("  (no audio stream reported)")
    for stream in audios:
        out.append(f"  Audio stream #{_g(stream, 'stream_index')}")
        for key in ("codec", "codec_long_name", "profile", "sample_rate", "channels",
                    "channel_layout", "sample_format", "bitrate_bps"):
            out.append(_kv(key, _g(stream, key)))
        out.append("  " + SUB)
    subtitles = codec.get("subtitle", [])
    if subtitles:
        out.append("  Subtitle streams:")
        for stream in subtitles:
            out.append(f"    - #{_g(stream, 'stream_index')} {_g(stream, 'codec')} "
                       f"(language: {_g(stream, 'language')})")

    out += _section(8)
    out.append(_kv("Summary", _g(codec, "summary", "")))
    for item in codec.get("compatibility", []):
        out.append(f"  - {_g(item, 'codec')} [{_g(item, 'codec_type')}] "
                   f"decoder: {_g(item, 'decoder_in_local_ffmpeg')}")
        out.append(f"      {_g(item, 'note', '')}")
    out += _findings(codec.get("findings", []))

    out += _section(9)
    out += [
        _kv("Status", _g(enc, "status")),
        _kv("Evidence confidence", _g(enc, "confidence")),
        _kv("Algorithm claim", _g(enc.get("algorithm_claim", {}), "algorithm", "NONE DECLARED")),
        _kv("Claim basis", _g(enc.get("algorithm_claim", {}), "basis", "NONE")),
        _kv("Key length", _g(enc.get("algorithm_claim", {}), "key_length", "UNKNOWN")),
    ]
    for scheme in enc.get("protection_schemes", []):
        out.append(f"  - scheme '{_g(scheme, 'scheme_type')}' v{_g(scheme, 'scheme_version')} at {_g(scheme, 'path')}")
    for system in enc.get("drm_systems", []):
        out.append(f"  - PSSH SystemID {_g(system, 'system_id')} -> {_g(system, 'system_name')} "
                   f"(data_size={_g(system, 'data_size')})")
    if enc.get("key_ids"):
        out.append("  Key identifiers (public IDs, NOT keys): " + ", ".join(enc["key_ids"][:8]))
    entropy = enc.get("entropy", {})
    if entropy.get("sampled"):
        out.append(_kv("Entropy mean/max", f"{entropy.get('mean_bits_per_byte')} / {entropy.get('max_bits_per_byte')} bits/byte"))
        out.append(f"      {entropy.get('disclaimer')}")
    for note in enc.get("notes", []):
        out.append(f"  NOTE: {note}")
    out += _findings(enc.get("findings", []))

    out += _section(10)
    out += [_kv("Integrity status", _g(integrity, "status")), _kv("Verdict", _g(integrity, "verdict"))]
    for check in integrity.get("checks", []):
        out.append(f"  [{_g(check, 'result', '?'):<7}] {_g(check, 'check', ''):<24} {_g(check, 'detail', '')}")
    decode = integrity.get("decode_check", {})
    if decode:
        out += ["  " + SUB, _kv("Decode executed", _g(decode, "executed", False)),
                _kv("Decode scope", _g(decode, "scope", "")),
                _kv("Return code", _g(decode, "returncode")),
                _kv("Timed out", _g(decode, "timed_out", False)),
                _kv("stderr lines", _g(decode, "stderr_line_count", 0))]
        if decode.get("note"):
            out.append(_kv("Note", decode["note"]))
    if integrity.get("incomplete_download_indicators"):
        out.append("  Incomplete-download indicators:")
        for item in integrity["incomplete_download_indicators"]:
            out.append(f"    - {item}")
    out += _findings(integrity.get("findings", []))

    out += _section(11)
    errors = report.get("errors", [])
    if errors:
        for item in errors:
            out.append(f"  [{_g(item, 'severity', 'ERROR')}] {_g(item, 'module', '')}: {_g(item, 'error', '')}")
    else:
        out.append("  (no module-level errors)")
    for line in (integrity.get("decode_check", {}) or {}).get("stored_lines", [])[:20]:
        out.append(f"  ffmpeg| {line[:300]}")
    if signature.get("diagnostic"):
        out.append(f"  signature| {signature['diagnostic']}")

    out += _section(12)
    out += [
        _kv("Primary issue", _g(diagnosis, "primary_issue", "")),
        _kv("Severity", _g(diagnosis, "severity", "INFO")),
        _kv("Confidence", _g(diagnosis, "confidence", "LOW")),
        "  Possible causes:",
    ]
    out += [f"    - {c}" for c in diagnosis.get("possible_causes", [])] or ["    (none recorded)"]
    out.append(f"  Scope note: {_g(diagnosis, 'scope_note', '')}")

    out += _section(13)
    recommendations = diagnosis.get("recommendations", [])
    out += [f"  {i}. {r}" for i, r in enumerate(recommendations, 1)] or ["  (no recommendations)"]
    out += ["", SUB, "LIMITATIONS"] + [f"  - {item}" for item in report.get("limitations", [])]
    out += ["", LINE, "End of report - Phase 1 performs analysis only.", LINE, ""]
    return "\n".join(out)


def write_text_report(report: dict, directory: Path, filename: str) -> Path:
    return write_text_no_overwrite(directory, filename, render_text_report(report))