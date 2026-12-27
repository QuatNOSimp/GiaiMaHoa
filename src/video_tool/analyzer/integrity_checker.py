"""MODULE 7 - integrity assessment, including a read-only FFmpeg null-decode probe."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..models import ERROR, FAILED, INFO, OK, PARTIAL, SKIPPED, WARNING, Finding, finding
from ..utils.logger import get_logger
from ..utils.subprocess_runner import run_command
from .ffprobe_analyzer import FFprobeResult
from .file_inspector import FileInspection
from .mp4_structure import StructureResult, boxes_of_type
from .signature_detector import SignatureResult

log = get_logger("integrity")

TIMESTAMP_PATTERNS = (
    "non monotonically increasing dts", "non-monotonic", "invalid timestamp",
    "dts out of order", "timestamp discontinuity", "pts has no value", "invalid pts",
)
CODEC_PATTERNS = (
    "decoder not found", "unknown decoder", "codec not currently supported",
    "no decoder", "unsupported codec", "decoder codec",
)
CONTAINER_PATTERNS = (
    "moov atom not found", "invalid data found when processing input", "error reading header",
    "could not find codec parameters", "atom not found", "invalid atom", "end of file",
    "truncated", "no such file or directory", "failed to read",
)
DECODE_PATTERNS = (
    "error while decoding", "invalid nal unit", "missing picture", "concealing",
    "corrupt", "error submitting packet", "decode_slice_header", "no frame!",
    "reference overflow", "invalid frame",
)


@dataclass
class IntegrityAnalysis:
    status: str = "INCONCLUSIVE"  # OK | WARNINGS | ERRORS | INCONCLUSIVE | NOT_RUN
    verdict: str = "INCONCLUSIVE"
    checks: list[dict] = field(default_factory=list)
    decode_check: dict = field(default_factory=dict)
    error_summary: dict = field(default_factory=dict)
    incomplete_download_indicators: list[str] = field(default_factory=list)
    module_status: str = OK
    findings: list[Finding] = field(default_factory=list)


def classify_ffmpeg_errors(lines: list[str]) -> dict:
    """Bucket FFmpeg stderr lines into container / codec / decode / timestamp categories."""
    buckets: dict[str, dict] = {
        k: {"count": 0, "samples": []} for k in ("container", "codec", "decode", "timestamp", "other")
    }
    for line in lines:
        text = line.strip()
        if not text:
            continue
        lowered = text.lower()
        if any(p in lowered for p in TIMESTAMP_PATTERNS):
            key = "timestamp"
        elif any(p in lowered for p in CODEC_PATTERNS):
            key = "codec"
        elif any(p in lowered for p in CONTAINER_PATTERNS):
            key = "container"
        elif any(p in lowered for p in DECODE_PATTERNS):
            key = "decode"
        else:
            key = "other"
        buckets[key]["count"] += 1
        if len(buckets[key]["samples"]) < 5 and text[:300] not in buckets[key]["samples"]:
            buckets[key]["samples"].append(text[:300])
    return buckets


def _check(checks: list[dict], name: str, result: str, detail: str, **evidence) -> None:
    checks.append({"check": name, "result": result, "detail": detail, "evidence": evidence})


def check_integrity(
    path: Path,
    file_info: FileInspection | None,
    signature: SignatureResult | None,
    structure: StructureResult | None,
    probe: FFprobeResult | None,
    *,
    ffmpeg_executable: Path | None,
    timeout: int = 300,
    decode_sample_seconds: int = 0,
    max_stderr_lines: int = 40,
) -> IntegrityAnalysis:
    """Combine structural evidence with a bounded, read-only FFmpeg decode pass."""
    analysis = IntegrityAnalysis()
    checks = analysis.checks

    if file_info is None or not file_info.readable:
        analysis.status = "NOT_RUN"
        analysis.verdict = "NOT_ANALYSED"
        analysis.module_status = SKIPPED
        _check(checks, "readable_file", "SKIPPED", "File could not be read; integrity checks not performed.")
        return analysis

    # 1. size
    if file_info.is_empty:
        _check(checks, "non_empty_file", "FAIL", "File is 0 bytes.")
        analysis.incomplete_download_indicators.append("Zero-byte file (download never produced data).")
    else:
        _check(checks, "non_empty_file", "PASS", f"{file_info.size_bytes} bytes present.")

    # 2. content type
    if signature is not None and signature.signature_status in ("NOT_MP4", "MISMATCH"):
        _check(checks, "content_is_media", "FAIL",
               f"Content detected as '{signature.detected_format}'.", detected=signature.detected_format)
        analysis.incomplete_download_indicators.append(
            f"Payload is {signature.detected_format}, typical of a failed download or saved error page."
        )
    elif signature is not None:
        _check(checks, "content_is_media", "PASS", f"Signature: {signature.detected_format}.")

    # 3. structure
    if structure is None or not structure.analyzed:
        _check(checks, "box_structure", "SKIPPED", "Box structure was not analysed.")
    else:
        invalid = [b for b in structure.boxes if not b.valid]
        truncated = [b for b in structure.boxes if b.truncated]
        if invalid:
            _check(checks, "box_boundaries", "FAIL",
                   f"{len(invalid)} invalid box(es).", offsets=[b.offset for b in invalid][:20])
        else:
            _check(checks, "box_boundaries", "PASS", "All parsed boxes have valid sizes and boundaries.")
        if truncated:
            _check(checks, "truncated_boxes", "FAIL",
                   f"{len(truncated)} box(es) cut by end of file.", offsets=[b.offset for b in truncated][:20])
            analysis.incomplete_download_indicators.append("Declared box sizes exceed the available bytes.")
        else:
            _check(checks, "truncated_boxes", "PASS", "No box declares data beyond the file end.")
        missing = [t for t, present in (("ftyp", structure.has_ftyp), ("moov", structure.has_moov),
                                        ("mdat", structure.has_mdat)) if not present]
        if missing and not structure.fragmented:
            _check(checks, "required_boxes", "FAIL", f"Missing boxes: {', '.join(missing)}.")
            if "moov" in missing:
                analysis.incomplete_download_indicators.append("Missing 'moov': metadata never written/downloaded.")
        else:
            _check(checks, "required_boxes", "PASS", "Required top-level boxes present (or fragmented layout).")
        if structure.parsed_bytes < structure.file_size:
            _check(checks, "byte_coverage", "WARN",
                   f"{structure.file_size - structure.parsed_bytes} trailing byte(s) not covered by boxes.")
        else:
            _check(checks, "byte_coverage", "PASS", "Top-level boxes cover the whole file.")

    # 4. ffprobe
    if probe is None or not probe.executed:
        _check(checks, "ffprobe_metadata", "SKIPPED", "FFprobe did not run.")
    elif probe.status == OK and probe.streams:
        _check(checks, "ffprobe_metadata", "PASS",
               f"Format '{probe.format_name}', {len(probe.streams)} stream(s).")
    else:
        _check(checks, "ffprobe_metadata", "FAIL",
               f"FFprobe could not fully read the file ({probe.error or probe.status}).",
               stderr=probe.stderr_excerpt[:500])

    # 5. duration consistency
    mvhd = next(iter(boxes_of_type(structure, "mvhd")), None)
    if mvhd and mvhd.details.get("duration_seconds") and probe and probe.duration_seconds:
        declared, measured = mvhd.details["duration_seconds"], probe.duration_seconds
        delta = abs(declared - measured)
        if delta > max(1.0, declared * 0.1):
            _check(checks, "duration_consistency", "WARN",
                   f"mvhd duration {declared:.2f}s vs container duration {measured:.2f}s.",
                   delta_seconds=round(delta, 3))
        else:
            _check(checks, "duration_consistency", "PASS", "Declared and measured durations agree.")

    # 6. FFmpeg decode probe (read-only, null muxer)
    decode: dict = {
        "executed": False, "command": [], "returncode": None, "timed_out": False,
        "scope": "full file" if decode_sample_seconds <= 0 else f"first {decode_sample_seconds}s",
        "stderr_line_count": 0, "categories": {}, "note": "",
    }
    analysis.decode_check = decode
    if ffmpeg_executable is None:
        _check(checks, "ffmpeg_decode", "SKIPPED", "FFmpeg not available; decode check not performed.")
        decode["note"] = "FFmpeg executable not found."
    elif signature is not None and signature.signature_status in ("NOT_MP4", "MISMATCH", "EMPTY"):
        _check(checks, "ffmpeg_decode", "SKIPPED", "Payload is not media; decode check skipped.")
        decode["note"] = "Skipped because the content is not a media container."
    else:
        command = [str(ffmpeg_executable), "-hide_banner", "-nostdin", "-v", "error", "-i", str(path)]
        if decode_sample_seconds > 0:
            command += ["-t", str(decode_sample_seconds)]
        command += ["-map", "0:v?", "-map", "0:a?", "-f", "null", "-"]
        decode["command"] = command
        result = run_command(command, timeout=timeout, max_output_chars=120_000)
        decode["executed"] = True
        decode["returncode"] = result.returncode
        decode["timed_out"] = result.timed_out
        lines = [ln for ln in result.stderr.splitlines() if ln.strip()]
        decode["stderr_line_count"] = len(lines)
        decode["categories"] = classify_ffmpeg_errors(lines[:2000])
        decode["stored_lines"] = lines[:max_stderr_lines]
        analysis.error_summary = {
            "total_stderr_lines": len(lines),
            "stored_lines": min(len(lines), max_stderr_lines),
            "categories": {k: v["count"] for k, v in decode["categories"].items()},
        }
        if result.timed_out:
            _check(checks, "ffmpeg_decode", "WARN",
                   f"Decode check timed out after {timeout}s; results are partial.", timeout=timeout)
            decode["note"] = "Timeout: only part of the file was decoded."
        elif result.error:
            _check(checks, "ffmpeg_decode", "SKIPPED", f"Could not run FFmpeg: {result.error}.")
        elif "Output file does not contain any stream" in result.stderr:
            _check(checks, "ffmpeg_decode", "SKIPPED",
                   "No audio/video stream to decode (e.g. subtitle-only or data-only file).")
        elif result.returncode == 0 and not lines:
            _check(checks, "ffmpeg_decode", "PASS", f"No decode errors reported ({decode['scope']}).")
        elif result.returncode == 0:
            _check(checks, "ffmpeg_decode", "WARN",
                   f"Decoding finished with {len(lines)} error line(s) ({decode['scope']}).")
        else:
            _check(checks, "ffmpeg_decode", "FAIL",
                   f"FFmpeg exited with code {result.returncode} ({decode['scope']}).",
                   returncode=result.returncode)

    results = [c["result"] for c in checks]
    if "FAIL" in results:
        analysis.status = "ERRORS"
    elif "WARN" in results:
        analysis.status = "WARNINGS"
    elif all(r == "SKIPPED" for r in results):
        analysis.status = "NOT_RUN"
    elif "SKIPPED" in results:
        analysis.status = "INCONCLUSIVE"
    else:
        analysis.status = "OK"

    if file_info.is_empty:
        analysis.verdict = "EMPTY_FILE"
    elif signature is not None and signature.signature_status in ("NOT_MP4", "MISMATCH"):
        analysis.verdict = "NOT_A_MEDIA_FILE"
    elif structure is not None and structure.structure_status == "INVALID_STRUCTURE":
        analysis.verdict = "STRUCTURALLY_DAMAGED"
    elif analysis.status == "ERRORS":
        analysis.verdict = "DECODE_OR_READ_ERRORS"
    elif analysis.status == "WARNINGS":
        analysis.verdict = "MINOR_WARNINGS"
    elif analysis.status in ("NOT_RUN", "INCONCLUSIVE"):
        analysis.verdict = "INCONCLUSIVE"
    else:
        analysis.verdict = "NO_OBVIOUS_DAMAGE"

    analysis.findings.append(finding(
        INFO, "SINGLE_FAILURE_NOT_FINAL",
        "One failed check does not prove the whole file is unusable; see the per-check results."))
    if analysis.incomplete_download_indicators:
        analysis.findings.append(finding(
            WARNING, "INCOMPLETE_DOWNLOAD_SIGNS",
            "Indicators consistent with an incomplete or failed download.",
            indicators=analysis.incomplete_download_indicators))
    for category, data in (analysis.decode_check.get("categories") or {}).items():
        if data["count"] and category in ("container", "codec", "decode", "timestamp"):
            severity = ERROR if category in ("container", "decode") else WARNING
            analysis.findings.append(finding(
                severity, f"FFMPEG_{category.upper()}_ERRORS",
                f"{data['count']} FFmpeg {category} error line(s).",
                samples=data["samples"]))
    analysis.module_status = OK if analysis.status != "NOT_RUN" else PARTIAL
    return analysis