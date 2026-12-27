"""Phase 2 reports (JSON + TXT). Secrets are never serialised."""
from __future__ import annotations

import json
from pathlib import Path

from ..models import jsonable
from ..utils.file_utils import write_text_no_overwrite

LINE = "=" * 78
SECTIONS = (
    "GENERAL INFORMATION", "ORIGINAL FILE INFORMATION", "PHASE 1 DIAGNOSIS",
    "SELECTED RECOVERY STRATEGY", "PROCESSING INFORMATION", "PROCESSING WARNINGS",
    "PROCESSING ERRORS", "OUTPUT INFORMATION", "VALIDATION RESULTS", "FINAL RESULT",
)
REQUIRED_KEYS = ("application", "recovery", "input", "diagnosis", "processing", "output", "validation")
FORBIDDEN_KEYS = ("key_hex", "key", "iv_hex", "nonce_hex", "auth_tag_hex", "aad_hex", "password", "secret")


def validate_recovery_report_schema(report: dict) -> list[str]:
    problems: list[str] = []
    if not isinstance(report, dict):
        return ["Report root is not an object."]
    for key in REQUIRED_KEYS:
        if key not in report:
            problems.append(f"Missing required key: {key}")
    if (report.get("application", {}) or {}).get("phase") != 2:
        problems.append("application.phase must be 2")
    for key in ("timestamp", "status", "strategy"):
        if not isinstance((report.get("recovery", {}) or {}).get(key), str):
            problems.append(f"recovery.{key} must be a string")
    for key in ("filename", "size_bytes"):
        if key not in (report.get("input", {}) or {}):
            problems.append(f"input.{key} missing")
    validation = report.get("validation", {}) or {}
    for key in ("container_valid", "video_stream_valid", "audio_stream_valid", "decode_test_passed"):
        if key in validation and not isinstance(validation[key], bool):
            problems.append(f"validation.{key} must be boolean")

    def _scan(node, path="root"):
        if isinstance(node, dict):
            for key, value in node.items():
                if str(key).lower() in FORBIDDEN_KEYS:
                    problems.append(f"Secret-like field present in report: {path}.{key}")
                _scan(value, f"{path}.{key}")
        elif isinstance(node, list):
            for index, value in enumerate(node):
                _scan(value, f"{path}[{index}]")

    _scan(report)
    try:
        json.dumps(jsonable(report), allow_nan=False)
    except (TypeError, ValueError) as exc:
        problems.append(f"Not strictly JSON-serialisable: {exc}")
    return problems


def _kv(key: str, value, width: int = 26) -> str:
    return f"  {key:<{width}}: {'UNKNOWN' if value is None else value}"


def _section(index: int) -> list[str]:
    return ["", LINE, f"{index}. {SECTIONS[index - 1]}", LINE]


def render_recovery_report(report: dict) -> str:
    app = report.get("application", {})
    rec = report.get("recovery", {})
    src = report.get("input", {})
    diag = report.get("diagnosis", {})
    proc = report.get("processing", {})
    out = report.get("output", {})
    val = report.get("validation", {})
    integrity = report.get("source_integrity", {})

    lines = [LINE, "MP4 ANALYZER & RECOVERY TOOL - PHASE 2 RECOVERY REPORT".center(78), LINE]
    lines += _section(1)
    lines += [_kv("Application", f"{app.get('name')} v{app.get('version')} (Phase {app.get('phase')})"),
              _kv("Timestamp", rec.get("timestamp")), _kv("Overall status", rec.get("status")),
              _kv("Strategy", rec.get("strategy")), _kv("Method", rec.get("method")),
              _kv("Total duration (s)", rec.get("duration_seconds"))]
    for step in rec.get("steps", []):
        lines.append(f"    - {step.get('step'):<22} {step.get('status'):<8} {step.get('detail', '')}")

    lines += _section(2)
    lines += [_kv("Filename", src.get("filename")), _kv("Path", src.get("path")),
              _kv("Size (bytes)", src.get("size_bytes")),
              _kv("SHA-256 before", src.get("sha256_before")),
              _kv("SHA-256 after", src.get("sha256_after")),
              _kv("Source unchanged", integrity.get("unchanged")),
              _kv("Source handling", "READ-ONLY (never modified, renamed or deleted)")]

    lines += _section(3)
    lines += [_kv("Phase 1 status", diag.get("original_status")),
              _kv("Identified issue", diag.get("identified_issue")),
              _kv("Container status", diag.get("phase1_container_status")),
              _kv("Encryption status", diag.get("phase1_encryption_status"))]
    for item in diag.get("evidence", []):
        lines.append(f"    evidence: {item}")

    lines += _section(4)
    lines += [_kv("Selected strategy", rec.get("strategy")), _kv("Selected method", rec.get("method"))]
    for reason in diag.get("reasons", []):
        lines.append(f"    - {reason}")

    lines += _section(5)
    lines += [_kv("Method", proc.get("method")),
              _kv("Algorithm", proc.get("algorithm") or "N/A"),
              _kv("Mode", proc.get("mode") or "N/A"),
              _kv("Variant", proc.get("variant") or "N/A"),
              _kv("Key source", proc.get("key_source", "none")),
              _kv("Scheme", proc.get("scheme") or "N/A"),
              _kv("Specification", proc.get("specification_source") or "N/A"),
              _kv("GCM tag verified", proc.get("authentication_verified", "N/A")),
              _kv("Stream copy", proc.get("stream_copy", "N/A")),
              _kv("Duration (s)", proc.get("duration_seconds")),
              _kv("Return code", proc.get("returncode", "N/A")),
              "  NOTE: no key, IV, nonce or authentication tag is ever written to this report."]
    if proc.get("command"):
        lines.append("  Command: " + " ".join(proc["command"])[:600])

    lines += _section(6)
    lines += [f"  [WARNING] {w}" for w in list(proc.get("warnings", [])) + list(report.get("warnings", []))] or ["  (none)"]

    lines += _section(7)
    lines += [f"  [ERROR] {e}" for e in list(proc.get("errors", [])) + list(report.get("errors", []))] or ["  (none)"]

    lines += _section(8)
    lines += [_kv("Output filename", out.get("filename")), _kv("Output path", out.get("path")),
              _kv("Size (bytes)", out.get("size_bytes")), _kv("SHA-256", out.get("sha256")),
              _kv("Published", bool(out.get("path")))]
    if not out.get("path"):
        lines.append("  No file was published to output/recovered (validation did not fully pass).")

    lines += _section(9)
    lines += [_kv("Container valid", val.get("container_valid")),
              _kv("Video stream valid", val.get("video_stream_valid")),
              _kv("Audio stream valid", val.get("audio_stream_valid")),
              _kv("Decode test passed", val.get("decode_test_passed")),
              _kv("Decode scope", val.get("decode_scope")),
              _kv("Format", val.get("format_name")), _kv("Duration (s)", val.get("duration_seconds")),
              _kv("Resolution", val.get("resolution")),
              _kv("Video codec", val.get("video_codec")), _kv("Audio codec", val.get("audio_codec")),
              _kv("Streams", val.get("stream_count")),
              _kv("Classification", val.get("overall_status"))]
    for item in val.get("warnings", []):
        lines.append(f"    [WARNING] {item}")
    for item in val.get("errors", []):
        lines.append(f"    [ERROR] {item}")

    lines += _section(10)
    lines += [_kv("FINAL RESULT", rec.get("status")),
              _kv("Source integrity", "PRESERVED" if integrity.get("unchanged") else "CHECK REPORT"),
              "  A file is only published as 'recovered' when every mandatory check passed."]
    lines += ["", LINE, "LIMITATIONS"] + [f"  - {item}" for item in report.get("limitations", [])]
    lines += [LINE, "End of Phase 2 report.", LINE, ""]
    return "\n".join(lines)


def write_recovery_reports(report: dict, directory: Path, base_name: str) -> tuple[Path, Path]:
    payload = json.dumps(jsonable(report), indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    json_path = write_text_no_overwrite(directory, f"{base_name}.json", payload)
    txt_path = write_text_no_overwrite(directory, f"{base_name}.txt", render_recovery_report(report))
    return json_path, txt_path