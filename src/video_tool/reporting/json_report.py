"""JSON report writer + schema validator used by tests and by the CLI."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..models import CONFIDENCE_LEVELS, ENCRYPTION_STATUSES, SEVERITIES, jsonable
from ..utils.file_utils import write_text_no_overwrite

REQUIRED_TOP_LEVEL = (
    "application", "analysis", "file", "signature", "container", "streams",
    "codec_analysis", "encryption_analysis", "integrity_analysis", "diagnosis",
)


def write_json_report(report: dict, directory: Path, filename: str) -> Path:
    """Serialise with strict JSON (no NaN/Infinity) and create a new file only."""
    payload = json.dumps(jsonable(report), indent=2, ensure_ascii=False, allow_nan=False)
    return write_text_no_overwrite(directory, filename, payload + "\n")


def validate_report_schema(report: Any) -> list[str]:
    """Return a list of schema problems (empty list == valid)."""
    problems: list[str] = []
    if not isinstance(report, dict):
        return ["Report root is not an object."]
    for key in REQUIRED_TOP_LEVEL:
        if key not in report:
            problems.append(f"Missing required key: {key}")

    app = report.get("application", {})
    for key, expected in (("name", str), ("phase", int), ("version", str)):
        if not isinstance(app.get(key), expected):
            problems.append(f"application.{key} must be {expected.__name__}")

    analysis = report.get("analysis", {})
    for key in ("timestamp", "status"):
        if not isinstance(analysis.get(key), str) or not analysis.get(key):
            problems.append(f"analysis.{key} must be a non-empty string")

    file_section = report.get("file", {})
    for key, expected in (("name", str), ("path", str), ("size_bytes", int), ("extension", str)):
        if not isinstance(file_section.get(key), expected):
            problems.append(f"file.{key} must be {expected.__name__}")
    if file_section.get("sha256") is not None:
        digest = file_section["sha256"]
        if not isinstance(digest, str) or len(digest) != 64:
            problems.append("file.sha256 must be a 64-character hex string or null")

    container = report.get("container", {})
    if not isinstance(container.get("format"), str):
        problems.append("container.format must be a string")
    if not isinstance(container.get("boxes"), list):
        problems.append("container.boxes must be a list")
    if not isinstance(container.get("warnings"), list):
        problems.append("container.warnings must be a list")
    for box in container.get("boxes", []):
        if not isinstance(box, dict):
            problems.append("container.boxes entries must be objects")
            break
        for key in ("type", "offset", "size", "header_size", "end", "depth", "valid"):
            if key not in box:
                problems.append(f"box entry missing '{key}'")
                break

    if not isinstance(report.get("streams"), list):
        problems.append("streams must be a list")

    enc = report.get("encryption_analysis", {})
    if enc.get("status") not in ENCRYPTION_STATUSES:
        problems.append(f"encryption_analysis.status invalid: {enc.get('status')!r}")
    if enc.get("confidence") not in CONFIDENCE_LEVELS:
        problems.append(f"encryption_analysis.confidence invalid: {enc.get('confidence')!r}")
    if not isinstance(enc.get("evidence"), list):
        problems.append("encryption_analysis.evidence must be a list")

    diagnosis = report.get("diagnosis", {})
    if not isinstance(diagnosis.get("primary_issue"), str):
        problems.append("diagnosis.primary_issue must be a string")
    for key in ("possible_causes", "recommendations"):
        if not isinstance(diagnosis.get(key), list):
            problems.append(f"diagnosis.{key} must be a list")
    if diagnosis.get("severity") and diagnosis["severity"] not in SEVERITIES:
        problems.append("diagnosis.severity invalid")

    try:
        json.dumps(jsonable(report), allow_nan=False)
    except (TypeError, ValueError) as exc:
        problems.append(f"Report is not strictly JSON-serialisable: {exc}")
    return problems