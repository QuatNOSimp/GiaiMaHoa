"""Shared data structures and constants (no imports from analyzers -> no cycles)."""
from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field, is_dataclass
from pathlib import Path
from typing import Any, Literal

Severity = Literal["INFO", "WARNING", "ERROR", "CRITICAL"]

INFO = "INFO"
WARNING = "WARNING"
ERROR = "ERROR"
CRITICAL = "CRITICAL"
SEVERITIES = (INFO, WARNING, ERROR, CRITICAL)

# Module execution status
OK = "OK"
PARTIAL = "PARTIAL"
FAILED = "FAILED"
SKIPPED = "SKIPPED"
MODULE_STATUSES = (OK, PARTIAL, FAILED, SKIPPED)

# Evidence confidence
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"
CONFIDENCE_LEVELS = (HIGH, MEDIUM, LOW)

ENCRYPTION_STATUSES = (
    "NOT_DETECTED",
    "ENCRYPTION_METADATA_FOUND",
    "PROTECTED_MEDIA_INDICATED",
    "UNKNOWN",
    "INCONCLUSIVE",
)


@dataclass
class Finding:
    """One evidence-backed observation. `message` must never assert unverified facts."""

    severity: str
    code: str
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)


def finding(severity: str, code: str, message: str, **evidence: Any) -> Finding:
    """Small helper so analyzers stay readable."""
    return Finding(severity=severity, code=code, message=message, evidence=evidence)


def jsonable(value: Any) -> Any:
    """Convert dataclasses/Path/bytes/non-finite floats into strict-JSON-safe values."""
    if is_dataclass(value) and not isinstance(value, type):
        value = asdict(value)
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [jsonable(v) for v in value]
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if value is None or isinstance(value, (str, int, bool)):
        return value
    return str(value)


def worst_severity(findings: list[Finding], default: str = INFO) -> str:
    order = {INFO: 0, WARNING: 1, ERROR: 2, CRITICAL: 3}
    if not findings:
        return default
    return max((f.severity for f in findings), key=lambda s: order.get(s, 0))