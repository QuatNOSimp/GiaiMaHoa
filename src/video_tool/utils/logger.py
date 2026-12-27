"""Logging with size caps and redaction of key/password-like values."""
from __future__ import annotations

import logging
import re
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

LOGGER_ROOT = "video_tool"
_MAX_MESSAGE_CHARS = 4000

_MAX_SECRETS = 64
_REGISTERED_SECRETS: set[str] = set()


def register_secret(value: str | bytes | None) -> None:
    """Register an exact string that must never reach a log line (Phase 2)."""
    if not value:
        return
    text = value.decode("utf-8", errors="ignore") if isinstance(value, bytes) else str(value)
    if len(text) < 8:  # too short: masking would destroy unrelated text
        return
    if len(_REGISTERED_SECRETS) >= _MAX_SECRETS:
        return
    _REGISTERED_SECRETS.add(text)


_SENSITIVE_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[-_]?key|license[-_]?key|"
    r"decryption[-_]?key|private[-_]?key|session[-_]?key|authorization|"
    r"key_hex|iv_hex|nonce_hex|auth_tag_hex|aad_hex|key)\b(\s*[:=]\s*)(\S+)"
)


class SafetyFilter(logging.Filter):
    """Redact credential-looking values, registered secrets, and cap message length."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # pragma: no cover - defensive
            message = str(record.msg)
        message = _SENSITIVE_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}***REDACTED***", message)
        for secret in _REGISTERED_SECRETS:
            if secret in message:
                message = message.replace(secret, "***REDACTED***")
        if len(message) > _MAX_MESSAGE_CHARS:
            dropped = len(message) - _MAX_MESSAGE_CHARS
            message = message[:_MAX_MESSAGE_CHARS] + f"... [truncated {dropped} chars]"
        record.msg = message
        record.args = ()
        return True

def setup_logging(log_dir: Path, level: str = "INFO", console_level: str = "WARNING") -> logging.Logger:
    """Configure the application logger once. Falls back to console if the folder is unwritable."""
    logger = logging.getLogger(LOGGER_ROOT)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    if getattr(logger, "_video_tool_configured", False):
        return logger

    safety = SafetyFilter()
    file_ok = False
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            log_dir / "mp4_analyzer.log", maxBytes=2_000_000, backupCount=3, encoding="utf-8"
        )
        handler.setLevel(getattr(logging, level.upper(), logging.INFO))
        handler.setFormatter(
            logging.Formatter("%(asctime)s | %(levelname)-8s | %(name)s | %(message)s")
        )
        handler.addFilter(safety)
        logger.addHandler(handler)
        file_ok = True
    except OSError as exc:
        print(f"[WARNING] Cannot create log directory '{log_dir}': {exc}", file=sys.stderr)

    console = logging.StreamHandler(sys.stderr)
    console.setLevel(getattr(logging, console_level.upper(), logging.WARNING))
    console.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
    console.addFilter(safety)
    logger.addHandler(console)

    logger._video_tool_configured = True  # type: ignore[attr-defined]
    logger.info("Logging initialised (file_logging=%s)", file_ok)
    return logger


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"{LOGGER_ROOT}.{name}")