"""Adapter contract, data layout model and result types for documented decryption."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from ..models import FAILED, OK, Finding, finding
from ..utils.secrets import Secret

SUPPORTED_MODES = ("CBC", "CTR", "GCM")
FORBIDDEN_MODES = ("ECB",)


class DecryptionError(Exception):
    """Base decryption failure. Messages must never contain key material."""


class ParameterError(DecryptionError):
    """Missing/invalid parameters or an inconsistent data layout."""


class AuthenticationFailedError(DecryptionError):
    """AEAD tag verification failed (no plaintext may be released)."""


class PaddingError(DecryptionError):
    """Padding removal failed: wrong key, wrong mode or wrong layout."""


class UnsupportedAlgorithmError(DecryptionError):
    """Algorithm/mode combination is not implemented (never probed automatically)."""


@dataclass(frozen=True)
class DataLayout:
    """Byte layout of a documented custom container. Nothing here is auto-detected."""

    header_length: int = 0
    encrypted_offset: int = 0
    encrypted_length: int = 0  # 0 = derive from file size and trailer
    trailer_length: int = 0
    include_header: bool = True
    include_trailer: bool = False
    output_container_format: str = "mp4"


@dataclass(frozen=True)
class ResolvedLayout:
    file_size: int
    prefix_end: int
    encrypted_offset: int
    encrypted_length: int
    trailer_offset: int
    trailer_length: int

    @property
    def encrypted_end(self) -> int:
        return self.encrypted_offset + self.encrypted_length


def resolve_layout(layout: DataLayout, file_size: int) -> ResolvedLayout:
    """Validate every boundary before a single byte is decrypted."""
    for name in ("header_length", "encrypted_offset", "encrypted_length", "trailer_length"):
        value = getattr(layout, name)
        if not isinstance(value, int) or value < 0:
            raise ParameterError(f"layout.{name} must be a non-negative integer.")
    if layout.header_length > layout.encrypted_offset:
        raise ParameterError("header_length must not exceed encrypted_offset.")
    if file_size <= 0:
        raise ParameterError("Input file is empty.")
    if layout.encrypted_offset + layout.trailer_length >= file_size:
        raise ParameterError("encrypted_offset + trailer_length leaves no payload in this file.")
    length = layout.encrypted_length or (file_size - layout.encrypted_offset - layout.trailer_length)
    if length <= 0:
        raise ParameterError("Encrypted payload length resolves to zero or less.")
    if layout.encrypted_offset + length + layout.trailer_length > file_size:
        raise ParameterError("Declared layout exceeds the file size (truncated or wrong specification).")
    return ResolvedLayout(
        file_size=file_size,
        prefix_end=layout.encrypted_offset,
        encrypted_offset=layout.encrypted_offset,
        encrypted_length=length,
        trailer_offset=file_size - layout.trailer_length,
        trailer_length=layout.trailer_length,
    )


@dataclass
class DecryptionRequest:
    input_path: Path
    output_path: Path
    scheme: str
    specification_source: str
    algorithm: str
    mode: str
    key: Secret
    layout: DataLayout
    iv: bytes | None = None
    nonce: bytes | None = None
    auth_tag: bytes | None = None
    aad: bytes | None = None
    padding: str = "none"
    chunk_size: int = 1_048_576


@dataclass
class DecryptionResult:
    success: bool = False
    output_path: Path | None = None
    bytes_written: int = 0
    plaintext_bytes: int = 0
    algorithm_info: dict = field(default_factory=dict)
    verification: dict = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    status: str = FAILED
    authentication_verified: bool = False

    def fail(self, message: str, code: str = "DECRYPTION_FAILED") -> "DecryptionResult":
        self.success = False
        self.status = FAILED
        self.errors.append(message)
        self.findings.append(finding("ERROR", code, message))
        return self


class DecryptionAdapter(ABC):
    """One adapter per exact (algorithm, mode). Adapters never try alternatives."""

    name: str = "base"

    @abstractmethod
    def validate_parameters(self, request: DecryptionRequest) -> list[str]:
        """Return a list of human-readable problems (empty == parameters complete)."""

    @abstractmethod
    def validate_key(self, request: DecryptionRequest) -> int:
        """Return the key size in bits or raise ParameterError."""

    @abstractmethod
    def decrypt_stream(self, request: DecryptionRequest) -> DecryptionResult:
        """Stream plaintext into request.output_path (a temporary file)."""

    @abstractmethod
    def get_algorithm_info(self, request: DecryptionRequest) -> dict:
        """Non-secret description used in reports."""

    def verify_output(self, request: DecryptionRequest, result: DecryptionResult) -> dict:
        """Cheap structural evidence only. Real verification is recovery.output_validator."""
        from ..analyzer.signature_detector import detect_signature

        path = result.output_path
        if path is None or not path.is_file() or path.stat().st_size == 0:
            return {"checked": False, "reason": "no output produced"}
        signature = detect_signature(path, file_size=path.stat().st_size, extension=".mp4")
        expected = request.layout.output_container_format.lower()
        matches = signature.is_isobmff if expected in ("mp4", "mov", "m4a", "m4v") else None
        return {
            "checked": True,
            "detected_format": signature.detected_format,
            "expected_container": expected,
            "matches_expected_container": matches,
            "note": "Structural hint only; FFprobe/FFmpeg validation decides the final result.",
        }