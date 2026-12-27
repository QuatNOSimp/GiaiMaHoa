"""Secret container: never printable, never serialisable, registered for log redaction."""
from __future__ import annotations

import binascii

from .logger import get_logger, register_secret

log = get_logger("secrets")

REDACTED = "***REDACTED***"


class SecretError(Exception):
    """Raised for malformed secrets. Messages never contain the secret value."""


class Secret:
    """Holds key material in a wipeable buffer with a redacted representation."""

    __slots__ = ("_buffer", "_length")

    def __init__(self, value: bytes) -> None:
        if not isinstance(value, (bytes, bytearray)):
            raise SecretError("Secret must be bytes.")
        self._buffer = bytearray(value)
        self._length = len(value)
        register_secret(bytes(value).hex())
        try:
            register_secret(value.decode("utf-8"))
        except UnicodeDecodeError:
            pass

    def reveal(self) -> bytes:
        """Explicit, audited access. Never call this from logging/reporting code."""
        return bytes(self._buffer)

    def wipe(self) -> None:
        for index in range(self._length):
            self._buffer[index] = 0

    def __len__(self) -> int:
        return self._length

    def __bool__(self) -> bool:
        return self._length > 0

    def __repr__(self) -> str:
        return REDACTED

    __str__ = __repr__
    __format__ = lambda self, spec: REDACTED  # noqa: E731

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Secret) and self.reveal() == other.reveal()

    def __hash__(self) -> int:
        return hash(self._length)


def secret_from_hex(raw: str, *, field_name: str) -> Secret:
    """Parse a hex secret. Error messages mention the field name only, never the value."""
    text = "".join((raw or "").split())
    if not text:
        raise SecretError(f"{field_name} is empty.")
    if len(text) % 2 != 0:
        raise SecretError(f"{field_name} must contain an even number of hex digits.")
    try:
        value = binascii.unhexlify(text)
    except (binascii.Error, ValueError):
        raise SecretError(f"{field_name} is not valid hexadecimal.") from None
    register_secret(text.lower())
    register_secret(text.upper())
    return Secret(value)


def optional_secret_from_hex(raw: str, *, field_name: str) -> Secret | None:
    if not (raw or "").strip():
        return None
    return secret_from_hex(raw, field_name=field_name)