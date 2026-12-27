"""Exact-match adapter registry. No probing, no fallback, no algorithm guessing."""
from __future__ import annotations

from .base import DecryptionAdapter, FORBIDDEN_MODES, UnsupportedAlgorithmError

_SUPPORTED = {
    ("AES", "CBC"): ("video_tool.decrypt.aes_handler", "AesCbcAdapter"),
    ("AES", "CTR"): ("video_tool.decrypt.aes_handler", "AesCtrAdapter"),
    ("AES", "GCM"): ("video_tool.decrypt.aes_handler", "AesGcmAdapter"),
}


def supported_combinations() -> list[dict]:
    return [{"algorithm": a, "mode": m, "key_sizes_bytes": [16, 24, 32]} for a, m in _SUPPORTED]


def get_adapter(algorithm: str, mode: str) -> DecryptionAdapter:
    """Resolve exactly one adapter or refuse. Never iterates over candidate modes."""
    algo = (algorithm or "").strip().upper()
    cipher_mode = (mode or "").strip().upper()
    if cipher_mode in FORBIDDEN_MODES:
        raise UnsupportedAlgorithmError("ECB is intentionally not supported.")
    entry = _SUPPORTED.get((algo, cipher_mode))
    if entry is None:
        raise UnsupportedAlgorithmError(
            f"Unsupported combination '{algo}-{cipher_mode}'. "
            "Supported: AES-128/192/256 in CBC, CTR or GCM. No automatic probing is performed."
        )
    module_name, class_name = entry
    from importlib import import_module

    module = import_module(module_name)  # lazy: 'cryptography' only needed when decrypting
    return getattr(module, class_name)()