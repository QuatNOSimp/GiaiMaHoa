"""Gatekeeper: only documented, fully specified, non-DRM decryption is allowed to run."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..models import ERROR, INFO, WARNING, finding
from ..utils.logger import get_logger
from ..utils.secrets import Secret, SecretError, optional_secret_from_hex, secret_from_hex
from .base import (
    DataLayout, DecryptionRequest, DecryptionResult, ParameterError, UnsupportedAlgorithmError,
)
from .registry import get_adapter

log = get_logger("decryption_manager")

CENC_MARKERS = {"sinf", "schm", "schi", "tenc", "senc", "saiz", "saio", "pssh"}


@dataclass
class Readiness:
    ready: bool = False
    missing: list[str] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    key_source: str = "none"
    algorithm: str = ""
    mode: str = ""
    key_bits: int | None = None

    def as_dict(self) -> dict:
        return {
            "ready": self.ready, "missing": self.missing, "blockers": self.blockers,
            "key_source": self.key_source, "algorithm": self.algorithm,
            "mode": self.mode, "key_bits": self.key_bits,
        }


def _encryption_facts(analysis: dict | None) -> dict:
    enc = (analysis or {}).get("encryption_analysis", {}) or {}
    boxes = ((analysis or {}).get("container", {}) or {}).get("boxes", []) or []
    markers = sorted({b.get("type") for b in boxes if b.get("type") in CENC_MARKERS})
    return {
        "status": enc.get("status", "UNKNOWN"),
        "confidence": enc.get("confidence", "LOW"),
        "drm_systems": [d.get("system_name") for d in enc.get("drm_systems", []) or []],
        "cenc_markers": markers,
        "schemes": [s.get("scheme_type") for s in enc.get("protection_schemes", []) or []],
    }


class DecryptionManager:
    """Builds a request from local config, enforces every precondition, runs one adapter."""

    def __init__(self, config, *, progress=None) -> None:
        self.config = config
        self._progress = progress or (lambda message: None)

    # ------------------------------------------------------------------ key handling
    def _resolve_key(self) -> tuple[Secret | None, str, list[str]]:
        cfg = self.config.decryption
        problems: list[str] = []
        if cfg.key_env_var:
            import os

            raw = os.environ.get(cfg.key_env_var, "")
            if raw.strip():
                try:
                    return secret_from_hex(raw, field_name="key (environment)"), f"env:{cfg.key_env_var}", problems
                except SecretError as exc:
                    problems.append(str(exc))
                    return None, "none", problems
            problems.append(f"Environment variable '{cfg.key_env_var}' is not set or empty.")
        if cfg.key_hex.strip():
            try:
                return secret_from_hex(cfg.key_hex, field_name="key_hex"), "config.local.toml", problems
            except SecretError as exc:
                problems.append(str(exc))
                return None, "none", problems
        problems.append("No key supplied: set key_env_var (preferred) or key_hex in config.local.toml.")
        return None, "none", problems

    # ------------------------------------------------------------------ readiness
    def check_readiness(self, analysis: dict | None) -> Readiness:
        cfg = self.config.decryption
        readiness = Readiness(algorithm=(cfg.algorithm or "").upper(), mode=(cfg.mode or "").upper())
        facts = _encryption_facts(analysis)

        if not self.config.recovery.enabled:
            readiness.blockers.append("recovery.enabled = false.")
        if not cfg.enabled:
            readiness.blockers.append("decryption.enabled = false (explicit opt-in required).")
        if facts["drm_systems"]:
            readiness.blockers.append(
                "DRM system detected (" + ", ".join(sorted(set(filter(None, facts['drm_systems'])))) +
                "). Decryption is refused; use the licensed playback method.")
        if facts["cenc_markers"]:
            readiness.blockers.append(
                "CENC sample-level protection boxes present (" + ", ".join(facts["cenc_markers"]) +
                "). Phase 2 does not implement CENC sample decryption; use an authorised player.")
        if not cfg.specification_source.strip():
            readiness.missing.append("specification_source (the sender's format documentation reference)")
        if (cfg.scheme or "unknown").lower() == "unknown":
            readiness.missing.append("scheme (documented scheme name)")
        if not readiness.algorithm:
            readiness.missing.append("algorithm")
        if not readiness.mode:
            readiness.missing.append("mode")
        if readiness.mode == "ECB":
            readiness.blockers.append("ECB is not supported.")
        if not cfg.padding:
            readiness.missing.append("padding ('none' or 'pkcs7')")
        if cfg.encrypted_offset <= 0 and cfg.header_length <= 0:
            readiness.missing.append("encrypted_offset / header_length (documented byte layout)")

        key, source, key_problems = self._resolve_key()
        readiness.key_source = source
        readiness.missing.extend(key_problems)
        if key is not None:
            if len(key) not in (16, 24, 32):
                readiness.missing.append(f"key length {len(key)} bytes is not 16/24/32")
            else:
                readiness.key_bits = len(key) * 8
            key.wipe()

        readiness.ready = not readiness.blockers and not readiness.missing
        return readiness

    # ------------------------------------------------------------------ execution
    def decrypt(self, source: Path, temp_dir: Path, analysis: dict | None) -> DecryptionResult:
        cfg = self.config.decryption
        result = DecryptionResult()
        readiness = self.check_readiness(analysis)
        if not readiness.ready:
            message = "Decryption refused: " + "; ".join(readiness.blockers + readiness.missing)
            result.findings.append(finding(ERROR, "DECRYPTION_NOT_AUTHORISED_OR_INCOMPLETE", message))
            return result.fail(message, "PRECONDITIONS_NOT_MET")

        key, source_label, _ = self._resolve_key()
        if key is None:
            return result.fail("Key could not be resolved.", "NO_KEY")

        try:
            iv = optional_secret_from_hex(cfg.iv_hex, field_name="iv_hex")
            nonce = optional_secret_from_hex(cfg.nonce_hex, field_name="nonce_hex")
            tag = optional_secret_from_hex(cfg.auth_tag_hex, field_name="auth_tag_hex")
            aad = optional_secret_from_hex(cfg.aad_hex, field_name="aad_hex")
            layout = DataLayout(
                header_length=cfg.header_length,
                encrypted_offset=cfg.encrypted_offset,
                encrypted_length=cfg.encrypted_length,
                trailer_length=cfg.trailer_length,
                include_header=cfg.include_header,
                include_trailer=cfg.include_trailer,
                output_container_format=cfg.output_container_format,
            )
            adapter = get_adapter(cfg.algorithm, cfg.mode)
            temp_dir.mkdir(parents=True, exist_ok=True)
            suffix = "." + (cfg.output_container_format or "bin").lstrip(".")
            output_path = temp_dir / f"{source.stem}_decrypted_{_unique_token()}{suffix}"
            request = DecryptionRequest(
                input_path=source, output_path=output_path, scheme=cfg.scheme,
                specification_source=cfg.specification_source, algorithm=cfg.algorithm.upper(),
                mode=cfg.mode.upper(), key=key, layout=layout,
                iv=iv.reveal() if iv else None,
                nonce=nonce.reveal() if nonce else None,
                auth_tag=tag.reveal() if tag else None,
                aad=aad.reveal() if aad else None,
                padding=cfg.padding.lower(),
                chunk_size=self.config.analysis.chunk_size,
            )
            self._progress(f"decrypting with {adapter.name} (key source: {source_label})")
            result = adapter.decrypt_stream(request)
            result.algorithm_info["key_source"] = source_label
            if not result.success:
                log.warning("Decryption failed: %s", "; ".join(result.errors))
            return result
        except (SecretError, ParameterError, UnsupportedAlgorithmError) as exc:
            return result.fail(str(exc), "PARAMETER_ERROR")
        finally:
            key.wipe()


def _unique_token() -> str:
    import secrets as pysecrets

    return pysecrets.token_hex(4)