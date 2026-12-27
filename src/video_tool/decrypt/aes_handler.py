"""AES adapters built on the 'cryptography' library. No hand-rolled crypto, no ECB."""
from __future__ import annotations

import os
from pathlib import Path

from ..models import OK, finding
from ..utils.logger import get_logger
from .base import (
    AuthenticationFailedError, DataLayout, DecryptionAdapter, DecryptionRequest,
    DecryptionResult, PaddingError, ParameterError, resolve_layout,
)

log = get_logger("aes")

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import padding as sym_padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:  # pragma: no cover - environment dependent
    CRYPTOGRAPHY_AVAILABLE = False
    InvalidTag = Exception  # type: ignore[assignment,misc]

VALID_KEY_SIZES = (16, 24, 32)
BLOCK_SIZE = 16
COPY_CHUNK = 1_048_576


def _require_library() -> None:
    if not CRYPTOGRAPHY_AVAILABLE:
        raise ParameterError(
            "The 'cryptography' package is required for decryption. Install it with: "
            "python -m pip install cryptography"
        )


def _secure_delete(path: Path) -> None:
    """Remove an unverified temporary file. Never touches the source file."""
    try:
        if path.is_file():
            path.unlink()
    except OSError as exc:
        log.error("Cannot remove temporary file %s: %s", path.name, exc)


class _AesAdapterBase(DecryptionAdapter):
    mode_name = ""
    requires_iv = False
    requires_nonce = False
    requires_tag = False
    allows_padding = False

    # ------------------------------------------------------------------ validation
    def validate_key(self, request: DecryptionRequest) -> int:
        length = len(request.key)
        if length not in VALID_KEY_SIZES:
            raise ParameterError(
                f"AES key must be 16, 24 or 32 bytes; received {length} bytes."
            )
        return length * 8

    def validate_parameters(self, request: DecryptionRequest) -> list[str]:
        problems: list[str] = []
        if not CRYPTOGRAPHY_AVAILABLE:
            problems.append("Python package 'cryptography' is not installed.")
        if not request.specification_source.strip():
            problems.append("decryption.specification_source is empty: the sender's format document is required.")
        if request.scheme.strip().lower() in ("", "unknown"):
            problems.append("decryption.scheme must name the documented scheme (not 'unknown').")
        if len(request.key) not in VALID_KEY_SIZES:
            problems.append(f"Key length {len(request.key)} bytes is not 16/24/32.")
        if self.requires_iv and (request.iv is None or len(request.iv) != BLOCK_SIZE):
            problems.append("CBC requires a 16-byte IV (iv_hex).")
        if self.mode_name == "CTR" and (request.iv is None or len(request.iv) != BLOCK_SIZE):
            problems.append("CTR requires the full 16-byte initial counter block (iv_hex).")
        if self.requires_nonce:
            if request.nonce is None or not 8 <= len(request.nonce) <= 16:
                problems.append("GCM requires a nonce of 8..16 bytes (12 recommended).")
        if self.requires_tag and (request.auth_tag is None or len(request.auth_tag) != 16):
            problems.append("GCM requires a 16-byte authentication tag (auth_tag_hex).")
        padding = (request.padding or "none").lower()
        if padding not in ("none", "pkcs7"):
            problems.append("padding must be 'none' or 'pkcs7'.")
        if padding == "pkcs7" and not self.allows_padding:
            problems.append(f"{self.mode_name} is a stream/AEAD mode: padding must be 'none'.")
        if not request.input_path.is_file():
            problems.append("Input file does not exist.")
        if request.input_path.resolve() == request.output_path.resolve():
            problems.append("Output path equals input path: refusing to touch the source.")
        return problems

    def get_algorithm_info(self, request: DecryptionRequest) -> dict:
        return {
            "algorithm": "AES",
            "mode": self.mode_name,
            "key_bits": len(request.key) * 8,
            "variant": f"AES-{len(request.key) * 8}-{self.mode_name}",
            "padding": (request.padding or "none").lower(),
            "scheme": request.scheme,
            "specification_source": request.specification_source,
            "library": "cryptography",
            "iv_provided": request.iv is not None,
            "nonce_provided": request.nonce is not None,
            "auth_tag_provided": request.auth_tag is not None,
            "aad_provided": request.aad is not None,
        }

    # ------------------------------------------------------------------ primitives
    def _build_decryptor(self, request: DecryptionRequest):
        raise NotImplementedError

    def _finalize(self, decryptor, request: DecryptionRequest) -> bytes:
        return decryptor.finalize()

    # ------------------------------------------------------------------ streaming
    def decrypt_stream(self, request: DecryptionRequest) -> DecryptionResult:
        """Write plaintext to a NEW temporary file; the source is opened read-only."""
        _require_library()
        result = DecryptionResult(algorithm_info=self.get_algorithm_info(request))
        problems = self.validate_parameters(request)
        if problems:
            for problem in problems:
                result.errors.append(problem)
            result.findings.append(finding("ERROR", "INVALID_PARAMETERS", "; ".join(problems)))
            return result

        file_size = request.input_path.stat().st_size
        layout = resolve_layout(request.layout, file_size)
        if self.mode_name == "CBC" and layout.encrypted_length % BLOCK_SIZE != 0:
            return result.fail(
                f"CBC ciphertext length {layout.encrypted_length} is not a multiple of 16 "
                "(truncated file or wrong layout).", "INVALID_CIPHERTEXT_LENGTH")
        if self.allows_padding and (request.padding or "none").lower() == "none":
            result.warnings.append(
                "padding='none': PKCS#7 padding bytes (if any) remain in the output; "
                "the container parser may report trailing garbage.")

        request.output_path.parent.mkdir(parents=True, exist_ok=True)
        decryptor = self._build_decryptor(request)
        pending = b""
        written = 0
        plaintext_len = 0
        chunk = max(BLOCK_SIZE, (request.chunk_size // BLOCK_SIZE) * BLOCK_SIZE)

        try:
            with request.input_path.open("rb") as src, request.output_path.open("xb") as dst:
                if request.layout.include_header and layout.prefix_end > 0:
                    written += self._copy_region(src, dst, 0, layout.prefix_end)

                src.seek(layout.encrypted_offset)
                remaining = layout.encrypted_length
                while remaining > 0:
                    block = src.read(min(chunk, remaining))
                    if not block:
                        raise ParameterError("Unexpected end of file inside the encrypted region.")
                    remaining -= len(block)
                    plain = decryptor.update(block)
                    plaintext_len += len(plain)
                    pending += plain
                    if len(pending) > BLOCK_SIZE:
                        head, pending = pending[:-BLOCK_SIZE], pending[-BLOCK_SIZE:]
                        dst.write(head)
                        written += len(head)

                pending += self._finalize(decryptor, request)
                result.authentication_verified = self.requires_tag

                if self.allows_padding and (request.padding or "none").lower() == "pkcs7":
                    unpadder = sym_padding.PKCS7(BLOCK_SIZE * 8).unpadder()
                    try:
                        tail = unpadder.update(pending) + unpadder.finalize()
                    except ValueError:
                        raise PaddingError(
                            "PKCS#7 padding is invalid: wrong key, wrong mode or wrong layout."
                        ) from None
                else:
                    tail = pending
                dst.write(tail)
                written += len(tail)
                plaintext_len = plaintext_len - len(pending) + len(tail)

                if request.layout.include_trailer and layout.trailer_length > 0:
                    written += self._copy_region(src, dst, layout.trailer_offset, layout.trailer_length)
                dst.flush()
                os.fsync(dst.fileno())
        except InvalidTag:
            _secure_delete(request.output_path)
            return result.fail(
                "GCM authentication tag verification FAILED. No plaintext was kept.",
                "AUTHENTICATION_FAILED")
        except PaddingError as exc:
            _secure_delete(request.output_path)
            return result.fail(str(exc), "INVALID_PADDING")
        except ParameterError as exc:
            _secure_delete(request.output_path)
            return result.fail(str(exc), "LAYOUT_ERROR")
        except FileExistsError:
            return result.fail("Temporary output already exists; refusing to overwrite.", "OUTPUT_EXISTS")
        except OSError as exc:
            _secure_delete(request.output_path)
            return result.fail(f"I/O error during decryption: {exc}", "IO_ERROR")

        if written == 0:
            _secure_delete(request.output_path)
            return result.fail("Decryption produced no data.", "EMPTY_OUTPUT")

        result.success = True
        result.status = OK
        result.output_path = request.output_path
        result.bytes_written = written
        result.plaintext_bytes = plaintext_len
        result.verification = self.verify_output(request, result)
        result.findings.append(finding(
            "INFO", "DECRYPTION_EXECUTED",
            f"{result.algorithm_info['variant']} applied to the documented region; "
            "output is NOT yet validated as playable media.",
            bytes_written=written))
        if self.requires_tag:
            result.findings.append(finding("INFO", "GCM_TAG_VERIFIED",
                                           "Authentication tag verified before any output was kept."))
        log.info("Decryption finished (%s), %s bytes written", result.algorithm_info["variant"], written)
        return result

    @staticmethod
    def _copy_region(src, dst, offset: int, length: int) -> int:
        src.seek(offset)
        remaining, total = length, 0
        while remaining > 0:
            block = src.read(min(COPY_CHUNK, remaining))
            if not block:
                break
            dst.write(block)
            remaining -= len(block)
            total += len(block)
        return total


class AesCbcAdapter(_AesAdapterBase):
    name = "aes-cbc"
    mode_name = "CBC"
    requires_iv = True
    allows_padding = True

    def _build_decryptor(self, request: DecryptionRequest):
        return Cipher(algorithms.AES(request.key.reveal()), modes.CBC(request.iv)).decryptor()


class AesCtrAdapter(_AesAdapterBase):
    name = "aes-ctr"
    mode_name = "CTR"
    allows_padding = False

    def _build_decryptor(self, request: DecryptionRequest):
        return Cipher(algorithms.AES(request.key.reveal()), modes.CTR(request.iv)).decryptor()


class AesGcmAdapter(_AesAdapterBase):
    name = "aes-gcm"
    mode_name = "GCM"
    requires_nonce = True
    requires_tag = True
    allows_padding = False

    def validate_parameters(self, request: DecryptionRequest) -> list[str]:
        problems = super().validate_parameters(request)
        if request.nonce is not None and len(request.nonce) != 12:
            problems.append(
                f"nonce is {len(request.nonce)} bytes; 12 bytes is the standard GCM nonce. "
                "Confirm the sender's specification before proceeding.")
        return problems

    def _build_decryptor(self, request: DecryptionRequest):
        decryptor = Cipher(algorithms.AES(request.key.reveal()), modes.GCM(request.nonce)).decryptor()
        if request.aad:
            decryptor.authenticate_additional_data(request.aad)
        return decryptor

    def _finalize(self, decryptor, request: DecryptionRequest) -> bytes:
        return decryptor.finalize_with_tag(request.auth_tag)