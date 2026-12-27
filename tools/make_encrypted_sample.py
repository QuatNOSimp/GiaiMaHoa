"""Create a DOCUMENTED custom-format AES sample that you own, for real end-to-end testing.

Layout (this is the 'sender specification' for the sample):
    bytes 0..15   : plain header  b'MZFMT-TEST-V1\\x00\\x00\\x00'
    bytes 16..N-8 : AES-256-CBC(PKCS#7) of a synthetic MP4
    last 8 bytes  : plain trailer b'TRAILER!'

The key is printed ONCE to your terminal so you can put it in an environment variable.
It is a throwaway test key for data this script created; it protects nothing real.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from conftest import build_mp4  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="samples")
    args = parser.parse_args()
    try:
        from cryptography.hazmat.primitives import padding as sym_padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        print("Install 'cryptography' first: python -m pip install cryptography")
        return 1

    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    key, iv = os.urandom(32), os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    body = padder.update(build_mp4()) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    header, trailer = b"MZFMT-TEST-V1\x00\x00\x00", b"TRAILER!"
    path = out / "custom_encrypted_sample.mp4"
    path.write_bytes(header + encryptor.update(body) + encryptor.finalize() + trailer)

    print(f"Sample written: {path}")
    print("\nconfig.local.toml values for this sample:")
    print(f'  header_length = {len(header)}   encrypted_offset = {len(header)}   trailer_length = {len(trailer)}')
    print(f'  iv_hex = "{iv.hex()}"')
    print("\nSet the key in your shell (NOT in a committed file):")
    print(f'  PowerShell:  $env:MP4_SAMPLE_KEY = "{key.hex()}"')
    print(f'  cmd.exe:     set MP4_SAMPLE_KEY={key.hex()}')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())