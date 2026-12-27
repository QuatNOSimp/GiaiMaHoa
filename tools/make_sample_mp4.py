"""Generate sample files so you can run a REAL analysis immediately (no third-party videos).

    python tools/make_sample_mp4.py --out samples
Creates: structural_sample.mp4, truncated_sample.mp4, fake_html.mp4, cenc_metadata_sample.mp4
and, if FFmpeg is available, playable_sample.mp4 (1s test pattern + tone).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from conftest import build_mp4  # noqa: E402
from video_tool.utils.subprocess_runner import resolve_executable, run_command  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="samples")
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    data = build_mp4()
    (out / "structural_sample.mp4").write_bytes(data)
    (out / "truncated_sample.mp4").write_bytes(data[: int(len(data) * 0.6)])
    (out / "cenc_metadata_sample.mp4").write_bytes(build_mp4(encrypted=True))
    (out / "fake_html.mp4").write_text("<!DOCTYPE html><html><body>403 Forbidden</body></html>", encoding="utf-8")
    print("Synthetic samples written to:", out)

    ffmpeg = resolve_executable("", "ffmpeg")
    if ffmpeg is None:
        print("FFmpeg not found: skipping the playable sample.")
        return 0
    target = out / "playable_sample.mp4"
    result = run_command([str(ffmpeg), "-hide_banner", "-nostdin", "-v", "error", "-y",
                          "-f", "lavfi", "-i", "testsrc=size=320x240:rate=25:duration=2",
                          "-f", "lavfi", "-i", "sine=frequency=440:duration=2",
                          "-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p",
                          "-c:a", "aac", "-shortest", "-movflags", "+faststart", str(target)], timeout=120)
    print("Playable sample:", target if result.ok else f"FAILED ({result.error or result.returncode})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())