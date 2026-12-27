"""MP4 Analyzer & Recovery Tool - Phase 1 entry point (read-only analysis).

Usage:
    python main.py
    python main.py --analyze "D:\\Videos\\sample.mp4"
    python main.py --check-deps
"""
from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


def _configure_stdio() -> None:
    """Force UTF-8 on Windows consoles; never crash on unencodable characters."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError, OSError):
            pass


def main() -> int:
    _configure_stdio()
    from video_tool.cli import main as cli_main  # imported after sys.path bootstrap

    return cli_main(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())