from __future__ import annotations

from video_tool.cli import build_parser, check_dependencies
from video_tool.utils.file_utils import clean_path_input, write_text_no_overwrite


def test_parser_flags():
    args = build_parser().parse_args(["--analyze", "C:/a b/video.mp4", "--check-deps"])
    assert args.analyze == "C:/a b/video.mp4" and args.check_deps is True


def test_gui_parser_flag():
    assert build_parser().parse_args(["--gui"]).gui is True


def test_clean_path_input():
    assert clean_path_input('  "C:/videos/a.mp4"  ') == "C:/videos/a.mp4"


def test_dependency_check_structure(app_config):
    info = check_dependencies(app_config)
    assert set(info) == {"python", "ffmpeg", "ffprobe", "packages", "folders"}
    assert info["ffmpeg"]["ok"] is False  # config points to a nonexistent tool


def test_no_overwrite_writer(tmp_path):
    first = write_text_no_overwrite(tmp_path, "r.txt", "one")
    second = write_text_no_overwrite(tmp_path, "r.txt", "two")
    assert first != second
    assert first.read_text(encoding="utf-8") == "one"