from pathlib import Path

from video_tool.gui import parse_drop_paths


def test_parse_drop_paths_with_braces():
    paths = parse_drop_paths('{C:\\Videos\\my video.mp4} {D:\\Videos\\second.mp4}')
    assert paths == [Path("C:\\Videos\\my video.mp4"), Path("D:\\Videos\\second.mp4")]


def test_parse_drop_paths_without_braces():
    paths = parse_drop_paths("C:\\Videos\\video.mp4")
    assert paths == [Path("C:\\Videos\\video.mp4")]
