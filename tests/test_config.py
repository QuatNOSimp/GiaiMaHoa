from __future__ import annotations

import pytest

from video_tool.utils.config_loader import ConfigError, ensure_directories, load_config


def test_defaults_without_file(tmp_path):
    config = load_config(base_dir=tmp_path)
    assert config.analysis.max_box_depth == 16
    assert config.general.preserve_original is True
    assert config.warnings  # "no configuration file found"


def test_load_example_file(tmp_path):
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    (cfg_dir / "config.toml").write_text(
        '[general]\nreport_directory = "reports"\n'
        '[ffmpeg]\ntimeout_seconds = 45\n'
        '[analysis]\nmax_box_depth = 8\nchunk_size = 65536\n',
        encoding="utf-8",
    )
    config = load_config(base_dir=tmp_path)
    assert config.ffmpeg.timeout_seconds == 45
    assert config.analysis.max_box_depth == 8
    assert config.general.report_directory == tmp_path / "reports"


def test_invalid_toml_raises(tmp_path):
    path = tmp_path / "broken.toml"
    path.write_text("[general\nreport_directory = ", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(path, base_dir=tmp_path)


def test_missing_explicit_file_raises(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "absent.toml", base_dir=tmp_path)


def test_clamping_and_unknown_keys(tmp_path):
    path = tmp_path / "c.toml"
    path.write_text(
        '[general]\npreserve_original = false\nunknown_key = 1\n'
        '[analysis]\nmax_box_depth = 999\nchunk_size = 1\n'
        '[ffmpeg]\ntimeout_seconds = -5\n',
        encoding="utf-8",
    )
    config = load_config(path, base_dir=tmp_path)
    assert config.analysis.max_box_depth == 16
    assert config.analysis.chunk_size == 1_048_576
    assert config.ffmpeg.timeout_seconds == 300
    assert config.general.preserve_original is True
    assert any("unknown key" in w for w in config.warnings)


def test_wrong_types_fall_back(tmp_path):
    path = tmp_path / "c.toml"
    path.write_text('[analysis]\nmax_box_depth = "deep"\ncalculate_sha256 = "yes"\n', encoding="utf-8")
    config = load_config(path, base_dir=tmp_path)
    assert config.analysis.max_box_depth == 16
    assert config.analysis.calculate_sha256 is True


def test_ensure_directories(tmp_path):
    config = load_config(base_dir=tmp_path)
    assert ensure_directories(config) == []
    assert config.general.report_directory.is_dir()