"""TOML configuration loading with validation, clamping and safe defaults."""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any
import os
from .secrets import Secret, SecretError, secret_from_hex

from .logger import get_logger

log = get_logger("config")


class ConfigError(Exception):
    """Raised when a configuration file exists but cannot be parsed."""


def default_base_dir() -> Path:
    # .../src/video_tool/utils/config_loader.py -> project root
    return Path(__file__).resolve().parents[3]


@dataclass
class GeneralConfig:
    output_directory: Path = Path("output/recovered")
    temporary_directory: Path = Path("output/temporary")
    report_directory: Path = Path("reports")
    log_directory: Path = Path("logs")
    preserve_original: bool = True


@dataclass
class FFmpegConfig:
    ffmpeg_path: str = ""
    ffprobe_path: str = ""
    timeout_seconds: int = 300


@dataclass
class AnalysisConfig:
    calculate_sha256: bool = True
    analyze_mp4_structure: bool = True
    analyze_codec: bool = True
    analyze_encryption: bool = True
    check_integrity: bool = True
    max_box_depth: int = 16
    chunk_size: int = 1_048_576
    max_boxes: int = 200_000
    decode_sample_seconds: int = 0  # 0 = decode the whole file


@dataclass
class ReportConfig:
    export_json: bool = True
    export_txt: bool = True

@dataclass
class RecoveryConfig:
    enabled: bool = True
    validate_output: bool = True
    full_decode_validation: bool = True
    preserve_failed_output: bool = False
    allow_transcode: bool = False
    keep_all_streams: bool = True
    transcode_video_codec: str = "libx264"
    transcode_audio_codec: str = "aac"
    transcode_crf: int = 18
    transcode_preset: str = "medium"


@dataclass
class DecryptionConfig:
    enabled: bool = False
    scheme: str = "unknown"
    algorithm: str = ""
    mode: str = ""
    # repr=False keeps secrets out of any accidental dataclass printing.
    key_hex: str = field(default="", repr=False)
    key_env_var: str = ""
    iv_hex: str = field(default="", repr=False)
    nonce_hex: str = field(default="", repr=False)
    auth_tag_hex: str = field(default="", repr=False)
    aad_hex: str = field(default="", repr=False)
    padding: str = ""
    encrypted_offset: int = 0
    encrypted_length: int = 0
    header_length: int = 0
    trailer_length: int = 0
    include_header: bool = True
    include_trailer: bool = False
    output_container_format: str = "mp4"
    specification_source: str = ""

@dataclass
class AppConfig:
    general: GeneralConfig = field(default_factory=GeneralConfig)
    ffmpeg: FFmpegConfig = field(default_factory=FFmpegConfig)
    analysis: AnalysisConfig = field(default_factory=AnalysisConfig)
    report: ReportConfig = field(default_factory=ReportConfig)
    recovery: RecoveryConfig = field(default_factory=RecoveryConfig)
    decryption: DecryptionConfig = field(default_factory=DecryptionConfig)
    base_dir: Path = field(default_factory=default_base_dir)
    source_path: Path | None = None
    local_overlay_path: Path | None = None
    warnings: list[str] = field(default_factory=list)

    def resolve_paths(self) -> "AppConfig":
        for name in ("output_directory", "temporary_directory", "report_directory", "log_directory"):
            value = getattr(self.general, name)
            if not value.is_absolute():
                setattr(self.general, name, (self.base_dir / value).resolve())
        return self

    def safe_dict(self) -> dict[str, Any]:
        """Report-safe snapshot. Secret values are NEVER included, only their presence."""
        dec = self.decryption
        return {
            "source_path": str(self.source_path) if self.source_path else None,
            "local_overlay": str(self.local_overlay_path) if self.local_overlay_path else None,
            "general": {
                "output_directory": str(self.general.output_directory),
                "temporary_directory": str(self.general.temporary_directory),
                "report_directory": str(self.general.report_directory),
                "log_directory": str(self.general.log_directory),
                "preserve_original": self.general.preserve_original,
            },
            "ffmpeg": {"ffmpeg_path": self.ffmpeg.ffmpeg_path, "ffprobe_path": self.ffmpeg.ffprobe_path,
                       "timeout_seconds": self.ffmpeg.timeout_seconds},
            "analysis": {f.name: getattr(self.analysis, f.name) for f in fields(self.analysis)},
            "report": {"export_json": self.report.export_json, "export_txt": self.report.export_txt},
            "recovery": {f.name: getattr(self.recovery, f.name) for f in fields(self.recovery)},
            "decryption": {
                "enabled": dec.enabled, "scheme": dec.scheme,
                "algorithm": dec.algorithm, "mode": dec.mode,
                "key_source": ("env:" + dec.key_env_var) if dec.key_env_var else ("config.local.toml" if dec.key_hex else "none"),
                "key_provided": bool(dec.key_env_var or dec.key_hex),
                "iv_provided": bool(dec.iv_hex), "nonce_provided": bool(dec.nonce_hex),
                "auth_tag_provided": bool(dec.auth_tag_hex), "aad_provided": bool(dec.aad_hex),
                "padding": dec.padding,
                "encrypted_offset": dec.encrypted_offset, "encrypted_length": dec.encrypted_length,
                "header_length": dec.header_length, "trailer_length": dec.trailer_length,
                "include_header": dec.include_header, "include_trailer": dec.include_trailer,
                "output_container_format": dec.output_container_format,
                "specification_source": dec.specification_source,
            },
            "warnings": list(self.warnings),
        }


def _coerce(section: str, key: str, raw: Any, default: Any, warnings: list[str]) -> Any:
    if isinstance(default, bool):
        if isinstance(raw, bool):
            return raw
        warnings.append(f"[{section}] {key}: expected boolean, using default {default}.")
    elif isinstance(default, int):
        if isinstance(raw, int) and not isinstance(raw, bool):
            return raw
        warnings.append(f"[{section}] {key}: expected integer, using default {default}.")
    elif isinstance(default, str):
        if isinstance(raw, str):
            return raw
        warnings.append(f"[{section}] {key}: expected string, using default.")
    elif isinstance(default, Path):
        if isinstance(raw, str) and raw.strip():
            return Path(raw.strip())
        warnings.append(f"[{section}] {key}: expected non-empty path string, using default.")
    return default


def _build_section(cls: type, data: Any, section: str, warnings: list[str]) -> Any:
    instance = cls()
    if data is None:
        return instance
    if not isinstance(data, dict):
        warnings.append(f"[{section}] section is not a table; defaults used.")
        return instance
    known = {f.name: f for f in fields(cls)}
    for key in data:
        if key not in known:
            warnings.append(f"[{section}] unknown key '{key}' ignored.")
    for name in known:
        if name in data:
            default = getattr(instance, name)
            setattr(instance, name, _coerce(section, name, data[name], default, warnings))
    return instance


def _clamp(cfg: AppConfig) -> None:
    w = cfg.warnings
    ff, an = cfg.ffmpeg, cfg.analysis
    if not 1 <= ff.timeout_seconds <= 7200:
        w.append(f"ffmpeg.timeout_seconds={ff.timeout_seconds} out of range; clamped to 300.")
        ff.timeout_seconds = 300
    if not 1 <= an.max_box_depth <= 64:
        w.append(f"analysis.max_box_depth={an.max_box_depth} out of range; clamped to 16.")
        an.max_box_depth = 16
    if not 4096 <= an.chunk_size <= 16 * 1024 * 1024:
        w.append(f"analysis.chunk_size={an.chunk_size} out of range; clamped to 1048576.")
        an.chunk_size = 1_048_576
    if not 100 <= an.max_boxes <= 2_000_000:
        w.append(f"analysis.max_boxes={an.max_boxes} out of range; clamped to 200000.")
        an.max_boxes = 200_000
    if not 0 <= an.decode_sample_seconds <= 7200:
        w.append("analysis.decode_sample_seconds out of range; clamped to 0 (full file).")
        an.decode_sample_seconds = 0
    if not cfg.general.preserve_original:
        w.append("preserve_original=false ignored: Phase 1 is strictly read-only.")
        cfg.general.preserve_original = True


def load_config(config_path: Path | None = None, base_dir: Path | None = None) -> AppConfig:
    """Load config.toml, else config.example.toml, else built-in defaults."""
    base = (base_dir or default_base_dir()).resolve()
    cfg = AppConfig(base_dir=base)

    candidates: list[Path] = []
    if config_path is not None:
        candidates = [config_path]
    else:
        candidates = [base / "config" / "config.toml", base / "config" / "config.example.toml"]

    chosen: Path | None = next((p for p in candidates if p.is_file()), None)
    if config_path is not None and chosen is None:
        raise ConfigError(f"Configuration file not found: {config_path}")

    if chosen is None:
        cfg.warnings.append("No configuration file found; built-in defaults used.")
    else:
        try:
            with chosen.open("rb") as fh:
                data = tomllib.load(fh)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ConfigError(f"Cannot parse '{chosen}': {exc}") from exc
        cfg.source_path = chosen
        cfg.general = _build_section(GeneralConfig, data.get("general"), "general", cfg.warnings)
        cfg.ffmpeg = _build_section(FFmpegConfig, data.get("ffmpeg"), "ffmpeg", cfg.warnings)
        cfg.analysis = _build_section(AnalysisConfig, data.get("analysis"), "analysis", cfg.warnings)
        cfg.report = _build_section(ReportConfig, data.get("report"), "report", cfg.warnings)
        cfg.recovery = _build_section(RecoveryConfig, data.get("recovery"), "recovery", cfg.warnings)
        cfg.decryption = _build_section(DecryptionConfig, data.get("decryption"), "decryption", cfg.warnings)
        for section in data:
            if section not in {"general","ffmpeg","analysis","report","recovery","decryption"}:
                cfg.warnings.append(f"Unknown section [{section}] ignored.")

    _clamp(cfg)
    local_path = base / "config" / "config.local.toml"
    if local_path.is_file():
        try:
            with local_path.open("rb") as fh:
                local_data = tomllib.load(fh)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ConfigError(f"Cannot parse '{local_path}': {exc}") from exc
        cfg.local_overlay_path = local_path
        for section, cls in (("general", GeneralConfig), ("ffmpeg", FFmpegConfig),
                             ("analysis", AnalysisConfig), ("report", ReportConfig),
                             ("recovery", RecoveryConfig), ("decryption", DecryptionConfig)):
            if section in local_data:
                current = getattr(cfg, section)
                overlay = _build_section(cls, local_data[section], section, cfg.warnings)
                for f in fields(cls):
                    if f.name in local_data[section]:
                        setattr(current, f.name, getattr(overlay, f.name))
    _clamp(cfg)

    from .logger import register_secret
    for secret_field in ("key_hex", "iv_hex", "nonce_hex", "auth_tag_hex", "aad_hex"):
        register_secret(getattr(cfg.decryption, secret_field))
    if cfg.decryption.key_env_var:
        register_secret(os.environ.get(cfg.decryption.key_env_var, ""))
    cfg.resolve_paths()
    for message in cfg.warnings:
        log.warning("config: %s", message)
    return cfg


def ensure_directories(cfg: AppConfig) -> list[str]:
    errors: list[str] = []
    for path in (cfg.general.output_directory, cfg.general.temporary_directory,
                 cfg.general.temporary_directory / "quarantine",
                 cfg.general.report_directory, cfg.general.log_directory):
        try:
            path.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            errors.append(f"Cannot create directory '{path}': {exc}")
    return errors