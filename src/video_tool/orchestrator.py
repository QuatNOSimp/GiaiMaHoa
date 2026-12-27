"""Central coordinator: runs modules in order, isolates failures, builds the report."""
from __future__ import annotations

import platform
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from . import APP_NAME, PHASE, __version__
from .analyzer.codec_analyzer import CodecAnalysis, analyze_codecs
from .analyzer.encryption_detector import EncryptionAnalysis, analyze_encryption
from .analyzer.ffprobe_analyzer import (
    FFprobeResult, analyze_with_ffprobe, locate_ffmpeg, locate_ffprobe,
)
from .analyzer.file_inspector import FileInspection, inspect_file
from .analyzer.integrity_checker import IntegrityAnalysis, check_integrity
from .analyzer.mp4_structure import StructureResult, analyze_structure
from .analyzer.signature_detector import SignatureResult, detect_signature
from .diagnosis import build_diagnosis
from .models import ERROR, FAILED, OK, PARTIAL, SKIPPED, jsonable
from .reporting.json_report import write_json_report
from .reporting.text_report import write_text_report
from .utils.config_loader import AppConfig, ensure_directories
from .utils.file_utils import sanitize_filename_component
from .utils.logger import get_logger, setup_logging

log = get_logger("orchestrator")

TOTAL_STEPS = 9


@dataclass
class AnalysisOutcome:
    report: dict = field(default_factory=dict)
    json_path: Path | None = None
    txt_path: Path | None = None
    success: bool = False
    module_errors: list[dict] = field(default_factory=list)
    report_errors: list[str] = field(default_factory=list)


class Orchestrator:
    def __init__(
        self,
        config: AppConfig,
        *,
        progress: Callable[[str], None] | None = None,
        hash_progress: Callable[[int, int], None] | None = None,
    ) -> None:
        self.config = config
        self._progress = progress or (lambda message: None)
        self._hash_progress = hash_progress
        self._modules: list[dict] = []
        self._errors: list[dict] = []
        self._step = 0
        setup_logging(config.general.log_directory)

    # ------------------------------------------------------------------ step runner
    def _run(self, name: str, fn: Callable, *, enabled: bool = True, reason: str = ""):
        if not enabled:
            self._modules.append({"module": name, "status": SKIPPED, "reason": reason,
                                  "duration_seconds": 0.0})
            self._progress(f"[skip] {name}: {reason}")
            return None
        self._step += 1
        self._progress(f"[{self._step}/{TOTAL_STEPS}] {name}...")
        started = time.perf_counter()
        try:
            result = fn()
        except Exception as exc:  # a broken module must never kill the run
            log.exception("Module '%s' failed", name)
            message = f"{type(exc).__name__}: {exc}"[:500]
            self._modules.append({"module": name, "status": FAILED, "error": message,
                                  "duration_seconds": round(time.perf_counter() - started, 3)})
            self._errors.append({"module": name, "severity": ERROR, "error": message})
            self._progress(f"       {name} FAILED: {message}")
            return None
        duration = round(time.perf_counter() - started, 3)
        status = getattr(result, "module_status", None) or getattr(result, "status", OK) or OK
        self._modules.append({"module": name, "status": status, "duration_seconds": duration})
        return result

    # ------------------------------------------------------------------ main flow
    def analyze_file(self, path_input: str) -> AnalysisOutcome:
        started = time.perf_counter()
        cfg = self.config
        self._modules, self._errors, self._step = [], [], 0
        outcome = AnalysisOutcome()
        for message in ensure_directories(cfg):
            self._errors.append({"module": "config", "severity": ERROR, "error": message})

        ffmpeg_exe = locate_ffmpeg(cfg.ffmpeg.ffmpeg_path)
        ffprobe_exe = locate_ffprobe(cfg.ffmpeg.ffprobe_path)

        file_info: FileInspection | None = self._run(
            "file_inspector",
            lambda: inspect_file(path_input, calculate_sha256=cfg.analysis.calculate_sha256,
                                 chunk_size=cfg.analysis.chunk_size, progress=self._hash_progress),
        )
        usable = bool(file_info and file_info.exists and file_info.is_regular_file and file_info.readable)
        path = Path(file_info.resolved_path or file_info.input_path) if file_info else Path(path_input)
        size = file_info.size_bytes if file_info else 0

        signature: SignatureResult | None = self._run(
            "signature_detector",
            lambda: detect_signature(path, file_size=size, extension=file_info.extension or ""),
            enabled=usable, reason="file is not readable",
        )
        structure: StructureResult | None = self._run(
            "mp4_structure",
            lambda: analyze_structure(path, file_size=size, max_depth=cfg.analysis.max_box_depth,
                                      max_boxes=cfg.analysis.max_boxes,
                                      is_isobmff_hint=signature.is_isobmff if signature else None),
            enabled=usable and cfg.analysis.analyze_mp4_structure,
            reason="file unreadable or structure analysis disabled",
        )
        probe: FFprobeResult | None = self._run(
            "ffprobe_analyzer",
            lambda: analyze_with_ffprobe(path, executable=ffprobe_exe,
                                         timeout=min(cfg.ffmpeg.timeout_seconds, 300)),
            enabled=usable, reason="file is not readable",
        )
        codecs: CodecAnalysis | None = self._run(
            "codec_analyzer",
            lambda: analyze_codecs(probe, ffmpeg_executable=ffmpeg_exe),
            enabled=usable and cfg.analysis.analyze_codec and probe is not None,
            reason="codec analysis disabled or no FFprobe data",
        )
        encryption: EncryptionAnalysis | None = self._run(
            "encryption_detector",
            lambda: analyze_encryption(path, structure, probe, file_size=size),
            enabled=usable and cfg.analysis.analyze_encryption,
            reason="file unreadable or encryption analysis disabled",
        )
        integrity: IntegrityAnalysis | None = self._run(
            "integrity_checker",
            lambda: check_integrity(path, file_info, signature, structure, probe,
                                    ffmpeg_executable=ffmpeg_exe,
                                    timeout=cfg.ffmpeg.timeout_seconds,
                                    decode_sample_seconds=cfg.analysis.decode_sample_seconds),
            enabled=usable and cfg.analysis.check_integrity,
            reason="file unreadable or integrity check disabled",
        )

        self._step += 1
        self._progress(f"[{self._step}/{TOTAL_STEPS}] diagnosis...")
        diagnosis = build_diagnosis(file_info, signature, structure, probe, codecs,
                                    encryption, integrity, self._errors)

        report = self._build_report(path_input, file_info, signature, structure, probe, codecs,
                                    encryption, integrity, diagnosis, ffmpeg_exe, ffprobe_exe,
                                    round(time.perf_counter() - started, 3))
        outcome.report = report
        outcome.module_errors = [m for m in self._modules if m["status"] == FAILED]

        self._step += 1
        self._progress(f"[{self._step}/{TOTAL_STEPS}] writing reports...")
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        stem = sanitize_filename_component(file_info.stem if file_info and file_info.stem else "analysis")
        base_name = f"{stem}_{stamp}_report"
        report_dir = cfg.general.report_directory

        if cfg.report.export_json:
            try:
                outcome.json_path = write_json_report(report, report_dir, f"{base_name}.json")
            except OSError as exc:
                outcome.report_errors.append(f"JSON report failed: {exc}")
                log.error("JSON report failed: %s", exc)
        if cfg.report.export_txt:
            try:
                outcome.txt_path = write_text_report(report, report_dir, f"{base_name}.txt")
            except OSError as exc:
                outcome.report_errors.append(f"TXT report failed: {exc}")
                log.error("TXT report failed: %s", exc)

        report["analysis"]["report_files"] = {
            "json": str(outcome.json_path) if outcome.json_path else None,
            "txt": str(outcome.txt_path) if outcome.txt_path else None,
        }
        outcome.success = usable and not outcome.report_errors
        return outcome

    # ------------------------------------------------------------------ report
    def _build_report(self, path_input, file_info, signature, structure, probe, codecs,
                      encryption, integrity, diagnosis, ffmpeg_exe, ffprobe_exe, duration) -> dict:
        now = datetime.now().astimezone()
        file_section = jsonable(file_info) if file_info else {"status": SKIPPED}
        file_section.setdefault("name", Path(path_input).name)
        file_section["path"] = file_section.get("resolved_path") or str(path_input)
        file_section.setdefault("size_bytes", 0)
        file_section.setdefault("sha256", None)
        file_section.setdefault("extension", Path(path_input).suffix.lower())

        container = jsonable(structure) if structure else {"status": SKIPPED}
        container.setdefault("boxes", [])
        container.setdefault("warnings", [])
        container["format"] = (
            (probe.format_name if probe and probe.format_name else None)
            or (signature.detected_format if signature else None)
            or "UNKNOWN"
        )

        enc = jsonable(encryption) if encryption else {
            "status": "UNKNOWN", "confidence": "LOW", "evidence": [],
            "notes": ["Encryption module did not run."], "module_status": SKIPPED,
        }
        for key, default in (("status", "UNKNOWN"), ("confidence", "LOW"), ("evidence", [])):
            enc.setdefault(key, default)

        failed = [m for m in self._modules if m["status"] == FAILED]
        skipped = [m for m in self._modules if m["status"] == SKIPPED]
        if failed:
            status = "PARTIAL"
        elif skipped or self._errors:
            status = "COMPLETED_WITH_WARNINGS"
        else:
            status = "COMPLETED"
        if file_info is None or not file_info.readable:
            status = "FAILED"

        return jsonable({
            "application": {"name": APP_NAME, "phase": PHASE, "version": __version__},
            "analysis": {
                "timestamp": now.isoformat(timespec="seconds"),
                "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "duration_seconds": duration,
                "status": status,
                "input_path": str(path_input),
                "modules": self._modules,
                "report_files": {"json": None, "txt": None},
            },
            "environment": {
                "python_version": sys.version.split()[0],
                "platform": platform.platform(),
                "ffmpeg": str(ffmpeg_exe) if ffmpeg_exe else None,
                "ffprobe": str(ffprobe_exe) if ffprobe_exe else None,
                "ffprobe_version": probe.version if probe else None,
            },
            "file": file_section,
            "signature": jsonable(signature) if signature else {"status": SKIPPED},
            "container": container,
            "streams": jsonable(probe.streams) if probe else [],
            "format_metadata": jsonable(probe.raw_format) if probe else {},
            "codec_analysis": jsonable(codecs) if codecs else {"status": SKIPPED},
            "encryption_analysis": enc,
            "integrity_analysis": jsonable(integrity) if integrity else {"status": SKIPPED},
            "diagnosis": diagnosis,
            "errors": self._errors,
            "config": self.config.safe_dict(),
            "limitations": [
                "Phase 1 is read-only: no repair, no decryption, no DRM bypass.",
                "Structural validity is not full ISO conformance validation.",
                "Entropy is a statistical indicator, never proof of encryption.",
                "Absence of findings only covers the checks that actually ran.",
            ],
        })