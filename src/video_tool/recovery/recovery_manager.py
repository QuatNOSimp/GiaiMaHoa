"""Phase 2 coordinator: input -> analysis -> strategy -> processing -> validation -> report."""
from __future__ import annotations

import json
import os
import shutil
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .. import RECOVERY_APP_NAME, RECOVERY_PHASE, RECOVERY_VERSION
from ..analyzer.ffprobe_analyzer import locate_ffmpeg, locate_ffprobe
from ..analyzer.file_inspector import inspect_file
from ..models import CRITICAL, ERROR, INFO, OK, WARNING, finding, jsonable
from ..orchestrator import Orchestrator
from ..reporting.json_report import validate_report_schema
from ..reporting.recovery_report import write_recovery_reports
from ..decrypt.decryption_manager import DecryptionManager
from ..utils.config_loader import AppConfig, ensure_directories
from ..utils.file_utils import compute_sha256, sanitize_filename_component
from ..utils.logger import get_logger, setup_logging
from .ffmpeg_processor import FFmpegProcessor
from .output_validator import (
    RECOVERY_SUCCESS, OutputValidator, verify_source_unchanged,
)
from .recovery_strategy import (
    DAMAGED_MEDIA, NO_RECOVERY_REQUIRED, RECOVERY_NOT_POSSIBLE, StrategyDecision, classify,
)
from .remux_processor import RemuxProcessor

log = get_logger("recovery_manager")


@dataclass
class RecoveryRequest:
    source_path: Path
    analysis_report: dict | None = None
    analysis_report_path: Path | None = None
    method: str = "auto"          # auto | remux | transcode | decrypt | none
    allow_transcode: bool = False
    quick_validation: bool = False
    confirmed: bool = False


@dataclass
class RecoveryOutcome:
    report: dict = field(default_factory=dict)
    output_path: Path | None = None
    json_path: Path | None = None
    txt_path: Path | None = None
    status: str = RECOVERY_NOT_POSSIBLE
    success: bool = False
    strategy: StrategyDecision | None = None
    errors: list[str] = field(default_factory=list)


def find_matching_analysis(report_dir: Path, sha256: str, size_bytes: int) -> tuple[dict, Path] | None:
    """Reuse a Phase 1 report only if it describes exactly this file (hash + size)."""
    if not report_dir.is_dir():
        return None
    candidates = sorted(report_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    for path in candidates[:200]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        if (data.get("application", {}) or {}).get("phase") != 1:
            continue
        file_section = data.get("file", {}) or {}
        if file_section.get("sha256") == sha256 and file_section.get("size_bytes") == size_bytes:
            if not validate_report_schema(data):
                return data, path
    return None


def _unique_name(directory: Path, stem: str, suffix: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    for index in range(10_000):
        candidate = directory / (f"{stem}{suffix}" if index == 0 else f"{stem}_{index:03d}{suffix}")
        if not candidate.exists():
            return candidate
    raise FileExistsError(f"Cannot allocate a unique name in {directory}")


def promote_output(temp_path: Path, output_dir: Path, stem: str, suffix: str) -> Path:
    """Reserve a NEW final name exclusively, then atomically move the validated file."""
    final_path = _unique_name(output_dir, stem, suffix)
    with final_path.open("xb"):
        pass  # reserve: this empty file is ours, never user data
    try:
        os.replace(temp_path, final_path)
    except OSError:
        shutil.copy2(temp_path, final_path)
        if compute_sha256(temp_path) != compute_sha256(final_path):
            final_path.unlink(missing_ok=True)
            raise
        temp_path.unlink(missing_ok=True)
    return final_path


class RecoveryManager:
    def __init__(self, config: AppConfig, *, progress=None) -> None:
        self.config = config
        self._progress = progress or (lambda message: None)
        self._steps: list[dict] = []
        self._warnings: list[str] = []
        self._errors: list[str] = []
        setup_logging(config.general.log_directory)

    def _note(self, step: str, status: str, detail: str = "") -> None:
        self._steps.append({"step": step, "status": status, "detail": detail})
        self._progress(f"  {step}: {status}" + (f" - {detail}" if detail else ""))

    # ------------------------------------------------------------------ main flow
    def run(self, request: RecoveryRequest) -> RecoveryOutcome:
        started = time.perf_counter()
        cfg = self.config
        ensure_directories(cfg)
        outcome = RecoveryOutcome()
        source = Path(request.source_path).expanduser()
        temp_dir = cfg.general.temporary_directory / f"run_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{os.getpid()}"
        quarantine = cfg.general.temporary_directory / "quarantine"
        temp_file: Path | None = None
        processing = {"method": "NONE", "algorithm": "", "mode": "", "duration_seconds": 0.0,
                      "warnings": [], "errors": [], "command": [], "key_source": "none"}
        validation_dict: dict = {}
        source_integrity: dict = {}
        analysis: dict | None = request.analysis_report
        analysis_path = request.analysis_report_path

        # STEP 1 - input -------------------------------------------------------
        if not cfg.recovery.enabled:
            self._note("STEP 1 input", "STOPPED", "recovery.enabled = false")
            return self._finish(outcome, source, None, analysis, processing, validation_dict,
                                source_integrity, started, "RECOVERY_NOT_POSSIBLE",
                                ["Recovery is disabled in configuration."])
        if not source.is_file():
            self._note("STEP 1 input", "FAILED", "source is not a regular file")
            return self._finish(outcome, source, None, None, processing, validation_dict,
                                source_integrity, started, "RECOVERY_NOT_POSSIBLE",
                                ["Input file does not exist or is not a regular file."])
        self._note("STEP 1 input", OK, str(source))

        # STEP 2 - source hash -------------------------------------------------
        info = inspect_file(str(source), calculate_sha256=True, chunk_size=cfg.analysis.chunk_size)
        if not info.readable:
            self._note("STEP 2 hash", "FAILED", "source not readable")
            return self._finish(outcome, source, info, None, processing, validation_dict,
                                source_integrity, started, "RECOVERY_NOT_POSSIBLE", info.errors)
        sha_before, size_before = info.sha256, info.size_bytes
        self._note("STEP 2 hash", OK, f"{info.size_human}, sha256 recorded")

        # STEP 3 - analysis ----------------------------------------------------
        if analysis is None and sha_before:
            match = find_matching_analysis(cfg.general.report_directory, sha_before, size_before)
            if match:
                analysis, analysis_path = match
                self._note("STEP 3 analysis", OK, f"reused {analysis_path.name}")
        if analysis is None:
            self._progress("  running a fresh Phase 1 analysis...")
            analysis = Orchestrator(cfg).analyze_file(str(source)).report
            self._note("STEP 3 analysis", OK, "fresh analysis executed")
        elif not validate_report_schema(analysis):
            self._note("STEP 3 analysis", OK, "supplied report validated")

        # STEP 4/5 - assessment and strategy -----------------------------------
        ffmpeg = locate_ffmpeg(cfg.ffmpeg.ffmpeg_path)
        ffprobe = locate_ffprobe(cfg.ffmpeg.ffprobe_path)
        decryption_manager = DecryptionManager(cfg, progress=self._progress)
        readiness = decryption_manager.check_readiness(analysis)
        allow_transcode = request.allow_transcode or cfg.recovery.allow_transcode
        cfg.recovery.allow_transcode = allow_transcode
        decision = classify(analysis, decryption_ready=readiness.ready,
                            allow_transcode=allow_transcode, ffmpeg_available=ffmpeg is not None)
        if request.method != "auto":
            if request.method not in decision.alternatives + [decision.method]:
                self._warnings.append(
                    f"Requested method '{request.method}' is not supported by the evidence; keeping '{decision.method}'.")
            else:
                decision.method = request.method
        outcome.strategy = decision
        self._note("STEP 4 assess", OK, decision.status)
        self._note("STEP 5 strategy", OK, f"{decision.method} ({decision.summary})")

        if not decision.available or decision.method == "none":
            return self._finish(outcome, source, info, analysis, processing, validation_dict,
                                verify_source_unchanged(source, sha_before, size_before), started,
                                RECOVERY_NOT_POSSIBLE if decision.status != NO_RECOVERY_REQUIRED else NO_RECOVERY_REQUIRED,
                                decision.reasons + decision.warnings, decision=decision)

        # STEP 6 - preconditions ----------------------------------------------
        blockers: list[str] = []
        if ffmpeg is None or ffprobe is None:
            blockers.append("FFmpeg/FFprobe are required for processing and mandatory validation.")
        if not request.confirmed:
            blockers.append("User confirmation was not given.")
        if decision.method == "transcode" and not allow_transcode:
            blockers.append("Transcoding requires explicit consent (allow_transcode).")
        try:
            usage = shutil.disk_usage(cfg.general.temporary_directory)
            if usage.free < size_before * 1.2:
                blockers.append("Not enough free space in the temporary directory.")
        except OSError as exc:
            blockers.append(f"Cannot check free space: {exc}")
        if blockers:
            self._note("STEP 6 preconditions", "STOPPED", "; ".join(blockers))
            return self._finish(outcome, source, info, analysis, processing, validation_dict,
                                verify_source_unchanged(source, sha_before, size_before), started,
                                RECOVERY_NOT_POSSIBLE, blockers, decision=decision)
        self._note("STEP 6 preconditions", OK, "tools, consent and disk space verified")
        temp_dir.mkdir(parents=True, exist_ok=True)

        # STEP 7 - processing --------------------------------------------------
        suffix = ".mp4"
        process_started = time.perf_counter()
        if decision.method == "decrypt":
            dec_result = decryption_manager.decrypt(source, temp_dir, analysis)
            processing.update({
                "method": "DECRYPTION",
                "algorithm": dec_result.algorithm_info.get("algorithm", ""),
                "mode": dec_result.algorithm_info.get("mode", ""),
                "variant": dec_result.algorithm_info.get("variant", ""),
                "key_source": dec_result.algorithm_info.get("key_source", "none"),
                "authentication_verified": dec_result.authentication_verified,
                "scheme": dec_result.algorithm_info.get("scheme", ""),
                "specification_source": dec_result.algorithm_info.get("specification_source", ""),
            })
            processing["warnings"].extend(dec_result.warnings)
            processing["errors"].extend(dec_result.errors)
            temp_file = dec_result.output_path
            suffix = "." + (cfg.decryption.output_container_format or "mp4").lstrip(".")
            self._note("STEP 7 processing", OK if dec_result.success else "FAILED", "decryption")
        elif decision.method == "transcode":
            target = temp_dir / f"{sanitize_filename_component(source.stem)}_transcoded{suffix}"
            proc = FFmpegProcessor(cfg, ffmpeg).transcode(source, target)
            processing.update({"method": "TRANSCODE", "command": proc.command,
                               "returncode": proc.returncode, "timed_out": proc.timed_out})
            processing["warnings"].extend(proc.warnings)
            processing["errors"].extend(proc.errors)
            temp_file = proc.output_path
            self._note("STEP 7 processing", OK if proc.success else "FAILED", "transcode")
        else:
            target = temp_dir / f"{sanitize_filename_component(source.stem)}_remuxed{suffix}"
            tolerant = decision.status in (DAMAGED_MEDIA,) or analysis.get("container", {}).get("structure_status") == "INVALID_STRUCTURE"
            proc = RemuxProcessor(cfg, ffmpeg).remux(source, target, tolerant=tolerant)
            processing.update({"method": "REMUX", "command": proc.command,
                               "returncode": proc.returncode, "timed_out": proc.timed_out,
                               "stream_copy": True, "tolerant_mode": tolerant})
            processing["warnings"].extend(proc.warnings)
            processing["errors"].extend(proc.errors)
            temp_file = proc.output_path
            self._note("STEP 7 processing", OK if proc.success else "FAILED", "remux (stream copy)")
        processing["duration_seconds"] = round(time.perf_counter() - process_started, 3)

        # STEP 8/9 - validation -------------------------------------------------
        source_probe = None
        if analysis.get("streams"):
            from ..analyzer.ffprobe_analyzer import FFprobeResult

            source_probe = FFprobeResult(executed=True, streams=analysis["streams"],
                                         duration_seconds=_source_duration(analysis),
                                         video_streams=[s for s in analysis["streams"] if s.get("codec_type") == "video"],
                                         audio_streams=[s for s in analysis["streams"] if s.get("codec_type") == "audio"])
        validator = OutputValidator(cfg, ffprobe=ffprobe, ffmpeg=ffmpeg)
        validation = validator.validate(temp_file, source_probe=source_probe,
                                        full_decode=not request.quick_validation)
        validation_dict = validation.as_dict()
        self._note("STEP 8 ffprobe", OK if validation.container_valid else "FAILED", str(validation.format_name))
        self._note("STEP 9 decode", OK if validation.decode_test_passed else "FAILED", validation.decode_scope)

        # STEP 8b - source integrity -------------------------------------------
        source_integrity = verify_source_unchanged(source, sha_before, size_before)
        if source_integrity.get("checked") and not source_integrity.get("unchanged"):
            message = "CRITICAL: the source file changed during processing. Aborting; output is not promoted."
            self._errors.append(message)
            log.critical(message)
            self._cleanup(temp_file, quarantine, keep=False)
            return self._finish(outcome, source, info, analysis, processing, validation_dict,
                                source_integrity, started, "RECOVERY_FAILED", [message], decision=decision)

        # STEP 10 - promotion ---------------------------------------------------
        if validation.overall_status == RECOVERY_SUCCESS and cfg.recovery.validate_output:
            stem = f"{sanitize_filename_component(source.stem)}_recovered_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
            try:
                outcome.output_path = promote_output(temp_file, cfg.general.output_directory, stem, suffix)
                temp_file = None
                self._note("STEP 10 promote", OK, str(outcome.output_path))
            except OSError as exc:
                self._errors.append(f"Cannot move validated output: {exc}")
                self._note("STEP 10 promote", "FAILED", str(exc))
        else:
            self._warnings.append(
                f"Output classified as {validation.overall_status}; it is NOT published as a recovered video.")
            self._cleanup(temp_file, quarantine, keep=cfg.recovery.preserve_failed_output)
            temp_file = None
            self._note("STEP 10 promote", "SKIPPED", validation.overall_status)

        return self._finish(outcome, source, info, analysis, processing, validation_dict,
                            source_integrity, started, validation.overall_status,
                            decision.reasons + decision.warnings, decision=decision,
                            temp_file=temp_file)

    # ------------------------------------------------------------------ helpers
    def _cleanup(self, temp_file: Path | None, quarantine: Path, *, keep: bool) -> None:
        """Only ever touches OUR temporary files. The source is never deleted."""
        if temp_file is None or not temp_file.is_file():
            return
        try:
            if keep:
                quarantine.mkdir(parents=True, exist_ok=True)
                target = _unique_name(quarantine, temp_file.stem, temp_file.suffix)
                shutil.move(str(temp_file), str(target))
                self._warnings.append(f"Unverified output kept for inspection: {target}")
            else:
                temp_file.unlink()
                self._warnings.append("Unverified temporary output was deleted (preserve_failed_output = false).")
        except OSError as exc:
            self._errors.append(f"Temporary file handling failed: {exc}")

    def _finish(self, outcome, source, info, analysis, processing, validation,
                source_integrity, started, status, messages, *, decision=None, temp_file=None) -> RecoveryOutcome:
        cfg = self.config
        outcome.status = status
        outcome.success = status == RECOVERY_SUCCESS and outcome.output_path is not None
        output_section = {"filename": None, "path": None, "size_bytes": 0, "sha256": None}
        if outcome.output_path and outcome.output_path.is_file():
            output_section = {
                "filename": outcome.output_path.name,
                "path": str(outcome.output_path),
                "size_bytes": outcome.output_path.stat().st_size,
                "sha256": compute_sha256(outcome.output_path, chunk_size=cfg.analysis.chunk_size),
            }
        diagnosis = (analysis or {}).get("diagnosis", {}) or {}
        report = jsonable({
            "application": {"name": RECOVERY_APP_NAME, "phase": RECOVERY_PHASE, "version": RECOVERY_VERSION},
            "recovery": {
                "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
                "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "status": status,
                "strategy": decision.status if decision else "UNDETERMINED",
                "method": processing.get("method", "NONE"),
                "duration_seconds": round(time.perf_counter() - started, 3),
                "steps": self._steps,
            },
            "input": {
                "filename": source.name,
                "path": str(source),
                "size_bytes": info.size_bytes if info else 0,
                "sha256_before": info.sha256 if info else None,
                "sha256_after": source_integrity.get("sha256_after"),
            },
            "source_integrity": source_integrity,
            "diagnosis": {
                "original_status": (analysis or {}).get("analysis", {}).get("status", "UNKNOWN"),
                "identified_issue": diagnosis.get("primary_issue", "UNKNOWN"),
                "evidence": (decision.evidence if decision else []),
                "phase1_encryption_status": (analysis or {}).get("encryption_analysis", {}).get("status", "UNKNOWN"),
                "phase1_container_status": (analysis or {}).get("container", {}).get("structure_status", "UNKNOWN"),
                "reasons": decision.reasons if decision else [],
            },
            "processing": processing,
            "output": output_section,
            "validation": validation,
            "warnings": self._warnings + list(messages or []),
            "errors": self._errors + processing.get("errors", []),
            "configuration": cfg.safe_dict(),
            "limitations": [
                "Phase 2 never modifies, renames or deletes the source file.",
                "No key search, no brute force, no DRM bypass, no CDM interaction.",
                "CENC sample-level decryption is out of scope; licensed playback is required.",
                "Missing media data cannot be recreated; remux keeps only intact packets.",
                "RECOVERY_SUCCESS requires both FFprobe structure and FFmpeg decode validation.",
            ],
        })
        outcome.report = report
        try:
            outcome.json_path, outcome.txt_path = write_recovery_reports(
                report, cfg.general.report_directory,
                f"{sanitize_filename_component(source.stem)}_{datetime.now().strftime('%Y%m%d_%H%M%S')}_recovery")
        except OSError as exc:
            outcome.errors.append(f"Recovery report could not be written: {exc}")
        self._note("STEP 11 report", OK, status)
        return outcome


def _source_duration(analysis: dict) -> float | None:
    raw = (analysis.get("format_metadata", {}) or {}).get("duration")
    try:
        return float(raw) if raw is not None else None
    except (TypeError, ValueError):
        return None