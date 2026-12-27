"""CLI: Phase 1 analysis + Phase 2 recovery, one menu, same helpers."""
from __future__ import annotations

import argparse
import json
import platform
import sys
from pathlib import Path

from . import APP_NAME, PHASE, RECOVERY_VERSION, __version__
from .analyzer.ffprobe_analyzer import locate_ffmpeg, locate_ffprobe
from .decrypt.decryption_manager import DecryptionManager
from .decrypt.registry import supported_combinations
from .models import FAILED
from .orchestrator import Orchestrator
from .recovery.recovery_manager import RecoveryManager, RecoveryRequest, find_matching_analysis
from .recovery.recovery_strategy import classify
from .reporting.json_report import validate_report_schema
from .utils.config_loader import AppConfig, ConfigError, ensure_directories, load_config
from .utils.file_utils import clean_path_input, compute_sha256, human_size, is_writable_directory
from .utils.logger import get_logger, setup_logging
from .utils.subprocess_runner import run_command

log = get_logger("cli")

BANNER = """====================================================
          MP4 ANALYZER & RECOVERY TOOL
====================================================

1. Analyze video
2. Recover video
3. View analysis reports
4. View recovery reports
5. Check dependencies
6. Settings
7. Open drag-and-drop window
8. Exit
"""
MAX_MENU_TURNS = 500


def _print_hash_progress(done: int, total: int) -> None:
    if total <= 0:
        return
    percent = int(done * 100 / total)
    end = "\n" if done >= total else ""
    print(f"\r       SHA-256: {percent:3d}% ({human_size(done)}/{human_size(total)})", end=end, flush=True)


def check_dependencies(config: AppConfig) -> dict:
    python_ok = sys.version_info >= (3, 11)
    ffmpeg = locate_ffmpeg(config.ffmpeg.ffmpeg_path)
    ffprobe = locate_ffprobe(config.ffmpeg.ffprobe_path)
    ffmpeg_version = run_command([str(ffmpeg), "-version"], 20).stdout.splitlines()[:1] if ffmpeg else []
    ffprobe_version = run_command([str(ffprobe), "-version"], 20).stdout.splitlines()[:1] if ffprobe else []
    try:
        import tomllib  # noqa: F401
        tomllib_ok = True
    except ImportError:
        tomllib_ok = False
    try:
        import cryptography
        crypto_version = cryptography.__version__
    except ImportError:
        crypto_version = None
    try:
        import pytest  # noqa: F401
        pytest_ok = True
    except ImportError:
        pytest_ok = False

    folders = {}
    for label, path in (("output", config.general.output_directory),
                        ("temporary", config.general.temporary_directory),
                        ("reports", config.general.report_directory),
                        ("logs", config.general.log_directory)):
        ok, detail = is_writable_directory(path)
        folders[label] = {"path": str(path), "writable": ok, "detail": detail}
    return {
        "python": {"version": platform.python_version(), "ok": python_ok, "required": ">=3.11"},
        "ffmpeg": {"path": str(ffmpeg) if ffmpeg else None, "ok": ffmpeg is not None,
                   "version": ffmpeg_version[0] if ffmpeg_version else None},
        "ffprobe": {"path": str(ffprobe) if ffprobe else None, "ok": ffprobe is not None,
                    "version": ffprobe_version[0] if ffprobe_version else None},
        "packages": {"tomllib (stdlib)": tomllib_ok, "cryptography": crypto_version or "NOT INSTALLED",
                     "pytest (dev only)": pytest_ok},
        "folders": folders,
    }


def _print_dependencies(config: AppConfig) -> None:
    info = check_dependencies(config)
    print("\n--- Dependency check ---")
    py = info["python"]
    print(f"  Python           : {py['version']} ({'OK' if py['ok'] else 'need ' + py['required']})")
    for tool in ("ffmpeg", "ffprobe"):
        data = info[tool]
        print(f"  {tool:<17}: {'FOUND ' + str(data['path']) if data['ok'] else 'NOT FOUND'}")
        if data["version"]:
            print(f"                     {data['version']}")
    print(f"  Packages         : {info['packages']}")
    for label, data in info["folders"].items():
        print(f"  folder {label:<9}: {'writable' if data['writable'] else 'NOT writable: ' + data['detail']}")
    print()


def _run_analysis(config: AppConfig, path_input: str) -> int:
    orchestrator = Orchestrator(config, progress=lambda m: print("  " + m, flush=True),
                                hash_progress=_print_hash_progress)
    print(f"\nAnalyzing: {path_input}\n")
    outcome = orchestrator.analyze_file(path_input)
    for problem in validate_report_schema(outcome.report):
        print("  [WARNING] " + problem)
    diagnosis = outcome.report.get("diagnosis", {})
    print("\n--- Summary ---")
    print(f"  Status        : {outcome.report.get('analysis', {}).get('status')}")
    print(f"  Primary issue : {diagnosis.get('primary_issue')}")
    print(f"  Encryption    : {outcome.report.get('encryption_analysis', {}).get('status')}")
    print(f"  Integrity     : {outcome.report.get('integrity_analysis', {}).get('status')}")
    if outcome.json_path:
        print(f"  JSON report   : {outcome.json_path}")
    if outcome.txt_path:
        print(f"  TXT report    : {outcome.txt_path}")
    print()
    return 0 if outcome.success else 1


def _load_analysis_report(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"[ERROR] Cannot read analysis report: {exc}")
        return None
    if validate_report_schema(data):
        print("[ERROR] The file is not a valid Phase 1 report.")
        return None
    return data


def _print_recovery_banner(source: Path, analysis: dict, decision) -> None:
    enc = analysis.get("encryption_analysis", {})
    container = analysis.get("container", {})
    codecs = analysis.get("codec_analysis", {})
    print("\n" + "=" * 52)
    print("VIDEO RECOVERY".center(52))
    print("=" * 52)
    print(f"\nInput:\n{source}\n")
    print("Diagnosis:")
    print(f"  Encryption status: {enc.get('status', 'UNKNOWN')}")
    print(f"  Container status:  {container.get('structure_status', 'UNKNOWN')}")
    print(f"  Codec status:      {'DETECTED' if codecs.get('summary') else 'UNKNOWN'}")
    print(f"  Integrity:         {analysis.get('integrity_analysis', {}).get('status', 'UNKNOWN')}")
    print("\nRecommended action:")
    print(f"  {decision.summary}")
    for reason in decision.reasons:
        print(f"    - {reason}")
    print(f"\nRecovery:\n  {'AVAILABLE' if decision.available else 'UNAVAILABLE'}  (method: {decision.method})")
    if not decision.available:
        print("\nReason:")
        for item in decision.warnings or decision.reasons:
            print(f"  {item}")
    print("\n" + "=" * 52 + "\n")


def _run_recovery(config: AppConfig, source: Path, *, analysis: dict | None = None,
                  analysis_path: Path | None = None, method: str = "auto",
                  allow_transcode: bool = False, quick: bool = False, assume_yes: bool = False) -> int:
    if analysis is None and source.is_file():
        digest = compute_sha256(source, chunk_size=config.analysis.chunk_size)
        match = find_matching_analysis(config.general.report_directory, digest, source.stat().st_size)
        if match:
            analysis, analysis_path = match
            print(f"Using existing analysis report: {analysis_path.name}")
    if analysis is None:
        print("No matching analysis report; running Phase 1 analysis first...")
        analysis = Orchestrator(config, progress=lambda m: print("  " + m)).analyze_file(str(source)).report

    readiness = DecryptionManager(config).check_readiness(analysis)
    decision = classify(analysis, decryption_ready=readiness.ready,
                        allow_transcode=allow_transcode or config.recovery.allow_transcode,
                        ffmpeg_available=locate_ffmpeg(config.ffmpeg.ffmpeg_path) is not None)
    _print_recovery_banner(source, analysis, decision)
    if not decision.available:
        outcome = RecoveryManager(config, progress=lambda m: print(m)).run(
            RecoveryRequest(source_path=source, analysis_report=analysis, method="none", confirmed=False))
        print(f"Recovery status: {outcome.status}")
        if outcome.txt_path:
            print(f"Report: {outcome.txt_path}")
        return 1

    print("WARNINGS BEFORE PROCESSING:")
    for item in decision.warnings:
        print(f"  ! {item}")
    print("  ! The source file is opened read-only and is never modified.")
    print("  ! Output is published only if FFprobe AND FFmpeg validation both pass.")
    if decision.method == "transcode":
        print("  ! Transcoding re-encodes the media (lossy).")

    confirmed = assume_yes
    if not confirmed:
        try:
            confirmed = input("Proceed with recovery? [y/N]: ").strip().lower() in ("y", "yes")
        except (EOFError, KeyboardInterrupt):
            confirmed = False
    if not confirmed:
        print("Cancelled by user. Nothing was processed.\n")
        return 1

    manager = RecoveryManager(config, progress=lambda m: print(m, flush=True))
    outcome = manager.run(RecoveryRequest(
        source_path=source, analysis_report=analysis, analysis_report_path=analysis_path,
        method=method, allow_transcode=allow_transcode, quick_validation=quick, confirmed=True))
    print("\n--- Recovery result ---")
    print(f"  Status      : {outcome.status}")
    print(f"  Method      : {outcome.report.get('processing', {}).get('method')}")
    print(f"  Output      : {outcome.output_path or '(not published)'}")
    integrity = outcome.report.get("source_integrity", {})
    print(f"  Source hash : {'UNCHANGED' if integrity.get('unchanged') else 'SEE REPORT'}")
    if outcome.json_path:
        print(f"  JSON report : {outcome.json_path}")
    if outcome.txt_path:
        print(f"  TXT report  : {outcome.txt_path}")
    for error in outcome.errors:
        print(f"  [ERROR] {error}")
    print()
    return 0 if outcome.success else 1


def _list_reports(directory: Path, pattern: str) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(directory.glob(pattern), key=lambda p: p.stat().st_mtime, reverse=True)


def _view_reports(config: AppConfig, *, recovery: bool = False) -> None:
    directory = config.general.report_directory
    reports = [p for p in _list_reports(directory, "*.txt")
               if p.name.endswith("_recovery.txt") == recovery]
    if not reports:
        print(f"\nNo {'recovery' if recovery else 'analysis'} reports found in {directory}\n")
        return
    print(f"\n--- {'Recovery' if recovery else 'Analysis'} reports (newest first) ---")
    for index, path in enumerate(reports[:50], 1):
        print(f"  {index:>2}. {path.name}  ({human_size(path.stat().st_size)})")
    choice = input("Select a report number (Enter to cancel): ").strip()
    if not choice.isdigit() or not 1 <= int(choice) <= min(len(reports), 50):
        print("Cancelled.\n")
        return
    path = reports[int(choice) - 1]
    try:
        content = path.read_text(encoding="utf-8", errors="replace")  # data, never executed
    except OSError as exc:
        print(f"Cannot read report: {exc}\n")
        return
    lines = content.splitlines()
    print("\n" + "\n".join(lines[:400]))
    if len(lines) > 400:
        print(f"\n[...{len(lines) - 400} more lines: {path}]")
    print()


def _show_settings(config: AppConfig) -> None:
    print("\n--- Settings (secrets are never displayed) ---")
    for section, values in config.safe_dict().items():
        if isinstance(values, dict):
            print(f"  [{section}]")
            for key, value in values.items():
                print(f"    {key:<26}: {value}")
        else:
            print(f"  {section:<28}: {values}")
    readiness = DecryptionManager(config).check_readiness(None)
    print("\n  Decryption readiness (no analysis loaded):")
    print(f"    ready      : {readiness.ready}")
    print(f"    key source : {readiness.key_source}")
    print(f"    key bits   : {readiness.key_bits or 'UNKNOWN'}")
    for item in readiness.blockers:
        print(f"    BLOCKER    : {item}")
    for item in readiness.missing:
        print(f"    missing    : {item}")
    print("\n  Supported decryption combinations:")
    for combo in supported_combinations():
        print(f"    {combo['algorithm']}-{combo['mode']} (key sizes: {combo['key_sizes_bytes']})")
    print()


def _menu(config: AppConfig) -> int:
    turns, running, exit_code = 0, True, 0
    while running and turns < MAX_MENU_TURNS:
        turns += 1
        print(BANNER)
        try:
            choice = input("Select option: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.")
            break
        if choice in ("1", "2"):
            try:
                raw = input("Enter the video file path: ")
            except (EOFError, KeyboardInterrupt):
                print("\nCancelled.\n")
                continue
            path = Path(clean_path_input(raw)).expanduser()
            if not path.is_file():
                print(f"[ERROR] Not a regular file: {path}\n")
                continue
            if choice == "1":
                exit_code = _run_analysis(config, str(path))
            else:
                exit_code = _run_recovery(config, path)
        elif choice == "3":
            _view_reports(config, recovery=False)
        elif choice == "4":
            _view_reports(config, recovery=True)
        elif choice == "5":
            _print_dependencies(config)
        elif choice == "6":
            _show_settings(config)
        elif choice == "7":
            try:
                from .gui import run_gui
                run_gui(config)
            except RuntimeError as exc:
                print(f"[ERROR] {exc}\n")
        elif choice == "8":
            print("Goodbye.")
            running = False
        else:
            print("Invalid option. Please choose 1-8.\n")
    return exit_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mp4-analyzer",
        description="MP4 Analyzer & Recovery Tool - Phase 1 analysis + Phase 2 recovery.")
    parser.add_argument("--analyze", metavar="PATH", help="Phase 1: analyze a file and exit.")
    parser.add_argument("--recover", metavar="PATH", help="Phase 2: recover a file and exit.")
    parser.add_argument("--analysis-report", metavar="PATH", help="Existing Phase 1 JSON report to reuse.")
    parser.add_argument("--method", choices=("auto", "remux", "transcode", "decrypt", "none"), default="auto")
    parser.add_argument("--transcode", action="store_true", help="Explicitly allow lossy re-encoding.")
    parser.add_argument("--quick-validate", action="store_true", help="Quick decode validation instead of full.")
    parser.add_argument("--yes", action="store_true", help="Confirm recovery prompts non-interactively.")
    parser.add_argument("--config", metavar="PATH", help="Path to a TOML configuration file.")
    parser.add_argument("--check-deps", action="store_true", help="Check dependencies and exit.")
    parser.add_argument("--gui", action="store_true", help="Open the drag-and-drop video window.")
    parser.add_argument("--version", action="version",
                        version=f"{APP_NAME} {__version__} (Phase {PHASE}) / Recovery {RECOVERY_VERSION}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config = load_config(Path(args.config) if args.config else None)
    except ConfigError as exc:
        print(f"[ERROR] Configuration: {exc}", file=sys.stderr)
        return 2
    ensure_directories(config)
    setup_logging(config.general.log_directory)
    for warning in config.warnings:
        print(f"[CONFIG WARNING] {warning}")

    if args.check_deps:
        _print_dependencies(config)
        return 0
    if args.gui:
        try:
            from .gui import run_gui
            return run_gui(config)
        except RuntimeError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 2
    if args.analyze:
        path = Path(clean_path_input(args.analyze)).expanduser()
        if not path.is_file():
            print(f"[ERROR] Not a readable file: {path}", file=sys.stderr)
            return 1
        return _run_analysis(config, str(path))
    if args.recover:
        path = Path(clean_path_input(args.recover)).expanduser()
        if not path.is_file():
            print(f"[ERROR] Not a readable file: {path}", file=sys.stderr)
            return 1
        analysis = None
        if args.analysis_report:
            analysis = _load_analysis_report(Path(args.analysis_report))
            if analysis is None:
                return 2
        return _run_recovery(config, path, analysis=analysis,
                             analysis_path=Path(args.analysis_report) if args.analysis_report else None,
                             method=args.method, allow_transcode=args.transcode,
                             quick=args.quick_validate, assume_yes=args.yes)
    try:
        return _menu(config)
    except KeyboardInterrupt:
        print("\nInterrupted by user. Exiting safely.")
        return 130