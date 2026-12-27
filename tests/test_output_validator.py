from __future__ import annotations

import json

from video_tool.orchestrator import Orchestrator
from video_tool.reporting.json_report import validate_report_schema
from video_tool.reporting.text_report import SECTIONS, render_text_report


def _run(config, path):
    return Orchestrator(config).analyze_file(str(path))


def test_report_schema_is_valid(app_config, valid_mp4):
    outcome = _run(app_config, valid_mp4)
    assert validate_report_schema(outcome.report) == []


def test_json_and_txt_are_written(app_config, valid_mp4):
    outcome = _run(app_config, valid_mp4)
    assert outcome.json_path and outcome.json_path.is_file()
    assert outcome.txt_path and outcome.txt_path.is_file()
    loaded = json.loads(outcome.json_path.read_text(encoding="utf-8"))
    assert loaded["file"]["sha256"] == outcome.report["file"]["sha256"]
    assert validate_report_schema(loaded) == []


def test_reports_are_never_overwritten(app_config, valid_mp4):
    first = _run(app_config, valid_mp4)
    second = _run(app_config, valid_mp4)
    assert first.json_path != second.json_path
    assert first.txt_path.exists() and second.txt_path.exists()


def test_txt_contains_all_sections(app_config, valid_mp4):
    outcome = _run(app_config, valid_mp4)
    text = render_text_report(outcome.report)
    for index, title in enumerate(SECTIONS, 1):
        assert f"{index}. {title}" in text


def test_skipped_modules_are_marked_not_faked(app_config, valid_mp4):
    outcome = _run(app_config, valid_mp4)
    modules = {m["module"]: m["status"] for m in outcome.report["analysis"]["modules"]}
    assert modules["ffprobe_analyzer"] == "SKIPPED"
    assert outcome.report["streams"] == []
    assert outcome.report["codec_analysis"]["status"] == "SKIPPED"
    assert outcome.report["encryption_analysis"]["status"] == "NOT_DETECTED"


def test_missing_file_report_is_still_valid(app_config, tmp_path):
    outcome = _run(app_config, tmp_path / "does_not_exist.mp4")
    assert outcome.success is False
    assert validate_report_schema(outcome.report) == []
    assert outcome.report["analysis"]["status"] == "FAILED"


def test_html_fake_mp4_diagnosis(app_config, html_mp4):
    outcome = _run(app_config, html_mp4)
    assert outcome.report["signature"]["signature_status"] == "NOT_MP4"
    assert "does not match" in outcome.report["diagnosis"]["primary_issue"].lower()
    assert validate_report_schema(outcome.report) == []


def test_cenc_report_status(app_config, cenc_mp4):
    outcome = _run(app_config, cenc_mp4)
    enc = outcome.report["encryption_analysis"]
    assert enc["status"] == "PROTECTED_MEDIA_INDICATED"
    assert enc["confidence"] == "HIGH"
    assert "AES" in (enc["algorithm_claim"]["algorithm"] or "")
    assert validate_report_schema(outcome.report) == []


def test_validator_rejects_broken_report():
    problems = validate_report_schema({"application": {}})
    assert problems and any("Missing required key" in p for p in problems)