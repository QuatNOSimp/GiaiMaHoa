"""Evidence-driven final diagnosis (pure function, no I/O)."""
from __future__ import annotations

from .analyzer.codec_analyzer import CodecAnalysis
from .analyzer.encryption_detector import EncryptionAnalysis
from .analyzer.ffprobe_analyzer import FFprobeResult
from .analyzer.file_inspector import FileInspection
from .analyzer.integrity_checker import IntegrityAnalysis
from .analyzer.mp4_structure import StructureResult
from .analyzer.signature_detector import SignatureResult
from .models import CRITICAL, ERROR, HIGH, INFO, LOW, MEDIUM, WARNING


def build_diagnosis(
    file_info: FileInspection | None,
    signature: SignatureResult | None,
    structure: StructureResult | None,
    probe: FFprobeResult | None,
    codecs: CodecAnalysis | None,
    encryption: EncryptionAnalysis | None,
    integrity: IntegrityAnalysis | None,
    module_errors: list[dict],
) -> dict:
    """Pick the highest-priority evidenced issue; never invent causes."""
    causes: list[str] = []
    actions: list[str] = []
    evidence: list[str] = []

    if file_info is None or not file_info.exists:
        return _result("File could not be accessed", CRITICAL, HIGH,
                       ["Path does not exist or is not reachable."],
                       ["Verify the path, spelling, drive letter and permissions."],
                       ["file_inspector"])
    if not file_info.is_regular_file:
        return _result("Target is not a regular file", ERROR, HIGH,
                       ["The path points to a directory or special file."],
                       ["Provide the path of an actual video file."], ["file_inspector"])
    if not file_info.readable:
        return _result("File is not readable", CRITICAL, HIGH,
                       ["Permission denied or the file is locked by another process."],
                       ["Close other applications using the file and check ACLs."], ["file_inspector"])
    if file_info.is_empty:
        return _result("Empty file (0 bytes)", CRITICAL, HIGH,
                       ["Download/write never produced data.", "Copy operation failed."],
                       ["Download or copy the file again from the original source.",
                        "Verify the size at the source before transferring."],
                       ["file_inspector"])

    if signature is not None and signature.signature_status in ("NOT_MP4", "MISMATCH"):
        causes = [
            f"Payload is '{signature.detected_format}', not MP4.",
            "A download returned an error/login page instead of the video.",
            "The file was renamed with an .mp4 extension.",
        ]
        actions = [
            "Re-download the file from the original source and verify its size/checksum.",
            "Open the first bytes in a text viewer to confirm the actual content.",
            "Do not rely on the .mp4 extension as proof of format.",
        ]
        return _result("File content does not match the MP4 extension", ERROR, HIGH,
                       causes, actions, ["signature_detector"])

    if structure is not None and structure.analyzed and structure.structure_status == "INVALID_STRUCTURE":
        causes = ["Box sizes/offsets are invalid or exceed the file size.",
                  "The transfer stopped before the file was complete."]
        actions = ["Compare SHA-256 with the source copy.",
                   "Re-transfer the file using a resumable method.",
                   "Keep the original untouched; work on a copy for any future repair (Phase 2)."]
        if structure.truncated_boxes if hasattr(structure, "truncated_boxes") else any(b.truncated for b in structure.boxes):
            causes.append("At least one box is cut by the end of file.")
        return _result("MP4 container is structurally damaged or truncated", ERROR, HIGH,
                       causes, actions, ["mp4_structure"])

    if structure is not None and structure.is_isobmff and not structure.has_moov and not structure.fragmented:
        return _result("Missing 'moov' metadata box", ERROR, HIGH,
                       ["Recording/streaming was interrupted before finalisation.",
                        "Only part of the file was downloaded."],
                       ["Obtain a complete copy from the source.",
                        "Check whether the sender exported/finalised the recording."],
                       ["mp4_structure"])

    if encryption is not None and encryption.status == "PROTECTED_MEDIA_INDICATED":
        systems = sorted({d["system_name"] for d in encryption.drm_systems})
        causes = ["Content protection metadata is present in the container."]
        if systems:
            causes.append("Protection system(s): " + ", ".join(systems))
        actions = list(encryption.recommendations) or [
            "Request a valid access method from the content owner."]
        return _result("Content protection (CENC/DRM) indicated", WARNING, HIGH,
                       causes, actions, ["encryption_detector"])

    if encryption is not None and encryption.status == "ENCRYPTION_METADATA_FOUND":
        return _result("Encryption metadata present (playback may require authorisation)", WARNING, MEDIUM,
                       ["sinf/schm/tenc boxes observed."],
                       list(encryption.recommendations), ["encryption_detector"])

    if integrity is not None and integrity.status == "ERRORS":
        return _result("Read/decode errors reported by FFmpeg/FFprobe", ERROR, MEDIUM,
                       ["Container, codec or packet-level errors were logged.",
                        "Possible partial corruption of media samples."],
                       ["Inspect the Error Log Summary section for the exact messages.",
                        "Try playback in another player to separate tooling issues from file damage.",
                        "Request a fresh copy if errors persist."],
                       ["integrity_checker"])

    if probe is not None and probe.status == "SKIPPED":
        causes.append("FFprobe is not installed, so stream-level facts are unknown.")
        actions.append("Install FFmpeg/FFprobe and re-run the analysis for a complete report.")

    if integrity is not None and integrity.status == "WARNINGS":
        return _result("Playable with warnings", WARNING, MEDIUM,
                       causes or ["Non-fatal issues were observed."],
                       actions or ["Review the warnings; keep the original file unchanged."],
                       ["integrity_checker"])

    if integrity is None or integrity.status in ("NOT_RUN", "INCONCLUSIVE"):
        return _result("Inconclusive: not all checks could run", INFO, LOW,
                       causes or ["Some modules were skipped or unavailable."],
                       actions or ["Install FFmpeg/FFprobe and re-run to complete the analysis."],
                       ["orchestrator"])

    summary = codecs.summary if codecs and codecs.summary else "No codec summary available."
    return _result("No obvious damage detected within the analysed scope", INFO, MEDIUM,
                   [f"Structure: {structure.structure_status if structure else 'UNKNOWN'}; {summary}"],
                   actions or ["Verify playback on the target device.",
                               "Note: absence of findings is limited to the checks performed."],
                   ["mp4_structure", "ffprobe_analyzer", "integrity_checker"])


def _result(primary: str, severity: str, confidence: str, causes: list[str],
            actions: list[str], evidence: list[str]) -> dict:
    return {
        "primary_issue": primary,
        "severity": severity,
        "confidence": confidence,
        "possible_causes": causes,
        "recommendations": actions,
        "evidence_modules": evidence,
        "scope_note": "Conclusions are limited to the evidence collected in this run.",
    }