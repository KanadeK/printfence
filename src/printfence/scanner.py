"""Deterministic, streaming orchestration for PrintFence scans."""

from __future__ import annotations

import hashlib
from collections import Counter
from pathlib import Path

from printfence.model import Finding, MachineProfile, Report, ScanStats, Severity
from printfence.parser import parse_line
from printfence.rules import command_findings
from printfence.state import MachineState, process_command
from printfence.version import VERSION

TEXT_PAYLOAD_CODES = frozenset({"M23", "M28", "M30", "M32", "M117", "M118"})


class ScanError(ValueError):
    """Raised when input cannot be safely interpreted."""


def _sha256(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                size += len(chunk)
                digest.update(chunk)
    except OSError as exc:
        raise ScanError(f"cannot read input {path}: {exc}") from exc
    return digest.hexdigest(), size


def _parser_finding(
    rule_id: str,
    severity: Severity,
    title: str,
    message: str,
    remediation: str,
    line: int,
    raw: str,
    command: str | None = None,
) -> Finding:
    return Finding(
        rule_id,
        severity,
        "integrity",
        title,
        message,
        remediation,
        line,
        command,
        raw[:300],
    )


def scan_file(path: str | Path, profile: MachineProfile) -> Report:
    """Scan a G-code file with a validated machine profile."""

    input_path = Path(path)
    sha256, byte_count = _sha256(input_path)
    if byte_count > profile.max_file_bytes:
        raise ScanError(
            f"input is {byte_count} bytes; profile limit is {profile.max_file_bytes} bytes"
        )

    findings: list[Finding] = []
    command_counts: Counter[str] = Counter()
    state = MachineState()
    line_count = 0
    command_count = 0
    comment_count = 0
    blank_count = 0
    suppressed_count = 0
    last_sequence: int | None = None
    missing_checksums = 0

    try:
        with input_path.open("r", encoding="utf-8-sig", errors="strict") as handle:
            for line_count, raw_line in enumerate(handle, start=1):
                raw = raw_line.rstrip("\r\n")
                if len(raw) > profile.max_line_length:
                    findings.append(
                        _parser_finding(
                            "PF301",
                            Severity.CRITICAL,
                            "Line exceeds profile limit",
                            (
                                f"Line length {len(raw)} exceeds the configured maximum "
                                f"of {profile.max_line_length}."
                            ),
                            (
                                "Reject the file or inspect the oversized line before raising "
                                "the limit."
                            ),
                            line_count,
                            raw,
                        )
                    )
                    continue

                parsed = parse_line(raw_line, line_count)
                if parsed.is_blank:
                    blank_count += 1
                    continue
                if parsed.is_comment:
                    comment_count += 1
                    continue
                if parsed.error is not None:
                    findings.append(
                        _parser_finding(
                            "PF302",
                            Severity.HIGH,
                            "Unparseable active line",
                            parsed.error,
                            "Inspect the line and regenerate the file from a trusted slicer.",
                            line_count,
                            raw,
                        )
                    )
                    continue
                command = parsed.command
                if command is None:
                    continue

                command_count += 1
                command_counts[command.code] += 1
                if command.code in profile.allowed_commands:
                    suppressed_count += 1

                if command.checksum_valid is False:
                    findings.append(
                        _parser_finding(
                            "PF303",
                            Severity.CRITICAL,
                            "RepRap checksum mismatch",
                            (
                                "The declared checksum does not match the bytes before the "
                                "checksum delimiter."
                            ),
                            (
                                "Reject or retransmit the file; do not silently repair "
                                "integrity evidence."
                            ),
                            command.line,
                            command.raw,
                            command.code,
                        )
                    )
                if profile.require_checksums and command.checksum is None:
                    missing_checksums += 1

                if command.sequence is not None:
                    if last_sequence is not None and command.sequence <= last_sequence:
                        findings.append(
                            _parser_finding(
                                "PF304",
                                Severity.HIGH,
                                "Non-increasing line number",
                                (
                                    f"Sequence N{command.sequence} follows N{last_sequence}; "
                                    "replay or reordering may be present."
                                ),
                                "Regenerate or retransmit the numbered G-code stream.",
                                command.line,
                                command.raw,
                                command.code,
                            )
                        )
                    last_sequence = command.sequence

                if command.duplicate_params:
                    findings.append(
                        _parser_finding(
                            "PF305",
                            Severity.HIGH,
                            "Duplicate command parameters",
                            "Duplicate parameters have ambiguous first-value/last-value semantics: "
                            + ", ".join(command.duplicate_params),
                            "Reject the line or reduce it to one reviewed value per parameter.",
                            command.line,
                            command.raw,
                            command.code,
                        )
                    )

                for warning in parsed.warnings:
                    if (
                        warning == "unparsed payload remains after numeric parameters"
                        and command.code in TEXT_PAYLOAD_CODES
                    ):
                        continue
                    findings.append(
                        _parser_finding(
                            "PF306",
                            Severity.WARNING,
                            "Parser ambiguity",
                            warning,
                            "Inspect the exact line and confirm firmware parsing semantics.",
                            command.line,
                            command.raw,
                            command.code,
                        )
                    )

                findings.extend(command_findings(command, profile, tuple(state.runtime_changes)))
                findings.extend(process_command(command, profile, state))
    except UnicodeDecodeError as exc:
        raise ScanError(
            f"input is not valid UTF-8 near byte {exc.start}; hidden bytes are not accepted"
        ) from exc
    except OSError as exc:
        raise ScanError(f"cannot scan input {input_path}: {exc}") from exc

    if command_count == 0:
        findings.append(
            Finding(
                "PF307",
                Severity.HIGH,
                "integrity",
                "No executable G-code found",
                "The input contains no supported G, M, or T command.",
                "Provide a text G-code file exported by a supported slicer.",
            )
        )
    if profile.require_checksums and missing_checksums:
        findings.append(
            Finding(
                "PF308",
                Severity.HIGH,
                "integrity",
                "Required checksums are missing",
                f"{missing_checksums} executable lines do not carry RepRap checksums.",
                "Regenerate the transport stream with line numbers and checksums.",
            )
        )

    coverage_notes = [
        "Marlin/RepRap text G-code; cartesian machine profiles only.",
        "Bounds are evaluated for explicit G0/G1 endpoints.",
        "PrintFence does not execute macros, firmware hooks, or slicer post-processing.",
    ]
    if state.arc_commands_seen:
        coverage_notes.append(
            "G2/G3 arc endpoints are evaluated, but interior arc extrema are not evaluated in 0.1."
        )

    findings.sort(
        key=lambda item: (
            item.line is None,
            item.line if item.line is not None else 0,
            -int(item.severity),
            item.rule_id,
        )
    )
    return Report(
        schema_version=1,
        tool_version=VERSION,
        source_name=input_path.name,
        sha256=sha256,
        profile=profile,
        stats=ScanStats(
            bytes=byte_count,
            lines=line_count,
            commands=command_count,
            comments=comment_count,
            blank_lines=blank_count,
            suppressed_findings=suppressed_count,
        ),
        findings=tuple(findings),
        command_counts=dict(command_counts),
        motion_envelope=state.motion_envelope,
        max_targets_c=dict(state.max_targets_c),
        coverage_notes=tuple(coverage_notes),
    )
