"""Typed data models shared by the parser, scanner, and report renderers."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """Finding severity in increasing order."""

    NOTE = 0
    WARNING = 1
    HIGH = 2
    CRITICAL = 3

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Severity:
        normalized = value.strip().upper()
        try:
            return cls[normalized]
        except KeyError as exc:
            choices = ", ".join(item.label for item in cls)
            raise ValueError(f"unknown severity {value!r}; expected one of: {choices}") from exc


@dataclass(frozen=True, slots=True)
class Finding:
    """One actionable result produced by a PrintFence rule."""

    rule_id: str
    severity: Severity
    category: str
    title: str
    message: str
    remediation: str
    line: int | None = None
    command: str | None = None
    evidence: str | None = None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity.label,
            "category": self.category,
            "title": self.title,
            "message": self.message,
            "remediation": self.remediation,
        }
        if self.line is not None:
            result["line"] = self.line
        if self.command is not None:
            result["command"] = self.command
        if self.evidence is not None:
            result["evidence"] = self.evidence
        return result


@dataclass(frozen=True, slots=True)
class Command:
    """A parsed G-code command with numeric parameters and integrity metadata."""

    line: int
    raw: str
    code: str
    params: Mapping[str, float]
    flags: frozenset[str] = frozenset()
    comment: str = ""
    sequence: int | None = None
    checksum: int | None = None
    checksum_valid: bool | None = None
    duplicate_params: tuple[str, ...] = ()
    unparsed: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class AxisBounds:
    """Configured physical range for one machine axis, in millimetres."""

    minimum: float
    maximum: float
    home: float

    def contains(self, value: float, tolerance: float = 1e-6) -> bool:
        return self.minimum - tolerance <= value <= self.maximum + tolerance

    def to_dict(self) -> dict[str, float]:
        return {"min": self.minimum, "max": self.maximum, "home": self.home}


@dataclass(frozen=True, slots=True)
class MachineProfile:
    """Machine constraints and policy used to interpret a G-code file."""

    schema_version: int
    name: str
    firmware_family: str
    firmware_version: str | None
    kinematics: str
    axes: Mapping[str, AxisBounds]
    temperature_limits_c: Mapping[str, float]
    feedrate_limits_mm_s: Mapping[str, float]
    mesh_x_points: int | None
    mesh_y_points: int | None
    allowed_commands: frozenset[str]
    require_homing: bool
    require_checksums: bool
    max_file_bytes: int
    max_line_length: int
    source: str | None = None
    fingerprint: str | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "name": self.name,
            "firmware": {
                "family": self.firmware_family,
                "version": self.firmware_version,
            },
            "kinematics": self.kinematics,
            "axes": {key: value.to_dict() for key, value in sorted(self.axes.items())},
            "temperature_limits_c": dict(sorted(self.temperature_limits_c.items())),
            "feedrate_limits_mm_s": dict(sorted(self.feedrate_limits_mm_s.items())),
            "mesh": {
                "x_points": self.mesh_x_points,
                "y_points": self.mesh_y_points,
            },
            "policy": {
                "allowed_commands": sorted(self.allowed_commands),
                "require_homing": self.require_homing,
                "require_checksums": self.require_checksums,
            },
            "limits": {
                "max_file_bytes": self.max_file_bytes,
                "max_line_length": self.max_line_length,
            },
            "fingerprint": self.fingerprint,
        }


@dataclass(slots=True)
class MotionEnvelope:
    """Observed command-space motion envelope in millimetres."""

    minimum: dict[str, float | None] = field(
        default_factory=lambda: {"x": None, "y": None, "z": None}
    )
    maximum: dict[str, float | None] = field(
        default_factory=lambda: {"x": None, "y": None, "z": None}
    )

    def observe(self, axis: str, value: float) -> None:
        current_min = self.minimum[axis]
        current_max = self.maximum[axis]
        self.minimum[axis] = value if current_min is None else min(current_min, value)
        self.maximum[axis] = value if current_max is None else max(current_max, value)

    def to_dict(self) -> dict[str, dict[str, float | None]]:
        return {
            axis: {"min": self.minimum[axis], "max": self.maximum[axis]} for axis in ("x", "y", "z")
        }


@dataclass(frozen=True, slots=True)
class ScanStats:
    """Stable scan counters used in every report format."""

    bytes: int
    lines: int
    commands: int
    comments: int
    blank_lines: int
    suppressed_findings: int

    def to_dict(self) -> dict[str, int]:
        return {
            "bytes": self.bytes,
            "lines": self.lines,
            "commands": self.commands,
            "comments": self.comments,
            "blank_lines": self.blank_lines,
            "suppressed_findings": self.suppressed_findings,
        }


@dataclass(frozen=True, slots=True)
class Report:
    """Complete deterministic result of scanning one input file."""

    schema_version: int
    tool_version: str
    source_name: str
    sha256: str
    profile: MachineProfile
    stats: ScanStats
    findings: tuple[Finding, ...]
    command_counts: Mapping[str, int]
    motion_envelope: MotionEnvelope
    max_targets_c: Mapping[str, float | None]
    coverage_notes: tuple[str, ...]

    @property
    def highest_severity(self) -> Severity | None:
        return max((finding.severity for finding in self.findings), default=None)

    def counts_by_severity(self) -> dict[str, int]:
        return {
            severity.label: sum(1 for finding in self.findings if finding.severity == severity)
            for severity in reversed(Severity)
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tool": {"name": "PrintFence", "version": self.tool_version},
            "source": {"name": self.source_name, "sha256": self.sha256},
            "profile": self.profile.to_public_dict(),
            "summary": {
                "highest_severity": (
                    self.highest_severity.label if self.highest_severity is not None else "none"
                ),
                "counts": self.counts_by_severity(),
            },
            "stats": self.stats.to_dict(),
            "command_counts": dict(sorted(self.command_counts.items())),
            "motion_envelope_mm": self.motion_envelope.to_dict(),
            "max_targets_c": dict(sorted(self.max_targets_c.items())),
            "coverage_notes": list(self.coverage_notes),
            "findings": [finding.to_dict() for finding in self.findings],
        }
