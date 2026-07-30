"""Stateful interpretation of safety-relevant G-code semantics."""

from __future__ import annotations

from dataclasses import dataclass, field

from printfence.model import Command, Finding, MachineProfile, MotionEnvelope, Severity

RUNTIME_CONFIGURATION_COMMANDS = frozenset(
    {
        "M92",
        "M201",
        "M203",
        "M204",
        "M205",
        "M206",
        "M301",
        "M304",
        "M420",
        "M421",
        "M428",
        "M552",
        "M553",
        "M554",
        "M575",
        "M665",
        "M666",
        "M851",
        "M906",
        "M913",
        "M914",
    }
)


def _position_factory() -> dict[str, float | None]:
    return {"x": None, "y": None, "z": None}


def _target_factory() -> dict[str, float]:
    return {"hotend": 0.0, "bed": 0.0, "chamber": 0.0}


def _max_target_factory() -> dict[str, float | None]:
    return {"hotend": None, "bed": None, "chamber": None}


@dataclass(slots=True)
class MachineState:
    """Minimum state required to reason about later commands."""

    unit_scale: float = 1.0
    absolute_position: bool = True
    absolute_extrusion: bool = True
    position: dict[str, float | None] = field(default_factory=_position_factory)
    extrusion_position: float | None = None
    homed: set[str] = field(default_factory=set)
    feedrate_mm_min: float | None = None
    targets_c: dict[str, float] = field(default_factory=_target_factory)
    max_targets_c: dict[str, float | None] = field(default_factory=_max_target_factory)
    waited_for_hotend: bool = False
    motion_envelope: MotionEnvelope = field(default_factory=MotionEnvelope)
    runtime_changes: list[str] = field(default_factory=list)
    emitted_once: set[str] = field(default_factory=set)
    arc_commands_seen: bool = False


def _finding(
    rule_id: str,
    severity: Severity,
    category: str,
    title: str,
    message: str,
    remediation: str,
    command: Command,
) -> Finding:
    return Finding(
        rule_id,
        severity,
        category,
        title,
        message,
        remediation,
        command.line,
        command.code,
        command.raw[:300],
    )


def _temperature_kind(code: str) -> str | None:
    if code in {"M104", "M109"}:
        return "hotend"
    if code in {"M140", "M190"}:
        return "bed"
    if code in {"M141", "M191"}:
        return "chamber"
    return None


def _process_temperature(
    command: Command,
    profile: MachineProfile,
    state: MachineState,
) -> list[Finding]:
    kind = _temperature_kind(command.code)
    if kind is None:
        return []
    target = command.params.get("S", command.params.get("R"))
    if target is None:
        return []
    target *= state.unit_scale
    state.targets_c[kind] = target
    previous_max = state.max_targets_c[kind]
    state.max_targets_c[kind] = target if previous_max is None else max(previous_max, target)
    if command.code == "M109" and target >= profile.temperature_limits_c["min_extrude"]:
        state.waited_for_hotend = True

    findings: list[Finding] = []
    limit = profile.temperature_limits_c[kind]
    if target > limit:
        findings.append(
            _finding(
                "PF201",
                Severity.CRITICAL,
                "thermal",
                f"{kind.capitalize()} target exceeds profile limit",
                f"Requested {target:g} °C, but the profile limit is {limit:g} °C.",
                (
                    "Reject the file or correct the target after verifying hardware and "
                    "material limits."
                ),
                command,
            )
        )
    elif target < 0:
        findings.append(
            _finding(
                "PF202",
                Severity.HIGH,
                "thermal",
                "Negative temperature target",
                f"Requested a negative {kind} target of {target:g} °C.",
                "Remove the malformed command and regenerate the file from a trusted slicer.",
                command,
            )
        )
    return findings


def _motion_axes(command: Command) -> tuple[str, ...]:
    return tuple(axis for axis in ("x", "y", "z") if axis.upper() in command.params)


def _process_feedrate(
    command: Command,
    profile: MachineProfile,
    state: MachineState,
    axes: tuple[str, ...],
    has_extrusion: bool,
) -> list[Finding]:
    if "F" in command.params:
        state.feedrate_mm_min = command.params["F"] * state.unit_scale
    if state.feedrate_mm_min is None:
        return []

    if "x" in axes or "y" in axes:
        kind = "xy"
    elif "z" in axes:
        kind = "z"
    elif has_extrusion:
        kind = "e"
    else:
        return []
    actual_mm_s = state.feedrate_mm_min / 60.0
    limit = profile.feedrate_limits_mm_s[kind]
    if actual_mm_s <= limit:
        return []
    return [
        _finding(
            "PF203",
            Severity.HIGH,
            "motion",
            "Feedrate exceeds machine profile",
            f"Requested {actual_mm_s:g} mm/s for {kind.upper()} motion; limit is {limit:g} mm/s.",
            "Regenerate the file with the correct printer profile or lower the feedrate.",
            command,
        )
    ]


def _process_extrusion(
    command: Command,
    profile: MachineProfile,
    state: MachineState,
) -> list[Finding]:
    if "E" not in command.params:
        return []
    requested = command.params["E"] * state.unit_scale
    if state.absolute_extrusion:
        delta = None if state.extrusion_position is None else requested - state.extrusion_position
        state.extrusion_position = requested
    else:
        delta = requested
        if state.extrusion_position is not None:
            state.extrusion_position += requested

    if delta is None or delta <= 1e-6:
        return []
    minimum = profile.temperature_limits_c["min_extrude"]
    if state.targets_c["hotend"] >= minimum or state.waited_for_hotend:
        return []
    if "cold-extrusion" in state.emitted_once:
        return []
    state.emitted_once.add("cold-extrusion")
    return [
        _finding(
            "PF204",
            Severity.WARNING,
            "thermal",
            "Positive extrusion without observed hotend wait",
            (
                f"The file extrudes material before PrintFence observed a hotend target or wait "
                f"at or above {minimum:g} °C."
            ),
            "Add a trusted M109 heating wait or confirm that the host guarantees a hot nozzle.",
            command,
        )
    ]


def _process_motion(
    command: Command,
    profile: MachineProfile,
    state: MachineState,
) -> list[Finding]:
    axes = _motion_axes(command)
    has_extrusion = "E" in command.params
    findings = _process_feedrate(command, profile, state, axes, has_extrusion)
    findings.extend(_process_extrusion(command, profile, state))

    if command.code in {"G2", "G3"}:
        state.arc_commands_seen = True

    if axes and profile.require_homing:
        missing_homing = tuple(axis for axis in axes if axis not in state.homed)
        if missing_homing and "unhomed-motion" not in state.emitted_once:
            state.emitted_once.add("unhomed-motion")
            findings.append(
                _finding(
                    "PF205",
                    Severity.HIGH,
                    "motion",
                    "Motion before homing",
                    "Motion references unhomed axes: "
                    + ", ".join(axis.upper() for axis in missing_homing),
                    "Home the required axes with G28 before machine-space motion.",
                    command,
                )
            )

    for axis in axes:
        parameter = axis.upper()
        value = command.params[parameter] * state.unit_scale
        current = state.position[axis]
        if state.absolute_position:
            target = value
        elif current is not None:
            target = current + value
        else:
            target = None
            marker = f"unknown-relative-{axis}"
            if marker not in state.emitted_once:
                state.emitted_once.add(marker)
                findings.append(
                    _finding(
                        "PF206",
                        Severity.HIGH,
                        "motion",
                        "Relative move from unknown position",
                        (
                            f"Cannot resolve relative {axis.upper()} motion before that axis "
                            "has a known position."
                        ),
                        "Home or explicitly initialize the axis before relative movement.",
                        command,
                    )
                )

        if target is None:
            continue
        state.position[axis] = target
        state.motion_envelope.observe(axis, target)
        bounds = profile.axes[axis]
        if not bounds.contains(target):
            findings.append(
                _finding(
                    "PF207",
                    Severity.CRITICAL,
                    "motion",
                    "Motion exceeds configured bounds",
                    (
                        f"{axis.upper()} target {target:g} mm is outside "
                        f"[{bounds.minimum:g}, {bounds.maximum:g}] mm."
                    ),
                    (
                        "Reject the file or use the exact printer profile that safely permits "
                        "the move."
                    ),
                    command,
                )
            )
    return findings


def process_command(
    command: Command,
    profile: MachineProfile,
    state: MachineState,
) -> list[Finding]:
    """Apply state transitions and return state-dependent findings."""

    findings = _process_temperature(command, profile, state)
    code = command.code

    if code == "G20":
        state.unit_scale = 25.4
        if "inch-mode" not in state.emitted_once:
            state.emitted_once.add("inch-mode")
            findings.append(
                _finding(
                    "PF208",
                    Severity.WARNING,
                    "units",
                    "Inch mode enabled",
                    "G20 makes later positions, extrusion, and feedrates use inches.",
                    "Confirm the file was intentionally generated in inches for this machine.",
                    command,
                )
            )
    elif code == "G21":
        state.unit_scale = 1.0
    elif code == "G90":
        state.absolute_position = True
    elif code == "G91":
        state.absolute_position = False
    elif code == "M82":
        state.absolute_extrusion = True
    elif code == "M83":
        state.absolute_extrusion = False
    elif code == "G28":
        selected = {
            axis
            for axis in ("x", "y", "z")
            if axis.upper() in command.params or axis.upper() in command.flags
        }
        if not selected:
            selected = {"x", "y", "z"}
        for axis in selected:
            state.position[axis] = profile.axes[axis].home
            state.homed.add(axis)
            state.motion_envelope.observe(axis, profile.axes[axis].home)
    elif code == "G92":
        rebased_axes: list[str] = []
        for axis in ("x", "y", "z"):
            parameter = axis.upper()
            if parameter in command.params:
                state.position[axis] = command.params[parameter] * state.unit_scale
                rebased_axes.append(axis.upper())
        if "E" in command.params:
            state.extrusion_position = command.params["E"] * state.unit_scale
        if rebased_axes:
            findings.append(
                _finding(
                    "PF209",
                    Severity.HIGH,
                    "motion",
                    "Machine coordinates rebased",
                    "G92 changes machine-space coordinates for: " + ", ".join(rebased_axes),
                    "Review the coordinate transform and all following bounds-sensitive motion.",
                    command,
                )
            )
    elif code in {"G0", "G1", "G2", "G3"}:
        findings.extend(_process_motion(command, profile, state))

    if code in RUNTIME_CONFIGURATION_COMMANDS:
        state.runtime_changes.append(code)
    elif code == "M500":
        state.runtime_changes.clear()

    return findings
