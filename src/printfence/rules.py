"""Command-level policy rules and known-vulnerability checks."""

from __future__ import annotations

import re
from dataclasses import dataclass

from printfence.model import Command, Finding, MachineProfile, Severity


@dataclass(frozen=True, slots=True)
class RuleSpec:
    """Stable metadata for a command-presence rule."""

    rule_id: str
    severity: Severity
    category: str
    title: str
    message: str
    remediation: str


COMMAND_RULES: dict[str, RuleSpec] = {
    "G6": RuleSpec(
        "PF101",
        Severity.CRITICAL,
        "motion",
        "Direct stepper motion",
        "G6 can bypass normal kinematic motion planning on supported Marlin builds.",
        "Remove the command unless the file was generated for a reviewed DIRECT_STEPPING workflow.",
    ),
    "M42": RuleSpec(
        "PF102",
        Severity.CRITICAL,
        "hardware-control",
        "Direct pin control",
        "M42 can change an arbitrary controller pin and may bypass normal device abstractions.",
        "Remove M42 from untrusted print files; perform reviewed hardware control separately.",
    ),
    "M80": RuleSpec(
        "PF103",
        Severity.HIGH,
        "power",
        "Power-supply control",
        "M80 changes printer power state.",
        "Verify the command is required by the exact printer and start sequence.",
    ),
    "M81": RuleSpec(
        "PF103",
        Severity.HIGH,
        "power",
        "Power-supply control",
        "M81 changes printer power state.",
        "Verify the command is required by the exact printer and end sequence.",
    ),
    "M112": RuleSpec(
        "PF104",
        Severity.HIGH,
        "availability",
        "Forced shutdown",
        "M112 halts the machine and requires a reset before normal operation resumes.",
        "Remove the command from a print job unless an intentional stop is documented.",
    ),
    "M121": RuleSpec(
        "PF105",
        Severity.CRITICAL,
        "motion",
        "Endstop detection disabled",
        "M121 disables endstop detection on supported firmware.",
        "Do not disable endstops in an untrusted print file.",
    ),
    "M206": RuleSpec(
        "PF106",
        Severity.HIGH,
        "calibration",
        "Home offset mutation",
        "M206 changes the machine home offset and can shift every later move.",
        "Move calibration changes into a reviewed printer profile.",
    ),
    "M301": RuleSpec(
        "PF107",
        Severity.HIGH,
        "thermal",
        "Hotend PID mutation",
        "M301 changes hotend PID values and may alter thermal behaviour.",
        "Calibrate PID values separately and remove them from downloaded G-code.",
    ),
    "M304": RuleSpec(
        "PF108",
        Severity.HIGH,
        "thermal",
        "Bed PID mutation",
        "M304 changes bed PID values and may alter thermal behaviour.",
        "Calibrate PID values separately and remove them from downloaded G-code.",
    ),
    "M420": RuleSpec(
        "PF109",
        Severity.WARNING,
        "calibration",
        "Bed-level state mutation",
        "M420 changes or restores the active bed-level state.",
        "Confirm the command matches the printer's intended levelling workflow.",
    ),
    "M421": RuleSpec(
        "PF110",
        Severity.HIGH,
        "calibration",
        "Mesh value mutation",
        "M421 modifies an individual bed-mesh value.",
        "Remove mesh edits from untrusted files and calibrate through a trusted workflow.",
    ),
    "M428": RuleSpec(
        "PF111",
        Severity.HIGH,
        "calibration",
        "Home offsets set from current position",
        "M428 makes the current physical position influence future home offsets.",
        "Remove M428 from untrusted files and calibrate offsets separately.",
    ),
    "M500": RuleSpec(
        "PF112",
        Severity.HIGH,
        "persistence",
        "Settings persisted to EEPROM",
        "M500 saves current runtime settings so changes can survive a reboot.",
        "Remove M500 unless every preceding configuration change was reviewed.",
    ),
    "M501": RuleSpec(
        "PF113",
        Severity.HIGH,
        "persistence",
        "Persistent settings restored",
        "M501 reloads EEPROM settings and can invalidate assumptions made earlier in the file.",
        "Remove M501 or rescan a file whose machine state is fully initialized afterward.",
    ),
    "M502": RuleSpec(
        "PF114",
        Severity.CRITICAL,
        "persistence",
        "Factory settings restored",
        "M502 resets runtime settings to firmware defaults.",
        "Never place a factory reset in an untrusted print file.",
    ),
    "M510": RuleSpec(
        "PF115",
        Severity.HIGH,
        "access-control",
        "Machine lock changed",
        "M510 changes the machine lock state on passcode-enabled Marlin builds.",
        "Manage machine access control outside print files.",
    ),
    "M511": RuleSpec(
        "PF115",
        Severity.HIGH,
        "access-control",
        "Machine lock changed",
        "M511 changes the machine lock state on passcode-enabled Marlin builds.",
        "Manage machine access control outside print files.",
    ),
    "M512": RuleSpec(
        "PF116",
        Severity.CRITICAL,
        "access-control",
        "Machine passcode changed",
        "M512 can set the machine passcode on supported Marlin builds.",
        "Never accept passcode changes from a print file.",
    ),
    "M524": RuleSpec(
        "PF117",
        Severity.HIGH,
        "availability",
        "SD print abort",
        "M524 aborts an SD-card print.",
        "Remove the command unless the abort is intentional and documented.",
    ),
    "M550": RuleSpec(
        "PF118",
        Severity.HIGH,
        "network",
        "Network or identity configuration",
        "This command changes machine identity or network configuration.",
        "Configure networking out of band, not in downloaded print files.",
    ),
    "M552": RuleSpec(
        "PF118",
        Severity.HIGH,
        "network",
        "Network or identity configuration",
        "This command changes machine identity or network configuration.",
        "Configure networking out of band, not in downloaded print files.",
    ),
    "M553": RuleSpec(
        "PF118",
        Severity.HIGH,
        "network",
        "Network or identity configuration",
        "This command changes machine identity or network configuration.",
        "Configure networking out of band, not in downloaded print files.",
    ),
    "M554": RuleSpec(
        "PF118",
        Severity.HIGH,
        "network",
        "Network or identity configuration",
        "This command changes machine identity or network configuration.",
        "Configure networking out of band, not in downloaded print files.",
    ),
    "M575": RuleSpec(
        "PF119",
        Severity.HIGH,
        "communications",
        "Serial baud rate changed",
        "M575 changes the serial baud rate and can interrupt host communication.",
        "Configure the connection outside the print file.",
    ),
    "M665": RuleSpec(
        "PF120",
        Severity.HIGH,
        "calibration",
        "Machine geometry mutation",
        "M665 changes machine geometry on supported kinematics.",
        "Keep machine geometry in reviewed firmware or printer profiles.",
    ),
    "M666": RuleSpec(
        "PF120",
        Severity.HIGH,
        "calibration",
        "Machine geometry mutation",
        "M666 changes endstop or geometry adjustments.",
        "Keep machine geometry in reviewed firmware or printer profiles.",
    ),
    "M851": RuleSpec(
        "PF121",
        Severity.HIGH,
        "calibration",
        "Probe offset mutation",
        "M851 changes the Z-probe offset.",
        "Calibrate the probe separately and remove this command from downloaded files.",
    ),
    "M906": RuleSpec(
        "PF122",
        Severity.HIGH,
        "motor-control",
        "Stepper current mutation",
        "M906 changes stepper driver current on supported hardware.",
        "Configure motor current in trusted firmware or printer profiles.",
    ),
    "M913": RuleSpec(
        "PF122",
        Severity.HIGH,
        "motor-control",
        "Stepper current mutation",
        "M913 changes hybrid stepper thresholds on supported hardware.",
        "Configure motor behaviour in trusted firmware or printer profiles.",
    ),
    "M914": RuleSpec(
        "PF122",
        Severity.HIGH,
        "motor-control",
        "Stepper sensitivity mutation",
        "M914 changes sensorless-homing sensitivity.",
        "Configure motor behaviour in trusted firmware or printer profiles.",
    ),
    "M928": RuleSpec(
        "PF123",
        Severity.HIGH,
        "storage",
        "SD logging enabled",
        "M928 writes following serial input to a file on the printer's SD card.",
        "Remove logging commands from untrusted print files.",
    ),
    "M994": RuleSpec(
        "PF124",
        Severity.CRITICAL,
        "persistence",
        "Flash settings restored",
        "M994 restores settings from SPI flash on supported builds.",
        "Never restore controller flash state from an untrusted print file.",
    ),
    "M997": RuleSpec(
        "PF125",
        Severity.CRITICAL,
        "firmware",
        "Firmware update requested",
        "M997 invokes an in-application firmware update on supported Marlin builds.",
        "Remove the command and update firmware only through a trusted, verified process.",
    ),
    "M999": RuleSpec(
        "PF126",
        Severity.HIGH,
        "availability",
        "Stopped machine restarted",
        "M999 returns a stopped machine to a running state.",
        "Remove the command unless recovery is explicitly required and reviewed.",
    ),
}

for _code in ("M18", "M84"):
    COMMAND_RULES[_code] = RuleSpec(
        "PF127",
        Severity.WARNING,
        "motor-control",
        "Steppers disabled",
        f"{_code} disables one or more stepper motors.",
        "Confirm that disabling motors cannot allow an axis or gantry to fall or drift.",
    )

for _code in ("M28", "M29", "M30"):
    COMMAND_RULES[_code] = RuleSpec(
        "PF128",
        Severity.HIGH,
        "storage",
        "Printer storage mutation",
        f"{_code} creates, closes, or deletes a file on printer storage.",
        "Remove printer-storage commands from untrusted G-code.",
    )

for _code in ("M201", "M203", "M204", "M205"):
    COMMAND_RULES[_code] = RuleSpec(
        "PF129",
        Severity.WARNING,
        "motion",
        "Motion tuning changed",
        f"{_code} changes acceleration, feedrate, or motion-planner limits.",
        "Compare the values with the trusted slicer and printer profile.",
    )

for _code in ("M92",):
    COMMAND_RULES[_code] = RuleSpec(
        "PF130",
        Severity.HIGH,
        "motion",
        "Axis steps-per-unit changed",
        "M92 changes axis steps-per-unit and can distort every later move.",
        "Configure steps-per-unit outside untrusted print files.",
    )

for _number in range(810, 820):
    _macro_code = f"M{_number}"
    COMMAND_RULES[_macro_code] = RuleSpec(
        "PF131",
        Severity.HIGH,
        "macro",
        "Firmware macro accessed",
        f"{_macro_code} defines or invokes a firmware-side G-code macro.",
        "Remove firmware macro operations unless their exact expansion was reviewed.",
    )


def all_rule_specs() -> tuple[RuleSpec, ...]:
    """Return unique command rule specifications in stable rule-id order."""

    by_id: dict[str, RuleSpec] = {}
    for spec in COMMAND_RULES.values():
        by_id.setdefault(spec.rule_id, spec)
    return tuple(by_id[key] for key in sorted(by_id))


def _command_finding(command: Command, spec: RuleSpec) -> Finding:
    return Finding(
        rule_id=spec.rule_id,
        severity=spec.severity,
        category=spec.category,
        title=spec.title,
        message=spec.message,
        remediation=spec.remediation,
        line=command.line,
        command=command.code,
        evidence=command.raw[:300],
    )


def _numeric_version(value: str | None) -> tuple[int, ...] | None:
    if value is None:
        return None
    parts = re.findall(r"\d+", value)
    if not parts:
        return None
    return tuple(int(part) for part in parts[:4])


def marlin_m421_is_vulnerable(profile: MachineProfile) -> bool:
    """Return whether the declared firmware falls in CVE-2026-56111's affected range."""

    if profile.firmware_family != "marlin":
        return False
    version = _numeric_version(profile.firmware_version)
    if version is None:
        return False
    padded = version + (0,) * (4 - len(version))
    return padded <= (2, 1, 2, 7)


def command_findings(
    command: Command,
    profile: MachineProfile,
    runtime_changes: tuple[str, ...],
) -> list[Finding]:
    """Evaluate command-presence and parameter-specific security policy."""

    findings: list[Finding] = []
    allowed = command.code in profile.allowed_commands
    spec = COMMAND_RULES.get(command.code)
    if spec is not None and not allowed:
        findings.append(_command_finding(command, spec))

    if command.code == "M42" and command.params.get("I", 0) > 0 and not allowed:
        findings.append(
            Finding(
                "PF132",
                Severity.CRITICAL,
                "hardware-control",
                "Protected pin override requested",
                "M42 I1 asks Marlin to ignore protection for pins already used by the firmware.",
                "Reject the file and inspect why protected pin access was requested.",
                command.line,
                command.code,
                command.raw[:300],
            )
        )

    if command.code == "M211" and command.params.get("S") == 0 and not allowed:
        findings.append(
            Finding(
                "PF133",
                Severity.CRITICAL,
                "motion",
                "Software endstops disabled",
                "M211 S0 disables software motion limits.",
                "Remove the command; keep software endstops enabled for untrusted jobs.",
                command.line,
                command.code,
                command.raw[:300],
            )
        )

    if command.code == "M302" and command.params.get("S") == 0 and not allowed:
        findings.append(
            Finding(
                "PF134",
                Severity.HIGH,
                "thermal",
                "Cold-extrusion protection disabled",
                "M302 S0 permits extrusion without the normal minimum-temperature guard.",
                "Remove the command or document a reviewed cold-extrusion procedure.",
                command.line,
                command.code,
                command.raw[:300],
            )
        )

    if command.code == "M420" and command.params.get("S") == 0 and not allowed:
        findings.append(
            Finding(
                "PF135",
                Severity.HIGH,
                "calibration",
                "Bed levelling disabled",
                "M420 S0 disables bed-level compensation for later motion.",
                "Confirm this is intentional for the exact printer and build surface.",
                command.line,
                command.code,
                command.raw[:300],
            )
        )

    if command.code == "M500" and runtime_changes and not allowed:
        changed = ", ".join(sorted(set(runtime_changes)))
        findings.append(
            Finding(
                "PF136",
                Severity.CRITICAL,
                "persistence",
                "Untrusted runtime changes made persistent",
                f"M500 follows configuration-changing commands in this file: {changed}.",
                (
                    "Reject the file or remove both the changes and M500 after reviewing "
                    "machine state."
                ),
                command.line,
                command.code,
                command.raw[:300],
            )
        )

    if command.code == "M421":
        i_value = command.params.get("I")
        j_value = command.params.get("J")
        if (
            i_value is not None
            and j_value is not None
            and profile.mesh_x_points is not None
            and profile.mesh_y_points is not None
            and (
                i_value < 0
                or j_value < 0
                or i_value >= profile.mesh_x_points
                or j_value >= profile.mesh_y_points
            )
        ):
            vulnerable = marlin_m421_is_vulnerable(profile)
            findings.append(
                Finding(
                    "PF137",
                    Severity.CRITICAL if vulnerable else Severity.HIGH,
                    "known-vulnerability",
                    (
                        "CVE-2026-56111 command shape"
                        if vulnerable
                        else "Out-of-range bed-mesh index"
                    ),
                    (
                        "M421 uses mesh indices outside the configured grid on a Marlin version "
                        "within the published CVE-2026-56111 affected range."
                        if vulnerable
                        else "M421 uses mesh indices outside the configured grid."
                    ),
                    (
                        "Reject the file and update affected Marlin firmware before accepting "
                        "any untrusted G-code."
                        if vulnerable
                        else "Remove the command or correct the indices for the configured mesh."
                    ),
                    command.line,
                    command.code,
                    command.raw[:300],
                )
            )
    return findings
