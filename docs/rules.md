# Rules

Every finding has a stable ID, severity, category, explanation, exact source
line when available, bounded evidence, and a remediation.

## Severity

| Severity | Intended meaning |
| --- | --- |
| Critical | Direct hardware/firmware control, integrity failure, known-vulnerable shape, or configured physical limit violation |
| High | Material policy violation requiring rejection or explicit review |
| Warning | Suspicious or ambiguous behaviour that commonly has legitimate uses |
| Note | Informational result reserved for future rules |

The CLI default is `--fail-on high`.

## Command-presence rules

Run this command for the authoritative catalog:

```bash
printfence rules
printfence rules --format json
```

The PF101-PF131 family covers direct stepper/pin control, power, shutdown,
endstops, offsets, PID and bed-mesh calibration, EEPROM/flash persistence,
passcodes, printer storage, networking, serial settings, motor current,
firmware updates, motion tuning, and firmware macros.

`policy.allowed_commands` suppresses only a matching command-presence finding.
Parameter-specific, integrity, stateful, and vulnerability rules remain active.

## Parameter and sequence rules

| IDs | Behaviour |
| --- | --- |
| PF132-PF135 | Protected-pin override, software-endstop disable, cold-extrusion-protection disable, and bed-levelling disable |
| PF136 | Configuration-changing commands followed by `M500` persistence |
| PF137 | Out-of-range bed-mesh indices, elevated to critical for an affected Marlin version |
| PF201-PF204 | Hotend/bed/chamber limits and positive cold extrusion |
| PF205-PF208 | Motion before homing, relative motion from unknown state, XYZ bounds, and feedrate limits |
| PF301-PF308 | Line limits, active-line parsing, checksums, sequence ordering, duplicate parameters, ambiguity, empty executable input, and required-checksum summary |

## Stateful interpretation

The engine tracks:

- `G20`/`G21` unit mode;
- `G90`/`G91` coordinate mode;
- `M82`/`M83` extrusion mode;
- `G28` homing and configured home coordinates;
- `G92` coordinate rebasing;
- `G0`/`G1` and `G2`/`G3` endpoints;
- heater targets and positive extrusion;
- configuration mutation history before persistence.

Arc endpoints are checked, but interior arc extrema are explicitly out of scope
in 0.1 and appear in report coverage notes.

## Rule acceptance checklist

A new rule is not complete until it has a primary semantics source, a violating
fixture, a nearby non-violating case, deterministic output, actionable
remediation, and documentation of firmware scope.
