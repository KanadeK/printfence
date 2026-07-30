# Machine profile format

Profiles are strict JSON documents. Version 0.1 accepts `schema_version: 1` and
Cartesian kinematics only.

Use the machine-readable
[JSON Schema](../schema/printfence-profile.schema.json) for editor support, then
run the authoritative validator:

```bash
printfence profile validate printer.json
```

## Fields

| Path | Required | Meaning |
| --- | --- | --- |
| `schema_version` | Yes | Must be integer `1` |
| `name` | Yes | Human-readable machine/profile label |
| `firmware.family` | Yes | Lowercased for matching; use `marlin` for Marlin checks |
| `firmware.version` | Yes | Exact known version or `null`; unknown versions cannot receive version-specific CVE classification |
| `kinematics` | Yes | Must be `cartesian` in 0.1 |
| `axes.{x,y,z}.{min,max,home}` | Yes | Physical coordinate range and position established by `G28` |
| `temperature_limits_c.hotend` | Yes | Maximum commanded tool temperature |
| `temperature_limits_c.bed` | Yes | Maximum commanded bed temperature |
| `temperature_limits_c.chamber` | Yes | Maximum commanded chamber temperature |
| `temperature_limits_c.min_extrude` | Yes | Minimum hotend target before positive extrusion |
| `feedrate_limits_mm_s.xy` | Yes | XY movement limit |
| `feedrate_limits_mm_s.z` | Yes | Z movement limit |
| `feedrate_limits_mm_s.e` | Yes | Extrusion-only limit |
| `mesh.x_points`, `mesh.y_points` | No | Bed-mesh dimensions; both integers or both `null` |
| `policy.allowed_commands` | No | Canonical G/M/T codes whose presence rule was explicitly reviewed |
| `policy.require_homing` | No | Defaults to `true` |
| `policy.require_checksums` | No | Defaults to `false` |
| `limits.max_file_bytes` | No | Defaults to 256 MiB |
| `limits.max_line_length` | No | Defaults to 8192 characters |

Feedrate values are millimetres per second. G-code `F` words are interpreted as
units per minute and converted before comparison. In `G20` mode, linear
coordinates and feedrates are converted from inches.

## Fingerprint

The validator canonicalizes the input JSON with sorted keys and computes a
SHA-256 fingerprint. Every report carries that fingerprint, allowing reviewers
to distinguish two profiles with the same display name.

Formatting and object-key order do not affect a profile's semantics, but changing
even one configured value changes the fingerprint.

## Allowed-command semantics

Allowlisting is intentionally narrow. For example, allowing `M84` suppresses
PF127 for reviewed end-of-job motor release. It does not suppress checksum
failures, oversized lines, out-of-bounds motion, temperature violations, or
different commands.

Never copy the example limits without checking the printer manual, firmware
configuration, and actual machine. Version strings influence vulnerability
classification; do not guess a newer version to silence a result.
