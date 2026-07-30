# PrintFence

[![CI](https://github.com/KanadeK/printfence/actions/workflows/ci.yml/badge.svg)](https://github.com/KanadeK/printfence/actions/workflows/ci.yml)
[![CodeQL](https://github.com/KanadeK/printfence/actions/workflows/codeql.yml/badge.svg)](https://github.com/KanadeK/printfence/actions/workflows/codeql.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Treat G-code like untrusted code.**

PrintFence is a zero-runtime-dependency, profile-aware static security firewall
for 3D-printer G-code. It tracks machine state, evaluates motion and temperature
targets against the exact printer profile, detects persistent configuration
changes and known-vulnerable command shapes, and emits text, JSON, offline HTML,
or SARIF 2.1.0.

It does not merely search for suspicious words. PrintFence understands absolute
versus relative motion, millimetres versus inches, extrusion mode, homing state,
temperature state, line checksums, configuration changes followed by `M500`, and
the configured bed-mesh dimensions.

## Why this exists

A 2025 USENIX Security study classified 278 of 593 documented G-code commands as
potentially malicious and demonstrated attacks hidden inside otherwise printable
files. Its released scanner is valuable research infrastructure, but it detects
command names against global lists. PrintFence fills a different operational gap:
reviewing a file against one machine's physical limits, firmware version, and
policy before it reaches the printer.

- [USENIX Security 2025 paper](https://www.usenix.org/conference/usenixsecurity25/presentation/rossel)
- [Research artifact](https://zenodo.org/records/14719309)
- [CVE-2026-56111](https://nvd.nist.gov/vuln/detail/CVE-2026-56111), an
  out-of-bounds Marlin `M421` mesh-index flaw detected by PrintFence

The full, time-bounded gap analysis is in [docs/research.md](docs/research.md).

## Five-minute start

Python 3.11 or newer is required.

```bash
python -m pip install .

printfence profile validate \
  examples/profiles/cartesian-220-marlin-2.1.2.7.json

printfence scan examples/safe_cube.gcode \
  --profile examples/profiles/cartesian-220-marlin-2.1.2.7.json
```

The safe fixture exits `0` with no findings. Now scan the intentionally hostile
fixture:

```bash
printfence scan examples/unsafe_download.gcode \
  --profile examples/profiles/cartesian-220-marlin-2.1.2.7.json \
  --format html \
  --output reports/unsafe.html \
  --fail-on high
```

That command writes a self-contained, offline report and exits `1`. The fixture
triggers real checks for disabled software endstops, out-of-bounds and over-speed
motion, a 999 °C target, a CVE-shaped `M421`, persistent steps-per-unit mutation,
and a firmware-update command.

For machine-readable CI output:

```bash
printfence scan model.gcode --profile printer.json \
  --format sarif --output printfence.sarif --fail-on high
```

## What PrintFence checks

| Layer | Examples |
| --- | --- |
| Integrity | strict UTF-8, line-size limits, duplicate parameters, RepRap checksums and sequence monotonicity |
| Machine state | G20/G21 units, G90/G91 positioning, M82/M83 extrusion, G28 homing, G92 rebasing |
| Physical envelope | X/Y/Z endpoints, XY/Z/E feed limits, motion before homing |
| Thermal envelope | hotend, bed, chamber, and cold-extrusion policy |
| Dangerous capabilities | direct pins/steppers, endstop disable, storage, macros, access control, networking, firmware update |
| Persistence | runtime calibration mutations that are later committed with M500 |
| Known vulnerabilities | firmware-version and parameter-aware signatures such as CVE-2026-56111 |

Run `printfence rules` for the current command-presence catalog. See
[docs/rules.md](docs/rules.md) for stateful rules and suppression semantics.

## Deliberate scope

Version 0.1 supports Marlin/RepRap text G-code and Cartesian profiles. It
evaluates explicit `G0`/`G1` endpoints and `G2`/`G3` endpoints; it does not yet
calculate interior arc extrema. It does not execute firmware macros, firmware
hooks, binary formats, or slicer post-processing.

PrintFence is a review gate, not a safety certification or a substitute for
printer firmware protections, thermal runaway protection, supervision, or an
emergency stop. A clean result means “no configured rule fired,” not “this file
is physically safe on every machine.”

The security boundary and non-goals are documented in
[docs/threat-model.md](docs/threat-model.md).

## Profiles and policy

Start with
[examples/profiles/cartesian-220-marlin-2.1.2.7.json](examples/profiles/cartesian-220-marlin-2.1.2.7.json),
then replace every value with limits verified from your printer. The validator
rejects ambiguous or incomplete profiles:

```bash
printfence profile validate path/to/printer.json
```

`policy.allowed_commands` suppresses only command-presence policy for explicitly
reviewed commands. It does not disable parser-integrity checks or unrelated
stateful safety checks. The format is specified in
[docs/profile-format.md](docs/profile-format.md) and machine-validated by
[schema/printfence-profile.schema.json](schema/printfence-profile.schema.json).

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed and no finding met `--fail-on`, or validation succeeded |
| `1` | Scan completed and at least one finding met `--fail-on` |
| `2` | Input, profile, encoding, output, or tool error |

`--fail-on` accepts `none`, `note`, `warning`, `high`, or `critical`. Use
`none` when collecting reports without enforcing policy.

## GitHub Action

The repository includes a composite action. Set up Python first, then invoke it:

```yaml
- uses: actions/setup-python@v6
  with:
    python-version: "3.12"
- uses: KanadeK/printfence@v0.1.0
  with:
    gcode: artifact/model.gcode
    profile: security/printer.json
    format: sarif
    report: printfence.sarif
    fail-on: high
```

The action intentionally fails the step when policy is violated. Upload the SARIF
in a subsequent step guarded by `if: always()`.

## Verification and repair

One command runs formatting, lint, strict typing, branch coverage, 1,000
deterministic parser-fuzz cases, example assertions, documentation and secret
checks, two-build reproducibility comparison, package metadata validation, and a
clean-venv wheel smoke test:

```bash
python scripts/verify.py
```

The exact acceptance contract, expected exit codes, and failure-to-repair matrix
are in [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md).

## Architecture

The scanner is streaming and deterministic. It stores aggregate state and
findings, not the full G-code file, and reports only the source filename rather
than an absolute local path. See [docs/architecture.md](docs/architecture.md).

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Report
vulnerabilities privately using the process in [SECURITY.md](SECURITY.md).
Changes follow [Keep a Changelog](https://keepachangelog.com/) and semantic
versioning.

PrintFence is MIT licensed.
