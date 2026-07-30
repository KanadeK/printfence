# Research and project selection

Research snapshot: **2026-07-30**.

## Selection constraints

The project had to satisfy all of these constraints:

- not duplicate the maintainer's existing local portfolio or previously planned
  projects;
- solve a concrete problem with executable behaviour, not a dashboard or shell;
- have a small enough trusted core to finish, test, package, and maintain;
- fit GitHub-native discovery through CLI use, Actions, SARIF, and reusable
  machine profiles;
- address an evidenced problem while leaving room for community-contributed
  firmware rules and profiles.

The local portfolio review excluded existing work in release readiness, README
quality, local data privacy, document-to-maintenance planning, browser data
workbenches, game-feel analysis, and adjacent developer utilities.

## Search performed

GitHub repository and code search used combinations including:

- `"G-code" SARIF security policy 3D printer`
- `"3D printer" "static analysis" G-code profile safety`
- `G-code scanner Marlin dangerous commands`
- `3D printer G-code security scanner`
- `M421 CVE G-code scanner`
- exact-name searches for `PrintFence`

General web research checked the USENIX Security paper, its released artifact,
the NVD record for CVE-2026-56111, the Marlin fix, and Marlin's G-code command
reference.

This is a time-bounded search, not a proof that no similar code exists anywhere.
As of the snapshot, it found no mature project combining stateful G-code
interpretation, a machine-specific physical/thermal policy, firmware-aware
vulnerability shapes, deterministic reports, SARIF, and a reusable GitHub Action.

## Evidence for the problem

Rossel et al., *Security Implications of Malicious G-Codes in 3D Printing*
(USENIX Security 2025), report that 278 of 593 documented G-code commands can
potentially be used maliciously. Their work demonstrates that a file can remain
printable while carrying attacks against motion, temperature, storage, firmware,
or persistent configuration.

Primary sources:

- [USENIX paper and presentation](https://www.usenix.org/conference/usenixsecurity25/presentation/rossel)
- [Released research artifact](https://zenodo.org/records/14719309)
- [Marlin G-code index](https://marlinfw.org/meta/gcode/)
- [NVD: CVE-2026-56111](https://nvd.nist.gov/vuln/detail/CVE-2026-56111)
- [Marlin bounds-check fix](https://github.com/MarlinFirmware/Marlin/commit/1f255d16ec2d456454fd444494cfb338d62b0fa1)

The research artifact includes a useful `gcode-scanner` prototype. Inspection of
the released implementation showed command-name extraction followed by
intersection with global dangerous-command sets. It does not model numeric
parameters, units, coordinates, homing, temperature, printer bounds, firmware
version, or persistence sequences. PrintFence builds on the problem evidence,
not on that implementation.

## Gap matrix

| Capability | Text grep / blocklist | Viewer or slicer preview | Research prototype | PrintFence 0.1 |
| --- | ---: | ---: | ---: | ---: |
| Dangerous command names | Yes | Varies | Yes | Yes |
| Numeric parameter parsing | Rare | Yes | No | Yes |
| Stateful units and positioning | No | Yes | No | Yes |
| Exact machine XYZ/feed limits | No | Usually for slicing | No | Yes |
| Thermal policy and cold extrusion | No | Partial | No | Yes |
| Homing and persistence sequences | No | No | No | Yes |
| Firmware-version CVE shape | No | No | No | Yes |
| RepRap integrity checks | Rare | No | No | Yes |
| Deterministic JSON/HTML/SARIF | No | No | No | Yes |
| CI policy exit codes / Action | No | No | No | Yes |

## Why it may earn attention

No project can guarantee stars. PrintFence was selected because it has several
observable distribution loops:

- a memorable security framing: “treat G-code like untrusted code”;
- immediate value on downloaded, shared, or archived print files;
- reports suitable for humans, automation, and GitHub code scanning;
- reusable profiles and rules that invite community contributions;
- a recent, concrete vulnerability signature rather than only hypothetical
  warnings;
- a zero-runtime-dependency CLI that is easy to audit and install.

The highest-risk adoption issue is false confidence. The README, reports, and
threat model therefore state the unsupported semantics and explicitly reject the
claim that a clean scan certifies physical safety.

## Rejected alternatives

- Another repository/readme/release auditor: overlaps the existing portfolio.
- Another local CSV/document workbench: overlaps existing local-first tools.
- A G-code visualization website: easy to demo but would be interface-heavy and
  would not close the security gap.
- An AI slicer or print-quality predictor: training data and hardware validation
  would prevent an honest, finished first release.
- A universal firmware emulator: attractive but too broad for a trustworthy
  initial release.

## Decision

Build **PrintFence** as a narrow, auditable static firewall. Version 0.1 supports
Marlin/RepRap text G-code and Cartesian printer profiles, with explicit coverage
notes instead of pretending to emulate every controller.
