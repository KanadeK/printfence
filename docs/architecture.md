# Architecture

PrintFence is a zero-runtime-dependency Python package. Its core is deliberately
small enough to audit and embed.

```text
profile JSON ──> strict validator ───────────────┐
                                                 │
G-code file ──> streaming parser ─> state engine ├─> immutable Report
                         │          policy rules │        │
                         └─ integrity findings ──┘        ├─ text
                                                         ├─ JSON
                                                         ├─ SARIF 2.1.0
                                                         └─ offline HTML
```

## Modules

| Module | Responsibility |
| --- | --- |
| `profile.py` | Strict profile validation, defaults, normalization, and fingerprinting |
| `parser.py` | Comments, packed numeric parameters, line numbers, and RepRap XOR checksums |
| `rules.py` | Command-presence policy and firmware-aware parameter signatures |
| `state.py` | Units, coordinate modes, homing, motion, extrusion, temperatures, and runtime mutations |
| `scanner.py` | Streaming orchestration, limits, stable sorting, hashes, and coverage notes |
| `reporting.py` | Deterministic text/JSON/SARIF and escaped offline HTML |
| `cli.py` | Exit-code contract, output protection, profile validation, and rule discovery |

## Data flow and invariants

1. The entire file is hashed in chunks and rejected before parsing when it
   exceeds the profile byte limit.
2. The scanner reads one UTF-8 line at a time. It never executes a command and
   never opens a printer connection.
3. The parser preserves the raw line only as bounded finding evidence.
4. Command policy and machine-state analysis operate on the same canonical
   `Command`.
5. Findings are sorted by source line, severity, and rule ID. Reports contain no
   wall-clock timestamp and use the source basename rather than its absolute
   path.
6. All renderers consume one immutable `Report`; format choice cannot change the
   analysis.

## Complexity

For `n` input bytes and `f` findings, scanning is `O(n + f log f)`. Memory is
`O(c + f)`, where `c` is the number of distinct command codes. The file itself is
not retained.

## Extension seams

- Add a command-presence rule to `COMMAND_RULES`.
- Add a parameter or sequence rule to `command_findings`.
- Add interpreted machine behaviour to `process_command`.
- Add a renderer without changing analysis.
- Introduce a new profile schema version as an explicit migration, never as a
  silent reinterpretation.

Rules should stay deterministic and should not use network access. Firmware
semantics that differ must be gated by the declared family and version.
