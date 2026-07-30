# Acceptance and repair

This is the release contract for PrintFence 0.1.

## Prerequisites

- CPython 3.11, 3.12, or 3.13
- network access only for the initial development-dependency installation
- Git for contributor-history checks after the first commit

## Full acceptance

From the repository root:

```bash
python -m venv .venv
# Linux/macOS: . .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
python -m pip install -e .
python scripts/verify.py
```

Expected final line:

```text
VERIFY PASS: PrintFence 0.1.0 is ready for release
```

The verifier runs:

1. Ruff formatting and lint;
2. strict mypy;
3. branch-aware coverage with a 90% floor;
4. 44+ unit/integration tests, including 1,000 deterministic random parser
   inputs;
5. safe, hostile, and tampered-checksum fixture assertions;
6. deterministic JSON report comparison;
7. local Markdown-link, secret, metadata, version, and history checks;
8. two isolated package builds and byte-for-byte artifact comparison;
9. wheel and source-distribution metadata checks;
10. installation of the wheel into a fresh virtual environment followed by CLI
    and safe/hostile scan smoke tests.

## Manual behaviour acceptance

```bash
printfence profile validate \
  examples/profiles/cartesian-220-marlin-2.1.2.7.json

printfence scan examples/safe_cube.gcode \
  --profile examples/profiles/cartesian-220-marlin-2.1.2.7.json \
  --format json --output reports/safe.json --fail-on high
# expected exit: 0; findings: []

printfence scan examples/unsafe_download.gcode \
  --profile examples/profiles/cartesian-220-marlin-2.1.2.7.json \
  --format sarif --output reports/unsafe.sarif --fail-on high
# expected exit: 1; includes PF125, PF133, PF137, PF201, PF207

printfence scan examples/tampered_checksum.gcode \
  --profile examples/profiles/cartesian-220-marlin-2.1.2.7.json \
  --fail-on critical
# expected exit: 1; includes PF303
```

## Release acceptance

After pushing a clean `main`:

```bash
git status --short
git shortlog -sne HEAD
git log --format=%B HEAD | python scripts/check_commit_messages.py
python scripts/package_release.py --out-dir dist
```

The tag workflow must pass before the release is considered published. Download
every release asset, run `sha256sum -c SHA256SUMS` (or the platform equivalent),
install the downloaded wheel in a clean environment, and repeat the safe scan.

## Failure-to-repair matrix

| Failure | Likely cause | Repair |
| --- | --- | --- |
| `No module named ...` | Dev environment not activated or dependencies missing | Activate `.venv`, reinstall `requirements-dev.txt`, then `pip install -e .` |
| Ruff format/check fails | Source does not match the repository style | Run `python -m ruff format .`, inspect the diff, then rerun verification |
| mypy fails | A path can violate the typed contract | Fix the type or narrow explicitly; do not silence globally |
| Coverage below 90% | New behaviour lacks branch tests | Add a violating and nearby benign test; inspect `python -m coverage html` |
| Safe fixture exits 1 | Regression or example/profile drift | Inspect JSON findings; repair the engine or update fixture and docs only when behaviour intentionally changed |
| Hostile fixture exits 0 | Policy threshold or rule regression | Confirm `--fail-on high`, then repair the missing PF rule before release |
| Profile validation exits 2 | Missing, ambiguous, or impossible limits | Compare with the JSON Schema and exact field path in stderr |
| Reproducibility mismatch | Timestamp, path, or nondeterministic file order leaked into an artifact | Compare the two generated files; sort inputs and honor `SOURCE_DATE_EPOCH` |
| Wheel smoke test fails | Package data, entry point, or dependency declaration is incomplete | Inspect wheel contents, fix `pyproject.toml`, rebuild, and rerun in a new venv |
| Secret scan fails | Credential-like material is present | Revoke real credentials, remove them from files and history, then rerun; never allowlist a real token |
| Commit-message check fails | A `Co-authored-by` trailer is present | Recreate the local commit with correct sole authorship before pushing |
| CI differs from local | Python/platform difference or untracked generated state | Open the failing job, reproduce its matrix version, and add a regression test |
| Release hash fails | Asset differs from the verified build | Delete the bad release asset, rebuild from the tagged commit, regenerate all checksums, and verify downloads again |

Do not bypass a failed gate by lowering severity, coverage, or validation limits
unless the policy change itself is reviewed, tested, and documented.
