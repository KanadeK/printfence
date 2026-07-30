"""End-to-end assertions for the shipped example files."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "examples" / "profiles" / "cartesian-220-marlin-2.1.2.7.json"
SAFE = ROOT / "examples" / "safe_cube.gcode"
UNSAFE = ROOT / "examples" / "unsafe_download.gcode"
TAMPERED = ROOT / "examples" / "tampered_checksum.gcode"


def environment() -> dict[str, str]:
    result = os.environ.copy()
    source = str(ROOT / "src")
    existing = result.get("PYTHONPATH")
    result["PYTHONPATH"] = source if not existing else os.pathsep.join((source, existing))
    result["PYTHONIOENCODING"] = "utf-8"
    result["PYTHONUTF8"] = "1"
    return result


def scan(path: Path, fail_on: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "printfence",
            "scan",
            str(path),
            "--profile",
            str(PROFILE),
            "--format",
            "json",
            "--fail-on",
            fail_on,
        ],
        cwd=ROOT,
        env=environment(),
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def document(result: subprocess.CompletedProcess[str], expected_exit: int) -> dict[str, Any]:
    if result.returncode != expected_exit:
        raise AssertionError(
            f"expected exit {expected_exit}, got {result.returncode}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    parsed = json.loads(result.stdout)
    if not isinstance(parsed, dict):
        raise AssertionError("JSON report root is not an object")
    return parsed


def finding_ids(report: dict[str, Any]) -> set[str]:
    findings = report.get("findings")
    if not isinstance(findings, list):
        raise AssertionError("JSON report findings is not a list")
    return {
        str(finding["rule_id"])
        for finding in findings
        if isinstance(finding, dict) and "rule_id" in finding
    }


def main() -> int:
    validation = subprocess.run(
        [sys.executable, "-m", "printfence", "profile", "validate", str(PROFILE)],
        cwd=ROOT,
        env=environment(),
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if validation.returncode != 0:
        raise AssertionError(validation.stderr)

    safe_result = scan(SAFE, "high")
    safe_report = document(safe_result, 0)
    if safe_report.get("findings") != []:
        raise AssertionError("safe fixture unexpectedly produced findings")

    unsafe_first = scan(UNSAFE, "high")
    unsafe_report = document(unsafe_first, 1)
    required = {"PF125", "PF133", "PF137", "PF201", "PF207"}
    missing = required - finding_ids(unsafe_report)
    if missing:
        raise AssertionError(f"unsafe fixture is missing required findings: {sorted(missing)}")

    unsafe_second = scan(UNSAFE, "high")
    document(unsafe_second, 1)
    if unsafe_first.stdout.encode() != unsafe_second.stdout.encode():
        raise AssertionError("JSON output differs across identical scans")

    tampered_report = document(scan(TAMPERED, "critical"), 1)
    if "PF303" not in finding_ids(tampered_report):
        raise AssertionError("tampered checksum fixture did not produce PF303")

    print(
        "example check: safe exit 0; hostile and tampered exits 1; "
        "required findings and deterministic JSON confirmed"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
