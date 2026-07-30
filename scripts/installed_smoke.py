"""Cross-platform smoke test that uses the installed package."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "examples" / "profiles" / "cartesian-220-marlin-2.1.2.7.json"


def invoke(name: str, expected: int) -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "printfence",
            "scan",
            str(ROOT / "examples" / name),
            "--profile",
            str(PROFILE),
            "--format",
            "json",
            "--fail-on",
            "high",
        ],
        cwd=ROOT,
        check=False,
        stdout=subprocess.DEVNULL,
    )
    if result.returncode != expected:
        raise RuntimeError(f"{name}: expected exit {expected}, got {result.returncode}")


def main() -> int:
    version = subprocess.run(
        [sys.executable, "-m", "printfence", "--version"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    if version.returncode != 0 or not version.stdout.startswith("printfence "):
        raise RuntimeError("installed CLI version check failed")
    invoke("safe_cube.gcode", 0)
    invoke("unsafe_download.gcode", 1)
    print("installed smoke: CLI, safe pass, and hostile policy exit confirmed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
