"""Run the complete local release gate."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path
from typing import NoReturn

ROOT = Path(__file__).resolve().parents[1]


class VerificationError(RuntimeError):
    """Raised when one release-gate command fails."""


def fail(message: str) -> NoReturn:
    raise VerificationError(message)


def run(label: str, arguments: list[str], expected: int = 0) -> None:
    print(f"\n==> {label}", flush=True)
    result = subprocess.run(arguments, cwd=ROOT, check=False)
    if result.returncode != expected:
        fail(f"{label}: expected exit {expected}, got {result.returncode}")


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def artifact_digests(directory: Path) -> dict[str, str]:
    return {path.name: digest(path) for path in sorted(directory.iterdir()) if path.is_file()}


def verify_wheel(directory: Path, version: str) -> Path:
    wheels = list(directory.glob("*.whl"))
    sdists = list(directory.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        fail("expected exactly one wheel and one source distribution")
    wheel = wheels[0]
    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
        metadata_names = [name for name in names if name.endswith(".dist-info/METADATA")]
        if len(metadata_names) != 1:
            fail("wheel has no unique METADATA file")
        metadata = archive.read(metadata_names[0]).decode("utf-8")
        required = (
            "Name: printfence",
            f"Version: {version}",
            "Requires-Python: >=3.11",
        )
        if not all(item in metadata for item in required):
            fail("wheel metadata is incomplete")
        if "printfence/cli.py" not in names:
            fail("wheel does not contain the CLI implementation")
    return wheel


def venv_python(directory: Path) -> Path:
    if os.name == "nt":
        return directory / "Scripts" / "python.exe"
    return directory / "bin" / "python"


def clean_install_smoke(wheel: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="printfence-wheel-smoke-") as raw:
        environment = Path(raw)
        run("create clean wheel environment", [sys.executable, "-m", "venv", str(environment)])
        python = venv_python(environment)
        run(
            "install wheel without network",
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--no-deps",
                "--no-index",
                str(wheel),
            ],
        )
        run("installed CLI version", [str(python), "-m", "printfence", "--version"])
        base = [
            str(python),
            "-m",
            "printfence",
            "scan",
        ]
        profile = str(ROOT / "examples" / "profiles" / "cartesian-220-marlin-2.1.2.7.json")
        run(
            "clean-install safe scan",
            [
                *base,
                str(ROOT / "examples" / "safe_cube.gcode"),
                "--profile",
                profile,
                "--fail-on",
                "high",
            ],
        )
        run(
            "clean-install hostile policy exit",
            [
                *base,
                str(ROOT / "examples" / "unsafe_download.gcode"),
                "--profile",
                profile,
                "--format",
                "json",
                "--fail-on",
                "high",
            ],
            expected=1,
        )


def main() -> int:
    python = sys.executable
    run("Ruff format", [python, "-m", "ruff", "format", "--check", "."])
    run("Ruff lint", [python, "-m", "ruff", "check", "."])
    run("mypy strict", [python, "-m", "mypy"])
    run("coverage reset", [python, "-m", "coverage", "erase"])
    run(
        "unit and integration tests",
        [python, "-m", "coverage", "run", "-m", "unittest", "discover", "-s", "tests", "-v"],
    )
    run("coverage threshold", [python, "-m", "coverage", "report"])
    run("bytecode compilation", [python, "-m", "compileall", "-q", "src", "scripts", "tests"])
    run("example acceptance", [python, "scripts/check_examples.py"])
    run("documentation links", [python, "scripts/check_docs.py"])
    run("secret scan", [python, "scripts/secret_scan.py"])
    run("release metadata", [python, "scripts/release_check.py"])

    with (
        tempfile.TemporaryDirectory(prefix="printfence-repro-a-") as first_raw,
        tempfile.TemporaryDirectory(prefix="printfence-repro-b-") as second_raw,
    ):
        first = Path(first_raw)
        second = Path(second_raw)
        run(
            "reproducible build A",
            [python, "scripts/package_release.py", "--out-dir", str(first)],
        )
        run(
            "reproducible build B",
            [python, "scripts/package_release.py", "--out-dir", str(second)],
        )
        first_digests = artifact_digests(first)
        second_digests = artifact_digests(second)
        if first_digests != second_digests:
            fail(f"package builds are not reproducible:\nA={first_digests}\nB={second_digests}")

    run(
        "final release artifacts",
        [python, "scripts/package_release.py", "--out-dir", str(ROOT / "dist")],
    )
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    version = project["project"]["version"]
    if not isinstance(version, str):
        fail("project.version is not a string")
    wheel = verify_wheel(ROOT / "dist", version)
    clean_install_smoke(wheel)
    print(f"\nVERIFY PASS: PrintFence {version} is ready for release")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except VerificationError as exc:
        print(f"\nVERIFY FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
