"""Build reproducible wheel, sdist, examples bundle, and checksum manifest."""

from __future__ import annotations

import argparse
import copy
import gzip
import hashlib
import os
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_DATE_EPOCH = "1785369600"
ZIP_DATE = (2026, 7, 30, 0, 0, 0)


def project_version() -> str:
    document = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    value = document["project"]["version"]
    if not isinstance(value, str):
        raise ValueError("project.version is not a string")
    return value


def remove_old_artifacts(out_dir: Path, version: str) -> None:
    prefixes = (f"printfence-{version}", f"printfence_{version}")
    for path in out_dir.iterdir():
        if path.is_file() and (path.name.startswith(prefixes) or path.name == "SHA256SUMS"):
            path.unlink()


def archive_examples(destination: Path, version: str) -> None:
    inputs = [
        ROOT / "LICENSE",
        ROOT / "README.md",
        ROOT / "schema" / "printfence-profile.schema.json",
        *sorted((ROOT / "examples").rglob("*")),
    ]
    prefix = f"printfence-{version}"
    with zipfile.ZipFile(destination, "w") as archive:
        for path in inputs:
            if not path.is_file():
                continue
            relative = path.relative_to(ROOT).as_posix()
            info = zipfile.ZipInfo(f"{prefix}/{relative}", ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = (0o100644 & 0xFFFF) << 16
            archive.writestr(
                info,
                path.read_bytes(),
                compress_type=zipfile.ZIP_DEFLATED,
                compresslevel=9,
            )


def normalize_sdist(archive: Path) -> None:
    """Remove timestamps, identities, and ordering drift from a built sdist."""

    epoch = int(SOURCE_DATE_EPOCH)
    normalized = archive.parent / f".{archive.name}.normalized"
    with (
        tarfile.open(archive, "r:gz") as source,
        normalized.open("wb") as raw_output,
        gzip.GzipFile(
            filename="",
            mode="wb",
            compresslevel=9,
            fileobj=raw_output,
            mtime=epoch,
        ) as compressed,
        tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as destination,
    ):
        for original in sorted(source.getmembers(), key=lambda item: item.name):
            member = copy.copy(original)
            member.mtime = epoch
            member.uid = 0
            member.gid = 0
            member.uname = "root"
            member.gname = "root"
            member.pax_headers = {}
            if member.isdir():
                member.mode = 0o755
            elif member.isfile():
                member.mode = 0o644
            payload = source.extractfile(original) if original.isfile() else None
            try:
                destination.addfile(member, payload)
            finally:
                if payload is not None:
                    payload.close()
    normalized.replace(archive)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", type=Path, default=ROOT / "dist")
    args = parser.parse_args(argv)

    version = project_version()
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    remove_old_artifacts(out_dir, version)

    environment = os.environ.copy()
    environment["SOURCE_DATE_EPOCH"] = SOURCE_DATE_EPOCH
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "build",
            "--no-isolation",
            "--outdir",
            str(out_dir),
        ],
        cwd=ROOT,
        env=environment,
        check=False,
    )
    if result.returncode != 0:
        return result.returncode

    sdists = list(out_dir.glob("*.tar.gz"))
    if len(sdists) != 1:
        raise RuntimeError(f"expected one source distribution, found {len(sdists)}")
    normalize_sdist(sdists[0])

    bundle = out_dir / f"printfence-{version}-examples.zip"
    archive_examples(bundle, version)

    artifacts = sorted(
        path for path in out_dir.iterdir() if path.is_file() and path.name != "SHA256SUMS"
    )
    expected_suffixes = (".whl", ".tar.gz", "-examples.zip")
    if not all(
        any(path.name.endswith(suffix) for path in artifacts) for suffix in expected_suffixes
    ):
        raise RuntimeError("build did not produce wheel, sdist, and examples bundle")

    manifest = "".join(f"{sha256(path)}  {path.name}\n" for path in artifacts)
    (out_dir / "SHA256SUMS").write_text(manifest, encoding="utf-8", newline="\n")
    for path in artifacts:
        print(f"{sha256(path)}  {path.name}")
    print("wrote SHA256SUMS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
