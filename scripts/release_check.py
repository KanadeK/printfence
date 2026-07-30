"""Validate repository metadata, version consistency, and release history."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIRED_FILES = (
    "README.md",
    "LICENSE",
    "CHANGELOG.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CITATION.cff",
    "action.yml",
    "schema/printfence-profile.schema.json",
    "docs/ACCEPTANCE.md",
    ".github/workflows/ci.yml",
    ".github/workflows/codeql.yml",
    ".github/workflows/release.yml",
)


def git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def first_match(pattern: str, text: str, label: str) -> str:
    match = re.search(pattern, text, re.MULTILINE)
    if match is None:
        raise ValueError(f"cannot find {label}")
    return match.group(1)


def has_head() -> bool:
    return git("rev-parse", "--verify", "HEAD").returncode == 0


def check_history(require_clean: bool, require_single_author: bool) -> list[str]:
    errors: list[str] = []
    if not has_head():
        if require_clean or require_single_author:
            errors.append("release history checks require at least one commit")
        return errors

    messages = git("log", "--format=%B")
    if messages.returncode != 0:
        errors.append(messages.stderr.strip())
    elif re.search(r"^co-authored-by\s*:", messages.stdout, re.IGNORECASE | re.MULTILINE):
        errors.append("commit history contains a Co-authored-by trailer")

    if require_clean:
        status = git("status", "--short")
        if status.returncode != 0:
            errors.append(status.stderr.strip())
        elif status.stdout.strip():
            errors.append("worktree is not clean")

    if require_single_author:
        shortlog = git("shortlog", "-sne", "HEAD")
        authors = [line for line in shortlog.stdout.splitlines() if line.strip()]
        if shortlog.returncode != 0:
            errors.append(shortlog.stderr.strip())
        elif authors != ["     1\tKanadeK <121669563+KanadeK@users.noreply.github.com>"]:
            errors.append("unexpected contributor history: " + " | ".join(authors))

        identities = git("log", "--format=%an <%ae>|%cn <%ce>")
        expected = (
            "KanadeK <121669563+KanadeK@users.noreply.github.com>|"
            "KanadeK <121669563+KanadeK@users.noreply.github.com>"
        )
        if identities.returncode != 0:
            errors.append(identities.stderr.strip())
        elif any(line != expected for line in identities.stdout.splitlines() if line):
            errors.append("unexpected author or committer identity")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-clean", action="store_true")
    parser.add_argument("--require-single-author", action="store_true")
    args = parser.parse_args(argv)

    errors = [
        f"missing required file: {path}" for path in REQUIRED_FILES if not (ROOT / path).is_file()
    ]
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    version = project["project"]["version"]
    if not isinstance(version, str):
        errors.append("project.version is not a string")
        version = ""

    try:
        module_version = first_match(
            r'^VERSION\s*=\s*"([^"]+)"',
            (ROOT / "src" / "printfence" / "version.py").read_text(encoding="utf-8"),
            "VERSION",
        )
        cff_version = first_match(
            r"^version:\s*([^\s]+)",
            (ROOT / "CITATION.cff").read_text(encoding="utf-8"),
            "CITATION.cff version",
        )
    except (OSError, ValueError) as exc:
        errors.append(str(exc))
        module_version = ""
        cff_version = ""

    if len({version, module_version, cff_version}) != 1:
        errors.append(
            f"version mismatch: pyproject={version!r}, module={module_version!r}, "
            f"CITATION={cff_version!r}"
        )
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    if f"## [{version}]" not in changelog:
        errors.append(f"CHANGELOG has no release heading for {version}")

    errors.extend(check_history(args.require_clean, args.require_single_author))
    if errors:
        print("\n".join(f"release check: {error}" for error in errors), file=sys.stderr)
        return 1
    print(f"release check: metadata and version {version} are consistent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
