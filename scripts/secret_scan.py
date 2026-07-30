"""Small release gate for common high-confidence credential shapes."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IGNORED_PARTS = frozenset(
    {".git", ".mypy_cache", ".ruff_cache", ".venv", "__pycache__", "build", "dist", "reports"}
)
TEXT_SUFFIXES = frozenset(
    {
        "",
        ".cff",
        ".gcode",
        ".ini",
        ".json",
        ".md",
        ".py",
        ".sarif",
        ".toml",
        ".txt",
        ".yaml",
        ".yml",
    }
)
PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
)


def candidate_files() -> list[Path]:
    return sorted(
        path
        for path in ROOT.rglob("*")
        if path.is_file()
        and path.suffix.lower() in TEXT_SUFFIXES
        and not IGNORED_PARTS.intersection(path.relative_to(ROOT).parts)
    )


def scan() -> list[str]:
    errors: list[str] = []
    for path in candidate_files():
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for label, pattern in PATTERNS:
            for match in pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                errors.append(f"{path.relative_to(ROOT)}:{line}: possible {label}")
    return errors


def main() -> int:
    errors = scan()
    if errors:
        print("\n".join(errors))
        return 1
    print(f"secret scan: {len(candidate_files())} text files checked")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
