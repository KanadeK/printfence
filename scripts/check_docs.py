"""Check local Markdown links without network access."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
LINK = re.compile(r"!?\[[^\]]*]\(([^)]+)\)")
IGNORED_PARTS = frozenset({".git", ".mypy_cache", ".ruff_cache", ".venv", "build", "dist"})


def markdown_files() -> list[Path]:
    return sorted(
        path
        for path in ROOT.rglob("*.md")
        if not IGNORED_PARTS.intersection(path.relative_to(ROOT).parts)
    )


def check_links() -> list[str]:
    errors: list[str] = []
    for document in markdown_files():
        text = document.read_text(encoding="utf-8")
        for match in LINK.finditer(text):
            raw_target = match.group(1).strip()
            target = raw_target.split(maxsplit=1)[0].strip("<>")
            if (
                not target
                or target.startswith(("#", "http://", "https://", "mailto:"))
                or "://" in target
            ):
                continue
            local = unquote(target.split("#", 1)[0].split("?", 1)[0])
            resolved = (document.parent / local).resolve()
            if not resolved.exists():
                line = text.count("\n", 0, match.start()) + 1
                errors.append(
                    f"{document.relative_to(ROOT)}:{line}: missing local link target {target!r}"
                )
    return errors


def main() -> int:
    errors = check_links()
    if errors:
        print("\n".join(errors))
        return 1
    print(f"documentation check: {len(markdown_files())} Markdown files, all local links resolve")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
