"""Reject misleading co-author trailers in release history."""

from __future__ import annotations

import re
import sys

COAUTHOR = re.compile(r"^co-authored-by\s*:", re.IGNORECASE | re.MULTILINE)


def main() -> int:
    messages = sys.stdin.read()
    if COAUTHOR.search(messages):
        print("commit history contains a Co-authored-by trailer", file=sys.stderr)
        return 1
    print("commit-message check: no Co-authored-by trailers")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
