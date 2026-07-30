"""Streaming parser for the Marlin/RepRap line-oriented G-code subset."""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation

from printfence.model import Command

SEQUENCE_RE = re.compile(r"^\s*N(?P<number>\d+)\s*", re.IGNORECASE)
COMMAND_RE = re.compile(
    r"^(?P<letter>[GMT])(?P<number>[+-]?(?:\d+(?:\.\d*)?|\.\d+))(?P<rest>.*)$",
    re.IGNORECASE,
)
PARAM_RE = re.compile(
    r"(?P<letter>[A-Z])\s*(?P<number>[+-]?(?:\d+(?:\.\d*)?|\.\d+))",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class ParseResult:
    """Result for one physical line."""

    command: Command | None
    warnings: tuple[str, ...] = ()
    error: str | None = None
    is_comment: bool = False
    is_blank: bool = False


def reprap_checksum(payload: str) -> int:
    """Return the RepRap XOR checksum for text before the ``*`` delimiter."""

    checksum = 0
    for byte in payload.encode("ascii", errors="replace"):
        checksum ^= byte
    return checksum


def _canonical_number(value: str) -> str:
    try:
        number = Decimal(value)
    except InvalidOperation:
        return value
    if number == number.to_integral():
        return str(int(number))
    return format(number.normalize(), "f")


def _strip_parenthetical_comments(value: str) -> tuple[str, bool]:
    output: list[str] = []
    depth = 0
    unmatched = False
    for character in value:
        if character == "(":
            depth += 1
            continue
        if character == ")":
            if depth == 0:
                unmatched = True
            else:
                depth -= 1
            continue
        if depth == 0:
            output.append(character)
    return "".join(output), unmatched or depth != 0


def _parse_remainder(
    remainder: str,
) -> tuple[dict[str, float], frozenset[str], tuple[str, ...], tuple[str, ...]]:
    params: dict[str, float] = {}
    flags: set[str] = set()
    duplicates: list[str] = []
    leftovers: list[str] = []
    cursor = 0

    for match in PARAM_RE.finditer(remainder):
        between = remainder[cursor : match.start()].strip()
        if between:
            leftovers.extend(between.split())
        letter = match.group("letter").upper()
        if letter in params:
            duplicates.append(letter)
        params[letter] = float(match.group("number"))
        cursor = match.end()

    tail = remainder[cursor:].strip()
    if tail:
        leftovers.extend(tail.split())

    unparsed: list[str] = []
    for token in leftovers:
        cleaned = token.strip()
        if len(cleaned) == 1 and cleaned.isalpha():
            flags.add(cleaned.upper())
        elif cleaned:
            unparsed.append(cleaned)
    return params, frozenset(flags), tuple(duplicates), tuple(unparsed)


def parse_line(raw_line: str, line_number: int) -> ParseResult:
    """Parse one physical line without executing or normalizing away evidence."""

    raw = raw_line.rstrip("\r\n")
    if not raw.strip():
        return ParseResult(command=None, is_blank=True)
    if raw.lstrip().startswith(";"):
        return ParseResult(command=None, is_comment=True)

    code_and_checksum, separator, semicolon_comment = raw.partition(";")
    without_parentheses, unbalanced_parentheses = _strip_parenthetical_comments(code_and_checksum)
    warnings: list[str] = []
    if unbalanced_parentheses:
        warnings.append("unbalanced parenthetical comment")

    checksum: int | None = None
    checksum_valid: bool | None = None
    payload = without_parentheses
    if "*" in payload:
        payload, checksum_text = payload.rsplit("*", 1)
        try:
            checksum = int(checksum_text.strip())
        except ValueError:
            return ParseResult(
                command=None,
                warnings=tuple(warnings),
                error="checksum delimiter is not followed by an integer",
            )
        checksum_valid = reprap_checksum(payload) == checksum

    working = payload.strip()
    if not working:
        return ParseResult(command=None, warnings=tuple(warnings), is_comment=True)

    sequence: int | None = None
    sequence_match = SEQUENCE_RE.match(working)
    if sequence_match:
        sequence = int(sequence_match.group("number"))
        working = working[sequence_match.end() :].lstrip()

    command_match = COMMAND_RE.match(working)
    if command_match is None:
        return ParseResult(
            command=None,
            warnings=tuple(warnings),
            error="line does not start with a supported G, M, or T command",
        )

    code = command_match.group("letter").upper() + _canonical_number(command_match.group("number"))
    params, flags, duplicates, unparsed = _parse_remainder(command_match.group("rest"))
    if duplicates:
        warnings.append(f"duplicate parameters: {', '.join(duplicates)}")
    if unparsed:
        warnings.append("unparsed payload remains after numeric parameters")

    command = Command(
        line=line_number,
        raw=raw,
        code=code,
        params=params,
        flags=flags,
        comment=semicolon_comment.strip() if separator else "",
        sequence=sequence,
        checksum=checksum,
        checksum_valid=checksum_valid,
        duplicate_params=duplicates,
        unparsed=unparsed,
    )
    return ParseResult(command=command, warnings=tuple(warnings))
