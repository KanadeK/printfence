"""Command-line interface for scans, profile validation, and rule discovery."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from printfence.model import Severity
from printfence.profile import ProfileError, load_profile
from printfence.reporting import RENDERERS, render_report
from printfence.rules import all_rule_specs
from printfence.scanner import ScanError, scan_file
from printfence.version import VERSION


def _configure_utf8_streams() -> None:
    """Make redirected machine-readable output portable on Windows code pages."""

    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="printfence",
        description="Profile-aware static security firewall for 3D-printer G-code.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="scan one G-code file")
    scan.add_argument("input", type=Path, help="path to a text .gcode file")
    scan.add_argument(
        "--profile",
        type=Path,
        required=True,
        help="versioned JSON machine profile",
    )
    scan.add_argument(
        "--format",
        choices=sorted(RENDERERS),
        default="text",
        help="report format (default: text)",
    )
    scan.add_argument("--output", type=Path, help="write report to this path")
    scan.add_argument(
        "--fail-on",
        choices=("none", "note", "warning", "high", "critical"),
        default="high",
        help="exit 1 when this severity or higher is present (default: high)",
    )

    profile = subparsers.add_parser("profile", help="validate a machine profile")
    profile_subparsers = profile.add_subparsers(dest="profile_command", required=True)
    validate = profile_subparsers.add_parser("validate", help="validate and normalize JSON")
    validate.add_argument("profile", type=Path)

    rules = subparsers.add_parser("rules", help="list command-presence rules")
    rules.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def _write_output(content: str, output: Path | None, protected: tuple[Path, ...]) -> None:
    if output is None:
        sys.stdout.write(content)
        return
    resolved = output.resolve()
    for path in protected:
        if resolved == path.resolve():
            raise ValueError(f"refusing to overwrite input file: {path}")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(content, encoding="utf-8", newline="\n")
    print(f"wrote {output}")


def _scan(args: argparse.Namespace) -> int:
    profile = load_profile(args.profile)
    report = scan_file(args.input, profile)
    content = render_report(report, args.format)
    _write_output(content, args.output, (args.input, args.profile))
    if args.fail_on == "none":
        return 0
    threshold = Severity.parse(args.fail_on)
    return int(any(finding.severity >= threshold for finding in report.findings))


def _validate_profile(args: argparse.Namespace) -> int:
    profile = load_profile(args.profile)
    print(json.dumps(profile.to_public_dict(), ensure_ascii=False, indent=2, sort_keys=True))
    return 0


def _rules(args: argparse.Namespace) -> int:
    specs = all_rule_specs()
    if args.format == "json":
        document = [
            {
                "rule_id": spec.rule_id,
                "severity": spec.severity.label,
                "category": spec.category,
                "title": spec.title,
                "message": spec.message,
                "remediation": spec.remediation,
            }
            for spec in specs
        ]
        print(json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True))
        return 0
    for spec in specs:
        print(
            f"{spec.rule_id:<6} {spec.severity.label.upper():<8} {spec.category:<18} {spec.title}"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns 0 pass, 1 policy failure, or 2 input/tool error."""

    _configure_utf8_streams()
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            return _scan(args)
        if args.command == "profile" and args.profile_command == "validate":
            return _validate_profile(args)
        if args.command == "rules":
            return _rules(args)
    except (ProfileError, ScanError, OSError, ValueError) as exc:
        print(f"printfence: error: {exc}", file=sys.stderr)
        return 2
    parser.error("unhandled command")


if __name__ == "__main__":
    raise SystemExit(main())
