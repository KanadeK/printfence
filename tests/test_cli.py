from __future__ import annotations

import contextlib
import io
import json
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from printfence.cli import main
from tests.support import EXAMPLE_PROFILE, SAFE_GCODE, UNSAFE_GCODE


class CliTests(unittest.TestCase):
    def test_safe_scan_returns_zero_and_writes_json(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "report.json"
            code = main(
                [
                    "scan",
                    str(SAFE_GCODE),
                    "--profile",
                    str(EXAMPLE_PROFILE),
                    "--format",
                    "json",
                    "--output",
                    str(output),
                ]
            )
            document = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(code, 0)
        self.assertEqual(document["summary"]["highest_severity"], "none")

    def test_unsafe_scan_returns_one(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = main(
                [
                    "scan",
                    str(UNSAFE_GCODE),
                    "--profile",
                    str(EXAMPLE_PROFILE),
                    "--fail-on",
                    "high",
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("PF137", stdout.getvalue())

    def test_none_threshold_never_fails_policy(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            code = main(
                [
                    "scan",
                    str(UNSAFE_GCODE),
                    "--profile",
                    str(EXAMPLE_PROFILE),
                    "--fail-on",
                    "none",
                ]
            )
        self.assertEqual(code, 0)

    def test_protected_input_is_not_overwritten(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = main(
                [
                    "scan",
                    str(SAFE_GCODE),
                    "--profile",
                    str(EXAMPLE_PROFILE),
                    "--output",
                    str(SAFE_GCODE),
                ]
            )
        self.assertEqual(code, 2)
        self.assertIn("refusing to overwrite", stderr.getvalue())

    def test_profile_validation_errors_return_two(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            invalid = Path(temp) / "invalid.json"
            invalid.write_text("{}", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                code = main(["profile", "validate", str(invalid)])
        self.assertEqual(code, 2)

    def test_rule_catalog_is_machine_readable(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = main(["rules", "--format", "json"])
        rules = json.loads(stdout.getvalue())
        self.assertEqual(code, 0)
        self.assertGreater(len(rules), 20)
        self.assertIn("rule_id", rules[0])

    def test_python_module_entrypoint(self) -> None:
        stdout = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["printfence", "--version"]),
            contextlib.redirect_stdout(stdout),
            self.assertRaises(SystemExit) as raised,
        ):
            runpy.run_module("printfence", run_name="__main__")
        self.assertEqual(raised.exception.code, 0)
        self.assertEqual(stdout.getvalue().strip(), "printfence 0.1.0")


if __name__ == "__main__":
    unittest.main()
