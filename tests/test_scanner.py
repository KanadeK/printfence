from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from printfence.model import Severity
from printfence.profile import load_profile, profile_from_mapping
from printfence.scanner import ScanError, scan_file
from tests.support import CHECKSUM_GCODE, EXAMPLE_PROFILE, SAFE_GCODE, UNSAFE_GCODE, profile_mapping


class ScannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.profile = load_profile(EXAMPLE_PROFILE)

    def test_safe_fixture_has_no_findings(self) -> None:
        report = scan_file(SAFE_GCODE, self.profile)
        self.assertEqual(report.findings, ())
        self.assertEqual(report.stats.commands, 24)
        self.assertEqual(report.motion_envelope.maximum["y"], 220)

    def test_unsafe_fixture_exercises_real_safety_rules(self) -> None:
        report = scan_file(UNSAFE_GCODE, self.profile)
        ids = {finding.rule_id for finding in report.findings}
        self.assertTrue({"PF125", "PF133", "PF137", "PF201", "PF207"}.issubset(ids))
        self.assertEqual(report.highest_severity, Severity.CRITICAL)

    def test_runtime_mutation_followed_by_save_is_compounded(self) -> None:
        report = scan_file(UNSAFE_GCODE, self.profile)
        compounded = [finding for finding in report.findings if finding.rule_id == "PF136"]
        self.assertEqual(len(compounded), 1)
        self.assertIn("M92", compounded[0].message)

    def test_bad_checksum_is_critical(self) -> None:
        report = scan_file(CHECKSUM_GCODE, self.profile)
        self.assertIn("PF303", {finding.rule_id for finding in report.findings})

    def test_required_checksums_are_summarized_once(self) -> None:
        data = profile_mapping()
        data["policy"]["require_checksums"] = True
        profile = profile_from_mapping(data)
        report = scan_file(SAFE_GCODE, profile)
        missing = [finding for finding in report.findings if finding.rule_id == "PF308"]
        self.assertEqual(len(missing), 1)
        self.assertIn("24", missing[0].message)

    def test_relative_move_from_unknown_position_is_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "relative.gcode"
            path.write_text("G91\nG1 X1\n", encoding="utf-8")
            data = profile_mapping()
            data["policy"]["require_homing"] = False
            report = scan_file(path, profile_from_mapping(data))
        self.assertIn("PF206", {finding.rule_id for finding in report.findings})

    def test_inch_mode_scales_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "inch.gcode"
            path.write_text("G20\nG28\nG1 X10\n", encoding="utf-8")
            report = scan_file(path, self.profile)
        ids = {finding.rule_id for finding in report.findings}
        self.assertIn("PF208", ids)
        self.assertIn("PF207", ids)

    def test_positive_cold_extrusion_is_flagged_once(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "cold.gcode"
            path.write_text("G28\nM83\nG1 E1\nG1 E1\n", encoding="utf-8")
            report = scan_file(path, self.profile)
        findings = [finding for finding in report.findings if finding.rule_id == "PF204"]
        self.assertEqual(len(findings), 1)

    def test_allowed_command_suppresses_presence_rule(self) -> None:
        report = scan_file(SAFE_GCODE, self.profile)
        self.assertNotIn("PF127", {finding.rule_id for finding in report.findings})
        self.assertEqual(report.stats.suppressed_findings, 1)

    def test_report_is_deterministic(self) -> None:
        first = scan_file(UNSAFE_GCODE, self.profile).to_dict()
        second = scan_file(UNSAFE_GCODE, self.profile).to_dict()
        self.assertEqual(first, second)

    def test_report_does_not_disclose_absolute_input_path(self) -> None:
        report = scan_file(SAFE_GCODE.resolve(), self.profile)
        self.assertEqual(report.source_name, "safe_cube.gcode")
        self.assertNotIn(str(SAFE_GCODE.parent), str(report.to_dict()))

    def test_file_size_limit_is_enforced_before_parsing(self) -> None:
        data = copy.deepcopy(profile_mapping())
        data["limits"]["max_file_bytes"] = 2
        with self.assertRaisesRegex(ScanError, "profile limit"):
            scan_file(SAFE_GCODE, profile_from_mapping(data))

    def test_invalid_utf8_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "invalid.gcode"
            path.write_bytes(b"G28\n\xffM997\n")
            with self.assertRaisesRegex(ScanError, "UTF-8"):
                scan_file(path, self.profile)


if __name__ == "__main__":
    unittest.main()
