from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from printfence.profile import load_profile
from printfence.reporting import render_html, render_json, render_sarif
from printfence.scanner import scan_file
from tests.support import EXAMPLE_PROFILE, UNSAFE_GCODE


class ReportingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.profile = load_profile(EXAMPLE_PROFILE)
        self.report = scan_file(UNSAFE_GCODE, self.profile)

    def test_json_round_trips(self) -> None:
        document = json.loads(render_json(self.report))
        self.assertEqual(document["schema_version"], 1)
        self.assertEqual(document["source"]["sha256"], self.report.sha256)

    def test_sarif_is_versioned_and_uses_relative_artifact_uri(self) -> None:
        document = json.loads(render_sarif(self.report))
        self.assertEqual(document["version"], "2.1.0")
        artifact = document["runs"][0]["artifacts"][0]["location"]["uri"]
        self.assertEqual(artifact, "unsafe_download.gcode")

    def test_html_is_offline_and_escaped(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "payload.gcode"
            path.write_text("M997 <script>alert(1)</script>\n", encoding="utf-8")
            report = scan_file(path, self.profile)
        rendered = render_html(report)
        self.assertNotIn("<script>alert(1)</script>", rendered)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", rendered)
        self.assertNotIn("https://", rendered.split("<style>", 1)[1])

    def test_all_formats_are_deterministic(self) -> None:
        self.assertEqual(render_json(self.report), render_json(self.report))
        self.assertEqual(render_sarif(self.report), render_sarif(self.report))
        self.assertEqual(render_html(self.report), render_html(self.report))


if __name__ == "__main__":
    unittest.main()
