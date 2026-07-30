from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from printfence.profile import ProfileError, load_profile, profile_from_mapping
from tests.support import EXAMPLE_PROFILE, profile_mapping


class ProfileTests(unittest.TestCase):
    def test_example_profile_loads(self) -> None:
        profile = load_profile(EXAMPLE_PROFILE)
        self.assertEqual(profile.name, "Example Cartesian 220")
        self.assertEqual(profile.firmware_version, "2.1.2.7")
        self.assertEqual(profile.axes["x"].maximum, 220)
        self.assertEqual(len(profile.fingerprint or ""), 64)

    def test_fingerprint_is_deterministic(self) -> None:
        first = profile_from_mapping(profile_mapping())
        second = profile_from_mapping(profile_mapping())
        self.assertEqual(first.fingerprint, second.fingerprint)

    def test_wrong_schema_version_is_rejected(self) -> None:
        data = profile_mapping()
        data["schema_version"] = 2
        with self.assertRaisesRegex(ProfileError, "schema_version"):
            profile_from_mapping(data)

    def test_axis_range_is_validated(self) -> None:
        data = profile_mapping()
        data["axes"]["x"]["max"] = 0
        with self.assertRaisesRegex(ProfileError, "greater"):
            profile_from_mapping(data)

    def test_home_must_be_in_range(self) -> None:
        data = profile_mapping()
        data["axes"]["z"]["home"] = 999
        with self.assertRaisesRegex(ProfileError, "within"):
            profile_from_mapping(data)

    def test_mesh_dimensions_are_paired(self) -> None:
        data = profile_mapping()
        data["mesh"]["y_points"] = None
        with self.assertRaisesRegex(ProfileError, "both"):
            profile_from_mapping(data)

    def test_non_cartesian_profile_is_rejected(self) -> None:
        data = profile_mapping()
        data["kinematics"] = "delta"
        with self.assertRaisesRegex(ProfileError, "cartesian"):
            profile_from_mapping(data)

    def test_allowed_commands_are_normalized(self) -> None:
        data = copy.deepcopy(profile_mapping())
        data["policy"]["allowed_commands"] = ["m84", " M420 "]
        profile = profile_from_mapping(data)
        self.assertEqual(profile.allowed_commands, frozenset({"M84", "M420"}))

    def test_required_profile_scalars_are_strict(self) -> None:
        cases = (
            (("name",), "", "name"),
            (("firmware", "family"), "", "firmware.family"),
            (("firmware", "version"), 2127, "firmware.version"),
            (("kinematics",), 3, "kinematics"),
            (("axes", "x", "min"), True, "must be a number"),
            (("temperature_limits_c", "hotend"), "260", "must be a number"),
            (("feedrate_limits_mm_s", "xy"), 0, "greater than zero"),
            (("mesh", "x_points"), 0, "positive integer"),
            (("policy", "allowed_commands"), "M84", "list"),
            (("policy", "require_homing"), "yes", "boolean"),
            (("policy", "require_checksums"), 1, "boolean"),
            (("limits", "max_file_bytes"), 0, "positive integer"),
        )
        for path, value, message in cases:
            with self.subTest(path=path):
                data = profile_mapping()
                target = data
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                with self.assertRaisesRegex(ProfileError, message):
                    profile_from_mapping(data)

    def test_missing_axis_is_rejected(self) -> None:
        data = profile_mapping()
        del data["axes"]["y"]
        with self.assertRaisesRegex(ProfileError, "axes.y is required"):
            profile_from_mapping(data)

    def test_minimum_extrusion_temperature_cannot_exceed_hotend_limit(self) -> None:
        data = profile_mapping()
        data["temperature_limits_c"]["min_extrude"] = 300
        with self.assertRaisesRegex(ProfileError, "cannot exceed"):
            profile_from_mapping(data)

    def test_invalid_json_reports_location(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "broken.json"
            path.write_text('{"schema_version":', encoding="utf-8")
            with self.assertRaisesRegex(ProfileError, "line 1, column"):
                load_profile(path)

    def test_missing_profile_reports_read_error(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "missing.json"
            with self.assertRaisesRegex(ProfileError, "cannot read profile"):
                load_profile(path)


if __name__ == "__main__":
    unittest.main()
