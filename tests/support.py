"""Shared deterministic fixtures for tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_PROFILE = ROOT / "examples" / "profiles" / "cartesian-220-marlin-2.1.2.7.json"
SAFE_GCODE = ROOT / "examples" / "safe_cube.gcode"
UNSAFE_GCODE = ROOT / "examples" / "unsafe_download.gcode"
CHECKSUM_GCODE = ROOT / "examples" / "tampered_checksum.gcode"


def profile_mapping() -> dict[str, Any]:
    return json.loads(EXAMPLE_PROFILE.read_text(encoding="utf-8"))
