"""Load and validate machine profiles without third-party dependencies."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, NoReturn

from printfence.model import AxisBounds, MachineProfile

DEFAULT_MAX_FILE_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_LINE_LENGTH = 8192


class ProfileError(ValueError):
    """Raised when a machine profile cannot be trusted."""


def _fail(message: str) -> NoReturn:
    raise ProfileError(message)


def _mapping(value: object, path: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        _fail(f"{path} must be an object")
    return value


def _number(value: object, path: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail(f"{path} must be a number")
    return float(value)


def _positive_int(value: object, path: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        _fail(f"{path} must be a positive integer")
    return value


def _axis(value: object, path: str) -> AxisBounds:
    data = _mapping(value, path)
    minimum = _number(data.get("min"), f"{path}.min")
    maximum = _number(data.get("max"), f"{path}.max")
    home = _number(data.get("home", minimum), f"{path}.home")
    if maximum <= minimum:
        _fail(f"{path}.max must be greater than {path}.min")
    if not minimum <= home <= maximum:
        _fail(f"{path}.home must be within the configured range")
    return AxisBounds(minimum=minimum, maximum=maximum, home=home)


def _optional_points(value: object, path: str) -> int | None:
    if value is None:
        return None
    return _positive_int(value, path)


def _canonical_code(value: str) -> str:
    return value.strip().upper()


def _build_profile(data: Mapping[str, Any], source: str | None) -> MachineProfile:
    schema_version = data.get("schema_version")
    if schema_version != 1:
        _fail("schema_version must be 1")

    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        _fail("name must be a non-empty string")

    firmware = _mapping(data.get("firmware"), "firmware")
    family = firmware.get("family")
    version = firmware.get("version")
    if not isinstance(family, str) or not family.strip():
        _fail("firmware.family must be a non-empty string")
    if version is not None and (not isinstance(version, str) or not version.strip()):
        _fail("firmware.version must be null or a non-empty string")

    kinematics = data.get("kinematics", "cartesian")
    if not isinstance(kinematics, str) or not kinematics.strip():
        _fail("kinematics must be a non-empty string")
    if kinematics.strip().lower() != "cartesian":
        _fail("PrintFence 0.1 supports only cartesian kinematics")

    raw_axes = _mapping(data.get("axes"), "axes")
    axes: dict[str, AxisBounds] = {}
    for axis in ("x", "y", "z"):
        if axis not in raw_axes:
            _fail(f"axes.{axis} is required")
        axes[axis] = _axis(raw_axes[axis], f"axes.{axis}")

    raw_temperatures = _mapping(data.get("temperature_limits_c"), "temperature_limits_c")
    temperature_limits = {
        key: _number(raw_temperatures.get(key), f"temperature_limits_c.{key}")
        for key in ("hotend", "bed", "chamber", "min_extrude")
    }
    if temperature_limits["min_extrude"] > temperature_limits["hotend"]:
        _fail("temperature_limits_c.min_extrude cannot exceed the hotend limit")

    raw_feedrates = _mapping(data.get("feedrate_limits_mm_s"), "feedrate_limits_mm_s")
    feedrate_limits = {
        key: _number(raw_feedrates.get(key), f"feedrate_limits_mm_s.{key}")
        for key in ("xy", "z", "e")
    }
    if any(value <= 0 for value in feedrate_limits.values()):
        _fail("all feedrate limits must be greater than zero")

    raw_mesh = _mapping(data.get("mesh", {}), "mesh")
    mesh_x_points = _optional_points(raw_mesh.get("x_points"), "mesh.x_points")
    mesh_y_points = _optional_points(raw_mesh.get("y_points"), "mesh.y_points")
    if (mesh_x_points is None) != (mesh_y_points is None):
        _fail("mesh.x_points and mesh.y_points must either both be set or both be null")

    raw_policy = _mapping(data.get("policy", {}), "policy")
    raw_allowed = raw_policy.get("allowed_commands", [])
    if not isinstance(raw_allowed, list) or not all(
        isinstance(item, str) and item.strip() for item in raw_allowed
    ):
        _fail("policy.allowed_commands must be a list of non-empty strings")
    allowed_commands = frozenset(_canonical_code(item) for item in raw_allowed)
    require_homing = raw_policy.get("require_homing", True)
    require_checksums = raw_policy.get("require_checksums", False)
    if not isinstance(require_homing, bool):
        _fail("policy.require_homing must be a boolean")
    if not isinstance(require_checksums, bool):
        _fail("policy.require_checksums must be a boolean")

    raw_limits = _mapping(data.get("limits", {}), "limits")
    max_file_bytes = _positive_int(
        raw_limits.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES),
        "limits.max_file_bytes",
    )
    max_line_length = _positive_int(
        raw_limits.get("max_line_length", DEFAULT_MAX_LINE_LENGTH),
        "limits.max_line_length",
    )

    canonical = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return MachineProfile(
        schema_version=1,
        name=name.strip(),
        firmware_family=family.strip().lower(),
        firmware_version=version.strip() if isinstance(version, str) else None,
        kinematics=kinematics.strip().lower(),
        axes=axes,
        temperature_limits_c=temperature_limits,
        feedrate_limits_mm_s=feedrate_limits,
        mesh_x_points=mesh_x_points,
        mesh_y_points=mesh_y_points,
        allowed_commands=allowed_commands,
        require_homing=require_homing,
        require_checksums=require_checksums,
        max_file_bytes=max_file_bytes,
        max_line_length=max_line_length,
        source=source,
        fingerprint=fingerprint,
    )


def load_profile(path: str | Path) -> MachineProfile:
    """Load a versioned JSON profile and reject ambiguous values."""

    profile_path = Path(path)
    try:
        raw = profile_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ProfileError(f"cannot read profile {profile_path}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProfileError(
            f"invalid JSON in profile {profile_path} at line {exc.lineno}, column {exc.colno}"
        ) from exc
    return _build_profile(_mapping(data, "profile"), profile_path.name)


def profile_from_mapping(data: Mapping[str, Any], source: str | None = None) -> MachineProfile:
    """Validate an in-memory profile. Primarily useful for embedding and tests."""

    return _build_profile(data, source)
