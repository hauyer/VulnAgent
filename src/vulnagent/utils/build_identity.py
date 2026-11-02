"""Pure helpers for validating immutable build provenance."""

from __future__ import annotations

import hashlib
import re

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_BUILD_ID_RE = re.compile(r"^[0-9a-f]{64}$")


def build_identity_id(
    *,
    binary_sha256: str,
    harness_sha256: str,
    build_log_sha256: str,
    source_snapshot_id: str,
    build_command: str,
) -> str:
    """Return the full SHA-256 identity over the recorded build materials."""
    material = "|".join((
        str(binary_sha256 or ""),
        str(harness_sha256 or ""),
        str(build_log_sha256 or ""),
        str(source_snapshot_id or ""),
        str(build_command or ""),
    ))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def validate_build_identity(
    *,
    build_id: str,
    binary_sha256: str,
    harness_sha256: str,
    build_log_sha256: str,
    source_snapshot_id: str,
    build_command: str,
) -> str | None:
    """Return a safe failure reason when build identity material is incomplete.

    No missing digest is reconstructed from the current workspace. The ID is
    accepted only when it is bound to all full SHA-256 values and its recorded
    source snapshot and recipe.
    """
    for label, value in (
        ("binary_sha256", binary_sha256),
        ("harness_sha256", harness_sha256),
        ("build_log_sha256", build_log_sha256),
    ):
        if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
            return f"{label} must be a full lowercase SHA-256 digest"
    if not isinstance(source_snapshot_id, str) or not source_snapshot_id.strip():
        return "source_snapshot_id is missing"
    if not isinstance(build_command, str) or not build_command.strip():
        return "build_command is missing"
    if not isinstance(build_id, str) or not _BUILD_ID_RE.fullmatch(build_id):
        return "build_id must be a full lowercase SHA-256 digest"
    expected = build_identity_id(
        binary_sha256=binary_sha256,
        harness_sha256=harness_sha256,
        build_log_sha256=build_log_sha256,
        source_snapshot_id=source_snapshot_id,
        build_command=build_command,
    )
    if build_id != expected:
        return "build_id does not match its recorded build materials"
    return None
