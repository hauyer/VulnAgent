"""Semantic functional-regression oracles across six software categories.

Exit-code-only checks (``rc == 0``) cannot catch pseudo-fixes that exit cleanly
while producing empty output, hardcoded constants, truncated artifacts, dropped
features, or undeclared file mutations.  This module provides pure, I/O-free
semantic oracles covering six distinct software categories:

1. ``image_output``     — image processing (PNG/JPEG/BMP/PPM headers, geometry,
                          end-of-image trailers, non-empty pixel payloads);
2. ``xml_output``       — structured XML parsing (well-formedness, root tag,
                          required XPaths, expected text/attributes, min nodes);
3. ``archive_output``   — archive/compression (ZIP/TAR integrity & CRC checks,
                          required members, member SHA-256, path-traversal ban);
4. ``document_output``  — document processing (PDF header/EOF/page count or
                          structured text/Markdown sections & markers);
5. ``data_transform``   — data conversion/serialization (per-input invariants,
                          JSON/CSV structure, cross-input non-constant check);
6. ``cli_side_effect``  — CLI programs with declared side effects and strict
                          undeclared workspace write/delete detection.

All oracles follow the same fail-closed contract as ``behavior_oracle.py``:
unexecuted or timed-out observations yield ``unknown``, active contradictions
yield ``fail``, and ``classify_oracle_suite_tier()`` explicitly distinguishes
``exit_code_only`` suites from ``semantic`` suites.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import struct
import tarfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Mapping, Sequence

from vulnagent.utils.patch_acceptance import (
    VALIDATION_TIER_EXIT_CODE_ONLY,
    VALIDATION_TIER_MIXED,
    VALIDATION_TIER_SEMANTIC,
    VALIDATION_TIER_UNAVAILABLE,
)
from vulnagent.utils.patch_review import sha256_identity

__all__ = [
    "ORACLE_KIND_ARCHIVE_OUTPUT",
    "ORACLE_KIND_CLI_SIDE_EFFECT",
    "ORACLE_KIND_DATA_TRANSFORM",
    "ORACLE_KIND_DOCUMENT_OUTPUT",
    "ORACLE_KIND_EXECUTION_PROFILE",
    "ORACLE_KIND_IMAGE_OUTPUT",
    "ORACLE_KIND_XML_OUTPUT",
    "SEMANTIC_ORACLE_KINDS",
    "ArchiveOutputOracle",
    "CliSideEffectOracle",
    "DataTransformOracle",
    "DocumentOutputOracle",
    "ExecutionProfileOracle",
    "ImageOutputOracle",
    "XmlOutputOracle",
    "build_semantic_oracle",
    "classify_oracle_suite_tier",
    "snapshot_workspace",
]

ORACLE_KIND_IMAGE_OUTPUT = "image_output"
ORACLE_KIND_XML_OUTPUT = "xml_output"
ORACLE_KIND_ARCHIVE_OUTPUT = "archive_output"
ORACLE_KIND_DOCUMENT_OUTPUT = "document_output"
ORACLE_KIND_DATA_TRANSFORM = "data_transform"
ORACLE_KIND_CLI_SIDE_EFFECT = "cli_side_effect"
ORACLE_KIND_EXECUTION_PROFILE = "execution_profile"

SEMANTIC_ORACLE_KINDS = frozenset({
    ORACLE_KIND_IMAGE_OUTPUT,
    ORACLE_KIND_XML_OUTPUT,
    ORACLE_KIND_ARCHIVE_OUTPUT,
    ORACLE_KIND_DOCUMENT_OUTPUT,
    ORACLE_KIND_DATA_TRANSFORM,
    ORACLE_KIND_CLI_SIDE_EFFECT,
    ORACLE_KIND_EXECUTION_PROFILE,
    "json_output",
    "output_file",
    "protocol_response",
    "target_test_suite",
})

_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_PNG_IEND = b"\x00\x00\x00\x00IEND\xaeB`\x82"


def snapshot_workspace(root: str | Path) -> dict[str, str]:
    """Capture a relative-path -> SHA-256 manifest of a workspace directory."""
    base = Path(root)
    if not base.is_dir():
        return {}
    snap: dict[str, str] = {}
    for path in sorted(base.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(base).as_posix()
        snap[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return snap


def classify_oracle_suite_tier(specs: Sequence[Mapping[str, Any]] | None) -> str:
    """Explicitly separate exit-code-only suites from semantic suites."""
    kinds: list[str] = []
    for raw in specs or ():
        if not isinstance(raw, Mapping):
            continue
        kind = str(raw.get("oracle_type") or raw.get("kind") or "").strip().lower()
        if kind:
            kinds.append(kind)
    if not kinds:
        return VALIDATION_TIER_UNAVAILABLE
    has_semantic = any(k in SEMANTIC_ORACLE_KINDS for k in kinds)
    has_exit_only = any(k == "exit_code" for k in kinds)
    if has_semantic and not has_exit_only:
        return VALIDATION_TIER_SEMANTIC
    if has_semantic and has_exit_only:
        return VALIDATION_TIER_MIXED
    if has_exit_only:
        return VALIDATION_TIER_EXIT_CODE_ONLY
    return VALIDATION_TIER_UNAVAILABLE


def _check_undeclared_workspace_changes(
    obs: Any,
    *,
    allowed_created: frozenset[str] = frozenset(),
    allowed_modified: frozenset[str] = frozenset(),
    allowed_deleted: frozenset[str] = frozenset(),
) -> list[str]:
    """Detect any file created, modified, or deleted outside declared sets."""
    before = getattr(obs, "workspace_before", None) or {}
    after = getattr(obs, "workspace_after", None) or {}
    if not before and not after:
        return []
    before_keys = set(before.keys())
    after_keys = set(after.keys())
    errors: list[str] = []
    for path in sorted(after_keys - before_keys):
        if path not in allowed_created:
            errors.append(f"{obs.label}: undeclared file created '{path}'")
    for path in sorted(before_keys - after_keys):
        if path not in allowed_deleted:
            errors.append(f"{obs.label}: undeclared file deleted '{path}'")
    for path in sorted(before_keys & after_keys):
        if before[path] != after[path] and path not in allowed_modified:
            errors.append(f"{obs.label}: undeclared file modified '{path}'")
    return errors


def _complete_obs(obs: Any) -> bool:
    return (
        getattr(obs, "executed", False) is True
        and getattr(obs, "timed_out", True) is False
        and type(getattr(obs, "return_code", None)) is int
    )


def _artifact_bytes(obs: Any, output_path: str) -> bytes | None:
    produced = getattr(obs, "produced_bytes", None) or {}
    if output_path and output_path in produced:
        raw = produced[output_path]
        return bytes(raw) if isinstance(raw, (bytes, bytearray)) else None
    if not output_path:
        text = getattr(obs, "stdout", "")
        if isinstance(text, str):
            return text.encode("utf-8", errors="replace")
    return None


def _check_distinct_outputs(
    per_input_digests: dict[str, str],
    *,
    require_distinct: bool,
) -> list[str]:
    if not require_distinct or len(per_input_digests) < 2:
        return []
    if len(set(per_input_digests.values())) < 2:
        return [
            "constant/hardcoded output detected across distinct inputs "
            f"({sorted(per_input_digests.keys())})"
        ]
    return []


# ---------------------------------------------------------------------------
# 1. Image Processing Oracle
# ---------------------------------------------------------------------------


def _parse_image_header(data: bytes, fmt: str) -> tuple[bool, tuple[int, int] | None, str]:
    """Validate format signature, trailer/truncation, and extract (width, height)."""
    if not data:
        return False, None, "empty image payload"
    target = fmt.lower().strip()
    if target == "png":
        if not data.startswith(_PNG_SIG):
            return False, None, "missing PNG signature"
        if len(data) < 33 or data[12:16] != b"IHDR":
            return False, None, "truncated or missing PNG IHDR chunk"
        width, height = struct.unpack(">II", data[16:24])
        if width <= 0 or height <= 0:
            return False, None, f"invalid PNG dimensions {width}x{height}"
        if _PNG_IEND not in data[-24:]:
            return False, None, "truncated PNG (missing IEND trailer)"
        return True, (width, height), ""
    if target == "bmp":
        if len(data) < 26 or data[:2] != b"BM":
            return False, None, "missing BMP header"
        declared_size = struct.unpack("<I", data[2:6])[0]
        if declared_size > len(data):
            return False, None, f"truncated BMP ({len(data)} < declared {declared_size})"
        width, height = struct.unpack("<ii", data[18:26])
        height = abs(height)
        if width <= 0 or height <= 0:
            return False, None, f"invalid BMP dimensions {width}x{height}"
        return True, (width, height), ""
    if target in {"jpg", "jpeg"}:
        if len(data) < 4 or data[:2] != b"\xff\xd8":
            return False, None, "missing JPEG SOI marker"
        if data[-2:] != b"\xff\xd9":
            return False, None, "truncated JPEG (missing EOI marker)"
        return True, None, ""
    if target in {"ppm", "pgm"}:
        header_end = 0
        tokens: list[bytes] = []
        idx = 0
        n = len(data)
        while len(tokens) < 4 and idx < n:
            while idx < n and data[idx:idx + 1] in (b" ", b"\t", b"\r", b"\n"):
                idx += 1
            if idx < n and data[idx:idx + 1] == b"#":
                while idx < n and data[idx:idx + 1] != b"\n":
                    idx += 1
                continue
            start = idx
            while idx < n and data[idx:idx + 1] not in (b" ", b"\t", b"\r", b"\n"):
                idx += 1
            if idx > start:
                tokens.append(data[start:idx])
                header_end = idx + 1
        if len(tokens) < 4 or tokens[0] not in (b"P5", b"P6"):
            return False, None, "invalid PPM/PGM header"
        try:
            width = int(tokens[1])
            height = int(tokens[2])
            maxval = int(tokens[3])
        except ValueError:
            return False, None, "non-integer PPM/PGM dimensions"
        channels = 3 if tokens[0] == b"P6" else 1
        needed = width * height * channels
        if width <= 0 or height <= 0 or maxval <= 0:
            return False, None, "non-positive PPM/PGM dimensions"
        if len(data) - header_end < needed:
            return False, None, f"truncated PPM/PGM pixel payload ({len(data) - header_end} < {needed})"
        return True, (width, height), ""
    return False, None, f"unsupported image format {fmt!r}"


class ImageOutputOracle:
    """Category 1: validate decoded/rendered image integrity and dimensions."""

    kind = ORACLE_KIND_IMAGE_OUTPUT

    def __init__(
        self,
        *,
        output_path: str,
        image_format: str = "png",
        min_bytes: int = 16,
        expected_width: int | None = None,
        expected_height: int | None = None,
        min_width: int = 1,
        min_height: int = 1,
        expected_sha256: str | None = None,
        allowed_codes: Sequence[int] = (0,),
        require_distinct_outputs: bool = True,
    ) -> None:
        if not str(output_path or "").strip():
            raise ValueError("ImageOutputOracle requires output_path")
        self.output_path = str(output_path).strip()
        self.image_format = str(image_format or "png").strip().lower()
        self.min_bytes = max(1, int(min_bytes))
        self.expected_width = expected_width
        self.expected_height = expected_height
        self.min_width = max(1, int(min_width))
        self.min_height = max(1, int(min_height))
        self.expected_sha256 = sha256_identity(expected_sha256) if expected_sha256 else ""
        self.allowed_codes = frozenset(int(c) for c in allowed_codes)
        self.require_distinct_outputs = bool(require_distinct_outputs)

    def evaluate(
        self,
        observations: list[Any],
        produced_files: dict[str, str | None],
    ) -> Any:
        from vulnagent.verification.behavior_oracle import OracleStatus, OracleVerdict

        if not observations:
            return OracleVerdict(self.kind, OracleStatus.UNKNOWN, ("no observations",))
        failed: list[str] = []
        unknown: list[str] = []
        per_input: dict[str, str] = {}

        for obs in observations:
            if not _complete_obs(obs):
                unknown.append(f"{obs.label}: incomplete observation")
                continue
            if obs.return_code not in self.allowed_codes:
                failed.append(f"{obs.label}: exit code {obs.return_code} rejected")
                continue
            side_err = _check_undeclared_workspace_changes(
                obs, allowed_created=frozenset({self.output_path}),
                allowed_modified=frozenset({self.output_path}),
            )
            if side_err:
                failed.extend(side_err)
                continue
            raw = _artifact_bytes(obs, self.output_path)
            if raw is None:
                failed.append(f"{obs.label}: missing image artifact '{self.output_path}'")
                continue
            if len(raw) < self.min_bytes:
                failed.append(f"{obs.label}: image too small ({len(raw)} < {self.min_bytes})")
                continue
            ok, dims, err = _parse_image_header(raw, self.image_format)
            if not ok:
                failed.append(f"{obs.label}: {err}")
                continue
            if dims is not None:
                w, h = dims
                if self.expected_width is not None and w != self.expected_width:
                    failed.append(f"{obs.label}: width {w} != {self.expected_width}")
                if self.expected_height is not None and h != self.expected_height:
                    failed.append(f"{obs.label}: height {h} != {self.expected_height}")
                if w < self.min_width or h < self.min_height:
                    failed.append(f"{obs.label}: dims {w}x{h} below min {self.min_width}x{self.min_height}")
            digest = hashlib.sha256(raw).hexdigest()
            if self.expected_sha256 and digest != self.expected_sha256:
                failed.append(f"{obs.label}: image sha256 mismatch")
            if getattr(obs, "input_id", ""):
                per_input[obs.input_id] = digest

        failed.extend(_check_distinct_outputs(per_input, require_distinct=self.require_distinct_outputs))
        if failed:
            return OracleVerdict(self.kind, OracleStatus.FAIL, tuple(failed + unknown))
        if unknown:
            return OracleVerdict(self.kind, OracleStatus.UNKNOWN, tuple(unknown))
        return OracleVerdict(
            self.kind, OracleStatus.PASS,
            (f"all {len(observations)} image output(s) verified ({self.image_format})",),
        )


# ---------------------------------------------------------------------------
# 2. Structured XML Parsing Oracle
# ---------------------------------------------------------------------------


class XmlOutputOracle:
    """Category 2: validate XML well-formedness, structure, paths, and text."""

    kind = ORACLE_KIND_XML_OUTPUT

    def __init__(
        self,
        *,
        expected_root_tag: str = "",
        required_paths: Sequence[str] = (),
        expected_text: Mapping[str, str] | None = None,
        expected_attrs: Mapping[str, Mapping[str, str]] | None = None,
        min_elements: int = 1,
        output_path: str = "",
        allowed_codes: Sequence[int] = (0,),
        require_distinct_outputs: bool = True,
    ) -> None:
        if not expected_root_tag and not required_paths and not expected_text:
            raise ValueError("XmlOutputOracle requires expected_root_tag, required_paths, or expected_text")
        self.expected_root_tag = str(expected_root_tag or "").strip()
        self.required_paths = tuple(str(p).strip() for p in required_paths if str(p).strip())
        self.expected_text = {str(k): str(v) for k, v in (expected_text or {}).items()}
        self.expected_attrs = {
            str(k): {str(ak): str(av) for ak, av in v.items()}
            for k, v in (expected_attrs or {}).items()
            if isinstance(v, Mapping)
        }
        self.min_elements = max(1, int(min_elements))
        self.output_path = str(output_path or "").strip()
        self.allowed_codes = frozenset(int(c) for c in allowed_codes)
        self.require_distinct_outputs = bool(require_distinct_outputs)

    def evaluate(self, observations: list[Any], produced_files: dict[str, str | None]) -> Any:
        from vulnagent.verification.behavior_oracle import OracleStatus, OracleVerdict

        if not observations:
            return OracleVerdict(self.kind, OracleStatus.UNKNOWN, ("no observations",))
        failed: list[str] = []
        unknown: list[str] = []
        per_input: dict[str, str] = {}
        allowed_files = frozenset({self.output_path}) if self.output_path else frozenset()

        for obs in observations:
            if not _complete_obs(obs):
                unknown.append(f"{obs.label}: incomplete observation")
                continue
            if obs.return_code not in self.allowed_codes:
                failed.append(f"{obs.label}: exit code {obs.return_code} rejected")
                continue
            side_err = _check_undeclared_workspace_changes(
                obs, allowed_created=allowed_files, allowed_modified=allowed_files,
            )
            if side_err:
                failed.extend(side_err)
                continue
            raw = _artifact_bytes(obs, self.output_path)
            if raw is None or not raw.strip():
                failed.append(f"{obs.label}: empty XML output")
                continue
            try:
                root = ET.fromstring(raw.decode("utf-8", errors="strict"))
            except (UnicodeDecodeError, ET.ParseError) as exc:
                failed.append(f"{obs.label}: malformed/truncated XML ({exc})")
                continue
            if self.expected_root_tag and root.tag != self.expected_root_tag:
                failed.append(f"{obs.label}: root tag {root.tag!r} != {self.expected_root_tag!r}")
            node_count = sum(1 for _ in root.iter())
            if node_count < self.min_elements:
                failed.append(f"{obs.label}: element count {node_count} < {self.min_elements}")
            for path in self.required_paths:
                if root.find(path) is None:
                    failed.append(f"{obs.label}: missing required XML path '{path}'")
            for path, want in self.expected_text.items():
                el = root if path == "." else root.find(path)
                if el is None:
                    failed.append(f"{obs.label}: missing XML path '{path}'")
                elif (el.text or "").strip() != want:
                    failed.append(f"{obs.label}: XML '{path}' text {(el.text or '').strip()!r} != {want!r}")
            for path, attrs in self.expected_attrs.items():
                el = root if path == "." else root.find(path)
                if el is None:
                    failed.append(f"{obs.label}: missing XML path '{path}' for attrs")
                    continue
                for ak, av in attrs.items():
                    if el.attrib.get(ak) != av:
                        failed.append(f"{obs.label}: XML '{path}' @{ak}={el.attrib.get(ak)!r} != {av!r}")
            if getattr(obs, "input_id", ""):
                per_input[obs.input_id] = hashlib.sha256(raw).hexdigest()

        failed.extend(_check_distinct_outputs(per_input, require_distinct=self.require_distinct_outputs))
        if failed:
            return OracleVerdict(self.kind, OracleStatus.FAIL, tuple(failed + unknown))
        if unknown:
            return OracleVerdict(self.kind, OracleStatus.UNKNOWN, tuple(unknown))
        return OracleVerdict(
            self.kind, OracleStatus.PASS,
            (f"all {len(observations)} XML output(s) verified",),
        )


# ---------------------------------------------------------------------------
# 3. Archive / Compression Oracle
# ---------------------------------------------------------------------------


class ArchiveOutputOracle:
    """Category 3: validate ZIP/TAR archive integrity, members, and digests."""

    kind = ORACLE_KIND_ARCHIVE_OUTPUT

    def __init__(
        self,
        *,
        output_path: str,
        archive_format: str = "zip",
        required_members: Sequence[str] = (),
        expected_member_sha256: Mapping[str, str] | None = None,
        min_entries: int = 1,
        forbid_path_traversal: bool = True,
        allowed_codes: Sequence[int] = (0,),
        require_distinct_outputs: bool = True,
    ) -> None:
        if not str(output_path or "").strip():
            raise ValueError("ArchiveOutputOracle requires output_path")
        self.output_path = str(output_path).strip()
        self.archive_format = str(archive_format or "zip").strip().lower()
        self.required_members = tuple(str(m) for m in required_members)
        self.expected_member_sha256 = {
            str(k): sha256_identity(v) for k, v in (expected_member_sha256 or {}).items()
        }
        self.min_entries = max(1, int(min_entries))
        self.forbid_path_traversal = bool(forbid_path_traversal)
        self.allowed_codes = frozenset(int(c) for c in allowed_codes)
        self.require_distinct_outputs = bool(require_distinct_outputs)

    def _read_members(self, raw: bytes) -> tuple[dict[str, bytes] | None, str]:
        if not raw:
            return None, "empty archive"
        if self.archive_format == "zip":
            try:
                with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
                    bad = zf.testzip()
                    if bad is not None:
                        return None, f"corrupt ZIP member '{bad}'"
                    out: dict[str, bytes] = {}
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        out[info.filename] = zf.read(info.filename)
                    return out, ""
            except (zipfile.BadZipFile, EOFError, OSError, ValueError) as exc:
                return None, f"invalid/truncated ZIP ({exc})"
        if self.archive_format in {"tar", "tar.gz", "tgz"}:
            mode = "r:gz" if self.archive_format in {"tar.gz", "tgz"} else "r:"
            try:
                with tarfile.open(fileobj=io.BytesIO(raw), mode=mode) as tf:
                    out = {}
                    for member in tf.getmembers():
                        if not member.isfile():
                            continue
                        fh = tf.extractfile(member)
                        if fh is None:
                            return None, f"unreadable TAR member '{member.name}'"
                        data = fh.read()
                        if len(data) != member.size:
                            return None, f"truncated TAR member '{member.name}'"
                        out[member.name] = data
                    return out, ""
            except (tarfile.TarError, EOFError, OSError, ValueError) as exc:
                return None, f"invalid/truncated TAR ({exc})"
        return None, f"unsupported archive format {self.archive_format!r}"

    def evaluate(self, observations: list[Any], produced_files: dict[str, str | None]) -> Any:
        from vulnagent.verification.behavior_oracle import OracleStatus, OracleVerdict

        if not observations:
            return OracleVerdict(self.kind, OracleStatus.UNKNOWN, ("no observations",))
        failed: list[str] = []
        unknown: list[str] = []
        per_input: dict[str, str] = {}

        for obs in observations:
            if not _complete_obs(obs):
                unknown.append(f"{obs.label}: incomplete observation")
                continue
            if obs.return_code not in self.allowed_codes:
                failed.append(f"{obs.label}: exit code {obs.return_code} rejected")
                continue
            side_err = _check_undeclared_workspace_changes(
                obs, allowed_created=frozenset({self.output_path}),
                allowed_modified=frozenset({self.output_path}),
            )
            if side_err:
                failed.extend(side_err)
                continue
            raw = _artifact_bytes(obs, self.output_path)
            if raw is None:
                failed.append(f"{obs.label}: missing archive '{self.output_path}'")
                continue
            members, err = self._read_members(raw)
            if members is None:
                failed.append(f"{obs.label}: {err}")
                continue
            if len(members) < self.min_entries:
                failed.append(f"{obs.label}: archive entry count {len(members)} < {self.min_entries}")
            if self.forbid_path_traversal:
                for name in members:
                    norm = name.replace("\\", "/")
                    if norm.startswith("/") or ".." in norm.split("/"):
                        failed.append(f"{obs.label}: unsafe archive path '{name}'")
            for req in self.required_members:
                if req not in members:
                    failed.append(f"{obs.label}: missing required member '{req}'")
            for req, want_sha in self.expected_member_sha256.items():
                if req not in members:
                    failed.append(f"{obs.label}: missing member '{req}' for sha256 check")
                    continue
                if not want_sha:
                    unknown.append(f"{obs.label}: declared sha256 for '{req}' is invalid")
                    continue
                actual = hashlib.sha256(members[req]).hexdigest()
                if actual != want_sha:
                    failed.append(f"{obs.label}: member '{req}' digest mismatch")
            if getattr(obs, "input_id", ""):
                per_input[obs.input_id] = hashlib.sha256(raw).hexdigest()

        failed.extend(_check_distinct_outputs(per_input, require_distinct=self.require_distinct_outputs))
        if failed:
            return OracleVerdict(self.kind, OracleStatus.FAIL, tuple(failed + unknown))
        if unknown:
            return OracleVerdict(self.kind, OracleStatus.UNKNOWN, tuple(unknown))
        return OracleVerdict(
            self.kind, OracleStatus.PASS,
            (f"all {len(observations)} archive output(s) verified ({self.archive_format})",),
        )


# ---------------------------------------------------------------------------
# 4. Document Processing Oracle
# ---------------------------------------------------------------------------


class DocumentOutputOracle:
    """Category 4: validate PDF or structured document integrity & sections."""

    kind = ORACLE_KIND_DOCUMENT_OUTPUT

    def __init__(
        self,
        *,
        document_format: str = "pdf",
        output_path: str = "",
        min_bytes: int = 32,
        min_pages: int = 1,
        required_markers: Sequence[str] = (),
        forbidden_markers: Sequence[str] = (),
        allowed_codes: Sequence[int] = (0,),
        require_distinct_outputs: bool = True,
    ) -> None:
        self.document_format = str(document_format or "pdf").strip().lower()
        self.output_path = str(output_path or "").strip()
        self.min_bytes = max(1, int(min_bytes))
        self.min_pages = max(1, int(min_pages))
        self.required_markers = tuple(str(m) for m in required_markers if str(m))
        self.forbidden_markers = tuple(str(m) for m in forbidden_markers if str(m))
        self.allowed_codes = frozenset(int(c) for c in allowed_codes)
        self.require_distinct_outputs = bool(require_distinct_outputs)

    def evaluate(self, observations: list[Any], produced_files: dict[str, str | None]) -> Any:
        from vulnagent.verification.behavior_oracle import OracleStatus, OracleVerdict

        if not observations:
            return OracleVerdict(self.kind, OracleStatus.UNKNOWN, ("no observations",))
        failed: list[str] = []
        unknown: list[str] = []
        per_input: dict[str, str] = {}
        allowed_files = frozenset({self.output_path}) if self.output_path else frozenset()

        for obs in observations:
            if not _complete_obs(obs):
                unknown.append(f"{obs.label}: incomplete observation")
                continue
            if obs.return_code not in self.allowed_codes:
                failed.append(f"{obs.label}: exit code {obs.return_code} rejected")
                continue
            side_err = _check_undeclared_workspace_changes(
                obs, allowed_created=allowed_files, allowed_modified=allowed_files,
            )
            if side_err:
                failed.extend(side_err)
                continue
            raw = _artifact_bytes(obs, self.output_path)
            if raw is None or len(raw) < self.min_bytes:
                failed.append(
                    f"{obs.label}: document missing or too small "
                    f"({0 if raw is None else len(raw)} < {self.min_bytes})"
                )
                continue
            text = raw.decode("latin-1", errors="replace")
            if self.document_format == "pdf":
                if not raw.startswith(b"%PDF-"):
                    failed.append(f"{obs.label}: missing %PDF- header")
                if b"%%EOF" not in raw[-64:]:
                    failed.append(f"{obs.label}: truncated PDF (missing %%EOF trailer)")
                pages = text.count("/Type /Page") - text.count("/Type /Pages")
                if pages < self.min_pages:
                    failed.append(f"{obs.label}: PDF page count {pages} < {self.min_pages}")
            for marker in self.required_markers:
                if marker not in text:
                    failed.append(f"{obs.label}: missing required document marker {marker!r}")
            for bad in self.forbidden_markers:
                if bad in text:
                    failed.append(f"{obs.label}: forbidden document marker {bad!r} present")
            if getattr(obs, "input_id", ""):
                per_input[obs.input_id] = hashlib.sha256(raw).hexdigest()

        failed.extend(_check_distinct_outputs(per_input, require_distinct=self.require_distinct_outputs))
        if failed:
            return OracleVerdict(self.kind, OracleStatus.FAIL, tuple(failed + unknown))
        if unknown:
            return OracleVerdict(self.kind, OracleStatus.UNKNOWN, tuple(unknown))
        return OracleVerdict(
            self.kind, OracleStatus.PASS,
            (f"all {len(observations)} document output(s) verified ({self.document_format})",),
        )


# ---------------------------------------------------------------------------
# 5. Data Transformation / Serialization Oracle
# ---------------------------------------------------------------------------


class DataTransformOracle:
    """Category 5: verify input->output data conversion invariants & sensitivity."""

    kind = ORACLE_KIND_DATA_TRANSFORM

    def __init__(
        self,
        *,
        output_format: str = "csv",
        output_path: str = "",
        required_columns: Sequence[str] = (),
        min_rows: int = 1,
        expected_by_input: Mapping[str, Mapping[str, Any]] | None = None,
        min_bytes: int = 1,
        allowed_codes: Sequence[int] = (0,),
        require_distinct_outputs: bool = True,
    ) -> None:
        self.output_format = str(output_format or "csv").strip().lower()
        self.output_path = str(output_path or "").strip()
        self.required_columns = tuple(str(c) for c in required_columns)
        self.min_rows = max(0, int(min_rows))
        self.expected_by_input = {
            str(k): dict(v) for k, v in (expected_by_input or {}).items()
            if isinstance(v, Mapping)
        }
        self.min_bytes = max(1, int(min_bytes))
        self.allowed_codes = frozenset(int(c) for c in allowed_codes)
        self.require_distinct_outputs = bool(require_distinct_outputs)

    def evaluate(self, observations: list[Any], produced_files: dict[str, str | None]) -> Any:
        from vulnagent.verification.behavior_oracle import OracleStatus, OracleVerdict

        if not observations:
            return OracleVerdict(self.kind, OracleStatus.UNKNOWN, ("no observations",))
        failed: list[str] = []
        unknown: list[str] = []
        per_input: dict[str, str] = {}
        allowed_files = frozenset({self.output_path}) if self.output_path else frozenset()

        for obs in observations:
            if not _complete_obs(obs):
                unknown.append(f"{obs.label}: incomplete observation")
                continue
            if obs.return_code not in self.allowed_codes:
                failed.append(f"{obs.label}: exit code {obs.return_code} rejected")
                continue
            side_err = _check_undeclared_workspace_changes(
                obs, allowed_created=allowed_files, allowed_modified=allowed_files,
            )
            if side_err:
                failed.extend(side_err)
                continue
            raw = _artifact_bytes(obs, self.output_path)
            if raw is None or len(raw) < self.min_bytes:
                failed.append(f"{obs.label}: empty/missing transform output")
                continue
            text = raw.decode("utf-8", errors="replace")
            if self.output_format == "csv":
                rows = list(csv.DictReader(io.StringIO(text)))
                reader_fields = csv.DictReader(io.StringIO(text)).fieldnames or []
                for col in self.required_columns:
                    if col not in reader_fields:
                        failed.append(f"{obs.label}: missing CSV column '{col}'")
                if len(rows) < self.min_rows:
                    failed.append(f"{obs.label}: CSV row count {len(rows)} < {self.min_rows}")
                if any(None in row or any(v is None for v in row.values()) for row in rows):
                    failed.append(f"{obs.label}: truncated or ragged CSV row")
            elif self.output_format == "json":
                try:
                    parsed = json.loads(text)
                except ValueError as exc:
                    failed.append(f"{obs.label}: invalid JSON transform output ({exc})")
                    continue
                if isinstance(parsed, dict):
                    for col in self.required_columns:
                        if col not in parsed:
                            failed.append(f"{obs.label}: missing JSON key '{col}'")
                elif isinstance(parsed, list):
                    if len(parsed) < self.min_rows:
                        failed.append(f"{obs.label}: JSON array len {len(parsed)} < {self.min_rows}")
                else:
                    failed.append(f"{obs.label}: unexpected JSON root type")

            inp = getattr(obs, "input_id", "")
            if inp and inp in self.expected_by_input:
                exp = self.expected_by_input[inp]
                if "exact_sha256" in exp:
                    if hashlib.sha256(raw).hexdigest() != sha256_identity(exp["exact_sha256"]):
                        failed.append(f"{obs.label}: transform digest mismatch for '{inp}'")
                for sub in exp.get("required_substrings", ()):
                    if str(sub) not in text:
                        failed.append(f"{obs.label}: missing expected value {sub!r} for '{inp}'")
            if inp:
                per_input[inp] = hashlib.sha256(raw).hexdigest()

        failed.extend(_check_distinct_outputs(per_input, require_distinct=self.require_distinct_outputs))
        if failed:
            return OracleVerdict(self.kind, OracleStatus.FAIL, tuple(failed + unknown))
        if unknown:
            return OracleVerdict(self.kind, OracleStatus.UNKNOWN, tuple(unknown))
        return OracleVerdict(
            self.kind, OracleStatus.PASS,
            (f"all {len(observations)} data transform output(s) verified ({self.output_format})",),
        )


# ---------------------------------------------------------------------------
# 6. CLI Program with Declared Side-Effects & Undeclared Mutation Guard
# ---------------------------------------------------------------------------


class CliSideEffectOracle:
    """Category 6: verify CLI output + declared side effects, ban undeclared writes."""

    kind = ORACLE_KIND_CLI_SIDE_EFFECT

    def __init__(
        self,
        *,
        allowed_codes: Sequence[int] = (0,),
        required_stdout_substrings: Sequence[str] = (),
        forbidden_stdout_substrings: Sequence[str] = (),
        forbidden_stderr_substrings: Sequence[str] = (),
        min_stdout_bytes: int = 0,
        declared_created_files: Sequence[str] = (),
        declared_modified_files: Sequence[str] = (),
        declared_deleted_files: Sequence[str] = (),
        expected_file_substrings: Mapping[str, Sequence[str]] | None = None,
        forbid_undeclared_writes: bool = True,
        require_distinct_outputs: bool = True,
    ) -> None:
        self.allowed_codes = frozenset(int(c) for c in allowed_codes)
        self.required_stdout_substrings = tuple(str(s) for s in required_stdout_substrings)
        self.forbidden_stdout_substrings = tuple(str(s) for s in forbidden_stdout_substrings)
        self.forbidden_stderr_substrings = tuple(str(s) for s in forbidden_stderr_substrings)
        self.min_stdout_bytes = max(0, int(min_stdout_bytes))
        self.declared_created = frozenset(str(p) for p in declared_created_files)
        self.declared_modified = frozenset(str(p) for p in declared_modified_files)
        self.declared_deleted = frozenset(str(p) for p in declared_deleted_files)
        self.expected_file_substrings = {
            str(k): tuple(str(x) for x in v)
            for k, v in (expected_file_substrings or {}).items()
        }
        self.forbid_undeclared_writes = bool(forbid_undeclared_writes)
        self.require_distinct_outputs = bool(require_distinct_outputs)

    def evaluate(self, observations: list[Any], produced_files: dict[str, str | None]) -> Any:
        from vulnagent.verification.behavior_oracle import OracleStatus, OracleVerdict

        if not observations:
            return OracleVerdict(self.kind, OracleStatus.UNKNOWN, ("no observations",))
        failed: list[str] = []
        unknown: list[str] = []
        per_input: dict[str, str] = {}

        for obs in observations:
            if not _complete_obs(obs):
                unknown.append(f"{obs.label}: incomplete observation")
                continue
            if obs.return_code not in self.allowed_codes:
                failed.append(f"{obs.label}: exit code {obs.return_code} rejected")
                continue
            stdout = obs.stdout or ""
            stderr = obs.stderr or ""
            if len(stdout.encode("utf-8")) < self.min_stdout_bytes:
                failed.append(f"{obs.label}: stdout too short ({len(stdout)} < {self.min_stdout_bytes})")
            for req in self.required_stdout_substrings:
                if req not in stdout:
                    failed.append(f"{obs.label}: missing required stdout substring {req!r}")
            for bad in self.forbidden_stdout_substrings:
                if bad in stdout:
                    failed.append(f"{obs.label}: forbidden stdout substring {bad!r}")
            for bad in self.forbidden_stderr_substrings:
                if bad in stderr:
                    failed.append(f"{obs.label}: forbidden stderr substring {bad!r}")

            if self.forbid_undeclared_writes:
                failed.extend(_check_undeclared_workspace_changes(
                    obs,
                    allowed_created=self.declared_created,
                    allowed_modified=self.declared_modified,
                    allowed_deleted=self.declared_deleted,
                ))

            after = getattr(obs, "workspace_after", None) or {}
            produced = getattr(obs, "produced_bytes", None) or {}
            for req_file in sorted(self.declared_created):
                if req_file not in after and req_file not in produced and req_file not in produced_files:
                    failed.append(f"{obs.label}: declared output file '{req_file}' was not created")
            for req_file, subs in self.expected_file_substrings.items():
                raw = _artifact_bytes(obs, req_file)
                if raw is None:
                    failed.append(f"{obs.label}: expected file '{req_file}' content unavailable")
                    continue
                content = raw.decode("utf-8", errors="replace")
                for sub in subs:
                    if sub not in content:
                        failed.append(f"{obs.label}: file '{req_file}' missing {sub!r}")

            if getattr(obs, "input_id", ""):
                h = hashlib.sha256()
                h.update(stdout.encode("utf-8", errors="replace"))
                for key in sorted(produced.keys()):
                    h.update(key.encode("utf-8"))
                    h.update(bytes(produced[key]))
                per_input[obs.input_id] = h.hexdigest()

        failed.extend(_check_distinct_outputs(per_input, require_distinct=self.require_distinct_outputs))
        if failed:
            return OracleVerdict(self.kind, OracleStatus.FAIL, tuple(failed + unknown))
        if unknown:
            return OracleVerdict(self.kind, OracleStatus.UNKNOWN, tuple(unknown))
        return OracleVerdict(
            self.kind, OracleStatus.PASS,
            (f"all {len(observations)} CLI side-effect observation(s) verified",),
        )


class ExecutionProfileOracle:
    """Per-input dynamic execution-path preservation oracle for C/C++ library fuzzers.

    Consumes structured ``arvo-behavioral-profile/1`` JSON emitted on stdout
    (from libFuzzer ``-runs=0 -print_coverage=1`` or AFL ``afl-showmap -m none``)
    and verifies against the pre-patch vulnerable baseline that:
      * the patched binary executed cleanly with zero sanitizer errors;
      * legal-input covered edges / functions / ``cov`` / ``ft`` did not collapse
        (catches parser-disabling ``return 0;`` pseudo-fixes that exit 0);
      * baseline library functions executed on this legal input remain covered;
      * distinct legal inputs yield distinct execution profiles.
    """

    kind = ORACLE_KIND_EXECUTION_PROFILE

    def __init__(
        self,
        *,
        driver_mode: str = "",
        min_covered_edges: int = 1,
        min_covered_funcs: int = 0,
        min_cov: int = 0,
        min_ft: int = 0,
        baseline_functions: Sequence[str] = (),
        min_retained_func_ratio: float = 0.75,
        allowed_codes: Sequence[int] = (0,),
        require_distinct_outputs: bool = True,
    ) -> None:
        self.driver_mode = str(driver_mode or "").strip()
        self.min_covered_edges = max(0, int(min_covered_edges))
        self.min_covered_funcs = max(0, int(min_covered_funcs))
        self.min_cov = max(0, int(min_cov))
        self.min_ft = max(0, int(min_ft))
        self.baseline_functions = tuple(sorted({str(f).strip() for f in baseline_functions if str(f).strip()}))
        self.min_retained_func_ratio = max(0.0, min(1.0, float(min_retained_func_ratio)))
        self.allowed_codes = frozenset(int(c) for c in allowed_codes)
        self.require_distinct_outputs = bool(require_distinct_outputs)

    def evaluate(
        self,
        observations: Sequence[Any],
        produced_files: Mapping[str, str | None] | None = None,
    ) -> Any:
        from vulnagent.verification.behavior_oracle import OracleStatus, OracleVerdict

        if not observations:
            return OracleVerdict(self.kind, OracleStatus.UNKNOWN, ("no execution observations",))

        failed: list[str] = []
        unknown: list[str] = []
        per_input: dict[str, str] = {}

        def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            out: dict[str, Any] = {}
            for k, v in pairs:
                if k in out:
                    raise ValueError(f"duplicate JSON key: {k!r}")
                out[k] = v
            return out

        for obs in observations:
            if not getattr(obs, "executed", False):
                unknown.append(f"{obs.label}: process did not execute")
                continue
            if getattr(obs, "timed_out", False):
                unknown.append(f"{obs.label}: timed out")
                continue
            rc = getattr(obs, "return_code", None)
            if type(rc) is not int or rc not in self.allowed_codes:
                failed.append(f"{obs.label}: return_code={rc} not in {sorted(self.allowed_codes)}")
                continue
            raw_stdout = str(getattr(obs, "stdout", "") or "").strip()
            if not raw_stdout:
                failed.append(f"{obs.label}: empty behavioral profile stdout")
                continue
            try:
                payload = json.loads(
                    raw_stdout,
                    object_pairs_hook=_reject_dup_keys,
                    parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"non-finite JSON constant: {c}")),
                )
            except ValueError as exc:
                failed.append(f"{obs.label}: malformed profile JSON ({exc})")
                continue
            if not isinstance(payload, dict) or payload.get("schema") != "arvo-behavioral-profile/1":
                failed.append(f"{obs.label}: unexpected behavioral profile schema")
                continue
            if type(payload.get("exit_code")) is not int or payload["exit_code"] != rc:
                failed.append(f"{obs.label}: profile exit code contradicts observation")
                continue
            if payload.get("sanitizer_clean") is not True:
                failed.append(f"{obs.label}: sanitizer_clean is not true")
                continue
            if self.driver_mode and str(payload.get("driver_mode") or "") != self.driver_mode:
                failed.append(
                    f"{obs.label}: driver_mode {payload.get('driver_mode')!r} != {self.driver_mode!r}"
                )
                continue

            prof_sha = sha256_identity(payload.get("profile_sha256"))
            if not prof_sha:
                failed.append(f"{obs.label}: missing valid 64-hex profile_sha256")
                continue

            edges = payload.get("covered_edge_count")
            funcs = payload.get("covered_func_count")
            cov = payload.get("cov")
            ft = payload.get("ft")
            functions = payload.get("covered_functions")
            if (not all(type(v) is int and v >= 0 for v in (cov, ft, funcs, edges))
                    or not isinstance(functions, list)
                    or not all(isinstance(name, str) and name.strip() for name in functions)
                    or len(set(functions)) != len(functions)
                    or len(functions) != min(funcs, 500)):
                failed.append(f"{obs.label}: malformed profile counters or function list")
                continue
            if type(edges) is not int or edges < self.min_covered_edges:
                failed.append(
                    f"{obs.label}: covered_edge_count={edges} < min_covered_edges={self.min_covered_edges}"
                )
                continue
            if self.min_covered_funcs > 0 and (type(funcs) is not int or funcs < self.min_covered_funcs):
                failed.append(
                    f"{obs.label}: covered_func_count={funcs} < min_covered_funcs={self.min_covered_funcs}"
                )
                continue
            if self.min_cov > 0 and (type(cov) is not int or cov < self.min_cov):
                failed.append(f"{obs.label}: cov={cov} < min_cov={self.min_cov}")
                continue
            if self.min_ft > 0 and (type(ft) is not int or ft < self.min_ft):
                failed.append(f"{obs.label}: ft={ft} < min_ft={self.min_ft}")
                continue

            if self.baseline_functions:
                obs_funcs = payload.get("covered_functions")
                if not isinstance(obs_funcs, list):
                    failed.append(f"{obs.label}: missing covered_functions list")
                    continue
                obs_set = {str(x).strip() for x in obs_funcs if str(x).strip()}
                retained = len(obs_set & set(self.baseline_functions)) / len(self.baseline_functions)
                if retained < self.min_retained_func_ratio:
                    failed.append(
                        f"{obs.label}: retained_func_ratio={retained:.3f} < {self.min_retained_func_ratio:.3f}"
                    )
                    continue

            input_id = str(getattr(obs, "input_id", "") or "").strip()
            if self.require_distinct_outputs and len(observations) > 1 and (
                not input_id or input_id in per_input
            ):
                failed.append(f"{obs.label}: missing or repeated profile input identity")
            if input_id:
                per_input[input_id] = prof_sha

        failed.extend(_check_distinct_outputs(per_input, require_distinct=self.require_distinct_outputs))
        if failed:
            return OracleVerdict(self.kind, OracleStatus.FAIL, tuple(failed + unknown))
        if unknown:
            return OracleVerdict(self.kind, OracleStatus.UNKNOWN, tuple(unknown))
        return OracleVerdict(
            self.kind,
            OracleStatus.PASS,
            (f"all {len(observations)} execution-profile behavioral observation(s) verified",),
        )


def build_semantic_oracle(spec: Mapping[str, Any]) -> Any:
    """Instantiate one of the six semantic behavior oracles from a JSON spec."""
    kind = str(spec.get("oracle_type") or spec.get("kind") or "").strip().lower()
    if kind == ORACLE_KIND_IMAGE_OUTPUT:
        return ImageOutputOracle(
            output_path=str(spec.get("output_path") or spec.get("path") or ""),
            image_format=str(spec.get("image_format") or spec.get("format") or "png"),
            min_bytes=int(spec.get("min_bytes", 16)),
            expected_width=spec.get("expected_width"),
            expected_height=spec.get("expected_height"),
            min_width=int(spec.get("min_width", 1)),
            min_height=int(spec.get("min_height", 1)),
            expected_sha256=spec.get("expected_sha256"),
            allowed_codes=spec.get("allowed_codes") or (0,),
            require_distinct_outputs=bool(spec.get("require_distinct_outputs", True)),
        )
    if kind == ORACLE_KIND_XML_OUTPUT:
        return XmlOutputOracle(
            expected_root_tag=str(spec.get("expected_root_tag") or ""),
            required_paths=spec.get("required_paths") or (),
            expected_text=spec.get("expected_text"),
            expected_attrs=spec.get("expected_attrs"),
            min_elements=int(spec.get("min_elements", 1)),
            output_path=str(spec.get("output_path") or ""),
            allowed_codes=spec.get("allowed_codes") or (0,),
            require_distinct_outputs=bool(spec.get("require_distinct_outputs", True)),
        )
    if kind == ORACLE_KIND_ARCHIVE_OUTPUT:
        return ArchiveOutputOracle(
            output_path=str(spec.get("output_path") or spec.get("path") or ""),
            archive_format=str(spec.get("archive_format") or spec.get("format") or "zip"),
            required_members=spec.get("required_members") or (),
            expected_member_sha256=spec.get("expected_member_sha256"),
            min_entries=int(spec.get("min_entries", 1)),
            forbid_path_traversal=bool(spec.get("forbid_path_traversal", True)),
            allowed_codes=spec.get("allowed_codes") or (0,),
            require_distinct_outputs=bool(spec.get("require_distinct_outputs", True)),
        )
    if kind == ORACLE_KIND_DOCUMENT_OUTPUT:
        return DocumentOutputOracle(
            document_format=str(spec.get("document_format") or spec.get("format") or "pdf"),
            output_path=str(spec.get("output_path") or ""),
            min_bytes=int(spec.get("min_bytes", 32)),
            min_pages=int(spec.get("min_pages", 1)),
            required_markers=spec.get("required_markers") or (),
            forbidden_markers=spec.get("forbidden_markers") or (),
            allowed_codes=spec.get("allowed_codes") or (0,),
            require_distinct_outputs=bool(spec.get("require_distinct_outputs", True)),
        )
    if kind == ORACLE_KIND_DATA_TRANSFORM:
        return DataTransformOracle(
            output_format=str(spec.get("output_format") or spec.get("format") or "csv"),
            output_path=str(spec.get("output_path") or ""),
            required_columns=spec.get("required_columns") or (),
            min_rows=int(spec.get("min_rows", 1)),
            expected_by_input=spec.get("expected_by_input"),
            min_bytes=int(spec.get("min_bytes", 1)),
            allowed_codes=spec.get("allowed_codes") or (0,),
            require_distinct_outputs=bool(spec.get("require_distinct_outputs", True)),
        )
    if kind == ORACLE_KIND_CLI_SIDE_EFFECT:
        return CliSideEffectOracle(
            allowed_codes=spec.get("allowed_codes") or (0,),
            required_stdout_substrings=spec.get("required_stdout_substrings") or (),
            forbidden_stdout_substrings=spec.get("forbidden_stdout_substrings") or (),
            forbidden_stderr_substrings=spec.get("forbidden_stderr_substrings") or (),
            min_stdout_bytes=int(spec.get("min_stdout_bytes", 0)),
            declared_created_files=spec.get("declared_created_files") or (),
            declared_modified_files=spec.get("declared_modified_files") or (),
            declared_deleted_files=spec.get("declared_deleted_files") or (),
            expected_file_substrings=spec.get("expected_file_substrings"),
            forbid_undeclared_writes=bool(spec.get("forbid_undeclared_writes", True)),
            require_distinct_outputs=bool(spec.get("require_distinct_outputs", True)),
        )
    if kind == ORACLE_KIND_EXECUTION_PROFILE:
        return ExecutionProfileOracle(
            driver_mode=str(spec.get("driver_mode") or ""),
            min_covered_edges=int(spec.get("min_covered_edges", 1)),
            min_covered_funcs=int(spec.get("min_covered_funcs", 0)),
            min_cov=int(spec.get("min_cov", 0)),
            min_ft=int(spec.get("min_ft", 0)),
            baseline_functions=spec.get("baseline_functions") or (),
            min_retained_func_ratio=float(spec.get("min_retained_func_ratio", 0.75)),
            allowed_codes=spec.get("allowed_codes") or (0,),
            require_distinct_outputs=bool(spec.get("require_distinct_outputs", True)),
        )
    raise ValueError(f"unknown semantic behavior oracle type: {kind!r}")
