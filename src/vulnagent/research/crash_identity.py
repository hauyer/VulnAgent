"""Stage A: immutable cross-version crash & harness identity.

Problem this module solves (course guide 2026-10-18, stage A / §2.2 item 7):
an early crash used to be re-routed to whatever harness happened to be *active*
at verification time.  Multiple harness improvements reused a fixed
``ep1_version`` seal location, re-sealing deleted the old snapshot before
copying, and crash inputs were later rebound to the final active harness -- so
an early sealed crash could be replayed against the wrong harness/build.

Every object here binds ONCE and is never rewritten:

* an :class:`EpisodeIdentity` gives each episode a unique ``episode_id`` and a
  monotonically increasing ``attempt_id`` (never a fixed ``ep1`` alias);
* a harness version directory is content-addressed as
  ``harness__{run_id}__{episode_id}__{harness_sha256[:16]}``; the legacy
  ``harness-v{N}`` layout stays readable and is flagged ``legacy=True``;
* :class:`CrashIdentity` records, PER crash, the harness version, build id,
  crash-input sha256 and the raw discovery-log sha256 that produced it.  Merging
  ep1/ep2 crashes keeps these fields verbatim -- they are never rebound to the
  final active harness;
* :func:`seal_directory` copies a directory to its immutable snapshot and RAISES
  :class:`SealConflictError` when the destination already exists.  It NEVER
  deletes the destination first -- an existing snapshot is prior evidence and
  must not be overwritten.

This module is pure: no business imports, no network, no mutable globals.  It
is an INTERNAL DTO layer -- it does NOT touch any frozen contract in
``vulnagent.contracts``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import shutil
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from vulnagent.utils.build_identity import validate_build_identity

__all__ = [
    "SealConflictError",
    "CrashIdentity",
    "EpisodeIdentity",
    "new_episode_id",
    "read_attempt_counter",
    "next_attempt_id",
    "harness_version_dir_name",
    "parse_harness_version_dir",
    "seal_directory",
    "write_crash_manifest",
    "read_crash_manifest",
    "read_legacy_harness_manifest",
    "sha256_hex",
    "IDENTITY_SCHEMA_VERSION",
]

logger = logging.getLogger(__name__)

#: Manifest /4 binds the build id to full binary, harness, build-log and
#: source-snapshot provenance. Older versions remain readable but incomplete.
IDENTITY_SCHEMA_VERSION = "stage-a/4"

_UNSAFE = re.compile(r"[^A-Za-z0-9_.-]+")
_LEGACY_DIR = re.compile(r"^harness-v(\d+)$")
_NEW_DIR = re.compile(
    r"^harness__(?P<run>[A-Za-z0-9_.-]+)__(?P<ep>[A-Za-z0-9_.-]+)__"
    r"(?P<hsha>[0-9a-f]{8,64})$"
)


def _safe(component: str) -> str:
    """Filesystem-safe, length-bounded component (posix separators flattened)."""
    return _UNSAFE.sub("_", component).strip("_.")[:48] or "x"


def sha256_hex(path: str | Path, length: int = 64) -> str:
    """Streaming sha256 hex digest of a file (binary-safe).

    Raises ``FileNotFoundError`` for a missing artifact -- a missing crash
    input / log is a build-time identity failure, never an empty digest.
    """
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"cannot hash missing identity artifact: {p}")
    digest = hashlib.sha256()
    with p.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()[:length]


class SealConflictError(RuntimeError):
    """A seal target already exists; refusing to overwrite prior evidence."""


@dataclass(frozen=True, slots=True)
class CrashIdentity:
    """Immutable per-crash identity (the stage-A binding).

    Every field records what produced THIS crash.  The harness/build/input/log
    hashes are fixed at seal time and MUST travel with the crash through ep1/ep2
    merges and into the ReplayJob -- they are never re-derived from the then
    active harness.

    Attributes:
        run_id: discovery run that produced the crash.
        episode_id: unique episode that ran the crash.
        attempt_id: monotonically increasing attempt within the run.
        harness_version: legacy numeric harness version (``v{N}``); ``-1`` when
            the harness snapshot is only content-addressed (new-style dir).
        harness_sha256: content hash of the harness source that produced it.
        harness_dir: harness snapshot directory name (new-style or legacy).
        harness_files_sha256: per-file sha256 (full digest) inside the snapshot.
        build_id: content address of the build recipe + binary identity.
        binary_sha256: full digest of the binary that produced the crash.
        build_log_sha256: full digest of the corresponding build log.
        build_command: recorded build recipe used for the binary.
        input_name: libFuzzer artifact file name.
        input_sha256: full sha256 of the crash input bytes.
        input_relpath: crash input path relative to the run workspace.
        log_sha256: full sha256 of the raw discovery round log.
        log_relpath: discovery round log path relative to the run workspace.
        source_snapshot_id: target source snapshot identity (tree hash / commit).
        fault_kind: short fault class.
        root_cause_key: crash_signature root-cause key.
        legacy: True when this identity was read from a pre-stage-A layout.
        sealed_at: UTC ISO timestamp of sealing.
    """

    run_id: str
    episode_id: str
    attempt_id: int
    harness_version: int
    harness_sha256: str
    harness_dir: str
    harness_files_sha256: dict[str, str]
    build_id: str
    input_name: str
    input_sha256: str
    input_relpath: str
    log_sha256: str
    log_relpath: str
    source_snapshot_id: str
    fault_kind: str
    root_cause_key: str
    binary_sha256: str = ""
    build_log_sha256: str = ""
    build_command: str = ""
    crash_fingerprint: str = ""
    fingerprint_kind: str = ""
    source_files_sha256: dict[str, str] = field(default_factory=dict)
    legacy: bool = False
    sealed_at: str = ""

    def to_manifest_dict(self) -> dict:
        """Serialize to the on-disk JSON manifest (utf-9, no secrets)."""
        return {
            "schema_version": IDENTITY_SCHEMA_VERSION,
            "run_id": self.run_id,
            "episode_id": self.episode_id,
            "attempt_id": self.attempt_id,
            "harness": {
                "version": self.harness_version,
                "sha256": self.harness_sha256,
                "dir": self.harness_dir,
                "files_sha256": dict(self.harness_files_sha256),
            },
            "build_id": self.build_id,
            "build": {
                "binary_sha256": self.binary_sha256,
                "build_log_sha256": self.build_log_sha256,
                "command": self.build_command,
            },
            "input": {
                "name": self.input_name,
                "sha256": self.input_sha256,
                "relpath": self.input_relpath,
            },
            "log": {"sha256": self.log_sha256, "relpath": self.log_relpath},
            "source_snapshot_id": self.source_snapshot_id,
            "sources": {"files_sha256": dict(self.source_files_sha256)},
            "fault": {
                "kind": self.fault_kind,
                "root_cause_key": self.root_cause_key,
                "crash_fingerprint": self.crash_fingerprint,
                "fingerprint_kind": self.fingerprint_kind,
            },
            "legacy": self.legacy,
            "sealed_at": self.sealed_at,
        }

    @staticmethod
    def from_manifest_dict(data: dict) -> "CrashIdentity":
        """Rebuild from a manifest dict.  Missing stage-A fields are tolerated
        and the entry is flagged ``legacy=True`` rather than fabricated."""
        h = data.get("harness") or {}
        i = data.get("input") or {}
        lg = data.get("log") or {}
        f = data.get("fault") or {}
        b = data.get("build") or {}
        sources = data.get("sources") or {}
        legacy = bool(data.get("legacy")) or not data.get("schema_version")
        return CrashIdentity(
            run_id=str(data.get("run_id", "")),
            episode_id=str(data.get("episode_id", "")),
            attempt_id=int(data.get("attempt_id", 0) or 0),
            harness_version=int(h.get("version", -1) if h.get("version") is not None else -1),
            harness_sha256=str(h.get("sha256", "")),
            harness_dir=str(h.get("dir", "")),
            harness_files_sha256={str(k): str(v) for k, v in (h.get("files_sha256") or {}).items()},
            build_id=str(data.get("build_id", "")),
            binary_sha256=str(b.get("binary_sha256", "")),
            build_log_sha256=str(b.get("build_log_sha256", "")),
            build_command=str(b.get("command", "")),
            input_name=str(i.get("name", "")),
            input_sha256=str(i.get("sha256", "")),
            input_relpath=str(i.get("relpath", "")),
            log_sha256=str(lg.get("sha256", "")),
            log_relpath=str(lg.get("relpath", "")),
            source_snapshot_id=str(data.get("source_snapshot_id", "")),
            fault_kind=str(f.get("kind", "")),
            root_cause_key=str(f.get("root_cause_key", "")),
            crash_fingerprint=str(f.get("crash_fingerprint", "")),
            fingerprint_kind=str(f.get("fingerprint_kind", "")),
            source_files_sha256={
                str(k): str(v) for k, v in (sources.get("files_sha256") or {}).items()
            },
            legacy=legacy,
            sealed_at=str(data.get("sealed_at", "")),
        )

    def build_identity_error(self) -> str | None:
        """Validate build id against only the materials sealed in this manifest."""
        return validate_build_identity(
            build_id=self.build_id,
            binary_sha256=self.binary_sha256,
            harness_sha256=self.harness_sha256,
            build_log_sha256=self.build_log_sha256,
            source_snapshot_id=self.source_snapshot_id,
            build_command=self.build_command,
        )


@dataclass(frozen=True, slots=True)
class EpisodeIdentity:
    """The identity of one episode attempt (unique id + monotonic attempt)."""

    episode_id: str
    attempt_id: int


def new_episode_id() -> str:
    """Return a fresh, globally-unique episode id (never a fixed ``ep1``)."""
    return f"ep-{uuid.uuid4().hex[:12]}"


def read_attempt_counter(identity_dir: str | Path) -> int:
    """Read the persisted monotonic attempt counter (0 when absent)."""
    p = Path(identity_dir) / ".attempt_counter"
    if not p.is_file():
        return 0
    try:
        return int(p.read_text(encoding="utf-8").strip() or 0)
    except (ValueError, OSError):
        return 0


def next_attempt_id(identity_dir: str | Path) -> int:
    """Advance and persist the monotonic attempt counter.

    Attempts within one run are strictly increasing, so a second improvement
    attempt gets a distinct identity instead of overwriting the first.
    """
    d = Path(identity_dir)
    d.mkdir(parents=True, exist_ok=True)
    nxt = read_attempt_counter(d) + 1
    (d / ".attempt_counter").write_text(str(nxt), encoding="utf-8", newline="\n")
    return nxt


def harness_version_dir_name(run_id: str, episode_id: str, harness_sha256: str) -> str:
    """New-style content-addressed harness version directory name.

    Layout: ``harness__{run_id}__{episode_id}__{harness_sha256[:16]}``.  Because
    the name contains the harness content hash, two harnesses can never collide
    and a later improvement produces a NEW directory rather than mutating bytes
    an earlier crash already bound.
    """
    return f"harness__{_safe(run_id)}__{_safe(episode_id)}__{harness_sha256[:16]}"


def parse_harness_version_dir(name: str) -> dict | None:
    """Parse a harness version directory name into its identity.

    Returns ``{"style": "new", "run_id", "episode_id", "harness_sha256"}`` for
    the content-addressed layout, ``{"style": "legacy", "version": N}`` for a
    ``harness-v{N}`` directory, or ``None`` when the name matches neither.
    """
    base = Path(name).name
    m = _NEW_DIR.match(base)
    if m:
        return {
            "style": "new",
            "run_id": m.group("run"),
            "episode_id": m.group("ep"),
            "harness_sha256": m.group("hsha"),
        }
    l = _LEGACY_DIR.match(base)
    if l:
        return {"style": "legacy", "version": int(l.group(1))}
    return None


def _tree_hashes(src: Path) -> dict[str, str]:
    """Relative-path -> sha256 (first 16 hex) for every file under ``src``."""
    out: dict[str, str] = {}
    for p in sorted(src.rglob("*")):
        if p.is_file():
            out[p.relative_to(src).as_posix()] = sha256_hex(p, length=16)
    return out


def seal_directory(src: str | Path, dst: str | Path) -> Path:
    """Copy ``src`` into the immutable snapshot ``dst``.

    Fail-closed on content, idempotent on identical content:

    * ``dst`` does not exist -> copy, done.
    * ``dst`` exists with BYTE-IDENTICAL tree -> no-op (idempotent re-seal; the
      sealed evidence is left untouched, never rewritten).
    * ``dst`` exists but content DIFFERS -> raise :class:`SealConflictError`.
      A re-seal that would overwrite prior evidence is forbidden; the right
      action is a new episode/attempt identity, never an overwrite.

    It NEVER deletes the destination first.  A missing ``src`` raises
    :class:`FileNotFoundError`.
    """
    source = Path(src)
    target = Path(dst)
    if not source.is_dir():
        raise FileNotFoundError(f"seal source is not a directory: {source}")
    if target.exists():
        if not target.is_dir():
            raise SealConflictError(
                f"seal target exists and is not a directory: {target}")
        if _tree_hashes(source) == _tree_hashes(target):
            logger.info("seal %s -> %s already identical; idempotent no-op",
                        source, target)
            return target
        raise SealConflictError(
            f"seal target already exists with DIFFERENT content; refusing to "
            f"overwrite prior evidence: {target}. Use a new episode/attempt "
            f"identity instead.")
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, target)
    logger.info("sealed %s -> %s", source, target)
    return target


def write_crash_manifest(sealed_dir: str | Path, identity: CrashIdentity) -> Path:
    """Write the per-crash manifest inside its immutable identity directory.

    Callers keep this auxiliary record outside the Episode's raw ``rounds`` and
    ``crashes`` inventories, then link it through Task Evidence. The independent
    replay must build its ReplayJob from THIS file rather than from the then-active
    harness.
    """
    d = Path(sealed_dir)
    d.mkdir(parents=True, exist_ok=True)
    p = d / "crash_manifest.json"
    if p.exists():
        # A manifest already sealed here is immutable evidence.  Refuse to
        # rewrite it -- a second seal must conflict, never overwrite.
        raise SealConflictError(
            f"crash manifest already sealed; refusing to overwrite: {p}"
        )
    p.write_text(
        json.dumps(identity.to_manifest_dict(), ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8", newline="\n",
    )
    return p


def read_crash_manifest(path_or_dir: str | Path) -> CrashIdentity:
    """Read a sealed crash manifest (a dir path or the manifest file itself).

    A pre-stage-A directory without a ``crash_manifest.json`` is still readable
    and returned with ``legacy=True`` and empty unknown fields -- old products
    stay traceable instead of being deleted.
    """
    p = Path(path_or_dir)
    if p.is_dir():
        p = p / "crash_manifest.json"
    if not p.is_file():
        logger.info("no crash_manifest.json at %s; treating as legacy identity", p)
        return CrashIdentity(
            run_id="", episode_id="", attempt_id=0, harness_version=-1,
            harness_sha256="", harness_dir="", harness_files_sha256={},
            build_id="", input_name="", input_sha256="", input_relpath="",
            log_sha256="", log_relpath="", source_snapshot_id="",
            fault_kind="", root_cause_key="", crash_fingerprint="",
            fingerprint_kind="", source_files_sha256={}, legacy=True,
        )
    data = json.loads(p.read_text(encoding="utf-8"))
    return CrashIdentity.from_manifest_dict(data)


def read_legacy_harness_manifest(workspace: str | Path) -> dict | None:
    """Read the legacy ``harness_manifest.json`` (``active_version`` + versions).

    Returns the parsed manifest (callers mark it legacy) or ``None`` when absent.
    Kept so old run workspaces stay readable after the directory layout moves to
    content-addressed names; old directories are NOT deleted.
    """
    p = Path(workspace) / "harness_manifest.json"
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
    data["legacy"] = True
    return data
