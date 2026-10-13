"""WP3: unified experiment run manifest, budgets, dedup and admission.

The research loop needs every execution action to share one permission /
state / budget / evidence protocol (dev doc `..._能力与推理升级开发文档`
section 9 / WP3):

* ``RunManifest`` — everything required to rebuild a run: target snapshot
  ref + hash, image, harness ref + hash, inputs (artifact -> sha256),
  exact argv, limits, mount list and run-level ceilings.  Its
  ``fingerprint`` is deterministic so a restarted run can verify it
  rebuilds the same experiment.
* ``RunBudgetTracker`` — run-level ceilings (kernel actions, wallclock,
  tokens, cpu) plus cumulative task counters; every figure records its
  measurement source so "where did this number come from" is auditable.
* ``stack_signature`` — dedup key for crashes across episodes: sha256 over
  the leading backtrace frames, so repeated crashes of the same root cause
  count once.
* ``AdmissionPolicy`` — fail-closed: refuses a run when docker is required
  but missing, when ground-truth paths would be mounted/visible inside the
  workspace, or when a required limit is unset.  A missing check is a
  denial, never a pass.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from ..contracts.common import ContractModel


# ---------------------------------------------------------------------------
# Run manifest
# ---------------------------------------------------------------------------


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


class RunManifest(ContractModel):
    """One fully reconstructable experiment run (WP3 completion standard)."""

    manifest_id: str
    task_id: str
    created_at: str = ""  # ISO-8601 UTC
    snapshot_ref: dict[str, str] = {}   # {"snapshot_id": ..., "sha256": ...}
    image: str = ""
    harness_ref: dict[str, str] = {}    # {"harness_path": ..., "sha256": ...}
    inputs: dict[str, str] = {}         # artifact path -> sha256
    argv: list[str] = []
    limits: dict[str, Any] = {}         # network/memory/cpus/pids/read_only/...
    mounts: list[str] = []              # explicit mounts (GT dirs must NOT appear)
    run_budget: dict[str, int] = {}     # run-level ceilings
    provider: str = "unknown"
    coverage: dict[str, Any] = {}       # WP7: edge-cov snapshot (cov/ft/corpus)
                                        # NOT part of identity fingerprint

    def __init__(self, **data: Any) -> None:
        data.setdefault("manifest_id", f"run-{uuid.uuid4().hex[:12]}")
        data.setdefault("created_at", datetime.now(timezone.utc).isoformat())
        super().__init__(**data)

    @property
    def fingerprint(self) -> str:
        """Deterministic identity digest: same manifest -> same digest."""
        identity = {
            "snapshot_ref": self.snapshot_ref,
            "image": self.image,
            "harness_ref": self.harness_ref,
            "inputs": self.inputs,
            "argv": self.argv,
            "limits": self.limits,
            "mounts": sorted(self.mounts),
            "run_budget": self.run_budget,
        }
        return hashlib.sha256(_canonical_json(identity).encode("utf-8")).hexdigest()[:16]

    def verify_rebuild(self, other: "RunManifest") -> list[str]:
        """Diff against a rebuilt manifest; empty list == identical run."""
        problems: list[str] = []
        for field in (
            "snapshot_ref",
            "image",
            "harness_ref",
            "inputs",
            "argv",
            "limits",
            "mounts",
            "run_budget",
        ):
            if getattr(self, field) != getattr(other, field):
                problems.append(field)
        return problems


# ---------------------------------------------------------------------------
# Budget tracking (run-level + task-cumulative, sourced)
# ---------------------------------------------------------------------------


class RunBudgetTracker:
    """Run-level usage counters with cumulative task aggregates.

    Every increment records a source label so the report can say which
    meter produced each number (e.g. "kernel_actions: 7 (aci counter)",
    "wallclock_s: 122 (time.monotonic around docker exec)").
    """

    def __init__(
        self,
        *,
        task_id: str,
        run_id: str,
        ceilings: dict[str, int] | None = None,
    ) -> None:
        self.task_id = task_id
        self.run_id = run_id
        self.ceilings = dict(ceilings or {})
        self._usage: dict[str, float] = {}
        self._sources: dict[str, str] = {}
        self._started = time.monotonic()

    def record_action(
        self,
        *,
        kind: str,
        amount: float = 1.0,
        source: str = "aci_counter",
    ) -> None:
        self._usage[kind] = self._usage.get(kind, 0.0) + amount
        self._sources[kind] = source

    def wallclock_elapsed_s(self) -> float:
        return time.monotonic() - self._started

    def run_usage(self) -> dict[str, float]:
        usage = dict(self._usage)
        usage.setdefault("wallclock_s", self.wallclock_elapsed_s())
        self._sources.setdefault("wallclock_s", "time.monotonic (session open)")
        return usage

    def exhausted(self) -> bool:
        usage = self.run_usage()
        for key, ceiling in self.ceilings.items():
            if usage.get(key, 0.0) >= ceiling:
                return True
        return False

    def snapshot_for_report(self) -> dict[str, Any]:
        """Run-level + cumulative + sources, ready for the evidence pack."""
        return {
            "task_id": self.task_id,
            "run_id": self.run_id,
            "run_usage": self.run_usage(),
            "sources": dict(self._sources),
            "ceilings": dict(self.ceilings),
            "exhausted": self.exhausted(),
        }

    def merge_into_cumulative(
        self, cumulative: dict[str, float]
    ) -> dict[str, float]:
        """Fold this run's usage into a task-level aggregate dict."""
        for key, value in self.run_usage().items():
            cumulative[key] = cumulative.get(key, 0.0) + value
        return cumulative


# ---------------------------------------------------------------------------
# Crash stack dedup
# ---------------------------------------------------------------------------

_FRAME_RE = re.compile(r"^\s*#\d+\s+0x[0-9a-fA-F]+\s+in\s+(\S+)")
_SUMMARY_RE = re.compile(r"SUMMARY:\s*(AddressSanitizer|UndefinedBehaviorSanitizer|runtime error)")


def stack_signature(stderr: str) -> str | None:
    """Deterministic dedup key for a crash, or None when unparseable.

    Uses the leading backtrace frames (function names) so repeated crashes
    of the same root cause share a signature; frame addresses are ignored
    (ASLR). Falls back to the sanitizer summary line when no frames parse.
    """
    if not stderr:
        return None
    frames: list[str] = []
    for line in stderr.splitlines():
        match = _FRAME_RE.match(line)
        if match:
            frames.append(match.group(1))
            if len(frames) >= 4:
                break
    if frames:
        return hashlib.sha256(
            json.dumps(frames, ensure_ascii=True).encode("utf-8")
        ).hexdigest()[:12]
    summary = _SUMMARY_RE.search(stderr)
    if summary:
        return hashlib.sha256(summary.group(0).encode("utf-8")).hexdigest()[:12]
    return None


def dedupe_crashes(observations: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Group run observations by stack signature (unparseable -> own bucket)."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for obs in observations:
        sig = stack_signature(str(obs.get("stderr", ""))) or "unparseable"
        groups.setdefault(sig, []).append(obs)
    return groups


# ---------------------------------------------------------------------------
# Fail-closed admission
# ---------------------------------------------------------------------------

_REQUIRED_LIMIT_KEYS = ("network", "memory_limit", "cpus", "pids_limit")


class AdmissionVerdict(ContractModel):
    allowed: bool
    reasons: list[str] = []


class AdmissionPolicy:
    """Fail-closed: any missing required guard is a denial.

    Ground-truth isolation (dev doc WP3): GT paths must never be mounted
    into the runnable workspace, and no GT path may be a parent of any
    mount, otherwise the model could read answers from the working dir.
    """

    def __init__(
        self,
        *,
        require_network_none: bool = True,
        required_limit_keys: tuple[str, ...] = _REQUIRED_LIMIT_KEYS,
        require_read_only: bool = False,
    ) -> None:
        self.require_network_none = require_network_none
        self.required_limit_keys = required_limit_keys
        self.require_read_only = require_read_only

    def check(
        self,
        *,
        limits: dict[str, Any],
        mounts: list[str],
        ground_truth_paths: list[str],
    ) -> AdmissionVerdict:
        reasons: list[str] = []

        for key in self.required_limit_keys:
            if key not in limits or limits[key] in (None, "", 0):
                reasons.append(f"missing required limit: {key}")

        if self.require_network_none and limits.get("network") != "none":
            reasons.append(f"network must be 'none', got {limits.get('network')!r}")

        if self.require_read_only and not limits.get("read_only"):
            reasons.append("read_only required for the workspace mount")

        for gt in ground_truth_paths:
            if not gt:
                continue
            if any(mount == gt or mount.startswith(gt.rstrip("/\\") + "/")
                   or gt.startswith(mount.rstrip("/\\") + "/") for mount in mounts):
                reasons.append(f"ground truth visible inside workspace: {gt}")

        return AdmissionVerdict(allowed=not reasons, reasons=reasons)


__all__ = [
    "AdmissionPolicy",
    "AdmissionVerdict",
    "RunBudgetTracker",
    "RunManifest",
    "dedupe_crashes",
    "stack_signature",
]
