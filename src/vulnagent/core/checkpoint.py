"""Identity-bound stage checkpoints for safe task recovery.

A READY Agent boundary or a separately sealed completed FuzzAgent result may
be resumed after validation. The identity stored beside that cursor binds the
Task specification, target contents, application source, runtime policy,
model routing and the still-unexecuted Agent components. Opaque or unsupported
component configuration fails closed.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import fields, is_dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from functools import lru_cache
import hashlib
import inspect
import json
import logging
import math
from pathlib import Path, PurePosixPath
import re
from typing import Any
from uuid import uuid4

from vulnagent.contracts.task import ANALYSIS_MODE_KEY, ANALYSIS_MODE_RESEARCH

logger = logging.getLogger(__name__)

_REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
_TARGET_IGNORE_DIRS = (
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    "artifacts", ".coverage_tmp", ".sessions",
)
_SECRET_PARTS = ("secret", "password", "credential", "api_key", "token")
_VOLATILE_FIELDS = {
    "last_options", "last_response", "last_error", "last_provider_attempts",
    "calls", "_context_checkpoint", "_gap_plan", "_api_key", "api_key",
    "transport", "_transport", "_request_slot_lock", "_request_semaphore",
    "_circuit_lock", "_circuit_failures", "_circuit_open_until",
    "_circuit_probe_in_progress", "client", "_lock", "lock", "semaphore",
    "cancel_event", "_cancel_event", "cancelled", "_cancelled",
}

#: ``__checkpoint_transient_fields__`` may only name ``_``-prefixed runtime
#: bookkeeping (locks, in-flight handles, cancellation state). A
#: configuration-semantic name would let two runtimes with different images,
#: models, prompts, timeouts or paths share one checkpoint identity, so it is
#: rejected instead of silently dropped.
_CONFIG_SEMANTIC_TRANSIENT_NAMES = frozenset({
    "image", "images", "model", "models", "provider", "providers",
    "policy", "prompt", "prompts", "timeout", "timeouts", "path", "paths",
    "endpoint", "url", "command", "commands", "binary", "binaries", "seed",
    "seeds", "budget", "budgets", "workspace", "root", "port", "container",
    "build", "llm", "env", "environment", "args", "workdir", "config",
    "settings", "options", "metadata", "target", "targets", "mode", "version",
})

#: Task metadata keys that describe the execution contract and therefore stay
#: in ``task_spec_hash``. The allowlist is explicit on purpose: "everything
#: that is not blacklisted" would silently pull every future metadata key into
#: the identity, and the next mutable one would recreate the AUD-05 bug.
_SPEC_TASK_METADATA_FIELDS = frozenset({
    "analysis_mode", "course_task", "course_execution_authorized", "execute",
    "local_authorized", "fuzz_authorized", "dynamic_validation",
    "dynamic_allowed", "generate_harness", "llm_seed_generation_enabled",
    "core_reasoning_required", "required_model_provider", "focus_symbols",
    "excluded_symbols", "target_input_constraints", "legal_samples", "rounds",
    "time_budget_seconds", "seed_dir", "max_executions",
    "per_input_timeout_seconds", "exec_args", "symbolize_frames",
    "agent_workspace", "experiment_protocol", "target_manifest_id", "origin",
    "lifecycle", "llm_scan_id", "llm_scan_authorized", "model_name",
    "source_commit", "import_id", "imported_case_id", "test_lab_category",
})

#: Task metadata written by the run itself or by post-terminal bookkeeping.
#: None of it changes what the execution would do; keeping it in the identity
#: would make the API's post-run ``run_id`` write unresumable.
_VOLATILE_TASK_METADATA_FIELDS = frozenset({
    "run_id", "execution_profile", "evidence_grade", "acceptance_batch_ids",
    "controlled_poc_bundle_ids", "legacy_origin_added",
    "legacy_lifecycle_bypass", "termination", "last_recovery", "resume_count",
    "runtime_checkpoint",
})


def _task_spec_metadata(metadata: Any) -> tuple[dict[str, Any], list[str]]:
    """Select identity-bearing Task metadata and report unclassified keys.

    Volatile keys are dropped; allowlisted keys are kept; anything else fails
    the identity closed instead of being silently ignored.
    """
    if not isinstance(metadata, dict):
        return {}, ["task_metadata_malformed"]
    spec: dict[str, Any] = {}
    unclassified: list[str] = []
    for key in sorted(metadata, key=str):
        name = str(key)
        if name in _VOLATILE_TASK_METADATA_FIELDS:
            continue
        if name not in _SPEC_TASK_METADATA_FIELDS:
            unclassified.append(name)
            continue
        spec[name] = metadata[key]
    return spec, [f"task_metadata_unclassified:{name}" for name in unclassified]


def _is_secret_field(name: str, value: Any) -> bool:
    """Exclude credentials while retaining explicit numeric token limits."""
    normalized = name.casefold()
    if any(part in normalized for part in _SECRET_PARTS if part != "token"):
        return True
    if "token" not in normalized:
        return False
    is_budget_field = (
        normalized in {"max_tokens", "max_output_tokens", "token_budget"}
        or normalized.endswith("_max_tokens")
        or normalized.endswith("_budget_tokens")
    )
    return not (
        is_budget_field
        and isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0
    )


def _digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _class_name(value: object) -> str:
    cls = type(value)
    return f"{cls.__module__}.{cls.__qualname__}"


def _validate_transient_fields(cls: type, transient: Any) -> tuple[str, ...]:
    """Return declared transient fields or raise on a configuration hide-out.

    The mechanism exists for ``_``-prefixed runtime bookkeeping only. Any
    other shape -- a non-underscore name or a name whose remainder matches
    execution configuration such as ``_image`` / ``_model`` -- is a
    programmer error and fails loudly rather than weakening the identity.
    """
    label = f"{cls.__module__}.{cls.__qualname__}.__checkpoint_transient_fields__"
    if not isinstance(transient, tuple):
        raise ValueError(f"{label} must be a tuple of field names")
    for name in transient:
        if not isinstance(name, str) or not name.startswith("_"):
            raise ValueError(
                f"{label} entry {name!r} must be an underscore-prefixed "
                "runtime field"
            )
        if name.lstrip("_").casefold() in _CONFIG_SEMANTIC_TRANSIENT_NAMES:
            raise ValueError(
                f"{label} entry {name!r} carries configuration semantics and "
                "must stay in the checkpoint identity"
            )
    return transient


def _material(value: Any, *, depth: int = 0, seen: set[int] | None = None) -> tuple[Any, bool]:
    """Create a secret-free JSON identity fragment and an exactness flag."""
    # The formal research adapter nests Agent → Discovery → FuzzEngine →
    # executor → sandbox → backend/policy; each object and its fields adds
    # a level. Keep a finite bound but allow that supported composition.
    if depth > 24:
        return {"opaque": _class_name(value)}, False
    if value is None or isinstance(value, (str, int, float, bool)):
        return value, True
    if isinstance(value, Enum):
        return value.value, True
    if isinstance(value, Path):
        return str(value.expanduser().resolve()), True
    if isinstance(value, bytes):
        return {"bytes_sha256": hashlib.sha256(value).hexdigest(), "length": len(value)}, True

    seen = seen if seen is not None else set()
    object_id = id(value)
    if object_id in seen:
        return {"cycle": _class_name(value)}, False
    next_seen = {*seen, object_id}

    if isinstance(value, dict):
        out: dict[str, Any] = {}
        exact = True
        for key, item in sorted(value.items(), key=lambda pair: str(pair[0])):
            name = str(key)
            if _is_secret_field(name, item):
                # Never persist credentials, even as values in a checkpoint.
                continue
            encoded, item_exact = _material(item, depth=depth + 1, seen=next_seen)
            out[name] = encoded
            exact = exact and item_exact
        return out, exact
    if isinstance(value, (list, tuple)):
        encoded_items = [_material(item, depth=depth + 1, seen=next_seen) for item in value]
        return [item for item, _ in encoded_items], all(ok for _, ok in encoded_items)
    if isinstance(value, (set, frozenset)):
        encoded_items = [_material(item, depth=depth + 1, seen=next_seen) for item in value]
        encoded_items.sort(key=lambda item: json.dumps(item[0], sort_keys=True, default=str))
        return [item for item, _ in encoded_items], all(ok for _, ok in encoded_items)

    custom_identity = getattr(value, "checkpoint_identity", None)
    if callable(custom_identity):
        try:
            identity = custom_identity()
        except Exception as exc:  # opaque adapters cannot be resumed safely
            return {"class": _class_name(value), "identity_error": type(exc).__name__}, False
        encoded, exact = _material(identity, depth=depth + 1, seen=next_seen)
        return {"class": _class_name(value), "identity": encoded}, exact

    if is_dataclass(value) and not isinstance(value, type):
        raw_fields = {field.name: getattr(value, field.name) for field in fields(value)}
        encoded, exact = _material(raw_fields, depth=depth + 1, seen=next_seen)
        return {"class": _class_name(value), "fields": encoded}, exact

    # Pydantic models appear in injected tool and policy configuration.
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        try:
            raw = model_dump(mode="json")
        except Exception:
            return {"class": _class_name(value)}, False
        encoded, exact = _material(raw, depth=depth + 1, seen=next_seen)
        return {"class": _class_name(value), "model": encoded}, exact

    if callable(value):
        module = getattr(value, "__module__", None)
        qualname = getattr(value, "__qualname__", None)
        closure = getattr(value, "__closure__", None)
        identity = f"{module}.{qualname}" if module and qualname else _class_name(value)
        if inspect.ismethod(value) and getattr(value, "__self__", None) is not None:
            owner, owner_exact = _material(
                value.__self__, depth=depth + 1, seen=next_seen,
            )
            return {"callable": identity, "owner": owner}, bool(not closure and owner_exact)
        exact = bool(module and qualname and not closure)
        return {"callable": identity}, exact

    attributes = getattr(value, "__dict__", None)
    if isinstance(attributes, dict):
        transient = _validate_transient_fields(
            type(value), getattr(type(value), "__checkpoint_transient_fields__", ()),
        )
        selected: dict[str, Any] = {}
        for key, item in attributes.items():
            if (
                key in _VOLATILE_FIELDS
                or key in transient
                or _is_secret_field(str(key), item)
            ):
                continue
            selected[str(key)] = item
        encoded, exact = _material(selected, depth=depth + 1, seen=next_seen)
        return {"class": _class_name(value), "fields": encoded}, exact

    # Slots-only / extension objects can hide settings which affect execution.
    return {"opaque": _class_name(value)}, False


def component_fingerprint(value: Any) -> dict[str, Any]:
    """Return a stable digest and whether all relevant config was understood."""
    try:
        material, complete = _material(value)
        return {"digest": _digest(material), "complete": bool(complete)}
    except (TypeError, ValueError, RecursionError) as exc:
        detail = str(exc).strip()
        reason = f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
        return {"digest": None, "complete": False, "reason": reason}


# AUD-18 D2: preparation (index build + taint) is a separate bounded phase.
# Discovery enforces its own 600 s wall cap (``_PREPARATION_WALL_CAP_SECONDS``);
# the Task envelope must reserve that same allowance, otherwise a 247 s
# preparation + harness burns the 330 s campaign deadline before the runtime can
# route to FuzzAgent. Total Task bound is therefore finite and explicit:
#   PREPARATION_ALLOWANCE_SECONDS + requested campaign budget.
# The campaign itself is still capped by ``RunBudget.wall_cap`` -- this only
# keeps preparation from being charged twice.
# PREPARATION_ALLOWANCE_SECONDS = 1200
# Measured on the formal research path (run 2026-11-05): admission + index build
# + taint 332.4 s, harness build 309.9 s, direction triage 72.0 s = 714.3 s. The
# allowance keeps a 1.68x margin. Preparation remains separately bounded; it is
# never charged to the fuzz ``wall_cap``.
PREPARATION_ALLOWANCE_SECONDS = 1200


def create_task_execution_identity(task: Any) -> dict[str, Any]:
    """Create the stable Task run ID and requested wall-clock budget envelope."""
    metadata = task.target.metadata
    raw_budget = metadata.get("time_budget_seconds")
    if isinstance(raw_budget, int) and not isinstance(raw_budget, bool) and raw_budget >= 0:
        budget_seconds = raw_budget
        budget_source = "time_budget_seconds"
    else:
        rounds = metadata.get("rounds")
        if (
            isinstance(rounds, (list, tuple))
            and all(isinstance(item, int) and not isinstance(item, bool) and item >= 0 for item in rounds)
        ):
            budget_seconds = sum(rounds)
            budget_source = "rounds"
        else:
            budget_seconds = None
            budget_source = "unspecified"
    preparation = (
        PREPARATION_ALLOWANCE_SECONDS
        if budget_seconds is not None
        and metadata.get(ANALYSIS_MODE_KEY) == ANALYSIS_MODE_RESEARCH
        else None
    )
    started_at = datetime.now(timezone.utc)
    deadline = (
        started_at + timedelta(seconds=budget_seconds + (preparation or 0))
        if budget_seconds is not None else None
    )
    return {
        "schema": "task-execution/2",
        "task_id": task.task_id,
        "run_id": uuid4().hex[:20],
        "budget_source": budget_source,
        "requested_budget_seconds": budget_seconds,
        # Absent for non-research Tasks: their deadline stays exactly
        # ``started_at + requested_budget_seconds``, unchanged.
        "preparation_budget_seconds": preparation,
        "started_at": started_at.isoformat(),
        "deadline_at": deadline.isoformat() if deadline is not None else None,
    }


def validate_task_execution_identity(
    value: Any,
    *,
    task_id: str,
) -> list[str]:
    """Validate the persisted Task/run/deadline envelope before recovery.

    Expired deadlines are structurally valid: recovery may still be needed to
    produce an honest budget-exhausted report. The Runtime budget gate decides
    whether another model or Runner call can start.
    """
    if not isinstance(value, dict):
        return ["task_execution_identity_missing_or_malformed"]
    if value.get("schema") != "task-execution/2":
        return ["task_execution_identity_schema_unsupported"]
    if value.get("task_id") != task_id:
        return ["task_execution_identity_task_mismatch"]
    run_id = value.get("run_id")
    if not isinstance(run_id, str) or re.fullmatch(r"[0-9a-f]{20}", run_id) is None:
        return ["task_execution_identity_run_id_invalid"]
    budget_source = value.get("budget_source")
    requested = value.get("requested_budget_seconds")
    started_at = value.get("started_at")
    deadline_at = value.get("deadline_at")
    preparation = value.get("preparation_budget_seconds")
    if (
        not isinstance(budget_source, str)
        or not budget_source
        or len(budget_source) > 80
        or not isinstance(started_at, str)
        or not started_at
        or len(started_at) > 80
        or (deadline_at is not None and (
            not isinstance(deadline_at, str) or not deadline_at or len(deadline_at) > 80
        ))
        or (requested is not None and (type(requested) is not int or requested < 0))
        or ((requested is None) != (deadline_at is None))
        or (
            preparation is not None
            and (
                type(preparation) is not int
                or preparation < 0
                or preparation > PREPARATION_ALLOWANCE_SECONDS
                or requested is None
            )
        )
    ):
        return ["task_execution_identity_fields_invalid"]
    try:
        started = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
        deadline = (
            datetime.fromisoformat(deadline_at.replace("Z", "+00:00"))
            if isinstance(deadline_at, str) else None
        )
    except ValueError:
        return ["task_execution_identity_timestamp_invalid"]
    if (
        started.utcoffset() is None
        or (deadline is not None and deadline.utcoffset() is None)
        or (deadline is not None and deadline < started)
    ):
        return ["task_execution_identity_timestamp_invalid"]
    if deadline is not None:
        expected_delta = requested + (preparation or 0)
        if (deadline - started).total_seconds() != expected_delta:
            return ["task_execution_identity_budget_mismatch"]
    return []


def validate_research_budget_snapshots(
    evidence_items: Any,
    execution_identity: Any,
    *,
    task_id: str,
    verification_reserve_ms: Any = None,
) -> list[str]:
    """Validate a persisted Discovery budget ledger before Task recovery.

    Discovery writes a whole-run budget projection with each stage Evidence.
    READY Agent checkpoints may only be resumed when those projections still
    describe one Task/run, retain a stable cap, increase monotonically, and
    satisfy the ledger's available-budget equation. This validates recorded
    facts; it does not restore or replay a Discovery action.
    """
    try:
        items = list(evidence_items)
    except TypeError:
        return ["research_budget_evidence_collection_invalid"]
    discovery_items = [
        item for item in items
        if getattr(item, "source", None) == "research.discovery"
    ]
    discovery_items, sequence_problem = order_discovery_evidence(discovery_items)
    if sequence_problem is not None:
        return [f"research_budget_event_sequence_invalid:{sequence_problem}"]
    if not discovery_items:
        return (
            ["research_budget_verification_reserve_without_discovery_ledger"]
            if verification_reserve_ms is not None else []
        )
    if not isinstance(execution_identity, dict):
        return ["research_budget_task_identity_missing"]

    expected_run_id = execution_identity.get("run_id")
    expected_requested_budget = execution_identity.get("requested_budget_seconds")
    expected_deadline = execution_identity.get("deadline_at")
    if not isinstance(expected_run_id, str) or not expected_run_id:
        return ["research_budget_task_run_id_invalid"]

    def finite_number(value: object) -> bool:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        try:
            return math.isfinite(float(value))
        except (OverflowError, ValueError):
            return False

    def timestamp(value: object) -> datetime | None:
        if not isinstance(value, str):
            return None
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.utcoffset() is not None else None

    expected_deadline_value = (
        timestamp(expected_deadline) if expected_deadline is not None else None
    )
    if expected_deadline is not None and expected_deadline_value is None:
        return ["research_budget_task_deadline_invalid"]

    problems: list[str] = []
    prior: dict[str, Any] | None = None
    stable_wall_cap: float | None = None
    validation_time = datetime.now(timezone.utc)
    for index, item in enumerate(discovery_items):
        evidence_id = getattr(item, "evidence_id", f"index-{index}")
        label = f"research_budget_snapshot:{evidence_id}"
        if getattr(item, "task_id", None) != task_id:
            problems.append(f"{label}:task_mismatch")
        data = getattr(item, "data", None)
        if not isinstance(data, dict):
            problems.append(f"{label}:evidence_data_invalid")
            continue
        snapshot = data.get("task_budget_snapshot")
        if not isinstance(snapshot, dict):
            problems.append(f"{label}:missing")
            continue
        snapshot_schema = snapshot.get("schema")
        if snapshot_schema not in {
            "research-task-budget-snapshot/2",
            "research-task-budget-snapshot/3",
        }:
            problems.append(f"{label}:schema_unsupported")
            continue
        if (
            snapshot.get("task_id") != task_id
            or snapshot.get("task_run_id") != expected_run_id
            or data.get("run_id") != expected_run_id
        ):
            problems.append(f"{label}:identity_mismatch")
        recorded_requested_budget = snapshot.get("requested_task_budget_seconds")
        if (
            recorded_requested_budget != expected_requested_budget
            or (
                expected_requested_budget is not None
                and type(recorded_requested_budget) is not int
            )
        ):
            problems.append(f"{label}:requested_budget_mismatch")
        if snapshot.get("task_execution_identity_status") != "verified":
            problems.append(f"{label}:task_execution_identity_unverified")
        recorded_deadline = snapshot.get("task_deadline_at")
        if expected_deadline is None:
            if recorded_deadline is not None:
                problems.append(f"{label}:deadline_mismatch")
        else:
            recorded_deadline_value = timestamp(recorded_deadline)
            if (
                recorded_deadline_value is None
                or recorded_deadline_value != expected_deadline_value
            ):
                problems.append(f"{label}:deadline_mismatch")

        numeric_fields = (
            "wall_cap", "wall_seconds", "elapsed_wall_seconds",
            "available", "committed_reserved",
        )
        numeric: dict[str, float] = {}
        for field_name in numeric_fields:
            value = snapshot.get(field_name)
            if not finite_number(value) or float(value) < 0:
                problems.append(f"{label}:{field_name}_invalid")
                continue
            numeric[field_name] = float(value)
        wall_cap = numeric.get("wall_cap")
        wall_seconds = numeric.get("wall_seconds")
        elapsed = numeric.get("elapsed_wall_seconds")
        available = numeric.get("available")
        reserved = numeric.get("committed_reserved")
        resume_state_values: dict[str, float] = {
            "elapsed_before_resume_seconds": 0.0,
            "wall_seconds_before_resume": 0.0,
            "spent_seconds_before_resume": 0.0,
        }
        if snapshot_schema == "research-task-budget-snapshot/3":
            raw_resume_state = snapshot.get("resume_state")
            resume_fields = set(resume_state_values)
            if raw_resume_state is None:
                # Earlier /3 snapshots did not include restored process epochs.
                raw_resume_state = {}
            if (
                not isinstance(raw_resume_state, dict)
                or (raw_resume_state and set(raw_resume_state) != resume_fields)
            ):
                problems.append(f"{label}:resume_state_invalid")
            else:
                for field_name in resume_state_values:
                    value = raw_resume_state.get(field_name, 0.0)
                    if not finite_number(value) or float(value) < 0:
                        problems.append(f"{label}:resume_state_invalid")
                        continue
                    resume_state_values[field_name] = float(value)
                if (
                    elapsed is not None
                    and resume_state_values["elapsed_before_resume_seconds"]
                    > elapsed + 2e-5
                ):
                    problems.append(f"{label}:resume_elapsed_exceeds_snapshot")
                if (
                    wall_seconds is not None
                    and resume_state_values["wall_seconds_before_resume"]
                    > wall_seconds + 2e-5
                ):
                    problems.append(f"{label}:resume_wall_exceeds_snapshot")
                if (
                    wall_cap is not None
                    and resume_state_values["spent_seconds_before_resume"]
                    > wall_cap + 2e-5
                ):
                    problems.append(f"{label}:resume_spend_exceeds_cap")
                if resume_state_values["spent_seconds_before_resume"] + 2e-5 < max(
                    resume_state_values["elapsed_before_resume_seconds"],
                    resume_state_values["wall_seconds_before_resume"],
                ):
                    problems.append(
                        f"{label}:resume_spend_understates_history",
                    )
        campaign_fields = {
            "started", "elapsed_offset_seconds", "wall_offset_seconds",
        }
        campaign_started = False
        campaign_elapsed_offset = 0.0
        campaign_wall_offset = 0.0
        raw_campaign = snapshot.get("campaign")
        if snapshot_schema == "research-task-budget-snapshot/3" and raw_campaign is not None:
            if (
                not isinstance(raw_campaign, dict)
                or set(raw_campaign) != campaign_fields
                or type(raw_campaign.get("started")) is not bool
                or not finite_number(raw_campaign.get("elapsed_offset_seconds"))
                or not finite_number(raw_campaign.get("wall_offset_seconds"))
                or float(raw_campaign.get("elapsed_offset_seconds")) < 0
                or float(raw_campaign.get("wall_offset_seconds")) < 0
            ):
                problems.append(f"{label}:campaign_state_invalid")
            else:
                campaign_started = bool(raw_campaign["started"])
                campaign_elapsed_offset = float(raw_campaign["elapsed_offset_seconds"])
                campaign_wall_offset = float(raw_campaign["wall_offset_seconds"])
                if not campaign_started and (
                    campaign_elapsed_offset != 0 or campaign_wall_offset != 0
                ):
                    problems.append(f"{label}:campaign_state_invalid")
                if elapsed is not None and campaign_elapsed_offset > elapsed + 2e-5:
                    problems.append(f"{label}:campaign_offset_exceeds_snapshot")
                if wall_seconds is not None and campaign_wall_offset > wall_seconds + 2e-5:
                    problems.append(f"{label}:campaign_offset_exceeds_snapshot")
        if wall_cap is not None:
            if stable_wall_cap is None:
                stable_wall_cap = wall_cap
            elif abs(wall_cap - stable_wall_cap) > 1e-6:
                problems.append(f"{label}:wall_cap_changed")
            if (
                type(expected_requested_budget) is int
                and wall_cap > expected_requested_budget + 1e-6
            ):
                problems.append(f"{label}:wall_cap_exceeds_task_budget")
        if all(value is not None for value in (
            wall_cap, wall_seconds, elapsed, available, reserved,
        )):
            if snapshot_schema == "research-task-budget-snapshot/3":
                # AUD-18 D2: preparation is a separate phase. The campaign
                # clock starts at ``begin_campaign()``; subtract its offsets
                # before checking the ledger equation, otherwise a valid
                # preparation would look like campaign overspend.
                expected_spend = (
                    resume_state_values["spent_seconds_before_resume"]
                    + max(
                        0.0,
                        wall_seconds
                        - resume_state_values["wall_seconds_before_resume"]
                        - campaign_wall_offset,
                        0.0,
                        elapsed
                        - resume_state_values["elapsed_before_resume_seconds"]
                        - campaign_elapsed_offset,
                    )
                )
            else:
                expected_spend = max(wall_seconds, elapsed)
            expected_available = max(0.0, wall_cap - expected_spend - reserved)
            if abs(available - expected_available) > 2e-5:
                problems.append(f"{label}:available_budget_inconsistent")

        snapshot_time: datetime | None = None
        if snapshot_schema == "research-task-budget-snapshot/3":
            snapshot_time = timestamp(snapshot.get("snapshot_at"))
            if snapshot_time is None:
                problems.append(f"{label}:snapshot_time_invalid")
            elif snapshot_time > validation_time:
                problems.append(f"{label}:snapshot_time_in_future")
            elif prior is not None:
                previous_time = prior.get("snapshot_at")
                if previous_time is not None and snapshot_time < previous_time:
                    problems.append(f"{label}:snapshot_time_regressed")
            raw_reservations = snapshot.get("reserved")
            if not isinstance(raw_reservations, dict):
                problems.append(f"{label}:reserved_invalid")
            else:
                reservation_total = 0.0
                for stage, value in raw_reservations.items():
                    if (
                        not isinstance(stage, str) or not stage
                        or not finite_number(value) or float(value) < 0
                    ):
                        problems.append(f"{label}:reserved_invalid")
                        continue
                    reservation_total += float(value)
                if reserved is not None and abs(reservation_total - reserved) > 2e-5:
                    problems.append(f"{label}:reserved_total_inconsistent")

        counters: dict[str, int] = {}
        for field_name in (
            "probes", "executions", "llm_calls", "crashes",
            "skipped_by_negative_memory",
        ):
            value = snapshot.get(field_name)
            if type(value) is not int or value < 0:
                problems.append(f"{label}:{field_name}_invalid")
            else:
                counters[field_name] = value

        stage_maps: dict[str, dict[str, int | float]] = {}
        for field_name, numeric_values in (
            ("stage_wall", True), ("stage_calls", False),
            ("stage_tokens", False),
        ):
            raw_map = snapshot.get(field_name)
            if not isinstance(raw_map, dict):
                problems.append(f"{label}:{field_name}_invalid")
                continue
            checked: dict[str, int | float] = {}
            for stage, value in raw_map.items():
                valid = (
                    finite_number(value) and float(value) >= 0
                    if numeric_values
                    else type(value) is int and value >= 0
                )
                if not isinstance(stage, str) or not stage or not valid:
                    problems.append(f"{label}:{field_name}_invalid")
                    continue
                checked[stage] = float(value) if numeric_values else value
            stage_maps[field_name] = checked

        unknown_raw = snapshot.get("stage_tokens_unknown")
        if (
            not isinstance(unknown_raw, list)
            or any(not isinstance(stage, str) or not stage for stage in unknown_raw)
            or len(set(unknown_raw)) != len(unknown_raw)
        ):
            problems.append(f"{label}:stage_tokens_unknown_invalid")
            unknown_tokens: set[str] = set()
        else:
            unknown_tokens = set(unknown_raw)
        recorded_stage_wall = stage_maps.get("stage_wall")
        recorded_stage_calls = stage_maps.get("stage_calls")
        if (
            recorded_stage_wall is not None
            and wall_seconds is not None
            and sum(float(value) for value in recorded_stage_wall.values())
            > wall_seconds + 2e-5
        ):
            problems.append(f"{label}:stage_wall_exceeds_total")
        if recorded_stage_wall is not None and recorded_stage_calls is not None:
            if any(
                stage not in recorded_stage_wall or stage not in recorded_stage_calls
                for stage in unknown_tokens
            ):
                problems.append(f"{label}:unknown_token_stage_missing")

        if prior is not None:
            if (
                wall_seconds is not None
                and wall_seconds + 1e-6 < prior["wall_seconds"]
            ):
                problems.append(f"{label}:wall_seconds_regressed")
            if elapsed is not None and elapsed + 1e-6 < prior["elapsed_wall_seconds"]:
                problems.append(f"{label}:elapsed_wall_seconds_regressed")
            for field_name, current in counters.items():
                if current < prior["counters"].get(field_name, 0):
                    problems.append(f"{label}:{field_name}_regressed")
            for field_name, current_map in stage_maps.items():
                previous_map = prior["stage_maps"].get(field_name, {})
                for stage in previous_map.keys() | current_map.keys():
                    current = current_map.get(stage, 0)
                    if current + 1e-6 < previous_map.get(stage, 0):
                        problems.append(f"{label}:{field_name}_regressed")
            if not prior["unknown_tokens"].issubset(unknown_tokens):
                problems.append(f"{label}:unknown_token_state_regressed")
            for field_name, current in resume_state_values.items():
                if current + 2e-5 < prior["resume_state"].get(field_name, 0.0):
                    problems.append(f"{label}:resume_state_regressed")

        if (
            wall_seconds is not None and elapsed is not None
            and len(counters) == 5 and len(stage_maps) == 3
        ):
            prior = {
                "wall_seconds": wall_seconds,
                "elapsed_wall_seconds": elapsed,
                "counters": counters,
                "stage_maps": stage_maps,
                "unknown_tokens": unknown_tokens,
                "resume_state": resume_state_values,
                "available": available,
                "snapshot_at": (
                    snapshot_time
                    if snapshot_time is not None
                    else prior.get("snapshot_at") if prior is not None else None
                ),
            }

    if verification_reserve_ms is not None:
        if type(verification_reserve_ms) is not int or verification_reserve_ms < 0:
            problems.append("research_budget_verification_reserve_invalid")
        elif prior is None or prior.get("available") is None:
            problems.append("research_budget_verification_reserve_snapshot_missing")
        elif verification_reserve_ms > float(prior["available"]) * 1000.0 + 1.0:
            problems.append("research_budget_verification_reserve_exceeds_last_snapshot")

    return list(dict.fromkeys(problems))


def order_discovery_evidence(
    evidence_items: list[Any],
) -> tuple[list[Any], str | None]:
    """Order Discovery evidence by its durable per-run sequence.

    Older ledgers have no sequence field and retain repository order. Once a
    ledger contains any sequence, every Discovery event must carry a valid,
    unique positive integer; otherwise recovery cannot establish which budget
    snapshot or checkpoint receipt is authoritative and must fail closed.

    Callers that rebuild state from a durable Discovery ledger should use this
    shared ordering rule before validating cross-event relationships. The
    function does not mutate Evidence objects or their payloads.
    """
    sequences: list[int] = []
    has_sequence = False
    for item in evidence_items:
        data = getattr(item, "data", None)
        raw_sequence = (
            data.get("stage_sequence") if isinstance(data, dict) else None
        )
        if isinstance(data, dict) and "stage_sequence" in data:
            has_sequence = True
        if (
            isinstance(raw_sequence, bool)
            or not isinstance(raw_sequence, int)
            or raw_sequence <= 0
        ):
            sequences.append(0)
        else:
            sequences.append(raw_sequence)

    if not has_sequence:
        return evidence_items, None
    if any(sequence <= 0 for sequence in sequences):
        return evidence_items, "missing_or_invalid"
    if len(set(sequences)) != len(sequences):
        return evidence_items, "duplicate"
    if set(sequences) != set(range(1, len(sequences) + 1)):
        return evidence_items, "gap"
    ordered = sorted(
        zip(sequences, evidence_items),
        key=lambda pair: pair[0],
    )
    return [item for _, item in ordered], None


def restore_verification_reserve_ms(
    evidence_items: Any,
    recorded_reserve_ms: Any,
    *,
    now: datetime | None = None,
) -> tuple[int, dict[str, Any]]:
    """Rebase a persisted Verification reserve after process downtime.

    Only a version-3 Discovery budget snapshot has a wall-clock anchor suitable
    for charging time spent while the process was stopped. Legacy or malformed
    snapshots produce a zero reserve rather than granting stale budget.
    """
    computed_at = now or datetime.now(timezone.utc)
    if computed_at.utcoffset() is None:
        computed_at = datetime.now(timezone.utc)
    else:
        computed_at = computed_at.astimezone(timezone.utc)
    evidence = list(evidence_items) if isinstance(evidence_items, (list, tuple)) else []
    discovery_items = [
        item for item in evidence
        if getattr(item, "source", None) == "research.discovery"
    ]
    discovery_items, sequence_problem = order_discovery_evidence(discovery_items)
    base: dict[str, Any] = {
        "schema": "verification-budget-recovery/1",
        "computed_at": computed_at.isoformat(),
        "recorded_reserve_ms": recorded_reserve_ms,
        "applied_reserve_ms": 0,
    }
    if sequence_problem is not None:
        return 0, {
            **base,
            "status": "discovery_event_sequence_invalid",
            "reason": sequence_problem,
        }
    latest = discovery_items[-1] if discovery_items else None
    data = getattr(latest, "data", None)
    snapshot = data.get("task_budget_snapshot") if isinstance(data, dict) else None
    if type(recorded_reserve_ms) is not int or recorded_reserve_ms < 0:
        return 0, {**base, "status": "invalid_recorded_reserve"}
    if not isinstance(snapshot, dict):
        return 0, {**base, "status": "discovery_budget_snapshot_missing"}
    if snapshot.get("schema") != "research-task-budget-snapshot/3":
        return 0, {**base, "status": "legacy_snapshot_without_time_anchor"}
    snapshot_at_raw = snapshot.get("snapshot_at")
    if not isinstance(snapshot_at_raw, str):
        return 0, {**base, "status": "snapshot_time_invalid"}
    try:
        snapshot_at = datetime.fromisoformat(snapshot_at_raw.replace("Z", "+00:00"))
    except ValueError:
        return 0, {**base, "status": "snapshot_time_invalid"}
    if snapshot_at.utcoffset() is None:
        return 0, {**base, "status": "snapshot_time_invalid"}
    if snapshot_at > computed_at:
        return 0, {
            **base, "snapshot_at": snapshot_at.isoformat(),
            "downtime_ms": 0, "status": "snapshot_time_in_future",
        }
    downtime_ms = int(max(0.0, (computed_at - snapshot_at).total_seconds()) * 1000)
    available = snapshot.get("available")
    if (
        isinstance(available, bool)
        or not isinstance(available, (int, float))
        or not math.isfinite(float(available))
        or float(available) < 0
    ):
        return 0, {
            **base, "snapshot_at": snapshot_at.isoformat(),
            "downtime_ms": downtime_ms, "status": "snapshot_available_invalid",
        }
    available_at_snapshot_ms = max(0, int(float(available) * 1000))
    remaining_from_snapshot_ms = max(0, available_at_snapshot_ms - downtime_ms)
    applied = min(recorded_reserve_ms, remaining_from_snapshot_ms)
    return applied, {
        **base,
        "snapshot_at": snapshot_at.isoformat(),
        "downtime_ms": downtime_ms,
        "available_at_snapshot_ms": available_at_snapshot_ms,
        "remaining_from_snapshot_ms": remaining_from_snapshot_ms,
        "applied_reserve_ms": applied,
        "status": "adjusted" if applied < recorded_reserve_ms else "unchanged",
    }


def _valid_legacy_crash_identity_sidecar(
    path: Path,
    *,
    manifest: dict[str, Any],
    crash_name: str,
    crash_sha256: str,
) -> bool:
    """Accept the pre-sibling layout only when it binds to sealed crash bytes.

    Earlier discovery runs wrote ``.identity-*/crash_manifest.json`` under the
    ``crashes`` inventory after sealing the EpisodeRecord. Those sidecars were
    consequently absent from the inventory list. Keep those checkpoints
    readable while cross-checking their run, Episode, input name and exact
    content-addressed crash input. New runs keep identity manifests outside the
    raw artifact roots and link them through separate Task Evidence.
    """
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 64 * 1024:
            return False
        payload = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            return False
        episode = manifest.get("episode_record")
        if not isinstance(episode, dict):
            return False
        input_identity = payload.get("input")
        if not isinstance(input_identity, dict):
            return False
        if (
            payload.get("run_id") != manifest.get("run_id")
            or payload.get("episode_id") != episode.get("episode_id")
            or input_identity.get("name") != crash_name
            or input_identity.get("sha256") != crash_sha256
            or not isinstance(crash_sha256, str)
            or re.fullmatch(r"[0-9a-f]{64}", crash_sha256) is None
        ):
            return False
        if (
            episode.get("build_id")
            and payload.get("build_id") != episode.get("build_id")
        ):
            return False
        if (
            episode.get("source_snapshot_id")
            and payload.get("source_snapshot_id")
            != episode.get("source_snapshot_id")
        ):
            return False
        schema = payload.get("schema_version")
        return schema is None or (
            isinstance(schema, str)
            and re.fullmatch(r"stage-a/[1-9][0-9]*", schema) is not None
        )
    except (OSError, ValueError, TypeError, UnicodeError, json.JSONDecodeError):
        return False


def _validate_file_inventory(path: Path, item: Any) -> bool:
    """Check a bounded inventory and its files without following symlinks."""
    try:
        if path.stat().st_size > 1024 * 1024:
            return False
        manifest = json.loads(path.read_text(encoding="utf-8"))
        if (isinstance(manifest, dict)
                and manifest.get("schema") == "vulnagent-runner-output/1"):
            return _validate_runner_output_manifest(path, manifest)
        if (not isinstance(manifest, dict)
                or manifest.get("file_inventory_schema") not in {
                    "content-file-inventory/1", "content-file-inventory/2",
                }
                or not isinstance(manifest.get("files"), list)
                or len(manifest["files"]) > 4096):
            return False
        data = item.data
        if manifest.get("task_id") != getattr(item, "task_id", None):
            return False
        if any(manifest.get(k) != data[k] for k in ("task_id", "run_id", "target_id") if k in data):
            return False
        episode = manifest.get("episode_record")
        if "episode_id" in data and (not isinstance(episode, dict) or episode.get("episode_id") != data["episode_id"]):
            return False
        root = path.parent.resolve(strict=True)
        complete_inventory = manifest["file_inventory_schema"] == "content-file-inventory/2"
        if complete_inventory and manifest.get("inventory_roots") != ["rounds", "crashes"]:
            return False
        seen: set[str] = set()
        inventory_sha256: dict[str, str] = {}
        total = 0
        for entry in manifest["files"]:
            if not isinstance(entry, dict):
                return False
            name, size, expected = entry.get("path"), entry.get("size_bytes"), entry.get("sha256")
            if (not isinstance(name, str) or not name or "\\" in name
                    or type(size) is not int or size < 0
                    or not isinstance(expected, str) or re.fullmatch(r"[0-9a-f]{64}", expected) is None):
                return False
            relative = PurePosixPath(name)
            if (relative.is_absolute() or relative.as_posix() != name
                    or any(part in {".", ".."} for part in relative.parts) or name in seen):
                return False
            seen.add(name)
            inventory_sha256[name] = expected
            current = root
            for part in relative.parts:
                current = current / part
                if current.is_symlink():
                    return False
            resolved = current.resolve(strict=True)
            if not resolved.is_relative_to(root) or not resolved.is_file():
                return False
            total += size
            if total > 64 * 1024 * 1024 or resolved.stat().st_size != size:
                return False
            digest = hashlib.sha256()
            read_size = 0
            with resolved.open("rb") as stream:
                for block in iter(lambda: stream.read(65536), b""):
                    read_size += len(block)
                    if read_size > size:
                        return False
                    digest.update(block)
            if read_size != size or digest.hexdigest() != expected:
                return False
        if complete_inventory:
            actual: set[str] = set()
            identity_dirs: set[str] = set()
            identity_manifests: set[str] = set()
            episode_crashes = (
                episode.get("crashes") if isinstance(episode, dict) else None
            )
            known_crashes: dict[str, str] = {}
            if isinstance(episode_crashes, list):
                for crash in episode_crashes:
                    if not isinstance(crash, dict):
                        return False
                    crash_name = crash.get("input_name")
                    crash_sha256 = crash.get("input_sha256")
                    if (
                        not isinstance(crash_name, str)
                        or re.fullmatch(r"[A-Za-z0-9_.-]{1,240}", crash_name) is None
                        or crash_name in {".", ".."}
                        or crash_name in known_crashes
                    ):
                        return False
                    known_crashes[crash_name] = (
                        crash_sha256 if isinstance(crash_sha256, str) else ""
                    )
            for root_name in manifest["inventory_roots"]:
                directory = root / root_name
                if directory.is_symlink() or not directory.is_dir():
                    return False
                for candidate in directory.rglob("*"):
                    if candidate.is_symlink():
                        return False
                    relative_to_root = candidate.relative_to(directory).as_posix()
                    relative_parts = PurePosixPath(relative_to_root).parts
                    if (
                        root_name == "crashes"
                        and relative_parts
                        and relative_parts[0].startswith(".identity-")
                    ):
                        crash_name = relative_parts[0][len(".identity-"):]
                        if crash_name not in known_crashes:
                            return False
                        if len(relative_parts) == 1:
                            if not candidate.is_dir():
                                return False
                            identity_dirs.add(crash_name)
                            continue
                        if (
                            len(relative_parts) != 2
                            or relative_parts[1] != "crash_manifest.json"
                            or candidate.is_dir()
                        ):
                            return False
                        input_path = directory / crash_name
                        input_sha256 = inventory_sha256.get(
                            f"crashes/{crash_name}",
                        )
                        recorded_crash_sha256 = known_crashes[crash_name]
                        if (
                            not isinstance(input_sha256, str)
                            or (recorded_crash_sha256 and
                                recorded_crash_sha256 != input_sha256)
                            or not input_path.is_file()
                            or not _valid_legacy_crash_identity_sidecar(
                                candidate,
                                manifest=manifest,
                                crash_name=crash_name,
                                crash_sha256=input_sha256,
                            )
                        ):
                            return False
                        identity_manifests.add(crash_name)
                        # If the sidecar was already present when the older
                        # inventory was sealed, it must also match its listed
                        # digest. A sidecar written later is semantically
                        # validated above and remains outside the raw inventory.
                        sidecar_relative = (
                            f"crashes/{relative_to_root}"
                        )
                        if sidecar_relative in seen:
                            actual.add(sidecar_relative)
                        continue
                    if candidate.is_dir():
                        continue
                    if not candidate.is_file():
                        return False
                    actual.add(candidate.relative_to(root).as_posix())
                    if len(actual) > 4096:
                        return False
            if identity_dirs != identity_manifests:
                return False
            if actual != seen:
                return False
        primary = getattr(item, "artifact_path", None)
        if primary:
            if Path(primary).resolve(strict=True).relative_to(root).as_posix() not in seen:
                return False
        return True
    except (OSError, ValueError, RuntimeError, UnicodeError, json.JSONDecodeError):
        return False


def _validate_runner_output_manifest(path: Path, manifest: dict[str, Any]) -> bool:
    """Validate each bounded raw stream referenced by a Runner output manifest."""
    try:
        invocation_id = manifest.get("invocation_id")
        if (not isinstance(invocation_id, str)
                or re.fullmatch(r"[0-9a-f]{32}", invocation_id) is None
                or path.parent.name != invocation_id
                or manifest.get("container_name")
                != f"vulnagent-episode-{invocation_id}"):
            return False
        if manifest.get("status") not in {
            "completed", "process_failed", "output_limit_exceeded",
            "capture_failed", "cancelled", "timeout",
            "launch_or_capture_failed", "interrupted",
        }:
            return False
        returncode = manifest.get("returncode")
        if returncode is not None and type(returncode) is not int:
            return False
        limits = manifest.get("limits")
        if not isinstance(limits, dict):
            return False
        stream_limit = limits.get("bytes_per_stream")
        workspace_limit = limits.get("workspace_bytes")
        if (type(stream_limit) is not int or not 1 <= stream_limit <= 8 * 1024 * 1024
                or type(workspace_limit) is not int
                or not stream_limit <= workspace_limit <= 64 * 1024 * 1024):
            return False
        streams = manifest.get("streams")
        if not isinstance(streams, dict) or set(streams) != {"stdout", "stderr"}:
            return False
        root = path.parent.resolve(strict=True)
        total_stored = 0
        for name in ("stdout", "stderr"):
            stream = streams.get(name)
            if not isinstance(stream, dict):
                return False
            relative = stream.get("path")
            seen = stream.get("bytes_seen")
            stored = stream.get("bytes_stored")
            expected = stream.get("stored_sha256")
            full_digest = stream.get("sha256")
            truncated = stream.get("truncated")
            capture_error = stream.get("capture_error")
            if (relative != f"{name}.bin"
                    or type(seen) is not int or seen < 0
                    or type(stored) is not int or not 0 <= stored <= stream_limit
                    or seen < stored
                    or not isinstance(expected, str)
                    or re.fullmatch(r"[0-9a-f]{64}", expected) is None
                    or not isinstance(full_digest, str)
                    or re.fullmatch(r"[0-9a-f]{64}", full_digest) is None
                    or type(truncated) is not bool
                    or (capture_error is not None and not isinstance(capture_error, str))):
                return False
            current = path.parent / relative
            if current.is_symlink() or not current.is_file():
                return False
            resolved = current.resolve(strict=True)
            if (not resolved.is_relative_to(root)
                    or resolved.stat().st_size != stored):
                return False
            digest = hashlib.sha256()
            read_size = 0
            with resolved.open("rb") as stream:
                for block in iter(lambda: stream.read(65536), b""):
                    read_size += len(block)
                    if read_size > stream_limit:
                        return False
                    digest.update(block)
            if read_size != stored or digest.hexdigest() != expected:
                return False
            if not truncated and capture_error is None and full_digest != expected:
                return False
            if truncated and (seen <= stored or manifest.get("status")
                              not in {"output_limit_exceeded", "capture_failed"}):
                return False
            if not truncated and seen != stored and capture_error is None:
                return False
            total_stored += stored
            if total_stored > workspace_limit:
                return False
        return True
    except (OSError, ValueError, RuntimeError, UnicodeError):
        return False


def validate_evidence_artifact_identities(
    evidence_items: Any,
) -> list[str]:
    """Re-hash sealed Evidence artifacts before restoring an Agent boundary.

    Older or non-file Evidence references without ``artifact_sha256`` remain
    governed by their producer/consumer contract. When a digest is present,
    however, it must be a valid SHA-256 prefix and still match the referenced
    file. Producers may also supply bounded ``artifact_file_refs`` entries for
    companion files; those references are checked with the same digest rules.
    Both full digests and the 16-character prefixes used by replay logs are
    supported.
    """
    problems: list[str] = []
    try:
        items = list(evidence_items)
    except TypeError:
        return ["evidence_collection_invalid"]

    for item in items:
        data = getattr(item, "data", None)
        if not isinstance(data, dict):
            continue
        evidence_id = getattr(item, "evidence_id", "unknown")
        label = f"evidence_artifact:{evidence_id}"
        references: list[tuple[str, object, object, bool]] = []
        if "artifact_sha256" in data:
            references.append((
                "primary", getattr(item, "artifact_path", None),
                data.get("artifact_sha256"), False,
            ))
        related = data.get("artifact_file_refs")
        if "artifact_file_refs" in data:
            if not isinstance(related, list) or len(related) > 32:
                problems.append(f"{label}:related_references_invalid")
                continue
            seen_roles: set[str] = set()
            for index, reference in enumerate(related):
                if not isinstance(reference, dict):
                    problems.append(f"{label}:related_reference_{index}_invalid")
                    continue
                role = reference.get("role")
                if (
                    not isinstance(role, str)
                    or re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", role) is None
                    or role in seen_roles
                ):
                    problems.append(f"{label}:related_reference_{index}_role_invalid")
                    continue
                seen_roles.add(role)
                inventory = reference.get("validate_inventory", False)
                if type(inventory) is not bool:
                    problems.append(f"{label}:related_reference_{index}_invalid")
                    continue
                references.append((
                    role, reference.get("path"), reference.get("sha256"), inventory,
                ))

        for role, raw_path, recorded, inventory in references:
            reference_label = f"{label}:{role}"
            if not isinstance(raw_path, str) or not raw_path.strip():
                problems.append(f"{reference_label}:path_missing")
                continue
            expected = recorded.strip() if isinstance(recorded, str) else ""
            if (
                not isinstance(recorded, str)
                or re.fullmatch(r"[0-9a-fA-F]{16,64}", expected) is None
            ):
                problems.append(f"{reference_label}:digest_invalid")
                continue

            path = Path(raw_path.strip())
            try:
                if (role != "primary" and path.is_symlink()) or not path.is_file():
                    problems.append(f"{reference_label}:artifact_missing")
                    continue
                digest = hashlib.sha256()
                with path.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(65536), b""):
                        digest.update(chunk)
            except (OSError, ValueError):
                problems.append(f"{reference_label}:artifact_unavailable")
                continue
            actual = digest.hexdigest()
            if not actual.startswith(expected.casefold()):
                problems.append(f"{reference_label}:content_mismatch")
            elif inventory and not _validate_file_inventory(path, item):
                problems.append(f"{reference_label}:inventory_invalid")
    return problems


def _target_content_identity(path_value: str) -> tuple[str | None, str | None]:
    if not path_value.strip():
        return None, "target_path_missing"
    path = Path(path_value).expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path
    try:
        resolved = path.resolve(strict=True)
        if resolved.is_file():
            from vulnagent.research.content_manifest import sha256_file

            return sha256_file(resolved), None
        if resolved.is_dir():
            from vulnagent.research.content_manifest import build_content_manifest

            manifest = build_content_manifest(
                resolved, ignore_dirs=_TARGET_IGNORE_DIRS,
            )
            return _digest({
                "tree_hash": manifest["tree_hash"],
                "ignore_rules": manifest["ignore_rules"],
            }), None
        return None, "target_path_not_file_or_directory"
    except (OSError, ValueError, RuntimeError) as exc:
        logger.info("target checkpoint identity unavailable: %s", type(exc).__name__)
        return None, f"target_identity_{type(exc).__name__}"


@lru_cache(maxsize=1)
def _application_code_tree_hash() -> str:
    """Hash loaded checkout source once per process; deployment changes restart it."""
    from vulnagent.research.content_manifest import build_content_manifest

    manifest = build_content_manifest(_REPOSITORY_ROOT)
    return _digest({
        "tree_hash": manifest["tree_hash"],
        "ignore_rules": manifest["ignore_rules"],
    })


def build_checkpoint_identity(
    task: Any,
    runtime: Any,
    *,
    execution_identity: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build compact identity material without persisting source or secrets."""
    task_metadata, metadata_problems = _task_spec_metadata(task.metadata)
    task_spec = {
        "target": task.target.model_dump(mode="json"),
        "task_metadata": task_metadata,
        "execution_identity": execution_identity,
    }
    target_tree_hash, target_problem = _target_content_identity(task.target.path)
    if target_tree_hash is None:
        # Fail closed: an uncomputable target content identity can never be
        # treated as "equal to whatever was recorded".
        target_problem = target_problem or "target_identity_unavailable"

    try:
        code_tree_hash = _application_code_tree_hash()
        code_problem = None
    except Exception as exc:
        code_tree_hash = None
        code_problem = f"code_identity_{type(exc).__name__}"

    policy = component_fingerprint(getattr(runtime, "policy", None))
    router = component_fingerprint(getattr(runtime, "router", None))
    supervisor = component_fingerprint(getattr(runtime, "supervisor", None))
    model = component_fingerprint(getattr(runtime, "llm", None))
    tools = getattr(runtime, "tool_registry", None)
    tool_names = sorted(tools.names()) if tools is not None and callable(getattr(tools, "names", None)) else []
    tool_components = {
        str(spec.name): {
            "owner": str(spec.owner),
            **component_fingerprint(spec),
        }
        for spec in (tools.list_tools() if tools is not None and callable(getattr(tools, "list_tools", None)) else [])
    }
    agents = {
        str(route): component_fingerprint(agent)
        for route, agent in sorted(getattr(runtime, "_agents", {}).items())
    }
    global_material = {
        "policy": policy["digest"],
        "router": router["digest"],
        "supervisor": supervisor["digest"],
        "model": model["digest"],
        "tool_names": tool_names,
    }
    identity = {
        "schema": "task-checkpoint-identity/1",
        "task_spec_hash": _digest(task_spec),
        "target_tree_hash": target_tree_hash,
        "code_tree_hash": code_tree_hash,
        "runtime_global_hash": _digest(global_material),
        "runtime_global_complete": all(
            item["complete"] for item in (policy, router, supervisor, model)
        ),
        "agent_components": agents,
        "tool_components": tool_components,
        "problems": [
            problem for problem in (target_problem, code_problem) if problem
        ] + metadata_problems,
    }
    identity["identity_hash"] = _digest(identity)
    return identity


def _tool_consumers_complete(
    name: str,
    runtime: Any,
    completed_agents: list[str],
) -> bool:
    """Map stable logical tool prefixes to the Agent routes that may invoke them."""
    routes_by_prefix = {
        "source": ("source_analysis", "code_audit"),
        "binary.restore": ("program_restoration",),
        "binary.deobfuscate": ("code_deobfuscation",),
        "binary": ("binary_analysis",),
        "fuzz": ("fuzz",),
        "verification": ("verification",),
        "report": ("report",),
    }
    routes = next(
        (items for prefix, items in sorted(
            routes_by_prefix.items(), key=lambda item: -len(item[0]),
        ) if name.startswith(prefix + ".")),
        (),
    )
    agents = getattr(runtime, "_agents", {})
    consumers = [
        str(getattr(agents[route], "name", route))
        for route in routes if route in agents
    ]
    return bool(consumers) and all(name in completed_agents for name in consumers)


def validate_checkpoint_identity(
    recorded: Any,
    current: dict[str, Any],
    *,
    completed_agents: list[str],
    runtime: Any,
) -> list[str]:
    """Report identity mismatches for the core and not-yet-completed Agents."""
    problems: list[str] = []
    if not isinstance(recorded, dict) or recorded.get("schema") != "task-checkpoint-identity/1":
        return ["checkpoint_identity_missing_or_unsupported"]
    for key in ("task_spec_hash", "target_tree_hash", "code_tree_hash", "runtime_global_hash"):
        if not recorded.get(key) or recorded.get(key) != current.get(key):
            problems.append(f"identity_mismatch:{key}")
    if not recorded.get("runtime_global_complete") or not current.get("runtime_global_complete"):
        problems.append("runtime_global_identity_incomplete")

    old_agents = recorded.get("agent_components")
    new_agents = current.get("agent_components")
    if not isinstance(old_agents, dict) or not isinstance(new_agents, dict):
        return [*problems, "agent_component_identity_missing"]
    route_agents = getattr(runtime, "_agents", {})
    for route, agent in route_agents.items():
        name = str(getattr(agent, "name", route))
        if name in completed_agents:
            continue
        old = old_agents.get(route)
        new = new_agents.get(route)
        if not isinstance(old, dict) or not isinstance(new, dict):
            problems.append(f"agent_identity_missing:{route}")
        elif not old.get("complete") or not new.get("complete"):
            problems.append(f"agent_identity_incomplete:{route}")
        elif not old.get("digest") or old.get("digest") != new.get("digest"):
            problems.append(f"agent_identity_mismatch:{route}")
    old_tools = recorded.get("tool_components")
    new_tools = current.get("tool_components")
    if not isinstance(old_tools, dict) or not isinstance(new_tools, dict):
        problems.append("tool_component_identity_missing")
    else:
        pending_old = {
            name: item for name, item in old_tools.items()
            if not _tool_consumers_complete(name, runtime, completed_agents)
        }
        pending_new = {
            name: item for name, item in new_tools.items()
            if not _tool_consumers_complete(name, runtime, completed_agents)
        }
        if set(pending_old) != set(pending_new):
            problems.append("tool_registry_identity_mismatch")
        for name in set(pending_old) & set(pending_new):
            old, new = pending_old[name], pending_new[name]
            if not isinstance(old, dict) or not isinstance(new, dict):
                problems.append(f"tool_identity_missing:{name}")
            elif not old.get("complete") or not new.get("complete"):
                problems.append(f"tool_identity_incomplete:{name}")
            elif old.get("digest") != new.get("digest"):
                problems.append(f"tool_identity_mismatch:{name}")
    if current.get("problems"):
        problems.extend(str(item) for item in current["problems"])
    return problems


def validate_runtime_checkpoint_cursor(
    checkpoint: Any,
    *,
    task_id: str,
    runtime: Any,
) -> list[str]:
    """Validate a READY cursor before it controls component identity checks.

    ``completed_agents`` decides which runtime components may be skipped during
    identity comparison. Validate it against the executed route history first;
    otherwise a malformed cursor could mark an unexecuted Agent as complete and
    bypass the identity check for that Agent.
    """
    problems: list[str] = []
    if not isinstance(checkpoint, dict):
        return ["runtime_checkpoint_not_object"]
    if checkpoint.get("schema") != "agent-runtime-stage/1":
        problems.append("runtime_checkpoint_schema_unsupported")
    if checkpoint.get("task_id") != task_id:
        problems.append("runtime_checkpoint_task_mismatch")
    if checkpoint.get("phase") != "ready":
        problems.append("runtime_checkpoint_not_ready")

    agents = getattr(runtime, "_agents", None)
    if not isinstance(agents, dict) or not agents:
        return [*problems, "runtime_checkpoint_agent_registry_unavailable"]
    route_names: dict[str, str] = {}
    for route, agent in agents.items():
        name = getattr(agent, "name", None)
        if not isinstance(route, str) or not route or not isinstance(name, str) or not name:
            problems.append("runtime_checkpoint_agent_registry_invalid")
            continue
        route_names[route] = name

    route_history = checkpoint.get("route_history")
    completed_agents = checkpoint.get("completed_agents")
    pending_actions = checkpoint.get("pending_actions")
    runtime_metadata = checkpoint.get("runtime_metadata")
    step_count = checkpoint.get("step_count")
    if (
        not isinstance(route_history, list)
        or not route_history
        or any(not isinstance(route, str) or not route for route in route_history)
    ):
        problems.append("runtime_checkpoint_route_history_invalid")
        route_history = []
    if any(route not in route_names for route in route_history):
        problems.append("runtime_checkpoint_route_history_unknown_route")
    if (
        type(step_count) is not int
        or step_count < 1
        or step_count != len(route_history)
    ):
        problems.append("runtime_checkpoint_step_count_invalid")
    if (
        not route_history
        or checkpoint.get("current_agent") != route_history[-1]
        or checkpoint.get("route") != route_history[-1]
    ):
        problems.append("runtime_checkpoint_current_route_mismatch")
    if (
        not isinstance(completed_agents, list)
        or any(not isinstance(name, str) or not name for name in completed_agents)
    ):
        problems.append("runtime_checkpoint_completed_agents_invalid")
        completed_agents = []
    if (
        not isinstance(pending_actions, list)
        or any(not isinstance(action, str) for action in pending_actions)
    ):
        problems.append("runtime_checkpoint_pending_actions_invalid")
    if not isinstance(runtime_metadata, dict):
        problems.append("runtime_checkpoint_metadata_invalid")

    executed_agent_names = [route_names[route] for route in route_history if route in route_names]
    executed_counts = Counter(executed_agent_names)
    completed_counts = Counter(completed_agents)
    if any(name not in executed_counts for name in completed_counts):
        problems.append("runtime_checkpoint_completed_agent_not_executed")
    if any(count > executed_counts.get(name, 0) for name, count in completed_counts.items()):
        problems.append("runtime_checkpoint_completed_agent_count_exceeds_history")

    completed_index = 0
    for name in completed_agents:
        try:
            completed_index = executed_agent_names.index(name, completed_index) + 1
        except ValueError:
            problems.append("runtime_checkpoint_completed_agents_out_of_order")
            break

    return list(dict.fromkeys(problems))


def validate_in_progress_agent_checkpoint(
    checkpoint: Any,
    *,
    task_id: str,
    runtime: Any,
    route: str,
) -> list[str]:
    """Validate a completed-result receipt cursor before READY commit.

    Only Fuzz and Verification routes may use this path. Orchestrator must
    separately validate a durable, identity-bound AgentResult receipt; this
    cursor alone never authorizes replay of an unknown action.
    """
    problems: list[str] = []
    if route not in {"fuzz", "verification"}:
        return ["runtime_checkpoint_active_route_not_recoverable"]
    if not isinstance(checkpoint, dict):
        return ["runtime_checkpoint_not_object"]
    if checkpoint.get("schema") != "agent-runtime-stage/1":
        problems.append("runtime_checkpoint_schema_unsupported")
    if checkpoint.get("task_id") != task_id:
        problems.append("runtime_checkpoint_task_mismatch")
    if checkpoint.get("phase") != "in_progress":
        problems.append("runtime_checkpoint_not_in_progress")
    if checkpoint.get("route") != route:
        problems.append(f"runtime_checkpoint_active_route_not_{route}")

    agents = getattr(runtime, "_agents", None)
    if not isinstance(agents, dict) or not agents:
        return [*problems, "runtime_checkpoint_agent_registry_unavailable"]
    route_names: dict[str, str] = {}
    for route, agent in agents.items():
        name = getattr(agent, "name", None)
        if not isinstance(route, str) or not route or not isinstance(name, str) or not name:
            problems.append("runtime_checkpoint_agent_registry_invalid")
            continue
        route_names[route] = name
    if route not in route_names:
        problems.append(f"runtime_checkpoint_{route}_agent_unavailable")

    route_history = checkpoint.get("route_history")
    completed_agents = checkpoint.get("completed_agents")
    pending_actions = checkpoint.get("pending_actions")
    runtime_metadata = checkpoint.get("runtime_metadata")
    step_count = checkpoint.get("step_count")
    if (
        not isinstance(route_history, list)
        or any(not isinstance(route, str) or not route for route in route_history)
    ):
        problems.append("runtime_checkpoint_route_history_invalid")
        route_history = []
    if any(route not in route_names for route in route_history):
        problems.append("runtime_checkpoint_route_history_unknown_route")
    if route in route_history:
        problems.append(f"runtime_checkpoint_{route}_already_executed")
    if type(step_count) is not int or step_count < 0 or step_count != len(route_history):
        problems.append("runtime_checkpoint_step_count_invalid")
    expected_current = route_history[-1] if route_history else None
    if checkpoint.get("current_agent") != expected_current:
        problems.append("runtime_checkpoint_current_agent_invalid")
    if (
        not isinstance(completed_agents, list)
        or any(not isinstance(name, str) or not name for name in completed_agents)
    ):
        problems.append("runtime_checkpoint_completed_agents_invalid")
        completed_agents = []
    if route_names.get(route) in completed_agents:
        problems.append(f"runtime_checkpoint_{route}_marked_completed")
    if (
        not isinstance(pending_actions, list)
        or any(not isinstance(action, str) for action in pending_actions)
    ):
        problems.append("runtime_checkpoint_pending_actions_invalid")
    if not isinstance(runtime_metadata, dict):
        problems.append("runtime_checkpoint_metadata_invalid")

    executed_names = [
        route_names[route] for route in route_history if route in route_names
    ]
    executed_counts = Counter(executed_names)
    completed_counts = Counter(completed_agents)
    if any(name not in executed_counts for name in completed_counts):
        problems.append("runtime_checkpoint_completed_agent_not_executed")
    if any(count > executed_counts.get(name, 0) for name, count in completed_counts.items()):
        problems.append("runtime_checkpoint_completed_agent_count_exceeds_history")
    completed_index = 0
    for name in completed_agents:
        try:
            completed_index = executed_names.index(name, completed_index) + 1
        except ValueError:
            problems.append("runtime_checkpoint_completed_agents_out_of_order")
            break
    return list(dict.fromkeys(problems))


def validate_in_progress_fuzz_checkpoint(
    checkpoint: Any,
    *,
    task_id: str,
    runtime: Any,
) -> list[str]:
    """Backward-compatible Fuzz wrapper for the shared cursor validator."""
    return validate_in_progress_agent_checkpoint(
        checkpoint, task_id=task_id, runtime=runtime, route="fuzz",
    )


def validate_in_progress_verification_checkpoint(
    checkpoint: Any,
    *,
    task_id: str,
    runtime: Any,
) -> list[str]:
    """Validate an in-progress Verification cursor for receipt-only recovery."""
    return validate_in_progress_agent_checkpoint(
        checkpoint, task_id=task_id, runtime=runtime, route="verification",
    )
