"""Deterministic observation ledger for the bounded orchestration loop.

The ledger is a *view* over already-produced run facts (a FUZZ_RESULT message,
report limitations, existing Evidence).  It is deliberately:

- pure: built from ``(task, context, state)`` only, never from storage, model
  output or the clock;
- deterministic: identical input produces identical observation ids and an
  identical ``digest`` (canonical JSON, sorted observations);
- non-authoritative: it never creates an ``evidence_id`` and never writes a
  task/candidate status.

Integrity states are fail-closed.  A missing or unparsable field is recorded as
``MISSING`` / ``MALFORMED`` / ``UNSUPPORTED`` with a reason, never coerced into
a measured zero or "satisfied" value.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from vulnagent.contracts import AgentMessageType, AnalysisContext, Task

from .state import RuntimeState

SCHEMA = "observation-ledger/1"

OBSERVATION_ID_PREFIX = "obs_"
EVIDENCE_ID_PREFIX = "evidence-"


class ObservationState(str, Enum):
    """How much a single field can be trusted."""

    MEASURED = "measured"        # field exists and its type/range is valid
    MISSING = "missing"          # required field is absent
    MALFORMED = "malformed"      # present but wrong type/shape/range
    UNSUPPORTED = "unsupported"  # schema/version is not recognised


_MEASURED_CONFIDENCE = (0.5, 1.0)


def canonical_json(value: object) -> str:
    """Canonical JSON used by every fingerprint (stable key/format rules)."""

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _sha256(value: object) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def confidence_for(
    state: ObservationState,
    *,
    owned_evidence: bool = False,
    identity_matched: bool = False,
) -> float:
    """Fixed confidence mapping.  No model may score an observation."""

    if state is not ObservationState.MEASURED:
        return 0.0
    if owned_evidence and identity_matched:
        return 1.0
    return 0.5


def _observation_id(
    *,
    kind: str,
    key: str,
    source_ref: str,
    state: ObservationState,
    value: object,
) -> str:
    payload = {
        "schema": SCHEMA,
        "kind": kind,
        "key": key,
        "source_ref": source_ref,
        "state": state.value,
        "value": value,
    }
    return OBSERVATION_ID_PREFIX + _sha256(payload)[:16]


@dataclass(frozen=True, slots=True)
class Observation:
    """One measured (or explicitly unavailable) run fact."""

    observation_id: str
    kind: str
    key: str
    state: ObservationState
    value: object | None
    source_kind: str
    source_ref: str
    field_path: str
    evidence_refs: tuple[str, ...] = ()
    observed_at: str | None = None
    timestamp_source: str = "unavailable"
    confidence: float = 0.0
    reason: str = ""

    def __post_init__(self) -> None:
        if not self.observation_id.startswith(OBSERVATION_ID_PREFIX):
            raise ValueError("observation id must use the obs_ namespace")
        if self.observation_id.startswith(EVIDENCE_ID_PREFIX):
            raise ValueError("observation id must never be an evidence id")
        if self.state is ObservationState.MEASURED:
            if self.value is None:
                raise ValueError("measured observation requires a value")
            if self.confidence not in _MEASURED_CONFIDENCE:
                raise ValueError(
                    "measured confidence must be one of the fixed values"
                )
        else:
            if self.value is not None:
                raise ValueError(
                    "non-measured observation must not carry a value"
                )
            if self.confidence != 0.0:
                raise ValueError("non-measured confidence must be 0.0")
            if not self.reason:
                raise ValueError("non-measured observation requires a reason")
        if self.observed_at is None and self.timestamp_source != "unavailable":
            raise ValueError(
                "timestamp_source must be unavailable when observed_at is None"
            )
        if self.observed_at is not None and self.timestamp_source == "unavailable":
            raise ValueError(
                "observed_at requires a real timestamp_source"
            )

    def to_dict(self) -> dict[str, object]:
        """Full, JSON-safe representation used only for the digest."""

        return {
            "observation_id": self.observation_id,
            "kind": self.kind,
            "key": self.key,
            "state": self.state.value,
            "value": self.value,
            "source_kind": self.source_kind,
            "source_ref": self.source_ref,
            "field_path": self.field_path,
            "evidence_refs": list(self.evidence_refs),
            "observed_at": self.observed_at,
            "timestamp_source": self.timestamp_source,
            "confidence": self.confidence,
            "reason": self.reason,
        }


def new_observation(
    *,
    kind: str,
    key: str,
    source_kind: str,
    source_ref: str,
    field_path: str,
    value: object | None = None,
    state: ObservationState = ObservationState.MEASURED,
    evidence_refs: tuple[str, ...] = (),
    observed_at: str | None = None,
    timestamp_source: str | None = None,
    confidence: float | None = None,
    identity_matched: bool = False,
    reason: str = "",
) -> Observation:
    """Build an observation with a derived id and fixed confidence."""

    if timestamp_source is None:
        timestamp_source = (
            "unavailable" if observed_at is None else "message"
        )
    if confidence is None:
        confidence = confidence_for(
            state,
            owned_evidence=bool(evidence_refs),
            identity_matched=identity_matched,
        )
    return Observation(
        observation_id=_observation_id(
            kind=kind,
            key=key,
            source_ref=source_ref,
            state=state,
            value=value,
        ),
        kind=kind,
        key=key,
        state=state,
        value=value,
        source_kind=source_kind,
        source_ref=source_ref,
        field_path=field_path,
        evidence_refs=tuple(sorted(set(evidence_refs))),
        observed_at=observed_at,
        timestamp_source=timestamp_source,
        confidence=confidence,
        reason=reason,
    )


def _sort_key(observation: Observation) -> tuple[str, str, str, str, str]:
    """Total, input-order-independent ordering."""

    return (
        observation.source_kind,
        observation.source_ref,
        observation.kind,
        observation.key,
        observation.observation_id,
    )


@dataclass(frozen=True, slots=True)
class ObservationLedger:
    """The deterministic, replayable observation set of one round."""

    schema: str
    task_id: str
    run_id: str
    round_index: int
    observations: tuple[Observation, ...]
    extraction_errors: tuple[str, ...]
    digest: str

    def get(self, key: str) -> Observation | None:
        """Return the first observation with ``key`` (sorted order)."""

        for observation in self.observations:
            if observation.key == key:
                return observation
        return None

    def to_public_dict(self) -> dict[str, object]:
        """Compact, JSON-safe summary stored in context/runtime metadata."""

        states: dict[str, int] = {}
        for observation in self.observations:
            states[observation.state.value] = (
                states.get(observation.state.value, 0) + 1
            )
        return {
            "schema": self.schema,
            "task_id": self.task_id,
            "run_id": self.run_id,
            "round_index": self.round_index,
            "digest": self.digest,
            "observation_count": len(self.observations),
            "extraction_errors": list(self.extraction_errors),
            "states": states,
        }


def make_ledger(
    *,
    task_id: str,
    run_id: str,
    round_index: int,
    observations: list[Observation] | tuple[Observation, ...],
    extraction_errors: list[str] | tuple[str, ...] = (),
) -> ObservationLedger:
    """Sort, de-duplicate and fingerprint a raw observation list."""

    if round_index < 0:
        raise ValueError("round_index cannot be negative")
    unique: dict[str, Observation] = {}
    for observation in observations:
        unique.setdefault(observation.observation_id, observation)
    ordered = tuple(sorted(unique.values(), key=_sort_key))
    errors = tuple(sorted({str(item) for item in extraction_errors if item}))
    digest = "sha256:" + _sha256(
        {
            "schema": SCHEMA,
            "task_id": task_id,
            "run_id": run_id,
            "round_index": round_index,
            "observations": [item.to_dict() for item in ordered],
            "extraction_errors": list(errors),
        }
    )
    return ObservationLedger(
        schema=SCHEMA,
        task_id=task_id,
        run_id=run_id,
        round_index=round_index,
        observations=ordered,
        extraction_errors=errors,
        digest=digest,
    )


# ---------------------------------------------------------------------------
# Extraction (T2): turn already-produced run facts into observations
# ---------------------------------------------------------------------------

FUZZ_RESULT_MESSAGE = AgentMessageType.FUZZ_RESULT.value

#: Observations whose absence must stop the loop instead of being "satisfied".
REQUIRED_OBSERVATION_KEYS = frozenset({
    "coverage.status",
    "crash.total",
    "harness.build_valid",
    "harness.smoke",
    "harness.input_reach",
})

_NO_FUZZ_REASON = "no_fuzz_result_message"
_MAX_REASON_IDS = 8


def _attribute(message: object, name: str, default: object = None) -> object:
    if isinstance(message, dict):
        return message.get(name, default)
    return getattr(message, name, default)


def _message_type(message: object) -> str:
    value = _attribute(message, "message_type")
    value = getattr(value, "value", value)
    return value if isinstance(value, str) else ""


def _message_id(message: object) -> str:
    value = _attribute(message, "message_id")
    return value if isinstance(value, str) and value else ""


def _message_payload(message: object) -> dict[str, object] | None:
    value = _attribute(message, "payload")
    return value if isinstance(value, dict) else None


def _message_timestamp(message: object) -> tuple[str | None, str]:
    value = _attribute(message, "created_at")
    if isinstance(value, datetime):
        stamp = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return stamp.astimezone(timezone.utc).isoformat(), "message"
    if isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None, "unavailable"
        if parsed.tzinfo is None:
            return None, "unavailable"
        return value, "message"
    return None, "unavailable"


def _shape_ok(raw: object, shape: str) -> bool:
    if shape == "str":
        return isinstance(raw, str) and bool(raw)
    if shape == "bool":
        return isinstance(raw, bool)
    if shape == "int":
        return isinstance(raw, int) and not isinstance(raw, bool)
    if shape == "number":
        return (
            isinstance(raw, (int, float))
            and not isinstance(raw, bool)
            and math.isfinite(float(raw))
        )
    if shape == "str_list":
        return isinstance(raw, (list, tuple)) and all(
            isinstance(item, str) for item in raw
        )
    return False


def _normalize(raw: object, shape: str) -> object:
    if shape == "number":
        return float(raw)
    if shape == "str_list":
        return tuple(sorted({str(item) for item in raw}))
    return raw


def _observe(
    *,
    kind: str,
    key: str,
    raw: object,
    shape: str,
    source_kind: str,
    source_ref: str,
    field_path: str,
    observed_at: str | None,
    timestamp_source: str,
    errors: list[str],
    problem: ObservationState | None = None,
    problem_reason: str = "",
    missing_reason: str = "",
    nullable: bool = True,
    minimum: float | None = None,
    maximum: float | None = None,
) -> Observation:
    """Build one observation, recording every problem explicitly."""

    if problem is not None:
        if problem_reason:
            errors.append(problem_reason)
        return new_observation(
            kind=kind,
            key=key,
            state=problem,
            source_kind=source_kind,
            source_ref=source_ref,
            field_path=field_path,
            observed_at=observed_at,
            timestamp_source=timestamp_source,
            reason=problem_reason or missing_reason or "unavailable",
        )
    if raw is None and nullable:
        return new_observation(
            kind=kind,
            key=key,
            state=ObservationState.MISSING,
            source_kind=source_kind,
            source_ref=source_ref,
            field_path=field_path,
            observed_at=observed_at,
            timestamp_source=timestamp_source,
            reason=missing_reason or "field_unavailable",
        )
    if not _shape_ok(raw, shape):
        errors.append(f"{field_path}:malformed")
        return new_observation(
            kind=kind,
            key=key,
            state=ObservationState.MALFORMED,
            source_kind=source_kind,
            source_ref=source_ref,
            field_path=field_path,
            observed_at=observed_at,
            timestamp_source=timestamp_source,
            reason=f"{field_path}:malformed",
        )
    value = _normalize(raw, shape)
    if shape in {"int", "number"}:
        numeric = float(value)
        if (minimum is not None and numeric < minimum) or (
            maximum is not None and numeric > maximum
        ):
            errors.append(f"{field_path}:out_of_range")
            return new_observation(
                kind=kind,
                key=key,
                state=ObservationState.MALFORMED,
                source_kind=source_kind,
                source_ref=source_ref,
                field_path=field_path,
                observed_at=observed_at,
                timestamp_source=timestamp_source,
                reason=f"{field_path}:out_of_range",
            )
    return new_observation(
        kind=kind,
        key=key,
        value=value,
        source_kind=source_kind,
        source_ref=source_ref,
        field_path=field_path,
        observed_at=observed_at,
        timestamp_source=timestamp_source,
    )


def _remember(errors: list[str], reason: str | None) -> None:
    if reason:
        errors.append(reason)


def _collect_coverage(
    *,
    metadata: dict[str, object],
    stages: dict[str, object] | None,
    stages_problem: ObservationState | None,
    stages_reason: str,
    native: bool,
    baseline_fallback: float | None,
    observed_at: str | None,
    timestamp_source: str,
    source_ref: str,
    observations: list[Observation],
    errors: list[str],
) -> None:
    if native:
        stats_complete = metadata.get("stats_complete")
        if "stats_complete" not in metadata:
            status_problem, status_reason = ObservationState.MISSING, "stats_complete:missing"
        elif not isinstance(stats_complete, bool):
            status_problem, status_reason = ObservationState.MALFORMED, "stats_complete:malformed"
        else:
            status_problem = None
            status_reason = ""
        status_value = (
            ("ok" if stats_complete else "unavailable")
            if status_problem is None else None
        )
        observations.append(
            _observe(
                kind="coverage", key="coverage.status", raw=status_value,
                shape="str", source_kind="fuzz_result", source_ref=source_ref,
                field_path="metadata.stats_complete", observed_at=observed_at,
                timestamp_source=timestamp_source, errors=errors,
                problem=status_problem, problem_reason=status_reason,
                missing_reason=status_reason,
            )
        )
        rate_raw = metadata.get("coverage")
        if status_problem is None and stats_complete is True:
            rate_problem: ObservationState | None = None
            rate_reason = "coverage_rate_unavailable"
        else:
            rate_problem = ObservationState.MISSING
            rate_reason = "coverage_stats_incomplete"
        observations.append(
            _observe(
                kind="coverage", key="coverage.target_coverage_rate",
                raw=rate_raw if rate_problem is None else None,
                shape="number", source_kind="fuzz_result", source_ref=source_ref,
                field_path="metadata.coverage", observed_at=observed_at,
                timestamp_source=timestamp_source, errors=errors,
                problem=rate_problem, problem_reason=rate_reason,
                missing_reason=rate_reason, minimum=0.0, maximum=1.0,
            )
        )
        delta_raw: int | None = None
        delta_problem: ObservationState | None = None
        delta_reason = "coverage_delta_unavailable"
        if status_problem is None and stats_complete is True:
            features = metadata.get("features")
            initial_features = metadata.get("initial_features")
            if (
                isinstance(features, int) and not isinstance(features, bool)
                and isinstance(initial_features, int)
                and not isinstance(initial_features, bool)
            ):
                delta_raw = features - initial_features
            else:
                delta_reason = "coverage_features:missing"
        else:
            delta_problem = ObservationState.MISSING
            delta_reason = "coverage_stats_incomplete"
        observations.append(
            _observe(
                kind="coverage", key="coverage.delta", raw=delta_raw,
                shape="int", source_kind="fuzz_result", source_ref=source_ref,
                field_path="metadata.features", observed_at=observed_at,
                timestamp_source=timestamp_source, errors=errors,
                problem=delta_problem, problem_reason=delta_reason,
                missing_reason=delta_reason,
            )
        )
        observations.append(
            new_observation(
                kind="coverage", key="coverage.reachable_not_observed",
                state=ObservationState.MISSING, source_kind="fuzz_result",
                source_ref=source_ref,
                field_path="metadata.stages.coverage_layers.reachable_not_observed",
                observed_at=observed_at, timestamp_source=timestamp_source,
                reason="reachable_gap_unavailable",
            )
        )
        observations.append(
            new_observation(
                kind="coverage", key="coverage.target_effectively_tested",
                state=ObservationState.MISSING, source_kind="fuzz_result",
                source_ref=source_ref,
                field_path="metadata.stages.coverage_layers.target_effectively_tested",
                observed_at=observed_at, timestamp_source=timestamp_source,
                reason="target_effectively_tested:unavailable",
            )
        )
        return

    if stages_problem is not None or stages is None:
        reason = stages_reason or "stages:missing"
        for key in (
            "coverage.status",
            "coverage.target_coverage_rate",
            "coverage.delta",
            "coverage.reachable_not_observed",
            "coverage.target_effectively_tested",
        ):
            observations.append(
                new_observation(
                    kind="coverage", key=key,
                    state=stages_problem or ObservationState.MISSING,
                    source_kind="fuzz_result", source_ref=source_ref,
                    field_path="metadata.stages", observed_at=observed_at,
                    timestamp_source=timestamp_source, reason=reason,
                )
            )
        return

    layers = stages.get("coverage_layers")
    if "coverage_layers" not in stages:
        layers_problem, layers_reason = ObservationState.MISSING, "coverage_layers:missing"
    elif not isinstance(layers, dict):
        layers_problem, layers_reason = ObservationState.MALFORMED, "coverage_layers:not_mapping"
    else:
        layers_problem, layers_reason = None, ""
    _remember(errors, layers_reason if layers_problem else None)

    layers_dict = layers if isinstance(layers, dict) else None
    observations.append(
        _observe(
            kind="coverage", key="coverage.status",
            raw=layers_dict.get("status") if layers_dict else None,
            shape="str", source_kind="fuzz_result", source_ref=source_ref,
            field_path="metadata.stages.coverage_layers.status",
            observed_at=observed_at, timestamp_source=timestamp_source,
            errors=errors, problem=layers_problem, problem_reason=layers_reason,
            missing_reason="coverage_status:missing",
        )
    )
    observations.append(
        _observe(
            kind="coverage", key="coverage.target_coverage_rate",
            raw=layers_dict.get("target_coverage_rate") if layers_dict else None,
            shape="number", source_kind="fuzz_result", source_ref=source_ref,
            field_path="metadata.stages.coverage_layers.target_coverage_rate",
            observed_at=observed_at, timestamp_source=timestamp_source,
            errors=errors, problem=layers_problem, problem_reason=layers_reason,
            missing_reason="coverage_rate_unavailable",
            minimum=0.0, maximum=1.0,
        )
    )

    current_rate = layers_dict.get("target_coverage_rate") if layers_dict else None
    initial_layers = stages.get("coverage_layers_initial")
    if not isinstance(initial_layers, dict):
        initial_layers = None
    baseline_rate = (
        initial_layers.get("target_coverage_rate")
        if isinstance(initial_layers, dict) else None
    )
    if not (
        isinstance(baseline_rate, (int, float))
        and not isinstance(baseline_rate, bool)
    ):
        baseline_rate = baseline_fallback
    delta_value: float | None = None
    delta_problem: ObservationState | None = layers_problem
    delta_reason = layers_reason or "coverage_delta_unavailable"
    if delta_problem is None:
        if (
            isinstance(current_rate, (int, float))
            and not isinstance(current_rate, bool)
            and isinstance(baseline_rate, (int, float))
            and not isinstance(baseline_rate, bool)
        ):
            delta_value = float(current_rate) - float(baseline_rate)
        elif isinstance(baseline_rate, (int, float)) and not isinstance(baseline_rate, bool):
            delta_reason = "coverage_rate_unavailable"
        else:
            delta_reason = "coverage_delta_unavailable"
    observations.append(
        _observe(
            kind="coverage", key="coverage.delta",
            raw=delta_value if delta_value is not None else None,
            shape="number", source_kind="fuzz_result", source_ref=source_ref,
            field_path="metadata.stages.coverage_layers",
            observed_at=observed_at, timestamp_source=timestamp_source,
            errors=errors,
            problem=(
                delta_problem
                if delta_problem is not None
                else (None if delta_value is not None else ObservationState.MISSING)
            ),
            problem_reason=delta_reason,
            missing_reason=delta_reason,
        )
    )
    observations.append(
        _observe(
            kind="coverage", key="coverage.reachable_not_observed",
            raw=layers_dict.get("reachable_not_observed") if layers_dict else None,
            shape="str_list", source_kind="fuzz_result", source_ref=source_ref,
            field_path="metadata.stages.coverage_layers.reachable_not_observed",
            observed_at=observed_at, timestamp_source=timestamp_source,
            errors=errors, problem=layers_problem, problem_reason=layers_reason,
            missing_reason="reachable_gap_unavailable",
        )
    )
    observations.append(
        _observe(
            kind="coverage", key="coverage.target_effectively_tested",
            raw=layers_dict.get("target_effectively_tested") if layers_dict else None,
            shape="bool", source_kind="fuzz_result", source_ref=source_ref,
            field_path="metadata.stages.coverage_layers.target_effectively_tested",
            observed_at=observed_at, timestamp_source=timestamp_source,
            errors=errors, problem=layers_problem, problem_reason=layers_reason,
            missing_reason="target_effectively_tested:unavailable",
        )
    )


def _collect_crash(
    *,
    payload: dict[str, object],
    stages: dict[str, object] | None,
    stages_problem: ObservationState | None,
    stages_reason: str,
    observed_at: str | None,
    timestamp_source: str,
    source_ref: str,
    observations: list[Observation],
    errors: list[str],
) -> None:
    crash_block = stages.get("crash_clustering") if isinstance(stages, dict) else None
    payload_crashes = payload.get("crashes")

    def _crash_field(key: str, field: str) -> None:
        raw = crash_block.get(field) if isinstance(crash_block, dict) else None
        problem = stages_problem
        reason = stages_reason or (
            "stages:missing" if stages_problem is not None
            else "crash_clustering:missing"
        )
        if isinstance(crash_block, dict) and field in crash_block:
            problem = None
            reason = ""
        if problem is None and raw is None:
            if key == "crash.total" and isinstance(payload_crashes, int) and not isinstance(payload_crashes, bool):
                raw = payload_crashes
            else:
                problem = ObservationState.MISSING
                reason = "crash_clustering:missing"
        observations.append(
            _observe(
                kind="crash", key=key, raw=raw, shape="int",
                source_kind="fuzz_result", source_ref=source_ref,
                field_path=(
                    f"metadata.stages.crash_clustering.{field}"
                    if key != "crash.total" else "payload.crashes"
                ),
                observed_at=observed_at, timestamp_source=timestamp_source,
                errors=errors, problem=problem, problem_reason=reason,
                missing_reason=reason, minimum=0.0,
            )
        )

    _crash_field("crash.total", "total")
    _crash_field("crash.clusters", "clusters")

    for key, stage_key in (
        ("crash.harness_rejected", "harness_rejected_crashes"),
        ("crash.harness_reach_unproven", "harness_reach_unproven_crashes"),
    ):
        raw = stages.get(stage_key) if isinstance(stages, dict) else None
        problem = stages_problem
        reason = stages_reason or "stages:missing"
        if isinstance(stages, dict) and stage_key in stages:
            problem = None
            reason = ""
        if problem is None and raw is None:
            problem = ObservationState.MISSING
            reason = f"{stage_key}:missing"
        observations.append(
            _observe(
                kind="crash", key=key, raw=raw, shape="int",
                source_kind="fuzz_result", source_ref=source_ref,
                field_path=f"metadata.stages.{stage_key}",
                observed_at=observed_at, timestamp_source=timestamp_source,
                errors=errors, problem=problem, problem_reason=reason,
                missing_reason=reason, minimum=0.0,
            )
        )


def _collect_harness(
    *,
    metadata: dict[str, object],
    stages: dict[str, object] | None,
    observed_at: str | None,
    timestamp_source: str,
    source_ref: str,
    observations: list[Observation],
    errors: list[str],
) -> None:
    gate = metadata.get("gate")
    validity_block = stages.get("harness_validity") if isinstance(stages, dict) else None
    source: dict[str, object] | None
    problem: ObservationState | None
    reason: str
    if "gate" in metadata and not isinstance(gate, dict):
        source, problem, reason = None, ObservationState.MALFORMED, "gate:not_mapping"
    elif isinstance(validity_block, dict):
        source, problem, reason = validity_block, None, ""
    elif "harness_validity" in (stages or {}) and not isinstance(validity_block, dict):
        source, problem, reason = None, ObservationState.MALFORMED, "harness_validity:not_mapping"
    elif isinstance(gate, dict):
        source, problem, reason = gate, None, ""
    else:
        source, problem, reason = None, ObservationState.MISSING, "harness:missing"
    _remember(errors, reason if problem else None)

    def _harness_field(key: str, field: str, shape: str) -> None:
        raw = source.get(field) if source is not None else None
        observations.append(
            _observe(
                kind="harness", key=key, raw=raw, shape=shape,
                source_kind="fuzz_result", source_ref=source_ref,
                field_path=f"metadata.{field}", observed_at=observed_at,
                timestamp_source=timestamp_source, errors=errors,
                problem=problem, problem_reason=reason,
                missing_reason=f"harness.{field}:missing",
            )
        )

    _harness_field("harness.build_valid", "build_valid", "bool")
    _harness_field("harness.smoke", "smoke", "str")
    _harness_field("harness.input_reach", "input_reach_state", "str")
    _harness_field("harness.type_origin", "type_origin", "str")
    _harness_field("harness.validity", "validity", "str")
    _harness_field("harness.candidates_allowed", "candidates_allowed", "bool")
    _harness_field("harness.verdict", "verdict", "str")
    _harness_field("harness.attribution", "attribution", "str")


def _collect_evidence(
    *,
    context: AnalysisContext,
    observed_at: str | None,
    timestamp_source: str,
    observations: list[Observation],
    errors: list[str],
) -> None:
    known_ids = {
        item.evidence_id for item in context.evidence
        if isinstance(getattr(item, "evidence_id", None), str)
    }
    referenced: set[str] = set()
    for finding in context.findings:
        for evidence_id in finding.evidence_ids or ():
            if isinstance(evidence_id, str) and evidence_id:
                referenced.add(evidence_id)
    dangling = sorted(referenced - known_ids)
    if dangling:
        errors.append("evidence_ids:dangling")
        observations.append(
            new_observation(
                kind="evidence", key="evidence.dangling",
                state=ObservationState.MALFORMED, source_kind="context",
                source_ref="context.findings",
                field_path="findings[].evidence_ids",
                observed_at=observed_at, timestamp_source=timestamp_source,
                reason="evidence_ids:dangling:" + ",".join(dangling[:_MAX_REASON_IDS]),
            )
        )
    else:
        observations.append(
            new_observation(
                kind="evidence", key="evidence.dangling", value=(),
                source_kind="context", source_ref="context.findings",
                field_path="findings[].evidence_ids",
                observed_at=observed_at, timestamp_source=timestamp_source,
            )
        )

    report_missing: tuple[str, ...] | None = None
    evidence_complete: bool | None = None
    if context.reports:
        content = context.reports[-1].content
        limitations = content.get("limitations") if isinstance(content, dict) else None
        if isinstance(limitations, dict):
            raw_missing = limitations.get("missing_evidence_ids")
            if isinstance(raw_missing, (list, tuple)) and all(
                isinstance(item, str) for item in raw_missing
            ):
                report_missing = tuple(sorted({item for item in raw_missing if item}))
            complete = limitations.get("evidence_complete")
            if isinstance(complete, bool):
                evidence_complete = complete
        else:
            _remember(errors, "report_limitations:not_mapping")
    observations.append(
        new_observation(
            kind="evidence", key="evidence.complete",
            value=evidence_complete,
            state=(
                ObservationState.MEASURED if evidence_complete is not None
                else ObservationState.MISSING
            ),
            source_kind="context", source_ref="context.reports",
            field_path="reports[-1].content.limitations.evidence_complete",
            observed_at=observed_at, timestamp_source=timestamp_source,
            reason=("" if evidence_complete is not None else "report_limitations:missing"),
        )
    )

    audit = context.metadata.get("evidence_audit")
    audit_missing: tuple[str, ...] | None = None
    audit_mismatch: tuple[str, ...] | None = None
    audit_undetermined: tuple[str, ...] | None = None
    audit_grade: str | None = None
    audit_problem: ObservationState | None = None
    audit_reason = ""
    if "evidence_audit" in context.metadata:
        if not isinstance(audit, dict):
            audit_problem, audit_reason = ObservationState.MALFORMED, "evidence_audit:not_mapping"
        else:
            grade_raw = audit.get("evidence_grade", audit.get("grade"))
            if isinstance(grade_raw, str) and grade_raw:
                audit_grade = grade_raw

            def _ids(name: str) -> tuple[str, ...] | None:
                raw = audit.get(name)
                if isinstance(raw, (list, tuple)) and all(
                    isinstance(item, str) for item in raw
                ):
                    return tuple(sorted({item for item in raw if item}))
                return None

            audit_missing = _ids("missing")
            audit_mismatch = _ids("mismatch")
            audit_undetermined = _ids("undetermined")
            if audit_missing is None and audit_mismatch is None and audit_undetermined is None:
                audit_problem = ObservationState.MALFORMED
                audit_reason = "evidence_audit:not_mapping"
    else:
        audit_problem, audit_reason = ObservationState.MISSING, "evidence_audit:missing"
    _remember(errors, audit_reason if audit_problem else None)

    missing_sources: list[tuple[str, ...]] = [tuple(dangling)]
    if report_missing is not None:
        missing_sources.append(report_missing)
    if audit_missing is not None:
        missing_sources.append(audit_missing)
    missing_value = tuple(sorted({item for source in missing_sources for item in source}))
    observations.append(
        new_observation(
            kind="evidence", key="evidence.missing", value=missing_value,
            source_kind="context", source_ref="context.findings+reports+audit",
            field_path="findings[].evidence_ids",
            observed_at=observed_at, timestamp_source=timestamp_source,
        )
    )

    def _evidence_list(key: str, value: tuple[str, ...] | None, field: str) -> None:
        observations.append(
            new_observation(
                kind="evidence", key=key,
                value=value if value is not None else None,
                state=(
                    ObservationState.MEASURED if value is not None
                    else (audit_problem or ObservationState.MISSING)
                ),
                source_kind="context", source_ref="context.metadata.evidence_audit",
                field_path=f"metadata.evidence_audit.{field}",
                observed_at=observed_at, timestamp_source=timestamp_source,
                reason=("" if value is not None else (audit_reason or f"{field}:missing")),
            )
        )

    _evidence_list("evidence.undetermined", audit_undetermined, "undetermined")
    _evidence_list("evidence.mismatch", audit_mismatch, "mismatch")

    observations.append(
        new_observation(
            kind="evidence", key="evidence.grade", value=audit_grade,
            state=(
                ObservationState.MEASURED if audit_grade is not None
                else (audit_problem or ObservationState.MISSING)
            ),
            source_kind="context", source_ref="context.metadata.evidence_audit",
            field_path="metadata.evidence_audit.evidence_grade",
            observed_at=observed_at, timestamp_source=timestamp_source,
            reason=("" if audit_grade is not None else (audit_reason or "evidence_grade:missing")),
        )
    )


def _collect_budget(
    *,
    context: AnalysisContext,
    observed_at: str | None,
    timestamp_source: str,
    observations: list[Observation],
    errors: list[str],
    source_ref: str,
) -> None:
    budget = context.metadata.get("task_budget")
    if not isinstance(budget, dict):
        problem: ObservationState | None = ObservationState.MISSING
        reason = "task_budget:missing"
        status_raw = None
        remaining_raw = None
    else:
        problem = None
        reason = ""
        status_raw = budget.get("status")
        remaining_raw = budget.get("remaining_task_budget_seconds")
    _remember(errors, reason if problem else None)
    for key, raw, shape, field, minimum in (
        ("budget.status", status_raw, "str", "status", None),
        (
            "budget.remaining_seconds", remaining_raw, "number",
            "remaining_task_budget_seconds", 0.0,
        ),
    ):
        observations.append(
            _observe(
                kind="budget", key=key, raw=raw, shape=shape,
                source_kind="context", source_ref=source_ref,
                field_path=f"metadata.task_budget.{field}",
                observed_at=observed_at, timestamp_source=timestamp_source,
                errors=errors, problem=problem, problem_reason=reason,
                missing_reason=f"task_budget.{field}:missing",
                minimum=minimum,
            )
        )


def _collect_turn(
    *,
    stages: dict[str, object] | None,
    observed_at: str | None,
    timestamp_source: str,
    observations: list[Observation],
    errors: list[str],
    source_ref: str,
) -> None:
    turn = stages.get("turn_decision") if isinstance(stages, dict) else None
    if not isinstance(turn, dict):
        problem: ObservationState | None = ObservationState.MISSING
        reason = "turn_decision:missing"
    else:
        problem = None
        reason = ""
    _remember(errors, reason if problem else None)
    for key, field in (
        ("turn.action", "action"),
        ("turn.stop_reason", "stopped_reason"),
    ):
        raw = turn.get(field) if isinstance(turn, dict) else None
        observations.append(
            _observe(
                kind="turn", key=key, raw=raw, shape="str",
                source_kind="fuzz_result", source_ref=source_ref,
                field_path=f"metadata.stages.turn_decision.{field}",
                observed_at=observed_at, timestamp_source=timestamp_source,
                errors=errors, problem=problem, problem_reason=reason,
                missing_reason=f"turn_decision.{field}:missing",
            )
        )


def _previous_layer_rate(message: object | None) -> float | None:
    """Baseline rate of the previous round, when the snapshot is absent."""

    if message is None:
        return None
    payload = _message_payload(message)
    metadata = payload.get("metadata") if payload is not None else None
    stages = metadata.get("stages") if isinstance(metadata, dict) else None
    layers = stages.get("coverage_layers") if isinstance(stages, dict) else None
    raw = layers.get("target_coverage_rate") if isinstance(layers, dict) else None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw)
    return None


def _fuzz_messages(state: RuntimeState) -> list[object]:
    messages = state.get("messages") if isinstance(state, dict) else None
    if not isinstance(messages, (list, tuple)):
        return []
    return [
        message for message in messages
        if _message_type(message) == FUZZ_RESULT_MESSAGE
    ]


def _message_sort_key(message: object) -> tuple[str, str]:
    stamp, _ = _message_timestamp(message)
    return (stamp or "", _message_id(message))


def latest_fuzz_result_payload(state: RuntimeState) -> dict[str, object] | None:
    """Latest FUZZ_RESULT payload, selected by timestamp then message id."""

    messages = sorted(_fuzz_messages(state), key=_message_sort_key)
    if not messages:
        return None
    return _message_payload(messages[-1])


def collect_observations(
    task: Task,
    context: AnalysisContext,
    state: RuntimeState,
) -> ObservationLedger:
    """Extract the current round's observations from runtime facts.

    Missing or unparsable inputs are recorded as ``MISSING`` / ``MALFORMED``
    with a reason; nothing is coerced into a measured zero.
    """

    observations: list[Observation] = []
    errors: list[str] = []
    fuzz_messages = sorted(_fuzz_messages(state), key=_message_sort_key)
    round_index = len(fuzz_messages)
    run_id = ""
    if fuzz_messages:
        latest = fuzz_messages[-1]
        previous = fuzz_messages[-2] if len(fuzz_messages) > 1 else None
        source_ref = _message_id(latest) or "fuzz_message"
        observed_at, timestamp_source = _message_timestamp(latest)
        payload = _message_payload(latest)
        if payload is None:
            errors.append("payload:not_mapping")
            for key in sorted(REQUIRED_OBSERVATION_KEYS):
                observations.append(
                    new_observation(
                        kind=key.split(".")[0], key=key,
                        state=ObservationState.MALFORMED,
                        source_kind="fuzz_result", source_ref=source_ref,
                        field_path="payload", observed_at=observed_at,
                        timestamp_source=timestamp_source,
                        reason="payload:not_mapping",
                    )
                )
            _collect_evidence(
                context=context, observed_at=observed_at,
                timestamp_source=timestamp_source, observations=observations,
                errors=errors,
            )
            _collect_budget(
                context=context, observed_at=observed_at,
                timestamp_source=timestamp_source, observations=observations,
                errors=errors, source_ref="context.metadata.task_budget",
            )
        else:
            metadata_raw = payload.get("metadata")
            if metadata_raw is None:
                metadata: dict[str, object] = {}
                metadata_problem: str | None = None
            elif isinstance(metadata_raw, dict):
                metadata = metadata_raw
                metadata_problem = None
            else:
                metadata = {}
                metadata_problem = "metadata:not_mapping"
            _remember(errors, metadata_problem)
            run_id_raw = metadata.get("run_id")
            run_id = run_id_raw if isinstance(run_id_raw, str) else ""
            native = "gate" in metadata or "stats_complete" in metadata

            stages_raw = metadata.get("stages")
            stages_problem: ObservationState | None = None
            stages_reason = ""
            if "stages" not in metadata:
                stages = None
                if not native:
                    stages_problem = ObservationState.MISSING
                    stages_reason = "stages:missing"
            elif not isinstance(stages_raw, dict):
                stages = None
                stages_problem = ObservationState.MALFORMED
                stages_reason = "stages:not_mapping"
            else:
                stages = stages_raw
            _remember(errors, stages_reason if stages_problem else None)

            _collect_coverage(
                metadata=metadata, stages=stages, stages_problem=stages_problem,
                stages_reason=stages_reason, native=native,
                baseline_fallback=_previous_layer_rate(previous),
                observed_at=observed_at, timestamp_source=timestamp_source,
                source_ref=source_ref, observations=observations, errors=errors,
            )
            _collect_crash(
                payload=payload, stages=stages, stages_problem=stages_problem,
                stages_reason=stages_reason, observed_at=observed_at,
                timestamp_source=timestamp_source, source_ref=source_ref,
                observations=observations, errors=errors,
            )
            _collect_harness(
                metadata=metadata, stages=stages, observed_at=observed_at,
                timestamp_source=timestamp_source, source_ref=source_ref,
                observations=observations, errors=errors,
            )
            _collect_evidence(
                context=context, observed_at=observed_at,
                timestamp_source=timestamp_source, observations=observations,
                errors=errors,
            )
            _collect_budget(
                context=context, observed_at=observed_at,
                timestamp_source=timestamp_source, observations=observations,
                errors=errors, source_ref="context.metadata.task_budget",
            )
            _collect_turn(
                stages=stages, observed_at=observed_at,
                timestamp_source=timestamp_source, observations=observations,
                errors=errors, source_ref=source_ref,
            )
    else:
        errors.append("fuzz_result:missing")
        for key in sorted(REQUIRED_OBSERVATION_KEYS):
            observations.append(
                new_observation(
                    kind=key.split(".")[0], key=key,
                    state=ObservationState.MISSING,
                    source_kind="fuzz_result", source_ref="unavailable",
                    field_path="payload", observed_at=None,
                    timestamp_source="unavailable", reason=_NO_FUZZ_REASON,
                )
            )
        _collect_evidence(
            context=context, observed_at=None, timestamp_source="unavailable",
            observations=observations, errors=errors,
        )
        _collect_budget(
            context=context, observed_at=None, timestamp_source="unavailable",
            observations=observations, errors=errors,
            source_ref="context.metadata.task_budget",
        )

    return make_ledger(
        task_id=task.task_id,
        run_id=run_id,
        round_index=round_index,
        observations=observations,
        extraction_errors=errors,
    )

