"""Post-execution coverage observation and the candidate handoff rules.

This module holds the parts of the tail of ``DiscoveryEngine._discover`` that
are *decisions and labels*, not I/O orchestration:

- the post-execution coverage observation that replaces the pre-turn snapshot
  (the report-facing coverage evidence must be the latest measurement);
- the crash gate outcome (harness-owned defect / unproven input reach /
  handoff) with its exact status strings;
- the crash-lifecycle projection written onto each candidate;
- the ``verification_handoff`` label derived from the fixed-tree state;
- the handoff item shape consumed by the verification boundary.

Everything that needs a live runner -- the root-cause model call, minimization,
ReplayJob identity sealing, the verification reservation -- stays inline in
``_discover``. Extracting those would drag the budget ledger and episode
session across a module boundary for no behavioural gain.

Nothing here promotes a candidate: discovery only produces CANDIDATEs and the
handoff label. The independent VerificationAgent owns confirmation.

Not ablatable. ``coverage_handoff`` describes what already happened; there is no
mechanism to switch off without lying about the run.
"""

from __future__ import annotations

from typing import Any, Mapping, Protocol, Sequence

HANDOFF_VULN_ONLY_FIX_NOT_PROVIDED = "project_replay_vulnerable_only_fix_not_provided"
HANDOFF_VULN_VS_FIXED = "project_replay_vuln_vs_fixed"
HANDOFF_VULN_ONLY_FIXED_TREE_EMPTY = "project_replay_vulnerable_only_fixed_tree_empty"
HANDOFF_DEFERRED_INVALID_FIXED = "deferred_invalid_fixed_source"

GATE_HANDOFF = "handoff"
GATE_HARNESS_INVALID = "harness_invalid"
GATE_INPUT_REACH_UNDETERMINED = "input_reach_undetermined"


class CoverageContext(Protocol):
    """The slice of :class:`DiscoveryContext` this module needs."""

    stages: dict[str, Any]
    workspace: Any

    def record(self, stage: str, payload: Mapping[str, Any], *args: Any, **kwargs: Any) -> Any:
        ...


def record_final_coverage(ctx: CoverageContext, layers: Any) -> dict[str, Any]:
    """Publish the post-execution coverage measurement.

    A fuzz/probe action can change the corpus identity, so the pre-turn
    snapshot captured before the campaign is no longer the current fact. The
    stage payload and the evidence entry are both replaced by this observation.
    """

    payload = layers.to_dict()
    ctx.stages["coverage_layers"] = payload
    ctx.record("coverage_layers", payload)
    return payload


def classify_raw_sample(
    recorded_sha256: str | None, observed_sha256: str | None,
) -> str:
    """Compare the recorded crash-input digest against the sealed artifact."""

    if recorded_sha256 and observed_sha256 == recorded_sha256:
        return "sealed"
    if recorded_sha256 and observed_sha256:
        return "identity_mismatch"
    return "identity_incomplete"


def crash_gate_status(
    attribution: str, *, input_reach_undetermined: bool,
) -> str:
    """Decide whether a represented crash may be handed off.

    ``harness_invalid`` is a harness-owned defect and stops here. Unproven
    input reach is missing information, not a proven defect: it is not
    promoted either, but it keeps its own honest status.
    """

    if attribution == GATE_HARNESS_INVALID:
        return GATE_HARNESS_INVALID
    if attribution == "precondition_unknown" and input_reach_undetermined:
        return GATE_INPUT_REACH_UNDETERMINED
    return GATE_HANDOFF


def verification_handoff_label(
    *, fixed_root_provided: bool, fixed_sources_present: bool,
) -> str:
    """Name the replay handoff actually available for this target."""

    if not fixed_root_provided:
        return HANDOFF_VULN_ONLY_FIX_NOT_PROVIDED
    if fixed_sources_present:
        return HANDOFF_VULN_VS_FIXED
    return HANDOFF_VULN_ONLY_FIXED_TREE_EMPTY


def build_crash_lifecycle(
    *,
    run_id: str,
    crash: Any,
    raw_sample_status: str,
    recorded_input_sha256: str | None,
    observed_input_sha256: str | None,
    input_evidence_id: str,
    crash_log_evidence_id: str,
    related_crash_count: int,
) -> dict[str, Any]:
    """Project the crash lifecycle onto the candidate metadata.

    Only the raw-sample step is settled here; minimization, independent replay
    and fixed comparison stay ``pending`` until their own producers fill them
    in.
    """

    fingerprint = getattr(crash, "crash_fingerprint", None)
    fingerprint_kind = getattr(crash, "fingerprint_kind", None)
    return {
        "schema": "crash-lifecycle/1",
        "completion_status": "incomplete",
        "stages": {
            "raw_sample": {
                "status": raw_sample_status,
                "input_sha256": recorded_input_sha256,
                "artifact_sha256": observed_input_sha256,
                "input_evidence_id": input_evidence_id,
                "crash_log_evidence_id": crash_log_evidence_id,
                "discovery_run_id": run_id,
                "episode_id": getattr(crash, "episode_id", None),
                "round_index": getattr(crash, "round_index", None),
                "build_id": getattr(crash, "build_id", None) or None,
            },
            "dedup": {
                "status": (
                    "cluster_representative" if fingerprint else "isolated"
                ),
                "key": fingerprint or None,
                "fingerprint_kind": fingerprint_kind or None,
                "related_crash_count": related_crash_count,
                "identity_basis": (
                    "crash_fingerprint" if fingerprint
                    else "episode_round_input"
                ),
            },
            "minimization": {"status": "pending"},
            "independent_replay": {"status": "pending"},
            "fixed_comparison": {"status": "pending"},
        },
    }


def build_handoff_item(
    *,
    vulnerability_id: str,
    cwe_id: str | None,
    target_name: str,
    evidence_ids: Sequence[str],
    location: Mapping[str, Any],
    metadata: Mapping[str, Any],
) -> dict[str, Any]:
    """Shape one crash candidate for the independent verification handoff."""

    return {
        "vulnerability_id": vulnerability_id,
        "cwe_id": cwe_id,
        "title": f"Observed fault in {target_name}",
        "evidence_ids": list(evidence_ids),
        "location": dict(location),
        "metadata": metadata,
    }