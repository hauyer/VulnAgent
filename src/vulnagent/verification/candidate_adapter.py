"""Stage P1-5: research -> frozen contracts adapter.

All new research modules emit their own internal dataclasses. This adapter is
the single bridge that turns a confirmed research result into a frozen
``VulnerabilityCandidate`` + list of ``Evidence`` — the only format the rest of
the system (report, verification, API) consumes.

State mapping is deliberate and conservative:
  * confirmed_candidate -> CANDIDATE (never CONFIRMED here; only Verification
    may promote to CONFIRMED/REJECTED).
  * not_observed / simulated / untestable / closed_unresolved -> no candidate.

Evidence identity:
  * Evidence IDs are derived from (task_id, evidence_type, content_hash) so
    that the same evidence emitted by multiple candidates does not collide.
  * Candidates reference evidence_ids; the adapter never drops them.
"""

from __future__ import annotations

import hashlib

from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.reflexion_loop import HypothesisResult
from vulnagent.verification.behavior_regression import LegalSampleSpec
from vulnagent.verification.replay_job_builder import build_replay_job

__all__ = ["result_to_candidate", "evidence_items_to_contracts"]


def _derive_location(
    hypothesis: Hypothesis,
    location_file: str,
    location_line: int | None,
    expected_location: str | None = None,
) -> tuple[str, int | None] | None:
    """Return a concrete ``(file, line)`` or ``None`` when no file is known.

    A candidate without a file locator cannot be verified or reported, so the
    adapter must not manufacture one with ``file_path=None``.  When the caller
    does not pass ``location_file`` we fall back to the hypothesis' own
    ``callsite`` display locator (``file:line``), and finally to an explicit
    ``expected_location`` (``file:line``) supplied for the replay job.
    """
    file_path = (location_file or "").strip()
    line = location_line
    for fallback_raw in (hypothesis.callsite or "", expected_location or ""):
        if file_path:
            break
        candidate_loc = fallback_raw.strip()
        if not candidate_loc:
            continue
        head, sep, tail = candidate_loc.rpartition(":")
        if sep and head.strip() and tail.strip().isdigit():
            file_path = head.strip()
            if line is None:
                line = int(tail.strip())
        else:
            file_path = candidate_loc
    if not file_path:
        return None
    return file_path, line



def _evidence_id(task_id: str, etype: EvidenceType, desc: str, data: dict,
                 artifact_path: str = "") -> str:
    """Deterministic evidence ID bound to task, type, and content hash."""
    payload = (
        f"{task_id}|{etype.value}|{desc}|{sorted(data.items())}|{artifact_path}"
    ).encode()
    h = hashlib.sha256(payload).hexdigest()[:12]
    return f"ev-{task_id}-{etype.value.lower()}-{h}"


def result_to_candidate(
    hypothesis: Hypothesis,
    result: HypothesisResult,
    *,
    task_id: str,
    target_id: str,
    evidence_ids: tuple[str, ...] = (),
    location_file: str = "",
    location_line: int | None = None,
    experiment_spec=None,
    discovery_run_id: str = "",
    vuln_sources: tuple[str, ...] | list[str] = (),
    fixed_sources: tuple[str, ...] | list[str] = (),
    fixed_commit: str = "",
    input_path: str = "",
    expected_signature: str = "",
    expected_location: str | None = None,
    expected_access: str = "",
    discovery_log_path: str = "",
    build_flags: str = "",
    legal_inputs: tuple[str, ...] | list[str] = (),
    legal_inputs_expected_behavior: tuple[str, ...] | list[str] = (),
    legal_samples: tuple[LegalSampleSpec, ...] | list[LegalSampleSpec] = (),
    behavior_oracles: tuple[dict, ...] | list[dict] = (),
) -> VulnerabilityCandidate | None:
    """Promote a confirmed reflexion result to a frozen CANDIDATE.

    Returns None for every non-confirming status — under-observation, Mock,
    untestable, and inconclusive never become a candidate.  A confirmed result
    with no derivable file locator is also dropped: a candidate is never
    emitted with ``file_path=None``.

    The candidate carries ``evidence_ids`` so the evidence chain is never
    broken; downstream verification can trace the candidate back to raw logs.

    Section 4-A: when the discovery side supplies the replay identity
    (``vuln_sources`` + ``input_path`` + ``expected_signature``), an immutable
    ReplayJob is built HERE (the builder computes every on-disk SHA-256
    itself) and attached to the existing ``metadata["replay_context"]`` hook —
    no hand-written dicts anywhere downstream.  Discovery without replay
    artifacts leaves the metadata exactly as before.
    """
    if result.status != "confirmed_candidate":
        return None

    # R4 (source half): never emit a candidate with ``file_path=None``.  A
    # missing locator means the lead cannot be verified or reported, so it is
    # dropped here rather than entering the queue and being blocked later.
    location = _derive_location(
        hypothesis, location_file, location_line, expected_location,
    )
    if location is None:
        return None
    resolved_file, resolved_line = location

    metadata = {"reflexion_status": result.status}
    if vuln_sources and input_path:
        job = build_replay_job(
            experiment_spec=experiment_spec,
            discovery_run_id=discovery_run_id,
            task_id=task_id,
            vulnerability_id=f"cand-{hypothesis.hypothesis_id}",
            target_id=target_id,
            vuln_sources=list(vuln_sources),
            fixed_sources=list(fixed_sources),
            fixed_commit=fixed_commit,
            input_path=input_path,
            expected_signature=expected_signature,
            expected_location=expected_location,
            expected_access=expected_access,
            discovery_log_path=discovery_log_path,
            build_flags=build_flags,
            legal_inputs=list(legal_inputs),
            legal_inputs_expected_behavior=list(legal_inputs_expected_behavior),
            legal_samples=list(legal_samples),
            behavior_oracles=list(behavior_oracles),
        )
        metadata["replay_context"] = job.to_replay_context_dict()

    return VulnerabilityCandidate(
        vulnerability_id=f"cand-{hypothesis.hypothesis_id}",
        task_id=task_id,
        title=f"Possible {hypothesis.cwe} at {hypothesis.target_sink}",
        vulnerability_type=hypothesis.cwe,
        cwe_id=hypothesis.cwe,
        description=(
            f"Hypothesis: {hypothesis.cwe} near {hypothesis.target_sink}. "
            f"Reflexion: {result.reason}"
        ),
        target_id=target_id,
        location=VulnerabilityLocation(
            file_path=resolved_file,
            function_name=hypothesis.target_sink,
            line_start=resolved_line,
        ),
        source_agent="research.reflexion",
        source_type="research",
        confidence=0.5,
        status=VulnerabilityStatus.CANDIDATE,
        evidence_ids=list(evidence_ids),
        metadata=metadata,
    )


def evidence_items_to_contracts(
    items: list[tuple[EvidenceType, str, dict] | tuple[EvidenceType, str, dict, str]],
    *,
    task_id: str,
    source: str = "research",
) -> list[Evidence]:
    """Turn (evidence_type, description, data[, artifact_path]) tuples into
    frozen Evidence.

    Evidence IDs are content-addressed so multiple candidates sharing the same
    underlying evidence do not produce colliding IDs. An optional fourth
    element binds the evidence to a raw artifact file (input/log/stack/
    sanitizer) saved under the evidence workspace.
    """
    out: list[Evidence] = []
    for item in items:
        if len(item) == 4:
            etype, desc, data, artifact_path = item  # type: ignore[misc]
        else:
            etype, desc, data = item  # type: ignore[misc]
            artifact_path = ""
        # Promote a hash-bound artifact ref to the standard
        # ``data["artifact_sha256"]`` key so the formal evidence verifier can
        # re-check content identity without knowing the research-internal ref
        # shape.  A full digest or a prefix both satisfy the tolerant check.
        if artifact_path and isinstance(data, dict):
            stored = data.get("artifact")
            if isinstance(stored, dict) and stored.get("hash"):
                data.setdefault("artifact_sha256", str(stored["hash"]))
        eid = _evidence_id(task_id, etype, desc, data, artifact_path)
        out.append(
            Evidence(
                evidence_id=eid,
                task_id=task_id,
                evidence_type=etype,
                source=source,
                description=desc,
                artifact_path=artifact_path or None,
                data=data,
                reliability=0.7,
                created_by="research.adapter",
            )
        )
    return out
