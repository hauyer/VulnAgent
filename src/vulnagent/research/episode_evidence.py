"""WP4: build observation-grade Evidence from one fuzz episode report.

The no-answer track (run_holdout_track.py) returns unique crash groups with
a sanitizer class, an origin (harness/target/unknown) and the faulting
stack frames. This module turns those *tool facts* into formal
``Evidence`` objects and runs the evidence gate so that a hypothesis may
only be marked ``observed_fault`` when it cites at least one
ProgramModel/Observation-grade evidence (pattern cards and LLM reasoning
never suffice on their own).

Honesty rules:
  * harness self-crashes are excluded before this module sees them, but an
    ``unknown`` origin with a placeholder stack is not promoted to evidence;
  * a sanitizer signature is required (timeout/unknown classes are not
    evidence of a target defect);
  * evidence produced here is observation-grade only — it does NOT confirm
    a vulnerability; that is the Verification layer's exclusive role.
"""

from __future__ import annotations

from vulnagent.contracts.evidence import Evidence, EvidenceType
from vulnagent.research.evidence_gate import (
    EvidenceGateResult,
    check_hypothesis_evidence,
)

# Sanitizer/fault classes that are evidence of a real fault. "timeout" and
# "unknown" are deliberately excluded (no defect signature).
_FAULT_CLASSES = frozenset({
    "asan_overflow", "asan_heap_overflow", "asan_stack_overflow",
    "asan_uaf", "double_free", "ubsan", "segv", "leak", "assertion",
})
_PLACEHOLDER = "(no stack captured)"


def _group_is_target_fault(group: dict) -> bool:
    """A group evidences a target fault: real class + non-placeholder stack."""
    if group.get("class") not in _FAULT_CLASSES:
        return False
    if group.get("origin") == "harness":
        return False
    head = group.get("stack_head") or []
    if not head or all(str(f).startswith("(no stack") for f in head):
        return False
    return True


def build_episode_evidence(
    *,
    task_id: str,
    target_key: str,
    episode: int,
    report: dict,
    hypothesis,
) -> tuple[list[Evidence], int]:
    """Build SANITIZER_OUTPUT evidence for each target fault group.

    Returns ``(evidence_items, evidenced_crash_count)``. When the report
    carries no ``unique_groups`` (e.g. the injected mock fuzz in unit
    tests), no evidence is built and the count is 0; the caller falls back
    to the raw count and records that the gate could not be enforced.
    """
    items: list[Evidence] = []
    groups = report.get("unique_groups") or []
    for idx, group in enumerate(groups):
        if not _group_is_target_fault(group):
            continue
        stack_hash = group.get("stack_hash", f"g{idx}")
        evidence_id = f"ev-{target_key}-ep{episode}-{stack_hash}"
        # Stage A: per-crash cross-version identity travels verbatim into the
        # Evidence payload so an ep1/ep2 merge never rebinds a crash to the then
        # active harness.  Absent fields default to "" (honest unknown).
        identity = {
            "harness_version": group.get("harness_version", -1),
            "build_id": group.get("build_id", ""),
            "input_sha256": group.get("input_sha256", ""),
            "log_sha256": group.get("log_sha256", ""),
            "episode_id": group.get("episode_id", ""),
        }
        ev = Evidence(
            evidence_id=evidence_id,
            task_id=task_id,
            evidence_type=EvidenceType.SANITIZER_OUTPUT,
            source=f"run_holdout_track:{target_key}:ep{episode}",
            description=(
                f"sanitizer fault class={group.get('class')} "
                f"origin={group.get('origin', 'unknown')} count={group.get('count')}"
            ),
            artifact_path="; ".join(group.get("files", [])[:3]) or None,
            data={
                "target": target_key,
                "episode": episode,
                "class": group.get("class"),
                "origin": group.get("origin", "unknown"),
                "stack_hash": stack_hash,
                "stack_head": group.get("stack_head", []),
                "files": group.get("files", []),
                **identity,
            },
            reliability=0.85,
            created_by="episode_evidence",
        )
        items.append(ev)
    return items, len(items)


def gate_episode(hypothesis, evidence_items: list[Evidence]) -> EvidenceGateResult:
    """Run the evidence gate; attach cited ids to the hypothesis."""
    for ev in evidence_items:
        if ev.evidence_id not in hypothesis.evidence_ids:
            hypothesis.evidence_ids.append(ev.evidence_id)
    return check_hypothesis_evidence(hypothesis, evidence_items)


__all__ = [
    "build_episode_evidence",
    "gate_episode",
]
