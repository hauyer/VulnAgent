"""Stage P1-5: multi-round research loop executor (roadmap §6 closed loop).

This is the executable closed loop, not a set of isolated modules:

    hypotheses
      -> per-round reflexion (injected fuzz runner)
      -> confirmed  -> Evidence first -> frozen CANDIDATE referencing Evidence
      -> not_observed -> NegativeMemory (identity-scoped)
      -> next round adjusts seeds until budget exhausted

Evidence ordering invariant:
  1. Build Evidence contracts first, collect their IDs.
  2. Build the VulnerabilityCandidate with those IDs.
  This guarantees candidate.evidence_ids is never empty for a confirmed
  candidate, and evidence is bound to task/target/round identity.
"""

from __future__ import annotations

import hashlib
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    VulnerabilityCandidate,
)
from vulnagent.verification.candidate_adapter import (
    evidence_items_to_contracts,
    result_to_candidate,
)
from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.negative_memory import NegativeMemory
from vulnagent.research.hypothesis_generator import (
    generate_hypotheses,
    localize_ranked_candidates,
    reorder_by_feedback,
)
from vulnagent.research.program_model import ProgramMap
from vulnagent.research.reflexion_loop import HypothesisResult
from vulnagent.research.turn_controller import TurnEvent, run_turn_cycle

__all__ = ["LoopOutput", "run_research_loop", "run_auto_loop"]

#: Runner artifact kind -> frozen Evidence type. The summary CRASH_LOG is the
#: single aggregate evidence for a confirmed candidate; a raw run "log"
#: artifact is recorded as TOOL_RESULT so it never collides with it.
_ARTIFACT_KIND_TO_EVIDENCE = {
    "input": EvidenceType.FUZZ_INPUT,
    "stack": EvidenceType.STACK_TRACE,
    "sanitizer": EvidenceType.SANITIZER_OUTPUT,
    "coverage": EvidenceType.COVERAGE,
    "log": EvidenceType.TOOL_RESULT,
    "config": EvidenceType.TOOL_RESULT,
}


@dataclass(frozen=True, slots=True)
class LoopOutput:
    candidates: tuple[VulnerabilityCandidate, ...]
    evidence: tuple[Evidence, ...]
    rounds: int
    unresolved: tuple[str, ...]
    #: Hypotheses the runner reported as confirmed but for which NO raw fault
    #: artifact survived integrity checks. The lead is kept here — it never
    #: becomes a formal candidate or a CRASH_LOG.
    insufficient_evidence: tuple[str, ...] = ()
    #: WP3: the single formal turn controller's trace of every action / reason
    #: / observation / next_uses. Empty for callers that do not need it.
    turn_events: tuple[TurnEvent, ...] = ()
    #: R8: the convergent localization selection report (dropped unreachable,
    #: rejected invalid, kept, review effort, Top-K truncation). Empty for the
    #: compatibility ``run_research_loop`` path that is handed hypotheses.
    localization: dict[str, Any] = field(default_factory=dict)


def _sha256_16(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def _validate_artifact(artifact: dict) -> tuple[str, str, str, str] | None:
    """Integrity-check one runner artifact.

    Returns ``(kind, actual_hash, note, raw_path)`` or ``None`` when the file
    is missing or the declared hash is empty / does not match — a lead with a
    missing or tampered artifact is never attached to evidence.
    """
    raw_path = str(artifact.get("path", ""))
    p = Path(raw_path)
    if not p.is_file():
        return None
    declared = str(artifact.get("hash") or "")
    if not declared:
        return None  # no declared hash -> nothing to bind, fail closed
    actual = _sha256_16(p)
    if declared[:16] != actual[:16]:
        return None  # tampered / drifted — refuse to attach
    return (
        str(artifact.get("kind") or "artifact"),
        actual,
        str(artifact.get("note") or ""),
        raw_path,
    )


def _persist_artifact(artifact: dict, evidence_dir: Path) -> dict | None:
    """Copy one runner artifact into the evidence workspace, hash-bound.

    Fails closed: a missing file or a hash mismatch (declared vs actual)
    yields ``None`` — the artifact is never attached to evidence without
    integrity. Returns the stored ref: kind + saved name + hash.
    """
    validated = _validate_artifact(artifact)
    if validated is None:
        return None
    kind, actual, note, raw_path = validated
    target = evidence_dir / f"{kind}-{actual}{Path(raw_path).suffix}"
    # P1-C: an existing same-named archive must not be trusted blindly. A
    # tampered/rewritten file under the same name would otherwise keep being
    # referenced as stored=true. Re-copy whenever the archive is missing OR its
    # content hash does not match the validated artifact identity.
    if (not target.is_file()) or _sha256_16(target)[:16] != actual[:16]:
        shutil.copy2(Path(raw_path), target)
    return {
        "kind": kind,
        "path": target.name,
        "hash": actual,
        "note": note,
        "stored": True,
    }


def _build_artifact_refs(
    artifacts: tuple[dict, ...] | list[dict],
    evidence_dir: Path | None,
) -> list[dict]:
    """Validate every artifact and produce hash-bound refs.

    With an evidence workspace the artifact is copied (``stored=True``); when
    ``evidence_dir`` is None the ref points at the original path
    (``stored=False``) — the raw file still exists and is hash-bound, so a
    formal confirmation can reference it. Every artifact that fails
    integrity is dropped; an empty result means "no formal evidence".
    """
    refs: list[dict] = []
    for artifact in artifacts or ():
        validated = _validate_artifact(artifact)
        if validated is None:
            continue
        kind, actual, note, raw_path = validated
        if evidence_dir is not None:
            evidence_dir.mkdir(parents=True, exist_ok=True)
            target = evidence_dir / f"{kind}-{actual}{Path(raw_path).suffix}"
            # P1-C: re-validate an existing archive's content hash instead of
            # assuming the stored copy still matches the validated artifact.
            if (not target.is_file()) or _sha256_16(target)[:16] != actual[:16]:
                shutil.copy2(Path(raw_path), target)
            refs.append({
                "kind": kind, "path": target.name, "hash": actual,
                "note": note, "stored": True,
            })
        else:
            refs.append({
                "kind": kind, "path": raw_path, "hash": actual,
                "note": note, "stored": False,
            })
    return refs


def _missing_required_kinds(refs: list[dict], cwe: str | None) -> list[str]:
    """Fault-class specific required artifact set (WP0 §4.5).

    A memory-corruption candidate needs the raw input PLUS a fault-bearing
    artifact (sanitizer output, or a stack trace as the fallback). A config
    file, a model conclusion or a single tool log alone never suffice.
    Other classes (assert/DoS) need the input plus a run log.
    """
    kinds = {str(r.get("kind")) for r in refs}
    is_memory = (cwe or "").upper() in _MEMORY_CWES
    missing: list[str] = []
    if "input" not in kinds:
        missing.append("input")
    if is_memory:
        if "sanitizer" not in kinds and "stack" not in kinds:
            missing.append("sanitizer/stack")
    elif "log" not in kinds:
        missing.append("log")
    return missing


#: Memory-corruption CWE set (same families as the verifier's buffer family).
_MEMORY_CWES = {
    "CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-123", "CWE-124",
    "CWE-125", "CWE-126", "CWE-787", "CWE-788", "CWE-416", "CWE-415",
    "CWE-190", "CWE-126",
}


def _build_evidence_items(
    hyp: Hypothesis,
    result: HypothesisResult,
    *,
    round_idx: int,
    task_id: str,
    target_id: str,
    evidence_dir: Path | None,
) -> tuple[list[tuple[EvidenceType, str, dict, str]], list[dict]]:
    """Evidence-first: raw artifacts first, then the CRASH_LOG summary that
    references them. Descriptions never substitute for raw logs.

    Returns ``(items, refs)``. When NO artifact passes integrity checks,
    ``items`` is empty — the lead is kept (as insufficient_evidence) but no
    CRASH_LOG is fabricated and no formal candidate can be formed.
    """
    refs = _build_artifact_refs(result.artifacts, evidence_dir)
    items: list[tuple[EvidenceType, str, dict, str]] = []
    if not refs:
        return items, refs
    for stored in refs:
        etype = _ARTIFACT_KIND_TO_EVIDENCE.get(stored["kind"], EvidenceType.TOOL_RESULT)
        items.append((
            etype,
            f"{stored['kind']} artifact for {hyp.target_sink} "
            f"(round {round_idx})",
            {"artifact": stored},
            stored["path"],
        ))
    items.append((
        EvidenceType.CRASH_LOG,
        f"crash near {hyp.target_sink} (hypothesis {hyp.hypothesis_id}, round {round_idx})",
        {
            "hypothesis_id": hyp.hypothesis_id,
            "target_sink": hyp.target_sink,
            "cwe": hyp.cwe,
            "round": round_idx,
            "target_id": target_id,
            "task_id": task_id,
            "reflexion_reason": result.reason,
            "artifact_refs": refs,
            "evidence_dir": str(evidence_dir) if evidence_dir is not None else None,
        },
        "",
    ))
    return items, refs


def run_research_loop(
    hypotheses: list[Hypothesis],
    fuzz_runner,
    *,
    task_id: str,
    target_id: str,
    max_rounds: int = 3,
    memory: NegativeMemory | None = None,
    evidence_dir: Path | None = None,
) -> LoopOutput:
    """Compatibility entry: drive the single formal turn controller and turn
    its confirmed leads into frozen candidates + evidence.

    WP3: this module no longer owns its own nested retry loop. The turn
    sequencing (read shared facts -> choose hypothesis -> one experiment ->
    Observation -> adjust/stop) lives in
    :func:`vulnagent.research.turn_controller.run_turn_cycle`. This function
    only does the evidence-first binding the controller hands confirmed leads:
    raw artifacts -> Evidence contracts -> CANDIDATE referencing the IDs.
    """
    memory = memory or NegativeMemory()
    cycle = run_turn_cycle(
        hypotheses,
        fuzz_runner,
        task_id=task_id,
        target_id=target_id,
        max_rounds=max_rounds,
        memory=memory,
    )

    candidates: list[VulnerabilityCandidate] = []
    evidence: list[Evidence] = []
    insufficient_evidence: list[str] = []

    # Confirmed leads go through the evidence-first path. A lead whose raw
    # artifacts fail integrity (or miss a required kind) is downgraded to
    # insufficient_evidence — never silently made a candidate.
    for hyp, result, round_idx in cycle.confirmed_leads:
        ev_items, refs = _build_evidence_items(
            hyp, result,
            round_idx=round_idx, task_id=task_id, target_id=target_id,
            evidence_dir=evidence_dir,
        )
        if not refs:
            insufficient_evidence.append(hyp.hypothesis_id)
            continue
        missing = _missing_required_kinds(refs, hyp.cwe)
        if missing:
            insufficient_evidence.append(
                f"{hyp.hypothesis_id} (missing {', '.join(missing)})"
            )
            continue
        ev_contracts = evidence_items_to_contracts(ev_items, task_id=task_id)
        evidence.extend(ev_contracts)
        ev_ids = tuple(e.evidence_id for e in ev_contracts)
        cand = result_to_candidate(
            hyp, result,
            task_id=task_id, target_id=target_id,
            evidence_ids=ev_ids,
        )
        if cand:
            candidates.append(cand)

    return LoopOutput(
        candidates=tuple(candidates),
        evidence=tuple(evidence),
        rounds=len(cycle.turn_events),
        unresolved=cycle.unresolved,
        insufficient_evidence=tuple(insufficient_evidence),
        turn_events=cycle.turn_events,
    )


def run_auto_loop(
    pm: ProgramMap,
    fuzz_runner,
    *,
    task_id: str,
    target_id: str,
    max_rounds: int = 3,
    covered: set[str] | None = None,
    evidence_dir: Path | None = None,
) -> LoopOutput:
    """End-to-end auto loop: generate hypotheses from the program map, run
    the reflexion loop, and return frozen candidates + evidence.

    R8: the hypothesis queue is now the convergent, reachability-filtered,
    Top-K-capped candidate set (``localize_ranked_candidates``), not the raw
    per-call-site enumeration. Pairs no external entry can reach are dropped and
    recorded in ``LoopOutput.localization``.
    """
    kept, report = localize_ranked_candidates(pm, covered=covered)
    hypotheses = [c.to_hypothesis(task_id=task_id) for c in kept]
    out = run_research_loop(
        hypotheses, fuzz_runner,
        task_id=task_id, target_id=target_id, max_rounds=max_rounds,
        evidence_dir=evidence_dir,
    )
    return LoopOutput(
        candidates=out.candidates,
        evidence=out.evidence,
        rounds=out.rounds,
        unresolved=out.unresolved,
        insufficient_evidence=out.insufficient_evidence,
        turn_events=out.turn_events,
        localization={
            "total_generated": report.total_generated,
            "dropped_unreachable": report.dropped_unreachable,
            "rejected_invalid": report.rejected_invalid,
            "kept": report.kept,
            "top_k": report.top_k,
            "review_effort": report.review_effort,
            "truncated_to_quota": report.truncated_to_quota,
            "candidates": [
                {
                    "entry": c.entry.name,
                    "sink": c.sink.callee,
                    "enclosing": c.sink.enclosing,
                    "location": f"{c.sink.file}:{c.sink.line}" if c.sink.file else c.sink.enclosing,
                    "propagation_path": list(c.propagation_path),
                    "reachability": c.reachability,
                    "control_conditions": list(c.control_conditions),
                    "ranking_score": c.ranking_score,
                    "origin": c.origin,
                    "rationale": c.rationale,
                }
                for c in kept
            ],
        },
    )
