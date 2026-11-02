"""P1 combination/unit tests: hypothesis->callsite binding, budget reservation
honesty, and decision-trace incremental persistence + global sequence numbers.
"""
from __future__ import annotations

import json
from pathlib import Path

from vulnagent.research.decision_trace import DecisionTrace
from vulnagent.research.hypothesis_generator import (
    build_pre_execution_hypothesis_set,
)

from tests.unit.test_stage_c_closed_loop import _index


def test_evidence_refs_bind_accurate_callsite_not_loop_leftover():
    # Pre-fix every evidence_ref carried the ``sid`` left over from the LAST
    # loop iteration, so all refs pointed at the same wrong callsite.  Post-fix
    # each ref binds its OWN sorted-site's stable_callsite_id.
    out = build_pre_execution_hypothesis_set(_index(), run_id="r-ev", max_hypotheses=8)
    expected = {
        "memcpy": "cs-parse.c-42-memcpy",
        "strcpy": "cs-parse.c-88-strcpy",
        "free": "cs-util.c-7-free",
    }
    by_callee = {r["callee"]: r["callsite_id"] for r in out.evidence_refs}
    assert by_callee == expected
    # the three refs must be DISTINCT (the old bug made them all identical).
    assert len(set(by_callee.values())) == 3


def test_trace_adopt_keeps_global_unique_sequence(tmp_path: Path):
    outer = DecisionTrace("t", "r")
    outer.record(action="outer-1", rationale="first")
    sub = DecisionTrace("t", "r")
    sub.record(action="sub-1", rationale="a")
    sub.record(action="sub-2", rationale="b")
    outer.adopt(sub)
    seqs = [s.seq for s in outer.steps()]
    assert seqs == [1, 2, 3], f"adopted seqs must be globally unique, got {seqs}"


def test_trace_flushes_incrementally(tmp_path: Path):
    p = tmp_path / "trace.json"
    tr = DecisionTrace("t", "r")
    tr.persist_path = p
    tr.record(action="one", rationale="decision before the run continues")
    # the file exists immediately, not only at the end of the run.
    assert p.is_file()
    data = json.loads(p.read_text(encoding="utf-8"))
    assert [s["action"] for s in data["steps"]] == ["one"]
    tr.record(action="two", rationale="later decision")
    data = json.loads(p.read_text(encoding="utf-8"))
    assert len(data["steps"]) == 2
