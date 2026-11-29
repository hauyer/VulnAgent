"""Verify candidate-evidence linkage is complete and non-colliding.

Regression test for review finding 5.4: candidates had empty evidence_ids
and evidence IDs collided across candidates in the same task.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.loop_executor import run_research_loop


def _confirmed_runner_factory(work_root: Path):
    """Real-confirmed runner with a REAL artifact (input file + hash).

    P0-2: a confirmed claim only becomes a candidate when its artifacts are
    real and hash-bound; a bare boolean runner yields insufficient_evidence.
    Artifacts are written under the pytest tmp root so the repository
    worktree is never mutated by a test run.
    """
    from vulnagent.research.reflexion_loop import FuzzOutcome

    def runner(seed: str) -> FuzzOutcome:
        work = work_root / "artifacts"
        work.mkdir(parents=True, exist_ok=True)
        inp = work / "seed.bin"
        inp.write_bytes(seed.encode("utf-8"))
        san = work / "sanitizer.txt"
        san.write_text("ERROR: AddressSanitizer: heap-buffer-overflow\n")
        return FuzzOutcome(
            True, True, source="real",
            harness_calls_target=True, fault_consistent=True,
            artifacts=(
                {"kind": "input", "path": str(inp), "hash": hashlib.sha256(inp.read_bytes()).hexdigest()[:16]},
                {"kind": "sanitizer", "path": str(san), "hash": hashlib.sha256(san.read_bytes()).hexdigest()[:16]},
            ),
        )

    return runner


class TestEvidenceLinkage:
    def test_candidate_has_nonempty_evidence_ids(self, tmp_path: Path) -> None:
        hyps = [
            Hypothesis(
                hypothesis_id="h-1", cwe="CWE-120", target_sink="strcpy",
                reach_chain=("parse", "strcpy"),
                callsite="cJSON.c:120",
                falsification="if strcpy uncovered, dies",
            ),
        ]
        out = run_research_loop(
            hyps, _confirmed_runner_factory(tmp_path),
            task_id="task-ev-1", target_id="target-x",
        )
        assert len(out.candidates) == 1
        cand = out.candidates[0]
        assert len(cand.evidence_ids) >= 1, "candidate must reference evidence"

    def test_evidence_ids_are_unique_across_candidates(self, tmp_path: Path) -> None:
        """Two confirmed candidates in the same task must not share evidence IDs."""
        hyps = [
            Hypothesis(
                hypothesis_id="h-1", cwe="CWE-120", target_sink="strcpy",
                reach_chain=("parse", "strcpy"),
                callsite="cJSON.c:120",
                falsification="if strcpy uncovered, dies",
            ),
            Hypothesis(
                hypothesis_id="h-2", cwe="CWE-119", target_sink="memcpy",
                reach_chain=("parse", "memcpy"),
                callsite="cJSON.c:121",
                falsification="if memcpy uncovered, dies",
            ),
        ]
        out = run_research_loop(
            hyps, _confirmed_runner_factory(tmp_path),
            task_id="task-ev-2", target_id="target-y",
        )
        assert len(out.candidates) == 2
        all_ids: list[str] = []
        for cand in out.candidates:
            assert len(cand.evidence_ids) >= 1
            all_ids.extend(cand.evidence_ids)
        assert len(all_ids) == len(set(all_ids)), "evidence IDs must be unique"

    def test_evidence_is_bound_to_task_and_target(self, tmp_path: Path) -> None:
        hyps = [
            Hypothesis(
                hypothesis_id="h-1", cwe="CWE-120", target_sink="strcpy",
                reach_chain=("parse", "strcpy"),
                callsite="cJSON.c:120",
                falsification="if strcpy uncovered, dies",
            ),
        ]
        out = run_research_loop(
            hyps, _confirmed_runner_factory(tmp_path),
            task_id="task-ev-3", target_id="target-z",
        )
        assert len(out.evidence) >= 1
        ev = out.evidence[0]
        assert ev.task_id == "task-ev-3"
        # Candidate carries the target binding; the CRASH_LOG summary carries
        # hypothesis/target context; artifact evidence carries provenance.
        assert out.candidates[0].target_id == "target-z"
        crash = next(e for e in out.evidence if e.evidence_type.name == "CRASH_LOG")
        assert crash.data.get("hypothesis_id") == "h-1"
        assert crash.data.get("target_id") == "target-z"
        assert "round" in crash.data
        assert ev.data.get("artifact", {}).get("hash")
