"""P1-5: multi-round research loop executor tests."""

from __future__ import annotations

import hashlib
from pathlib import Path

from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.loop_executor import run_auto_loop, run_research_loop
from vulnagent.research.program_model import ProgramMap, RepoSnapshot, SymbolRef
from vulnagent.research.reflexion_loop import FuzzOutcome


def _h(hid: str) -> Hypothesis:
    return Hypothesis(
        hypothesis_id=hid, cwe="CWE-120", target_sink="strcpy",
        reach_chain=("parse", "strcpy"),
        callsite="cJSON.c:120",
        falsification="if uncovered, dies",
    )


def _artifacts(*paths: Path) -> tuple[dict, ...]:
    arts: list[dict] = []
    for p in paths:
        arts.append({
            "kind": "input",
            "path": str(p),
            "hash": hashlib.sha256(p.read_bytes()).hexdigest()[:16],
        })
        san = p.parent / "sanitizer.txt"
        san.write_text("ERROR: AddressSanitizer: heap-buffer-overflow\n")
        arts.append({
            "kind": "sanitizer",
            "path": str(san),
            "hash": hashlib.sha256(san.read_bytes()).hexdigest()[:16],
        })
    return tuple(arts)


def _real_input(tmp_path: Path) -> Path:
    p = tmp_path / "crash-input.bin"
    p.write_bytes(b"\x41" * 64)
    return p


class TestLoopExecutor:
    def test_confirmed_hypothesis_becomes_candidate(self, tmp_path: Path) -> None:
        inp = _real_input(tmp_path)

        def runner(seed: str) -> FuzzOutcome:
            return FuzzOutcome(True, True, source="real",
                               harness_calls_target=True, fault_consistent=True,
                               artifacts=_artifacts(inp))

        out = run_research_loop([_h("h-1")], runner, task_id="t1", target_id="cjson")
        assert len(out.candidates) == 1
        assert out.candidates[0].cwe_id == "CWE-120"
        assert len(out.evidence) >= 1
        assert out.candidates[0].evidence_ids

    def test_confirmed_without_raw_artifacts_is_not_formal(self) -> None:
        """P0-2 negative: a runner claim of crash with NO raw fault artifact
        must never become a candidate or a CRASH_LOG — the lead is kept."""
        def runner(seed: str) -> FuzzOutcome:
            return FuzzOutcome(True, True, source="real",
                               harness_calls_target=True, fault_consistent=True)

        out = run_research_loop([_h("h-2")], runner, task_id="t1", target_id="cjson")
        assert out.candidates == ()
        assert out.evidence == ()
        assert "h-2" in out.insufficient_evidence
        assert "h-2" not in out.unresolved

    def test_confirmed_with_tampered_artifacts_is_not_formal(self, tmp_path: Path) -> None:
        """P0-2 negative: artifacts whose hash does not match are refused
        entirely — no candidate, no CRASH_LOG."""
        inp = _real_input(tmp_path)

        def runner(seed: str) -> FuzzOutcome:
            return FuzzOutcome(True, True, source="real",
                               harness_calls_target=True, fault_consistent=True,
                               artifacts=(
                                   {"kind": "input", "path": str(inp), "hash": "deadbeef"},
                               ))

        out = run_research_loop([_h("h-3")], runner, task_id="t1", target_id="cjson")
        assert out.candidates == ()
        assert out.evidence == ()
        assert "h-3" in out.insufficient_evidence

    def test_never_observed_is_unresolved_not_candidate(self) -> None:
        def runner(seed: str) -> FuzzOutcome:
            return FuzzOutcome(False, False, source="real")

        out = run_research_loop([_h("h-4")], runner, task_id="t1", target_id="cjson")
        assert out.candidates == ()
        assert "h-4" in out.unresolved

    def test_mock_runner_produces_no_candidate(self) -> None:
        def runner(seed: str) -> FuzzOutcome:
            return FuzzOutcome(True, True, source="simulated")

        out = run_research_loop([_h("h-5")], runner, task_id="t1", target_id="cjson")
        assert out.candidates == ()


class TestAutoLoop:
    def test_auto_loop_generates_and_confirms(self, tmp_path: Path) -> None:
        pm = ProgramMap(
            snapshot=RepoSnapshot(
                snapshot_id="s", project_identity="cjson", commit="", target_dir=".",
            ),
            symbols=(
                SymbolRef(name="parse", qualified_name="parse", kind="function",
                          file="p.c", line_start=1, line_end=100, file_hash="h"),
                SymbolRef(name="strcpy", qualified_name="strcpy", kind="function",
                          file="", line_start=0, line_end=0, file_hash=""),
            ),
            call_graph={"parse": ("strcpy",)},
            entry_points=({"name": "parse"},),
        )
        inp = _real_input(tmp_path)

        def runner(seed: str) -> FuzzOutcome:
            return FuzzOutcome(True, True, source="real",
                               harness_calls_target=True, fault_consistent=True,
                               artifacts=_artifacts(inp))

        out = run_auto_loop(pm, runner, task_id="t1", target_id="cjson")
        assert len(out.candidates) >= 1
        assert out.candidates[0].cwe_id == "CWE-120"
