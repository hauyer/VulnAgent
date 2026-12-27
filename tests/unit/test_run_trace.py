"""Stage I-1: run trace tests."""

from __future__ import annotations

from pathlib import Path

from vulnagent.research.run_trace import RUN_PHASES, RunTrace


class TestRunTrace:
    def test_emit_and_read_back(self, tmp_path: Path) -> None:
        trace = RunTrace(tmp_path / "runs" / "x" / "trace.jsonl")
        trace.emit("compile", "build", elapsed_s=1.2)
        trace.emit("fuzz", "round-1", ft=37270)
        events = trace.events()
        assert len(events) == 2
        assert events[0]["phase"] == "compile"
        assert events[1]["metrics"]["ft"] == 37270

    def test_unknown_phase_rejected(self, tmp_path: Path) -> None:
        trace = RunTrace(tmp_path / "t.jsonl")
        try:
            trace.emit("not-a-phase", "x")
        except ValueError:
            return
        raise AssertionError("expected ValueError for unknown phase")

    def test_span_emits_enter_and_exit(self, tmp_path: Path) -> None:
        trace = RunTrace(tmp_path / "t.jsonl")
        with trace.span("fuzz", "round-2"):
            pass
        events = trace.events()
        names = {e["name"] for e in events}
        assert "round-2" in names
        assert "round-2.done" in names

    def test_all_phases_covered(self) -> None:
        # Guard: the roadmap lists exactly these seven phases.
        assert set(RUN_PHASES) == {
            "compile", "seed", "fuzz", "crash", "verify", "llm", "mutate",
        }
