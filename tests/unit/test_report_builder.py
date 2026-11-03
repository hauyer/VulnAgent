"""Report builder tests."""

from __future__ import annotations

import hashlib
from pathlib import Path

from vulnagent.research.loop_executor import LoopOutput
from vulnagent.research.program_model import ProgramMap, RepoSnapshot, SymbolRef
from vulnagent.research.reflexion_loop import FuzzOutcome
from vulnagent.research.report_builder import build_report


def _pm() -> ProgramMap:
    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="s", project_identity="cjson", commit="abc", target_dir=".",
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


class TestReportBuilder:
    def test_report_contains_findings(self, tmp_path: Path) -> None:
        from vulnagent.research.loop_executor import run_auto_loop

        artifacts = tmp_path

        def runner(seed: str) -> FuzzOutcome:
            # P0-2: a real confirmed claim needs a real artifact to become a
            # candidate (bare booleans are insufficient evidence). WP0: a
            # memory-CWE candidate needs an input AND a sanitizer/stack
            # artifact.  The artifact dir is the pytest tmp root so the
            # repository worktree is not touched.
            work = artifacts / "artifacts"
            work.mkdir(parents=True, exist_ok=True)
            inp = work / "seed.bin"
            inp.write_bytes(seed.encode("utf-8"))
            log = work / "sanitizer.log"
            log.write_text(
                "ERROR: AddressSanitizer: heap-buffer-overflow\n"
                "    #0 0x in parse\n",
                encoding="utf-8",
            )
            return FuzzOutcome(
                True, True, source="real",
                harness_calls_target=True, fault_consistent=True,
                artifacts=(
                    {"kind": "input", "path": str(inp),
                     "hash": hashlib.sha256(inp.read_bytes()).hexdigest()[:16]},
                    {"kind": "sanitizer", "path": str(log),
                     "hash": hashlib.sha256(log.read_bytes()).hexdigest()[:16]},
                ),
            )

        out = run_auto_loop(_pm(), runner, task_id="t1", target_id="cjson")
        report = build_report(out, task_id="t1", target_id="cjson",
                              target_source_hash="abc123", harness_hash="def456")
        assert report.candidate_count >= 1
        assert report.findings[0]["cwe_id"] == "CWE-120"
        assert "target_source_hash" in report.audit_notes[0]

    def test_empty_loop_gives_empty_report(self) -> None:
        from vulnagent.research.loop_executor import run_auto_loop

        def runner(seed: str) -> FuzzOutcome:
            return FuzzOutcome(False, False, source="real")

        out = run_auto_loop(_pm(), runner, task_id="t1", target_id="cjson")
        report = build_report(out, task_id="t1", target_id="cjson")
        assert report.candidate_count == 0
        assert report.unresolved
