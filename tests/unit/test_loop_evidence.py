"""Raw-evidence loop tests: artifacts are saved hash-bound, attached to
per-kind Evidence, and tamper/missing artifacts fail closed.

P0-2 gate: a confirmed runner claim WITHOUT a raw fault artifact (or with
every artifact rejected) never becomes a formal candidate or a CRASH_LOG.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from vulnagent.contracts import EvidenceType
from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.loop_executor import run_research_loop
from vulnagent.research.program_model import ProgramMap, RepoSnapshot, SymbolRef
from vulnagent.research.reflexion_loop import FuzzOutcome


def _hyp() -> Hypothesis:
    return Hypothesis(
        hypothesis_id="h-1", cwe="CWE-120", target_sink="strcpy",
        reach_chain=("cJSON_Parse", "strcpy"),
        callsite="cJSON.c:120",
        falsification="if strcpy uncovered, dies",
    )


def _pm() -> ProgramMap:
    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="s1", project_identity="cjson", commit="c", target_dir=".",
        ),
        symbols=(
            SymbolRef(name="cJSON_Parse", qualified_name="cJSON_Parse",
                      kind="function", file="cJSON.c", line_start=1,
                      line_end=50, file_hash="h1"),
            SymbolRef(name="strcpy", qualified_name="strcpy", kind="function",
                      file="", line_start=0, line_end=0, file_hash=""),
        ),
        call_graph={"cJSON_Parse": ("strcpy",)},
        entry_points=({"name": "cJSON_Parse"},),
    )


def _runner_with_artifacts(input_path: Path, stack_path: Path):
    def runner(seed: str) -> FuzzOutcome:
        return FuzzOutcome(
            True, True, source="real",
            harness_calls_target=True, fault_consistent=True,
            artifacts=(
                {"kind": "input", "path": str(input_path),
                 "hash": hashlib.sha256(input_path.read_bytes()).hexdigest()[:16]},
                {"kind": "stack", "path": str(stack_path),
                 "hash": hashlib.sha256(stack_path.read_bytes()).hexdigest()[:16]},
            ),
        )

    return runner


def test_confirmed_candidate_attaches_raw_artifacts(tmp_path: Path) -> None:
    input_path = tmp_path / "crash-input.bin"
    stack_path = tmp_path / "stack.txt"
    input_path.write_bytes(b"\x41" * 64)
    stack_path.write_text("#0 0x111 in strcpy at string.c:120", encoding="utf-8")

    evidence_dir = tmp_path / "evidence"
    out = run_research_loop(
        [_hyp()], _runner_with_artifacts(input_path, stack_path),
        task_id="t1", target_id="cjson", evidence_dir=evidence_dir,
    )

    assert len(out.candidates) == 1
    cand = out.candidates[0]
    assert cand.evidence_ids  # candidate never references empty evidence

    types = {e.evidence_type for e in out.evidence}
    assert EvidenceType.FUZZ_INPUT in types
    assert EvidenceType.STACK_TRACE in types
    assert EvidenceType.CRASH_LOG in types

    crash_log = [e for e in out.evidence if e.evidence_type == EvidenceType.CRASH_LOG][0]
    assert len(crash_log.data["artifact_refs"]) == 2
    assert crash_log.data["evidence_dir"] == str(evidence_dir)

    # Artifacts were persisted under the evidence workspace with hash names.
    for ref in crash_log.data["artifact_refs"]:
        saved = evidence_dir / ref["path"]
        assert saved.is_file()
        assert len(ref["hash"]) == 16
        assert ref["stored"] is True

    # Every evidence item that references an artifact has artifact_path bound.
    for e in out.evidence:
        if e.evidence_type in (EvidenceType.FUZZ_INPUT, EvidenceType.STACK_TRACE):
            assert e.artifact_path is not None
            assert (evidence_dir / e.artifact_path).is_file()


def test_tampered_artifact_fails_closed(tmp_path: Path) -> None:
    input_path = tmp_path / "crash-input.bin"
    input_path.write_bytes(b"\x42" * 16)
    evidence_dir = tmp_path / "evidence"

    def runner(seed: str) -> FuzzOutcome:
        return FuzzOutcome(
            True, True, source="real", harness_calls_target=True,
            fault_consistent=True,
            artifacts=(
                # Declared hash does NOT match the actual file -> refuse.
                {"kind": "input", "path": str(input_path), "hash": "deadbeef"},
            ),
        )

    out = run_research_loop(
        [_hyp()], runner, task_id="t1", target_id="cjson",
        evidence_dir=evidence_dir,
    )
    # P0-2: a confirmed claim whose ONLY artifact is tampered is NOT formal.
    assert out.candidates == ()
    assert out.evidence == ()
    assert "h-1" in out.insufficient_evidence


def test_missing_artifact_is_skipped(tmp_path: Path) -> None:
    evidence_dir = tmp_path / "evidence"

    def runner(seed: str) -> FuzzOutcome:
        return FuzzOutcome(
            True, True, source="real", harness_calls_target=True,
            fault_consistent=True,
            artifacts=(
                {"kind": "input", "path": str(tmp_path / "does-not-exist.bin"),
                 "hash": "abc123"},
            ),
        )

    out = run_research_loop(
        [_hyp()], runner, task_id="t1", target_id="cjson",
        evidence_dir=evidence_dir,
    )
    assert out.candidates == ()
    assert out.evidence == ()
    assert "h-1" in out.insufficient_evidence


def test_no_evidence_dir_references_original_artifacts(tmp_path: Path) -> None:
    """Without an evidence workspace the refs point at the original files
    (stored=False); the candidate is still formal because raw evidence
    exists, is hash-bound, and is reachable."""
    input_path = tmp_path / "crash-input.bin"
    input_path.write_bytes(b"\x00")
    out = run_research_loop(
        [_hyp()], _runner_with_artifacts(input_path, input_path),
        task_id="t1", target_id="cjson",
    )
    assert len(out.candidates) == 1
    assert out.candidates[0].evidence_ids
    crash_log = [e for e in out.evidence if e.evidence_type == EvidenceType.CRASH_LOG][0]
    assert len(crash_log.data["artifact_refs"]) == 2
    assert all(ref["stored"] is False for ref in crash_log.data["artifact_refs"])
    assert all(Path(ref["path"]).is_file() for ref in crash_log.data["artifact_refs"])


def test_auto_loop_evidence_dir_wiring(tmp_path: Path) -> None:
    from vulnagent.research.loop_executor import run_auto_loop

    input_path = tmp_path / "in.bin"
    input_path.write_bytes(b"\x07" * 8)
    evidence_dir = tmp_path / "evidence"
    out = run_auto_loop(
        _pm(), _runner_with_artifacts(input_path, input_path),
        task_id="t1", target_id="cjson", evidence_dir=evidence_dir,
    )
    assert out.candidates
    assert any(e.artifact_path for e in out.evidence)
