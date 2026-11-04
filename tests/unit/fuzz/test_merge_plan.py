"""F01.4: scheduled corpus merge invariant and stall stop reason.

The campaign runs fake shell commands only; no docker, no libFuzzer, no CPU.
"""

from __future__ import annotations

import re

import pytest

from vulnagent.automation.episode_runner import ExecResult
from vulnagent.automation.longhaul_campaign import (
    CampaignIdentity,
    LonghaulCampaign,
)
from vulnagent.fuzz.longhaul import (
    DECISION_CONTINUE,
    DECISION_MERGE,
    DECISION_STOP_BUDGET,
    DECISION_STOP_NO_PROGRESS,
    STOP_REASON_BUDGET_EXHAUSTED,
    STOP_REASON_MERGE_INVARIANT,
    STOP_REASON_STALL,
    ChunkDecision,
    LonghaulPlan,
    MergeInvariantError,
    enforce_merge_invariant,
    plan_after_chunk,
    stop_reason_for_decision,
)

CLEAN_LOG = (
    "#100 INITED cov: 5 ft: 20 exec/s: 100\n"
    "DONE cov: 8 ft: 30 exec/s: 120\n"
)


class MergeRunner:
    """Fake container runner with scripted corpus-unit counts.

    ``counts`` is consumed in order by the ``wc -l`` probe that brackets a
    scheduled merge; exhausting it means "count unavailable" (empty stdout).
    """

    def __init__(self, counts: list[int] | None = None) -> None:
        self.counts = list(counts or [])
        self.commands: list[str] = []
        self.files: dict[str, str] = {}
        self.merge_calls = 0

    def checkpoint_identity(self) -> dict[str, object]:
        return {"adapter": "merge-test/1"}

    def run_shell(self, cmd: str, timeout_s: int = 0) -> ExecResult:
        self.commands.append(cmd)
        chunk = re.search(r"> /workspace/rounds/chunk_(\d+)\.log", cmd)
        if chunk:
            index = int(chunk.group(1))
            self.files[f"/workspace/rounds/chunk_{index}.log"] = CLEAN_LOG
            return ExecResult(0, f"chunk_{index}_exit=0\n", "")
        if "-merge=1" in cmd:
            self.merge_calls += 1
            return ExecResult(0, "", "")
        if "-maxdepth 1 -type f" in cmd:
            return ExecResult(0, f"{self.counts.pop(0)}\n" if self.counts else "", "")
        if "sha256sum" in cmd and "/workspace/corpus" in cmd:
            return ExecResult(0, "deadbeef\n", "")
        return ExecResult(0, "", "")

    def read_file(self, path: str, timeout_s: float = 60) -> str:
        return self.files.get(path, "")

    def list_crash_files(self, timeout_s: float = 60) -> list[str]:
        return []


def _identity() -> CampaignIdentity:
    return CampaignIdentity(
        run_id="run-merge", target_hash="t", harness_hash="h",
        build_binary_sha256="b", build_tree_sha256="build-tree",
        corpus_hash="c", seed_corpus_hash="seed-corpus",
        image_digest="sha256:" + "a" * 64)


def _plan(*, total=3600, chunk=900, merge_every=3, stall=10) -> LonghaulPlan:
    return LonghaulPlan(
        total_seconds=total, chunk_seconds=chunk,
        merge_every_chunks=merge_every, stall_chunks=stall,
        working_corpus_dir="/workspace/corpus/",
        seed_corpus_dir="/workspace/seed_corpus/",
        crash_dir="/workspace/crashes/",
    )


def test_merge_never_increases_corpus_size(tmp_path):
    runner = MergeRunner(counts=[10, 10])
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    results = campaign.run_campaign(
        identity=_identity(), checkpoint_dir=tmp_path / "merge-stable",
        chunks=_chunks(3600, 900))

    assert campaign.stop_reason == STOP_REASON_BUDGET_EXHAUSTED
    assert runner.merge_calls == 1
    assert campaign.last_merge == {
        "index": 2, "status": "complete", "units_before": 10, "units_after": 10,
    }
    assert len(results) == 4


def test_merge_growth_is_refused_with_merge_invariant_violated(tmp_path):
    runner = MergeRunner(counts=[10, 11])
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    results = campaign.run_campaign(
        identity=_identity(), checkpoint_dir=tmp_path / "merge-growth",
        chunks=_chunks(3600, 900))

    assert campaign.stop_reason == STOP_REASON_MERGE_INVARIANT
    assert campaign.last_merge["units_after"] == 11
    assert [result.index for result in results] == [0, 1, 2]
    # The campaign stopped instead of claiming a completed merge.
    assert campaign.stop_reason != "completed"


def test_unmeasured_merge_does_not_claim_stability(tmp_path):
    runner = MergeRunner(counts=[])
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    results = campaign.run_campaign(
        identity=_identity(), checkpoint_dir=tmp_path / "merge-unknown",
        chunks=_chunks(3600, 900))

    assert campaign.last_merge == {
        "index": 2, "status": "units_unavailable",
        "units_before": None, "units_after": None,
    }
    assert campaign.stop_reason == STOP_REASON_BUDGET_EXHAUSTED
    assert len(results) == 4


def test_stall_stops_after_threshold(tmp_path):
    runner = MergeRunner()
    campaign = LonghaulCampaign(
        runner, "libx_fuzzer", plan=_plan(stall=2, merge_every=5))
    results = campaign.run_campaign(
        identity=_identity(), checkpoint_dir=tmp_path / "stall",
        chunks=_chunks(3600, 900))

    # ft is identical in every scripted chunk, so the planner sees flat progress.
    assert [result.index for result in results] == [0, 1]
    assert campaign.stop_reason == STOP_REASON_STALL
    assert campaign.stop_reason != "completed"


@pytest.mark.parametrize(
    ("decision", "expected"),
    [
        (ChunkDecision(DECISION_CONTINUE, "continuing", 900), None),
        (ChunkDecision(DECISION_MERGE, "merge", 900), None),
        (ChunkDecision(DECISION_STOP_NO_PROGRESS, "flat", 900, 3),
         STOP_REASON_STALL),
        (ChunkDecision(DECISION_STOP_BUDGET, "budget", 0),
         STOP_REASON_BUDGET_EXHAUSTED),
    ],
)
def test_stop_reason_is_never_completed(decision, expected):
    assert stop_reason_for_decision(decision) == expected


def test_merge_invariant_rejects_growth_and_accepts_equal_or_smaller():
    with pytest.raises(MergeInvariantError) as caught:
        enforce_merge_invariant(10, 11)
    assert caught.value.code == STOP_REASON_MERGE_INVARIANT
    assert enforce_merge_invariant(10, 10) == 10
    assert enforce_merge_invariant(10, 9) == 9


def test_planner_order_prefers_budget_then_stall_then_merge():
    plan = _plan(merge_every=3, stall=3)
    chunk_two = DECISION_MERGE
    decision = plan_after_chunk(
        _outcome(index=2, spent=3600, ft_before=30, ft_after=30), plan)
    assert decision.kind == DECISION_STOP_BUDGET
    decision = plan_after_chunk(
        _outcome(index=2, spent=1800, ft_before=30, ft_after=30), plan,
        consecutive_flat=2)
    assert decision.kind == DECISION_STOP_NO_PROGRESS
    decision = plan_after_chunk(
        _outcome(index=2, spent=1800, ft_before=30, ft_after=30), plan)
    assert decision.kind == chunk_two


def _chunks(total: int, chunk: int):
    from vulnagent.fuzz.longhaul import plan_chunks

    return plan_chunks(total, chunk)


def _outcome(*, index: int, spent: int, ft_before: int, ft_after: int):
    from vulnagent.fuzz.longhaul import ChunkOutcome

    return ChunkOutcome(
        index=index, spent_seconds=spent,
        coverage_before=ft_before, coverage_after=ft_after,
        new_crashes=0, new_corpus_units=0)
