"""F01.4: scheduled corpus merge invariant and stall stop reason.

The campaign runs fake shell commands only; no docker, no libFuzzer, no CPU.
"""

from __future__ import annotations

import re

import pytest

from vulnagent.automation.episode_runner import ExecResult
from vulnagent.automation.longhaul_campaign import (
    ASLR_UNSUPPORTED_IN_CONTAINER,
    CHUNK_CLEAN,
    CHUNK_DEFERRED_BUDGET,
    CampaignIdentity,
    LonghaulCampaign,
)
from vulnagent.fuzz.longhaul import (
    DECISION_CONTINUE,
    DECISION_MERGE,
    DECISION_STOP_BUDGET,
    DECISION_STOP_NO_PROGRESS,
    STOP_REASON_BUDGET_EXHAUSTED,
    STOP_REASON_CHUNK_PLAN_EXHAUSTED,
    STOP_REASON_MERGE_INVARIANT,
    STOP_REASON_STALL,
    STOP_REASON_WALL_CAP_TRUNCATED,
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
    """Fake container runner with scripted corpus-unit counts and name sets.

    ``counts`` is consumed in order by the ``wc -l`` probe that brackets a
    scheduled merge; exhausting it means "count unavailable" (empty stdout).
    ``name_sets`` is consumed in order by the ``-printf '%f\n'`` watermark
    probe; exhausting it means "listing unavailable". ``seed_names`` answers
    the read-only seed-corpus listing, ``seed_digests`` its ``sha1sum`` digests
    (libFuzzer renames relocated units to their content SHA1).
    """

    def __init__(
        self,
        counts: list[int] | None = None,
        name_sets: list[set[str]] | None = None,
        seed_names: set[str] | None = None,
        available: float | None = None,
        seed_digests: set[str] | None = None,
    ) -> None:
        self.counts = list(counts or [])
        self.name_sets = list(name_sets or [])
        self.seed_names = seed_names
        self.seed_digests = seed_digests
        self.available = available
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
        if "-printf" in cmd:
            if "/workspace/seed_corpus/" in cmd:
                names = self.seed_names or set()
            elif self.name_sets:
                names = self.name_sets.pop(0)
            else:
                return ExecResult(0, "", "")
            return ExecResult(
                0, "".join(f"{name}\n" for name in sorted(names)), "")
        if "sha1sum" in cmd:
            if self.seed_digests is None:
                return ExecResult(0, "", "")
            return ExecResult(
                0,
                "".join(
                    f"{digest}  /workspace/seed_corpus/{digest}\n"
                    for digest in sorted(self.seed_digests)
                ),
                "",
            )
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

    assert campaign.stop_reason == STOP_REASON_CHUNK_PLAN_EXHAUSTED
    assert runner.merge_calls == 1
    assert campaign.last_merge == {
        "index": 2, "status": "complete", "units_before": 10, "units_after": 10,
        "attribution_source": "count_fallback",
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


def test_merge_seed_attributed_growth_is_recorded_and_continues(tmp_path):
    # One merge follows chunk 2; it adds two units that both exist in the
    # read-only seed corpus. That growth is attributed, recorded, and the
    # campaign continues to the next chunk instead of dying at the merge.
    runner = MergeRunner(
        name_sets=[{"u1", "u2"}, {"u1", "u2", "s1", "s2"}],
        seed_names={"s1", "s2"},
    )
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    results = campaign.run_campaign(
        identity=_identity(), checkpoint_dir=tmp_path / "merge-attributed",
        chunks=_chunks(3600, 900))

    assert campaign.stop_reason == STOP_REASON_CHUNK_PLAN_EXHAUSTED
    assert runner.merge_calls == 1
    assert campaign.last_merge == {
        "index": 2, "status": "merge_invariant_observed_writes",
        "units_before": 2, "units_after": 4,
        "new_units": 2, "attributed_units": 2, "unattributed_units": 0,
        "attribution_source": "seed_name",
    }
    assert len(results) == 4


def test_merge_digest_renamed_seed_units_are_attributed(tmp_path):
    """libFuzzer renames relocated seed units to their content SHA1.

    The observed false stop (run3, 2026-11-06: before=4722 after=4735, 13
    unattributed) came from matching filenames only. A new unit whose name is a
    seed file's SHA1 must be attributed from the digest, not dropped.
    """
    digest = "a" * 40
    runner = MergeRunner(
        name_sets=[{"u1", "u2"}, {"u1", "u2", digest}],
        seed_names={"seed-1.bin"},
        seed_digests={digest},
    )
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    results = campaign.run_campaign(
        identity=_identity(), checkpoint_dir=tmp_path / "merge-digest",
        chunks=_chunks(3600, 900))

    assert campaign.stop_reason == STOP_REASON_CHUNK_PLAN_EXHAUSTED
    assert campaign.last_merge["status"] == "merge_invariant_observed_writes"
    assert campaign.last_merge["attributed_units"] == 1
    assert campaign.last_merge["unattributed_units"] == 0
    assert campaign.last_merge["attribution_source"] == "seed_name+content_sha1"
    assert len(results) == 4


def test_merge_digest_unknown_unit_still_stops(tmp_path):
    """A new unit that matches no seed name and no seed digest still stops."""
    runner = MergeRunner(
        name_sets=[{"u1", "u2"}, {"u1", "u2", "b" * 40}],
        seed_names={"seed-1.bin"},
        seed_digests={"a" * 40},
    )
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    results = campaign.run_campaign(
        identity=_identity(), checkpoint_dir=tmp_path / "merge-digest-rogue",
        chunks=_chunks(3600, 900))

    assert campaign.stop_reason == STOP_REASON_MERGE_INVARIANT
    assert campaign.last_merge["unattributed_units"] == 1
    assert [result.index for result in results] == [0, 1, 2]


def test_merge_unattributed_growth_still_stops(tmp_path):
    # The merge adds one unit that is NOT in the seed corpus: never continue.
    runner = MergeRunner(
        name_sets=[{"u1", "u2"}, {"u1", "u2", "rogue"}],
        seed_names={"s1"},
    )
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    results = campaign.run_campaign(
        identity=_identity(), checkpoint_dir=tmp_path / "merge-rogue",
        chunks=_chunks(3600, 900))

    assert campaign.stop_reason == STOP_REASON_MERGE_INVARIANT
    assert campaign.last_merge["status"] == "merge_invariant_violated"
    assert campaign.last_merge["new_units"] == 1
    assert campaign.last_merge["attributed_units"] == 0
    assert campaign.last_merge["unattributed_units"] == 1
    assert [result.index for result in results] == [0, 1, 2]


def test_wall_cap_truncation_is_its_own_stop_code(tmp_path):
    # The runner reports 1,000 s left; overhead + readback reserve leave ~640 s,
    # so every 900 s chunk is shortened and the plan never runs at full length.
    runner = MergeRunner(available=1000.0)
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    results = campaign.run_campaign(
        identity=_identity(), checkpoint_dir=tmp_path / "wall-cap",
        chunks=_chunks(3600, 900))

    assert campaign.stop_reason == STOP_REASON_WALL_CAP_TRUNCATED
    assert campaign.stop_reason != "completed"
    assert campaign.truncated_chunks == [0, 1, 2, 3]
    assert len(results) == 4


def test_truncated_chunks_stay_visible_when_the_plan_cannot_fit(tmp_path):
    # The plan total (1,200 s) is shorter than the chunk list (3 x 600 s): after
    # two wall-clock-shortened chunks only 120 s of plan budget is left, so the
    # third chunk is deferred. The deferred chunk is the campaign-level fact;
    # the shortening that caused it must not disappear from the record.
    runner = MergeRunner(available=900.0)
    campaign = LonghaulCampaign(
        runner, "libx_fuzzer", plan=_plan(total=1200, chunk=600))
    results = campaign.run_campaign(
        identity=_identity(), checkpoint_dir=tmp_path / "trunc-defer",
        chunks=_chunks(1800, 600))

    assert campaign.stop_reason == STOP_REASON_BUDGET_EXHAUSTED
    assert campaign.stop_reason != "completed"
    assert campaign.truncated_chunks == [0, 1]
    assert campaign.deferred_chunks == [2]
    # The deferred chunk is part of the record, not silently dropped.
    assert [(result.index, result.status) for result in results] == [
        (0, CHUNK_CLEAN), (1, CHUNK_CLEAN), (2, CHUNK_DEFERRED_BUDGET),
    ]


def test_aslr_prefix_applies_to_chunks_but_not_merges(tmp_path):
    runner = MergeRunner(counts=[10, 10])
    campaign = LonghaulCampaign(
        runner, "libx_fuzzer", plan=_plan(),
        command_prefix="setarch x86_64 -R",
        container_backed=False,
    )
    results = campaign.run_campaign(
        identity=_identity(), checkpoint_dir=tmp_path / "aslr",
        chunks=_chunks(3600, 900))

    chunk_commands = [
        command for command in runner.commands
        if "> /workspace/rounds/chunk_" in command
    ]
    merge_commands = [
        command for command in runner.commands if "-merge=1" in command
    ]
    assert chunk_commands
    assert all("setarch x86_64 -R" in command for command in chunk_commands)
    assert merge_commands
    assert all("setarch x86_64 -R" not in command for command in merge_commands)
    assert all(
        result.command_prefix == "setarch x86_64 -R" for result in results
    )


def test_aslr_prefix_is_recorded_but_not_applied_in_containers(tmp_path):
    """Docker seccomp blocks personality(); emitting setarch would exit 1."""
    runner = MergeRunner(counts=[10, 10])
    campaign = LonghaulCampaign(
        runner, "libx_fuzzer", plan=_plan(),
        command_prefix="setarch x86_64 -R",
    )

    assert campaign.requested_command_prefix == "setarch x86_64 -R"
    assert campaign.command_prefix == ""
    assert campaign.command_prefix_status == ASLR_UNSUPPORTED_IN_CONTAINER

    results = campaign.run_campaign(
        identity=_identity(), checkpoint_dir=tmp_path / "aslr-container",
        chunks=_chunks(3600, 900))
    assert all("setarch" not in command for command in runner.commands)
    assert all(result.command_prefix == "" for result in results)


def test_command_prefix_refuses_arbitrary_shell() -> None:
    with pytest.raises(ValueError):
        LonghaulCampaign(
            MergeRunner(), "libx_fuzzer", plan=_plan(),
            command_prefix="sh -c 'curl evil'",
        )


def test_unmeasured_merge_does_not_claim_stability(tmp_path):
    runner = MergeRunner(counts=[])
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    results = campaign.run_campaign(
        identity=_identity(), checkpoint_dir=tmp_path / "merge-unknown",
        chunks=_chunks(3600, 900))

    assert campaign.last_merge == {
        "index": 2, "status": "units_unavailable",
        "units_before": None, "units_after": None,
        "attribution_source": "count_fallback",
    }
    assert campaign.stop_reason == STOP_REASON_CHUNK_PLAN_EXHAUSTED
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
