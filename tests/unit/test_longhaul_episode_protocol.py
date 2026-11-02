"""Stage B acceptance: Longhaul chunks as ordinary Episode protocol results.

All driven by fake ChunkRunners (no docker, no network, no model). See module
docstring in git history for the A/B/C/D scenario list.
"""

from __future__ import annotations

import json
import hashlib
import os
import re
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.automation.episode_runner import (
    CrashRecord,
    EpisodeExecutionError,
    ExecResult,
    RunVerdict,
)
from vulnagent.automation.longhaul_campaign import (
    CHUNK_CLEAN,
    CHUNK_DEFERRED_BUDGET,
    CHUNK_FAILED,
    CHUNK_NO_LOG,
    CHUNK_SIGNAL_EXIT,
    CHUNK_TARGET_CRASH,
    CHUNK_TIMEOUT,
    CampaignIdentity,
    ChunkResult,
    IdentityConflictError,
    LonghaulCampaign,
    _atomic_write_checkpoint,
    _dir_hash,
    identity_from_paths,
    validate_checkpoint_receipt_chain,
)
from vulnagent.fuzz.longhaul import Chunk, LonghaulPlan, plan_chunks

CLEAN_LOG = (
    "#100 INITED cov: 5 ft: 20 exec/s: 100\n"
    "DONE cov: 8 ft: 30 exec/s: 120\n"
)


def test_checkpoint_write_fsync_failure_preserves_previous_checkpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    checkpoint = tmp_path / "longhaul_checkpoint.json"
    checkpoint.write_bytes(b"previous-checkpoint")

    def fail_fsync(_descriptor: int) -> None:
        raise OSError("synthetic checkpoint fsync failure")

    monkeypatch.setattr(os, "fsync", fail_fsync)
    with pytest.raises(OSError, match="synthetic checkpoint fsync failure"):
        _atomic_write_checkpoint(checkpoint, b"new-checkpoint")

    assert checkpoint.read_bytes() == b"previous-checkpoint"
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        "longhaul_checkpoint.json",
    ]


def test_checkpoint_write_replaces_only_after_staging_file_is_flushed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    checkpoint = tmp_path / "longhaul_checkpoint.json"
    checkpoint.write_bytes(b"previous-checkpoint")
    events: list[str] = []
    real_fsync = os.fsync
    real_replace = os.replace

    def track_fsync(descriptor: int) -> None:
        events.append("fsync")
        real_fsync(descriptor)

    def require_fsync_before_replace(source: object, destination: object) -> None:
        assert events == ["fsync"]
        events.append("replace")
        real_replace(source, destination)

    monkeypatch.setattr(os, "fsync", track_fsync)
    monkeypatch.setattr(os, "replace", require_fsync_before_replace)

    _atomic_write_checkpoint(checkpoint, b"complete-new-checkpoint")

    assert checkpoint.read_bytes() == b"complete-new-checkpoint"
    assert events[:2] == ["fsync", "replace"]
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        "longhaul_checkpoint.json",
    ]

ASAN_LOG = (
    "#100 INITED cov: 5 ft: 20 exec/s: 100\n"
    "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60\n"
    "    #0 0x10 in triggered_decode /workspace/src/uavs3d.c:120:5\n"
    "SUMMARY: AddressSanitizer: heap-buffer-overflow uavs3d_decode\n"
)


def test_directory_identity_is_unavailable_when_entry_cannot_be_read(
    tmp_path, monkeypatch,
):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    sample = corpus / "sample"
    sample.write_bytes(b"seed")
    real_open = os.open

    def denied_open(path, flags, *args, **kwargs):
        if Path(path) == sample:
            raise PermissionError("synthetic unreadable corpus entry")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", denied_open)

    assert _dir_hash(corpus) == ""


def test_directory_identity_binds_relative_paths(tmp_path):
    first = tmp_path / "first"
    second = tmp_path / "second"
    (first / "a").mkdir(parents=True)
    (first / "b").mkdir()
    (second / "a").mkdir(parents=True)
    (second / "b").mkdir()
    (first / "a" / "x").write_bytes(b"left")
    (first / "b" / "y").write_bytes(b"right")
    (second / "a" / "y").write_bytes(b"left")
    (second / "b" / "x").write_bytes(b"right")

    assert _dir_hash(first) != _dir_hash(second)


def test_campaign_identity_binds_build_tree_and_seed_corpus(tmp_path):
    harness = tmp_path / "harness"
    build = tmp_path / "build"
    binary = build / "fuzzer"
    corpus = tmp_path / "corpus"
    seeds = tmp_path / "seeds"
    for directory in (harness, build, corpus, seeds):
        directory.mkdir()
    (harness / "harness.c").write_text("int main(void) {}", encoding="utf-8")
    binary.write_bytes(b"binary")
    (build / "runtime.a").write_bytes(b"runtime-v1")
    (corpus / "working-seed").write_bytes(b"working")
    (seeds / "readonly-seed").write_bytes(b"seed-v1")

    def make_identity():
        return identity_from_paths(
            run_id="run-path-identity",
            target_hash="target",
            harness_dir=harness,
            build_dir=build,
            build_binary_path=binary,
            working_corpus_dir=corpus,
            seed_corpus_dir=seeds,
            image_digest="sha256:" + "a" * 64,
        )

    initial = make_identity()
    assert initial.build_tree_sha256
    assert initial.seed_corpus_hash
    assert initial.image_digest == "sha256:" + "a" * 64

    (build / "runtime.a").write_bytes(b"runtime-v2")
    build_changed = make_identity()
    assert not initial.matches(build_changed)[0]
    assert initial.matches(build_changed)[1].startswith("build_tree_sha256 changed:")

    (build / "runtime.a").write_bytes(b"runtime-v1")
    (seeds / "readonly-seed").write_bytes(b"seed-v2")
    seeds_changed = make_identity()
    assert not initial.matches(seeds_changed)[0]
    assert initial.matches(seeds_changed)[1].startswith("seed_corpus_hash changed:")


class ScriptedRunner:
    """Per-chunk scripted fake container runner."""

    def __init__(self) -> None:
        self.commands: list[str] = []
        self.chunk_plans: dict[int, dict] = {}
        self.files: dict[str, str] = {}
        self.crashes: set[str] = set()
        self.crash_hashes: dict[str, str] = {}
        self.read_raises = False
        self.list_crash_calls = 0
        self.checkpoint_config: dict[str, object] = {"profile": "default"}

    def checkpoint_identity(self) -> dict[str, object]:
        return {"adapter": "scripted-runner/1", "config": self.checkpoint_config}

    def run_shell(self, cmd: str, timeout_s: int = 0) -> ExecResult:
        self.commands.append(cmd)
        m = re.search(r"> /workspace/rounds/chunk_(\d+)\.log", cmd)
        if m:
            idx = int(m.group(1))
            plan = self.chunk_plans.get(idx, {})
            if plan.get("raise") is not None:
                raise plan["raise"]
            log = plan.get("log", CLEAN_LOG)
            for worker_name, worker_log in plan.get("fork_logs", {}).items():
                log += f"\n--- sanitizer report: {worker_name} ---\n{worker_log}"
            if plan.get("fork_log_capture_failed"):
                log += "\nVULNAGENT_SANITIZER_LOG_CAPTURE_FAILED\n"
            self.files[f"/workspace/rounds/chunk_{idx}.log"] = log
            if plan.get("crashes"):
                self.crashes.update(plan["crashes"])
            code = plan.get("code", 0)
            return ExecResult(0, f"chunk_{idx}_exit={code}\n", "")
        if "sha256sum" in cmd and "/workspace/corpus" in cmd:
            return ExecResult(0, "deadbeef\n", "")
        if "sha256sum" in cmd and "/workspace/crashes" in cmd:
            out = "".join(
                f"{self.crash_hashes.get(n, 'a' * 64)}  {n}\n"
                for n in sorted(self.crashes) if n in cmd
            )
            return ExecResult(0, out, "")
        return ExecResult(0, "", "")

    def read_file(self, path: str, timeout_s: float = 60) -> str:
        if self.read_raises:
            raise RuntimeError("simulated disk error")
        return self.files.get(path, "")

    def list_crash_files(self, timeout_s: float = 60) -> list[str]:
        self.list_crash_calls += 1
        return sorted(self.crashes)


def test_chunk_command_uses_supported_signal_flag_and_creates_required_directories():
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(
        runner, "archive_fuzzer",
        plan=LonghaulPlan(total_seconds=60, chunk_seconds=60),
        working_corpus_dir="/workspace/corpus/",
        seed_corpus_dir="/workspace/seeds/",
        crash_dir="/workspace/crashes/",
    )

    command = campaign._chunk_cmd(
        Chunk(index=0, start_seconds=0, end_seconds=10, duration_seconds=10),
        resume=False,
    )

    assert command.startswith(
        "mkdir -p /workspace/rounds /workspace/corpus/ /workspace/crashes/; "
    )
    assert "mktemp -d /workspace/rounds/chunk_0_sanitizer.XXXXXX" in command
    assert 'ASAN_OPTIONS="$asan_options"' in command
    assert 'UBSAN_OPTIONS="$ubsan_options"' in command
    assert 'find "$diagnostic_dir" -type f -print' in command
    assert 'cat "$diagnostic_log" >> /workspace/rounds/chunk_0.log' in command
    assert "cd /workspace/rounds" not in command
    assert "-handle_abrt=1" in command
    assert "-handle_abort=1" not in command


def test_chunk_seed_is_stable_and_changes_by_chunk_index():
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(
        runner, "archive_fuzzer",
        plan=LonghaulPlan(total_seconds=60, chunk_seconds=10, random_seed=100),
        working_corpus_dir="/workspace/corpus/",
        seed_corpus_dir="/workspace/seeds/",
        crash_dir="/workspace/crashes/",
    )

    def command(index: int, *, resume: bool = False) -> str:
        return campaign._chunk_cmd(
            Chunk(index=index, start_seconds=index * 10,
                  end_seconds=(index + 1) * 10, duration_seconds=10),
            resume=resume,
        )

    first = command(0)
    second = command(1)
    resumed_second = command(1, resume=True)
    assert "-seed=100" in first
    assert "-seed=101" in second
    assert "-seed=101" in resumed_second
    assert "/workspace/seeds/" not in resumed_second


def _plan(total=3600, chunk=900, *, jobs=1, entropic=False,
          max_len=None, dict_path=None, random_seed=None):
    return LonghaulPlan(
        total_seconds=total, chunk_seconds=chunk, merge_every_chunks=5,
        jobs=jobs, entropic=entropic, max_len=max_len, dict_path=dict_path,
        random_seed=random_seed,
        working_corpus_dir="/workspace/corpus/",
        seed_corpus_dir="/workspace/seed_corpus/",
        crash_dir="/workspace/crashes/",
    )


def _identity(run_id="run-x"):
    return CampaignIdentity(
        run_id=run_id, target_hash="t", harness_hash="h",
        build_binary_sha256="b", build_tree_sha256="build-tree",
        corpus_hash="c", seed_corpus_hash="seed-corpus",
        image_digest="sha256:" + "a" * 64)


def _expected_execution_config_sha256(snapshot: dict) -> str:
    normalized = dict(snapshot)
    plan = dict(normalized["plan"])
    plan.pop("total_seconds", None)
    normalized["plan"] = plan
    canonical = json.dumps(
        normalized, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False,
    ).encode("ascii")
    return hashlib.sha256(canonical).hexdigest()


def _one_chunk(plan_dict):
    runner = ScriptedRunner()
    runner.chunk_plans = {0: plan_dict}
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    chunk = plan_chunks(900, 900)[0]
    return campaign.execute_chunk(chunk, resume=False, known_crashes=set())


def test_task_budget_shortens_longhaul_chunk_and_leaves_readback_reserve(tmp_path):
    class BudgetedRunner(ScriptedRunner):
        def __init__(self):
            super().__init__()
            self.available = 800.0
            self.chunk_timeouts: list[float] = []

        def run_shell(self, cmd: str, timeout_s: int = 0) -> ExecResult:
            if "> /workspace/rounds/chunk_" in cmd:
                self.chunk_timeouts.append(float(timeout_s))
                duration = int(re.search(r"-max_total_time=(\d+)", cmd).group(1))
                self.available -= duration
            return super().run_shell(cmd, timeout_s=timeout_s)

    runner = BudgetedRunner()
    plan = _plan()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=plan)
    chunks = plan_chunks(plan.total_seconds, plan.chunk_seconds,
                         merge_every=plan.merge_every_chunks)

    results = campaign.run_campaign(
        identity=_identity(), checkpoint_dir=tmp_path / "budgeted",
        chunks=chunks,
    )

    assert len(results) == 2
    assert results[0].status == CHUNK_CLEAN
    assert "-max_total_time=440" in results[0].command
    assert runner.chunk_timeouts == [500.0]
    assert runner.available == 360.0
    assert results[1].status == CHUNK_DEFERRED_BUDGET
    assert results[1].reason == "task_budget_reserved_for_chunk_readback"


def test_longhaul_defers_chunk_below_safe_execution_and_readback_budget(tmp_path):
    class BudgetedRunner(ScriptedRunner):
        available = 360.0

    runner = BudgetedRunner()
    plan = _plan()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=plan)
    chunks = plan_chunks(plan.total_seconds, plan.chunk_seconds,
                         merge_every=plan.merge_every_chunks)

    results = campaign.run_campaign(
        identity=_identity(), checkpoint_dir=tmp_path / "deferred",
        chunks=chunks,
    )

    assert len(results) == 1
    assert results[0].status == CHUNK_DEFERRED_BUDGET
    assert results[0].reason == "task_budget_reserved_for_chunk_readback"
    assert not any("> /workspace/rounds/chunk_" in cmd for cmd in runner.commands)
    assert results[0].budget_consumed_seconds == 0
    assert results[0].budget_remaining_seconds == plan.total_seconds


def test_crash_baseline_failure_prevents_any_chunk_from_running(tmp_path):
    class BaselineFailureRunner(ScriptedRunner):
        def list_crash_files(self, timeout_s: float = 60) -> list[str]:
            raise OSError("crash baseline unreadable")

    runner = BaselineFailureRunner()
    plan = _plan(total=1800, chunk=900)
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=plan)
    with pytest.raises(EpisodeExecutionError, match="crash baseline is unavailable"):
        campaign.run_campaign(
            identity=_identity(), checkpoint_dir=tmp_path / "baseline-failure",
            chunks=plan_chunks(plan.total_seconds, plan.chunk_seconds),
        )

    assert not any("> /workspace/rounds/chunk_" in cmd for cmd in runner.commands)


def test_chunk_start_evidence_failure_prevents_runner_io(tmp_path):
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan(total=900))

    def fail_to_persist_start(_intent):
        raise OSError("synthetic Task Evidence write failure")

    with pytest.raises(OSError, match="Evidence write failure"):
        campaign.run_campaign(
            identity=_identity(), checkpoint_dir=tmp_path / "start-evidence-failure",
            chunks=plan_chunks(900, 900),
            on_chunk_decision=lambda _intent: "ev-decision",
            on_chunk_start=fail_to_persist_start,
        )

    assert not any("> /workspace/rounds/chunk_" in cmd for cmd in runner.commands)
    checkpoint = json.loads(
        (tmp_path / "start-evidence-failure" / "longhaul_checkpoint.json")
        .read_text(encoding="utf-8"),
    )
    assert checkpoint["in_progress_chunk"]["decision_evidence_id"] == "ev-decision"
    assert checkpoint["in_progress_chunk"]["operation_id"].startswith("op-")


def test_checkpoint_receipts_chain_written_digests_around_longhaul_actions(
    tmp_path,
) -> None:
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan(total=900))
    checkpoint_dir = tmp_path / "checkpoint-receipts"
    receipts: list[dict[str, object]] = []

    def capture_receipt(receipt: dict[str, object]) -> None:
        checkpoint_path = checkpoint_dir / "longhaul_checkpoint.json"
        assert receipt["checkpoint_sha256"] == hashlib.sha256(
            checkpoint_path.read_bytes(),
        ).hexdigest()
        receipts.append(dict(receipt))

    campaign.run_campaign(
        identity=_identity(),
        checkpoint_dir=checkpoint_dir,
        chunks=plan_chunks(900, 900),
        on_checkpoint=capture_receipt,
        on_chunk_decision=lambda _intent: "ev-longhaul-decision",
        on_chunk_start=lambda _intent: None,
    )

    assert [receipt["state"] for receipt in receipts] == [
        "action_in_progress", "chunk_boundary",
    ]
    assert receipts[0]["previous_checkpoint_sha256"] is None
    assert receipts[0]["in_progress_chunk_index"] == 0
    assert receipts[0]["in_progress_operation_id"]
    assert receipts[1]["previous_checkpoint_sha256"] == receipts[0]["checkpoint_sha256"]
    assert receipts[1]["completed_chunk_count"] == 1
    assert receipts[1]["last_completed_chunk_index"] == 0

    saved = json.loads(
        (checkpoint_dir / "longhaul_checkpoint.json").read_text(encoding="utf-8"),
    )["chunks"][0]

    def task_event(evidence_id: str, stage: str, **data: object) -> SimpleNamespace:
        return SimpleNamespace(
            evidence_id=evidence_id,
            task_id="task-x",
            source="research.discovery",
            data={"run_id": "run-x", "stage": stage, **data},
        )

    crash_names = saved["new_crash_names"]
    crash_digests = saved["new_crash_sha256"]
    chunk_evidence = task_event(
        "ev-longhaul-result", "longhaul_chunk",
        chunk_id=saved["chunk_id"],
        chunk_index=saved["index"],
        operation_id=saved["operation_id"],
        decision_evidence_id=saved["decision_evidence_id"],
        episode_id=saved["episode_id"],
        status=saved["status"],
        reason=saved["reason"][:512],
        spent_seconds=saved["spent_seconds"],
        budget_consumed_seconds=saved["budget_consumed_seconds"],
        budget_remaining_seconds=saved["budget_remaining_seconds"],
        ft_before=saved["ft_before"],
        ft_after=saved["ft_after"],
        cov_before=saved["cov_before"],
        cov_after=saved["cov_after"],
        execs_per_sec=saved["execs_per_sec"],
        corpus_hash_before=saved["corpus_hash_before"],
        corpus_hash_after=saved["corpus_hash_after"],
        crash_listing_status=saved["crash_listing_status"],
        crash_listing_error=saved["crash_listing_error"][:512],
        log_sha256=saved["log_sha256"],
        new_crash_count=len(crash_names),
        new_crashes_truncated=len(crash_names) > 32,
        new_crashes=[
            {"name": name, "sha256": digest}
            for name, digest in zip(crash_names[:32], crash_digests[:32])
        ],
    )
    task_events = [
        task_event(
            "ev-longhaul-decision", "research_turn_decision",
            operation_id=saved["operation_id"],
        ),
        task_event(
            "ev-longhaul-start", "research_turn_action_started",
            operation_id=saved["operation_id"],
            decision_evidence_id="ev-longhaul-decision",
        ),
        chunk_evidence,
        task_event(
            "ev-longhaul-observation", "research_turn_observation",
            operation_id=saved["operation_id"],
            decision_evidence_id="ev-longhaul-decision",
            result_evidence_id="ev-longhaul-result",
            actual_action=saved["runner_invocations"],
            result_status=saved["status"],
        ),
    ]
    assert validate_checkpoint_receipt_chain(
        receipts,
        checkpoint_dir / "longhaul_checkpoint.json",
        expected_run_id="run-x",
        task_evidence=task_events,
        expected_task_id="task-x",
    ) == []
    assert "longhaul_checkpoint_task_chunk_0_evidence_missing" in (
        validate_checkpoint_receipt_chain(
            receipts,
            checkpoint_dir / "longhaul_checkpoint.json",
            expected_run_id="run-x",
            task_evidence=task_events[0:2] + task_events[3:],
            expected_task_id="task-x",
        )
    )
    task_events[-1].data["actual_action"] = {"call_count": 0}
    assert "longhaul_checkpoint_task_chunk_0_evidence_action_chain_mismatch" in (
        validate_checkpoint_receipt_chain(
            receipts,
            checkpoint_dir / "longhaul_checkpoint.json",
            expected_run_id="run-x",
            task_evidence=task_events,
            expected_task_id="task-x",
        )
    )

    corrupted = [dict(receipt) for receipt in receipts]
    corrupted[1]["previous_checkpoint_sha256"] = "f" * 64
    assert "longhaul_checkpoint_receipt_1_chain_mismatch" in (
        validate_checkpoint_receipt_chain(
            corrupted,
            checkpoint_dir / "longhaul_checkpoint.json",
            expected_run_id="run-x",
        )
    )
    checkpoint_path = checkpoint_dir / "longhaul_checkpoint.json"
    checkpoint_path.write_bytes(checkpoint_path.read_bytes() + b"\n")
    assert "longhaul_checkpoint_final_digest_mismatch" in (
        validate_checkpoint_receipt_chain(
            receipts, checkpoint_path, expected_run_id="run-x",
        )
    )


def test_deferred_longhaul_chunk_requires_non_execution_evidence(tmp_path) -> None:
    runner = ScriptedRunner()
    runner.available = 0
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan(total=900))
    checkpoint_dir = tmp_path / "deferred-checkpoint"
    receipts: list[dict[str, object]] = []
    deferred_results: list[ChunkResult] = []

    campaign.run_campaign(
        identity=_identity(),
        checkpoint_dir=checkpoint_dir,
        chunks=plan_chunks(900, 900),
        on_checkpoint=lambda receipt: receipts.append(dict(receipt)),
        on_chunk=deferred_results.append,
    )

    assert runner.commands == []
    assert len(deferred_results) == 1
    result = deferred_results[0]
    deferred_evidence = SimpleNamespace(
        evidence_id="ev-deferred-chunk",
        task_id="task-x",
        source="research.discovery",
        data={
            "run_id": result.run_id,
            "stage": "longhaul_chunk_deferred",
            "chunk_id": result.chunk_id,
            "chunk_index": result.index,
            "episode_id": result.episode_id,
            "status": result.status,
            "reason": result.reason,
            "execution_state": "deferred_before_action",
            "budget_consumed_seconds": result.budget_consumed_seconds,
            "budget_remaining_seconds": result.budget_remaining_seconds,
            "corpus_hash_before": result.corpus_hash_before,
        },
    )
    assert validate_checkpoint_receipt_chain(
        receipts,
        checkpoint_dir / "longhaul_checkpoint.json",
        expected_run_id="run-x",
        task_evidence=[deferred_evidence],
        expected_task_id="task-x",
    ) == []


def test_checkpoint_receipt_failure_stops_before_chunk_runner_io(tmp_path) -> None:
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan(total=900))

    def fail_receipt(_receipt: dict[str, object]) -> None:
        raise OSError("synthetic checkpoint Evidence write failure")

    with pytest.raises(OSError, match="checkpoint Evidence write failure"):
        campaign.run_campaign(
            identity=_identity(),
            checkpoint_dir=tmp_path / "checkpoint-receipt-failure",
            chunks=plan_chunks(900, 900),
            on_checkpoint=fail_receipt,
        )

    assert not any(
        "> /workspace/rounds/chunk_0.log" in command
        for command in runner.commands
    )
    saved = json.loads(
        (tmp_path / "checkpoint-receipt-failure" / "longhaul_checkpoint.json")
        .read_text(encoding="utf-8"),
    )
    assert saved["in_progress_chunk"] is not None


def test_chunk_decision_requires_persisted_evidence_id_before_runner_io(tmp_path):
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan(total=900))

    with pytest.raises(IdentityConflictError, match="valid Evidence ID"):
        campaign.run_campaign(
            identity=_identity(), checkpoint_dir=tmp_path / "missing-decision-id",
            chunks=plan_chunks(900, 900),
            on_chunk_decision=lambda _intent: None,
        )

    assert not any("> /workspace/rounds/chunk_" in cmd for cmd in runner.commands)
    assert not (tmp_path / "missing-decision-id" / "longhaul_checkpoint.json").exists()


def test_cancelled_longhaul_chunk_stops_without_runner_readback(tmp_path):
    runner = ScriptedRunner()
    runner.chunk_plans[0] = {
        "raise": EpisodeExecutionError(RunVerdict.CANCELLED, "cancelled by test"),
    }
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan(total=900))
    failures: list[dict] = []

    with pytest.raises(EpisodeExecutionError) as caught:
        campaign.run_campaign(
            identity=_identity(), checkpoint_dir=tmp_path / "cancelled-longhaul",
            chunks=plan_chunks(900, 900),
            on_chunk_failed=failures.append,
        )

    assert caught.value.failure_kind == RunVerdict.CANCELLED
    assert len(runner.commands) == 1
    assert "> /workspace/rounds/chunk_0.log" in runner.commands[0]
    assert runner.list_crash_calls == 1  # only the pre-run baseline read
    assert len(failures) == 1
    assert failures[0]["failure_kind"] == RunVerdict.CANCELLED
    assert failures[0]["actual_action_status"] == "unknown"
    checkpoint = json.loads(
        (tmp_path / "cancelled-longhaul" / "longhaul_checkpoint.json")
        .read_text(encoding="utf-8"),
    )
    assert checkpoint["chunks"] == []
    assert checkpoint["in_progress_chunk"] is not None


def test_crash_listing_failure_is_recorded_and_stops_next_chunk(tmp_path):
    class MidCampaignListingFailureRunner(ScriptedRunner):
        def list_crash_files(self, timeout_s: float = 60) -> list[str]:
            self.list_crash_calls += 1
            if self.list_crash_calls == 2:
                raise OSError("post-chunk crash listing failed")
            return sorted(self.crashes)

    runner = MidCampaignListingFailureRunner()
    plan = _plan(total=1800, chunk=900)
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=plan)
    results = campaign.run_campaign(
        identity=_identity(), checkpoint_dir=tmp_path / "mid-listing-failure",
        chunks=plan_chunks(plan.total_seconds, plan.chunk_seconds),
    )

    assert len(results) == 1
    assert results[0].status == CHUNK_CLEAN
    assert results[0].crash_listing_status == "unavailable"
    assert "post-chunk crash listing failed" in results[0].crash_listing_error
    assert not any("> /workspace/rounds/chunk_1.log" in cmd for cmd in runner.commands)
    checkpoint = json.loads(
        (tmp_path / "mid-listing-failure" / "longhaul_checkpoint.json")
        .read_text(encoding="utf-8"))
    assert checkpoint["chunks"][0]["crash_listing_status"] == "unavailable"


# ---------------------------------------------------------------------------
# Scenario A: chunk0 crash, chunk1 timeout, stop; resume from chunk2.
# ---------------------------------------------------------------------------

def test_a_crash_timeout_then_resume_from_chunk2(tmp_path):
    runner = ScriptedRunner()
    runner.crashes.add("baseline-crash")
    runner.chunk_plans = {
        0: {"log": ASAN_LOG, "crashes": {"crash-0001"}, "code": 0},
        1: {"raise": EpisodeExecutionError(RunVerdict.TIMEOUT, "container timeout")},
        2: {"log": CLEAN_LOG, "code": 0},
        3: {"log": CLEAN_LOG, "code": 0},
    }
    plan = _plan()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=plan)
    ident = _identity()
    chunks = plan_chunks(plan.total_seconds, plan.chunk_seconds,
                         merge_every=plan.merge_every_chunks)

    seen: list = []
    results1 = campaign.run_campaign(
        identity=ident, checkpoint_dir=tmp_path / "lh", chunks=chunks,
        on_chunk=seen.append)
    # chunk0 crashes (fork keeps going), chunk1 times out -> campaign stops.
    assert [r.status for r in results1] == [CHUNK_TARGET_CRASH, CHUNK_TIMEOUT]
    r0, r1 = results1
    # DTO required fields, even on the abnormal timeout chunk.
    assert r0.run_id == "run-x" and r0.chunk_id == "run-x/chunk-0"
    assert r0.log_path == "/workspace/rounds/chunk_0.log"
    assert r0.log_sha256 and r0.exit_code == 0
    assert r0.new_crash_names == ("crash-0001",)
    assert r0.corpus_hash_after == "deadbeef"
    assert r0.budget_consumed_seconds == 900
    assert r1.budget_consumed_seconds == 1800
    assert r1.budget_remaining_seconds == 1800
    saved = json.loads((tmp_path / "lh" / "longhaul_checkpoint.json").read_text())
    assert saved["schema"] == "stage-b3/12"
    assert saved["execution_config"]["schema"] == "libfuzzer-longhaul-config/1"
    assert saved["execution_config"]["plan"]["jobs"] == 1
    assert saved["execution_config"]["plan"]["total_seconds"] == plan.total_seconds
    assert _expected_execution_config_sha256(
        saved["execution_config"]
    ) == saved["execution_config_sha256"]
    assert saved["planned_seconds"] == 1800
    assert saved["crash_baseline"] == ["baseline-crash"]
    assert saved["crash_baseline_hashes"] == {"baseline-crash": "a" * 64}
    assert [c["index"] for c in saved["chunks"]] == [0, 1]
    assert saved["chunks"][0]["executed_units"] == 100
    assert saved["chunks"][0]["executed_units_source"] == "progress_marker"
    assert saved["chunks"][0]["executed_units_complete"] is False
    # on_chunk fired for exactly the two chunks executed in this process.
    assert [r.index for r in seen] == [0, 1]

    # --- resume: SAME runner, SAME checkpoint, SAME identity ---
    assert campaign.load_and_verify(tmp_path / "lh", ident) is not None
    results2 = campaign.run_campaign(
        identity=ident, checkpoint_dir=tmp_path / "lh", chunks=chunks,
        resume=True)
    # chunk0 / chunk1 are NOT re-run; the next block starts at chunk index 2.
    assert [r.index for r in results2] == [2, 3]
    chunk_indices_run = sorted({
        int(m.group(1)) for c in runner.commands
        if (m := re.search(r"> /workspace/rounds/chunk_(\d+)\.log", c))})
    assert chunk_indices_run == [0, 1, 2, 3]
    # remaining budget restored: chunk2 starts with 1800s already spent.
    assert results2[0].budget_consumed_seconds == 2700
    assert results2[1].budget_remaining_seconds == 0
    assert results2[0].execs_per_sec == 120
    saved3 = json.loads((tmp_path / "lh" / "longhaul_checkpoint.json").read_text())
    assert saved3["planned_seconds"] == 3600
    assert [c["index"] for c in saved3["chunks"]] == [0, 1, 2, 3]
    assert saved3["chunks"][2]["execs_per_sec"] == 120


# ---------------------------------------------------------------------------
# Scenario B: status classification -- nothing maps onto CLEAN wrongly.
# ---------------------------------------------------------------------------

def test_b_nonzero_exit_without_crash_text_is_not_clean():
    r = _one_chunk({"log": CLEAN_LOG, "code": 5})
    assert r.status == CHUNK_FAILED and r.exit_code == 5
    assert r.reason == "target_exit_5"


def test_b_signal_exit_is_distinct_status():
    r = _one_chunk({"log": "fatal: illegal instruction\n", "code": 139})
    assert r.status == CHUNK_SIGNAL_EXIT


def test_b_timeout_from_runner_is_distinct_status():
    r = _one_chunk({"raise": EpisodeExecutionError(RunVerdict.TIMEOUT, "to")})
    assert r.status == CHUNK_TIMEOUT


def test_b_empty_log_with_code_zero_is_no_log_not_clean():
    r = _one_chunk({"log": "", "code": 0})
    assert r.status == CHUNK_NO_LOG


def test_b_corrupt_log_read_is_no_log_not_clean():
    runner = ScriptedRunner()
    runner.read_raises = True
    runner.chunk_plans = {0: {"log": CLEAN_LOG, "code": 0}}
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    chunk = plan_chunks(900, 900)[0]
    r = campaign.execute_chunk(chunk, resume=False, known_crashes=set())
    assert r.status == CHUNK_NO_LOG
    assert "log_unreadable" in r.reason


def test_b_sanitizer_log_is_target_crash():
    r = _one_chunk({"log": ASAN_LOG, "crashes": {"crash-x"}, "code": 0})
    assert r.status == CHUNK_TARGET_CRASH
    assert r.new_crash_names == ("crash-x",)


def test_b_fork_worker_sanitizer_log_is_target_crash():
    r = _one_chunk({
        "log": "================ Job 0 exited with exit code 1 ============\n",
        "fork_logs": {"fuzz-0.log": ASAN_LOG},
        "crashes": {"crash-fork"},
        "code": 0,
    })

    assert r.status == CHUNK_TARGET_CRASH
    assert r.reason == "heap-buffer-overflow | triggered_decode"
    assert r.new_crash_names == ("crash-fork",)
    assert r.log_sha256


def test_b_incomplete_fork_log_capture_is_not_clean():
    r = _one_chunk({
        "log": CLEAN_LOG,
        "fork_log_capture_failed": True,
        "code": 0,
    })

    assert r.status == CHUNK_NO_LOG
    assert r.reason == "sanitizer_log_capture_incomplete"


def test_b_incomplete_fork_log_capture_does_not_promote_partial_fault_trace():
    r = _one_chunk({
        "log": ASAN_LOG,
        "fork_log_capture_failed": True,
        "crashes": {"crash-partial-trace"},
        "code": 0,
    })

    assert r.status == CHUNK_NO_LOG
    assert r.reason == "sanitizer_log_capture_incomplete"
    assert r.new_crash_names == ("crash-partial-trace",)


def test_b_new_crash_input_without_sanitizer_trace_is_not_clean():
    r = _one_chunk({
        "log": CLEAN_LOG,
        "crashes": {"crash-without-attribution"},
        "code": 0,
    })

    assert r.status == CHUNK_NO_LOG
    assert r.reason == "new_crash_inputs_without_sanitizer_trace"
    assert r.new_crash_names == ("crash-without-attribution",)


def test_b_clean_log_maps_clean():
    r = _one_chunk({"log": CLEAN_LOG, "code": 0})
    assert r.status == CHUNK_CLEAN


def test_b_runner_transport_error_keeps_complete_dto():
    r = _one_chunk({"raise": RuntimeError("docker down")})
    assert r.status == CHUNK_FAILED
    for f in ("run_id", "chunk_id", "episode_id", "log_path", "status", "reason"):
        assert getattr(r, f) is not None
    # no crash text was fabricated
    assert r.new_crash_names == ()


# ---------------------------------------------------------------------------
# Scenario C: resume is fail-closed.
# ---------------------------------------------------------------------------

def test_c_resume_with_missing_checkpoint_refused(tmp_path):
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    chunks = plan_chunks(900, 900)
    checkpoint_dir = tmp_path / "lh"
    with pytest.raises(IdentityConflictError):
        campaign.run_campaign(identity=_identity(),
                              checkpoint_dir=checkpoint_dir,
                              chunks=chunks, resume=True)
    assert not checkpoint_dir.exists()
    assert runner.commands == []
    assert runner.list_crash_calls == 0


@pytest.mark.parametrize(("started", "deadline", "budget", "reason"), [
    (None, None, None, "absolute deadline and requested budget"),
    ("1999-12-31T23:45:00+00:00", "2000-01-01T00:00:00+00:00", 900,
     "after its absolute deadline"),
    ("2029-12-31T23:45:00+00:00", "2030-01-01T00:00:00", 900,
     "timezone-naive budget timestamp"),
])
def test_c_formal_task_resume_requires_live_absolute_budget_before_io(
    tmp_path, started, deadline, budget, reason,
):
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    identity = CampaignIdentity(
        run_id="task-run", target_hash="t", harness_hash="h",
        build_binary_sha256="b", build_tree_sha256="build-tree",
        corpus_hash="c", seed_corpus_hash="seed-corpus",
        image_digest="sha256:" + "a" * 64, task_id="task-a",
        task_execution_started_at=started,
        task_deadline_at=deadline,
        requested_task_budget_seconds=budget,
    )
    with pytest.raises(IdentityConflictError, match=reason):
        campaign.run_campaign(
            identity=identity,
            checkpoint_dir=tmp_path / "formal-resume",
            chunks=plan_chunks(900, 900),
            resume=True,
        )
    assert runner.commands == []
    assert runner.list_crash_calls == 0
    assert not (tmp_path / "formal-resume").exists()


def test_c_run_campaign_checks_identity_before_runner_io(tmp_path):
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    ident = _identity()
    checkpoint_dir = tmp_path / "lh"
    chunks = plan_chunks(1800, 900)
    campaign.run_campaign(identity=ident, checkpoint_dir=checkpoint_dir,
                          chunks=chunks[:1])

    runner.commands.clear()
    runner.list_crash_calls = 0
    mismatched = CampaignIdentity(
        run_id=ident.run_id, target_hash="different-target",
        harness_hash=ident.harness_hash,
        build_binary_sha256=ident.build_binary_sha256,
        build_tree_sha256=ident.build_tree_sha256,
        corpus_hash=ident.corpus_hash,
        seed_corpus_hash=ident.seed_corpus_hash,
        image_digest=ident.image_digest,
    )
    with pytest.raises(IdentityConflictError, match="target_hash"):
        campaign.run_campaign(identity=mismatched, checkpoint_dir=checkpoint_dir,
                              chunks=chunks, resume=True)

    assert runner.commands == []
    assert runner.list_crash_calls == 0


@pytest.mark.parametrize(("field", "changed"), [
    ("build_tree_sha256", "different-build-tree"),
    ("seed_corpus_hash", "different-seed-corpus"),
    ("image_digest", "sha256:" + "b" * 64),
])
def test_c_resume_rejects_changed_build_or_seed_identity_before_runner_io(
    tmp_path, field, changed,
):
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    identity = _identity()
    checkpoint_dir = tmp_path / "checkpoint"
    chunks = plan_chunks(1800, 900)
    campaign.run_campaign(
        identity=identity, checkpoint_dir=checkpoint_dir, chunks=chunks[:1],
    )
    runner.commands.clear()
    runner.list_crash_calls = 0

    changed_identity = replace(identity, **{field: changed})
    with pytest.raises(IdentityConflictError, match=field):
        campaign.run_campaign(
            identity=changed_identity,
            checkpoint_dir=checkpoint_dir,
            chunks=chunks,
            resume=True,
        )
    assert runner.commands == []
    assert runner.list_crash_calls == 0


@pytest.mark.parametrize(
    "field", ["build_tree_sha256", "seed_corpus_hash", "image_digest"],
)
def test_c_resume_rejects_missing_build_or_seed_identity_before_runner_io(
    tmp_path, field,
):
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    identity = _identity()
    checkpoint_dir = tmp_path / "checkpoint"
    campaign.run_campaign(
        identity=identity,
        checkpoint_dir=checkpoint_dir,
        chunks=plan_chunks(1800, 900)[:1],
    )
    checkpoint_path = checkpoint_dir / "longhaul_checkpoint.json"
    saved = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    saved["identity"].pop(field)
    checkpoint_path.write_text(json.dumps(saved), encoding="utf-8")
    runner.commands.clear()
    runner.list_crash_calls = 0

    expected = "image_digest missing" if field == "image_digest" else f"{field} missing"
    with pytest.raises(IdentityConflictError, match=expected):
        campaign.load_and_verify(checkpoint_dir, identity)
    assert runner.commands == []
    assert runner.list_crash_calls == 0


@pytest.mark.parametrize("unusable_digest", [
    "unavailable:inspect_rc=1",
    "sha256:incomplete",
])
def test_c_resume_rejects_unusable_image_identity_before_runner_io(
    tmp_path, unusable_digest,
):
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    identity = _identity()
    checkpoint_dir = tmp_path / "checkpoint-image"
    campaign.run_campaign(
        identity=identity,
        checkpoint_dir=checkpoint_dir,
        chunks=plan_chunks(1800, 900)[:1],
    )
    checkpoint_path = checkpoint_dir / "longhaul_checkpoint.json"
    saved = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    saved["identity"]["image_digest"] = unusable_digest
    checkpoint_path.write_text(json.dumps(saved), encoding="utf-8")
    runner.commands.clear()
    runner.list_crash_calls = 0

    with pytest.raises(
        IdentityConflictError,
        match="image_digest saved identity unavailable or invalid",
    ):
        campaign.load_and_verify(checkpoint_dir, identity)
    assert runner.commands == []
    assert runner.list_crash_calls == 0


@pytest.mark.parametrize(("field", "changed"), [
    ("task_id", "task-b"),
    ("task_deadline_at", "2030-01-01T01:00:00+00:00"),
    ("requested_task_budget_seconds", 3600),
])
def test_c_resume_rejects_changed_task_budget_identity_before_runner_io(
    tmp_path, field, changed,
):
    runner = ScriptedRunner()
    identity = CampaignIdentity(
        run_id="task-run-identity",
        target_hash="target-hash",
        harness_hash="harness-hash",
        build_binary_sha256="binary-hash",
        build_tree_sha256="build-tree-hash",
        corpus_hash="corpus-hash",
        seed_corpus_hash="seed-corpus-hash",
        image_digest="sha256:" + "a" * 64,
        task_id="task-a",
        task_execution_started_at="2030-01-01T00:00:00+00:00",
        task_deadline_at="2030-01-01T00:30:00+00:00",
        requested_task_budget_seconds=1800,
    )
    plan = _plan(total=1800, chunk=900)
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=plan)
    chunks = plan_chunks(1800, 900)
    checkpoint_dir = tmp_path / "task-budget-checkpoint"
    campaign.run_campaign(
        identity=identity,
        checkpoint_dir=checkpoint_dir,
        chunks=chunks[:1],
    )

    runner.commands.clear()
    runner.list_crash_calls = 0
    mismatched = replace(identity, **{field: changed})
    with pytest.raises(IdentityConflictError):
        campaign.run_campaign(
            identity=mismatched,
            checkpoint_dir=checkpoint_dir,
            chunks=chunks,
            resume=True,
        )
    assert runner.commands == []
    assert runner.list_crash_calls == 0


@pytest.mark.parametrize("changed", [
    {"jobs": 2},
    {"entropic": True},
    {"max_len": 2048},
    {"dict_path": "/workspace/harness/changed.dict"},
    {"random_seed": 314159},
])
def test_c_resume_rejects_changed_execution_config_before_runner_io(
    tmp_path, changed,
):
    runner = ScriptedRunner()
    identity = _identity()
    checkpoint_dir = tmp_path / "lh"
    original_plan = _plan(total=1800, jobs=1, max_len=4096)
    original = LonghaulCampaign(runner, "libx_fuzzer", plan=original_plan)
    original_chunks = plan_chunks(1800, original_plan.chunk_seconds)
    original.run_campaign(
        identity=identity, checkpoint_dir=checkpoint_dir,
        chunks=original_chunks[:1])

    runner.commands.clear()
    runner.list_crash_calls = 0
    changed_values = {"jobs": 1, "max_len": 4096}
    changed_values.update(changed)
    changed_plan = _plan(total=1800, **changed_values)
    changed = LonghaulCampaign(runner, "libx_fuzzer", plan=changed_plan)
    with pytest.raises(IdentityConflictError, match="execution configuration"):
        changed.run_campaign(
            identity=identity, checkpoint_dir=checkpoint_dir,
            chunks=plan_chunks(1800, changed_plan.chunk_seconds), resume=True)

    assert runner.commands == []
    assert runner.list_crash_calls == 0


def test_c_resume_rejects_changed_runner_configuration_before_runner_io(tmp_path):
    identity = _identity()
    checkpoint_dir = tmp_path / "lh"
    original_runner = ScriptedRunner()
    original_runner.checkpoint_config = {
        "image": "research-base:m1", "cpus": 2.0, "memory": "2g",
    }
    original_plan = _plan(total=1800)
    original = LonghaulCampaign(
        original_runner, "libx_fuzzer", plan=original_plan)
    original.run_campaign(
        identity=identity, checkpoint_dir=checkpoint_dir,
        chunks=plan_chunks(1800, original_plan.chunk_seconds)[:1])

    changed_runner = ScriptedRunner()
    changed_runner.checkpoint_config = {
        "image": "research-base:m2", "cpus": 2.0, "memory": "2g",
    }
    changed = LonghaulCampaign(
        changed_runner, "libx_fuzzer", plan=original_plan)
    with pytest.raises(IdentityConflictError, match="execution configuration"):
        changed.run_campaign(
            identity=identity, checkpoint_dir=checkpoint_dir,
            chunks=plan_chunks(1800, original_plan.chunk_seconds), resume=True)

    assert changed_runner.commands == []
    assert changed_runner.list_crash_calls == 0


def test_c_campaign_rejects_runner_without_checkpoint_identity_before_io(
    tmp_path,
):
    runner = ScriptedRunner()
    runner.checkpoint_identity = None
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())

    with pytest.raises(IdentityConflictError, match="checkpoint identity"):
        campaign.run_campaign(
            identity=_identity(), checkpoint_dir=tmp_path / "lh",
            chunks=plan_chunks(900, 900))

    assert runner.commands == []
    assert runner.list_crash_calls == 0
    assert not (tmp_path / "lh").exists()


def test_c_campaign_rejects_secret_like_runner_identity_before_io(tmp_path):
    runner = ScriptedRunner()
    runner.checkpoint_config = {"image": "research-base:m1", "api_key": "never-store"}
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())

    with pytest.raises(IdentityConflictError, match="identity.*unsafe"):
        campaign.run_campaign(
            identity=_identity(), checkpoint_dir=tmp_path / "lh-secret",
            chunks=plan_chunks(900, 900))

    assert runner.commands == []
    assert runner.list_crash_calls == 0
    assert not (tmp_path / "lh-secret").exists()


def test_c_campaign_keeps_in_progress_checkpoint_if_runner_config_changes_mid_run(
    tmp_path,
):
    class MutatingRunner(ScriptedRunner):
        def run_shell(self, cmd: str, timeout_s: int = 0) -> ExecResult:
            result = super().run_shell(cmd, timeout_s)
            if "> /workspace/rounds/chunk_0.log" in cmd:
                self.checkpoint_config = {"profile": "changed-mid-run"}
            return result

    runner = MutatingRunner()
    checkpoint_dir = tmp_path / "lh"
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan(total=900))

    with pytest.raises(IdentityConflictError, match="changed during campaign"):
        campaign.run_campaign(
            identity=_identity(), checkpoint_dir=checkpoint_dir,
            chunks=plan_chunks(900, 900))

    checkpoint_path = checkpoint_dir / "longhaul_checkpoint.json"
    assert checkpoint_path.is_file()
    saved = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    assert saved["chunks"] == []
    assert saved["in_progress_chunk"]["index"] == 0
    runner.commands.clear()
    runner.list_crash_calls = 0
    with pytest.raises(IdentityConflictError, match="execution configuration changed"):
        campaign.run_campaign(
            identity=_identity(), checkpoint_dir=checkpoint_dir,
            chunks=plan_chunks(900, 900), resume=True,
        )
    assert runner.commands == []
    assert runner.list_crash_calls == 0


def test_c_resume_rejects_missing_execution_config_before_runner_io(tmp_path):
    runner = ScriptedRunner()
    identity = _identity()
    checkpoint_dir = tmp_path / "lh"
    plan = _plan(total=1800)
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=plan)
    campaign.run_campaign(
        identity=identity, checkpoint_dir=checkpoint_dir,
        chunks=plan_chunks(1800, plan.chunk_seconds)[:1])
    checkpoint_path = checkpoint_dir / "longhaul_checkpoint.json"
    saved = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    saved.pop("execution_config_sha256")
    checkpoint_path.write_text(json.dumps(saved), encoding="utf-8")

    runner.commands.clear()
    runner.list_crash_calls = 0
    with pytest.raises(IdentityConflictError, match="fingerprint is missing"):
        campaign.run_campaign(
            identity=identity, checkpoint_dir=checkpoint_dir,
            chunks=plan_chunks(1800, plan.chunk_seconds), resume=True)

    assert runner.commands == []
    assert runner.list_crash_calls == 0


def test_c_resume_rejects_missing_execution_config_snapshot_before_runner_io(
    tmp_path,
):
    runner = ScriptedRunner()
    identity = _identity()
    plan = _plan(total=1800)
    checkpoint_dir = tmp_path / "lh-config-snapshot-missing"
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=plan)
    campaign.run_campaign(
        identity=identity, checkpoint_dir=checkpoint_dir,
        chunks=plan_chunks(1800, plan.chunk_seconds)[:1])
    checkpoint_path = checkpoint_dir / "longhaul_checkpoint.json"
    saved = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    saved.pop("execution_config")
    checkpoint_path.write_text(json.dumps(saved), encoding="utf-8")

    runner.commands.clear()
    runner.list_crash_calls = 0
    with pytest.raises(IdentityConflictError, match="snapshot is missing"):
        campaign.run_campaign(
            identity=identity, checkpoint_dir=checkpoint_dir,
            chunks=plan_chunks(1800, plan.chunk_seconds), resume=True)

    assert runner.commands == []
    assert runner.list_crash_calls == 0


def test_c_resume_rejects_rehashed_execution_config_change_before_runner_io(
    tmp_path,
):
    runner = ScriptedRunner()
    identity = _identity()
    plan = _plan(total=1800)
    checkpoint_dir = tmp_path / "lh-config-snapshot-changed"
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=plan)
    campaign.run_campaign(
        identity=identity, checkpoint_dir=checkpoint_dir,
        chunks=plan_chunks(1800, plan.chunk_seconds)[:1])
    checkpoint_path = checkpoint_dir / "longhaul_checkpoint.json"
    saved = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    saved["execution_config"]["plan"]["jobs"] = 99
    saved["execution_config_sha256"] = _expected_execution_config_sha256(
        saved["execution_config"])
    checkpoint_path.write_text(json.dumps(saved), encoding="utf-8")

    runner.commands.clear()
    runner.list_crash_calls = 0
    with pytest.raises(IdentityConflictError, match="execution configuration changed"):
        campaign.run_campaign(
            identity=identity, checkpoint_dir=checkpoint_dir,
            chunks=plan_chunks(1800, plan.chunk_seconds), resume=True)

    assert runner.commands == []
    assert runner.list_crash_calls == 0


def test_c_resume_rejects_oversized_execution_config_before_runner_io(tmp_path):
    runner = ScriptedRunner()
    identity = _identity()
    plan = _plan(total=1800)
    checkpoint_dir = tmp_path / "lh-config-snapshot-oversized"
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=plan)
    campaign.run_campaign(
        identity=identity, checkpoint_dir=checkpoint_dir,
        chunks=plan_chunks(1800, plan.chunk_seconds)[:1])
    checkpoint_path = checkpoint_dir / "longhaul_checkpoint.json"
    saved = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    saved["execution_config"]["runner_identity"]["oversized"] = "x" * (64 * 1024)
    canonical = json.dumps(
        saved["execution_config"], sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False,
    ).encode("ascii")
    saved["execution_config_sha256"] = hashlib.sha256(canonical).hexdigest()
    checkpoint_path.write_text(json.dumps(saved), encoding="utf-8")

    runner.commands.clear()
    runner.list_crash_calls = 0
    with pytest.raises(IdentityConflictError, match="snapshot exceeds the size limit"):
        campaign.run_campaign(
            identity=identity, checkpoint_dir=checkpoint_dir,
            chunks=plan_chunks(1800, plan.chunk_seconds), resume=True)

    assert runner.commands == []
    assert runner.list_crash_calls == 0


@pytest.mark.parametrize(
    "old_schema", [
        "stage-b3/1", "stage-b3/2", "stage-b3/3", "stage-b3/4",
        "stage-b3/8", "stage-b3/9", "stage-b3/10", "stage-b3/11",
    ])
def test_c_resume_rejects_pre_runner_identity_checkpoint_schema(
    tmp_path, old_schema,
):
    runner = ScriptedRunner()
    identity = _identity()
    checkpoint_dir = tmp_path / "lh"
    plan = _plan(total=1800)
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=plan)
    campaign.run_campaign(
        identity=identity, checkpoint_dir=checkpoint_dir,
        chunks=plan_chunks(1800, plan.chunk_seconds)[:1])
    checkpoint_path = checkpoint_dir / "longhaul_checkpoint.json"
    saved = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    saved["schema"] = old_schema
    checkpoint_path.write_text(json.dumps(saved), encoding="utf-8")

    runner.commands.clear()
    runner.list_crash_calls = 0
    with pytest.raises(IdentityConflictError, match="schema"):
        campaign.run_campaign(
            identity=identity, checkpoint_dir=checkpoint_dir,
            chunks=plan_chunks(1800, plan.chunk_seconds), resume=True)

    assert runner.commands == []
    assert runner.list_crash_calls == 0


def test_c_resume_rejects_checkpoint_missing_action_state_marker_before_io(tmp_path):
    runner = ScriptedRunner()
    identity = _identity()
    plan = _plan(total=1800)
    checkpoint_dir = tmp_path / "lh-missing-action-marker"
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=plan)
    campaign.run_campaign(
        identity=identity, checkpoint_dir=checkpoint_dir,
        chunks=plan_chunks(1800, plan.chunk_seconds)[:1],
    )
    checkpoint_path = checkpoint_dir / "longhaul_checkpoint.json"
    saved = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    saved.pop("in_progress_chunk")
    checkpoint_path.write_text(json.dumps(saved), encoding="utf-8")

    runner.commands.clear()
    runner.list_crash_calls = 0
    with pytest.raises(IdentityConflictError, match="no action-state marker"):
        campaign.run_campaign(
            identity=identity, checkpoint_dir=checkpoint_dir,
            chunks=plan_chunks(1800, plan.chunk_seconds), resume=True,
        )
    assert runner.commands == []
    assert runner.list_crash_calls == 0


def test_c_resume_allows_budget_extension_with_same_execution_config(tmp_path):
    runner = ScriptedRunner()
    identity = _identity()
    checkpoint_dir = tmp_path / "lh"
    first_plan = _plan(total=1800, jobs=1)
    first_campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=first_plan)
    first_chunks = plan_chunks(1800, first_plan.chunk_seconds)
    first_campaign.run_campaign(
        identity=identity, checkpoint_dir=checkpoint_dir,
        chunks=first_chunks[:1])
    first_checkpoint = json.loads(
        (checkpoint_dir / "longhaul_checkpoint.json").read_text(encoding="utf-8")
    )
    assert first_checkpoint["execution_config"]["plan"]["total_seconds"] == 1800

    extended_plan = _plan(total=2700, jobs=1)
    resumed_campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=extended_plan)
    resumed_results = resumed_campaign.run_campaign(
        identity=identity, checkpoint_dir=checkpoint_dir,
        chunks=plan_chunks(2700, extended_plan.chunk_seconds), resume=True)

    assert [result.index for result in resumed_results] == [1, 2]
    assert [result.budget_consumed_seconds for result in resumed_results] == [1800, 2700]
    checkpoint = json.loads(
        (checkpoint_dir / "longhaul_checkpoint.json").read_text(encoding="utf-8")
    )
    assert checkpoint["in_progress_chunk"] is None
    assert checkpoint["execution_config"]["plan"]["total_seconds"] == 2700


def test_c_resume_refuses_to_replay_chunk_with_unknown_interrupted_outcome(tmp_path):
    runner = ScriptedRunner()
    identity = _identity()
    plan = _plan(total=1800)
    checkpoint_dir = tmp_path / "lh-interrupted-chunk"
    chunks = plan_chunks(1800, plan.chunk_seconds)
    first = LonghaulCampaign(runner, "libx_fuzzer", plan=plan)

    def interrupt_after_runner_call(
        chunk, *, resume, known_crashes, corpus_hash_before="", ft_before=None,
        budget_consumed_before=0, episode_id=None,
    ):
        command = first._chunk_cmd(chunk, resume=resume)
        runner.run_shell(command, timeout_s=chunk.duration_seconds + 60)
        raise KeyboardInterrupt

    first.execute_chunk = interrupt_after_runner_call
    with pytest.raises(KeyboardInterrupt):
        first.run_campaign(
            identity=identity, checkpoint_dir=checkpoint_dir, chunks=chunks,
        )

    checkpoint_path = checkpoint_dir / "longhaul_checkpoint.json"
    saved = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    assert saved["in_progress_chunk"]["schema"] == "longhaul-chunk-intent/2"
    assert saved["in_progress_chunk"]["index"] == 0
    assert re.fullmatch(
        r"op-[0-9a-f]{32}", saved["in_progress_chunk"]["operation_id"],
    )
    assert saved["chunks"] == []

    before_commands = list(runner.commands)
    before_crash_reads = runner.list_crash_calls
    resumed = LonghaulCampaign(runner, "libx_fuzzer", plan=plan)
    with pytest.raises(IdentityConflictError, match="outcome is unknown.*replay is unsafe"):
        resumed.run_campaign(
            identity=identity, checkpoint_dir=checkpoint_dir,
            chunks=chunks, resume=True,
        )
    assert runner.commands == before_commands
    assert runner.list_crash_calls == before_crash_reads

    with pytest.raises(IdentityConflictError, match="existing checkpoint"):
        resumed.run_campaign(
            identity=identity, checkpoint_dir=checkpoint_dir,
            chunks=chunks, resume=False,
        )
    assert runner.commands == before_commands


def test_c_resume_rejects_changed_working_corpus_before_next_chunk(tmp_path):
    class MutableCorpusRunner(ScriptedRunner):
        corpus_hash = "deadbeef"

        def run_shell(self, cmd: str, timeout_s: int = 0) -> ExecResult:
            if "sha256sum" in cmd and "/workspace/corpus" in cmd:
                self.commands.append(cmd)
                return ExecResult(0, f"{self.corpus_hash}\n", "")
            return super().run_shell(cmd, timeout_s)

    runner = MutableCorpusRunner()
    identity = _identity()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan(total=1800))
    chunks = plan_chunks(1800, 900)
    checkpoint_dir = tmp_path / "lh-corpus-mismatch"
    campaign.run_campaign(
        identity=identity, checkpoint_dir=checkpoint_dir, chunks=chunks[:1],
    )
    runner.corpus_hash = "changed-after-checkpoint"
    runner.commands.clear()
    runner.list_crash_calls = 0

    with pytest.raises(IdentityConflictError, match="working corpus changed"):
        campaign.run_campaign(
            identity=identity, checkpoint_dir=checkpoint_dir,
            chunks=chunks, resume=True,
        )

    assert not any("> /workspace/rounds/chunk_1.log" in cmd for cmd in runner.commands)
    assert runner.list_crash_calls == 0


def test_c_resume_rejects_incomplete_crash_listing_before_runner_io(tmp_path):
    class IncompleteCrashListingRunner(ScriptedRunner):
        fail_post_chunk_listing = False

        def list_crash_files(self, timeout_s: float = 60) -> list[str]:
            self.list_crash_calls += 1
            if self.fail_post_chunk_listing and self.list_crash_calls == 2:
                raise RuntimeError("synthetic crash listing outage")
            return sorted(self.crashes)

    runner = IncompleteCrashListingRunner()
    runner.fail_post_chunk_listing = True
    identity = _identity()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan(total=1800))
    chunks = plan_chunks(1800, 900)
    checkpoint_dir = tmp_path / "lh-crash-listing"
    results = campaign.run_campaign(
        identity=identity, checkpoint_dir=checkpoint_dir, chunks=chunks,
    )
    assert results[0].crash_listing_status == "unavailable"

    runner.fail_post_chunk_listing = False
    runner.commands.clear()
    runner.list_crash_calls = 0
    with pytest.raises(IdentityConflictError, match="complete crash baseline"):
        campaign.run_campaign(
            identity=identity, checkpoint_dir=checkpoint_dir,
            chunks=chunks, resume=True,
        )

    assert runner.commands == []
    assert runner.list_crash_calls == 0


def test_c_resume_rejects_crash_inventory_changed_after_checkpoint(tmp_path):
    runner = ScriptedRunner()
    identity = _identity()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan(total=1800))
    chunks = plan_chunks(1800, 900)
    checkpoint_dir = tmp_path / "lh-crash-inventory"
    campaign.run_campaign(
        identity=identity, checkpoint_dir=checkpoint_dir, chunks=chunks[:1],
    )
    saved = json.loads(
        (checkpoint_dir / "longhaul_checkpoint.json").read_text(encoding="utf-8")
    )
    assert saved["crash_baseline"] == []

    # A crash file appears after the last completed chunk but was never
    # attributed to an EpisodeRecord or checkpoint result.
    runner.crashes.add("unrecorded-after-checkpoint")
    runner.commands.clear()
    with pytest.raises(IdentityConflictError, match="crash listing changed"):
        campaign.run_campaign(
            identity=identity, checkpoint_dir=checkpoint_dir,
            chunks=chunks, resume=True,
        )

    assert not any("> /workspace/rounds/chunk_1.log" in cmd
                   for cmd in runner.commands)


def test_c_resume_rejects_crash_content_changed_under_same_name(tmp_path):
    runner = ScriptedRunner()
    runner.chunk_plans[0] = {"crashes": {"crash-0001"}}
    identity = _identity()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan(total=1800))
    chunks = plan_chunks(1800, 900)
    checkpoint_dir = tmp_path / "lh-crash-content"
    campaign.run_campaign(
        identity=identity, checkpoint_dir=checkpoint_dir, chunks=chunks[:1],
    )

    runner.crash_hashes["crash-0001"] = "b" * 64
    runner.commands.clear()
    with pytest.raises(IdentityConflictError, match="crash content identity changed"):
        campaign.run_campaign(
            identity=identity, checkpoint_dir=checkpoint_dir,
            chunks=chunks, resume=True,
        )

    assert not any("> /workspace/rounds/chunk_1.log" in cmd
                   for cmd in runner.commands)


def test_c_run_campaign_rejects_incomplete_checkpoint_identity_before_runner_io(
    tmp_path,
):
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    ident = _identity()
    checkpoint_dir = tmp_path / "lh"
    chunks = plan_chunks(1800, 900)
    campaign.run_campaign(identity=ident, checkpoint_dir=checkpoint_dir,
                          chunks=chunks[:1])

    checkpoint_path = checkpoint_dir / "longhaul_checkpoint.json"
    saved = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    saved["identity"]["harness_hash"] = ""
    checkpoint_path.write_text(json.dumps(saved), encoding="utf-8")
    runner.commands.clear()
    runner.list_crash_calls = 0

    with pytest.raises(IdentityConflictError, match="harness_hash.*missing"):
        campaign.run_campaign(identity=ident, checkpoint_dir=checkpoint_dir,
                              chunks=chunks, resume=True)

    assert runner.commands == []
    assert runner.list_crash_calls == 0


def test_c_run_campaign_rejects_incomplete_expected_identity_before_runner_io(
    tmp_path,
):
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    ident = _identity()
    checkpoint_dir = tmp_path / "lh"
    chunks = plan_chunks(1800, 900)
    campaign.run_campaign(identity=ident, checkpoint_dir=checkpoint_dir,
                          chunks=chunks[:1])
    runner.commands.clear()
    runner.list_crash_calls = 0

    incomplete = CampaignIdentity(
        run_id=ident.run_id, target_hash=ident.target_hash,
        harness_hash=ident.harness_hash,
        build_binary_sha256=ident.build_binary_sha256,
        build_tree_sha256=ident.build_tree_sha256,
        corpus_hash="",
        seed_corpus_hash=ident.seed_corpus_hash,
        image_digest=ident.image_digest,
    )
    with pytest.raises(IdentityConflictError, match="corpus_hash missing"):
        campaign.run_campaign(identity=incomplete, checkpoint_dir=checkpoint_dir,
                              chunks=chunks, resume=True)

    assert runner.commands == []
    assert runner.list_crash_calls == 0


def test_c_run_campaign_rejects_unknown_checkpoint_schema(tmp_path):
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    ident = _identity()
    checkpoint_dir = tmp_path / "lh"
    chunks = plan_chunks(1800, 900)
    campaign.run_campaign(identity=ident, checkpoint_dir=checkpoint_dir,
                          chunks=chunks[:1])

    checkpoint_path = checkpoint_dir / "longhaul_checkpoint.json"
    saved = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    saved["schema"] = "future-or-corrupt-schema"
    checkpoint_path.write_text(json.dumps(saved), encoding="utf-8")
    runner.commands.clear()
    runner.list_crash_calls = 0

    with pytest.raises(IdentityConflictError, match="schema"):
        campaign.run_campaign(identity=ident, checkpoint_dir=checkpoint_dir,
                              chunks=chunks, resume=True)

    assert runner.commands == []
    assert runner.list_crash_calls == 0


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("budget_consumed_seconds", "900"),
        ("execs_per_sec", True),
        ("execs_per_sec", -1),
        ("execs_per_sec", 120.5),
    ],
)
def test_c_run_campaign_rejects_malformed_progress_before_runner_io(
    tmp_path, field, value,
):
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    ident = _identity()
    checkpoint_dir = tmp_path / "lh"
    chunks = plan_chunks(1800, 900)
    campaign.run_campaign(identity=ident, checkpoint_dir=checkpoint_dir,
                          chunks=chunks[:1])

    checkpoint_path = checkpoint_dir / "longhaul_checkpoint.json"
    saved = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    saved["chunks"][0][field] = value
    checkpoint_path.write_text(json.dumps(saved), encoding="utf-8")
    runner.commands.clear()
    runner.list_crash_calls = 0

    with pytest.raises(IdentityConflictError, match="chunk sequence is malformed"):
        campaign.run_campaign(identity=ident, checkpoint_dir=checkpoint_dir,
                              chunks=chunks, resume=True)

    assert runner.commands == []
    assert runner.list_crash_calls == 0


def test_c_resume_rejects_chunk_runner_operation_mismatch_before_io(tmp_path):
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    ident = _identity()
    checkpoint_dir = tmp_path / "lh-operation-mismatch"
    chunks = plan_chunks(1800, 900)
    campaign.run_campaign(
        identity=ident, checkpoint_dir=checkpoint_dir, chunks=chunks[:1],
    )

    checkpoint_path = checkpoint_dir / "longhaul_checkpoint.json"
    saved = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    saved["chunks"][0]["runner_invocations"]["operation_id"] = "op-" + "0" * 32
    checkpoint_path.write_text(json.dumps(saved), encoding="utf-8")
    runner.commands.clear()
    runner.list_crash_calls = 0

    with pytest.raises(
        IdentityConflictError, match="chunk operation identity is malformed",
    ):
        campaign.run_campaign(
            identity=ident, checkpoint_dir=checkpoint_dir,
            chunks=chunks, resume=True,
        )

    assert runner.commands == []
    assert runner.list_crash_calls == 0


def test_c_resume_with_corrupt_checkpoint_refused(tmp_path):
    cdir = tmp_path / "lh"
    cdir.mkdir()
    (cdir / "longhaul_checkpoint.json").write_text("{ not json", encoding="utf-8")
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    with pytest.raises(IdentityConflictError):
        campaign.load_and_verify(cdir, _identity())


def test_c_identity_and_new_runid_mismatch_refused(tmp_path):
    runner = ScriptedRunner()
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=_plan())
    ident = _identity()
    chunks = plan_chunks(1800, 900)
    campaign.run_campaign(identity=ident, checkpoint_dir=tmp_path / "lh",
                          chunks=chunks[:1])
    with pytest.raises(IdentityConflictError):
        campaign.load_and_verify(
            tmp_path / "lh",
            CampaignIdentity(run_id="run-x", target_hash="TAMPERED",
                             harness_hash="h", build_binary_sha256="b",
                             build_tree_sha256="build-tree",
                             corpus_hash="c", seed_corpus_hash="seed-corpus",
                             image_digest="sha256:" + "a" * 64))
    # a NEW run id pointing at the old checkpoint is refused (guide 3.B).
    with pytest.raises(IdentityConflictError):
        campaign.load_and_verify(
            tmp_path / "lh",
            CampaignIdentity(run_id="run-NEW", target_hash="t",
                             harness_hash="h", build_binary_sha256="b",
                             build_tree_sha256="build-tree",
                             corpus_hash="c", seed_corpus_hash="seed-corpus",
                             image_digest="sha256:" + "a" * 64))


# ---------------------------------------------------------------------------
# Scenario D: per-chunk EpisodeRecord sealing (discovery._seal_chunk_episode).
# ---------------------------------------------------------------------------

from vulnagent.automation.discovery import (  # noqa: E402
    BuildRecord,
    _seal_chunk_episode,
)


def test_d_sealed_record_carries_only_this_chunk_and_build_identity(tmp_path):
    workspace = tmp_path / "ws"
    (workspace / "rounds").mkdir(parents=True)
    (workspace / "crashes").mkdir(parents=True)
    (workspace / "rounds" / "chunk_2.log").write_text("chunk-2-log", encoding="utf-8")
    # a previous chunk's log still sits in the active dir: must NOT be copied.
    (workspace / "rounds" / "chunk_1.log").write_text("chunk-1-log", encoding="utf-8")
    (workspace / "crashes" / "crash-abc").write_bytes(b"abc")
    harness_dir = workspace / "harness-v0"
    harness_dir.mkdir()
    (harness_dir / "x_fuzzer.c").write_text("int main(){return 0;}", encoding="utf-8")
    brec = BuildRecord(version=0, build_id="build-1", binary_sha256="binsha",
                       build_command="sh /workspace/harness/build.sh",
                       build_log_sha256="logsha", harness_dir=str(harness_dir),
                       harness_sha256="hsha", source_snapshot_id="snap-1")
    result = ChunkResult(
        run_id="run-x", chunk_id="run-x/chunk-2", index=2, episode_id="ep-chunk2",
        log_path="/workspace/rounds/chunk_2.log", log_sha256="", exit_code=0,
        status=CHUNK_TARGET_CRASH, reason="heap-buffer-overflow | uavs3d.c:120",
        new_crash_names=("crash-abc",), new_crash_sha256=("ab" * 32,))
    crashes = (CrashRecord(input_name="crash-abc", round_index=2,
                          fault_kind="heap-buffer-overflow",
                          root_cause_key="heap-buffer-overflow | uavs3d.c:120",
                          input_sha256="ab" * 32, episode_id="ep-chunk2"),)

    rec = _seal_chunk_episode(workspace, result=result, attempt_id=5,
                              action_seq=3, version=0, brec=brec, crashes=crashes)

    assert rec.kind == "longhaul_chunk"
    assert rec.episode_id == "ep-chunk2"
    assert rec.attempt_id == 5 and rec.action_seq == 3
    assert rec.harness_version == 0 and rec.build_id == "build-1"
    assert rec.binary_sha256 == "binsha"
    assert rec.build_command == "sh /workspace/harness/build.sh"
    assert rec.source_snapshot_id == "snap-1"
    sealed_rounds = Path(rec.rounds_dir)
    assert sorted(p.name for p in sealed_rounds.iterdir()) == ["chunk_2.log"]
    assert (sealed_rounds / "chunk_2.log").read_text() == "chunk-2-log"
    sealed_crashes = Path(rec.crashes_dir)
    assert sorted(p.name for p in sealed_crashes.iterdir()) == ["crash-abc"]
    assert "x_fuzzer.c" in rec.harness_files_sha256


def test_d_missing_chunk_log_degrades_honestly_no_raise(tmp_path):
    workspace = tmp_path / "ws"
    (workspace / "rounds").mkdir(parents=True)
    (workspace / "crashes").mkdir(parents=True)
    result = ChunkResult(
        run_id="run-x", chunk_id="run-x/chunk-0", index=0, episode_id="ep-0",
        log_path="/workspace/rounds/chunk_0.log", log_sha256="", exit_code=0,
        status=CHUNK_NO_LOG, reason="empty_chunk_log")
    # brec=None and missing artifacts: sealing must degrade, not raise.
    rec = _seal_chunk_episode(workspace, result=result, attempt_id=1,
                              action_seq=1, version=0, brec=None, crashes=())
    assert rec.kind == "longhaul_chunk"
    assert rec.verdict == CHUNK_NO_LOG
    assert not (Path(rec.rounds_dir) / "chunk_0.log").exists()

