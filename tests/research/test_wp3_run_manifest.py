"""WP3: unified experiment ACI/backend — run manifest, budgets, dedup,
admission and the docker backend execution layer (command construction +
failure classification, no daemon required)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from vulnagent.harness.backends.wsl_docker import (
    DockerRunSpec,
    WslDockerBackend,
    classify_failure,
)
from vulnagent.harness.experiment import CourseExperiment
from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE
from vulnagent.harness.run_manifest import (
    AdmissionPolicy,
    AdmissionVerdict,
    RunBudgetTracker,
    RunManifest,
    dedupe_crashes,
    stack_signature,
)


# ---------------------------------------------------------------------------
# Run manifest: rebuildability
# ---------------------------------------------------------------------------


def _manifest(**overrides) -> RunManifest:
    data = {
        "task_id": "t1",
        "snapshot_ref": {"snapshot_id": "snap-x", "sha256": "abc123"},
        "image": DEFAULT_RESEARCH_IMAGE,
        "harness_ref": {"harness_path": "h.c", "sha256": "def456"},
        "inputs": {"seed.bin": "111111"},
        "argv": ["/opt/vatools/kernel_supervisor.py"],
        "limits": {"network": "none", "memory_limit": "4g", "cpus": 2.0, "pids_limit": 512},
        "mounts": [str(Path("/workspace").as_posix())],
        "run_budget": {"kernel_actions": 50},
        "provider": "test",
    }
    data.update(overrides)
    return RunManifest(**data)


def test_manifest_fingerprint_deterministic() -> None:
    a = _manifest()
    b = _manifest()
    assert a.fingerprint == b.fingerprint
    assert len(a.fingerprint) == 16


def test_manifest_fingerprint_sensitive_to_snapshot() -> None:
    a = _manifest()
    b = _manifest(snapshot_ref={"snapshot_id": "snap-y", "sha256": "abc123"})
    assert a.fingerprint != b.fingerprint


def test_manifest_verify_rebuild_identical() -> None:
    a = _manifest()
    b = _manifest()
    assert a.verify_rebuild(b) == []


def test_manifest_verify_rebuild_detects_mount_change() -> None:
    a = _manifest()
    b = _manifest(mounts=[str(Path("/workspace").as_posix()), "/gt"])
    problems = a.verify_rebuild(b)
    assert "mounts" in problems


def test_manifest_roundtrip_via_dict() -> None:
    a = _manifest()
    b = RunManifest.model_validate(json.loads(a.model_dump_json()))
    assert a.fingerprint == b.fingerprint


# ---------------------------------------------------------------------------
# Budget tracking
# ---------------------------------------------------------------------------


def test_budget_tracker_counts_run_and_merges_cumulative() -> None:
    tracker = RunBudgetTracker(task_id="t1", run_id="r1", ceilings={"kernel_actions": 3})
    tracker.record_action(kind="kernel_actions", amount=2, source="aci_counter")
    usage = tracker.run_usage()
    assert usage["kernel_actions"] == 2
    assert tracker._sources["kernel_actions"] == "aci_counter"
    assert not tracker.exhausted()
    tracker.record_action(kind="kernel_actions", amount=1)
    assert tracker.exhausted()

    cumulative: dict[str, float] = {"kernel_actions": 0.0}
    tracker2 = RunBudgetTracker(task_id="t1", run_id="r2", ceilings={"kernel_actions": 3})
    tracker2.record_action(kind="kernel_actions", amount=1, source="aci_counter")
    tracker.merge_into_cumulative(cumulative)
    tracker2.merge_into_cumulative(cumulative)
    assert cumulative["kernel_actions"] == 4


def test_budget_report_includes_sources() -> None:
    tracker = RunBudgetTracker(task_id="t1", run_id="r1")
    tracker.record_action(kind="kernel_actions", amount=1, source="aci_counter")
    report = tracker.snapshot_for_report()
    assert report["sources"]["kernel_actions"] == "aci_counter"
    assert "wallclock_s" in report["run_usage"]


# ---------------------------------------------------------------------------
# Stack signature dedup
# ---------------------------------------------------------------------------


_ASAN_STDERR = """==ERROR: AddressSanitizer: heap-use-after-free on address 0x602000000010
    #0 0x4a2b1c in buffer_read /src/uaf.c:28
    #1 0x4a2b8e in process /src/uaf.c:36
    #2 0x4a2bd0 in main /src/uaf.c:42
SUMMARY: AddressSanitizer: heap-use-after-free
"""

_ASAN_STDERR_ASLR = """==ERROR: AddressSanitizer: heap-use-after-free on address 0x603000000010
    #0 0x5f1a01 in buffer_read /src/uaf.c:28
    #1 0x5f1a7f in process /src/uaf.c:36
    #2 0x5f1ab0 in main /src/uaf.c:42
SUMMARY: AddressSanitizer: heap-use-after-free
"""


def test_stack_signature_parses_asan_frames() -> None:
    sig = stack_signature(_ASAN_STDERR)
    assert sig is not None
    assert len(sig) == 12


def test_stack_signature_ignores_aslr_addresses() -> None:
    assert stack_signature(_ASAN_STDERR) == stack_signature(_ASAN_STDERR_ASLR)


def test_stack_signature_none_when_unparseable() -> None:
    assert stack_signature("") is None
    assert stack_signature("hello world") is None


def test_stack_signature_falls_back_to_summary() -> None:
    sig = stack_signature("blah blah SUMMARY: AddressSanitizer: heap-buffer-overflow")
    assert sig is not None


def test_dedupe_crashes_groups_by_root_cause() -> None:
    groups = dedupe_crashes(
        [
            {"stderr": _ASAN_STDERR},
            {"stderr": _ASAN_STDERR_ASLR},
            {"stderr": "unrelated"},
        ]
    )
    same_sig = stack_signature(_ASAN_STDERR)
    assert same_sig in groups
    assert len(groups[same_sig]) == 2
    assert "unparseable" in groups


# ---------------------------------------------------------------------------
# Fail-closed admission
# ---------------------------------------------------------------------------


def _good_limits() -> dict:
    return {"network": "none", "memory_limit": "4g", "cpus": 2.0, "pids_limit": 512, "read_only": True}


def test_admission_passes_isolated_run() -> None:
    policy = AdmissionPolicy(require_read_only=True)
    verdict = policy.check(
        limits=_good_limits(),
        mounts=["/workspace"],
        ground_truth_paths=["/srv/gt", "/srv/answers"],
    )
    assert verdict.allowed, verdict.reasons


def test_admission_denies_when_gt_mounted() -> None:
    policy = AdmissionPolicy()
    verdict = policy.check(
        limits=_good_limits(),
        mounts=["/workspace", "/srv/gt"],
        ground_truth_paths=["/srv/gt"],
    )
    assert not verdict.allowed
    assert any("ground truth" in reason for reason in verdict.reasons)


def test_admission_denies_when_gt_inside_mounted_dir() -> None:
    policy = AdmissionPolicy()
    verdict = policy.check(
        limits=_good_limits(),
        mounts=["/workspace"],
        ground_truth_paths=["/workspace/answers"],
    )
    assert not verdict.allowed


def test_admission_fail_closed_on_missing_limit() -> None:
    policy = AdmissionPolicy()
    verdict = policy.check(
        limits={"network": "none"},
        mounts=["/workspace"],
        ground_truth_paths=[],
    )
    assert not verdict.allowed
    assert any("missing required limit" in reason for reason in verdict.reasons)


def test_admission_denies_non_none_network() -> None:
    policy = AdmissionPolicy()
    limits = dict(_good_limits(), network="bridge")
    verdict = policy.check(limits=limits, mounts=["/workspace"], ground_truth_paths=[])
    assert not verdict.allowed


# ---------------------------------------------------------------------------
# Docker backend: command layer + failure classification (no daemon)
# ---------------------------------------------------------------------------


def test_build_run_argv_isolated_and_read_only() -> None:
    spec = DockerRunSpec(
        image=DEFAULT_RESEARCH_IMAGE,
        task_id="t1",
        container_name="va-t1",
        workspace_mount="/workspace",
    )
    backend = WslDockerBackend()
    argv = backend.build_run_argv(spec)
    joined = " ".join(argv)
    assert "--network none" in joined
    assert "--read-only" in joined
    assert "--cap-drop ALL" in joined
    assert "no-new-privileges" in joined
    assert "--pids-limit 512" in joined
    assert "--ulimit core=0" in joined
    assert spec.image in argv


def test_start_refuses_existing_container() -> None:
    """start() must not run docker run when the container already exists
    (fail-closed).  Without a daemon, inspect fails -> start still fails,
    but never silently succeeds."""
    backend = WslDockerBackend(docker_bin="docker-that-does-not-exist")

    async def go():
        with pytest.raises(Exception):
            await backend.start("t1", "/tmp")
        return True

    assert asyncio.run(go())


def test_start_dry_run_returns_handle_without_daemon() -> None:
    """M0 command-layer contract preserved: dry_run only constructs argv."""
    backend = WslDockerBackend(docker_bin="docker-that-does-not-exist")

    async def go():
        return await backend.start("t9", r"D:\tmp\ws", image=DEFAULT_RESEARCH_IMAGE, dry_run=True)

    handle = asyncio.run(go())
    assert handle == "va-t9"
    assert backend.last_argv is not None
    assert "va-t9" in backend.last_argv


def test_exec_shell_vets_denylisted_command() -> None:
    backend = WslDockerBackend()
    backend._container_name = "va-t1"

    async def go():
        obs = await backend.exec_shell("mount /dev/sda /mnt", timeout=5, cwd="/workspace")
        return obs

    obs = asyncio.run(go())
    assert obs.status == "error"
    assert obs.killed_by_policy
    assert obs.metadata["failure_class"] == "policy_kill"


def test_exec_before_start_returns_harness_error() -> None:
    backend = WslDockerBackend()

    async def go():
        obs = await backend.exec_python("print(1)", timeout=5)
        return obs

    obs = asyncio.run(go())
    assert obs.status == "error"
    assert obs.metadata["failure_class"] == "harness"


def test_classify_failure_buckets() -> None:
    assert classify_failure("cc1: error: some.c: bad", "error") == "build"
    assert classify_failure("cannot connect to the Docker daemon", "error") == "container"
    assert classify_failure("==ERROR: AddressSanitizer: heap-buffer-overflow", "error") == "target"
    assert classify_failure("Traceback (most recent call last):", "error") == "harness"
    assert classify_failure("weird crash", "error") == "target_unknown"
    assert classify_failure("", "timeout") == "timeout"
    assert classify_failure("", "ok") == "ok"


def test_run_manifest_provider_defaults() -> None:
    m = _manifest()
    assert m.provider == "test"
    assert m.manifest_id.startswith("run-")
    assert m.created_at  # non-empty ISO timestamp


# ---------------------------------------------------------------------------
# Course-experiment workspace with GT isolation
# ---------------------------------------------------------------------------


def test_course_experiment_layout_and_gt_isolation(tmp_path) -> None:
    gt = tmp_path / "gt"
    gt.mkdir()
    exp = CourseExperiment(
        tmp_path / "exp",
        ground_truth_paths=[str(gt)],
    )
    workspace = exp.prepare()
    assert (workspace / "snapshot").is_dir()
    assert (workspace / "outputs").is_dir()
    assert (workspace / "harness").is_dir()
    verdict = exp.admission_verdict()
    assert verdict.allowed, verdict.reasons


def test_course_experiment_rejects_gt_inside_workspace(tmp_path) -> None:
    exp_root = tmp_path / "exp"
    exp_root.mkdir()
    gt_inside = exp_root / "answers"
    gt_inside.mkdir()
    from vulnagent.harness.experiment import (
        CourseExperiment,
        CourseExperimentError,
        assert_gt_isolated,
    )
    with pytest.raises(CourseExperimentError):
        assert_gt_isolated(exp_root, [str(gt_inside)])
    with pytest.raises(CourseExperimentError):
        CourseExperiment(exp_root, ground_truth_paths=[str(gt_inside)]).prepare()


def test_course_experiment_rejects_workspace_inside_gt(tmp_path) -> None:
    gt = tmp_path / "gt"
    gt.mkdir()
    exp_root = gt / "exp"  # workspace under GT tree
    from vulnagent.harness.experiment import CourseExperimentError, assert_gt_isolated
    with pytest.raises(CourseExperimentError):
        assert_gt_isolated(exp_root, [str(gt)])


def test_course_experiment_prepare_fails_on_existing_root(tmp_path) -> None:
    from vulnagent.harness.experiment import CourseExperiment, CourseExperimentError
    root = tmp_path / "exp"
    root.mkdir()
    exp = CourseExperiment(root)
    with pytest.raises(CourseExperimentError):
        exp.prepare(wipe_existing=False)
    # explicit wipe is allowed
    prepared = CourseExperiment(root).prepare(wipe_existing=True)
    assert prepared == root


# ---------------------------------------------------------------------------
# R9: run identity extension (content manifest ref, target/model identity)
# ---------------------------------------------------------------------------


def test_run_identity_r9_fields_default_empty_and_written(tmp_path) -> None:
    from vulnagent.research.run_identity import (
        build_research_run_record,
        write_run_identity_json,
    )

    rec = build_research_run_record(
        run_id="r9", target_hash="t", harness_hash="h",
        build_config="c", sanitizer="s", seed_corpus_hash="",
    )
    # backward-compatible defaults
    assert rec.code_manifest_path == ""
    assert rec.target_commit_known is True
    assert rec.model_digest == ""
    assert rec.model_params == {}
    assert rec.harness_generation_requested is False
    assert rec.harness_model_call_count == 0
    assert rec.llm_seed_generation_enabled is True
    assert rec.llm_seed_generation_call_count == 0

    path = write_run_identity_json(tmp_path / "id.json", rec)
    data = json.loads(path.read_text(encoding="utf-8"))
    # new fields are present in the persisted record (empty values included)
    assert data["code_manifest_tree_hash"] == ""
    assert data["target_archive_path"] == ""
    assert data["model_template"] == ""
    assert data["harness_generation_requested"] is False
    assert data["harness_model_call_count"] == 0
    assert data["llm_seed_generation_enabled"] is True
    assert data["llm_seed_generation_call_count"] == 0
