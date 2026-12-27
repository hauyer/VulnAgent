"""Offline tests for the ARVO clean suite + behavior receipt chain.

No docker is started: the suite measurement and the per-sample runner are
injected.  The test that matters most is the round trip: a suite frozen *before*
the patch, observations produced from real per-sample exit codes, and the
read-only loader accepting (or rejecting) the receipt by its declared oracle.
"""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

import pytest

from vulnagent.verification.arvo_behavior_baseline import (
    ArvoSuite,
    PRODUCER_ID,
    SuiteSample,
    freeze_suite,
    measure_suite_on_image,
    publish_observations,
    reader_for,
    select_clean_suite,
)
from vulnagent.verification.behavior_producer import BehaviorRunResult


def _suite(tmp_path: Path, samples: tuple[tuple[str, bytes], ...]) -> ArvoSuite:
    root = tmp_path / "suite"
    root.mkdir()
    entries = []
    for name, payload in samples:
        path = root / name
        path.write_bytes(payload)
        entries.append(SuiteSample(
            name=name, path=path.resolve(),
            sha256=hashlib.sha256(payload).hexdigest()))
    return ArvoSuite(
        root=root.resolve(), samples=tuple(entries), ft_baseline=508,
        cov_baseline=401, init_line="#4 INITED cov: 401 ft: 508",
        measurement_log=str(root / "baseline_init.log"), image="img",
        fuzzer="fuzz")


def _publish(tmp_path: Path, suite: ArvoSuite, *, runner_codes: list[int]):
    task_id, candidate_id = "arvo_40617", "arvo_40617"
    commitment = freeze_suite(
        root=tmp_path / "receipts", task_id=task_id,
        candidate_id=candidate_id, suite=suite)
    calls = {"n": 0}

    def runner(_path: Path, _timeout: float) -> BehaviorRunResult:
        code = runner_codes[calls["n"]]
        calls["n"] += 1
        return BehaviorRunResult(
            executed=True, timed_out=False, return_code=code,
            stdout=b"ran legal sample\n")

    publish_observations(
        root=tmp_path / "receipts", commitment=commitment, suite=suite,
        patch_sha256="a" * 64, baseline_build_sha256="b" * 64,
        patched_build_sha256="c" * 64,
        build_config_sha256="d" * 64, build_run_id="build-run-1",
        observation_run_id="obs-run-1", runner=runner)
    return commitment, reader_for(tmp_path / "receipts")


def test_selection_rejects_crashing_samples_and_requires_positive_ft(
        tmp_path: Path, monkeypatch: object) -> None:
    assets = tmp_path / "assets"
    assets.mkdir()
    (assets / "good.jpg").write_bytes(b"good")
    (assets / "crash.jpg").write_bytes(b"crash")

    def fake_docker(argv, *, timeout):
        script = argv[-1]
        if "SAMPLE_RC=" in script:
            name = "crash.jpg" if "crash.jpg" in script else "good.jpg"
            if name == "crash.jpg":
                return subprocess.CompletedProcess(
                    argv, 1, "ERROR: AddressSanitizer: heap-buffer-overflow\n"
                             "SAMPLE_RC=134\n", "")
            return subprocess.CompletedProcess(argv, 0, "Executed\nSAMPLE_RC=0\n", "")
        return subprocess.CompletedProcess(argv, 0, "INITED cov: 401 ft: 508\n", "")

    monkeypatch.setattr("vulnagent.verification.arvo_behavior_baseline._docker", fake_docker)
    suite = select_clean_suite(
        image="img", fuzzer="fuzz", candidates=[assets / "crash.jpg",
                                                assets / "good.jpg"],
        suite_dir=tmp_path / "suite", max_samples=5, min_samples=1)
    assert suite is not None
    assert [s.name for s in suite.samples] == ["good.jpg"]
    assert suite.ft_baseline == 508
    selection = (tmp_path / "selection.json").read_text(encoding="utf-8")
    assert "crash.jpg" in selection

    def no_features(argv, *, timeout):
        return subprocess.CompletedProcess(argv, 0, "running\n", "")

    monkeypatch.setattr("vulnagent.verification.arvo_behavior_baseline._docker", no_features)
    failed = select_clean_suite(
        image="img", fuzzer="fuzz", candidates=[assets / "good.jpg"],
        suite_dir=tmp_path / "suite2", max_samples=5, min_samples=1)
    assert failed is None


class _Ok:
    rc = 0
    output = "ok"
    ok = True


class _FakeWarm:
    def __init__(self, work_dir: Path, *, apply_ok: bool = True) -> None:
        self.work_dir = work_dir
        self.calls: list[str] = []
        self.apply_ok = apply_ok

    def snapshot_src(self) -> Path:
        self.calls.append("snapshot")
        self.work_dir.mkdir(parents=True, exist_ok=True)
        path = self.work_dir / "src_snapshot.tar"
        path.write_bytes(b"snapshot")
        return path

    def reset_src(self):
        self.calls.append("reset")
        return _Ok()

    def apply_patch(self, _text: str):
        self.calls.append("apply")
        return _Ok() if self.apply_ok else type(
            "Bad", (), {"rc": 1, "output": "hunk failed", "ok": False})()

    def incremental_compile(self, *, timeout: float = 0):
        self.calls.append("compile")
        return _Ok()

    def binary_sha256(self) -> str:
        return "f" * 64


def test_apply_and_build_resets_then_applies_the_diff(tmp_path: Path) -> None:
    from vulnagent.verification.arvo_behavior_baseline import apply_and_build

    warm = _FakeWarm(tmp_path)
    build = apply_and_build(warm, "--- a/x\n+++ b/x\n")
    assert build["status"] == "ok"
    assert build["patched_build_sha256"] == "f" * 64
    assert warm.calls == ["snapshot", "reset", "apply", "compile"]
    # A second round reuses the snapshot instead of re-tarring the tree.
    apply_and_build(warm, "--- a/x\n+++ b/x\n")
    assert warm.calls.count("snapshot") == 1

    bad = _FakeWarm(tmp_path / "bad", apply_ok=False)
    result = apply_and_build(bad, "diff")
    assert result["status"] == "apply_failed"
    assert "compile" not in bad.calls


def test_receipt_round_trip_is_accepted_by_declared_oracle(tmp_path: Path) -> None:
    suite = _suite(tmp_path, (("a.jpg", b"aaa"), ("b.jpg", b"bbbb")))
    commitment, reader = _publish(tmp_path, suite, runner_codes=[0, 0])
    receipt = reader.load_verified("arvo_40617", "c" * 64, task_id="arvo_40617")
    assert receipt.patched_build_sha256 == "c" * 64
    assert receipt.suite_sha256 == commitment.suite_sha256
    projection = reader.probe_summary("arvo_40617", "c" * 64, task_id="arvo_40617")
    assert projection["accepted"] is True


def test_receipt_is_rejected_when_a_legal_sample_fails(tmp_path: Path) -> None:
    suite = _suite(tmp_path, (("a.jpg", b"aaa"), ("b.jpg", b"bbbb")))
    _commitment, reader = _publish(tmp_path, suite, runner_codes=[0, 128])
    projection = reader.probe_summary("arvo_40617", "c" * 64, task_id="arvo_40617")
    assert projection["accepted"] is False
    assert projection["status"] == "unverified"


def test_receipt_build_identity_must_match_the_requested_build(tmp_path: Path) -> None:
    suite = _suite(tmp_path, (("a.jpg", b"aaa"),))
    _commitment, reader = _publish(tmp_path, suite, runner_codes=[0])
    projection = reader.probe_summary("arvo_40617", "e" * 64, task_id="arvo_40617")
    assert projection["accepted"] is False


def test_measure_suite_surfaces_missing_inited(tmp_path: Path,
                                               monkeypatch: object) -> None:
    def crashy(argv, *, timeout):
        return subprocess.CompletedProcess(argv, 1, "ERROR: AddressSanitizer\n", "")

    monkeypatch.setattr("vulnagent.verification.arvo_behavior_baseline._docker", crashy)
    measured = measure_suite_on_image(
        image="img", fuzzer="fuzz", suite_dir=tmp_path)
    assert measured["ft"] == 0
    assert measured["init_line"] == ""


