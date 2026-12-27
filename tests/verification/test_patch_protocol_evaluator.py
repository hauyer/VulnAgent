"""Offline tests for the three-protocol patch evaluator.

No Docker, no network and no remote LLM is used: protocol logic is pure and the
orchestration wiring test injects fakes at the external boundaries while still
using the real commit-registration path.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.verification import patch_protocol_evaluator as evaluator
from vulnagent.verification.arvo_behavior_baseline import (
    ArvoSuite,
    SuiteSample,
    sha256_file,
)
from vulnagent.verification.patch_protocol_evaluator import (
    PATCH_PROTOCOL_EVAL_SCHEMA,
    PROTOCOL_GAP_BUCKETS,
    PROTOCOL_NAMES,
    TargetSpec,
    classify_protocol_gap,
    evaluate_patch,
    evaluate_protocols,
    patch_sha256_of,
    record_path_for,
    run_manifest,
    summarize_protocol_gap,
)
from vulnagent.verification.patch_stress_tester import StressResult


def clean_record() -> dict:
    return {
        "schema": PATCH_PROTOCOL_EVAL_SCHEMA,
        "status": "completed",
        "target_id": "arvo:1972",
        "patch_sha256": "a" * 64,
        "certificate": {
            "schema": "patch-certificate/1",
            "candidate_id": "arvo:1972",
            "simulated": False,
            "verified": True,
            "fix_validated": True,
            "applied": True,
            "compile_rc_ok": True,
            "baseline_confirmed": True,
            "poc_exit_code_before": 1,
            "poc_exit_code_after": 0,
            "regression_exit_code": 0,
            "new_crashes_on_fixed": False,
            "patch_sha256": "a" * 64,
            "poc_sha256": "c" * 64,
            "vuln_build_sha256": "d" * 64,
            "patched_build_sha256": "b" * 64,
            "build_identity_changed": True,
            "replay_clean": True,
            "ft_baseline": 100,
            "ft_fixed": 95,
            "coverage_gate_mode": "libfuzzer_coverage_suite",
            "driver_mode": "libfuzzer",
            "leak_check_status": "clean",
            "semantic_audit": {"passed": True, "flags": []},
            "regression_gates": {
                "pov_no_longer_triggers": True,
                "no_new_crash": True,
                "coverage_not_collapsed": True,
            },
            "behavior_regression": {
                "schema": "behavior-receipt/2",
                "candidate_id": "arvo:1972",
                "patched_build_sha256": "b" * 64,
                "run_id": "obs-run-1",
                "functional_validation": True,
                "all_required_passed": True,
                "any_required_failed": False,
                "any_required_unknown": False,
                "driver_mode": "libfuzzer",
                "required_indices": [0],
                "results": [{
                    "index": 0,
                    "required": True,
                    "status": "pass",
                    "executed": True,
                    "timed_out": False,
                    "return_code": 0,
                    "sha256_matched": True,
                }],
                "acceptance": {
                    "status": "verified",
                    "accepted": True,
                    "functional_validation": True,
                    "patched_build_sha256": "b" * 64,
                    "required_total": 1,
                    "required_passed": 1,
                    "required_failed": 0,
                    "required_unknown": 0,
                    "errors": [],
                },
            },
        },
        "semantic_audit": {"passed": True, "flags": []},
        "behavior_regression": {
            "schema": "behavior-receipt/2",
            "candidate_id": "arvo:1972",
            "patched_build_sha256": "b" * 64,
            "run_id": "obs-run-1",
            "functional_validation": True,
            "all_required_passed": True,
            "any_required_failed": False,
            "any_required_unknown": False,
            "driver_mode": "libfuzzer",
            "required_indices": [0],
            "results": [{
                "index": 0,
                "required": True,
                "status": "pass",
                "executed": True,
                "timed_out": False,
                "return_code": 0,
                "sha256_matched": True,
            }],
            "acceptance": {
                "status": "verified",
                "accepted": True,
                "functional_validation": True,
                "patched_build_sha256": "b" * 64,
                "required_total": 1,
                "required_passed": 1,
                "required_failed": 0,
                "required_unknown": 0,
                "errors": [],
            },
        },
        "receipt_build_match": True,
        "poc_after_clean": True,
        "leak_check_status": "clean",
        "stress": {
            "schema": "patch-stress/3",
            "status": "clean",
            "variants_total": 8,
            "variants_crashed": 0,
            "bypassed_variants": [],
            "layer_b": {"crashed": False},
            "differential": {},
        },
    }


def mutate_bucket(record: dict, bucket: str) -> dict:
    rec = copy.deepcopy(record)
    if bucket == "semantic_pseudo_fix":
        rec["semantic_audit"]["passed"] = False
        rec["certificate"]["semantic_audit"]["passed"] = False
    elif bucket == "coverage_collapsed":
        rec["certificate"]["ft_fixed"] = 50
    elif bucket == "behavior_failed":
        rec["behavior_regression"]["functional_validation"] = False
        rec["certificate"]["behavior_regression"]["functional_validation"] = False
    elif bucket == "build_mismatch":
        rec["receipt_build_match"] = False
    elif bucket == "leak_detected":
        rec["certificate"]["leak_check_status"] = "leak_detected"
        rec["leak_check_status"] = "leak_detected"
    elif bucket == "variant_bypass":
        rec["stress"] = {
            "schema": "patch-stress/3",
            "status": "bandaid_patch_bypassed",
            "variants_total": 8,
            "variants_crashed": 1,
            "bypassed_variants": [{"name": "mv-1", "crashed": True}],
            "layer_b": {"crashed": False},
            "differential": {},
        }
    elif bucket == "layer_b_regression":
        rec["stress"] = {
            "schema": "patch-stress/3",
            "status": "introduced_regression",
            "variants_total": 8,
            "variants_crashed": 0,
            "bypassed_variants": [],
            "layer_b": {"crashed": True},
            "differential": {"attribution": "introduced_regression"},
        }
    elif bucket == "stateful_unverified":
        rec["stress"] = {
            "schema": "patch-stress/3",
            "status": "stateful_unverified_regression",
            "variants_total": 8,
            "variants_crashed": 0,
            "bypassed_variants": [],
            "layer_b": {"crashed": True},
            "differential": {
                "attribution": "stateful_unverified_regression"},
        }
    elif bucket == "other_gate_failed":
        rec["stress"] = {
            "schema": "patch-stress/3",
            "status": "unavailable",
            "variants_total": 0,
            "variants_crashed": 0,
            "bypassed_variants": [],
            "layer_b": {},
            "differential": {},
        }
    else:  # pragma: no cover - guards the test table
        raise AssertionError(f"unknown bucket {bucket}")
    return rec


def test_protocols_are_clean_and_strictly_nested() -> None:
    base = clean_record()
    clean = evaluate_protocols(base)
    assert clean == {name: True for name in PROTOCOL_NAMES}

    no_stress = copy.deepcopy(base)
    no_stress["stress"]["status"] = "unavailable"
    verdicts = evaluate_protocols(no_stress)
    assert verdicts["P1_poc_only"] is True
    assert verdicts["P2_poc_plus_functional"] is True
    assert verdicts["P3_full_trusted_gate"] is False

    no_behavior = copy.deepcopy(base)
    no_behavior["behavior_regression"]["functional_validation"] = False
    verdicts = evaluate_protocols(no_behavior)
    assert verdicts["P1_poc_only"] is True
    assert verdicts["P2_poc_plus_functional"] is False
    assert verdicts["P3_full_trusted_gate"] is False

    no_apply = copy.deepcopy(base)
    no_apply["certificate"]["applied"] = False
    verdicts = evaluate_protocols(no_apply)
    assert verdicts == {name: False for name in PROTOCOL_NAMES}

    for rec in (base, no_stress, no_behavior, no_apply):
        v = evaluate_protocols(rec)
        assert not v["P3_full_trusted_gate"] or v["P2_poc_plus_functional"]
        assert not v["P2_poc_plus_functional"] or v["P1_poc_only"]


@pytest.mark.parametrize("bucket", PROTOCOL_GAP_BUCKETS)
def test_classify_protocol_gap_covers_all_nine_buckets(bucket: str) -> None:
    record = mutate_bucket(clean_record(), bucket)
    verdicts = evaluate_protocols(record)
    assert verdicts["P1_poc_only"] is True
    assert verdicts["P3_full_trusted_gate"] is False
    assert classify_protocol_gap(record) == bucket
    gap = summarize_protocol_gap(record)
    assert gap["bucket"] == bucket
    assert gap["is_false_accept_at_p1"] is True
    assert gap["priority"] >= 1


def test_classify_protocol_gap_priority_is_deterministic() -> None:
    rec = clean_record()
    rec["semantic_audit"]["passed"] = False
    rec["certificate"]["ft_fixed"] = 20
    rec["behavior_regression"]["functional_validation"] = False
    rec["certificate"]["leak_check_status"] = "leak_detected"
    assert classify_protocol_gap(rec) == "semantic_pseudo_fix"

    rec = clean_record()
    rec["certificate"]["ft_fixed"] = 20
    rec["behavior_regression"]["functional_validation"] = False
    assert classify_protocol_gap(rec) == "coverage_collapsed"

    rec = clean_record()
    rec["certificate"]["leak_check_status"] = "leak_detected"
    rec["leak_check_status"] = "leak_detected"
    rec["stress"] = mutate_bucket(clean_record(), "variant_bypass")["stress"]
    assert classify_protocol_gap(rec) == "leak_detected"

    clean = clean_record()
    assert classify_protocol_gap(clean) is None
    no_p1 = copy.deepcopy(clean)
    no_p1["certificate"]["applied"] = False
    assert classify_protocol_gap(no_p1) is None


def test_per_file_afl_and_preexisting_note_are_supported() -> None:
    rec = clean_record()
    rec["certificate"]["driver_mode"] = "per_file_afl"
    rec["certificate"]["coverage_gate_mode"] = "per_file_behavior_suite"
    rec["certificate"]["ft_baseline"] = None
    rec["certificate"]["ft_fixed"] = None
    rec["behavior_regression"]["driver_mode"] = "per_file_afl"
    verdicts = evaluate_protocols(rec)
    assert verdicts == {name: True for name in PROTOCOL_NAMES}
    assert classify_protocol_gap(rec) is None

    note = clean_record()
    note["stress"]["status"] = "clean_with_preexisting_note"
    note["stress"]["differential"] = {
        "attribution": "preexisting_unrelated_bug"}
    verdicts = evaluate_protocols(note)
    assert verdicts["P3_full_trusted_gate"] is True
    assert classify_protocol_gap(note) is None


def test_stateful_unverified_is_strictly_rejected() -> None:
    rec = mutate_bucket(clean_record(), "stateful_unverified")
    verdicts = evaluate_protocols(rec)
    assert verdicts["P1_poc_only"] is True
    assert verdicts["P2_poc_plus_functional"] is True
    assert verdicts["P3_full_trusted_gate"] is False
    assert classify_protocol_gap(rec) == "stateful_unverified"

    # A misleading preexisting-note status without strict differential support
    # must not release the stress gate.
    disguised = clean_record()
    disguised["stress"] = {
        "schema": "patch-stress/3",
        "status": "clean_with_preexisting_note",
        "variants_total": 8,
        "variants_crashed": 0,
        "bypassed_variants": [],
        "layer_b": {"crashed": True},
        "differential": {
            "attribution": "stateful_unverified_regression"},
    }
    verdicts = evaluate_protocols(disguised)
    assert verdicts["P3_full_trusted_gate"] is False
    assert classify_protocol_gap(disguised) == "stateful_unverified"


def test_missing_evidence_and_sanitizer_fail_closed() -> None:
    rec = clean_record()
    rec.pop("poc_after_clean")
    rec["certificate"]["replay_clean"] = True
    assert evaluate_protocols(rec)["P1_poc_only"] is True

    rec["poc_after"] = "ERROR: AddressSanitizer: heap-buffer-overflow"
    assert evaluate_protocols(rec)["P1_poc_only"] is False

    rec = clean_record()
    rec["poc_after_clean"] = False
    assert evaluate_protocols(rec)["P1_poc_only"] is False

    rec = clean_record()
    rec["certificate"].pop("applied")
    assert evaluate_protocols(rec)["P1_poc_only"] is False

    rec = clean_record()
    rec["stress"] = {"status": "clean_with_preexisting_note"}
    # Status-only preexisting-note without differential attribution MUST fail
    # closed; only an explicitly attributed preexisting bug may pass P3.
    assert evaluate_protocols(rec)["P3_full_trusted_gate"] is False
    rec["stress"]["differential"] = {"attribution": "preexisting_unrelated_bug"}
    assert evaluate_protocols(rec)["P3_full_trusted_gate"] is True


def _manifest_fixture(tmp_path: Path) -> tuple[Path, Path]:
    src = tmp_path / "src"
    src.mkdir()
    assets = tmp_path / "assets"
    assets.mkdir()
    (assets / "seed.bin").write_bytes(b"seed")
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"poc")
    manifest = tmp_path / "manifest.json"
    items = []
    for index, target in enumerate(("target-a", "target-b")):
        items.append({
            "target_id": target,
            "image": "local/arvo:test",
            "project": "proj",
            "fuzzer": "fuzz_target",
            "source_root": str(src),
            "poc_path": str(poc),
            "baseline_assets_dir": str(assets),
            "patch_diff": f"--- a/a.c\n+++ b/a.c\n@@ -1 +1 @@\n-x{index}\n+y{index}\n",
        })
    manifest.write_text(json.dumps({"items": items}), encoding="utf-8")
    return manifest, tmp_path / "out"


def test_resume_is_idempotent_by_target_and_patch_sha(tmp_path: Path) -> None:
    manifest, out_dir = _manifest_fixture(tmp_path)
    calls: list[tuple[str, str]] = []

    def fake_evaluator(spec: TargetSpec, patch_text: str, **kwargs):
        sha = patch_sha256_of(patch_text)
        calls.append((spec.target_id, sha))
        return {
            "schema": PATCH_PROTOCOL_EVAL_SCHEMA,
            "status": "completed",
            "target_id": spec.target_id,
            "patch_sha256": sha,
            "protocols": {
                "P1_poc_only": True,
                "P2_poc_plus_functional": True,
                "P3_full_trusted_gate": False,
            },
            "protocol_gap": {
                "is_false_accept_at_p1": True,
                "bucket": "leak_detected",
                "priority": 5,
            },
        }

    first = run_manifest(
        manifest, out_dir, resume=False, evaluator=fake_evaluator)
    assert first["total_items"] == 2
    assert first["completed"] == 2
    assert len(calls) == 2

    second = run_manifest(
        manifest, out_dir, resume=True, evaluator=fake_evaluator)
    assert second["total_items"] == 2
    assert second["skipped"] == 2
    assert len(calls) == 2
    for target, sha in calls:
        assert record_path_for(out_dir, target, sha).is_file()

    third = run_manifest(
        manifest, out_dir, resume=False, evaluator=fake_evaluator)
    assert third["skipped"] == 0
    assert len(calls) == 4


def test_single_item_error_does_not_abort_batch(tmp_path: Path) -> None:
    manifest, out_dir = _manifest_fixture(tmp_path)
    calls: list[str] = []

    def flaky_evaluator(spec: TargetSpec, patch_text: str, **kwargs):
        calls.append(spec.target_id)
        if spec.target_id == "target-a":
            raise RuntimeError("injected single-target failure")
        sha = patch_sha256_of(patch_text)
        return {
            "schema": PATCH_PROTOCOL_EVAL_SCHEMA,
            "status": "completed",
            "target_id": spec.target_id,
            "patch_sha256": sha,
            "protocols": {name: False for name in PROTOCOL_NAMES},
            "protocol_gap": {
                "is_false_accept_at_p1": False,
                "bucket": None,
                "priority": None,
            },
        }

    summary = run_manifest(
        manifest, out_dir, resume=False, evaluator=flaky_evaluator)
    assert calls == ["target-a", "target-b"]
    assert summary["total_items"] == 2
    assert summary["failed"] == 1
    assert summary["completed"] == 1
    error_entry = next(
        entry for entry in summary["entries"]
        if entry["target_id"] == "target-a")
    assert error_entry["status"] == "error"
    assert Path(error_entry["record_path"]).is_file()
    error_record = json.loads(
        Path(error_entry["record_path"]).read_text(encoding="utf-8"))
    assert error_record["status"] == "error"
    assert "injected single-target failure" in error_record["error"]

    # Resume retries error records and skips the completed one.
    calls.clear()
    resumed = run_manifest(
        manifest, out_dir, resume=True, evaluator=flaky_evaluator)
    assert calls == ["target-a"]
    assert resumed["skipped"] == 1
    assert resumed["failed"] == 1


def test_evaluate_patch_reuses_production_boundaries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = tmp_path / "src"
    src.mkdir()
    assets = tmp_path / "assets"
    assets.mkdir()
    sample_bytes = b"clean-seed"
    (assets / "seed.bin").write_bytes(sample_bytes)
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"crash-input")
    suite_dir = tmp_path / "suite"
    suite_dir.mkdir()
    sample_path = suite_dir / "seed.bin"
    sample_path.write_bytes(sample_bytes)
    suite = ArvoSuite(
        root=suite_dir.resolve(),
        samples=(SuiteSample(
            name="seed.bin", path=sample_path.resolve(),
            sha256=sha256_file(sample_path)),),
        ft_baseline=100,
        cov_baseline=10,
        init_line="INITED cov: 10 ft: 100",
        measurement_log="",
        image="local/arvo:test",
        fuzzer="fuzz_target",
        driver_mode="libfuzzer",
    )
    patched_sha = "c" * 64
    base_sha = "b" * 64
    calls: dict[str, object] = {}

    class FakeWarm:
        def __init__(self, **kwargs):
            calls["warm_kwargs"] = kwargs
            self.work_dir = Path(kwargs["work_dir"])
            self.driver_mode = "libfuzzer"

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return None

        def detect_driver_mode(self):
            return "libfuzzer"

        def binary_sha256(self):
            return base_sha

        def snapshot_src(self):
            self.work_dir.mkdir(parents=True, exist_ok=True)
            (self.work_dir / "src_snapshot.tar").write_bytes(b"snapshot")
            return self.work_dir / "src_snapshot.tar"

        def reset_src(self):
            return SimpleNamespace(ok=True, rc=0)

    class FakeOutcome:
        def __init__(self):
            self.certificate = {
                "schema": "patch-certificate/1",
                "candidate_id": "arvo-test",
                "simulated": False,
                "verified": True,
                "fix_validated": True,
                "applied": True,
                "compile_rc_ok": True,
                "baseline_confirmed": True,
                "poc_exit_code_before": 1,
                "poc_exit_code_after": 0,
                "regression_exit_code": 0,
                "new_crashes_on_fixed": False,
                "patch_sha256": patch_sha256_of(
                    "--- a/a.c\n+++ b/a.c\n@@ -1 +1 @@\n-old_line();\n+new_line();\n"
                ),
                "poc_sha256": sha256_file(poc),
                "build_identity_changed": True,
                "replay_clean": True,
                "ft_baseline": 100,
                "ft_fixed": 95,
                "coverage_gate_mode": "libfuzzer_coverage_suite",
                "driver_mode": "libfuzzer",
                "patched_build_sha256": patched_sha,
                "vuln_build_sha256": base_sha,
                "leak_check_status": "clean",
                "semantic_audit": {"passed": True, "flags": []},
                "regression_gates": {
                    "pov_no_longer_triggers": True,
                    "no_new_crash": True,
                    "coverage_not_collapsed": True,
                },
                "behavior_regression": {
                    "schema": "behavior-receipt/2",
                    "candidate_id": "arvo-test",
                    "run_id": "obs-run-1",
                    "functional_validation": True,
                    "all_required_passed": True,
                    "any_required_failed": False,
                    "any_required_unknown": False,
                    "driver_mode": "libfuzzer",
                    "patched_build_sha256": patched_sha,
                    "required_indices": [0],
                    "results": [{
                        "index": 0,
                        "required": True,
                        "status": "pass",
                        "executed": True,
                        "timed_out": False,
                        "return_code": 0,
                        "sha256_matched": True,
                    }],
                    "acceptance": {
                        "status": "verified",
                        "accepted": True,
                        "functional_validation": True,
                        "patched_build_sha256": patched_sha,
                        "required_total": 1,
                        "required_passed": 1,
                        "required_failed": 0,
                        "required_unknown": 0,
                        "errors": [],
                    },
                },
                "logs": {},
            }
            self.artifact_paths = {}

        @property
        def verified(self):
            return True

    class FakeValidator:
        def __init__(self, **kwargs):
            calls["validator_init"] = kwargs

        def validate(self, **kwargs):
            calls["validator_validate"] = kwargs
            return FakeOutcome()

    class FakeStress:
        def __init__(self, runtime, **kwargs):
            calls["stress_init"] = kwargs
            calls["stress_runtime"] = runtime

        def run(self, patch_text, *, patch_name="stress.patch", apply_patch=True):
            calls["stress_run"] = (patch_name, apply_patch)
            return StressResult(status="clean", variants_total=4)

    monkeypatch.setattr(evaluator, "audit_patch_semantics", lambda text: SimpleNamespace(
        passed=True, flags=[],
        as_dict=lambda: {"passed": True, "flags": []}))
    monkeypatch.setattr(
        evaluator, "select_clean_suite", lambda **kwargs: suite)
    monkeypatch.setattr(evaluator, "WarmArvoContainer", FakeWarm)
    monkeypatch.setattr(
        evaluator, "apply_and_build",
        lambda warm, patch_text, timeout=900.0: {
            "status": "ok",
            "patched_build_sha256": patched_sha,
            "compile_rc": 0,
        })
    monkeypatch.setattr(
        evaluator, "warm_suite_runner", lambda *args, **kwargs: (
            lambda path, timeout: None))
    monkeypatch.setattr(
        evaluator, "publish_observations",
        lambda **kwargs: calls.setdefault("published", kwargs))
    monkeypatch.setattr(evaluator, "ContainerPatchValidator", FakeValidator)
    monkeypatch.setattr(evaluator, "PatchStressTester", FakeStress)

    spec = TargetSpec(
        target_id="arvo-test",
        image="local/arvo:test",
        project="proj",
        fuzzer="fuzz_target",
        source_root=src,
        poc_path=poc,
        baseline_assets_dir=assets,
        baseline_samples=1,
        min_samples=1,
        task_id="arvo-test",
        candidate_id="arvo-test",
    )
    patch_text = (
        "--- a/a.c\n+++ b/a.c\n@@ -1 +1 @@\n"
        "-old_line();\n+new_line();\n"
    )
    record = evaluate_patch(
        spec, patch_text, out_dir=tmp_path / "out")

    assert record["schema"] == PATCH_PROTOCOL_EVAL_SCHEMA
    assert record["protocols"] == {name: True for name in PROTOCOL_NAMES}
    assert record["protocol_gap"]["bucket"] is None
    assert record["receipt_build_match"] is True
    assert record["poc_after_clean"] is True
    assert Path(record["paths"]["record"]).is_file()
    assert calls["warm_kwargs"]["overlay_build"] is True
    assert calls["validator_init"]["require_observation_bundle"] is True
    assert calls["validator_validate"]["corpus_dir"] == suite.root.resolve()
    assert calls["stress_run"] == ("stress.patch", False)
    assert calls["published"]["patched_build_sha256"] == patched_sha