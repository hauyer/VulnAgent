"""Bounded multi-round patch loop: real observed feedback drives the next diff."""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

from vulnagent.contracts.patch_verification import PatchVerificationRequest
from vulnagent.verification.patch_generator import PatchResult
from vulnagent.verification.patch_port import ContainerPatchVerificationAdapter

_VULN = "1" * 64
_FIXED = "2" * 64
_DIFF_1 = "--- a/src/x.c\n+++ b/src/x.c\n@@ -1 +1 @@\n-a\n+b\n"
_DIFF_2 = "--- a/src/x.c\n+++ b/src/x.c\n@@ -1 +1 @@\n-a\n+c\n"


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class _FakeGenerator:
    def __init__(self, diffs: list[str]) -> None:
        self.diffs = list(diffs)
        self.previous: list[object] = []

    async def generate_llm_diff(self, **kwargs: object) -> PatchResult:
        self.previous.append(kwargs.get("previous_attempt"))
        index = min(len(self.previous) - 1, len(self.diffs) - 1)
        return PatchResult(
            diff_text=self.diffs[index],
            applies_cleanly=False,
            fixes_crash=False,
            introduces_regressions=False,
            verified=False,
            simulated=False,
            note=f"round {len(self.previous)}",
        )


class _FakeValidator:
    def __init__(self, successes: list[bool]) -> None:
        self.successes = list(successes)
        self.calls: list[dict[str, object]] = []

    def validate(self, **kwargs: object):
        index = len(self.calls)
        self.calls.append(dict(kwargs))
        success = self.successes[min(index, len(self.successes) - 1)]
        out_dir = Path(str(kwargs["out_dir"]))
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, text in (
            ("apply.log", "apply ok\n"),
            ("compile.log", "compile ok\n"),
            ("poc_after.log", "poc still triggers\n" if not success else "clean\n"),
            ("regression.log", "regression failed\n" if not success else "regression ok\n"),
        ):
            (out_dir / name).write_text(text, encoding="utf-8")
        patch = str(kwargs["patch_text"])
        poc = Path(str(kwargs["poc"]))
        cert = {
            "schema": "patch-certificate/1",
            "candidate_id": str(kwargs["candidate_id"]),
            "poc_sha256": _sha(poc.read_bytes()),
            "patch_sha256": _sha((patch.rstrip("\n") + "\n").encode("utf-8")),
            "vuln_build_sha256": _VULN,
            "patched_build_sha256": _FIXED,
            "applied": True,
            "verified": success,
            "fix_validated": success,
            "compile_rc_ok": True,
            "baseline_confirmed": True,
            "regression_exit_code": 0 if success else 1,
            "replay_clean": success,
            "regression_gates": {
                "pov_no_longer_triggers": success,
                "no_new_crash": success,
                "coverage_not_collapsed": success,
            },
            "behavior_regression": {
                "status": "verified" if success else "unverified",
                "patched_build_sha256": _FIXED,
                "candidate_id": str(kwargs["candidate_id"]),
                "run_id": "obs-run-1",
                "functional_validation": success,
                "all_required_passed": success,
                "any_required_failed": not success,
                "any_required_unknown": False,
                "required_indices": [0],
                "results": [{
                    "index": 0, "required": True,
                    "status": "pass" if success else "fail",
                    "executed": True, "timed_out": False,
                    "return_code": 0 if success else 1,
                    "sha256_matched": True,
                }],
                "acceptance": {
                    "status": "verified" if success else "unverified",
                    "accepted": success,
                    "functional_validation": success,
                    "required_total": 1,
                    "required_passed": 1 if success else 0,
                    "required_failed": 0 if success else 1,
                    "required_unknown": 0,
                    "errors": [] if success else ["functional_regression"],
                },
            },
            "build_identity_changed": True,
            "poc_exit_code_before": 1,
            "poc_exit_code_after": 0 if success else 1,
            "ft_baseline": 100,
            "ft_fixed": 105 if success else 100,
            "leak_check_status": "clean" if success else "not_run",
            "semantic_audit": {"passed": True, "flags": []},
            "notes": "round ok" if success else "round failed",
        }
        (out_dir / "patch_certificate.json").write_text(
            json.dumps(cert), encoding="utf-8")
        return SimpleNamespace(
            certificate=cert,
            artifact_paths={
                "apply_log": str(out_dir / "apply.log"),
                "compile_log": str(out_dir / "compile.log"),
                "poc_after_log": str(out_dir / "poc_after.log"),
                "regression_log": str(out_dir / "regression.log"),
                "certificate": str(out_dir / "patch_certificate.json"),
            },
            vuln_build_sha256=_VULN,
            patched_build_sha256=_FIXED,
            applies_cleanly=True,
            verified=success,
            poc_no_longer_triggers=success,
            regression=SimpleNamespace(fix_validated=success),
            poc_exit_code=0 if success else 1,
            ft_baseline=0.5,
            ft_fixed=0.6,
            notes="round ok" if success else "round failed",
        )


def _request(tmp_path: Path, *, rounds: int = 3) -> PatchVerificationRequest:
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"crash")
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    return PatchVerificationRequest(
        candidate_id="candidate-1", project="demo", image="demo:latest",
        fuzzer="demo_fuzzer", poc_path=str(poc), corpus_dir=str(corpus),
        crash_log="ASan crash", crash_frame="frame", root_cause="demo::oob",
        patch_text="", out_dir=str(tmp_path / "out"), max_rounds=rounds,
    )


def test_multi_round_uses_observed_failure_and_stops_on_success(tmp_path: Path) -> None:
    generator = _FakeGenerator([_DIFF_1, _DIFF_2])
    validator = _FakeValidator([False, True])
    adapter = ContainerPatchVerificationAdapter(
        validator=validator, patch_generator=generator)
    outcome = asyncio.run(adapter.verify_and_patch(
        _request(tmp_path), llm=object(), context=SimpleNamespace(
            task=SimpleNamespace(task_id="task-1"))))
    assert outcome.verified is True
    assert outcome.fix_validated is True
    assert outcome.rounds_attempted == 2
    assert len(outcome.round_summaries) == 2
    assert outcome.round_summaries[0]["reasons"] == [
        "poc_still_triggers", "regression_gate_failed"]
    assert "poc still triggers" in outcome.round_summaries[0]["feedback"]
    assert generator.previous[1] is not None
    assert "poc still triggers" in generator.previous[1].feedback
    assert Path(outcome.logs["rounds"]).is_file()


def test_multi_round_stops_at_declared_budget(tmp_path: Path) -> None:
    generator = _FakeGenerator([_DIFF_1])
    validator = _FakeValidator([False, False, False])
    adapter = ContainerPatchVerificationAdapter(
        validator=validator, patch_generator=generator)
    outcome = asyncio.run(adapter.verify_and_patch(
        _request(tmp_path, rounds=3), llm=object(), context=None))
    assert outcome.verified is False
    assert outcome.rounds_attempted == 3
    assert len(validator.calls) == 3
    assert len(generator.previous) == 3


def test_single_round_keeps_legacy_layout(tmp_path: Path) -> None:
    validator = _FakeValidator([True])
    adapter = ContainerPatchVerificationAdapter(
        validator=validator, patch_generator=_FakeGenerator([_DIFF_1]))
    outcome = asyncio.run(adapter.verify_and_patch(
        _request(tmp_path, rounds=1), llm=object(), context=None))
    assert outcome.rounds_attempted == 1
    assert (tmp_path / "out" / "apply.log").is_file()
    assert not (tmp_path / "out" / "round-1" / "apply.log").exists()


def test_production_beam_width_two_uses_shared_runner_and_stress(tmp_path: Path) -> None:
    def observed_stress(*, outcome, task_id, **kwargs):
        return {
            "schema": "patch-stress/3", "status": "clean",
            "variants_total": 2, "variants_crashed": 0,
            "bypassed_variants": [], "layer_b": {"crashed": False},
            "identity_binding": {
                "schema": "stress-identity-binding/1", "task_id": task_id,
                "candidate_id": outcome.candidate_id,
                "verification_run_id": "stress-run-1",
                "patch_sha256": outcome.patch_sha256,
                "patched_build_sha256": outcome.patched_build_sha256,
                "suite_identity_sha256": _sha(b"fixture-suite"),
                "observation_manifest_sha256": _sha(b"fixture-observations"),
                "producer_id": "fixture-stress",
            },
        }

    generator = _FakeGenerator([_DIFF_1, _DIFF_2, _DIFF_1])
    validator = _FakeValidator([False, False, True])
    adapter = ContainerPatchVerificationAdapter(
        validator=validator,
        patch_generator=generator,
        beam_width=2,
        stress_evaluator=observed_stress,
    )
    outcome = asyncio.run(adapter.verify_and_patch(
        _request(tmp_path, rounds=3), llm=object(),
        context=SimpleNamespace(task=SimpleNamespace(task_id="task-1"))))
    assert outcome.stress["identity_binding"]["task_id"] == "task-1"
    assert outcome.verified is True
    assert outcome.rounds_attempted == 2
    assert len(outcome.round_summaries) == 3
    assert outcome.round_summaries[-1]["strict_verified"] is True
    assert outcome.round_summaries[-1]["stress_status"] == "clean"
    policy = json.loads(Path(outcome.logs["multi_round_policy"]).read_text())
    assert policy["beam_width"] == 2
    assert len(policy["beam_trace"]) == 3
    assert policy["beam_best"]["evaluation"]["strict_verified"] is True


def test_bare_stress_status_cannot_stop_beam_early(tmp_path: Path) -> None:
    calls = []

    def legacy_evaluator(*, request, outcome, patch_text, round_dir):
        calls.append(round_dir)
        return {"status": "clean"}

    adapter = ContainerPatchVerificationAdapter(
        validator=_FakeValidator([False, False, True]),
        patch_generator=_FakeGenerator([_DIFF_1, _DIFF_2, _DIFF_1]),
        beam_width=2,
        stress_evaluator=legacy_evaluator,
    )
    outcome = asyncio.run(adapter.verify_and_patch(
        _request(tmp_path, rounds=3), llm=object(),
        context=SimpleNamespace(task=SimpleNamespace(task_id="task-1"))))
    assert calls and len(set(calls)) == len(calls)
    assert outcome.rounds_attempted == 3
    assert outcome.strict_verified is False
    assert all(not row["strict_verified"] for row in outcome.round_summaries)


def test_incremental_base_priority_is_shared_and_ordered() -> None:
    from vulnagent.verification.multi_round_patch_runner import (
        MultiRoundPatchRunner,
    )

    runner = MultiRoundPatchRunner(max_rounds=3)
    current = {"kind": "crash_signature_progressed", "variant_crashes": 0}
    assert runner.accepts_incremental(
        current, "leak_cleanup_on_crash_free_base") is True
    current = {"kind": "leak_cleanup_on_crash_free_base", "variant_crashes": 0}
    assert runner.accepts_incremental(
        current, "crash_signature_progressed") is False
    assert runner.accepts_incremental(current, "stress_variant_repair") is True
    current = {"kind": "stress_variant_repair", "variant_crashes": 3}
    assert runner.accepts_incremental(
        current, "leak_cleanup_on_crash_free_base") is False
    assert runner.accepts_incremental(
        current, "stress_variant_repair", variant_crashes=2) is True
    assert runner.accepts_incremental(
        current, "stress_variant_repair", variant_crashes=4) is False


def test_deep_round_guard_requires_zero_pending_and_clamps_budget() -> None:
    from vulnagent.verification.multi_round_patch_runner import (
        MultiRoundPatchRunner,
    )

    runner = MultiRoundPatchRunner(
        max_rounds=3, planner_round=3, max_steps=12,
        request_options={"max_tokens": 6144, "reasoning_effort": "low"})
    assert runner.deep_round(2, pending_attempts=None).enabled is False
    unknown = runner.deep_round(3, pending_attempts=None)
    assert unknown.enabled is True
    assert unknown.allowed is False
    assert unknown.reason == "usage_unresolved"
    assert runner.deep_round(3, pending_attempts=1).allowed is False
    allowed = runner.deep_round(3, pending_attempts=0)
    assert allowed.allowed is True
    assert allowed.max_steps == 8
    assert allowed.request_options["timeout_seconds"] == 180.0
    override = MultiRoundPatchRunner(
        max_rounds=3, planner_round=3,
        request_options={"timeout_seconds": 90.0})
    assert override.deep_round(
        3, pending_attempts=0).request_options["timeout_seconds"] == 90.0


def test_production_deep_round_blocks_before_model_when_pending(tmp_path: Path) -> None:
    generator = _FakeGenerator([_DIFF_1])
    validator = _FakeValidator([True])
    adapter = ContainerPatchVerificationAdapter(
        validator=validator,
        patch_generator=generator,
        planner_round=1,
        pending_usage=lambda round_index: 1,
    )
    outcome = asyncio.run(adapter.verify_and_patch(
        _request(tmp_path, rounds=1), llm=object(), context=None))
    assert outcome.verified is False
    assert outcome.reasons == ["usage_unresolved"]
    assert outcome.rounds_attempted == 0
    assert generator.previous == []
    assert validator.calls == []
    assert outcome.round_summaries[0]["status"] == "refused"
