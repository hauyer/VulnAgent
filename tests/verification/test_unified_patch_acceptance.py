"""Comprehensive 60+ case adversarial matrix for unified trusted patch acceptance.

Verifies across ALL entrypoints (``evaluate_unified_patch_acceptance``,
``evaluate_protocols``, ``project_certificates``, ``read_patch_block``, and
``ContainerPatchVerificationAdapter``):
  1. 100% cross-entrypoint agreement on every positive, missing, conflicting,
     malformed, cross-candidate, and unattributed stress record.
  2. 0% false strict passes when any necessary condition is absent or violated
     (including all 6 adversarial counterexamples from Phase 2.5 review).
  3. Cryptographic stress identity binding vs historical sibling-unbound
     disclosure vs fail-closed rejection on stress binding mismatch.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from vulnagent.contracts.patch_verification import PatchVerificationRequest
from vulnagent.report.patch_certificates import project_certificates, read_patch_block
from vulnagent.utils.patch_acceptance import (
    STRESS_BINDING_CRYPTOGRAPHIC,
    STRESS_BINDING_HISTORICAL_UNBOUND,
    STRESS_BINDING_MISMATCH,
    VALIDATION_TIER_EXIT_CODE_ONLY,
    VALIDATION_TIER_SEMANTIC,
    evaluate_unified_patch_acceptance,
)
from vulnagent.utils.patch_review import patch_review
from vulnagent.verification.patch_generator import PatchResult
from vulnagent.verification.patch_port import ContainerPatchVerificationAdapter
from vulnagent.verification.patch_protocol_evaluator import evaluate_protocols
from vulnagent.verification.patch_stress_tester import PatchStressTester

_A = "a" * 64
_B = "b" * 64
_C = "c" * 64
_D = "d" * 64
_E = "e" * 64
_F = "f" * 64
_DIFF = "--- a/src/x.c\n+++ b/src/x.c\n@@ -1 +1 @@\n-old();\n+new();\n"


def _full_strict_certificate(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": "patch-certificate/1",
        "candidate_id": "arvo:demo",
        "simulated": False,
        "applied": True,
        "verified": True,
        "fix_validated": True,
        "patch_sha256": _A,
        "poc_sha256": _C,
        "vuln_build_sha256": _B,
        "patched_build_sha256": _D,
        "build_identity_changed": True,
        "compile_rc_ok": True,
        "baseline_confirmed": True,
        "regression_exit_code": 0,
        "new_crashes_on_fixed": False,
        "replay_clean": True,
        "poc_exit_code_before": 1,
        "poc_exit_code_after": 0,
        "ft_baseline": 200,
        "ft_fixed": 195,
        "leak_check_status": "clean",
        "semantic_audit": {"root_cause_addressed": True, "passed": True, "flags": []},
        "regression_gates": {
            "pov_no_longer_triggers": True,
            "no_new_crash": True,
            "coverage_not_collapsed": True,
        },
        "behavior_regression": {
            "schema": "behavior-receipt/2",
            "task_id": "task-demo",
            "candidate_id": "arvo:demo",
            "patched_build_sha256": _D,
            "run_id": "obs-run-1",
            "functional_validation": True,
            "all_required_passed": True,
            "any_required_failed": False,
            "any_required_unknown": False,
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
                "candidate_id": "arvo:demo",
                "patched_build_sha256": _D,
                "required_total": 1,
                "required_passed": 1,
                "required_failed": 0,
                "required_unknown": 0,
                "errors": [],
            },
        },
        "stress": {
            "schema": "patch-stress/3",
            "status": "clean",
            "variants_total": 12,
            "variants_crashed": 0,
            "bypassed_variants": [],
            "layer_b": {"crashed": False},
            "differential": {},
        },
        "certificate_path": "artifacts/test/round-1/patch_certificate.json",
        "evidence_id": "ev-1",
        "reasons": [],
    }
    payload.update(overrides)
    return payload


def _with_crypto_stress(r: dict[str, Any]) -> None:
    r["stress"]["identity_binding"] = {
        "schema": "stress-identity-binding/1",
        "task_id": "task-demo",
        "candidate_id": "arvo:demo",
        "verification_run_id": "stress-run-1",
        "patch_sha256": _A,
        "patched_build_sha256": _D,
        "suite_identity_sha256": _E,
        "observation_manifest_sha256": _F,
        "producer_id": "patch-stress-tester/3",
    }


ADVERSARIAL_CASES: list[tuple[str, Any, bool]] = [
    # --- A. Positive controls (5) ---
    ("pos_full_clean_libfuzzer", lambda r: None, True),
    (
        "pos_full_clean_per_file_afl",
        lambda r: r.update(
            driver_mode="per_file_afl",
            coverage_gate_mode="per_file_behavior_suite",
            ft_baseline=None,
            ft_fixed=None,
        ),
        True,
    ),
    (
        "pos_clean_with_preexisting_unrelated_bug",
        lambda r: r["stress"].update(
            status="clean_with_preexisting_note",
            layer_b={"crashed": True},
            differential={"attribution": "preexisting_unrelated_bug"},
        ),
        True,
    ),
    (
        "pos_clean_with_preexisting_stateful_unrelated_bug",
        lambda r: r["stress"].update(
            status="clean_with_preexisting_note",
            layer_b={"crashed": True},
            differential={"attribution": "preexisting_stateful_unrelated_bug"},
        ),
        True,
    ),
    ("pos_full_clean_cryptographically_bound_stress", _with_crypto_stress, True),

    # --- B. Stress missing / unattributed / failed / binding mismatch (18) ---
    ("neg_stress_missing", lambda r: r.pop("stress", None), False),
    ("neg_stress_empty_dict", lambda r: r.update(stress={}), False),
    ("neg_stress_unavailable", lambda r: r["stress"].update(status="unavailable"), False),
    ("neg_stress_not_run", lambda r: r["stress"].update(status="not_run"), False),
    ("neg_stress_error", lambda r: r["stress"].update(status="error"), False),
    ("neg_stress_unknown_status", lambda r: r["stress"].update(status="mystery_ok"), False),
    # Reviewer P0-2 exact counterexample #1:
    (
        "neg_preexisting_note_missing_attribution_with_crash",
        lambda r: r["stress"].update(
            status="clean_with_preexisting_note",
            layer_b={"crashed": True},
            differential={},
        ),
        False,
    ),
    (
        "neg_preexisting_note_missing_attribution_no_crash",
        lambda r: r["stress"].update(
            status="clean_with_preexisting_note",
            layer_b={"crashed": False},
            differential={},
        ),
        False,
    ),
    (
        "neg_preexisting_note_invalid_attribution",
        lambda r: r["stress"].update(
            status="clean_with_preexisting_note",
            layer_b={"crashed": True},
            differential={"attribution": "inconclusive_differential"},
        ),
        False,
    ),
    (
        "neg_stress_introduced_regression",
        lambda r: r["stress"].update(
            status="introduced_regression",
            layer_b={"crashed": True},
            differential={"attribution": "introduced_regression"},
        ),
        False,
    ),
    (
        "neg_stress_bandaid_bypassed",
        lambda r: r["stress"].update(
            status="bandaid_patch_bypassed",
            variants_crashed=2,
            bypassed_variants=[{"name": "v1", "crashed": True}],
        ),
        False,
    ),
    (
        "neg_stress_hidden_variant_crash_under_clean",
        lambda r: r["stress"].update(status="clean", variants_crashed=1),
        False,
    ),
    (
        "neg_stress_hidden_layer_b_crash_under_clean",
        lambda r: r["stress"].update(status="clean", layer_b={"crashed": True}),
        False,
    ),
    (
        "neg_stress_stateful_unverified",
        lambda r: r["stress"].update(
            status="stateful_unverified_regression",
            layer_b={"crashed": True},
            differential={"attribution": "stateful_unverified_regression"},
        ),
        False,
    ),
    ("neg_stress_patch_ineffective", lambda r: r["stress"].update(status="patch_ineffective"), False),
    (
        "neg_stress_binding_patch_sha_mismatch",
        lambda r: (
            _with_crypto_stress(r),
            r["stress"]["identity_binding"].update(patch_sha256=_E),
        ),
        False,
    ),
    (
        "neg_stress_binding_build_sha_mismatch",
        lambda r: (
            _with_crypto_stress(r),
            r["stress"]["identity_binding"].update(patched_build_sha256=_E),
        ),
        False,
    ),
    (
        "neg_stress_binding_candidate_mismatch",
        lambda r: (
            _with_crypto_stress(r),
            r["stress"]["identity_binding"].update(candidate_id="arvo:other"),
        ),
        False,
    ),
    (
        "neg_stress_binding_task_mismatch",
        lambda r: (
            _with_crypto_stress(r),
            r["stress"]["identity_binding"].update(task_id="task-foreign"),
        ),
        False,
    ),

    # --- C. Build / PoC / Patch SHA-256 identity & explicit flag spoofing (11) ---
    # Reviewer P0-2 exact counterexample #2:
    (
        "neg_missing_build_sha_with_explicit_receipt_match_true",
        lambda r: (
            r.update(patched_build_sha256="", receipt_build_match=True),
            r["behavior_regression"].update(patched_build_sha256=""),
            r["behavior_regression"]["acceptance"].update(patched_build_sha256=""),
        ),
        False,
    ),
    (
        "neg_short_build_sha_with_explicit_receipt_match_true",
        lambda r: (
            r.update(patched_build_sha256="deadbeef", receipt_build_match=True),
            r["behavior_regression"].update(patched_build_sha256="deadbeef"),
        ),
        False,
    ),
    ("neg_missing_vuln_build_sha", lambda r: r.update(vuln_build_sha256=""), False),
    ("neg_vuln_equals_patched_build_sha", lambda r: r.update(vuln_build_sha256=_D), False),
    ("neg_missing_patch_sha", lambda r: r.update(patch_sha256=""), False),
    ("neg_missing_poc_sha", lambda r: r.update(poc_sha256=""), False),
    (
        "neg_receipt_build_sha_mismatch",
        lambda r: r["behavior_regression"].update(patched_build_sha256=_A),
        False,
    ),
    (
        "neg_acceptance_build_sha_mismatch",
        lambda r: r["behavior_regression"]["acceptance"].update(patched_build_sha256=_A),
        False,
    ),
    ("neg_warm_build_sha_mismatch", lambda r: r.update(warm_build_sha256=_E), False),
    ("neg_explicit_receipt_build_match_false", lambda r: r.update(receipt_build_match=False), False),
    ("neg_build_identity_changed_false", lambda r: r.update(build_identity_changed=False), False),

    # --- D. Baseline confirmation & execution preconditions (12) ---
    # Reviewer P0-2 exact counterexample #3:
    ("neg_baseline_confirmed_false", lambda r: r.update(baseline_confirmed=False), False),
    ("neg_baseline_confirmed_missing", lambda r: r.pop("baseline_confirmed", None), False),
    ("neg_poc_exit_code_before_zero", lambda r: r.update(poc_exit_code_before=0), False),
    ("neg_poc_exit_code_before_missing", lambda r: r.pop("poc_exit_code_before", None), False),
    ("neg_poc_exit_code_after_nonzero", lambda r: r.update(poc_exit_code_after=1), False),
    ("neg_poc_exit_code_after_bool_false", lambda r: r.update(poc_exit_code_after=False), False),
    ("neg_replay_clean_false", lambda r: r.update(replay_clean=False), False),
    ("neg_regression_exit_code_nonzero", lambda r: r.update(regression_exit_code=1), False),
    ("neg_regression_exit_code_missing", lambda r: r.pop("regression_exit_code", None), False),
    ("neg_new_crashes_on_fixed_true", lambda r: r.update(new_crashes_on_fixed=True), False),
    (
        "neg_regression_gate_pov_false",
        lambda r: r["regression_gates"].update(pov_no_longer_triggers=False),
        False,
    ),
    (
        "neg_regression_gate_no_new_crash_false",
        lambda r: r["regression_gates"].update(no_new_crash=False),
        False,
    ),

    # --- E. Behavior receipt identity, per-sample detail & summary contradiction (18) ---
    ("neg_behavior_missing", lambda r: r.pop("behavior_regression", None), False),
    # Reviewer P0-2 exact counterexample #6:
    (
        "neg_behavior_foreign_candidate",
        lambda r: r["behavior_regression"].update(candidate_id="arvo:other"),
        False,
    ),
    (
        "neg_behavior_acceptance_foreign_candidate",
        lambda r: r["behavior_regression"]["acceptance"].update(candidate_id="arvo:other"),
        False,
    ),
    ("neg_behavior_run_id_empty", lambda r: r["behavior_regression"].update(run_id=""), False),
    # Reviewer P0-2 exact counterexample #4:
    ("neg_behavior_results_empty", lambda r: r["behavior_regression"].update(results=[]), False),
    (
        "neg_behavior_required_indices_empty",
        lambda r: r["behavior_regression"].update(required_indices=[]),
        False,
    ),
    (
        "neg_behavior_required_indices_duplicate",
        lambda r: r["behavior_regression"].update(required_indices=[0, 0]),
        False,
    ),
    # Reviewer P0-2 exact counterexample #5:
    (
        "neg_behavior_sample_failed_summary_claims_pass",
        lambda r: r["behavior_regression"]["results"][0].update(status="fail"),
        False,
    ),
    (
        "neg_behavior_sample_unknown_summary_claims_pass",
        lambda r: r["behavior_regression"]["results"][0].update(status="unknown"),
        False,
    ),
    (
        "neg_behavior_sample_not_executed",
        lambda r: r["behavior_regression"]["results"][0].update(executed=False),
        False,
    ),
    (
        "neg_behavior_sample_timed_out",
        lambda r: r["behavior_regression"]["results"][0].update(timed_out=True),
        False,
    ),
    (
        "neg_behavior_sample_sha_unmatched",
        lambda r: r["behavior_regression"]["results"][0].update(sha256_matched=False),
        False,
    ),
    (
        "neg_behavior_sample_rc_nonzero",
        lambda r: r["behavior_regression"]["results"][0].update(return_code=2),
        False,
    ),
    (
        "neg_behavior_acceptance_missing_legacy",
        lambda r: (
            r["behavior_regression"].pop("acceptance", None),
            r["behavior_regression"].pop("functional_validation", None),
        ),
        False,
    ),
    (
        "neg_behavior_acceptance_status_unverified",
        lambda r: r["behavior_regression"]["acceptance"].update(status="unverified"),
        False,
    ),
    (
        "neg_behavior_acceptance_errors_nonempty",
        lambda r: r["behavior_regression"]["acceptance"].update(
            errors=["observation_output_digest_mismatch:0"],
        ),
        False,
    ),
    (
        "neg_behavior_acceptance_counts_mismatch",
        lambda r: r["behavior_regression"]["acceptance"].update(required_passed=2),
        False,
    ),
    (
        "neg_behavior_suite_semantic_failed",
        lambda r: r["behavior_regression"].update(
            suite_semantic_checks={
                "evaluated": True,
                "status": "fail",
                "violations": ["constant_output_across_distinct_inputs"],
            },
        ),
        False,
    ),

    # --- F. Semantic audit, LSan, coverage, schema & disqualification (11) ---
    ("neg_leak_detected", lambda r: r.update(leak_check_status="leak_detected"), False),
    ("neg_leak_not_run", lambda r: r.update(leak_check_status="not_run"), False),
    ("neg_semantic_audit_failed", lambda r: r["semantic_audit"].update(passed=False), False),
    (
        "neg_semantic_audit_flags_nonempty",
        lambda r: r["semantic_audit"].update(flags=["early_return_guard"]),
        False,
    ),
    (
        "neg_coverage_collapsed_ft",
        lambda r: (
            r.update(ft_fixed=100),
            r["regression_gates"].update(coverage_not_collapsed=False),
        ),
        False,
    ),
    ("neg_coverage_missing_ft", lambda r: r.update(ft_baseline=None, ft_fixed=None), False),
    ("neg_simulated_true", lambda r: r.update(simulated=True), False),
    ("neg_unsupported_schema", lambda r: r.update(schema="patch-certificate/0"), False),
    ("neg_recorded_verified_false", lambda r: r.update(verified=False), False),
    ("neg_case_build_unbound_true", lambda r: r.update(case_build_unbound=True), False),
    ("neg_binding_error_present", lambda r: r.update(binding_error="foreign_task"), False),
]


def test_adversarial_matrix_has_at_least_50_cases() -> None:
    assert len(ADVERSARIAL_CASES) >= 60


@pytest.mark.parametrize("case_name, mutator, expected_strict", ADVERSARIAL_CASES)
def test_cross_entrypoint_strict_acceptance_agreement(
    case_name: str,
    mutator: Any,
    expected_strict: bool,
) -> None:
    record = _full_strict_certificate()
    mutator(record)

    unified = evaluate_unified_patch_acceptance(record)
    protocols = evaluate_protocols(record)
    projected = project_certificates([copy.deepcopy(record)], source=case_name)
    row = projected["certificates"][0]
    report_strict = row["acceptance_projection"]["current_acceptance"]["strict_verified"]

    # 100% cross-entrypoint agreement across ALL 75 adversarial cases
    assert unified.strict_verified is expected_strict, (
        f"{case_name}: unified={unified.strict_verified} reasons={unified.rejection_reasons}"
    )
    assert protocols["P3_full_trusted_gate"] is expected_strict, (
        f"{case_name}: protocols={protocols}"
    )
    assert report_strict is expected_strict, (
        f"{case_name}: report_strict={report_strict} missing={row['acceptance_projection']['missing_originals']}"
    )
    assert (projected["strict_verified_count"] == 1) is expected_strict, case_name

    # Round-trip through read_patch_block preserves strict counts without drift
    read_back = read_patch_block(projected)
    assert read_back["strict_verified_count"] == projected["strict_verified_count"]


def test_stress_binding_strength_distinguishes_bound_historical_and_mismatch() -> None:
    historical = _full_strict_certificate()
    ev_hist = evaluate_unified_patch_acceptance(historical)
    assert ev_hist.strict_verified is True
    assert ev_hist.stress_binding_strength == STRESS_BINDING_HISTORICAL_UNBOUND

    bound = _full_strict_certificate()
    _with_crypto_stress(bound)
    ev_bound = evaluate_unified_patch_acceptance(bound)
    assert ev_bound.strict_verified is True
    assert ev_bound.stress_binding_strength == STRESS_BINDING_CRYPTOGRAPHIC

    mismatch = _full_strict_certificate()
    _with_crypto_stress(mismatch)
    mismatch["stress"]["identity_binding"]["patched_build_sha256"] = _E
    ev_bad = evaluate_unified_patch_acceptance(mismatch)
    assert ev_bad.strict_verified is False
    assert ev_bad.stress_rejected is True
    assert ev_bad.stress_binding_strength == STRESS_BINDING_MISMATCH
    assert patch_review(mismatch)[0] == "rejected"


def test_patch_stress_tester_emits_cryptographic_identity_binding(tmp_path: Path) -> None:
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"0123456789abcdef")

    class _FakeRuntime:
        driver_mode = "per_file_afl"

        def detect_driver_mode(self):
            return "per_file_afl"

        def binary_sha256(self):
            return _D

        def put_bytes(self, _name: str, _data: bytes):
            pass

        def run_fuzzer(self, *, poc_name: str, timeout: float):
            return SimpleNamespace(rc=0, output="ok\n", timed_out=False)

    tester = PatchStressTester(
        _FakeRuntime(),
        poc_path=poc,
        work_dir=tmp_path / "stress",
        max_variants=4,
        already_compiled=True,
        identity_context={
            "task_id": "task-demo",
            "candidate_id": "arvo:demo",
            "verification_run_id": "stress-run-42",
            "patch_sha256": _A,
            "patched_build_sha256": _D,
            "producer_id": "patch-stress-tester/3",
        },
    )
    stress_dict = tester.run(_DIFF, apply_patch=False).as_dict()
    assert stress_dict["status"] == "clean"
    binding = stress_dict["identity_binding"]
    assert binding["patch_sha256"] == _A
    assert binding["patched_build_sha256"] == _D
    assert len(binding["suite_identity_sha256"]) == 64
    assert len(binding["observation_manifest_sha256"]) == 64

    cert = _full_strict_certificate(poc_sha256=binding["poc_sha256"], stress=stress_dict)
    acc = evaluate_unified_patch_acceptance(cert)
    assert acc.strict_verified is True
    assert acc.stress_binding_strength == STRESS_BINDING_CRYPTOGRAPHIC

    # Replaying the exact same stress receipt onto a different PoC input fails closed
    wrong_poc = _full_strict_certificate(poc_sha256=_B, stress=stress_dict)
    acc_wrong_poc = evaluate_unified_patch_acceptance(wrong_poc)
    assert acc_wrong_poc.strict_verified is False
    assert acc_wrong_poc.stress_binding_strength == STRESS_BINDING_MISMATCH

    # Replaying the exact same stress receipt onto a different build fails closed
    wrong_build = _full_strict_certificate(
        poc_sha256=binding["poc_sha256"],
        patched_build_sha256=_E,
        stress=stress_dict,
    )
    wrong_build["behavior_regression"]["patched_build_sha256"] = _E
    wrong_build["behavior_regression"]["acceptance"]["patched_build_sha256"] = _E
    acc_wrong = evaluate_unified_patch_acceptance(wrong_build)
    assert acc_wrong.strict_verified is False
    assert acc_wrong.stress_binding_strength == STRESS_BINDING_MISMATCH


def test_patch_port_never_promotes_missing_or_failed_stress_to_strict(
    tmp_path: Path,
) -> None:
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"boom")
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    poc_sha = hashlib.sha256(b"boom").hexdigest()
    diff_sha = hashlib.sha256((_DIFF.rstrip("\n") + "\n").encode("utf-8")).hexdigest()

    class _Validator:
        def validate(self, **kwargs):
            out_dir = Path(str(kwargs["out_dir"]))
            out_dir.mkdir(parents=True, exist_ok=True)
            cert = _full_strict_certificate(
                candidate_id=str(kwargs["candidate_id"]),
                poc_sha256=poc_sha,
                patch_sha256=diff_sha,
            )
            cert.pop("stress", None)
            (out_dir / "patch_certificate.json").write_text(
                json.dumps(cert), encoding="utf-8",
            )
            return SimpleNamespace(
                certificate=cert,
                artifact_paths={"certificate": str(out_dir / "patch_certificate.json")},
                vuln_build_sha256=_B,
                patched_build_sha256=_D,
                applies_cleanly=True,
                verified=True,
                poc_no_longer_triggers=True,
                regression=SimpleNamespace(fix_validated=True),
                poc_exit_code=0,
                ft_baseline=200,
                ft_fixed=195,
                notes="ok",
            )

    class _Generator:
        async def generate_llm_diff(self, **kwargs):
            return PatchResult(
                diff_text=_DIFF,
                applies_cleanly=False,
                fixes_crash=False,
                introduces_regressions=False,
                verified=False,
                simulated=False,
            )

    def _req(subdir: str) -> PatchVerificationRequest:
        return PatchVerificationRequest(
            candidate_id="arvo:demo",
            project="demo",
            image="demo:latest",
            fuzzer="fuzz_demo",
            poc_path=str(poc),
            corpus_dir=str(corpus),
            crash_log="ASan",
            crash_frame="fn",
            root_cause="oob",
            patch_text="",
            out_dir=str(tmp_path / subdir),
            max_rounds=1,
        )

    # 1. No stress_evaluator configured -> strict_verified MUST be False
    no_stress = ContainerPatchVerificationAdapter(
        validator=_Validator(), patch_generator=_Generator(),
    )
    out_no_stress = asyncio.run(
        no_stress.verify_and_patch(_req("no_stress"), llm=object(), context=None)
    )
    assert out_no_stress.strict_verified is False
    assert out_no_stress.stress["status"] == "unavailable"
    assert evaluate_protocols(out_no_stress.as_dict())["P3_full_trusted_gate"] is False
    assert project_certificates(
        [out_no_stress.as_dict()], source="port"
    )["strict_verified_count"] == 0

    # 2. Failed stress -> rejected, verified=False, strict_verified=False
    bad_stress = ContainerPatchVerificationAdapter(
        validator=_Validator(),
        patch_generator=_Generator(),
        stress_evaluator=lambda **kwargs: {
            "schema": "patch-stress/3",
            "status": "bandaid_patch_bypassed",
            "variants_total": 8,
            "variants_crashed": 1,
            "bypassed_variants": [{"name": "len+1", "crashed": True}],
        },
    )
    out_bad = asyncio.run(
        bad_stress.verify_and_patch(_req("bad_stress"), llm=object(), context=None)
    )
    assert out_bad.verified is False
    assert out_bad.strict_verified is False
    assert evaluate_protocols(out_bad.as_dict())["P3_full_trusted_gate"] is False
    assert project_certificates(
        [out_bad.as_dict()], source="port"
    )["strict_verified_count"] == 0

    # 3. Clean stress -> 100% strict agreement across port, protocol evaluator, report
    good_stress = ContainerPatchVerificationAdapter(
        validator=_Validator(),
        patch_generator=_Generator(),
        stress_evaluator=lambda **kwargs: {
            "schema": "patch-stress/3",
            "status": "clean",
            "variants_total": 8,
            "variants_crashed": 0,
            "bypassed_variants": [],
            "layer_b": {"crashed": False},
        },
    )
    out_good = asyncio.run(
        good_stress.verify_and_patch(_req("good_stress"), llm=object(), context=None)
    )
    assert out_good.verified is True
    assert out_good.strict_verified is True
    assert (tmp_path / "good_stress" / "stress.json").is_file()
    assert evaluate_protocols(out_good.as_dict())["P3_full_trusted_gate"] is True
    proj_good = project_certificates([out_good.as_dict()], source="port")
    assert proj_good["strict_verified_count"] == 1


def test_behavior_validation_tier_separates_exit_code_from_semantic() -> None:
    exit_only = _full_strict_certificate()
    assert (
        evaluate_unified_patch_acceptance(exit_only).behavior_validation_tier
        == VALIDATION_TIER_EXIT_CODE_ONLY
    )

    semantic = _full_strict_certificate()
    semantic["behavior_regression"]["oracle_types"] = ["json_output", "cli_side_effect"]
    assert (
        evaluate_unified_patch_acceptance(semantic).behavior_validation_tier
        == VALIDATION_TIER_SEMANTIC
    )


def test_phase35_b8_bare_stress_status_clean_without_record_is_rejected() -> None:
    """B8: bare stress_status='clean' or empty {'status': 'clean'} must NEVER pass strict."""
    # 1. Bare top-level stress_status="clean" without stress dict
    bare_top = _full_strict_certificate()
    bare_top.pop("stress", None)
    bare_top["stress_status"] = "clean"
    u1 = evaluate_unified_patch_acceptance(bare_top)
    assert u1.strict_verified is False
    assert u1.stress_clean is False
    assert u1.stress_unattributed is True
    assert evaluate_protocols(bare_top)["P3_full_trusted_gate"] is False
    assert project_certificates([bare_top], source="b8")["strict_verified_count"] == 0

    # 2. Bare nested {"stress": {"status": "clean"}} without any structured fields
    bare_dict = _full_strict_certificate()
    bare_dict["stress"] = {"status": "clean"}
    u2 = evaluate_unified_patch_acceptance(bare_dict)
    assert u2.strict_verified is False
    assert u2.stress_clean is False
    assert evaluate_protocols(bare_dict)["P3_full_trusted_gate"] is False
    assert project_certificates([bare_dict], source="b8")["strict_verified_count"] == 0

    # 3. Historical sibling-unbound vs cryptographically bound separation
    hist = _full_strict_certificate()
    uh = evaluate_unified_patch_acceptance(hist)
    assert uh.strict_verified is True
    assert uh.stress_binding_strength == STRESS_BINDING_HISTORICAL_UNBOUND
    assert uh.strict_verified_cryptographically_bound is False

    bound = _full_strict_certificate()
    bound["stress"]["identity_binding"] = {
        "schema": "stress-identity-binding/1",
        "task_id": "task-demo",
        "candidate_id": "arvo:demo",
        "verification_run_id": "obs-run-1",
        "patch_sha256": _A,
        "patched_build_sha256": _D,
        "suite_identity_sha256": _E,
        "observation_manifest_sha256": _F,
        "producer_id": "patch-stress-tester",
    }
    ub = evaluate_unified_patch_acceptance(bound)
    assert ub.strict_verified is True
    assert ub.stress_binding_strength == STRESS_BINDING_CRYPTOGRAPHIC
    assert ub.strict_verified_cryptographically_bound is True

