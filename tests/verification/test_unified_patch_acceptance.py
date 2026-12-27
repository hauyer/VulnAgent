"""Cross-entrypoint tests for the unified trusted patch acceptance kernel.

Verifies that:
  1. ``patch_protocol_evaluator.evaluate_protocols``,
     ``report.patch_certificates.project_certificates``,
     ``verification.patch_port.ContainerPatchVerificationAdapter``, and
     ``utils.patch_acceptance.evaluate_unified_patch_acceptance`` produce 100%
     identical ``strict_verified`` verdicts on the same record.
  2. Missing stress, ``unavailable`` stress, ``introduced_regression``,
     ``bandaid_patch_bypassed``, ``stateful_unverified_regression``, missing
     behavior receipt, or build/receipt SHA-256 mismatch NEVER obtain
     ``strict_verified=True`` (0% false strict acceptance).
  3. Exit-code-only behavioral regression is explicitly distinguished from
     semantic functional validation via ``behavior_validation_tier``.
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
    VALIDATION_TIER_EXIT_CODE_ONLY,
    VALIDATION_TIER_SEMANTIC,
    evaluate_unified_patch_acceptance,
)
from vulnagent.utils.patch_review import patch_review
from vulnagent.verification.patch_generator import PatchResult
from vulnagent.verification.patch_port import ContainerPatchVerificationAdapter
from vulnagent.verification.patch_protocol_evaluator import evaluate_protocols

_A = "a" * 64
_B = "b" * 64
_C = "c" * 64
_D = "d" * 64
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


@pytest.mark.parametrize(
    "case_name, mutator, expected_strict, expected_review",
    [
        ("full_clean", lambda r: None, True, "verified"),
        (
            "clean_with_preexisting_note",
            lambda r: r["stress"].update(
                status="clean_with_preexisting_note",
                layer_b={"crashed": True},
                differential={"attribution": "preexisting_unrelated_bug"},
            ),
            True,
            "verified",
        ),
        ("missing_stress", lambda r: r.pop("stress", None), False, "verified"),
        (
            "stress_unavailable",
            lambda r: r["stress"].update(status="unavailable"),
            False,
            "verified",
        ),
        (
            "stress_introduced_regression",
            lambda r: r["stress"].update(
                status="introduced_regression",
                layer_b={"crashed": True},
                differential={"attribution": "introduced_regression"},
            ),
            False,
            "rejected",
        ),
        (
            "stress_bandaid_bypassed",
            lambda r: r["stress"].update(
                status="bandaid_patch_bypassed",
                variants_crashed=2,
                bypassed_variants=[{"name": "v1", "crashed": True}],
            ),
            False,
            "rejected",
        ),
        (
            "stress_stateful_unverified",
            lambda r: r["stress"].update(
                status="stateful_unverified_regression",
                layer_b={"crashed": True},
                differential={"attribution": "stateful_unverified_regression"},
            ),
            False,
            "partial",
        ),
        (
            "stress_patch_ineffective",
            lambda r: r["stress"].update(status="patch_ineffective"),
            False,
            "rejected",
        ),
        (
            "missing_behavior_receipt",
            lambda r: (
                r["behavior_regression"].pop("acceptance", None),
                r["behavior_regression"].pop("functional_validation", None),
            ),
            False,
            "verified",
        ),
        (
            "receipt_build_mismatch",
            lambda r: r["behavior_regression"].update(patched_build_sha256=_A),
            False,
            "partial",
        ),
        (
            "coverage_collapsed",
            lambda r: (
                r.update(ft_fixed=100),
                r["regression_gates"].update(coverage_not_collapsed=False),
            ),
            False,
            "rejected",
        ),
        (
            "leak_detected",
            lambda r: r.update(leak_check_status="leak_detected"),
            False,
            "rejected",
        ),
    ],
)
def test_cross_entrypoint_strict_acceptance_agreement(
    case_name: str,
    mutator,
    expected_strict: bool,
    expected_review: str,
) -> None:
    record = _full_strict_certificate()
    mutator(record)

    unified = evaluate_unified_patch_acceptance(record)
    protocols = evaluate_protocols(record)
    projected = project_certificates([copy.deepcopy(record)], source=case_name)
    row = projected["certificates"][0]
    report_strict = row["acceptance_projection"]["current_acceptance"]["strict_verified"]
    review_status, _ = patch_review(record)

    # 100% agreement across all entrypoints
    assert unified.strict_verified is expected_strict, case_name
    assert protocols["P3_full_trusted_gate"] is expected_strict, case_name
    assert report_strict is expected_strict, case_name
    assert (projected["strict_verified_count"] == 1) is expected_strict, case_name
    assert review_status == expected_review, case_name

    # Round-trip through read_patch_block preserves strict counts without drift
    read_back = read_patch_block(projected)
    assert read_back["strict_verified_count"] == projected["strict_verified_count"]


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
