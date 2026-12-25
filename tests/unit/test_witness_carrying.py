"""Unit tests for the WCPV witness-carrying patch verification tooling."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from experiments.witness_carrying import chain_audit
from experiments.witness_carrying import upstream_abstain
from experiments.witness_carrying import witness_audit
from experiments.witness_carrying.certificate import build_certificate, validate_certificate
from experiments.witness_carrying.replay_witness import classify_replay_output


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _base_record(tmp_path: Path, **overrides):
    record = {
        "schema": "patch-protocol-eval/1",
        "status": "completed",
        "target_id": "t1",
        "patch_sha256": "a" * 64,
        "protocols": {"P1_poc_only": True, "P2_poc_plus_functional": True, "P3_full_trusted_gate": False},
        "checks": {"applied": True, "compile_rc_ok": True},
        "protocol_gap": {"bucket": "variant_bypass"},
        "stress": {},
        "paths": {
            "run_dir": str(tmp_path / "run"),
            "validator_dir": str(tmp_path / "run" / "validator"),
            "stress": str(tmp_path / "run" / "stress.json"),
            "record": str(tmp_path / "record.json"),
        },
    }
    record.update(overrides)
    return record


def test_extract_base64_crash_unit() -> None:
    data = b"\x01\x02crash"
    tail = "noise\nBase64: " + base64.b64encode(data).decode() + "\nend"
    assert witness_audit.extract_base64_crash_unit(tail) == data
    assert witness_audit.extract_base64_crash_unit("no base64 here") is None


def test_classify_false_accept_base64_and_materialize(tmp_path: Path) -> None:
    data = b"\x00\x01\xffwitness"
    sha = _sha(data)
    record = _base_record(tmp_path)
    record["stress"] = {
        "layer_b": {
            "crashed": True,
            "crash_unit_sha256": sha,
            "crash_unit_bytes": len(data),
            "log_tail": f"SUMMARY: AddressSanitizer: heap-buffer-overflow /x.c:1 in foo\nBase64: {base64.b64encode(data).decode()}",
        }
    }
    out_root = tmp_path / "out"
    result = witness_audit.classify_false_accept(
        record, repo_root=tmp_path, out_root=out_root, materialize=True)
    assert result["witness_type"] == "executable_crash"
    assert result["verification"] == "log_base64_sha_match"
    assert result["witness_sha256"] == sha
    assert result["witness_bytes"] == len(data)
    assert "heap-buffer-overflow" in result["signature"]
    material = tmp_path / result["material_path"]
    assert material.is_file() and material.read_bytes() == data


def test_classify_false_accept_persisted_file(tmp_path: Path) -> None:
    data = b"persisted-bytes"
    sha = _sha(data)
    run_dir = tmp_path / "run"
    (run_dir / "warm-ws").mkdir(parents=True)
    (run_dir / "warm-ws" / "stress_patched_single.bin").write_bytes(data)
    record = _base_record(tmp_path, stress={
        "layer_b": {
            "crashed": True,
            "crash_unit_sha256": sha,
            "crash_unit_bytes": len(data),
            "log_tail": "SUMMARY: AddressSanitizer: heap-use-after-free /x.c:2 in bar",
        }
    })
    result = witness_audit.classify_false_accept(record, repo_root=tmp_path)
    assert result["witness_type"] == "executable_crash"
    assert result["verification"] == "persisted_file_sha_match"
    assert result["refs"][0]["kind"] == "persisted_file"


def test_classify_false_accept_leak_witness(tmp_path: Path) -> None:
    validator = tmp_path / "run" / "validator"
    validator.mkdir(parents=True)
    poc = b"leak-poc"
    (validator / "poc.bin").write_bytes(poc)
    (validator / "leak_poc.log").write_text(
        "==1==ERROR: LeakSanitizer: detected memory leaks\nSUMMARY: AddressSanitizer: 20 byte(s) leaked in 1 allocation(s).\n",
        encoding="utf-8")
    record = _base_record(
        tmp_path,
        protocol_gap={"bucket": "leak_detected"},
        poc_sha256=_sha(poc),
    )
    result = witness_audit.classify_false_accept(record, repo_root=tmp_path)
    assert result["witness_type"] == "sanitizer_leak"
    assert result["verification"] == "leak_poc_sha_match"
    assert result["witness_sha256"] == _sha(poc)
    assert "leaked" in result["signature"]


def test_classify_false_accept_coverage_gap(tmp_path: Path) -> None:
    record = _base_record(
        tmp_path,
        protocol_gap={"bucket": "coverage_collapsed"},
        checks={"applied": True, "compile_rc_ok": True, "ft_baseline": 637, "ft_fixed": 173},
    )
    result = witness_audit.classify_false_accept(record, repo_root=tmp_path)
    assert result["witness_type"] == "coverage_gap"
    assert result["coverage"] == {"ft_baseline": 637, "ft_fixed": 173, "ratio": 0.271586}
    assert result["verification"] == "coverage_metrics_present"


def test_stateful_unverified_is_abstain_not_reject(tmp_path: Path) -> None:
    data = b"stateful-crash"
    sha = _sha(data)
    run_dir = tmp_path / "run"
    (run_dir / "warm-ws").mkdir(parents=True)
    (run_dir / "warm-ws" / "stress_patched_single.bin").write_bytes(data)
    record = _base_record(
        tmp_path,
        protocol_gap={"bucket": "stateful_unverified"},
        stress={"layer_b": {
            "crashed": True, "crash_unit_sha256": sha, "crash_unit_bytes": len(data),
            "log_tail": "SUMMARY: AddressSanitizer: heap-use-after-free /x.c:3 in stateful",
        }},
    )
    classified = witness_audit.classify_record_verdict(record, repo_root=tmp_path)
    assert classified["verdict"] == "ABSTAIN_UNATTRIBUTED_WITNESS"
    assert classified["witness"]["witness_type"] == "unattributed_executable_crash"
    cert = build_certificate(
        subject_kind="table1_p1_false_accept",
        target_id="t1",
        patch_sha256="a" * 64,
        verdict=classified["verdict"],
        witness=classified["witness"],
    )
    assert validate_certificate(cert) == []


def test_acceptance_bundle_and_accept_certificate(tmp_path: Path) -> None:
    checks = {key: True for key in witness_audit.ACCEPTANCE_BUNDLE_CHECKS}
    record = _base_record(
        tmp_path,
        protocols={"P1_poc_only": True, "P2_poc_plus_functional": True, "P3_full_trusted_gate": True},
        checks=checks,
    )
    bundle = witness_audit.acceptance_bundle(record)
    assert bundle["complete"] is True
    classified = witness_audit.classify_record_verdict(record, repo_root=tmp_path)
    assert classified["verdict"] == "ACCEPT_CERTIFIED"
    cert = build_certificate(
        subject_kind="table1",
        target_id="t1",
        patch_sha256="a" * 64,
        verdict=classified["verdict"],
        acceptance_bundle=bundle,
    )
    assert validate_certificate(cert) == []

    # One missing positive check must fail closed.
    checks2 = dict(checks)
    checks2["leak_clean"] = False
    record2 = dict(record)
    record2["checks"] = checks2
    assert witness_audit.acceptance_bundle(record2)["complete"] is False
    assert witness_audit.classify_record_verdict(record2, repo_root=tmp_path)["verdict"] == "ACCEPT_UNCERTIFIED_BUNDLE"


def test_validate_certificate_rejects_missing_or_unverified_witness() -> None:
    missing = build_certificate(
        subject_kind="table1",
        target_id="t1",
        patch_sha256="a" * 64,
        verdict="REJECT_WITNESSED_EXECUTABLE",
        witness=None,
    )
    assert "missing_rejection_witness" in validate_certificate(missing)

    bad_verification = build_certificate(
        subject_kind="table1",
        target_id="t1",
        patch_sha256="a" * 64,
        verdict="REJECT_WITNESSED_EXECUTABLE",
        witness={
            "witness_type": "executable_crash",
            "verification": "trust_me",
            "witness_sha256": "b" * 64,
            "witness_bytes": 3,
        },
    )
    assert "witness_not_sha_verified" in validate_certificate(bad_verification)

    abstain = build_certificate(
        subject_kind="upstream_real_fix",
        target_id="t2",
        patch_sha256="c" * 64,
        verdict="ABSTAIN_NEEDS_HUMAN",
        witness=None,
    )
    assert validate_certificate(abstain) == []


def test_classify_replay_output() -> None:
    out = (
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x\n"
        "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/libplist/src/jplist.c:493:134 in parse_primitive\n"
    )
    result = classify_replay_output(1, out, expected=["heap-buffer-overflow", "parse_primitive"])
    assert result["sanitizer_detected"] is True
    assert result["returncode"] == 1
    assert "heap-buffer-overflow" in result["crash_kinds"]
    assert result["expected_matched"] is True
    clean = classify_replay_output(0, "plain exit 0", expected=["heap-buffer-overflow"])
    assert clean["sanitizer_detected"] is False
    assert clean["expected_matched"] is False


def test_upstream_abstain_analysis_synthetic(tmp_path: Path) -> None:
    data = b"xy"
    sha = _sha(data)
    entries = {}
    # Accepted P3 upstream fix with complete bundle
    checks = {key: True for key in witness_audit.ACCEPTANCE_BUNDLE_CHECKS}
    rec_accept = tmp_path / "accept.json"
    rec_accept.write_text(json.dumps({
        "target_id": "u1", "patch_sha256": "1" * 64,
        "protocols": {"P3_full_trusted_gate": True},
        "checks": checks,
    }), encoding="utf-8")
    entries["u1"] = {
        "target_id": "u1", "classification": "accepted_p3", "record_path": str(rec_accept),
        "protocols": {"P3_full_trusted_gate": True}, "semantic_audit_flags": [],
    }
    # Static-only false rejection
    rec_abstain = tmp_path / "abstain.json"
    rec_abstain.write_text(json.dumps({
        "target_id": "u2", "patch_sha256": "2" * 64,
        "protocols": {"P3_full_trusted_gate": False},
        "checks": {}, "semantic_audit_flags": ["early_return_stub"],
    }), encoding="utf-8")
    entries["u2"] = {
        "target_id": "u2", "classification": "verifier_false_rejection_semantic_audit",
        "record_path": str(rec_abstain), "protocols": {"P3_full_trusted_gate": False},
        "semantic_audit_flags": ["early_return_stub"],
    }
    # Genuine defect caught by stress with a base64 witness
    rec_defect = tmp_path / "defect.json"
    rec_defect.write_text(json.dumps({
        "target_id": "u3", "patch_sha256": "3" * 64,
        "protocols": {"P3_full_trusted_gate": False},
        "checks": {},
        "stress": {"layer_b": {
            "crashed": True,
            "crash_unit_sha256": sha,
            "crash_unit_bytes": len(data),
            "log_tail": "SUMMARY: AddressSanitizer: heap-buffer-overflow /x.c:1 in bug\nBase64: " + base64.b64encode(data).decode(),
        }},
        "paths": {"run_dir": str(tmp_path / "defect-run"), "stress": str(tmp_path / "defect-stress.json")},
    }), encoding="utf-8")
    entries["u3"] = {
        "target_id": "u3", "classification": "upstream_defect_caught_by_stress",
        "record_path": str(rec_defect), "protocols": {"P3_full_trusted_gate": False},
        "semantic_audit_flags": [],
    }
    table2 = {
        "entries": entries,
        "summary": {"P3_pass": 1, "frr_all": 2 / 3, "true_frr": 1 / 3, "true_frr_count": 1},
    }
    table2_path = tmp_path / "table2.json"
    table2_path.write_text(json.dumps(table2), encoding="utf-8")
    out_dir = tmp_path / "out"
    payload = upstream_abstain.analyze(table2_path=table2_path, out_dir=out_dir, repo_root=tmp_path)
    s = payload["summary"]
    assert s["upstream_total"] == 3
    assert s["wcpc_certified_accept"] == 1
    assert s["wcpc_abstain_needs_human"] == 1
    assert s["wcpc_reject_witnessed_upstream_defect"] == 1
    assert s["wcpc_silent_false_rejections"] == 0
    assert s["witnessed_defect_targets"] == ["u3"]
    assert (out_dir / "upstream_abstention.md").read_text(encoding="utf-8").startswith("# WCPV")


def test_chain_audit_synthetic(tmp_path: Path) -> None:
    multibug = tmp_path / "mb"
    s3 = tmp_path / "s3"
    (multibug / "round-1").mkdir(parents=True)
    (multibug / "round-2").mkdir(parents=True)
    (multibug / "round-3").mkdir(parents=True)
    (multibug / "round-4").mkdir(parents=True)
    (s3 / "65393_stateful" / "work" / "stress_crash").mkdir(parents=True)
    (multibug / "round-1" / "patch.diff").write_text("p1\n", encoding="utf-8")
    (multibug / "round-2" / "patch.diff").write_text("p2\n", encoding="utf-8")
    (multibug / "round-3" / "patch.diff").write_text("p3\n", encoding="utf-8")
    for rn in ("round-1", "round-2", "round-3"):
        (multibug / rn / "prompt.txt").write_text("prompt\n", encoding="utf-8")
        (multibug / rn / "poc_after.log").write_text("clean\n", encoding="utf-8")
    (multibug / "round-1" / "poc_before.log").write_text("__list_add\n", encoding="utf-8")
    (multibug / "round-1" / "poc_after.log").write_text(
        "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/quickjs/quickjs.c:1 in emit_goto\n", encoding="utf-8")
    (multibug / "round-1" / "poc.bin").write_bytes(b"poc")
    (multibug / "round-2" / "prompt.txt").write_text("carry emit_goto\n", encoding="utf-8")
    (multibug / "round-2" / "stress.json").write_text(json.dumps({
        "status": "bandaid_patch_bypassed", "variants_total": 24, "variants_crashed": 0,
        "layer_b": {"crashed": True, "log_tail": "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/quickjs/quickjs.c:2 in get_prev_opcode"},
    }), encoding="utf-8")
    (multibug / "round-3" / "prompt.txt").write_text("carry get_prev_opcode\n", encoding="utf-8")
    (multibug / "round-3" / "stress.json").write_text(json.dumps({
        "status": "bandaid_patch_bypassed", "variants_total": 24, "variants_crashed": 0,
        "layer_b": {"crashed": True, "log_tail": "SUMMARY: AddressSanitizer: heap-use-after-free /src/quickjs/quickjs.c:3 in find_own_property"},
    }), encoding="utf-8")
    unit = b"stateful-unit"
    (s3 / "65393_stateful" / "work" / "stress_crash" / "crash-abc").write_bytes(unit)
    (s3 / "65393_stateful" / "stress_v3.json").write_text(json.dumps({
        "status": "stateful_unverified_regression", "variants_total": 32, "variants_crashed": 0,
        "layer_b": {
            "crashed": True,
            "crash_unit_path": "stress_crash/crash-abc",
            "crash_unit_sha256": _sha(unit),
            "crash_unit_bytes": len(unit),
            "log_tail": "SUMMARY: AddressSanitizer: heap-use-after-free /src/quickjs/quickjs.c:4 in find_own_property",
        },
        "differential": {
            "attribution": "stateful_unverified_regression", "reason": "patched_corpus_crash_not_reproduced",
            "corpus_total": 32, "corpus_kept": 24, "patched_single_crashed": False, "patched_corpus_rc": 0,
        },
    }), encoding="utf-8")
    (multibug / "summary.json").write_text(json.dumps({
        "baseline_build_sha256": "b" * 64,
        "baseline_suite": {"ft_baseline": 3530},
        "rounds": [
            {"patch_sha256": _sha(b"p1\n"), "patched_build_sha256": "1" * 64, "poc_exit_code_after": 1},
            {"patch_sha256": _sha(b"p2\n"), "patched_build_sha256": "2" * 64, "poc_exit_code_after": 0},
            {"patch_sha256": _sha(b"p3\n"), "patched_build_sha256": "3" * 64, "poc_exit_code_after": 0},
        ],
        "verified": True, "strict_verified": False,
    }), encoding="utf-8")
    payload = chain_audit.audit(multibug_root=multibug, stress_v3_root=s3, out_dir=tmp_path / "out")
    assert payload["summary"]["rounds_audited"] == 3
    assert payload["summary"]["prompt_propagation"]["R1_witness_in_R2_prompt"] is True
    assert payload["summary"]["prompt_propagation"]["R2_witness_in_R3_prompt"] is True
    assert payload["summary"]["r3_input_replayable_file"] is True
    assert payload["summary"]["r3_certified_non_fix"] is False
    assert payload["rounds"][0]["witness"]["replayable_input_available"] is True
    assert payload["rounds"][1]["witness"]["replayable_input_available"] is False