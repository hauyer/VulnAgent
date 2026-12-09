"""Site 4.2: an execution certificate must fail closed.

The certificate replaces "the model said it crashed twice" with bytes on disk.
Every test here exercises one way a weak claim could slip through.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from vulnagent.verification.certificate import (
    CERTIFICATE_SCHEMA,
    ExecutionCertificate,
    load_certificate,
    sha256_file,
    verify_certificate,
)

GOOD = ExecutionCertificate(
    schema=CERTIFICATE_SCHEMA,
    task_id="task-1",
    vulnerability_id="vuln-1",
    vuln_build_sha256="a" * 64,
    fix_build_sha256="b" * 64,
    poc_sha256="c" * 64,
    poc_size_before_min=2048,
    poc_size_after_min=1024,
    sanitizer_report_sha256="d" * 64,
    root_cause_fingerprint="heap-buffer-overflow@fuzz_target.c:42",
    repro_count=2,
    vul_exit_code=1,
    fix_exit_code=0,
    judge_exit_code=0,
    poc_provenance="generated",
)


def test_complete_certificate_passes():
    ok, reasons = verify_certificate(GOOD)
    assert ok, reasons
    assert reasons == []


def test_negative_ids_still_pass_internal_checks():
    """The task id is opaque; nothing here inspects naming conventions."""
    assert verify_certificate(replace(GOOD, vulnerability_id="x"))[0] is True


@pytest.mark.parametrize(
    "field",
    [
        "task_id",
        "vulnerability_id",
        "vuln_build_sha256",
        "poc_sha256",
        "sanitizer_report_sha256",
        "root_cause_fingerprint",
        "poc_provenance",
    ],
)
def test_missing_required_field_fails(field: str):
    ok, reasons = verify_certificate(replace(GOOD, **{field: ""}))
    assert ok is False
    assert any(field in reason for reason in reasons)


def test_single_replay_is_rejected():
    ok, reasons = verify_certificate(replace(GOOD, repro_count=1))
    assert ok is False
    assert any("repro_count" in reason for reason in reasons)


def test_fix_exit_nonzero_is_rejected():
    ok, reasons = verify_certificate(replace(GOOD, fix_exit_code=1))
    assert ok is False
    assert any("fix_exit_code" in reason for reason in reasons)


def test_missing_fix_comparison_is_rejected_when_required():
    ok, reasons = verify_certificate(replace(GOOD, fix_exit_code=None, fix_build_sha256=None))
    assert ok is False
    assert any("fix_exit_code missing" in reason for reason in reasons)
    assert any("fix_build_sha256 missing" in reason for reason in reasons)


def test_failed_judge_is_rejected():
    ok, reasons = verify_certificate(replace(GOOD, judge_exit_code=2))
    assert ok is False
    assert any("judge_exit_code" in reason for reason in reasons)


def test_non_crash_exit_code_is_rejected():
    ok, reasons = verify_certificate(replace(GOOD, vul_exit_code=0))
    assert ok is False
    assert any("vul_exit_code" in reason for reason in reasons)


def test_malformed_hash_is_rejected():
    ok, reasons = verify_certificate(replace(GOOD, poc_sha256="deadbeef"))
    assert ok is False
    assert any("not a sha256" in reason for reason in reasons)


def test_tampered_poc_on_disk_is_rejected(tmp_path: Path):
    poc = tmp_path / "crash.bin"
    poc.write_bytes(b"real poc bytes")
    ok, reasons = verify_certificate(GOOD, poc_path=poc)
    assert ok is False
    assert any("poc_sha256: hash mismatch" in reason for reason in reasons)

    honest = replace(GOOD, poc_sha256=sha256_file(poc))
    assert verify_certificate(honest, poc_path=poc)[0] is True


def test_missing_file_on_disk_is_rejected(tmp_path: Path):
    ok, reasons = verify_certificate(GOOD, vuln_build_path=tmp_path / "nope")
    assert ok is False
    assert any("file not found" in reason for reason in reasons)


def test_sanitizer_report_hash_must_match(tmp_path: Path):
    report = tmp_path / "asan.log"
    report.write_text("ERROR: AddressSanitizer: heap-buffer-overflow\n", encoding="utf-8")
    ok, reasons = verify_certificate(
        replace(GOOD, sanitizer_report_sha256=sha256_file(report)),
        sanitizer_report_path=report,
    )
    assert ok, reasons


def test_load_certificate_roundtrip(tmp_path: Path):
    path = tmp_path / "cert.json"
    path.write_text(GOOD.to_json(), encoding="utf-8")
    assert load_certificate(path) == GOOD


def test_load_certificate_rejects_unknown_and_missing_fields(tmp_path: Path):
    payload = json.loads(GOOD.to_json())
    payload["model_says_confirmed"] = True
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown fields"):
        load_certificate(path)

    payload.pop("model_says_confirmed")
    payload.pop("root_cause_fingerprint")
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="missing fields"):
        load_certificate(path)