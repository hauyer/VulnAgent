"""Machine-readable WCPV certificate schema and validator (``wcpv-certificate/1``)."""

from __future__ import annotations

import re
from typing import Any, Mapping

CERTIFICATE_SCHEMA = "wcpv-certificate/1"
CERTIFICATE_VERDICTS = (
    "ACCEPT_CERTIFIED",
    "ACCEPT_UNCERTIFIED_BUNDLE",
    "REJECT_WITNESSED_EXECUTABLE",
    "REJECT_WITNESSED_LEAK",
    "REJECT_WITNESSED_COVERAGE",
    "ABSTAIN_UNATTRIBUTED_WITNESS",
    "ABSTAIN_NONREPLAYABLE_WITNESS",
    "ABSTAIN_NEEDS_HUMAN",
    "REJECT_WITNESSED_UPSTREAM_DEFECT",
    "REJECT_POC_STILL_CRASHES",
    "REJECT_APPLY_FAILED",
    "REJECT_COMPILE_FAILED",
    "REJECT_OTHER_EXECUTION",
)

_REQUIRED_ACCEPT_CHECKS = (
    "applied",
    "compile_rc_ok",
    "build_identity_changed",
    "poc_exit_code_zero",
    "poc_after_clean",
    "functional_validation",
    "coverage_ok",
    "semantic_audit_passed",
    "receipt_build_match",
    "leak_clean",
    "stress_clean",
)

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def build_certificate(
    *,
    subject_kind: str,
    target_id: str,
    patch_sha256: str,
    verdict: str,
    witness: Mapping[str, Any] | None = None,
    acceptance_bundle: Mapping[str, Any] | None = None,
    note: str = "",
) -> dict[str, Any]:
    return {
        "schema": CERTIFICATE_SCHEMA,
        "subject": {
            "kind": subject_kind,
            "target_id": str(target_id),
            "patch_sha256": str(patch_sha256),
        },
        "verdict": str(verdict),
        "acceptance_bundle": dict(acceptance_bundle) if acceptance_bundle else None,
        "rejection_witness": dict(witness) if witness else None,
        "replay_command": (
            "python experiments/witness_carrying/replay_witness.py "
            f"--target-id {target_id} --patch-sha256 {patch_sha256} --record <record.json>"
        ),
        "note": note,
    }


def validate_certificate(certificate: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    if certificate.get("schema") != CERTIFICATE_SCHEMA:
        errors.append("bad_schema")
    subject = certificate.get("subject") or {}
    if not str(subject.get("target_id") or ""):
        errors.append("missing_target_id")
    if not _HEX64.match(str(subject.get("patch_sha256") or "")):
        errors.append("bad_patch_sha256")
    verdict = str(certificate.get("verdict") or "")
    if verdict not in CERTIFICATE_VERDICTS:
        errors.append(f"unknown_verdict:{verdict}")

    bundle = certificate.get("acceptance_bundle") or {}
    witness = certificate.get("rejection_witness") or {}
    if verdict == "ACCEPT_CERTIFIED":
        if not bundle.get("complete"):
            errors.append("accept_bundle_incomplete")
        for key in _REQUIRED_ACCEPT_CHECKS:
            if bundle.get(key) is not True:
                errors.append(f"accept_bundle_missing:{key}")
    if verdict in {
        "REJECT_WITNESSED_EXECUTABLE", "REJECT_WITNESSED_LEAK",
        "REJECT_WITNESSED_UPSTREAM_DEFECT",
    }:
        if not witness:
            errors.append("missing_rejection_witness")
        else:
            wtype = str(witness.get("witness_type") or "")
            if wtype not in {"executable_crash", "sanitizer_leak"}:
                errors.append(f"bad_witness_type:{wtype}")
            if not _HEX64.match(str(witness.get("witness_sha256") or "")):
                errors.append("bad_witness_sha256")
            if not isinstance(witness.get("witness_bytes"), int) or witness.get("witness_bytes") <= 0:
                errors.append("bad_witness_bytes")
            verification = str(witness.get("verification") or "")
            if "sha_match" not in verification:
                errors.append("witness_not_sha_verified")
    if verdict == "REJECT_WITNESSED_COVERAGE":
        if not witness:
            errors.append("missing_rejection_witness")
        else:
            coverage = witness.get("coverage") or {}
            ratio = coverage.get("ratio")
            if witness.get("witness_type") != "coverage_gap" or not isinstance(ratio, (int, float)):
                errors.append("missing_coverage_metrics")
            elif float(ratio) >= 0.9:
                errors.append("coverage_not_collapsed")
    if verdict == "ABSTAIN_UNATTRIBUTED_WITNESS":
        if not witness or witness.get("witness_type") != "unattributed_executable_crash":
            errors.append("expected_unattributed_executable_witness")
        if not str(witness.get("attribution") or "").startswith("stateful_unverified"):
            # witness attr may be stored in bucket field; accept either.
            if str(witness.get("bucket") or "") != "stateful_unverified":
                errors.append("missing_stateful_unverified_attribution")
    if verdict == "ABSTAIN_NONREPLAYABLE_WITNESS":
        if not witness:
            errors.append("missing_log_witness")
        elif witness.get("replayable_input_available") is not False:
            errors.append("nonreplayable_witness_must_declare_no_input")
    if verdict == "ABSTAIN_NEEDS_HUMAN":
        if witness and witness.get("witness_type") not in {None, "none"}:
            errors.append("abstain_should_not_have_execution_witness")
    return errors


__all__ = [
    "CERTIFICATE_SCHEMA",
    "CERTIFICATE_VERDICTS",
    "build_certificate",
    "validate_certificate",
]