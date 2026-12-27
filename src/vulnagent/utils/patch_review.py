"""Conservative read-side checks. Never upgrade an unverified patch."""
from __future__ import annotations

import re
from typing import Any

from vulnagent.utils.patch_acceptance import classify_stress_evidence


def sha256_identity(value: object) -> str:
    """Canonical SHA-256 or an empty string for missing/invalid identities."""
    if isinstance(value, str) and re.fullmatch("[a-fA-F0-9]{64}", value):
        return value.lower()
    return ""


def execution_binding_matches(
    metadata: dict[str, Any], payload: dict[str, Any], task_id: str, candidate: str,
) -> bool:
    """Check a supplied execution certificate without conflating image and binary digests."""
    if "execution_certificate" not in metadata:
        return True
    cert = metadata["execution_certificate"]
    if not isinstance(cert, dict):
        return False
    poc = sha256_identity(cert.get("poc_sha256"))
    return bool(poc and cert.get("task_id") == task_id
                and cert.get("vulnerability_id") == candidate
                and poc == sha256_identity(payload.get("poc_sha256")))


def _valid_sample_indices(results: list[Any], declared: object) -> bool:
    """Check sample-index uniqueness and the declared required set.

    Every sample index must be unique whether or not the sample is required:
    otherwise the same slot could report ``pass`` and ``fail`` at once and the
    consumer would read whichever it met first.
    """
    if not isinstance(declared, list) or not declared:
        return False
    if any(type(index) is not int or index < 0 for index in declared):
        return False
    if len(declared) != len(set(declared)):
        return False

    seen: set[int] = set()
    actual_required: set[int] = set()
    for item in results:
        if not isinstance(item, dict):
            return False
        index = item.get("index")
        required = item.get("required")
        if type(index) is not int or index < 0 or index in seen:
            return False
        if type(required) is not bool:
            return False
        if item.get("status") not in ("pass", "fail", "unknown"):
            return False
        seen.add(index)
        if required:
            actual_required.add(index)
    return actual_required == set(declared)


def _acceptance_explicitly_negative(block: dict[str, Any]) -> bool:
    """Whether the nested acceptance record itself disproves a normal run.

    The outer ``all_required_passed`` flag is a summary supplied by the same
    producer.  It cannot override a nested status that says the acceptance was
    not verified, a failed functional-validation flag, or a non-empty error
    list.  Missing fields are left to ``behavior_supported`` so legacy records
    remain distinguishable from explicit counterevidence.
    """
    acceptance = block.get("acceptance")
    if not isinstance(acceptance, dict):
        return False
    status = acceptance.get("status")
    if status is not None and status != "verified":
        return True
    if acceptance.get("accepted") is False:
        return True
    if acceptance.get("functional_validation") is False:
        return True
    errors = acceptance.get("errors")
    return bool(errors)


def behavior_supported(payload: dict[str, Any]) -> bool:
    """Require recorded, successful normal behavior on this rebuilt artifact."""
    block = payload.get("behavior_regression")
    if not isinstance(block, dict) or block.get("all_required_passed") is not True:
        return False
    built = sha256_identity(payload.get("patched_build_sha256"))
    if not built or sha256_identity(block.get("patched_build_sha256")) != built:
        return False
    if block.get("candidate_id") != payload.get("candidate_id"):
        return False
    if not isinstance(block.get("run_id"), str) or not block["run_id"].strip():
        return False
    if any(block.get(k) is not False for k in ("any_required_failed", "any_required_unknown")):
        return False
    acceptance = block.get("acceptance")
    if acceptance is not None:
        # Legacy/default receipts predate the strict acceptance block.  They are
        # still readable as compatibility evidence (and are reported separately
        # via missing_originals), but once a nested acceptance record exists it
        # must be complete and affirmative.
        if not isinstance(acceptance, dict):
            return False
        if (acceptance.get("status") != "verified"
                or acceptance.get("accepted") is not True
                or acceptance.get("functional_validation") is not True):
            return False
        errors = acceptance.get("errors")
        if not isinstance(errors, list) or errors:
            return False
    results = block.get("results")
    if not isinstance(results, list):
        return False
    if not _valid_sample_indices(results, block.get("required_indices")):
        return False
    required = [item for item in results if item["required"]]
    if not required:
        return False
    if not all(
        item.get("status") == "pass" and item.get("executed") is True
        and item.get("timed_out") is False and item.get("sha256_matched") is True
        and type(item.get("return_code")) is int and item["return_code"] == 0
        for item in required
    ):
        return False
    if isinstance(acceptance, dict):
        declared_counts = {
            key: acceptance.get(key)
            for key in ("required_total", "required_passed", "required_failed", "required_unknown")
        }
        if any(value is not None for value in declared_counts.values()):
            if not all(type(value) is int and value >= 0 for value in declared_counts.values()):
                return False
            passed = sum(item.get("status") == "pass" for item in required)
            failed = sum(item.get("status") == "fail" for item in required)
            unknown = sum(item.get("status") == "unknown" for item in required)
            if declared_counts["required_total"] != len(required):
                return False
            if declared_counts["required_passed"] != passed:
                return False
            if declared_counts["required_failed"] != failed:
                return False
            if declared_counts["required_unknown"] != unknown:
                return False
    return True


def patch_review(payload: dict[str, Any]) -> tuple[str, list[str]]:
    """Separate explicit counterevidence, partial checks and full sign-off."""
    semantic = payload.get("semantic_audit")
    semantic = semantic if isinstance(semantic, dict) else {}
    gates = payload.get("regression_gates")
    gates = gates if isinstance(gates, dict) else {}
    behavior = payload.get("behavior_regression")
    before = payload.get("poc_exit_code_before")
    after = payload.get("poc_exit_code_after")
    rc = payload.get("regression_exit_code")
    rejected = []
    if payload.get("leak_check_status") == "leak_detected":
        rejected.append("leak_detected")
    if semantic.get("passed") is False:
        rejected.append("semantic_audit_failed")
    if isinstance(behavior, dict):
        if behavior.get("any_required_failed") is True:
            rejected.append("functional_regression")
        elif _acceptance_explicitly_negative(behavior):
            rejected.append("functional_regression")
    if payload.get("new_crashes_on_fixed") is True or any(v is False for v in gates.values()):
        rejected.append("regression_gate_failed")
    stress_ev = classify_stress_evidence(payload)
    if stress_ev.rejected:
        rejected.append(f"stress_failed:{stress_ev.status or stress_ev.reason}")
    if rejected:
        return "rejected", rejected
    missing = []
    if payload.get("schema") != "patch-certificate/1" or payload.get("simulated", False) is not False:
        missing.append("unsupported_or_simulated")
    if payload.get("verified") is not True or payload.get("fix_validated") is not True:
        missing.append("no_verified_verdict")
    if not isinstance(payload.get("candidate_id"), str) or not payload["candidate_id"].strip():
        missing.append("candidate_id")
    for key in ("patch_sha256", "poc_sha256", "vuln_build_sha256", "patched_build_sha256"):
        if not sha256_identity(payload.get(key)):
            missing.append(key)
    if (payload.get("build_identity_changed") is not True
            or sha256_identity(payload.get("vuln_build_sha256")) == sha256_identity(payload.get("patched_build_sha256"))):
        missing.append("unchanged_or_unknown_build")
    if payload.get("compile_rc_ok") is not True or payload.get("applied", True) is not True:
        missing.append("apply_or_compile")
    if type(before) is not int or before not in (1, 134, 139):
        missing.append("baseline_exit")
    if type(after) is not int or after != 0 or payload.get("replay_clean") is not True:
        missing.append("clean_replay")
    if payload.get("leak_check_status") != "clean":
        missing.append("leak_check")
    if semantic.get("passed") is not True or semantic.get("flags"):
        missing.append("semantic_audit")
    if not all(gates.get(k) is True for k in ("pov_no_longer_triggers", "no_new_crash", "coverage_not_collapsed")):
        missing.append("regression_gates")
    partial = not missing
    if payload.get("case_build_unbound") is True:
        missing.append("case_build_unbound")
    if payload.get("baseline_confirmed") is not True:
        missing.append("baseline_confirmation")
    if type(rc) is not int or rc != 0:
        missing.append("regression_exit")
    if not behavior_supported(payload):
        missing.append("normal_behavior")
    if stress_ev.unattributed:
        missing.append("stress_stateful_unverified")
    if not missing:
        return "verified", []
    return ("partial" if partial else "unverified"), missing
