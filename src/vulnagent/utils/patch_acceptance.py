"""Single source of truth for unified layered patch acceptance (P1/P2/P3).

This module is pure and dependency-free (it imports only the standard library
and :func:`vulnagent.utils.patch_review.sha256_identity`), so the verification
layer (``patch_protocol_evaluator.py``, ``patch_port.py``), the report
projection layer (``report/patch_certificates.py``), and API/CLI consumers all
execute the exact same strict-acceptance rules without crossing module
ownership boundaries.

Design invariants (fail-closed):
  * ``P1_poc_only``: diff applies, builds a new binary identity, PoC exits 0
    without sanitizer errors.
  * ``P2_poc_plus_functional``: P1 + verified functional behavior validation +
    no coverage collapse (libFuzzer ``ft_fixed >= 0.9 * ft_baseline`` or a
    validated ``per_file_behavior_suite``).
  * ``P3_full_trusted_gate`` / ``strict_verified``: P2 + passing semantic audit
    (no flags) + matching build/receipt SHA-256 identity + ``leak_check_status
    == "clean"`` + clean ``patch-stress`` verdict (``clean`` or strictly
    attributed ``clean_with_preexisting_note``).
  * Missing, ``unavailable``, unattributed (``stateful_unverified_regression``),
    or failed stress evidence NEVER yields ``strict_verified=True``.
  * Exit-code-only behavioral regression is tracked explicitly separately from
    semantic functional validation via ``behavior_validation_tier``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

__all__ = [
    "CLEAN_STRESS_STATUSES",
    "PREEXISTING_ATTRIBUTIONS",
    "REJECTED_STRESS_STATUSES",
    "UNATTRIBUTED_STRESS_STATUSES",
    "UNIFIED_PATCH_ACCEPTANCE_SCHEMA",
    "VALIDATION_TIER_EXIT_CODE_ONLY",
    "VALIDATION_TIER_MIXED",
    "VALIDATION_TIER_SEMANTIC",
    "VALIDATION_TIER_UNAVAILABLE",
    "StressEvidence",
    "UnifiedPatchAcceptance",
    "classify_stress_evidence",
    "evaluate_unified_patch_acceptance",
    "extract_stress_record",
    "resolve_behavior_validation_tier",
    "resolve_coverage_ok",
    "resolve_functional_validation",
    "resolve_missing_originals",
    "resolve_receipt_build_match",
    "stress_status_is_clean",
]

UNIFIED_PATCH_ACCEPTANCE_SCHEMA = "unified-patch-acceptance/1"

CLEAN_STRESS_STATUSES = frozenset({"clean", "clean_with_preexisting_note"})
REJECTED_STRESS_STATUSES = frozenset({
    "bandaid_patch_bypassed",
    "introduced_regression",
    "patch_ineffective",
})
UNATTRIBUTED_STRESS_STATUSES = frozenset({
    "stateful_unverified_regression",
})
PREEXISTING_ATTRIBUTIONS = frozenset({
    "preexisting_unrelated_bug",
    "preexisting_stateful_unrelated_bug",
})

VALIDATION_TIER_EXIT_CODE_ONLY = "exit_code_only"
VALIDATION_TIER_SEMANTIC = "semantic"
VALIDATION_TIER_MIXED = "mixed"
VALIDATION_TIER_UNAVAILABLE = "unavailable"

_SEMANTIC_ORACLE_KINDS = frozenset({
    "json_output",
    "xml_output",
    "image_output",
    "archive_output",
    "document_output",
    "data_transform",
    "cli_side_effect",
    "output_file",
    "protocol_response",
    "target_test_suite",
})

_SANITIZER_RE = re.compile(
    r"(ERROR: AddressSanitizer|ERROR: LeakSanitizer|"
    r"ERROR: UndefinedBehaviorSanitizer|runtime error:|SUMMARY: "
    r"(?:Address|Leak|UndefinedBehavior)Sanitizer)"
)
_HEX64_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_FAILED_BUILD_REASONS = (
    "build_identity_mismatch",
    "build_mismatch",
    "receipt_build_identity_mismatch",
)


def _sha256_id(value: object) -> str:
    if isinstance(value, str) and _HEX64_RE.fullmatch(value.strip()):
        return value.strip().lower()
    return ""


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _containers(record: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
    checks = _mapping(record.get("checks"))
    cert = _mapping(record.get("certificate"))
    return (dict(record), checks, cert)


def _pick(record: Mapping[str, Any], *names: str) -> Any:
    containers = _containers(record)
    for name in names:
        for box in containers:
            if name in box and box[name] is not None:
                return box[name]
    return None


def _reasons_set(record: Mapping[str, Any]) -> set[str]:
    for box in _containers(record):
        value = box.get("reasons")
        if isinstance(value, (list, tuple, set, frozenset)):
            return {str(item) for item in value}
    return set()


def extract_stress_record(
    record: Mapping[str, Any],
    *,
    stress: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Extract the stress payload from an explicit override or nested record."""
    if isinstance(stress, Mapping) and stress:
        return dict(stress)
    for box in _containers(record):
        for key in ("stress", "stress_record"):
            value = box.get(key)
            if isinstance(value, Mapping) and value:
                return dict(value)
    status = _pick(record, "stress_status")
    if isinstance(status, str) and status.strip():
        return {"status": status.strip()}
    return {}


@dataclass(frozen=True, slots=True)
class StressEvidence:
    """Normalized stress-test classification (fail-closed)."""

    present: bool
    status: str
    clean: bool
    rejected: bool
    unattributed: bool
    variant_bypass: bool
    layer_b_regression: bool
    attribution: str = ""
    reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "present": self.present,
            "status": self.status,
            "clean": self.clean,
            "rejected": self.rejected,
            "unattributed": self.unattributed,
            "variant_bypass": self.variant_bypass,
            "layer_b_regression": self.layer_b_regression,
            "attribution": self.attribution,
            "reason": self.reason,
        }


def classify_stress_evidence(
    record: Mapping[str, Any],
    *,
    stress: Mapping[str, Any] | None = None,
) -> StressEvidence:
    """Classify stress evidence strictly; missing/unavailable never pass."""
    payload = extract_stress_record(record, stress=stress)
    if not payload:
        return StressEvidence(
            present=False,
            status="missing",
            clean=False,
            rejected=False,
            unattributed=False,
            variant_bypass=False,
            layer_b_regression=False,
            reason="stress_evidence_missing",
        )

    status = str(payload.get("status") or "").strip()
    differential = _mapping(payload.get("differential"))
    attribution = str(differential.get("attribution") or "").strip()
    layer_b = _mapping(payload.get("layer_b"))

    crashed_val = payload.get("variants_crashed")
    variants_crashed = (
        int(crashed_val)
        if isinstance(crashed_val, (int, float)) and not isinstance(crashed_val, bool)
        else 0
    )
    bypassed = payload.get("bypassed_variants")
    has_bypassed = (
        isinstance(bypassed, Sequence)
        and not isinstance(bypassed, (str, bytes))
        and len(bypassed) > 0
    )
    variant_bypass = bool(
        status == "bandaid_patch_bypassed" or variants_crashed > 0 or has_bypassed
    )

    if variant_bypass:
        return StressEvidence(
            present=True,
            status=status or "bandaid_patch_bypassed",
            clean=False,
            rejected=True,
            unattributed=False,
            variant_bypass=True,
            layer_b_regression=False,
            attribution=attribution,
            reason="stress_variant_bypass",
        )

    if status == "patch_ineffective":
        return StressEvidence(
            present=True,
            status=status,
            clean=False,
            rejected=True,
            unattributed=False,
            variant_bypass=False,
            layer_b_regression=False,
            attribution=attribution,
            reason="patch_ineffective",
        )

    if status == "introduced_regression" or attribution == "introduced_regression":
        return StressEvidence(
            present=True,
            status=status or "introduced_regression",
            clean=False,
            rejected=True,
            unattributed=False,
            variant_bypass=False,
            layer_b_regression=True,
            attribution=attribution or "introduced_regression",
            reason="stress_layer_b_regression",
        )

    if (
        status == "stateful_unverified_regression"
        or attribution == "stateful_unverified_regression"
    ):
        return StressEvidence(
            present=True,
            status=status or "stateful_unverified_regression",
            clean=False,
            rejected=False,
            unattributed=True,
            variant_bypass=False,
            layer_b_regression=False,
            attribution=attribution or "stateful_unverified_regression",
            reason="stress_stateful_unverified",
        )

    if status == "clean_with_preexisting_note":
        if attribution and attribution not in PREEXISTING_ATTRIBUTIONS:
            return StressEvidence(
                present=True,
                status=status,
                clean=False,
                rejected=True,
                unattributed=False,
                variant_bypass=False,
                layer_b_regression=bool(layer_b.get("crashed") is True),
                attribution=attribution,
                reason="stress_preexisting_attribution_invalid",
            )
        return StressEvidence(
            present=True,
            status=status,
            clean=True,
            rejected=False,
            unattributed=False,
            variant_bypass=False,
            layer_b_regression=False,
            attribution=attribution,
            reason="",
        )

    if layer_b.get("crashed") is True:
        return StressEvidence(
            present=True,
            status=status or "introduced_regression",
            clean=False,
            rejected=True,
            unattributed=False,
            variant_bypass=False,
            layer_b_regression=True,
            attribution=attribution,
            reason="stress_layer_b_crashed",
        )

    if status == "clean":
        return StressEvidence(
            present=True,
            status="clean",
            clean=True,
            rejected=False,
            unattributed=False,
            variant_bypass=False,
            layer_b_regression=False,
            attribution=attribution,
            reason="",
        )

    return StressEvidence(
        present=True,
        status=status or "unavailable",
        clean=False,
        rejected=False,
        unattributed=False,
        variant_bypass=False,
        layer_b_regression=False,
        attribution=attribution,
        reason=f"stress_unavailable:{status or 'unknown'}",
    )


def stress_status_is_clean(
    record: Mapping[str, Any] | None,
    *,
    stress: Mapping[str, Any] | None = None,
) -> bool:
    """Authoritative stress-clean predicate shared by all entrypoints."""
    if record is None and stress is None:
        return False
    return classify_stress_evidence(record or {}, stress=stress).clean


def _behavior_block(record: Mapping[str, Any]) -> dict[str, Any]:
    for box in _containers(record):
        value = box.get("behavior_regression")
        if isinstance(value, Mapping):
            return dict(value)
    return {}


def _semantic_block(record: Mapping[str, Any]) -> dict[str, Any]:
    for box in _containers(record):
        value = box.get("semantic_audit")
        if isinstance(value, Mapping):
            return dict(value)
    return {}


def resolve_functional_validation(record: Mapping[str, Any]) -> bool:
    """True only when functional regression is affirmatively verified."""
    behavior = _behavior_block(record)
    if not behavior:
        return False
    if behavior.get("any_required_failed") is True:
        return False
    if behavior.get("any_required_unknown") is True:
        return False
    if behavior.get("all_required_passed") is False:
        return False
    if behavior.get("functional_validation") is False:
        return False

    acceptance = behavior.get("acceptance")
    if isinstance(acceptance, Mapping):
        if acceptance.get("status") != "verified":
            return False
        if acceptance.get("accepted") is not True:
            return False
        if acceptance.get("functional_validation") is not True:
            return False
        errors = acceptance.get("errors")
        if errors:
            return False
        return True

    return behavior.get("functional_validation") is True


def resolve_receipt_build_match(record: Mapping[str, Any]) -> bool:
    """Verify patched-build and behavior-receipt SHA-256 identity agreement."""
    reasons = _reasons_set(record)
    if any(r in reasons for r in _FAILED_BUILD_REASONS):
        return False

    behavior = _behavior_block(record)
    acceptance = _mapping(behavior.get("acceptance"))
    warm = _sha256_id(_pick(record, "warm_build_sha256"))
    patched = _sha256_id(_pick(record, "patched_build_sha256"))
    receipt = _sha256_id(behavior.get("patched_build_sha256"))
    acc_build = _sha256_id(acceptance.get("patched_build_sha256"))

    # Any observed SHA-256 disagreement is an immediate fail-closed rejection.
    present_digests = [d for d in (warm, patched, receipt, acc_build) if d]
    if len(set(present_digests)) > 1:
        return False

    explicit = _pick(record, "receipt_build_match")
    if isinstance(explicit, bool):
        return explicit

    return bool(patched and receipt and patched == receipt)


def resolve_coverage_ok(record: Mapping[str, Any]) -> bool:
    """Check non-collapsed coverage via libFuzzer features or per-file suite."""
    cert = _mapping(record.get("certificate"))
    gates = _mapping(record.get("regression_gates") or cert.get("regression_gates"))
    if gates.get("coverage_not_collapsed") is False:
        return False

    gate_mode = str(_pick(record, "coverage_gate_mode") or "").strip()
    if gate_mode == "per_file_behavior_suite":
        if _pick(record, "new_crashes_on_fixed") is True:
            return False
        reg_rc = _pick(record, "regression_exit_code")
        if _is_number(reg_rc) and int(reg_rc) != 0:
            return False
        return True

    base = _pick(record, "ft_baseline")
    fixed = _pick(record, "ft_fixed")
    if not (_is_number(base) and _is_number(fixed)):
        return False
    return float(fixed) >= 0.9 * float(base)


def resolve_behavior_validation_tier(record: Mapping[str, Any]) -> str:
    """Explicitly separate exit-code-only checks from semantic oracles."""
    behavior = _behavior_block(record)
    if not behavior:
        return VALIDATION_TIER_UNAVAILABLE

    explicit = str(behavior.get("validation_tier") or "").strip().lower()
    if explicit in {
        VALIDATION_TIER_SEMANTIC,
        VALIDATION_TIER_MIXED,
        VALIDATION_TIER_EXIT_CODE_ONLY,
        VALIDATION_TIER_UNAVAILABLE,
    }:
        return explicit

    oracle_types: list[str] = []
    raw_types = behavior.get("oracle_types")
    if isinstance(raw_types, (list, tuple)):
        oracle_types.extend(str(item).strip().lower() for item in raw_types if item)

    results = behavior.get("results")
    if isinstance(results, list):
        for item in results:
            if not isinstance(item, Mapping):
                continue
            if item.get("required") is False:
                continue
            ot = str(item.get("oracle_type") or "").strip().lower()
            if not ot and isinstance(item.get("oracle"), Mapping):
                ot = str(
                    item["oracle"].get("oracle_type")
                    or item["oracle"].get("kind")
                    or ""
                ).strip().lower()
            if ot:
                oracle_types.append(ot)

    if oracle_types:
        has_semantic = any(k in _SEMANTIC_ORACLE_KINDS for k in oracle_types)
        has_exit_only = any(k == "exit_code" for k in oracle_types)
        if has_semantic and not has_exit_only:
            return VALIDATION_TIER_SEMANTIC
        if has_semantic and has_exit_only:
            return VALIDATION_TIER_MIXED
        return VALIDATION_TIER_EXIT_CODE_ONLY

    if resolve_functional_validation(record):
        # Legacy receipts without explicit oracle metadata came from
        # ArvoSuite exit_code=[0] checks; never promote them to "semantic".
        return VALIDATION_TIER_EXIT_CODE_ONLY
    return VALIDATION_TIER_UNAVAILABLE


def _poc_after_clean(record: Mapping[str, Any]) -> bool:
    explicit = _pick(record, "poc_after_clean")
    if isinstance(explicit, bool):
        return explicit
    poc_after = _pick(record, "poc_after")
    if isinstance(poc_after, str):
        return bool(poc_after.strip()) and not _SANITIZER_RE.search(poc_after)
    sanitizer = _pick(record, "poc_after_sanitizer")
    if isinstance(sanitizer, bool):
        return not sanitizer
    replay_clean = _pick(record, "replay_clean")
    if isinstance(replay_clean, bool):
        return replay_clean
    return False


def resolve_missing_originals(
    record: Mapping[str, Any],
    *,
    stress: Mapping[str, Any] | None = None,
) -> tuple[str, ...]:
    """List original artifacts missing or unverified for strict acceptance."""
    missing: list[str] = []
    for field_name in (
        "certificate_path",
        "evidence_id",
        "patch_sha256",
        "poc_sha256",
        "vuln_build_sha256",
        "patched_build_sha256",
    ):
        value = _pick(record, field_name)
        if not isinstance(value, str) or not value.strip():
            missing.append(field_name)

    behavior = _behavior_block(record)
    acceptance = behavior.get("acceptance") if isinstance(behavior, Mapping) else None
    if not (
        isinstance(acceptance, Mapping)
        and acceptance.get("status") == "verified"
        and acceptance.get("accepted") is True
        and acceptance.get("functional_validation") is True
    ):
        missing.append("behavior_receipt")

    if isinstance(acceptance, Mapping):
        errors = acceptance.get("errors")
        if isinstance(errors, list):
            for error in errors:
                text = str(error)
                if "input" in text and "observation_input" not in missing:
                    missing.append("observation_input")
                elif "output" in text and "observation_output" not in missing:
                    missing.append("observation_output")
                elif "log" in text and "observation_log" not in missing:
                    missing.append("observation_log")

    if not resolve_receipt_build_match(record):
        missing.append("receipt_build_match")

    stress_ev = classify_stress_evidence(record, stress=stress)
    if not stress_ev.clean:
        missing.append("stress_test")

    return tuple(missing)


@dataclass(frozen=True, slots=True)
class UnifiedPatchAcceptance:
    """Canonical layered patch acceptance verdict shared by all entrypoints."""

    p1_poc_only: bool
    p2_poc_plus_functional: bool
    p3_full_trusted_gate: bool
    strict_verified: bool
    current_verdict: str
    stress_status: str
    stress_clean: bool
    stress_rejected: bool
    stress_unattributed: bool
    receipt_build_match: bool
    functional_validation: bool
    behavior_validation_tier: str
    coverage_ok: bool
    semantic_audit_passed: bool
    leak_clean: bool
    missing_originals: tuple[str, ...]
    rejection_reasons: tuple[str, ...]
    schema: str = UNIFIED_PATCH_ACCEPTANCE_SCHEMA

    def protocols_dict(self) -> dict[str, bool]:
        return {
            "P1_poc_only": self.p1_poc_only,
            "P2_poc_plus_functional": self.p2_poc_plus_functional,
            "P3_full_trusted_gate": self.p3_full_trusted_gate,
        }

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "protocols": self.protocols_dict(),
            "strict_verified": self.strict_verified,
            "current_verdict": self.current_verdict,
            "stress_status": self.stress_status,
            "stress_clean": self.stress_clean,
            "stress_rejected": self.stress_rejected,
            "stress_unattributed": self.stress_unattributed,
            "receipt_build_match": self.receipt_build_match,
            "functional_validation": self.functional_validation,
            "behavior_validation_tier": self.behavior_validation_tier,
            "coverage_ok": self.coverage_ok,
            "semantic_audit_passed": self.semantic_audit_passed,
            "leak_clean": self.leak_clean,
            "missing_originals": list(self.missing_originals),
            "rejection_reasons": list(self.rejection_reasons),
        }


def evaluate_unified_patch_acceptance(
    record: Mapping[str, Any],
    *,
    stress: Mapping[str, Any] | None = None,
) -> UnifiedPatchAcceptance:
    """Compute the single canonical P1/P2/P3 and ``strict_verified`` verdict."""
    simulated = _pick(record, "simulated")
    binding_error = _pick(record, "binding_error")
    review_status = str(record.get("review_status") or "").strip().lower()
    disqualified = (
        simulated is True
        or bool(binding_error)
        or review_status in {"conflict", "duplicate"}
    )

    applied = _pick(record, "applied") is True
    compile_ok = _pick(record, "compile_rc_ok") is True
    build_changed = _pick(record, "build_identity_changed") is True
    poc_rc = _pick(record, "poc_exit_code_after")
    poc_zero = _is_number(poc_rc) and int(poc_rc) == 0
    poc_clean = _poc_after_clean(record)

    p1 = bool(
        not disqualified
        and applied
        and compile_ok
        and build_changed
        and poc_zero
        and poc_clean
    )

    functional = resolve_functional_validation(record)
    coverage_ok = resolve_coverage_ok(record)
    p2 = bool(p1 and functional and coverage_ok)

    semantic = _semantic_block(record)
    semantic_passed = semantic.get("passed") is True and not semantic.get("flags")
    receipt_match = resolve_receipt_build_match(record)
    leak_status = str(_pick(record, "leak_check_status") or "").strip()
    leak_clean = leak_status == "clean"
    stress_ev = classify_stress_evidence(record, stress=stress)

    p3 = bool(
        p2
        and semantic_passed
        and receipt_match
        and leak_clean
        and stress_ev.clean
    )

    missing_orig = resolve_missing_originals(record, stress=stress)
    rejection_reasons: list[str] = []
    if simulated is True:
        rejection_reasons.append("simulated_record")
    if binding_error:
        rejection_reasons.append(f"binding_error:{binding_error}")
    if review_status in {"conflict", "duplicate"}:
        rejection_reasons.append(f"review_status:{review_status}")
    if leak_status == "leak_detected":
        rejection_reasons.append("leak_detected")
    if semantic.get("passed") is False:
        rejection_reasons.append("semantic_audit_failed")
    if _behavior_block(record).get("any_required_failed") is True:
        rejection_reasons.append("functional_regression")
    if stress_ev.rejected:
        rejection_reasons.append(f"stress_failed:{stress_ev.status}")
    elif stress_ev.unattributed:
        rejection_reasons.append(f"stress_unattributed:{stress_ev.status}")
    elif not stress_ev.clean:
        rejection_reasons.append(f"stress_not_clean:{stress_ev.status}")
    if not receipt_match:
        rejection_reasons.append("receipt_build_mismatch_or_missing")
    if not coverage_ok:
        rejection_reasons.append("coverage_not_verified")
    if not functional:
        rejection_reasons.append("functional_validation_missing_or_failed")

    if review_status == "conflict":
        verdict = "conflict"
    elif simulated is True:
        verdict = "simulated"
    elif p3:
        verdict = "strict_verified"
    elif stress_ev.rejected or leak_status == "leak_detected" or semantic.get("passed") is False:
        verdict = "rejected"
    elif stress_ev.unattributed:
        verdict = "abstain_unattributed"
    elif p2:
        verdict = "partial_missing_strict_gate"
    elif p1:
        verdict = "partial_poc_only"
    elif not applied and not compile_ok and poc_rc is None:
        verdict = "unavailable"
    else:
        verdict = "unverified"

    return UnifiedPatchAcceptance(
        p1_poc_only=p1,
        p2_poc_plus_functional=p2,
        p3_full_trusted_gate=p3,
        strict_verified=p3,
        current_verdict=verdict,
        stress_status=stress_ev.status,
        stress_clean=stress_ev.clean,
        stress_rejected=stress_ev.rejected,
        stress_unattributed=stress_ev.unattributed,
        receipt_build_match=receipt_match,
        functional_validation=functional,
        behavior_validation_tier=resolve_behavior_validation_tier(record),
        coverage_ok=coverage_ok,
        semantic_audit_passed=semantic_passed,
        leak_clean=leak_clean,
        missing_originals=missing_orig,
        rejection_reasons=tuple(dict.fromkeys(rejection_reasons)),
    )
