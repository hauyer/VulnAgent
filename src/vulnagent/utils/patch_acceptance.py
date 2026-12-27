"""Single source of truth for unified layered patch acceptance (P1/P2/P3).

This module is pure and dependency-free (it imports only the standard library),
so the verification layer (``patch_protocol_evaluator.py``, ``patch_port.py``),
the report projection layer (``report/patch_certificates.py``), and API/CLI
consumers all execute the exact same strict-acceptance rules without crossing
module ownership boundaries.

Design invariants (strictly fail-closed — no flag may bypass missing evidence):
  * ``P1_poc_only``: diff applies, builds a genuinely changed 64-hex binary
    identity, baseline crash is confirmed, and the PoC exits 0 cleanly.
  * ``P2_poc_plus_functional``: P1 + complete, identity-bound, per-sample
    consistent functional behavior regression + non-collapsed coverage.
  * ``P3_full_trusted_gate`` / ``strict_verified``: P2 + passing semantic audit
    (zero flags) + verified build/receipt 64-hex SHA-256 identity match +
    ``leak_check_status == "clean"`` + clean, attribution-verified stress
    evidence with no identity binding mismatch + valid ``patch-certificate/1``.
  * ``clean_with_preexisting_note`` is NEVER accepted without an explicit
    ``differential.attribution`` in ``PREEXISTING_ATTRIBUTIONS``.
  * Explicit ``receipt_build_match=True`` NEVER bypasses missing or invalid
    64-hex build SHA-256 digests.
  * Historical stress artifacts without embedded build/patch hashes are
    explicitly classified as ``historical_sibling_unbound`` instead of silently
    claiming cryptographic binding or fabricating fields.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

__all__ = [
    "CLEAN_STRESS_STATUSES",
    "PREEXISTING_ATTRIBUTIONS",
    "REJECTED_STRESS_STATUSES",
    "STRESS_BINDING_CRYPTOGRAPHIC",
    "STRESS_BINDING_HISTORICAL_UNBOUND",
    "STRESS_BINDING_MISMATCH",
    "STRESS_BINDING_UNAVAILABLE",
    "UNATTRIBUTED_STRESS_STATUSES",
    "UNIFIED_PATCH_ACCEPTANCE_SCHEMA",
    "VALIDATION_TIER_EXIT_CODE_ONLY",
    "VALIDATION_TIER_MIXED",
    "VALIDATION_TIER_SEMANTIC",
    "VALIDATION_TIER_UNAVAILABLE",
    "StressEvidence",
    "UnifiedPatchAcceptance",
    "classify_stress_binding_strength",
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

STRESS_BINDING_CRYPTOGRAPHIC = "cryptographically_bound"
STRESS_BINDING_HISTORICAL_UNBOUND = "historical_sibling_unbound"
STRESS_BINDING_MISMATCH = "binding_mismatch"
STRESS_BINDING_UNAVAILABLE = "unavailable"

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
    "execution_profile",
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
_BASELINE_CRASH_CODES = frozenset({1, 134, 139})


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


def extract_stress_record(
    record: Mapping[str, Any],
    *,
    stress: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Extract the stress payload from an explicit override or nested record.

    A bare top-level ``stress_status`` string without a structured stress
    record dict is tagged ``_bare_status_only=True`` so fail-closed rejection
    still fires on negative statuses while a bare ``"clean"`` string can never
    masquerade as a real stress-test artifact.
    """
    if isinstance(stress, Mapping) and stress:
        return dict(stress)
    for box in _containers(record):
        for key in ("stress", "stress_record"):
            value = box.get(key)
            if isinstance(value, Mapping) and value:
                return dict(value)
    status = _pick(record, "stress_status")
    if isinstance(status, str) and status.strip():
        return {"status": status.strip(), "_bare_status_only": True}
    return {}


_STRUCTURED_STRESS_KEYS = frozenset({
    "schema",
    "variants_total",
    "variants_crashed",
    "bypassed_variants",
    "layer_b",
    "differential",
    "identity_binding",
    "elapsed_s",
    "run_id",
    "fuzz_seconds",
})


def _has_structured_stress_payload(payload: Mapping[str, Any]) -> bool:
    """Return True only when ``payload`` carries real structured stress fields."""
    if payload.get("_bare_status_only") is True:
        return False
    return any(key in payload and payload.get(key) is not None for key in _STRUCTURED_STRESS_KEYS)


def classify_stress_binding_strength(
    record: Mapping[str, Any],
    *,
    stress: Mapping[str, Any] | None = None,
) -> tuple[str, tuple[str, ...]]:
    """Classify stress-receipt identity binding against the certificate.

    Returns ``(binding_strength, errors)``:
      * ``unavailable`` — no stress record present.
      * ``binding_mismatch`` — stress record carries an identity field that
        contradicts the certificate (fail closed).
      * ``cryptographically_bound`` — stress record carries full matching
        ``identity_binding`` (task, candidate, run_id, patch_sha256,
        patched_build_sha256, suite_identity_sha256,
        observation_manifest_sha256, producer_id).
      * ``historical_sibling_unbound`` — legacy stress record has no embedded
        build/patch identity fields; disclosed explicitly without fabrication.
    """
    payload = extract_stress_record(record, stress=stress)
    if not payload:
        return STRESS_BINDING_UNAVAILABLE, ()

    binding = _mapping(payload.get("identity_binding"))
    # Accept top-level identity fields if supplied directly on stress payload.
    def _field(name: str) -> Any:
        if name in binding and binding[name] is not None:
            return binding[name]
        return payload.get(name)

    stress_patch = str(_field("patch_sha256") or "").strip()
    stress_input = _field("poc_sha256")
    stress_build = str(_field("patched_build_sha256") or "").strip()
    stress_cand = str(_field("candidate_id") or "").strip()
    stress_task = str(_field("task_id") or "").strip()
    stress_run = str(_field("verification_run_id") or "").strip()
    stress_suite = str(_field("suite_identity_sha256") or "").strip()
    stress_obs = str(_field("observation_manifest_sha256") or "").strip()
    stress_prod = str(_field("producer_id") or "").strip()

    has_any_identity = any((
        stress_patch, stress_build, stress_cand, stress_task,
        stress_run, stress_suite, stress_obs, stress_prod, stress_input is not None,
    ))
    if not has_any_identity:
        return STRESS_BINDING_HISTORICAL_UNBOUND, ()

    errors: list[str] = []
    cert_patch = _sha256_id(_pick(record, "patch_sha256"))
    cert_build = _sha256_id(_pick(record, "patched_build_sha256"))
    cert_cand = str(_pick(record, "candidate_id") or "").strip()
    cert_task = str(
        _pick(record, "task_id")
        or _behavior_block(record).get("task_id")
        or ""
    ).strip()

    if stress_patch:
        sp = _sha256_id(stress_patch)
        if not sp or (cert_patch and sp != cert_patch):
            errors.append("stress_patch_sha256_mismatch")
    if stress_input is not None:
        digest = _sha256_id(stress_input)
        if not digest or digest != _sha256_id(_pick(record, "poc_sha256")):
            errors.append("stress_input_sha256_mismatch")
    if stress_build:
        sb = _sha256_id(stress_build)
        if not sb or (cert_build and sb != cert_build):
            errors.append("stress_build_sha256_mismatch")
    if stress_cand and cert_cand and stress_cand != cert_cand:
        errors.append("stress_candidate_id_mismatch")
    if stress_task and cert_task and stress_task != cert_task:
        errors.append("stress_task_id_mismatch")

    if errors:
        return STRESS_BINDING_MISMATCH, tuple(errors)

    full_crypto = bool(
        _sha256_id(stress_patch)
        and _sha256_id(stress_build)
        and stress_cand
        and stress_run
        and _sha256_id(stress_suite)
        and _sha256_id(stress_obs)
        and stress_prod
    )
    if full_crypto:
        return STRESS_BINDING_CRYPTOGRAPHIC, ()
    return STRESS_BINDING_HISTORICAL_UNBOUND, ()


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
    binding_strength: str = STRESS_BINDING_UNAVAILABLE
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
            "binding_strength": self.binding_strength,
            "attribution": self.attribution,
            "reason": self.reason,
        }


def classify_stress_evidence(
    record: Mapping[str, Any],
    *,
    stress: Mapping[str, Any] | None = None,
) -> StressEvidence:
    """Classify stress evidence strictly; missing/unattributed never pass."""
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
            binding_strength=STRESS_BINDING_UNAVAILABLE,
            reason="stress_evidence_missing",
        )

    binding_strength, binding_errors = classify_stress_binding_strength(
        record, stress=payload,
    )
    status = str(payload.get("status") or "").strip()
    differential = _mapping(payload.get("differential"))
    attribution = str(differential.get("attribution") or "").strip()
    layer_b = _mapping(payload.get("layer_b"))

    if binding_strength == STRESS_BINDING_MISMATCH:
        return StressEvidence(
            present=True,
            status=status or "binding_mismatch",
            clean=False,
            rejected=True,
            unattributed=False,
            variant_bypass=False,
            layer_b_regression=False,
            binding_strength=binding_strength,
            attribution=attribution,
            reason=",".join(binding_errors),
        )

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
            binding_strength=binding_strength,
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
            binding_strength=binding_strength,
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
            binding_strength=binding_strength,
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
            binding_strength=binding_strength,
            attribution=attribution or "stateful_unverified_regression",
            reason="stress_stateful_unverified",
        )

    if status == "clean_with_preexisting_note":
        # Strict attribution rule: ``clean_with_preexisting_note`` MUST carry a
        # valid ``differential.attribution`` in ``PREEXISTING_ATTRIBUTIONS``.
        # Missing or invalid attribution fails closed (rejected if a Layer-B
        # crash was observed or an invalid attribution was claimed; unattributed
        # if attribution is absent with no Layer-B crash).
        if attribution not in PREEXISTING_ATTRIBUTIONS:
            crashed = layer_b.get("crashed") is True
            return StressEvidence(
                present=True,
                status=status,
                clean=False,
                rejected=bool(crashed or attribution),
                unattributed=not bool(crashed or attribution),
                variant_bypass=False,
                layer_b_regression=crashed,
                binding_strength=binding_strength,
                attribution=attribution,
                reason=(
                    "stress_preexisting_attribution_missing"
                    if not attribution
                    else "stress_preexisting_attribution_invalid"
                ),
            )
        return StressEvidence(
            present=True,
            status=status,
            clean=True,
            rejected=False,
            unattributed=False,
            variant_bypass=False,
            layer_b_regression=False,
            binding_strength=binding_strength,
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
            binding_strength=binding_strength,
            attribution=attribution,
            reason="stress_layer_b_crashed",
        )

    if status == "clean":
        if not _has_structured_stress_payload(payload):
            return StressEvidence(
                present=False,
                status="clean",
                clean=False,
                rejected=False,
                unattributed=True,
                variant_bypass=False,
                layer_b_regression=False,
                binding_strength=STRESS_BINDING_UNAVAILABLE,
                attribution=attribution,
                reason="stress_record_missing_bare_status_only",
            )
        return StressEvidence(
            present=True,
            status="clean",
            clean=True,
            rejected=False,
            unattributed=False,
            variant_bypass=False,
            layer_b_regression=False,
            binding_strength=binding_strength,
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
        binding_strength=binding_strength,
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


def _valid_behavior_results(
    results: Any,
    declared_required: Any,
) -> tuple[bool, list[dict[str, Any]]]:
    """Verify required_indices uniqueness and per-sample execution consistency."""
    if not isinstance(declared_required, list) or not declared_required:
        return False, []
    if any(type(idx) is not int or idx < 0 for idx in declared_required):
        return False, []
    if len(declared_required) != len(set(declared_required)):
        return False, []
    if not isinstance(results, list) or not results:
        return False, []

    seen: set[int] = set()
    actual_required_ids: set[int] = set()
    required_items: list[dict[str, Any]] = []
    for item in results:
        if not isinstance(item, Mapping):
            return False, []
        idx = item.get("index")
        req = item.get("required")
        if type(idx) is not int or idx < 0 or idx in seen:
            return False, []
        if type(req) is not bool:
            return False, []
        if item.get("status") not in ("pass", "fail", "unknown"):
            return False, []
        seen.add(idx)
        if req:
            actual_required_ids.add(idx)
            required_items.append(dict(item))
    if actual_required_ids != set(declared_required) or not required_items:
        return False, []
    return True, required_items


def _behavior_errors(record: Mapping[str, Any]) -> list[str]:
    """Return every reason functional behavior regression is NOT strictly valid."""
    errors: list[str] = []
    behavior = _behavior_block(record)
    if not behavior:
        return ["behavior_regression_missing"]

    # 1. Identity binding (candidate_id, patched_build_sha256, run_id, task_id)
    cert_cand = str(_pick(record, "candidate_id") or "").strip()
    br_cand = str(behavior.get("candidate_id") or "").strip()
    if not cert_cand or not br_cand or br_cand != cert_cand:
        errors.append("behavior_candidate_id_mismatch")

    cert_build = _sha256_id(_pick(record, "patched_build_sha256"))
    br_build = _sha256_id(behavior.get("patched_build_sha256"))
    if not cert_build or not br_build or br_build != cert_build:
        errors.append("behavior_build_sha256_mismatch")

    run_id = behavior.get("run_id")
    if not isinstance(run_id, str) or not run_id.strip():
        errors.append("behavior_run_id_missing")

    # 2. Summary flags
    if behavior.get("all_required_passed") is not True:
        errors.append("behavior_all_required_passed_not_true")
    if behavior.get("any_required_failed") is not False:
        errors.append("behavior_any_required_failed")
    if behavior.get("any_required_unknown") is not False:
        errors.append("behavior_any_required_unknown")
    if behavior.get("functional_validation") is False:
        errors.append("behavior_functional_validation_false")

    # 3. Suite-level cross-sample semantic checks (if present)
    suite_sem = behavior.get("suite_semantic_checks")
    if isinstance(suite_sem, Mapping) and suite_sem.get("evaluated") is True:
        if suite_sem.get("status") != "pass" or suite_sem.get("violations"):
            errors.append("behavior_suite_semantic_failed")

    # 4. Per-sample results consistency (cannot pass on empty or failing rows!)
    ok_indices, required_items = _valid_behavior_results(
        behavior.get("results"), behavior.get("required_indices"),
    )
    if not ok_indices:
        errors.append("behavior_results_empty_or_malformed")
    else:
        for item in required_items:
            if not (
                item.get("status") == "pass"
                and item.get("executed") is True
                and item.get("timed_out") is False
                and item.get("sha256_matched") is True
                and type(item.get("return_code")) is int
                and item["return_code"] == 0
            ):
                errors.append("behavior_required_sample_not_passed")
                break

    # 5. Nested strict acceptance block consistency
    acceptance = behavior.get("acceptance")
    if not isinstance(acceptance, Mapping):
        errors.append("behavior_acceptance_block_missing")
    else:
        if (
            acceptance.get("status") != "verified"
            or acceptance.get("accepted") is not True
            or acceptance.get("functional_validation") is not True
        ):
            errors.append("behavior_acceptance_not_verified")
        acc_errors = acceptance.get("errors")
        if not isinstance(acc_errors, list) or acc_errors:
            errors.append("behavior_acceptance_has_errors")
        acc_cand = str(acceptance.get("candidate_id") or "").strip()
        if acc_cand and cert_cand and acc_cand != cert_cand:
            errors.append("behavior_acceptance_candidate_mismatch")
        acc_build = _sha256_id(acceptance.get("patched_build_sha256"))
        if acceptance.get("patched_build_sha256") is not None and (
            not acc_build or (cert_build and acc_build != cert_build)
        ):
            errors.append("behavior_acceptance_build_mismatch")
        if ok_indices:
            declared_counts = {
                key: acceptance.get(key)
                for key in (
                    "required_total",
                    "required_passed",
                    "required_failed",
                    "required_unknown",
                )
            }
            if any(v is not None for v in declared_counts.values()):
                if not all(type(v) is int and v >= 0 for v in declared_counts.values()):
                    errors.append("behavior_acceptance_counts_malformed")
                else:
                    passed = sum(i.get("status") == "pass" for i in required_items)
                    failed = sum(i.get("status") == "fail" for i in required_items)
                    unknown = sum(i.get("status") == "unknown" for i in required_items)
                    if (
                        declared_counts["required_total"] != len(required_items)
                        or declared_counts["required_passed"] != passed
                        or declared_counts["required_failed"] != failed
                        or declared_counts["required_unknown"] != unknown
                    ):
                        errors.append("behavior_acceptance_counts_mismatch")

    return errors


def resolve_functional_validation(record: Mapping[str, Any]) -> bool:
    """True only when functional regression is identity-bound and fully consistent."""
    return not _behavior_errors(record)


def resolve_receipt_build_match(record: Mapping[str, Any]) -> bool:
    """Verify patched-build and behavior-receipt 64-hex SHA-256 identity agreement.

    Explicit ``receipt_build_match=False`` forces rejection, while explicit
    ``receipt_build_match=True`` NEVER bypasses missing or invalid build digests.
    """
    reasons = _reasons_set(record)
    if any(r in reasons for r in _FAILED_BUILD_REASONS):
        return False
    explicit = _pick(record, "receipt_build_match")
    if explicit is False:
        return False

    behavior = _behavior_block(record)
    acceptance = _mapping(behavior.get("acceptance"))
    warm = _sha256_id(_pick(record, "warm_build_sha256"))
    vuln = _sha256_id(_pick(record, "vuln_build_sha256"))
    patched = _sha256_id(_pick(record, "patched_build_sha256"))
    receipt = _sha256_id(behavior.get("patched_build_sha256"))
    acc_build = _sha256_id(acceptance.get("patched_build_sha256"))

    if not (patched and receipt):
        return False
    if patched != receipt:
        return False
    if vuln and vuln == patched:
        return False
    if _pick(record, "warm_build_sha256") is not None and (not warm or warm != patched):
        return False
    if acceptance.get("patched_build_sha256") is not None and (
        not acc_build or acc_build != patched
    ):
        return False
    return True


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
        if type(reg_rc) is not int or reg_rc != 0:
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
    for field_name in ("certificate_path", "evidence_id"):
        value = _pick(record, field_name)
        if not isinstance(value, str) or not value.strip():
            missing.append(field_name)
    for sha_field in (
        "patch_sha256",
        "poc_sha256",
        "vuln_build_sha256",
        "patched_build_sha256",
    ):
        if not _sha256_id(_pick(record, sha_field)):
            missing.append(sha_field)

    behavior = _behavior_block(record)
    acceptance = behavior.get("acceptance") if isinstance(behavior, Mapping) else None
    if _behavior_errors(record):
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
    stress_binding_strength: str
    receipt_build_match: bool
    functional_validation: bool
    behavior_validation_tier: str
    coverage_ok: bool
    semantic_audit_passed: bool
    leak_clean: bool
    missing_originals: tuple[str, ...]
    rejection_reasons: tuple[str, ...]
    strict_verified_cryptographically_bound: bool = False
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
            "strict_verified_cryptographically_bound": self.strict_verified_cryptographically_bound,
            "current_verdict": self.current_verdict,
            "stress_status": self.stress_status,
            "stress_clean": self.stress_clean,
            "stress_rejected": self.stress_rejected,
            "stress_unattributed": self.stress_unattributed,
            "stress_binding_strength": self.stress_binding_strength,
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
    case_unbound = _pick(record, "case_build_unbound") is True
    review_status = str(record.get("review_status") or "").strip().lower()
    cert = _mapping(record.get("certificate"))
    cert_schema = str(cert.get("schema") or record.get("schema") or "").strip()
    schema_ok = cert_schema == "patch-certificate/1"

    recorded_verified = record.get("recorded_verified")
    if type(recorded_verified) is not bool:
        recorded_verified = _pick(record, "verified")
    explicit_negative_verdict = (
        recorded_verified is False
        or _pick(record, "fix_validated") is False
    )

    disqualified = (
        simulated is True
        or bool(binding_error)
        or case_unbound
        or review_status in {"conflict", "duplicate", "rejected", "unverified"}
        or not schema_ok
        or explicit_negative_verdict
    )

    applied = _pick(record, "applied") is True
    compile_ok = _pick(record, "compile_rc_ok") is True
    vuln_sha = _sha256_id(_pick(record, "vuln_build_sha256"))
    patched_sha = _sha256_id(_pick(record, "patched_build_sha256"))
    patch_sha = _sha256_id(_pick(record, "patch_sha256"))
    poc_sha = _sha256_id(_pick(record, "poc_sha256"))
    identities_ok = bool(
        vuln_sha and patched_sha and vuln_sha != patched_sha and patch_sha and poc_sha
    )
    build_changed = _pick(record, "build_identity_changed") is True and identities_ok
    poc_rc = _pick(record, "poc_exit_code_after")
    poc_zero = type(poc_rc) is int and poc_rc == 0
    poc_clean = _poc_after_clean(record)

    poc_before = _pick(record, "poc_exit_code_before")
    baseline_ok = (
        _pick(record, "baseline_confirmed") is True
        and type(poc_before) is int
        and poc_before in _BASELINE_CRASH_CODES
    )

    # P1: patch applies, builds changed binary, PoC cleanly fixed (without
    # requiring full behavior/stress; explicit disqualifiers still block).
    p1 = bool(
        not (simulated is True or bool(binding_error) or review_status in {"conflict", "duplicate"})
        and applied
        and compile_ok
        and _pick(record, "build_identity_changed") is True
        and poc_zero
        and poc_clean
    )

    behavior_errs = _behavior_errors(record)
    functional = not behavior_errs
    coverage_ok = resolve_coverage_ok(record)
    reg_rc = _pick(record, "regression_exit_code")
    reg_rc_ok = type(reg_rc) is int and reg_rc == 0
    new_crashes = _pick(record, "new_crashes_on_fixed") is True
    gates = _mapping(record.get("regression_gates") or cert.get("regression_gates"))
    gates_ok = (
        not new_crashes
        and all(
            gates.get(k) is True
            for k in ("pov_no_longer_triggers", "no_new_crash", "coverage_not_collapsed")
        )
    )

    p2 = bool(p1 and functional and coverage_ok)

    semantic = _semantic_block(record)
    semantic_passed = semantic.get("passed") is True and not semantic.get("flags")
    receipt_match = resolve_receipt_build_match(record)
    leak_status = str(_pick(record, "leak_check_status") or "").strip()
    leak_clean = leak_status == "clean"
    stress_ev = classify_stress_evidence(record, stress=stress)

    p3 = bool(
        not disqualified
        and p2
        and build_changed
        and baseline_ok
        and reg_rc_ok
        and gates_ok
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
    if case_unbound:
        rejection_reasons.append("case_build_unbound")
    if not schema_ok:
        rejection_reasons.append(f"unsupported_schema:{cert_schema or 'missing'}")
    if explicit_negative_verdict:
        rejection_reasons.append("recorded_verdict_not_verified")
    if review_status in {"conflict", "duplicate"}:
        rejection_reasons.append(f"review_status:{review_status}")
    if not identities_ok:
        rejection_reasons.append("missing_or_unchanged_build_or_input_sha256")
    if not baseline_ok:
        rejection_reasons.append("baseline_confirmation_failed")
    if not reg_rc_ok:
        rejection_reasons.append("regression_exit_code_not_zero")
    if not gates_ok:
        rejection_reasons.append("regression_gates_failed")
    if leak_status == "leak_detected":
        rejection_reasons.append("leak_detected")
    if semantic.get("passed") is False:
        rejection_reasons.append("semantic_audit_failed")
    if behavior_errs:
        rejection_reasons.extend(behavior_errs)
    if stress_ev.rejected:
        rejection_reasons.append(f"stress_failed:{stress_ev.reason or stress_ev.status}")
    elif stress_ev.unattributed:
        rejection_reasons.append(f"stress_unattributed:{stress_ev.reason or stress_ev.status}")
    elif not stress_ev.clean:
        rejection_reasons.append(f"stress_not_clean:{stress_ev.status}")
    if not receipt_match:
        rejection_reasons.append("receipt_build_mismatch_or_missing")
    if not coverage_ok:
        rejection_reasons.append("coverage_not_verified")

    if review_status == "conflict":
        verdict = "conflict"
    elif simulated is True:
        verdict = "simulated"
    elif p3:
        verdict = "strict_verified"
    elif (
        stress_ev.rejected
        or leak_status == "leak_detected"
        or semantic.get("passed") is False
        or new_crashes
        or any(v is False for v in gates.values())
    ):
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
        strict_verified_cryptographically_bound=bool(
            p3 and stress_ev.binding_strength == STRESS_BINDING_CRYPTOGRAPHIC
        ),
        current_verdict=verdict,
        stress_status=stress_ev.status,
        stress_clean=stress_ev.clean,
        stress_rejected=stress_ev.rejected,
        stress_unattributed=stress_ev.unattributed,
        stress_binding_strength=stress_ev.binding_strength,
        receipt_build_match=receipt_match,
        functional_validation=functional,
        behavior_validation_tier=resolve_behavior_validation_tier(record),
        coverage_ok=coverage_ok,
        semantic_audit_passed=semantic_passed,
        leak_clean=leak_clean,
        missing_originals=missing_orig,
        rejection_reasons=tuple(dict.fromkeys(rejection_reasons)),
    )
