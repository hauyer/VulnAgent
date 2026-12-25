"""Three-protocol patch verification evaluator (offline, zero-LLM).

The evaluator composes the **existing production verification pieces** rather
than implementing a parallel verifier:

* ``WarmArvoContainer(overlay_build=True)`` for a bounded patched build,
  functional observations and the v3 stress gate;
* ``select_clean_suite()`` for the predeclared legal-input baseline;
* ``BehaviorProducer`` (through ``freeze_suite`` / ``publish_observations``) for
  the build-bound behavior receipt;
* ``ContainerPatchValidator`` for apply/build/replay/regression/leak and
  ``audit_patch_semantics()`` (called by the validator, and also recorded here);
* ``PatchStressTester`` v3 for deterministic variants and Layer-B differential
  attribution.

It emits a machine-readable ``patch-protocol-eval/1`` record with three
independently reported, strictly nested protocol verdicts:

``P1_poc_only``
    The diff applies, compiles to a changed binary, and the original PoC exits
    cleanly with no sanitizer report.

``P2_poc_plus_functional``
    P1 plus a trusted behavior receipt (``functional_validation == True``) and
    no coverage collapse (``ft_fixed >= 0.9 * ft_baseline`` or a validated
    ``per_file_behavior_suite``).

``P3_full_trusted_gate``
    P2 plus a passing semantic audit, a matching receipt/build identity,
    ``leak_check_status == "clean"`` and a clean ``patch-stress/3`` result
    (``clean`` or strictly attributed ``clean_with_preexisting_note``).

The module performs no remote model calls and never downloads images.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from vulnagent.sandbox.warm_arvo_container import WarmArvoContainer
from vulnagent.verification.arvo_behavior_baseline import (
    PRODUCER_ID,
    REQUIREMENT_VERSION,
    SANITIZER_ERROR_RE,
    apply_and_build,
    build_config_identity,
    candidate_files,
    publish_observations,
    reader_for,
    select_clean_suite,
    warm_suite_runner,
)
from vulnagent.verification.behavior_producer import (
    BehaviorProducer,
    BehaviorProducerError,
)
from vulnagent.verification.container_patch_validator import (
    SEMANTIC_POLICIES,
    ContainerPatchValidator,
)
from vulnagent.verification.multi_round_patch_runner import stress_is_clean
from vulnagent.verification.patch_generator import audit_patch_semantics
from vulnagent.verification.patch_stress_tester import (
    PatchStressTester,
    make_overlay_baseline_replayer,
)

__all__ = [
    "PATCH_PROTOCOL_EVAL_SCHEMA",
    "PATCH_PROTOCOL_MANIFEST_SCHEMA",
    "PROTOCOL_NAMES",
    "PROTOCOL_GAP_BUCKETS",
    "PROTOCOL_GAP_PRIORITY",
    "SEMANTIC_POLICIES",
    "WCPV_VERDICTS",
    "TargetSpec",
    "classify_protocol_gap",
    "classify_wcpv_verdict",
    "evaluate_patch",
    "evaluate_protocols",
    "load_manifest_items",
    "normalize_patch_text",
    "patch_sha256_of",
    "record_key",
    "record_path_for",
    "run_manifest",
    "summarize_protocol_gap",
]

PATCH_PROTOCOL_EVAL_SCHEMA = "patch-protocol-eval/1"
PATCH_PROTOCOL_MANIFEST_SCHEMA = "patch-protocol-manifest/1"
PATCH_PROTOCOL_SUMMARY_SCHEMA = "patch-protocol-eval-summary/1"

WCPV_VERDICTS = (
    "ACCEPT_CERTIFIED",
    "ABSTAIN_NEEDS_HUMAN",
    "ABSTAIN_UNATTRIBUTED_WITNESS",
    "REJECT_WITNESSED_EXECUTABLE",
    "REJECT_WITNESSED_LEAK",
    "REJECT_WITNESSED_COVERAGE",
    "REJECT_POC_STILL_CRASHES",
    "REJECT_APPLY_FAILED",
    "REJECT_COMPILE_FAILED",
    "REJECT_OTHER_EXECUTION",
)

PROTOCOL_NAMES = (
    "P1_poc_only",
    "P2_poc_plus_functional",
    "P3_full_trusted_gate",
)

#: Deterministic, mutually exclusive attribution buckets, highest priority
#: first.  ``other_gate_failed`` is the explicit fail-closed fallback.
PROTOCOL_GAP_BUCKETS = (
    "semantic_pseudo_fix",
    "coverage_collapsed",
    "behavior_failed",
    "build_mismatch",
    "leak_detected",
    "variant_bypass",
    "layer_b_regression",
    "stateful_unverified",
    "other_gate_failed",
)
PROTOCOL_GAP_PRIORITY = {
    name: index for index, name in enumerate(PROTOCOL_GAP_BUCKETS, start=1)
}

_PREEXISTING_ATTRIBUTIONS = frozenset({
    "preexisting_unrelated_bug",
    "preexisting_stateful_unrelated_bug",
})
_FAILED_BUILD_REASONS = (
    "build_identity_mismatch",
    "build_mismatch",
    "receipt_build_identity_mismatch",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _safe_id(value: str, *, fallback: str = "item", limit: int = 80) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", str(value or "").strip())
    cleaned = cleaned.strip("-")[:limit].strip("-")
    return cleaned or fallback


def normalize_patch_text(patch_text: str) -> str:
    """Return the exact normalized diff the validator hashes."""
    return str(patch_text or "").rstrip("\n") + "\n"


def patch_sha256_of(patch_text: str) -> str:
    return hashlib.sha256(
        normalize_patch_text(patch_text).encode("utf-8")).hexdigest()


def record_key(target_id: str, patch_sha256: str) -> str:
    """Idempotency key ``(target, patch_sha256)`` rendered safely."""
    return f"{_safe_id(target_id, fallback='target')}__{patch_sha256}"


def record_path_for(out_dir: str | Path, target_id: str, patch_sha256: str) -> Path:
    return Path(out_dir) / "records" / f"{record_key(target_id, patch_sha256)}.json"


def _write_json(path: Path, payload: Mapping[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, default=str) + "\n",
        encoding="utf-8",
    )
    tmp.replace(path)
    return path


# ---------------------------------------------------------------------------
# Target specification and manifest parsing
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TargetSpec:
    target_id: str
    image: str
    project: str
    fuzzer: str
    source_root: Path
    poc_path: Path
    corpus_dir: Path | None = None
    baseline_assets_dir: Path | None = None
    baseline_suffixes: tuple[str, ...] = ()
    candidate_limit: int = 60
    baseline_samples: int = 3
    min_samples: int = 2
    crash_log: str = ""
    crash_kind: str = ""
    task_id: str = ""
    candidate_id: str = ""
    provenance: dict[str, Any] = field(default_factory=dict)

    @property
    def effective_task_id(self) -> str:
        return str(self.task_id or self.target_id)

    @property
    def effective_candidate_id(self) -> str:
        return _safe_id(
            self.candidate_id or self.task_id or self.target_id,
            fallback="candidate",
        )


def _resolve_manifest_path(base_dir: Path, value: Any) -> Path | None:
    if value is None or str(value).strip() == "":
        return None
    path = Path(str(value))
    if not path.is_absolute():
        path = base_dir / path
    return path.resolve()


def _mapping_or_empty(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _target_spec_from_item(
    raw: Mapping[str, Any], *, base_dir: Path, index: int,
) -> tuple[TargetSpec, str]:
    target = _mapping_or_empty(raw.get("target"))
    merged = {**target, **raw}

    target_id = str(
        merged.get("target_id")
        or merged.get("task_id")
        or merged.get("id")
        or f"item-{index}"
    ).strip()
    image = str(merged.get("image") or "").strip()
    project = str(merged.get("project") or "").strip()
    fuzzer = str(merged.get("fuzzer") or "").strip()
    source_root = _resolve_manifest_path(
        base_dir, merged.get("source_root") or merged.get("source_dir"))
    poc_path = _resolve_manifest_path(
        base_dir, merged.get("poc_path") or merged.get("poc"))
    corpus_dir = _resolve_manifest_path(
        base_dir, merged.get("corpus_dir") or merged.get("corpus"))
    baseline_assets = _resolve_manifest_path(
        base_dir,
        merged.get("baseline_assets_dir")
        or merged.get("baseline_local_dir")
        or merged.get("assets_dir"),
    )
    missing = [
        name for name, value in (
            ("image", image),
            ("project", project),
            ("fuzzer", fuzzer),
            ("source_root", source_root),
            ("poc_path", poc_path),
        ) if not value
    ]
    if missing:
        raise ValueError(f"manifest item missing fields: {', '.join(missing)}")
    assert source_root is not None and poc_path is not None
    if not source_root.is_dir():
        raise ValueError(f"source_root is not a directory: {source_root}")
    if not poc_path.is_file():
        raise ValueError(f"poc_path is not a file: {poc_path}")

    patch_text, patch_source = _patch_from_item(
        merged, base_dir=base_dir, index=index)
    suffixes_raw = merged.get("baseline_suffixes") or merged.get("suffixes") or ()
    if isinstance(suffixes_raw, str):
        suffixes = tuple(
            item.strip() for item in suffixes_raw.split(",") if item.strip())
    else:
        suffixes = tuple(str(item) for item in suffixes_raw)

    crash_log = str(merged.get("crash_log") or "")
    crash_log_path = _resolve_manifest_path(
        base_dir, merged.get("crash_log_path"))
    if crash_log_path is not None and crash_log_path.is_file():
        crash_log = crash_log_path.read_text(
            encoding="utf-8", errors="replace")
    elif not crash_log and isinstance(merged.get("crash_log"), str):
        # A path may have been supplied through ``crash_log`` itself.
        maybe_path = _resolve_manifest_path(base_dir, crash_log)
        if maybe_path is not None and maybe_path.is_file():
            crash_log = maybe_path.read_text(
                encoding="utf-8", errors="replace")

    provenance = _mapping_or_empty(
        merged.get("provenance") or merged.get("metadata"))
    spec = TargetSpec(
        target_id=target_id,
        image=image,
        project=project,
        fuzzer=fuzzer,
        source_root=source_root,
        poc_path=poc_path,
        corpus_dir=corpus_dir,
        baseline_assets_dir=baseline_assets,
        baseline_suffixes=suffixes,
        candidate_limit=max(1, int(merged.get("candidate_limit") or 60)),
        baseline_samples=max(1, int(merged.get("baseline_samples") or 3)),
        min_samples=max(1, int(merged.get("min_samples") or 2)),
        crash_log=crash_log,
        crash_kind=str(merged.get("crash_kind") or "").strip().lower(),
        task_id=str(merged.get("task_id") or target_id),
        candidate_id=str(merged.get("candidate_id") or target_id),
        provenance=provenance,
    )
    return spec, patch_text


def _patch_from_item(
    item: Mapping[str, Any], *, base_dir: Path, index: int,
) -> tuple[str, str]:
    patch_value = item.get("patch_diff")
    if patch_value is None:
        patch_value = item.get("diff")
    if patch_value is None:
        patch_value = item.get("patch")
    if isinstance(patch_value, Mapping):
        inline = patch_value.get("diff") or patch_value.get("text")
        if inline is None:
            patch_value = patch_value.get("path") or patch_value.get("file")
        else:
            patch_value = inline
    if isinstance(patch_value, str) and patch_value.strip():
        # Path-like strings without newlines are treated as file references.
        if "\n" not in patch_value and "diff --git" not in patch_value:
            candidate = _resolve_manifest_path(base_dir, patch_value)
            if candidate is not None and candidate.is_file():
                return (
                    candidate.read_text(encoding="utf-8", errors="replace"),
                    str(candidate),
                )
        return patch_value, f"manifest:item-{index}"
    patch_path = _resolve_manifest_path(
        base_dir, item.get("patch_path") or item.get("patch_file"))
    if patch_path is None or not patch_path.is_file():
        raise ValueError("manifest item missing patch_diff or patch_path")
    return (
        patch_path.read_text(encoding="utf-8", errors="replace"),
        str(patch_path),
    )


def load_manifest_items(manifest_path: str | Path) -> list[tuple[TargetSpec, str]]:
    """Load a manifest file as ``(TargetSpec, patch_text)`` entries.

    Accepted top-level shapes are a JSON list, or an object with ``items`` /
    ``patches`` / ``records`` / ``targets``.  Relative paths are resolved
    against the manifest's parent directory.
    """
    path = Path(manifest_path).resolve()
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, list):
        raw_items = payload
    elif isinstance(payload, Mapping):
        raw_items = None
        for key in ("items", "patches", "records", "targets"):
            value = payload.get(key)
            if isinstance(value, list):
                raw_items = value
                break
        if raw_items is None:
            raise ValueError(
                "manifest must be a JSON list or contain items/patches/records/targets")
    else:
        raise ValueError("manifest root must be an object or list")
    base_dir = path.parent
    result: list[tuple[TargetSpec, str]] = []
    for index, raw in enumerate(raw_items):
        if not isinstance(raw, Mapping):
            raise ValueError(f"manifest item {index} is not an object")
        result.append(_target_spec_from_item(raw, base_dir=base_dir, index=index))
    return result


# ---------------------------------------------------------------------------
# Pure protocol evaluation and failure classification
# ---------------------------------------------------------------------------


def _certificate(record: Mapping[str, Any]) -> dict[str, Any]:
    value = record.get("certificate")
    return dict(value) if isinstance(value, Mapping) else {}


def _checks_view(record: Mapping[str, Any]) -> dict[str, Any]:
    value = record.get("checks")
    return dict(value) if isinstance(value, Mapping) else {}


def _pick(record: Mapping[str, Any], *names: str) -> Any:
    cert = _certificate(record)
    checks = _checks_view(record)
    for name in names:
        for container in (record, checks, cert):
            if name in container and container[name] is not None:
                return container[name]
    return None


def _semantic_audit(record: Mapping[str, Any]) -> dict[str, Any]:
    for container in (
        record, _checks_view(record), _certificate(record),
    ):
        value = container.get("semantic_audit")
        if isinstance(value, Mapping):
            return dict(value)
    return {}


def _behavior_regression(record: Mapping[str, Any]) -> dict[str, Any]:
    for container in (
        record, _checks_view(record), _certificate(record),
    ):
        value = container.get("behavior_regression")
        if isinstance(value, Mapping):
            return dict(value)
    return {}


def _stress_record(record: Mapping[str, Any]) -> dict[str, Any]:
    for key in ("stress", "stress_record"):
        value = record.get(key)
        if isinstance(value, Mapping):
            return dict(value)
    checks = _checks_view(record)
    for key in ("stress", "stress_record"):
        value = checks.get(key)
        if isinstance(value, Mapping):
            return dict(value)
    status = _pick(record, "stress_status")
    if status is not None:
        return {"status": str(status)}
    return {}


def _stress_status(record: Mapping[str, Any]) -> str:
    stress = _stress_record(record)
    if stress:
        return str(stress.get("status") or "")
    status = _pick(record, "stress_status")
    return str(status or "")


def _stress_is_clean(record: Mapping[str, Any]) -> bool:
    stress = _stress_record(record)
    status = str(stress.get("status") or "")
    if not status:
        status = str(_pick(record, "stress_status") or "")
    if not status or not stress_is_clean({"status": status}):
        return False
    if status == "clean_with_preexisting_note":
        differential = stress.get("differential")
        if isinstance(differential, Mapping):
            attribution = str(differential.get("attribution") or "")
            if attribution and attribution not in _PREEXISTING_ATTRIBUTIONS:
                return False
    return True


def _poc_after_clean(record: Mapping[str, Any]) -> bool:
    explicit = _pick(record, "poc_after_clean")
    if isinstance(explicit, bool):
        return explicit
    poc_after = _pick(record, "poc_after")
    if isinstance(poc_after, str):
        return bool(poc_after.strip()) and not SANITIZER_ERROR_RE.search(poc_after)
    sanitizer = _pick(record, "poc_after_sanitizer")
    if isinstance(sanitizer, bool):
        return not sanitizer
    replay_clean = _pick(record, "replay_clean")
    if isinstance(replay_clean, bool):
        return replay_clean
    return False


def _coverage_ok(record: Mapping[str, Any]) -> bool:
    gate_mode = str(_pick(record, "coverage_gate_mode") or "")
    if gate_mode == "per_file_behavior_suite":
        return True
    base = _pick(record, "ft_baseline")
    fixed = _pick(record, "ft_fixed")
    if not (_is_number(base) and _is_number(fixed)):
        return False
    return float(fixed) >= 0.9 * float(base)


def _coverage_collapsed(record: Mapping[str, Any]) -> bool:
    gate_mode = str(_pick(record, "coverage_gate_mode") or "")
    if gate_mode == "per_file_behavior_suite":
        return False
    cert = _certificate(record)
    gates = cert.get("regression_gates")
    if isinstance(gates, Mapping) and gates.get("coverage_not_collapsed") is False:
        return True
    base = _pick(record, "ft_baseline")
    fixed = _pick(record, "ft_fixed")
    if not (_is_number(base) and _is_number(fixed)):
        return False
    return float(base) > 0 and float(fixed) < 0.9 * float(base)


def _protocol_evidence(record: Mapping[str, Any]) -> dict[str, Any]:
    applied = _pick(record, "applied")
    compile_ok = _pick(record, "compile_rc_ok")
    build_changed = _pick(record, "build_identity_changed")
    poc_rc = _pick(record, "poc_exit_code_after")
    poc_clean = _poc_after_clean(record)
    behavior = _behavior_regression(record)
    functional = behavior.get("functional_validation") is True
    coverage_ok = _coverage_ok(record)
    semantic = _semantic_audit(record)
    semantic_passed = semantic.get("passed") is True
    receipt_match = _pick(record, "receipt_build_match") is True
    leak_status = str(_pick(record, "leak_check_status") or "")
    leak_clean = leak_status == "clean"
    stress_clean = _stress_is_clean(record)
    return {
        "applied": applied is True,
        "compile_rc_ok": compile_ok is True,
        "build_identity_changed": build_changed is True,
        "poc_exit_code_after": poc_rc if _is_number(poc_rc) else None,
        "poc_exit_code_zero": _is_number(poc_rc) and int(poc_rc) == 0,
        "poc_after_clean": poc_clean,
        "functional_validation": functional,
        "coverage_gate_mode": str(
            _pick(record, "coverage_gate_mode") or ""),
        "ft_baseline": _pick(record, "ft_baseline"),
        "ft_fixed": _pick(record, "ft_fixed"),
        "coverage_ok": coverage_ok,
        "semantic_audit_passed": semantic_passed,
        "receipt_build_match": receipt_match,
        "leak_check_status": leak_status,
        "leak_clean": leak_clean,
        "stress_status": _stress_status(record),
        "stress_clean": stress_clean,
    }


def evaluate_protocols(record: Mapping[str, Any]) -> dict[str, bool]:
    """Compute the three independent, strictly nested protocol verdicts."""
    ev = _protocol_evidence(record)
    p1 = bool(
        ev["applied"]
        and ev["compile_rc_ok"]
        and ev["build_identity_changed"]
        and ev["poc_exit_code_zero"]
        and ev["poc_after_clean"]
    )
    p2 = bool(
        p1
        and ev["functional_validation"]
        and ev["coverage_ok"]
    )
    p3 = bool(
        p2
        and ev["semantic_audit_passed"]
        and ev["receipt_build_match"]
        and ev["leak_clean"]
        and ev["stress_clean"]
    )
    return {
        "P1_poc_only": p1,
        "P2_poc_plus_functional": p2,
        "P3_full_trusted_gate": p3,
    }


def _reasons(record: Mapping[str, Any]) -> set[str]:
    for container in (record, _checks_view(record), _certificate(record)):
        value = container.get("reasons")
        if isinstance(value, (list, tuple, set, frozenset)):
            return {str(item) for item in value}
    return set()


def _receipt_build_mismatch(record: Mapping[str, Any]) -> bool:
    match = _pick(record, "receipt_build_match")
    if match is False:
        return True
    reasons = _reasons(record)
    if any(reason in reasons for reason in _FAILED_BUILD_REASONS):
        return True
    warm = str(_pick(record, "warm_build_sha256") or "").strip().lower()
    patched = str(
        _pick(record, "patched_build_sha256") or "").strip().lower()
    if warm and patched and warm != patched:
        return True
    return False


def _variant_bypass(stress: Mapping[str, Any]) -> bool:
    if not stress:
        return False
    if str(stress.get("status") or "") == "bandaid_patch_bypassed":
        return True
    crashed = stress.get("variants_crashed")
    if isinstance(crashed, (int, float)) and not isinstance(crashed, bool) \
            and crashed > 0:
        return True
    bypassed = stress.get("bypassed_variants")
    if isinstance(bypassed, Sequence) and not isinstance(
            bypassed, (str, bytes)) and len(bypassed) > 0:
        return True
    return False


def _layer_b_regression(stress: Mapping[str, Any]) -> bool:
    if not stress:
        return False
    status = str(stress.get("status") or "")
    differential = stress.get("differential")
    attribution = (
        str(differential.get("attribution") or "")
        if isinstance(differential, Mapping) else ""
    )
    if status == "introduced_regression" or attribution == "introduced_regression":
        return True
    layer_b = stress.get("layer_b")
    if isinstance(layer_b, Mapping) and layer_b.get("crashed") is True:
        return status not in {
            "clean", "clean_with_preexisting_note",
            "bandaid_patch_bypassed", "stateful_unverified_regression",
        }
    return False


def _stateful_unverified(stress: Mapping[str, Any]) -> bool:
    if not stress:
        return False
    status = str(stress.get("status") or "")
    differential = stress.get("differential")
    attribution = (
        str(differential.get("attribution") or "")
        if isinstance(differential, Mapping) else ""
    )
    return (
        status == "stateful_unverified_regression"
        or attribution == "stateful_unverified_regression"
    )


def _gap_bucket(record: Mapping[str, Any]) -> str:
    semantic = _semantic_audit(record)
    if semantic and semantic.get("passed") is False:
        return "semantic_pseudo_fix"
    if _coverage_collapsed(record):
        return "coverage_collapsed"
    behavior = _behavior_regression(record)
    if behavior.get("functional_validation") is not True:
        return "behavior_failed"
    if _receipt_build_mismatch(record):
        return "build_mismatch"
    reasons = _reasons(record)
    if str(_pick(record, "leak_check_status") or "") == "leak_detected" \
            or "leak_detected" in reasons:
        return "leak_detected"
    stress = _stress_record(record)
    if _variant_bypass(stress):
        return "variant_bypass"
    if _layer_b_regression(stress):
        return "layer_b_regression"
    if _stateful_unverified(stress):
        return "stateful_unverified"
    return "other_gate_failed"


def classify_protocol_gap(record: Mapping[str, Any]) -> str | None:
    """Attribute a P1=true, P3=false patch to one exclusive bucket.

    Returns ``None`` when there is no P1-only false acceptance (P1 false or P3
    true).  The priority order is ``PROTOCOL_GAP_BUCKETS``.
    """
    verdicts = evaluate_protocols(record)
    if not verdicts["P1_poc_only"] or verdicts["P3_full_trusted_gate"]:
        return None
    return _gap_bucket(record)


def summarize_protocol_gap(record: Mapping[str, Any]) -> dict[str, Any]:
    verdicts = evaluate_protocols(record)
    bucket = classify_protocol_gap(record)
    return {
        "is_false_accept_at_p1": bool(
            verdicts["P1_poc_only"] and not verdicts["P3_full_trusted_gate"]
        ),
        "bucket": bucket,
        "priority": PROTOCOL_GAP_PRIORITY.get(bucket) if bucket else None,
    }


def classify_wcpv_verdict(record: Mapping[str, Any]) -> dict[str, Any]:
    """Classify a ``patch-protocol-eval/1`` record under WCPV semantics.

    Rule: acceptance requires a full positive execution bundle (P3); rejection
    requires an auditable execution/build/coverage/leak/crash witness; static
    semantic flags without a dynamic failure witness map strictly to
    ``ABSTAIN_NEEDS_HUMAN`` rather than silent rejection.
    """
    ev = _protocol_evidence(record)
    protocols = evaluate_protocols(record)
    if protocols["P3_full_trusted_gate"]:
        return {"verdict": "ACCEPT_CERTIFIED", "witness_kind": "positive_bundle", "reason": "all_p3_gates_passed"}

    precondition_error = str(record.get("precondition_error") or "")
    if precondition_error == "semantic_audit_rejected_before_build" or (
        not ev["semantic_audit_passed"]
        and not ev["applied"]
        and not ev["compile_rc_ok"]
        and ev["poc_exit_code_after"] is None
    ):
        semantic = _semantic_audit(record)
        return {
            "verdict": "ABSTAIN_NEEDS_HUMAN",
            "witness_kind": "static_heuristic_only",
            "reason": "semantic_audit_flagged_without_execution_witness",
            "semantic_flags": list(semantic.get("flags") or ()),
        }

    if not ev["applied"]:
        return {"verdict": "REJECT_APPLY_FAILED", "witness_kind": "apply_error", "reason": "patch_did_not_apply"}
    if not (ev["compile_rc_ok"] and ev["build_identity_changed"]):
        return {"verdict": "REJECT_COMPILE_FAILED", "witness_kind": "compile_error", "reason": "compile_or_identity_failed"}
    if not (ev["poc_exit_code_zero"] and ev["poc_after_clean"]):
        return {"verdict": "REJECT_POC_STILL_CRASHES", "witness_kind": "original_poc", "reason": "original_poc_still_triggers"}

    # P1 holds: inspect witnessed post-P1 gates before static heuristics.
    if _coverage_collapsed(record):
        return {
            "verdict": "REJECT_WITNESSED_COVERAGE",
            "witness_kind": "coverage_gap",
            "reason": "coverage_collapsed",
            "ft_baseline": ev["ft_baseline"],
            "ft_fixed": ev["ft_fixed"],
        }
    reasons = _reasons(record)
    if ev["leak_check_status"] == "leak_detected" or "leak_detected" in reasons:
        return {"verdict": "REJECT_WITNESSED_LEAK", "witness_kind": "sanitizer_leak", "reason": "leak_detected"}
    stress = _stress_record(record)
    if _variant_bypass(stress) or _layer_b_regression(stress):
        return {
            "verdict": "REJECT_WITNESSED_EXECUTABLE",
            "witness_kind": "executable_crash",
            "reason": "stress_variant_or_layer_b_crash",
            "stress_status": ev["stress_status"],
        }
    if _stateful_unverified(stress):
        return {
            "verdict": "ABSTAIN_UNATTRIBUTED_WITNESS",
            "witness_kind": "unattributed_executable_crash",
            "reason": "stateful_unverified_regression",
        }
    if (
        not ev["semantic_audit_passed"]
        and ev["functional_validation"]
        and ev["coverage_ok"]
        and ev["receipt_build_match"]
        and ev["leak_clean"]
        and ev["stress_clean"]
    ):
        semantic = _semantic_audit(record)
        return {
            "verdict": "ABSTAIN_NEEDS_HUMAN",
            "witness_kind": "static_heuristic_only",
            "reason": "all_dynamic_gates_passed_static_flag_advisory",
            "semantic_flags": list(semantic.get("flags") or ()),
        }
    return {
        "verdict": "REJECT_OTHER_EXECUTION",
        "witness_kind": "execution_gate",
        "reason": _gap_bucket(record),
    }


# ---------------------------------------------------------------------------
# Single-patch evaluation using production verification modules
# ---------------------------------------------------------------------------


def _poc_after_details(cert: Mapping[str, Any], outcome: Any) -> tuple[bool, bool]:
    """Return ``(clean, sanitizer_seen)`` from the validator's own PoC log."""
    logs = cert.get("logs")
    log_path = ""
    if isinstance(logs, Mapping):
        log_path = str(logs.get("poc_after") or "")
    if not log_path:
        artifacts = getattr(outcome, "artifact_paths", None)
        if isinstance(artifacts, Mapping):
            log_path = str(artifacts.get("poc_after_log") or "")
    text = ""
    if log_path and Path(log_path).is_file():
        text = Path(log_path).read_text(encoding="utf-8", errors="replace")
    sanitizer = bool(text and SANITIZER_ERROR_RE.search(text))
    if text:
        rc = cert.get("poc_exit_code_after")
        clean = bool(
            _is_number(rc) and int(rc) == 0 and text.strip() and not sanitizer
        )
        return clean, sanitizer
    replay_clean = cert.get("replay_clean")
    clean = replay_clean is True
    return clean, (not clean)


def compute_receipt_build_match(
    *,
    warm_build_sha256: str,
    certificate: Mapping[str, Any],
    behavior_regression: Mapping[str, Any],
) -> bool:
    """True only when warm build, validator build and receipt identity agree."""
    warm = str(warm_build_sha256 or "").strip().lower()
    patched = str(certificate.get("patched_build_sha256") or "").strip().lower()
    receipt = str(
        behavior_regression.get("patched_build_sha256") or "").strip().lower()
    if not (warm and patched and receipt):
        return False
    return warm == patched == receipt


def _manifest_from_receipt(
    root: Path, task_id: str, candidate_id: str, spec: Any,
) -> Any:
    """Register T0 through the production ``BehaviorProducer`` API."""
    from vulnagent.verification.behavior_producer import BehaviorRunResult

    def _unused_runner(_path: Path, _timeout: float) -> BehaviorRunResult:
        raise BehaviorProducerError(
            "runner_must_not_run_during_registration")

    producer = BehaviorProducer(
        root,
        producer_id=PRODUCER_ID,
        runner_fn=_unused_runner,
        allowed_producer_ids=(PRODUCER_ID,),
        timeout_seconds=30.0,
    )
    return producer.register_suite_commitment(
        task_id=task_id,
        candidate_id=candidate_id,
        spec=spec,
        requirement_version=REQUIREMENT_VERSION,
        registration_event_id=f"arvo-suite-{uuid.uuid4().hex[:12]}",
    )


def _candidate_source(spec: TargetSpec) -> tuple[Path, tuple[str, ...]]:
    if spec.baseline_assets_dir is not None:
        return spec.baseline_assets_dir, spec.baseline_suffixes
    if spec.corpus_dir is not None:
        return spec.corpus_dir, spec.baseline_suffixes
    raise ValueError(
        "target_spec requires baseline_assets_dir or corpus_dir for select_clean_suite")


def _assemble_record(
    *,
    spec: TargetSpec,
    patch_text: str,
    patch_sha256: str,
    patch_source: str,
    out_dir: Path,
    run_dir: Path,
    certificate: Mapping[str, Any],
    semantic_audit: Mapping[str, Any],
    behavior_regression: Mapping[str, Any],
    stress_payload: Mapping[str, Any],
    warm_build_sha256: str,
    baseline_build_sha256: str,
    receipt_build_match: bool,
    poc_after_clean: bool,
    poc_after_sanitizer: bool,
    receipt_prep: Mapping[str, Any],
    driver_mode: str,
    precondition_error: str,
    errors: Sequence[str],
    extra_checks: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "schema": PATCH_PROTOCOL_EVAL_SCHEMA,
        "status": "completed",
        "evaluated_at": _utc_now(),
        "target_id": spec.target_id,
        "task_id": spec.effective_task_id,
        "candidate_id": spec.effective_candidate_id,
        "patch_sha256": patch_sha256,
        "patch_source": patch_source,
        "poc_sha256": str(certificate.get("poc_sha256") or ""),
        "target": {
            "image": spec.image,
            "project": spec.project,
            "fuzzer": spec.fuzzer,
            "source_root": str(spec.source_root),
            "poc_path": str(spec.poc_path),
            "corpus_dir": str(spec.corpus_dir) if spec.corpus_dir else "",
            "baseline_assets_dir": (
                str(spec.baseline_assets_dir) if spec.baseline_assets_dir else ""
            ),
        },
        "provenance": dict(spec.provenance),
        "precondition_error": precondition_error,
        "errors": list(errors),
        "driver_mode": driver_mode,
        "coverage_gate_mode": str(
            certificate.get("coverage_gate_mode")
            or _extract_behavior_mode(behavior_regression)
        ),
        "warm_build_sha256": warm_build_sha256,
        "baseline_build_sha256": baseline_build_sha256,
        "patched_build_sha256": str(
            certificate.get("patched_build_sha256") or warm_build_sha256),
        "receipt_build_match": bool(receipt_build_match),
        "poc_after_clean": bool(poc_after_clean),
        "poc_after_sanitizer": bool(poc_after_sanitizer),
        "semantic_audit": dict(semantic_audit or {}),
        "behavior_regression": dict(behavior_regression or {}),
        "receipt_preparation": dict(receipt_prep or {}),
        "stress": dict(stress_payload or {}),
        "certificate": dict(certificate or {}),
        "checks": {},
        "protocols": {},
        "protocol_gap": {},
        "paths": {
            "record": str(record_path_for(
                out_dir, spec.target_id, patch_sha256)),
            "run_dir": str(run_dir),
            "validator_dir": str(run_dir / "validator"),
            "stress": str(run_dir / "stress.json"),
            "receipts": str(run_dir / "receipts"),
            "baseline_suite": str(run_dir / "baseline-suite"),
            "patch": str(run_dir / "patch.diff"),
        },
    }
    if extra_checks:
        record.update({
            key: value for key, value in extra_checks.items()
            if key not in record
        })
    evidence = _protocol_evidence(record)
    record["checks"] = evidence
    protocols = evaluate_protocols(record)
    record["protocols"] = protocols
    record["protocol_gap"] = summarize_protocol_gap(record)
    record["wcpv"] = classify_wcpv_verdict(record)
    return record


def _extract_behavior_mode(behavior: Mapping[str, Any]) -> str:
    mode = str(behavior.get("driver_mode") or "")
    if mode == "per_file_afl" and behavior.get("functional_validation") is True:
        return "per_file_behavior_suite"
    return ""


def _empty_corpus(run_dir: Path) -> Path:
    path = run_dir / "empty-corpus"
    path.mkdir(parents=True, exist_ok=True)
    return path


def evaluate_patch(
    target_spec: TargetSpec | Mapping[str, Any],
    patch_diff: str | Path,
    *,
    out_dir: str | Path,
    docker: str = "docker",
    baseline_samples: int | None = None,
    min_samples: int | None = None,
    suite_timeout: float = 60.0,
    compile_timeout: float = 900.0,
    fuzz_seconds: float = 30.0,
    max_variants: int = 32,
    stress_timeout: float = 180.0,
    baseline_limit: int | None = None,
    crash_log: str = "",
    semantic_policy: str = "strict_prebuild",
) -> dict[str, Any]:
    """Evaluate one ``(target_spec, patch_diff)`` with production gates.

    The returned mapping is also persisted atomically under
    ``<out_dir>/records/<target>__<patch_sha256>.json``.
    """
    if isinstance(target_spec, TargetSpec):
        spec = target_spec
    else:
        raw = dict(target_spec)
        merged = dict(raw)
        if baseline_samples is not None:
            merged["baseline_samples"] = baseline_samples
        if min_samples is not None:
            merged["min_samples"] = min_samples
        if baseline_limit is not None:
            merged["candidate_limit"] = baseline_limit
        if not any(key in merged for key in (
                "patch_diff", "patch", "diff", "patch_path", "patch_file")):
            merged["patch_diff"] = "placeholder"
        spec, _ = _target_spec_from_item(
            merged, base_dir=Path.cwd(), index=0)
    effective_baseline_samples = int(
        baseline_samples if baseline_samples is not None
        else spec.baseline_samples)
    effective_min_samples = int(
        min_samples if min_samples is not None else spec.min_samples)
    effective_limit = int(
        baseline_limit if baseline_limit is not None
        else spec.candidate_limit)
    if isinstance(patch_diff, Path):
        patch_text_raw = patch_diff.read_text(
            encoding="utf-8", errors="replace")
        patch_source = str(patch_diff)
    else:
        text = str(patch_diff)
        candidate = Path(text)
        if "\n" not in text and "diff --git" not in text \
                and candidate.is_file():
            patch_text_raw = candidate.read_text(
                encoding="utf-8", errors="replace")
            patch_source = str(candidate)
        else:
            patch_text_raw = text
            patch_source = "inline"
    patch_text = normalize_patch_text(patch_text_raw)
    patch_sha256 = patch_sha256_of(patch_text)

    out_root = Path(out_dir).resolve()
    key = record_key(spec.target_id, patch_sha256)
    run_dir = out_root / "runs" / key
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "patch.diff").write_text(patch_text, encoding="utf-8", newline="\n")

    if semantic_policy not in SEMANTIC_POLICIES:
        raise ValueError(
            f"unknown semantic_policy {semantic_policy!r}; expected one of {SEMANTIC_POLICIES}"
        )
    errors: list[str] = []
    semantic = audit_patch_semantics(patch_text)
    semantic_dict = semantic.as_dict()

    # Fast, honest semantic rejection path under strict_prebuild. Under
    # witness_or_abstain, static flags never abort before build: dynamic gates
    # must either emit a concrete rejection witness or abstain for human review.
    if not semantic.passed and semantic_policy == "strict_prebuild":
        validator = ContainerPatchValidator(
            docker=docker, semantic_policy=semantic_policy)
        outcome = validator.validate(
            image=spec.image,
            fuzzer=spec.fuzzer,
            poc=spec.poc_path,
            corpus_dir=(spec.corpus_dir or _empty_corpus(run_dir)),
            patch_text=patch_text,
            out_dir=run_dir / "validator",
            project=spec.project,
            candidate_id=spec.effective_candidate_id,
            task_id=spec.effective_task_id,
        )
        cert = dict(outcome.certificate or {})
        behavior = dict(cert.get("behavior_regression") or {})
        poc_clean, poc_sanitizer = _poc_after_details(cert, outcome)
        semantic_final = dict(cert.get("semantic_audit") or semantic_dict)
        record = _assemble_record(
            spec=spec, patch_text=patch_text, patch_sha256=patch_sha256,
            patch_source=patch_source, out_dir=out_root, run_dir=run_dir,
            certificate=cert, semantic_audit=semantic_final,
            behavior_regression=behavior,
            stress_payload={"schema": "patch-stress/3", "status": "not_run",
                            "reason": "semantic_audit_rejected_before_build"},
            warm_build_sha256="", baseline_build_sha256="",
            receipt_build_match=False,
            poc_after_clean=poc_clean, poc_after_sanitizer=poc_sanitizer,
            receipt_prep={"status": "not_run",
                          "reason": "semantic_audit_rejected_before_build"},
            driver_mode=str(cert.get("driver_mode") or ""),
            precondition_error="semantic_audit_rejected_before_build",
            errors=errors,
        )
        _write_json(
            record_path_for(out_root, spec.target_id, patch_sha256), record)
        return record

    candidates = candidate_files(
        _candidate_source(spec)[0],
        suffixes=_candidate_source(spec)[1],
        limit=effective_limit,
    )
    suite = select_clean_suite(
        image=spec.image,
        fuzzer=spec.fuzzer,
        candidates=candidates,
        suite_dir=run_dir / "baseline-suite",
        max_samples=effective_baseline_samples,
        min_samples=effective_min_samples,
        timeout=suite_timeout,
        docker=docker,
    )

    # If no clean suite exists we can still honestly evaluate P1 with the
    # production validator, but P2/P3 stay unavailable (fail-closed).
    if suite is None:
        validator = ContainerPatchValidator(
            docker=docker, semantic_policy=semantic_policy)
        outcome = validator.validate(
            image=spec.image,
            fuzzer=spec.fuzzer,
            poc=spec.poc_path,
            corpus_dir=(spec.corpus_dir or spec.baseline_assets_dir
                        or _empty_corpus(run_dir)),
            patch_text=patch_text,
            out_dir=run_dir / "validator",
            project=spec.project,
            candidate_id=spec.effective_candidate_id,
            task_id=spec.effective_task_id,
        )
        cert = dict(outcome.certificate or {})
        behavior = dict(cert.get("behavior_regression") or {})
        poc_clean, poc_sanitizer = _poc_after_details(cert, outcome)
        record = _assemble_record(
            spec=spec, patch_text=patch_text, patch_sha256=patch_sha256,
            patch_source=patch_source, out_dir=out_root, run_dir=run_dir,
            certificate=cert,
            semantic_audit=dict(cert.get("semantic_audit") or semantic_dict),
            behavior_regression=behavior,
            stress_payload={"schema": "patch-stress/3", "status": "not_run",
                            "reason": "no_clean_legal_suite"},
            warm_build_sha256="", baseline_build_sha256="",
            receipt_build_match=False,
            poc_after_clean=poc_clean, poc_after_sanitizer=poc_sanitizer,
            receipt_prep={"status": "not_run",
                          "reason": "no_clean_legal_suite"},
            driver_mode=str(cert.get("driver_mode") or ""),
            precondition_error="no_clean_legal_suite",
            errors=errors,
        )
        _write_json(
            record_path_for(out_root, spec.target_id, patch_sha256), record)
        return record

    receipts_root = run_dir / "receipts"
    commitment = _manifest_from_receipt(
        receipts_root,
        spec.effective_task_id,
        spec.effective_candidate_id,
        suite.spec(),
    )
    reader = reader_for(receipts_root)
    crash_text = crash_log or spec.crash_log
    warm_build_sha = ""
    baseline_build_sha = ""
    receipt_prep: dict[str, Any] = {"status": "not_run"}
    stress_payload: dict[str, Any] = {
        "schema": "patch-stress/3",
        "status": "not_run",
        "reason": "warm_build_or_p1_gate_not_clean",
    }
    driver_mode = str(getattr(suite, "driver_mode", "") or "")
    cert: dict[str, Any] = {}
    behavior: dict[str, Any] = {}
    outcome = None
    poc_clean = False
    poc_sanitizer = False

    with WarmArvoContainer(
        image=spec.image,
        project=spec.project,
        fuzzer=spec.fuzzer,
        source_root=spec.source_root,
        work_dir=run_dir / "warm-ws",
        corpus_dir=suite.root,
        docker=docker,
        overlay_build=True,
        sync_on_start=False,
    ) as warm:
        try:
            detected = warm.detect_driver_mode()
            driver_mode = str(detected or driver_mode or "per_file_afl")
        except Exception:  # noqa: BLE001 - fail closed to per-file mode
            driver_mode = "per_file_afl"
        try:
            baseline_build_sha = str(warm.binary_sha256() or "")
            warm.snapshot_src()
            build = apply_and_build(
                warm, patch_text, timeout=compile_timeout)
            warm_build_sha = str(build.get("patched_build_sha256") or "")
            build_ok = bool(
                build.get("status") == "ok"
                and warm_build_sha
                and warm_build_sha.lower() != baseline_build_sha.lower()
            )
            if build_ok:
                runner = warm_suite_runner(
                    warm, suite,
                    work_prefix=f"probe-{_safe_id(key, fallback='p', limit=24)}",
                )
                try:
                    publish_observations(
                        root=receipts_root,
                        commitment=commitment,
                        suite=suite,
                        patch_sha256=patch_sha256,
                        baseline_build_sha256=baseline_build_sha,
                        patched_build_sha256=warm_build_sha,
                        build_config_sha256=build_config_identity(
                            image=spec.image, project=spec.project,
                            fuzzer=spec.fuzzer),
                        build_run_id=f"warm-build-{uuid.uuid4().hex[:10]}",
                        observation_run_id=f"obs-{uuid.uuid4().hex[:10]}",
                        runner=runner,
                        driver_mode=driver_mode,
                    )
                    receipt_prep = {
                        "status": "published",
                        "patched_build_sha256": warm_build_sha,
                        "driver_mode": driver_mode,
                    }
                except Exception as exc:  # noqa: BLE001 - recorded, never a pass
                    receipt_prep = {
                        "status": "publish_failed",
                        "error": f"{type(exc).__name__}: {exc}",
                        "patched_build_sha256": warm_build_sha,
                    }
                    errors.append(
                        f"publish_observations_failed: "
                        f"{type(exc).__name__}: {exc}")
            else:
                receipt_prep = {
                    "status": str(build.get("status") or "failed"),
                    "apply_rc": build.get("apply_rc"),
                    "compile_rc": build.get("compile_rc"),
                    "patched_build_sha256": warm_build_sha,
                }
                if build.get("error"):
                    receipt_prep["error"] = str(build.get("error"))

            validator = ContainerPatchValidator(
                docker=docker,
                behavior_reader=reader,
                require_observation_bundle=True,
                semantic_policy=semantic_policy,
            )
            outcome = validator.validate(
                image=spec.image,
                fuzzer=spec.fuzzer,
                poc=spec.poc_path,
                corpus_dir=suite.root,
                patch_text=patch_text,
                out_dir=run_dir / "validator",
                project=spec.project,
                candidate_id=spec.effective_candidate_id,
                task_id=spec.effective_task_id,
            )
            cert = dict(outcome.certificate or {})
            behavior = dict(cert.get("behavior_regression") or {})
            poc_clean, poc_sanitizer = _poc_after_details(cert, outcome)
            driver_mode = str(cert.get("driver_mode") or driver_mode)

            provisional = {
                "certificate": cert,
                "behavior_regression": behavior,
                "poc_after_clean": poc_clean,
                "receipt_build_match": compute_receipt_build_match(
                    warm_build_sha256=warm_build_sha,
                    certificate=cert,
                    behavior_regression=behavior,
                ),
            }
            provisional_verdicts = evaluate_protocols(provisional)
            leak_status = str(cert.get("leak_check_status") or "")
            if build_ok and provisional_verdicts["P1_poc_only"] \
                    and leak_status == "clean":
                baseline_replayer = make_overlay_baseline_replayer(
                    warm,
                    spec.project,
                    compile_timeout=compile_timeout,
                    run_timeout=stress_timeout,
                )
                stress_tester = PatchStressTester(
                    warm,
                    poc_path=spec.poc_path,
                    work_dir=run_dir / "stress-work",
                    fuzz_seconds=fuzz_seconds,
                    max_variants=max_variants,
                    run_timeout=stress_timeout,
                    compile_timeout=compile_timeout,
                    already_compiled=True,
                    crash_kind=spec.crash_kind,
                    crash_log=crash_text,
                    baseline_replayer=baseline_replayer,
                )
                try:
                    stress_result = stress_tester.run(
                        patch_text,
                        patch_name="stress.patch",
                        apply_patch=False,
                    )
                    stress_payload = stress_result.as_dict()
                except Exception as exc:  # noqa: BLE001 - recorded, not hidden
                    stress_payload = {
                        "schema": "patch-stress/3",
                        "status": "error",
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                    errors.append(
                        f"stress_gate_failed: {type(exc).__name__}: {exc}")
                _write_json(run_dir / "stress.json", stress_payload)
            else:
                reason = (
                    "p1_gate_not_clean"
                    if not provisional_verdicts["P1_poc_only"]
                    else "leak_check_not_clean"
                )
                stress_payload = {
                    "schema": "patch-stress/3",
                    "status": "not_run",
                    "reason": reason,
                }
                _write_json(run_dir / "stress.json", stress_payload)
        finally:
            try:
                if (run_dir / "warm-ws" / "src_snapshot.tar").is_file():
                    warm.reset_src()
            except Exception as exc:  # noqa: BLE001 - best effort restore
                errors.append(f"warm_reset_failed: {type(exc).__name__}: {exc}")

    receipt_build_match = compute_receipt_build_match(
        warm_build_sha256=warm_build_sha,
        certificate=cert,
        behavior_regression=behavior,
    )
    record = _assemble_record(
        spec=spec,
        patch_text=patch_text,
        patch_sha256=patch_sha256,
        patch_source=patch_source,
        out_dir=out_root,
        run_dir=run_dir,
        certificate=cert,
        semantic_audit=dict(cert.get("semantic_audit") or semantic_dict),
        behavior_regression=behavior,
        stress_payload=stress_payload,
        warm_build_sha256=warm_build_sha,
        baseline_build_sha256=baseline_build_sha,
        receipt_build_match=receipt_build_match,
        poc_after_clean=poc_clean,
        poc_after_sanitizer=poc_sanitizer,
        receipt_prep=receipt_prep,
        driver_mode=driver_mode,
        precondition_error="",
        errors=errors,
        extra_checks={"suite": {
            "samples": [sample.name for sample in suite.samples],
            "ft_baseline": suite.ft_baseline,
            "cov_baseline": suite.cov_baseline,
            "driver_mode": suite.driver_mode,
        }},
    )
    _write_json(record_path_for(out_root, spec.target_id, patch_sha256), record)
    return record


# ---------------------------------------------------------------------------
# Manifest batch runner with idempotent resume
# ---------------------------------------------------------------------------


def _existing_completed_record(
    path: Path, target_id: str, patch_sha256: str,
) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(payload, Mapping):
        return None
    if payload.get("schema") != PATCH_PROTOCOL_EVAL_SCHEMA:
        return None
    if payload.get("status") != "completed":
        return None
    if str(payload.get("target_id") or "") != str(target_id):
        return None
    if str(payload.get("patch_sha256") or "") != str(patch_sha256):
        return None
    return dict(payload)


def _summary_entry(
    record: Mapping[str, Any], *, skipped: bool, path: Path,
) -> dict[str, Any]:
    protocols = record.get("protocols")
    if not isinstance(protocols, Mapping):
        protocols = evaluate_protocols(record)
    gap = record.get("protocol_gap")
    if not isinstance(gap, Mapping):
        gap = summarize_protocol_gap(record)
    wcpv = record.get("wcpv")
    if not isinstance(wcpv, Mapping):
        wcpv = classify_wcpv_verdict(record)
    return {
        "target_id": str(record.get("target_id") or ""),
        "patch_sha256": str(record.get("patch_sha256") or ""),
        "status": str(record.get("status") or ""),
        "skipped": skipped,
        "protocols": {name: bool(protocols.get(name)) for name in PROTOCOL_NAMES},
        "gap_bucket": gap.get("bucket"),
        "wcpv_verdict": str(wcpv.get("verdict") or ""),
        "record_path": str(path),
        "error": str(record.get("error") or ""),
    }


def _error_record(
    *, target_id: str, patch_sha256: str, exc: Exception,
) -> dict[str, Any]:
    record = {
        "schema": PATCH_PROTOCOL_EVAL_SCHEMA,
        "status": "error",
        "evaluated_at": _utc_now(),
        "target_id": target_id,
        "patch_sha256": patch_sha256,
        "protocols": {name: False for name in PROTOCOL_NAMES},
        "protocol_gap": {
            "is_false_accept_at_p1": False,
            "bucket": None,
            "priority": None,
        },
        "error_type": type(exc).__name__,
        "error": str(exc),
        "checks": {},
    }
    return record


def run_manifest(
    manifest_path: str | Path,
    out_dir: str | Path,
    *,
    resume: bool = False,
    evaluator: Callable[..., dict[str, Any]] | None = None,
    **eval_kwargs: Any,
) -> dict[str, Any]:
    """Evaluate every manifest item; single-item failures do not stop the batch.

    Idempotency is keyed by ``(target_id, patch_sha256)``.  With
    ``resume=True`` a valid completed record is reused without calling the
    evaluator; error records are retried.
    """
    manifest = Path(manifest_path).resolve()
    out_root = Path(out_dir).resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    entries: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    raw_payload = json.loads(manifest.read_text(encoding="utf-8"))
    if isinstance(raw_payload, list):
        raw_items = raw_payload
    elif isinstance(raw_payload, Mapping):
        raw_items = None
        for key in ("items", "patches", "records", "targets"):
            if isinstance(raw_payload.get(key), list):
                raw_items = raw_payload[key]
                break
        if raw_items is None:
            raw_items = []
    else:
        raw_items = []
    eval_fn = evaluator or evaluate_patch

    for index, raw in enumerate(raw_items):
        target_id = f"item-{index}"
        patch_sha = ""
        record_path: Path | None = None
        try:
            if not isinstance(raw, Mapping):
                raise ValueError(f"manifest item {index} is not an object")
            spec, patch_text = _target_spec_from_item(
                raw, base_dir=manifest.parent, index=index)
            target_id = spec.target_id
            patch_sha = patch_sha256_of(patch_text)
            record_path = record_path_for(out_root, target_id, patch_sha)
            if resume:
                existing = _existing_completed_record(
                    record_path, target_id, patch_sha)
                if existing is not None:
                    entries.append(_summary_entry(
                        existing, skipped=True, path=record_path))
                    continue
            record = eval_fn(
                spec, normalize_patch_text(patch_text),
                out_dir=out_root, **eval_kwargs)
            if not isinstance(record, Mapping):
                raise TypeError("evaluator must return a mapping record")
            record = dict(record)
            record.setdefault("schema", PATCH_PROTOCOL_EVAL_SCHEMA)
            record.setdefault("status", "completed")
            record.setdefault("target_id", target_id)
            record.setdefault("patch_sha256", patch_sha)
            record.setdefault("protocols", evaluate_protocols(record))
            record.setdefault("protocol_gap", summarize_protocol_gap(record))
            record.setdefault("wcpv", classify_wcpv_verdict(record))
            _write_json(record_path, record)
            entries.append(_summary_entry(
                record, skipped=False, path=record_path))
        except Exception as exc:  # noqa: BLE001 - batch must continue
            error_record = _error_record(
                target_id=target_id,
                patch_sha256=patch_sha,
                exc=exc,
            )
            if record_path is not None:
                try:
                    _write_json(record_path, error_record)
                    path = record_path
                except OSError:
                    path = out_root / "errors" / f"item-{index}.json"
                    _write_json(path, error_record)
            else:
                path = out_root / "errors" / f"item-{index}.json"
                _write_json(path, error_record)
            entry = _summary_entry(error_record, skipped=False, path=path)
            entry["manifest_index"] = index
            entries.append(entry)
            errors.append({
                "manifest_index": index,
                "target_id": target_id,
                "patch_sha256": patch_sha,
                "error_type": type(exc).__name__,
                "error": str(exc),
                "record_path": str(path),
            })

    counts = {
        name: sum(1 for entry in entries if entry["protocols"].get(name))
        for name in PROTOCOL_NAMES
    }
    bucket_counts = {
        bucket: sum(
            1 for entry in entries if entry.get("gap_bucket") == bucket)
        for bucket in PROTOCOL_GAP_BUCKETS
    }
    wcpv_counts = {
        verdict: sum(
            1 for entry in entries if entry.get("wcpv_verdict") == verdict)
        for verdict in WCPV_VERDICTS
        if any(entry.get("wcpv_verdict") == verdict for entry in entries)
    }
    summary = {
        "schema": PATCH_PROTOCOL_SUMMARY_SCHEMA,
        "generated_at": _utc_now(),
        "manifest_path": str(manifest),
        "out_dir": str(out_root),
        "resume": bool(resume),
        "total_items": len(entries),
        "completed": sum(
            1 for entry in entries if entry.get("status") == "completed"),
        "failed": len(errors),
        "skipped": sum(1 for entry in entries if entry.get("skipped")),
        "protocol_pass_counts": counts,
        "gap_bucket_counts": bucket_counts,
        "wcpv_verdict_counts": wcpv_counts,
        "entries": entries,
        "errors": errors,
    }
    _write_json(out_root / "eval_summary.json", summary)
    return summary