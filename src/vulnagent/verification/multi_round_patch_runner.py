"""Shared multi-round patch-search policy for production and experiments.

The runner owns only deterministic policy: bounded beam retention, orthogonal
branch selection, progressive-base priority and compact deep-round guards.
Callers inject generation, container validation, receipts and stress execution;
this module never contacts a model, starts a container or upgrades a verdict.
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, field
from typing import Any, Mapping

from vulnagent.verification.patch_beam import (
    PatchBeamCandidate,
    PatchBeamEngine,
    PatchBeamEvaluation,
    StrategyBranch,
    orthogonal_strategies,
)
from vulnagent.verification.patch_investigator import (
    DEEP_ROUND_MAX_STEPS,
    DEEP_ROUND_TIMEOUT_SECONDS,
    deep_round_request_options,
    deep_round_step_budget,
)

__all__ = [
    "DEEP_ROUND_MAX_STEPS",
    "DEEP_ROUND_TIMEOUT_SECONDS",
    "DeepRoundDecision",
    "MultiRoundPatchRunner",
    "classify_failure_kind",
    "deep_round_request_options",
    "deep_round_step_budget",
    "downstream_line_progression",
    "extract_crash_signature",
    "incremental_kind_for_outcome",
    "is_distinct_crash_progression",
    "is_ft_collapsed",
    "ft_not_collapsed",
    "poc_is_clear",
    "stress_crashed_count",
    "stress_is_clean",
]

INCREMENTAL_BASE_PRIORITY = {
    "crash_signature_progressed": 1,
    "leak_cleanup_on_crash_free_base": 2,
    "stress_variant_repair": 3,
}


def stress_is_clean(stress_record: dict | None) -> bool:
    """Return true only for an explicit clean ``patch-stress/3`` outcome."""
    if not isinstance(stress_record, dict):
        return False
    return str(stress_record.get("status") or "") in {
        "clean", "clean_with_preexisting_note",
    }


def stress_crashed_count(stress_record: dict | None) -> int:
    """Count observed variant crashes plus a crashing Layer-B observation."""
    if not isinstance(stress_record, dict):
        return 0
    try:
        count = max(0, int(stress_record.get("variants_crashed") or 0))
    except (TypeError, ValueError):
        count = 0
    layer_b = stress_record.get("layer_b")
    return count + int(isinstance(layer_b, dict) and bool(layer_b.get("crashed")))


def ft_not_collapsed(outcome: object) -> bool:
    """Use measured libFuzzer features or a valid per-file behavior suite."""
    cert_value = getattr(outcome, "certificate", None)
    cert = dict(cert_value) if isinstance(cert_value, dict) else {}
    behavior_value = getattr(outcome, "behavior_regression", None)
    if isinstance(behavior_value, dict):
        for key, value in behavior_value.items():
            cert.setdefault(key, value)
    cert.setdefault(
        "baseline_confirmed", getattr(outcome, "baseline_confirmed", None))
    cert.setdefault(
        "regression_exit_code", getattr(outcome, "regression_exit_code", None))
    if (cert.get("coverage_gate_mode") == "per_file_behavior_suite"
            and cert.get("driver_mode") == "per_file_afl"
            and cert.get("baseline_confirmed") is True
            and cert.get("regression_exit_code") == 0
            and not cert.get("new_crashes_on_fixed")):
        return True
    base = getattr(outcome, "ft_baseline", None)
    fixed = getattr(outcome, "ft_fixed", None)
    if not isinstance(base, (int, float)) or not isinstance(fixed, (int, float)):
        return False
    return float(fixed) >= float(base)


def is_ft_collapsed(outcome: object) -> bool:
    """Return true only for a measured drop below 90 percent of baseline."""
    base = getattr(outcome, "ft_baseline", None)
    fixed = getattr(outcome, "ft_fixed", None)
    if not isinstance(base, (int, float)) or not isinstance(fixed, (int, float)):
        return False
    return float(base) > 0 and float(fixed) < 0.9 * float(base)


def poc_is_clear(outcome: object) -> bool:
    """Require a rebuilt binary and a real zero exit on the original PoC."""
    return bool(
        getattr(outcome, "applied", False)
        and getattr(outcome, "poc_exit_code_after", None) == 0
        and "poc_still_triggers" not in set(getattr(outcome, "reasons", []) or [])
    )


def classify_failure_kind(
    outcome: object,
    stress_record: dict[str, object] | None = None,
) -> str:
    """Classify the primary observed failure for orthogonal beam expansion."""
    reasons = {str(item) for item in (getattr(outcome, "reasons", []) or [])}
    leak_status = str(getattr(outcome, "leak_check_status", "") or "")
    if "leak_detected" in reasons or leak_status not in {"", "clean", "not_run"}:
        return "leak_detected"
    if is_ft_collapsed(outcome):
        return "coverage_collapsed"
    if isinstance(stress_record, dict):
        status = str(stress_record.get("status") or "")
        if status in {"bandaid_patch_bypassed", "introduced_regression"}:
            return status
    if "regression_gate_failed" in reasons and not ft_not_collapsed(outcome):
        base = getattr(outcome, "ft_baseline", None)
        fixed = getattr(outcome, "ft_fixed", None)
        if (isinstance(base, (int, float)) and isinstance(fixed, (int, float))
                and fixed < base):
            return "coverage_collapsed"
    return "boundary"


def extract_crash_signature(log_text: str) -> dict[str, str]:
    """Return the canonical signature from the single shared implementation."""
    from vulnagent.verification.patch_stress_tester import (
        extract_crash_signature as shared_signature,
    )

    return shared_signature(log_text)


def is_distinct_crash_progression(
    new_sig: dict[str, str],
    seen_sigs: list[dict[str, str]] | tuple[dict[str, str], ...],
) -> bool:
    """Reject unattributed, repeated or same-function crash signatures."""
    if not isinstance(new_sig, dict) or not new_sig:
        return False
    new_err = str(new_sig.get("error_kind") or "").strip().lower()
    new_func = str(new_sig.get("top_func") or "").strip()
    new_dedup = str(new_sig.get("dedup_token") or "").strip()
    if not new_func or not new_err or new_err == "unknown" or not seen_sigs:
        return False
    for previous in seen_sigs:
        if not isinstance(previous, dict) or not previous:
            continue
        if (new_dedup and previous.get("dedup_token")
                and new_dedup == previous.get("dedup_token")):
            return False
        if previous.get("top_func") and new_func == previous.get("top_func"):
            return False
        if (new_sig.get("canonical")
                and new_sig.get("canonical") == previous.get("canonical")):
            return False
    return True


def _normalize_site(site: str) -> str:
    path, separator, line = str(site or "").rpartition(":")
    if not separator:
        return str(site or "")
    return f"{posixpath.normpath(path)}:{line}"


def downstream_line_progression(
    old_site: str,
    new_site: str,
    outcome: object,
    *,
    minimum_line_delta: int = 10,
) -> dict[str, object] | None:
    """Classify a same-file line move without declaring the patch valid."""
    if not bool(getattr(outcome, "applied", False)):
        return None
    patched_sha = str(getattr(outcome, "patched_build_sha256", "") or "")
    vuln_sha = str(getattr(outcome, "vuln_build_sha256", "") or "")
    if not patched_sha or not vuln_sha or patched_sha == vuln_sha:
        return None
    old_path, _, old_line_text = _normalize_site(old_site).rpartition(":")
    new_path, _, new_line_text = _normalize_site(new_site).rpartition(":")
    try:
        old_line = int(old_line_text)
        new_line = int(new_line_text)
    except (TypeError, ValueError):
        return None
    if not old_path or old_path != new_path:
        return None
    line_delta = new_line - old_line
    if abs(line_delta) < max(1, int(minimum_line_delta)):
        return None
    if line_delta < 0:
        return {
            "kind": "upstream_line_regression",
            "old_site": old_site,
            "new_site": new_site,
            "line_delta": line_delta,
            "feedback": (
                f"UPSTREAM LINE REGRESSION ({old_site} -> {new_site}): the "
                "new candidate did not preserve the earlier cumulative repair, "
                f"and the same PoC moved back to {new_site}. RESTORE the "
                "previous compiled cumulative patch instead of replacing it "
                "with a partial diff, then add the missing downstream guards."
            ),
        }
    return {
        "kind": "downstream_line_progression",
        "old_site": old_site,
        "new_site": new_site,
        "line_delta": line_delta,
        "feedback": (
            f"DOWNSTREAM LINE PROGRESSION ({old_site} -> {new_site}): your "
            f"previous compiled patch eliminated the crash at {old_site}, and "
            f"the same PoC now advances to a new crash at {new_site}. KEEP "
            f"your previous valid bounds check at {old_site} and add the "
            f"missing bounds guard at {new_site} (and inspect any remaining "
            "unsafe reads/writes in the same function)."
        ),
    }


def incremental_kind_for_outcome(
    outcome: object,
    stress_record: dict[str, object] | None,
    *,
    crash_progressed: bool = False,
) -> str:
    """Classify an eligible progressive base from observed evidence only."""
    if not ft_not_collapsed(outcome):
        return ""
    stress_status = (
        str(stress_record.get("status") or "")
        if isinstance(stress_record, dict) else ""
    )
    poc_clear = poc_is_clear(outcome)
    leak_status = str(getattr(outcome, "leak_check_status", "") or "")
    if (
        poc_clear
        and leak_status == "clean"
        and stress_status in {
            "bandaid_patch_bypassed",
            "stateful_unverified_regression",
            "introduced_regression",
        }
    ):
        return "stress_variant_repair"
    if poc_clear and leak_status != "clean":
        return "leak_cleanup_on_crash_free_base"
    patched = str(getattr(outcome, "patched_build_sha256", "") or "")
    vulnerable = str(getattr(outcome, "vuln_build_sha256", "") or "")
    if (crash_progressed and getattr(outcome, "applied", False) and not poc_clear
            and "poc_still_triggers" in set(getattr(outcome, "reasons", []) or [])
            and bool((getattr(outcome, "semantic_audit", {}) or {}).get("passed", True))
            and patched and vulnerable and patched != vulnerable):
        return "crash_signature_progressed"
    return ""


@dataclass(frozen=True, slots=True)
class DeepRoundDecision:
    """Fail-closed compact-round authorization and bounded request settings."""

    enabled: bool
    allowed: bool
    pending_attempts: int | None
    request_options: dict[str, object] = field(default_factory=dict)
    max_steps: int = 12
    reason: str = ""


class MultiRoundPatchRunner:
    """Deterministic state machine shared by the port and experiment driver."""

    def __init__(
        self,
        *,
        max_rounds: int,
        beam_width: int = 2,
        planner_round: int = 0,
        max_steps: int = 12,
        request_options: Mapping[str, object] | None = None,
    ) -> None:
        self.engine = PatchBeamEngine(beam_width=beam_width, max_rounds=max_rounds)
        self.planner_round = max(0, int(planner_round or 0))
        self.max_steps = max(1, int(max_steps))
        self.request_options = dict(request_options or {})
        self.beam_entries: list[
            tuple[PatchBeamCandidate, PatchBeamEvaluation, dict[str, object]]
        ] = []
        self.trace: list[dict[str, object]] = []

    @property
    def beam_width(self) -> int:
        return self.engine.beam_width

    @property
    def best(self) -> tuple[
        PatchBeamCandidate, PatchBeamEvaluation, dict[str, object]
    ] | None:
        return self.beam_entries[0] if self.beam_entries else None

    def branches(
        self,
        round_index: int,
        *,
        failure_kind: str = "boundary",
        has_incremental_base: bool = False,
        deep_round: bool = False,
    ) -> list[StrategyBranch | None]:
        """Expand orthogonal branches only in non-deep rounds after round one."""
        if round_index >= 2 and self.beam_width >= 2 and not deep_round:
            return list(orthogonal_strategies(
                failure_kind=failure_kind,
                has_incremental_base=has_incremental_base,
            )[: self.beam_width])
        return [None]

    @staticmethod
    def incremental_base(
        best_incremental: dict[str, object] | None,
        *,
        enabled: bool,
        failure_kind: str,
    ) -> dict[str, object] | None:
        """Copy an eligible base; collapsed coverage always returns to baseline."""
        if enabled and best_incremental is not None and failure_kind != "coverage_collapsed":
            return dict(best_incremental)
        return None

    @staticmethod
    def accepts_incremental(
        current: dict[str, object] | None,
        proposed_kind: str,
        *,
        variant_crashes: int = 0,
    ) -> bool:
        """Enforce stress > leak-clean cleanup > distinct crash progression."""
        proposed_rank = INCREMENTAL_BASE_PRIORITY.get(str(proposed_kind), 0)
        if proposed_rank == 0:
            return False
        if current is None:
            return True
        current_kind = str(current.get("kind") or "")
        current_rank = INCREMENTAL_BASE_PRIORITY.get(current_kind, 0)
        if proposed_rank != current_rank:
            return proposed_rank > current_rank
        if proposed_kind == "stress_variant_repair":
            try:
                previous = int(current.get("variant_crashes", 0) or 0)
            except (TypeError, ValueError):
                previous = 0
            return int(variant_crashes) <= previous
        return True

    def record(
        self,
        candidate: PatchBeamCandidate,
        evaluation: PatchBeamEvaluation,
        metadata: dict[str, object],
        *,
        branch_index: int = 0,
    ) -> None:
        """Retain the bounded Top-K beam without changing any verdict fields."""
        self.beam_entries.append((candidate, evaluation, metadata))
        self.beam_entries.sort(key=lambda item: item[1].rank_key(), reverse=True)
        del self.beam_entries[self.beam_width:]
        self.trace.append({
            "round": candidate.round_index,
            "branch": branch_index,
            "strategy": candidate.strategy,
            "patch_sha256": candidate.digest,
            **evaluation.as_dict(),
        })

    def deep_round(
        self,
        round_index: int,
        *,
        pending_attempts: int | None,
    ) -> DeepRoundDecision:
        """Permit a deep round only with an explicit zero-pending observation."""
        enabled = self.planner_round > 0 and round_index >= self.planner_round
        allowed = not enabled or pending_attempts == 0
        options = dict(self.request_options)
        if enabled:
            options.setdefault("max_tokens", 6144)
            options.setdefault("reasoning_effort", "low")
        return DeepRoundDecision(
            enabled=enabled,
            allowed=allowed,
            pending_attempts=pending_attempts,
            request_options=deep_round_request_options(
                options, compact_context=enabled),
            max_steps=deep_round_step_budget(
                self.max_steps, compact_context=enabled),
            reason="" if allowed else "usage_unresolved",
        )

    def as_dict(self) -> dict[str, object]:
        """Serializable public trace; private model reasoning is never stored."""
        best = self.best
        return {
            "beam_width": self.beam_width,
            "max_rounds": self.engine.max_rounds,
            "planner_round": self.planner_round,
            "beam_best": None if best is None else {
                "strategy": best[0].strategy,
                "round_index": best[0].round_index,
                "patch_sha256": best[0].digest,
                "evaluation": best[1].as_dict(),
            },
            "beam_trace": list(self.trace),
        }
