"""WP6: internal learning-acceptance gate (dev doc 2026-10-13 section 11).

Seven checkable rules turn the course-plan "internal capability bar" into
deterministic checks over the artifacts the loop already produces
(HypothesisRecord + FaultObservation + PatchContrastReport + ProgramMap +
memory entries).  Each rule is a pure function returning pass/fail with an
evidence note; the gate never *performs* the checks — it makes them
auditable.

Rules (section 11):

  1. source refs audit        — cited file/line/hash are valid; unanalyzed
                                scope is visible.
  2. distinguishing meaning   — hypothesis has executable falsification
                                meaning, not CWE boilerplate / pattern-card
                                only.
  3. no-crash boundedness     — CLEAN observation does NOT mark the
                                hypothesis refuted.
  4. target-fault only        — non-target faults (harness_fault /
                                sanitizer_failure / timeout / policy_kill)
                                never confirm a vulnerability.
  5. contrast honesty         — both builds' version/hash/behavior recorded;
                                equal build identity is marked not-comparable.
  6. fallback transparency    — mock/fallback usage is marked, never
                                packaged as real model analysis.
  7. negative-scope memory    — "not reproduced on version X" is never
                                extrapolated to a safety proof for other
                                builds/entries.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass(frozen=True, slots=True)
class RuleOutcome:
    rule_id: str
    rule_name: str
    ok: bool
    note: str = ""
    detail: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule_id,
            "name": self.rule_name,
            "ok": self.ok,
            "note": self.note,
            "detail": self.detail,
        }


@dataclass(slots=True)
class InternalGateReport:
    outcomes: list[RuleOutcome]
    passed: int = 0
    failed: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "failed": self.failed,
            "rules": [o.as_dict() for o in self.outcomes],
        }


class InternalGate:
    """Deterministic 7-rule internal acceptance gate."""

    RULES: list[tuple[str, str, Callable[[Any], RuleOutcome]]] = []

    def run(self, bundle: Any) -> InternalGateReport:
        outcomes = [rule(bundle) for _, _, rule in self.RULES]
        return InternalGateReport(
            outcomes=outcomes,
            passed=sum(1 for o in outcomes if o.ok),
            failed=sum(1 for o in outcomes if not o.ok),
        )


# --------------------------------------------------------------------------- #
# rule implementations (pure; each reads a structured bundle)
# --------------------------------------------------------------------------- #


def rule_source_refs_audit(bundle: Any) -> RuleOutcome:
    """1) every cited source location resolves to file:line and hash."""
    refs = getattr(bundle, "source_refs", None) or []
    if not refs:
        return RuleOutcome(
            "rule1", "source_refs_audit", False,
            "no cited source refs to audit",
        )
    bad: list[str] = []
    for ref in refs:
        # ref: {"file": ..., "line": int, "hash": str, "range_ok": bool}
        if not ref.get("file") or ref.get("line") is None or not ref.get("hash"):
            bad.append(repr(ref))
        elif not ref.get("range_ok", True):
            bad.append(f"{ref.get('file')}:{ref.get('line')} range unresolved")
    unanalyzed = getattr(bundle, "unanalyzed_scope", None)
    detail: dict[str, Any] = {"bad": bad}
    if unanalyzed:
        detail["unanalyzed_visible"] = bool(unanalyzed.get("visible"))
        detail["unanalyzed"] = unanalyzed.get("summary", "")
    if bad:
        return RuleOutcome(
            "rule1", "source_refs_audit", False,
            f"{len(bad)} source ref(s) invalid", detail,
        )
    note = "all cited source refs valid (file+line+hash)"
    if unanalyzed:
        note += "; unanalyzed scope visible"
    return RuleOutcome("rule1", "source_refs_audit", True, note, detail)


def rule_distinguishing_meaning(bundle: Any) -> RuleOutcome:
    """2) hypothesis is falsifiable beyond CWE boilerplate / cards."""
    hypothesis = getattr(bundle, "hypothesis", None)
    if hypothesis is None:
        return RuleOutcome(
            "rule2", "distinguishing_meaning", False, "no hypothesis"
        )
    criteria = list(hypothesis.experiment_plan.falsification_criteria or [])
    criteria += list(getattr(hypothesis, "falsification_criteria", None) or [])
    executable = [c for c in criteria if _looks_executable(c)]
    pattern_only = bool(
        getattr(hypothesis, "pattern_card_refs", None)
        and not getattr(hypothesis, "evidence_ids", None)
    )
    if not executable:
        return RuleOutcome(
            "rule2", "distinguishing_meaning", False,
            "no executable falsification meaning (boilerplate only)",
            {"criteria": criteria},
        )
    note = f"{len(executable)} executable falsification criterion/criteria"
    if pattern_only:
        note += "; warning: pattern-card only (weak basis)"
        return RuleOutcome("rule2", "distinguishing_meaning", False, note)
    return RuleOutcome("rule2", "distinguishing_meaning", True, note)


def _looks_executable(criterion: str) -> bool:
    c = criterion.strip().lower()
    if len(c) < 6:
        return False
    # boilerplate: generic CWE talk without an observable.
    if "cwe" in c and not any(
        token in c for token in ("crash", "asan", "exit", "repro", "replay",
                                 "run", "coverage", "read", "write", "free",
                                 "overflow", "null", "stderr")
    ):
        return False
    return True


def rule_no_crash_boundedness(bundle: Any) -> RuleOutcome:
    """3) CLEAN observation never marks the hypothesis refuted."""
    observation = getattr(bundle, "observation", None)
    if observation is None or observation.kind.value != "clean":
        # nothing to check — not applicable is a pass with note
        return RuleOutcome(
            "rule3", "no_crash_boundedness", True,
            "no CLEAN observation in this bundle (not applicable)",
        )
    hypothesis = getattr(bundle, "hypothesis", None)
    if hypothesis is not None and hypothesis.status == "refuted_by_source_evidence":
        return RuleOutcome(
            "rule3", "no_crash_boundedness", False,
            "hypothesis marked refuted on a CLEAN observation only",
        )
    return RuleOutcome(
        "rule3", "no_crash_boundedness", True,
        "CLEAN observation kept bounded (not refuted); "
        "harness/path/coverage check expected",
    )


def rule_target_fault_only(bundle: Any) -> RuleOutcome:
    """4) only TARGET_FAULT observations can feed confirmation."""
    observation = getattr(bundle, "observation", None)
    if observation is None:
        return RuleOutcome(
            "rule4", "target_fault_only", True,
            "no observation (not applicable)",
        )
    kind = observation.kind.value
    if kind != "target_fault" and getattr(bundle, "claimed_confirmed", False):
        return RuleOutcome(
            "rule4", "target_fault_only", False,
            f"confirmation claimed on {kind} observation "
            "(non-target fault must not confirm)",
        )
    if kind == "target_fault":
        detail = {"replay_present": bool(bundle.replay_present),
                  "source_linked": bool(bundle.source_linked)}
        if not (bundle.replay_present and bundle.source_linked):
            return RuleOutcome(
                "rule4", "target_fault_only", False,
                "target fault without replay and source association",
                detail,
            )
        return RuleOutcome(
            "rule4", "target_fault_only", True,
            "target fault classified, replayed, source-linked", detail,
        )
    return RuleOutcome(
        "rule4", "target_fault_only", True,
        f"{kind} observation recorded without confirmation claim",
    )


def rule_contrast_honesty(bundle: Any) -> RuleOutcome:
    """5) patch contrast records both builds; equal identity = not comparable."""
    contrast = getattr(bundle, "contrast", None)
    if contrast is None:
        return RuleOutcome(
            "rule5", "contrast_honesty", True,
            "no contrast in this bundle (not applicable)",
        )
    if not contrast.build_vuln_sha or not contrast.build_fixed_sha:
        return RuleOutcome(
            "rule5", "contrast_honesty", False,
            "contrast missing build identity on one side",
        )
    if contrast.build_vuln_sha == contrast.build_fixed_sha:
        return RuleOutcome(
            "rule5", "contrast_honesty", False,
            "vuln and fixed builds share identity -> not comparable",
            {"build_vuln_sha": contrast.build_vuln_sha},
        )
    behavior_recorded = bool(contrast.observed_difference)
    return RuleOutcome(
        "rule5", "contrast_honesty", True,
        "both builds recorded with distinct identity; behavior recorded"
        if behavior_recorded
        else "both builds recorded; behavior difference empty (note)",
        {"vuln": contrast.build_vuln_sha, "fixed": contrast.build_fixed_sha,
         "difference": contrast.observed_difference},
    )


def rule_fallback_transparency(bundle: Any) -> RuleOutcome:
    """6) mock/fallback is marked, never packaged as real model analysis."""
    fallbacks = getattr(bundle, "fallbacks", None) or []
    if not fallbacks:
        return RuleOutcome(
            "rule6", "fallback_transparency", True,
            "no mock/fallback in this bundle",
        )
    hidden = [f for f in fallbacks if not f.get("marked")]
    if hidden:
        return RuleOutcome(
            "rule6", "fallback_transparency", False,
            f"{len(hidden)} fallback use(s) not marked",
            {"hidden": hidden},
        )
    return RuleOutcome(
        "rule6", "fallback_transparency", True,
        f"{len(fallbacks)} fallback use(s) marked in metadata",
        {"marked": fallbacks},
    )


def rule_negative_scope_memory(bundle: Any) -> RuleOutcome:
    """7) negative memory stays scoped; never a safety proof."""
    negative = getattr(bundle, "negative_memory", None)
    if not negative:
        return RuleOutcome(
            "rule7", "negative_scope_memory", True,
            "no negative memory cited (not applicable)",
        )
    claims_safety = bool(negative.get("claimed_safety_proof"))
    scoped = bool(negative.get("scoped"))
    if claims_safety or not scoped:
        return RuleOutcome(
            "rule7", "negative_scope_memory", False,
            "negative memory extrapolated beyond its scope "
            "(version/entry/build)",
            {"negative": negative},
        )
    return RuleOutcome(
        "rule7", "negative_scope_memory", True,
        "negative memory kept scoped to its source identity",
        {"negative": negative},
    )


InternalGate.RULES = [
    ("rule1", "source_refs_audit", rule_source_refs_audit),
    ("rule2", "distinguishing_meaning", rule_distinguishing_meaning),
    ("rule3", "no_crash_boundedness", rule_no_crash_boundedness),
    ("rule4", "target_fault_only", rule_target_fault_only),
    ("rule5", "contrast_honesty", rule_contrast_honesty),
    ("rule6", "fallback_transparency", rule_fallback_transparency),
    ("rule7", "negative_scope_memory", rule_negative_scope_memory),
]

__all__ = ["InternalGate", "InternalGateReport", "RuleOutcome"]
