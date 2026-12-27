"""Evidence- and budget-aware scheduling for the bounded hypothesis set.

The pre-execution hypothesis set already carries static facts (sink tier,
bounded taint status, reachability, callsite identity).  ``HypothesisLedger``
already carries the dynamic evidence balance (support / oppose / unknown,
status, rounds, last update).  What was missing was a single, auditable answer
to *which open lead should receive the next bounded action* when several leads
remain.

This module is deliberately a **ranking** layer:

* it never executes an action, never changes a hypothesis status, and never
  promotes anything to ``CONFIRMED``;
* it never reads a reference label or a ground-truth vulnerability location;
* estimated action cost is an explicit heuristic or a measured Task-budget
  delta, never a claim about CPU or target runtime;
* budget feasibility only reorders affordable leads first.  The authoritative
  hard stop remains the existing Task / turn budget gate.

The scheduler is pure stdlib so it can run inside Discovery without importing
the benchmark or a model client.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Mapping

__all__ = [
    "PORTFOLIO_SCHEMA",
    "LeadRank",
    "HypothesisPortfolio",
]

PORTFOLIO_SCHEMA = "hypothesis-portfolio/1"

_OPEN_STATUSES = frozenset({"open", "strengthened"})

#: Static sink severity is an ordering prior only.  It is not a verdict and
#: never replaces a dynamic observation.
_TIER_WEIGHTS: dict[str, float] = {
    "exec": 3.0,
    "write": 2.5,
    "leak": 1.5,
    "read": 1.0,
}

#: Bounded taint confidence can strengthen a lead, never reject it.
_CONFIDENCE_WEIGHTS: dict[str, float] = {
    "high": 1.5,
    "medium": 1.0,
    "low": 0.5,
    "unknown": 0.0,
}

#: Cost factor by sink tier.  The base value is supplied by the caller and is
#: labelled heuristic in every projection; a real measured duration can replace
#: it later without changing the ranking contract.
_TIER_COST_FACTORS: dict[str, float] = {
    "exec": 1.2,
    "write": 1.0,
    "leak": 0.9,
    "read": 0.8,
}

_MAX_STATIC_SUPPORT = 3
_MAX_OPPOSE = 3
_MAX_EXPLORATION_ROUNDS = 2
_MAX_COST_PENALTY = 1.5
#: Keep the current lead until the policy explicitly switches or another lead
#: produces stronger evidence.  Without this continuity prior, one plateaued
#: round would make every untried lead look better and the loop would thrash.
_CURRENT_LEAD_BONUS = 0.8

#: Operational failure memory.  These are ordering penalties, not verdicts:
#: the lead remains visible and can regain priority after new evidence.
_FAILURE_PENALTIES: dict[str, float] = {
    "coverage_plateau": -0.1,
    "mechanism_not_triggered": -0.25,
    "crash_unmapped_to_lead": -0.4,
    "control_path_unresolved": -0.2,
    "environment_blocked": -0.2,
}


def _finite_non_negative(value: object) -> float | None:
    """Return a finite non-negative float, or ``None`` when not measurable."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number) or number < 0.0:
        return None
    return number


def _hypothesis_id(hypothesis: object) -> str:
    return str(getattr(hypothesis, "hypothesis_id", "") or "")


def _state_value(state: object | None, name: str, default: object) -> object:
    if state is None:
        return default
    return getattr(state, name, default)


@dataclass(frozen=True, slots=True)
class LeadRank:
    """One open lead's deterministic priority and budget feasibility."""

    hypothesis_id: str
    rank: int
    total_score: float
    static_score: float
    evidence_score: float
    cost_penalty: float
    estimated_action_cost_s: float
    cost_basis: str
    budget_feasible: bool | None
    status: str
    evidence_rounds: int
    failure_reason: str
    #: Named contributions, in stable order.  Values are ordering aids, not
    #: measured probabilities.
    static_components: tuple[tuple[str, float], ...] = ()
    evidence_components: tuple[tuple[str, float], ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "rank": self.rank,
            "total_score": round(self.total_score, 6),
            "static_score": round(self.static_score, 6),
            "evidence_score": round(self.evidence_score, 6),
            "cost_penalty": round(self.cost_penalty, 6),
            "estimated_action_cost_s": round(self.estimated_action_cost_s, 3),
            "cost_basis": self.cost_basis,
            "budget_feasible": self.budget_feasible,
            "status": self.status,
            "evidence_rounds": self.evidence_rounds,
            "failure_reason": self.failure_reason[:300],
            "static_components": [
                {"name": name, "value": round(value, 6)}
                for name, value in self.static_components
            ],
            "evidence_components": [
                {"name": name, "value": round(value, 6)}
                for name, value in self.evidence_components
            ],
        }


class HypothesisPortfolio:
    """Rank the bounded pre-execution leads for the next action.

    Args:
        hypotheses: the immutable pre-execution hypothesis set.  Missing
            metadata is treated as neutral; it is never guessed.
        default_action_cost_s: heuristic base duration for one bounded action.
        action_costs: optional per-hypothesis measured overrides.  A positive
            value is used verbatim and marked as ``measured_override``.
    """

    def __init__(
        self,
        hypotheses: tuple[object, ...] = (),
        *,
        default_action_cost_s: float = 120.0,
        action_costs: Mapping[str, float] | None = None,
    ) -> None:
        base = _finite_non_negative(default_action_cost_s)
        if base is None or base <= 0.0:
            raise ValueError("default_action_cost_s must be a positive finite number")
        self._default_action_cost_s = base
        self._hypotheses: dict[str, object | None] = {}
        self._order: list[str] = []
        self._states: dict[str, object] = {}
        self._action_costs: dict[str, float] = {}
        self._measured_costs: dict[str, float] = {}
        self._current_id = ""
        for hypothesis_id, value in (action_costs or {}).items():
            cost = _finite_non_negative(value)
            if cost is None or cost <= 0.0:
                raise ValueError(
                    f"action cost for {hypothesis_id!r} must be positive and finite"
                )
            self._action_costs[str(hypothesis_id)] = cost
        for hypothesis in hypotheses:
            hypothesis_id = _hypothesis_id(hypothesis)
            if not hypothesis_id:
                continue
            if hypothesis_id in self._hypotheses:
                raise ValueError(
                    f"duplicate hypothesis_id in portfolio: {hypothesis_id!r}"
                )
            self._hypotheses[hypothesis_id] = hypothesis
            self._order.append(hypothesis_id)

    # -- state updates -----------------------------------------------------

    def record_state(self, state: object) -> None:
        """Remember the latest evidence balance for one lead."""
        hypothesis_id = str(getattr(state, "hypothesis_id", "") or "")
        if not hypothesis_id:
            return
        if hypothesis_id not in self._hypotheses:
            # ``HypothesisLedger.update`` supports a dynamically added id.  It
            # gets neutral static metadata and remains visible rather than
            # disappearing from scheduling.
            self._hypotheses[hypothesis_id] = None
            self._order.append(hypothesis_id)
        self._states[hypothesis_id] = state

    def set_order(self, order: tuple[str, ...]) -> None:
        """Use the owner ledger's explicit order as the deterministic tie-break.

        Production preserves pre-execution order.  Tests or a caller that
        deliberately reorders the ledger can do so without having to rebuild
        the portfolio; unknown ids are ignored and any omitted known id is
        appended so no lead silently disappears.
        """
        known = [str(item) for item in order if str(item) in self._hypotheses]
        seen = set(known)
        self._order = known + [item for item in self._order if item not in seen]

    def record_measured_cost(self, hypothesis_id: str, spent_s: object) -> bool:
        """Record one action's measured budget delta for this lead.

        The value is the Task budget consumed around one bounded action, not a
        claim about CPU time or target execution time.  Non-positive or invalid
        values are ignored and leave the previous basis unchanged.
        """
        hypothesis_id = str(hypothesis_id or "")
        if hypothesis_id not in self._hypotheses:
            return False
        spent = _finite_non_negative(spent_s)
        if spent is None or spent <= 0.0:
            return False
        self._measured_costs[hypothesis_id] = spent
        return True

    def set_current(self, hypothesis_id: str | None) -> None:
        """Set the lead that should keep scheduling continuity."""
        candidate = str(hypothesis_id or "")
        self._current_id = candidate if candidate in self._hypotheses else ""

    # -- scoring -----------------------------------------------------------

    def _estimate_action_cost(
        self,
        hypothesis_id: str,
        hypothesis: object | None,
    ) -> tuple[float, str]:
        override = self._action_costs.get(hypothesis_id)
        if override is not None:
            return override, "measured_override"
        measured = self._measured_costs.get(hypothesis_id)
        if measured is not None:
            return measured, "measured_budget_delta"
        tier = str(getattr(hypothesis, "sink_tier", "") or "")
        factor = _TIER_COST_FACTORS.get(tier, 1.0)
        return self._default_action_cost_s * factor, "heuristic_default_action_cost"

    def _static_components(self, hypothesis: object | None) -> tuple[tuple[str, float], ...]:
        if hypothesis is None:
            return ()
        components: list[tuple[str, float]] = []
        tier = str(getattr(hypothesis, "sink_tier", "") or "")
        tier_value = _TIER_WEIGHTS.get(tier, 0.0)
        if tier_value:
            components.append((f"sink_tier:{tier}", tier_value))
        taint_status = str(getattr(hypothesis, "taint_status", "") or "unknown")
        if taint_status == "path_found":
            components.append(("taint_path_found", 1.2))
            confidence = str(getattr(hypothesis, "taint_confidence", "") or "unknown")
            confidence_value = _CONFIDENCE_WEIGHTS.get(confidence, 0.0)
            if confidence_value:
                components.append((f"taint_confidence:{confidence}", confidence_value))
        reachability = str(getattr(hypothesis, "reachability_status", "") or "unknown")
        if reachability == "reachable":
            components.append(("static_reachable", 0.6))
        store_subtypes = tuple(getattr(hypothesis, "store_subtypes", ()) or ())
        if store_subtypes:
            components.append(("store_shape", min(0.3, 0.1 * len(set(store_subtypes)))))
        return tuple(components)

    def _evidence_components(
        self,
        hypothesis_id: str,
        state: object | None,
    ) -> tuple[tuple[str, float], ...]:
        status = str(_state_value(state, "status", "open") or "open")
        support = tuple(_state_value(state, "support", ()) or ())
        oppose = tuple(_state_value(state, "oppose", ()) or ())
        rounds = int(_state_value(state, "evidence_rounds", 0) or 0)
        components: list[tuple[str, float]] = []
        if hypothesis_id == self._current_id:
            components.append(("continuity_bonus", _CURRENT_LEAD_BONUS))
        if status == "strengthened":
            components.append(("strengthened", 1.5))
        support_value = 1.5 * min(_MAX_STATIC_SUPPORT, len(support))
        if support_value:
            components.append(("dynamic_support", support_value))
        oppose_value = -0.6 * min(_MAX_OPPOSE, len(oppose))
        if oppose_value:
            components.append(("dynamic_oppose", oppose_value))
        exploration_value = 0.35 * max(0, _MAX_EXPLORATION_ROUNDS - rounds)
        if exploration_value:
            components.append(("unexplored_bonus", exploration_value))
        failure_reason = str(_state_value(state, "failure_reason", "") or "")
        failure_penalty = _FAILURE_PENALTIES.get(failure_reason, 0.0)
        if failure_penalty:
            components.append((f"failure_memory:{failure_reason}", failure_penalty))
        return tuple(components)

    def _rank_one(
        self,
        hypothesis_id: str,
        *,
        remaining_budget_s: float | None,
    ) -> LeadRank | None:
        state = self._states.get(hypothesis_id)
        status = str(_state_value(state, "status", "open") or "open")
        if status not in _OPEN_STATUSES:
            return None
        hypothesis = self._hypotheses.get(hypothesis_id)
        static_components = self._static_components(hypothesis)
        evidence_components = self._evidence_components(hypothesis_id, state)
        static_score = sum(value for _name, value in static_components)
        evidence_score = sum(value for _name, value in evidence_components)
        estimated_cost_s, cost_basis = self._estimate_action_cost(
            hypothesis_id, hypothesis
        )
        cost_penalty = min(_MAX_COST_PENALTY, estimated_cost_s / 300.0)
        total_score = static_score + evidence_score - cost_penalty
        budget_feasible: bool | None
        if remaining_budget_s is None:
            budget_feasible = None
        else:
            budget_feasible = estimated_cost_s <= remaining_budget_s
        failure_reason = str(_state_value(state, "failure_reason", "") or "")
        rounds = int(_state_value(state, "evidence_rounds", 0) or 0)
        return LeadRank(
            hypothesis_id=hypothesis_id,
            rank=0,  # assigned after sorting
            total_score=total_score,
            static_score=static_score,
            evidence_score=evidence_score,
            cost_penalty=cost_penalty,
            estimated_action_cost_s=estimated_cost_s,
            cost_basis=cost_basis,
            budget_feasible=budget_feasible,
            status=status,
            evidence_rounds=rounds,
            failure_reason=failure_reason,
            static_components=static_components,
            evidence_components=evidence_components,
        )

    def ranked(
        self,
        *,
        remaining_budget_s: float | None = None,
        exclude: tuple[str, ...] = (),
    ) -> tuple[LeadRank, ...]:
        """Return open leads ranked deterministically.

        Sorting key: affordable first (when budget is known), then higher
        evidence/static score, then original hypothesis order.  Ties never
        depend on dictionary iteration or hash order.
        """
        excluded = set(exclude)
        budget = _finite_non_negative(remaining_budget_s)
        ranks: list[LeadRank] = []
        for hypothesis_id in self._order:
            if hypothesis_id in excluded:
                continue
            item = self._rank_one(
                hypothesis_id,
                remaining_budget_s=budget,
            )
            if item is not None:
                ranks.append(item)
        order_index = {
            hypothesis_id: index
            for index, hypothesis_id in enumerate(self._order)
        }
        ranks.sort(
            key=lambda item: (
                0 if item.budget_feasible is True
                else (1 if item.budget_feasible is None else 2),
                -item.total_score,
                -item.static_score,
                order_index[item.hypothesis_id],
            )
        )
        return tuple(
            LeadRank(
                hypothesis_id=item.hypothesis_id,
                rank=index,
                total_score=item.total_score,
                static_score=item.static_score,
                evidence_score=item.evidence_score,
                cost_penalty=item.cost_penalty,
                estimated_action_cost_s=item.estimated_action_cost_s,
                cost_basis=item.cost_basis,
                budget_feasible=item.budget_feasible,
                status=item.status,
                evidence_rounds=item.evidence_rounds,
                failure_reason=item.failure_reason,
                static_components=item.static_components,
                evidence_components=item.evidence_components,
            )
            for index, item in enumerate(ranks, start=1)
        )

    def select(
        self,
        *,
        remaining_budget_s: float | None = None,
        exclude: tuple[str, ...] = (),
    ) -> LeadRank | None:
        """Return the highest-ranked open lead, or ``None`` when none remain."""
        ranks = self.ranked(
            remaining_budget_s=remaining_budget_s,
            exclude=exclude,
        )
        return ranks[0] if ranks else None

    def summary(
        self,
        *,
        remaining_budget_s: float | None = None,
        exclude: tuple[str, ...] = (),
    ) -> dict[str, object]:
        """Return an auditable projection without changing any state."""
        ranks = self.ranked(
            remaining_budget_s=remaining_budget_s,
            exclude=exclude,
        )
        selected = ranks[0] if ranks else None
        return {
            "schema": PORTFOLIO_SCHEMA,
            "selection_policy": (
                "open leads ranked by static evidence + dynamic support/oppose "
                "+ exploration - action cost (heuristic or measured budget "
                "delta); budget feasibility is a ranking key, not a permission"
            ),
            "default_action_cost_s": self._default_action_cost_s,
            "remaining_budget_s": remaining_budget_s,
            "current_hypothesis_id": self._current_id,
            "selected_hypothesis_id": selected.hypothesis_id if selected else "",
            "selection_reason": (
                "highest-ranked open lead" if selected else "no_open_lead"
            ),
            "leads": [item.to_dict() for item in ranks],
            "limitations": [
                "estimated_action_cost_s is a heuristic unless cost_basis is "
                "measured_override or measured_budget_delta",
                "measured_budget_delta is Task-budget consumption around one "
                "action, not CPU or target runtime",
                "static sink tier and taint confidence are ordering priors, "
                "not verdicts",
                "unknown evidence is retained as unknown and is not scored as "
                "zero risk",
            ],
        }
