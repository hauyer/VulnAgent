"""Stage F / guide 3.F.2: structured evidence ledger per hypothesis.

The frozen :class:`~vulnagent.research.hypothesis.Hypothesis` is a static lead
(callsite + mechanism + falsification). What it lacks is the RUNNING evidence
balance: for every lead, what supports it, what opposes it, what stays unknown,
which candidate experiment was expected, and whether the last Observation moved
it.

This module keeps that ledger as research-internal state -- it never touches the
frozen contracts and never promotes anything to CONFIRMED. Every update comes
from a real :class:`~vulnagent.research.turn_policy.EpisodeObservation` plus an
optional layered :class:`~vulnagent.research.callsite_status.CallsiteFact`:

* a target fault on the lead -> SUPPORT (and the loop hands it to verification);
* the callsite was dynamically hit but the fault condition did not fire this
  window -> SUPPORT for reachability + UNKNOWN for the mechanism;
* inputs rejected at the format layer / entry never reached -> OPPOSE (the
  experiment could not exercise the lead, recorded as such);
* coverage unavailable / build error / budget exhaustion -> UNKNOWN only, never
  oppose, never support.

``open_leads`` / ``next_lead`` drive the plateau rule: a lead that stalled is
switched away from instead of being fuzzed forever.
"""

from __future__ import annotations

from dataclasses import dataclass

from .hypothesis_portfolio import HypothesisPortfolio

__all__ = ["HypothesisState", "HypothesisLedger"]

#: status values
OPEN = "open"
STRENGTHENED = "strengthened"
WEAKENED = "weakened"
SWITCHED = "switched"
CLOSED = "closed"
DEFERRED = "deferred"


@dataclass(frozen=True, slots=True)
class HypothesisState:
    """The running evidence balance for one static hypothesis."""

    hypothesis_id: str
    #: the candidate experiment expected to move this lead first.
    expected_action: str
    support: tuple[str, ...] = ()
    oppose: tuple[str, ...] = ()
    unknowns: tuple[str, ...] = ()
    status: str = OPEN
    #: how many observations have touched this lead.
    evidence_rounds: int = 0
    #: the last delta description written into the decision chain.
    last_update: str = ""
    #: operational reason this lead did not progress in the last observation.
    #: This is not a vulnerability verdict and never refutes the lead.
    failure_reason: str = ""

    def to_dict(self) -> dict:
        return {
            "hypothesis_id": self.hypothesis_id,
            "expected_action": self.expected_action,
            "support": list(self.support),
            "oppose": list(self.oppose),
            "unknowns": list(self.unknowns),
            "status": self.status,
            "evidence_rounds": self.evidence_rounds,
            "last_update": self.last_update,
            "failure_reason": self.failure_reason,
        }


class HypothesisLedger:
    """Evidence balance for the bounded pre-execution hypothesis set."""

    def __init__(
        self,
        hypotheses: tuple = (),
        *,
        default_action: str = "fuzz",
        default_action_cost_s: float = 120.0,
    ):
        self._states: dict[str, HypothesisState] = {}
        self._order: list[str] = []
        self._portfolio = HypothesisPortfolio(
            hypotheses,
            default_action_cost_s=default_action_cost_s,
        )
        for h in hypotheses:
            hid = getattr(h, "hypothesis_id", "") or ""
            if not hid:
                continue
            self._states[hid] = HypothesisState(
                hypothesis_id=hid, expected_action=default_action,
                unknowns=(
                    "established pre-execution: no dynamic observation yet",
                ),
            )
            self._order.append(hid)
            self._portfolio.record_state(self._states[hid])

    # -- access -------------------------------------------------------------

    def state(self, hypothesis_id: str) -> HypothesisState | None:
        return self._states.get(hypothesis_id)

    def open_leads(self) -> list[str]:
        """Leads still worth another experiment (open / strengthened)."""
        return [
            hid for hid in self._order
            if self._states[hid].status in (OPEN, STRENGTHENED)
        ]

    def lead(self, *, remaining_budget_s: float | None = None) -> str | None:
        """The highest-priority open hypothesis, if any.

        Priority is evidence- and budget-aware (see
        :mod:`vulnagent.research.hypothesis_portfolio`), not insertion order.
        Callers that do not have a budget can omit it; affordability is then
        unknown rather than assumed.
        """
        self._portfolio.set_order(tuple(self._order))
        selected = self._portfolio.select(remaining_budget_s=remaining_budget_s)
        self._portfolio.set_current(
            selected.hypothesis_id if selected is not None else None
        )
        return selected.hypothesis_id if selected is not None else None

    def next_lead(
        self,
        exclude: str,
        *,
        remaining_budget_s: float | None = None,
    ) -> str | None:
        """The next open lead other than ``exclude`` (for plateau switching)."""
        self._portfolio.set_order(tuple(self._order))
        selected = self._portfolio.select(
            remaining_budget_s=remaining_budget_s,
            exclude=(exclude,),
        )
        return selected.hypothesis_id if selected is not None else None

    def portfolio_summary(
        self,
        *,
        remaining_budget_s: float | None = None,
    ) -> dict[str, object]:
        """Auditable projection of the current lead ranking."""
        self._portfolio.set_order(tuple(self._order))
        return self._portfolio.summary(remaining_budget_s=remaining_budget_s)

    def record_action_cost(self, hypothesis_id: str, spent_s: object) -> bool:
        """Feed one measured Task-budget delta back into future scheduling."""
        return self._portfolio.record_measured_cost(hypothesis_id, spent_s)

    # -- updates -------------------------------------------------------------

    def update(
        self,
        *,
        hypothesis_id: str,
        round_no: int,
        observation,
        callsite_fact=None,
    ) -> HypothesisState:
        """Fold one NEW observation into one lead's evidence balance.

        This is called after EVERY action -- not only when a crash exists -- so
        a coverage-growth-but-no-crash round still moves the ledger.
        """
        st = self._states.get(hypothesis_id)
        if st is None:
            st = HypothesisState(
                hypothesis_id=hypothesis_id, expected_action="fuzz",
            )
            self._states[hypothesis_id] = st
            self._order.append(hypothesis_id)

        support: list[str] = list(st.support)
        oppose: list[str] = list(st.oppose)
        unknowns: list[str] = list(st.unknowns)
        status = st.status

        crashes = int(getattr(observation, "crashes", 0) or 0)
        build_verdict = str(getattr(observation, "build_verdict", "clean") or "clean")
        cov_state = str(getattr(observation, "coverage_state", "missing") or "missing")
        callsite_hit = getattr(observation, "callsite_reached", None)
        callsite_precision = str(getattr(observation, "callsite_precision", "") or "")
        callsite_id = str(getattr(observation, "callsite_id", "") or "")
        hit_functions = tuple(getattr(observation, "hit_functions", ()) or ())
        build_errors = tuple(getattr(observation, "build_errors", ()) or ())
        delta = observation.coverage_delta_value() if hasattr(
            observation, "coverage_delta_value") else None

        note = "no evidence moved"
        failure_reason = ""

        # 1. Environment / build error: independent fact -> unknown, never a
        #    verdict on the hypothesis.
        if build_verdict not in ("clean", "target_crash") or build_errors:
            unknowns.append(
                f"r{round_no}: build/exec error (verdict={build_verdict}, "
                f"errors={list(build_errors)}) recorded as environment fact; "
                "lead left unknown -- not opposed, not supported"
            )
            note = "environment fact -> unknown only"
            failure_reason = "environment_blocked"

        # 2. A target fault supports this lead only when the crash was mapped
        #    to its stable callsite. A generic crash remains an independent
        #    candidate; it must not strengthen whichever lead happened to be
        #    active when the episode ended.
        elif crashes > 0:
            crash_sites = set(
                getattr(observation, "crash_callsite_ids", ()) or ())
            if callsite_id and callsite_id in crash_sites:
                support.append(
                    f"r{round_no}: {crashes} target crash(es) mapped to "
                    f"lead callsite {callsite_id}; independent verification "
                    "handoff required"
                )
                status = STRENGTHENED
                note = "crash mapped to lead callsite -> strengthened; verify independently"
            else:
                unknowns.append(
                    f"r{round_no}: {crashes} target crash(es) observed but "
                    "not mapped to this lead's stable callsite; retain as a "
                    "separate candidate and keep lead association unknown"
                )
                note = "unmapped crash -> separate candidate; lead association unknown"
                failure_reason = "crash_unmapped_to_lead"

        # 3. Callsite reached but the mechanism did not fire: reachability
        #    supports, the vulnerability condition stays unknown.
        elif callsite_hit is True and callsite_precision in (
                "", "function_hit", "region_hit", "callsite_branch_hit"):
            support.append(
                f"r{round_no}: {callsite_precision or 'function_hit'} at "
                f"{callsite_id or 'stable callsite'}; only this precision "
                "supports lead reachability"
            )
            unknowns.append(
                f"r{round_no}: fault condition did not fire this budget window "
                f"(ft delta={delta}); region/mechanism remain unknown"
            )
            if status == OPEN:
                status = STRENGTHENED
            note = "callsite hit, condition not met -> support + unknown"
            failure_reason = "mechanism_not_triggered"

        # 4. Format rejection / entry never reached: the experiment could not
        #    exercise the lead -- oppose the experiment path, not the bug.
        elif callsite_hit is False and callsite_precision in ("", "unreached"):
            oppose.append(
                f"r{round_no}: enclosing function NOT dynamically hit at "
                f"{callsite_id or 'stable callsite'} "
                f"(entry_reached={getattr(observation, 'target_effectively_tested', None)}); "
                "input/format path could not reach the lead"
            )
            status = WEAKENED
            note = "callsite unreached -> weakened (experiment path, not verdict)"
            failure_reason = "experiment_path_unreached"

        # 5. Coverage unknown: stays unknown, no evidence fabricated.
        elif cov_state != "ok" or callsite_precision == "unknown":
            unknowns.append(
                f"r{round_no}: coverage state={cov_state}; dynamic evidence "
                "unknown (not zero)"
            )
            note = f"coverage {cov_state} -> unknown"
            failure_reason = "coverage_unknown"

        # 6. Measured growth without a fault: mild support, unknown mechanism.
        elif delta is not None and delta >= 200:
            support.append(
                f"r{round_no}: target coverage grew by {delta}; lead surface "
                f"partially exercised (functions hit={list(hit_functions)[:5]})"
            )
            note = f"coverage +{delta} -> mild support"
        elif delta is not None:
            unknowns.append(
                f"r{round_no}: coverage delta={delta} (plateau); no new edges "
                "toward the lead"
            )
            note = f"plateau delta={delta} -> unknown"
            failure_reason = "coverage_plateau"

        if callsite_fact is not None:
            if callsite_fact.path_resolved is False and any(
                "control path unresolved" not in u for u in unknowns
            ):
                unknowns.append(
                    "entry->callsite control path unresolved; static facts do "
                    "not prove reachability"
                )
                if not failure_reason:
                    failure_reason = "control_path_unresolved"

        new_state = HypothesisState(
            hypothesis_id=hypothesis_id,
            expected_action=st.expected_action,
            support=tuple(support),
            oppose=tuple(oppose),
            unknowns=tuple(unknowns),
            status=status,
            evidence_rounds=st.evidence_rounds + 1,
            last_update=note,
            failure_reason=failure_reason,
        )
        self._states[hypothesis_id] = new_state
        self._portfolio.record_state(new_state)
        return new_state

    def mark_switched(self, hypothesis_id: str, reason: str) -> None:
        st = self._states.get(hypothesis_id)
        if st is None:
            return
        self._states[hypothesis_id] = HypothesisState(
            hypothesis_id=hypothesis_id,
            expected_action=st.expected_action,
            support=st.support,
            oppose=st.oppose
            + (f"switched away: {reason}",),
            unknowns=st.unknowns,
            status=SWITCHED,
            evidence_rounds=st.evidence_rounds,
            last_update=f"switched: {reason}",
            failure_reason="lead_switched",
        )
        self._portfolio.record_state(self._states[hypothesis_id])

    def mark_deferred(self, hypothesis_id: str, reason: str) -> None:
        """Defer a lead for this execution scope without treating it as negative evidence."""
        st = self._states.get(hypothesis_id)
        if st is None:
            return
        note = f"deferred for execution scope: {reason}"
        unknowns = st.unknowns if note in st.unknowns else st.unknowns + (note,)
        self._states[hypothesis_id] = HypothesisState(
            hypothesis_id=hypothesis_id,
            expected_action=st.expected_action,
            support=st.support,
            oppose=st.oppose,
            unknowns=unknowns,
            status=DEFERRED,
            evidence_rounds=st.evidence_rounds,
            last_update=note,
            failure_reason="deferred_execution_scope",
        )
        self._portfolio.record_state(self._states[hypothesis_id])

    def to_dict(self) -> dict:
        self._portfolio.set_order(tuple(self._order))
        return {
            "leads": [self._states[hid].to_dict() for hid in self._order],
            "open_leads": self.open_leads(),
            "portfolio": self._portfolio.summary(),
        }
