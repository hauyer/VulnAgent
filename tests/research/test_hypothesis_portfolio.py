"""Acceptance for evidence- and budget-aware hypothesis scheduling.

These tests use only synthetic observations.  They prove ordering behavior and
honest unknown / feasibility projection; they do not claim a real target run.
"""
from __future__ import annotations

from dataclasses import dataclass

import pytest

from vulnagent.research.hypothesis_portfolio import (
    PORTFOLIO_SCHEMA,
    HypothesisPortfolio,
)
from vulnagent.research.hypothesis_state import HypothesisLedger
from vulnagent.research.run_campaign import RunBudget
from vulnagent.research.turn_loop import TurnActionOutcome, run_research_turns
from vulnagent.research.turn_policy import (
    EpisodeObservation,
    TurnAction,
    decide_next_turn,
)


@dataclass(frozen=True)
class _Hyp:
    hypothesis_id: str
    sink_tier: str = ""
    taint_status: str = "unknown"
    taint_confidence: str = "unknown"
    reachability_status: str = "unknown"
    falsification: str = "no fault observed"
    callsite: str = ""


def _obs(**kwargs) -> EpisodeObservation:
    values = dict(
        round_no=1,
        crashes=0,
        build_verdict="clean",
        coverage_state="ok",
        target_effectively_tested=True,
    )
    values.update(kwargs)
    return EpisodeObservation(**values)


def test_static_sink_tier_orders_leads_without_dynamic_evidence() -> None:
    read_first = _Hyp("read", sink_tier="read")
    exec_second = _Hyp("exec", sink_tier="exec")
    ledger = HypothesisLedger((read_first, exec_second))

    assert ledger.lead() == "exec"
    assert ledger.next_lead("exec") == "read"


def test_dynamic_support_can_promote_a_lower_static_lead() -> None:
    write_lead = _Hyp("write", sink_tier="write")
    read_lead = _Hyp("read", sink_tier="read")
    ledger = HypothesisLedger((write_lead, read_lead))

    assert ledger.lead() == "write"

    # The read lead reaches its callsite; that is real dynamic support even
    # though its static sink tier is lower.
    ledger.update(
        hypothesis_id="read",
        round_no=1,
        observation=_obs(
            callsite_reached=True,
            callsite_precision="function_hit",
            callsite_id="cs-read",
            prev_ft=100,
            current_ft=400,
        ),
    )

    assert ledger.state("read").status == "strengthened"
    assert ledger.lead() == "read"


def test_unreached_callsite_weakens_and_is_not_selected() -> None:
    weak = _Hyp("weak", sink_tier="exec")
    fallback = _Hyp("fallback", sink_tier="read")
    ledger = HypothesisLedger((weak, fallback))

    ledger.update(
        hypothesis_id="weak",
        round_no=1,
        observation=_obs(
            callsite_reached=False,
            callsite_precision="unreached",
            callsite_id="cs-weak",
        ),
    )

    assert ledger.state("weak").status == "weakened"
    assert ledger.lead() == "fallback"


def test_budget_affordability_is_a_ranking_key_not_a_permission() -> None:
    expensive = _Hyp("expensive", sink_tier="exec")
    cheap = _Hyp("cheap", sink_tier="read")
    portfolio = HypothesisPortfolio(
        (expensive, cheap),
        default_action_cost_s=120.0,
    )
    for hypothesis in (expensive, cheap):
        portfolio.record_state(
            type(
                "State",
                (),
                {
                    "hypothesis_id": hypothesis.hypothesis_id,
                    "status": "open",
                    "support": (),
                    "oppose": (),
                    "evidence_rounds": 0,
                    "failure_reason": "",
                },
            )()
        )

    ranked = portfolio.ranked(remaining_budget_s=100.0)
    by_id = {item.hypothesis_id: item for item in ranked}

    assert by_id["expensive"].estimated_action_cost_s == pytest.approx(144.0)
    assert by_id["expensive"].budget_feasible is False
    assert by_id["cheap"].estimated_action_cost_s == pytest.approx(96.0)
    assert by_id["cheap"].budget_feasible is True
    assert ranked[0].hypothesis_id == "cheap"
    # The expensive lead is still visible and keeps its higher score; it is not
    # deleted or reclassified by the budget projection.
    assert by_id["expensive"].total_score > by_id["cheap"].total_score


def test_failure_memory_deprioritizes_a_plateaued_lead() -> None:
    plateaued = _Hyp("plateaued", sink_tier="write")
    fresh = _Hyp("fresh", sink_tier="write")
    ledger = HypothesisLedger((plateaued, fresh))

    ledger.update(
        hypothesis_id="plateaued",
        round_no=1,
        observation=_obs(prev_ft=100, current_ft=110),
    )

    assert ledger.state("plateaued").failure_reason == "coverage_plateau"
    assert ledger.lead() == "fresh"
    # The plateaued lead remains an open, visible lead; it is not refuted.
    assert ledger.state("plateaued").status == "open"


def test_measured_budget_delta_replaces_the_heuristic_cost() -> None:
    lead = _Hyp("lead", sink_tier="write")
    ledger = HypothesisLedger((lead,))

    assert ledger.portfolio_summary(remaining_budget_s=100.0)["leads"][0][
        "cost_basis"] == "heuristic_default_action_cost"
    assert ledger.record_action_cost("lead", 37.5) is True
    lead_record = ledger.portfolio_summary(remaining_budget_s=100.0)["leads"][0]
    assert lead_record["cost_basis"] == "measured_budget_delta"
    assert lead_record["estimated_action_cost_s"] == pytest.approx(37.5)
    assert ledger.record_action_cost("lead", 0) is False


def test_turn_loop_feeds_measured_action_cost_into_the_portfolio() -> None:
    lead = _Hyp("lead", sink_tier="write")
    ledger = HypothesisLedger((lead,))
    budget = RunBudget(wall_cap=1000.0)
    events: list[tuple[str, dict]] = []

    def recorder(phase: str, payload: dict) -> str:
        events.append((phase, payload))
        return f"event-{len(events)}"

    baseline = _obs(
        prev_ft=1000,
        current_ft=1300,
        remaining_budget_s=1000.0,
    )

    def fuzz(_observation):
        budget.book_execution(wall_seconds=25.0)
        return TurnActionOutcome(
            observation=_obs(
                round_no=2,
                prev_ft=1300,
                current_ft=1310,
                remaining_budget_s=budget.available,
            ),
            status="fuzz_block",
        )

    result = run_research_turns(
        baseline,
        budget=budget,
        improve_harness=lambda value: TurnActionOutcome(value, "unused"),
        probe_seed=lambda value: TurnActionOutcome(value, "unused"),
        fuzz=fuzz,
        hypotheses=(lead,),
        ledger=ledger,
        event_recorder=recorder,
        max_turns=1,
    )

    assert result.steps[0].action == TurnAction.FUZZ
    decision_payload = next(
        payload for phase, payload in events if phase == "decision"
    )
    assert decision_payload["portfolio"]["schema"] == PORTFOLIO_SCHEMA
    assert decision_payload["portfolio"]["selected_hypothesis_id"] == "lead"
    assert result.portfolio is not None
    assert result.portfolio["selected_hypothesis_id"] == "lead"
    lead_record = ledger.portfolio_summary(
        remaining_budget_s=budget.available,
    )["leads"][0]
    assert lead_record["cost_basis"] == "measured_budget_delta"
    assert lead_record["estimated_action_cost_s"] == pytest.approx(25.0)


def test_no_open_lead_returns_none_and_policy_does_not_revive_it() -> None:
    only = _Hyp("only", sink_tier="exec")
    ledger = HypothesisLedger((only,))
    ledger.mark_switched("only", "plateau confirmed")

    assert ledger.lead() is None
    assert ledger.next_lead("only") is None

    decision = decide_next_turn(
        _obs(prev_ft=100, current_ft=400, remaining_budget_s=50.0),
        hypotheses=(only,),
        ledger=ledger,
        fuzz_available=True,
    )

    assert decision.hypothesis_id == ""
    assert decision.action in {TurnAction.FUZZ, TurnAction.CONTINUE}


def test_portfolio_projection_exposes_cost_basis_and_failure_reason() -> None:
    lead = _Hyp("lead", sink_tier="write")
    ledger = HypothesisLedger((lead,))
    ledger.update(
        hypothesis_id="lead",
        round_no=1,
        observation=_obs(
            callsite_reached=False,
            callsite_precision="unreached",
            callsite_id="cs-lead",
        ),
    )
    ledger.update(
        hypothesis_id="lead",
        round_no=2,
        observation=_obs(
            prev_ft=100,
            current_ft=110,
            callsite_reached=None,
            callsite_precision="unknown",
            coverage_state="unavailable",
        ),
    )

    projection = ledger.portfolio_summary(remaining_budget_s=90.0)
    assert projection["schema"] == PORTFOLIO_SCHEMA
    assert projection["remaining_budget_s"] == 90.0
    # The only lead is weakened, so no lead is schedulable, but the projection
    # is still present and records the status instead of disappearing.
    assert projection["selected_hypothesis_id"] == ""
    assert projection["leads"] == []
    record = ledger.to_dict()["leads"][0]
    assert record["failure_reason"] == "coverage_unknown"


def test_portfolio_rejects_duplicate_ids_and_bad_costs() -> None:
    with pytest.raises(ValueError, match="duplicate hypothesis_id"):
        HypothesisPortfolio((_Hyp("dup"), _Hyp("dup")))

    with pytest.raises(ValueError, match="positive"):
        HypothesisPortfolio((_Hyp("a"),), default_action_cost_s=0)

    with pytest.raises(ValueError, match="positive"):
        HypothesisPortfolio((_Hyp("a"),), action_costs={"a": -1})
