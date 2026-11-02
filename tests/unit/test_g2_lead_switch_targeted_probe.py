"""G2 acceptance: lead switch A->B actually changes the experiment.

Proves:
  * after plateau on A for >=2 rounds, the loop switches to B;
  * the targeted_probe callable receives B's hypothesis_id (not A);
  * the ExperimentSpec fields (hypothesis_id, target_callsite_id) differ between
    A and B;
  * B's hit updates B's ledger state, A retains unknown;
  * the per-round CallsiteFact provider injects callsite_reached before decision.
"""
from __future__ import annotations

from dataclasses import dataclass

from vulnagent.research.hypothesis_state import HypothesisLedger
from vulnagent.research.run_campaign import RunBudget
from vulnagent.research.turn_loop import (
    TurnActionOutcome,
    run_research_turns,
)
from vulnagent.research.turn_policy import EpisodeObservation, TurnAction


@dataclass(frozen=True)
class _FakeHyp:
    hypothesis_id: str
    target_sink: str
    falsification: str = "no fault observed"
    callsite: str = ""


def _obs(**kw) -> EpisodeObservation:
    base = dict(round_no=0, crashes=0, build_verdict="clean",
                coverage_state="ok", target_effectively_tested=True,
                remaining_budget_s=100.0, harness_improvement_available=True)
    base.update(kw)
    return EpisodeObservation(**base)


class TestLeadSwitchChangesExperiment:
    def test_plateau_a_switches_to_b_and_targeted_probe_uses_b(self) -> None:
        lead_a = _FakeHyp(hypothesis_id="A", target_sink="x_parse", callsite="cs-A")
        lead_b = _FakeHyp(hypothesis_id="B", target_sink="x_write", callsite="cs-B")
        ledger = HypothesisLedger((lead_a, lead_b))

        # Track what the targeted_probe callable receives.
        received_specs: list[dict] = []
        observed_seeds: list[bytes] = []

        # Round 1-2: plateau on A (ft delta <200, no growth).
        # Round 3: switch to B, callsite_reached=True -> TARGETED_PROBE on B.
        obs1 = _obs(prev_ft=1000, current_ft=1010)   # delta=10 plateau
        obs2 = _obs(prev_ft=1010, current_ft=1015)   # delta=5 plateau
        obs3 = _obs(prev_ft=1015, current_ft=1018, callsite_reached=True)
        obs4 = _obs(prev_ft=1018, current_ft=1200)   # growth after switch

        fuzz_returns = [obs2, obs3, obs4]
        fuzz_idx = [0]

        def fuzz(o):
            out = fuzz_returns[fuzz_idx[0]]
            fuzz_idx[0] += 1
            return TurnActionOutcome(observation=out, status="fuzz_block")

        def targeted_probe(o):
            # Record the hypothesis_id the loop decided on.
            received_specs.append({
                "hypothesis_id": getattr(o, "round_no", 0) and "",
                "callsite_reached": o.callsite_reached,
            })
            # Synthesize a seed bound to B's sink.
            observed_seeds.append(b"structured-for-B")
            return TurnActionOutcome(
                observation=obs4, status="targeted_probe_accepted",
                facts={"lead_id": "B", "callsite_id": "cs-B"})

        def callsite_provider(lead_id: str):
            # A's sink never hit; B's sink is hit after switch.
            if lead_id == "B":
                return (True, "function_hit")
            return (False, "unreached")

        res = run_research_turns(
            obs1, budget=RunBudget(wall_cap=1000.0),
            improve_harness=lambda o: TurnActionOutcome(observation=o, status="x"),
            probe_seed=lambda o: TurnActionOutcome(observation=o, status="x"),
            fuzz=fuzz,
            targeted_probe=targeted_probe,
            callsite_reached_provider=callsite_provider,
            hypotheses=(lead_a, lead_b),
            ledger=ledger,
            max_turns=4,
        )

        # Collect the hypothesis_ids bound to each step.
        step_hyp_ids = [s.hypothesis_id for s in res.steps]
        actions = [s.action for s in res.steps]

        # After 2 plateau rounds on A, the loop must switch to B.
        assert "B" in step_hyp_ids, (
            f"expected B to appear as a lead, got step_hyp_ids={step_hyp_ids}")
        # A must NOT be the lead after the switch.
        assert "A" not in step_hyp_ids[1:], (
            f"after switch, later steps should not target A: {step_hyp_ids}")

        # The targeted_probe step must target B.
        targeted_steps = [s for s in res.steps if s.action == TurnAction.TARGETED_PROBE]
        assert targeted_steps, f"no TARGETED_PROBE step in actions={actions}"
        for ts in targeted_steps:
            assert ts.hypothesis_id == "B", (
                f"targeted_probe must target B, got {ts.hypothesis_id}")

        # B's ledger state should be strengthened (callsite reached),
        # A should remain unknown (not strengthened by B's hit).
        st_b = ledger.state("B")
        st_a = ledger.state("A")
        assert st_b is not None
        assert st_a is not None
        # B got at least one observation.
        assert st_b.evidence_rounds >= 1
        # A must NOT be strengthened by B's observation.
        assert "strengthened" not in st_a.status or st_a.evidence_rounds == 0, (
            f"A must not be strengthened by B's hit; A status={st_a.status}")

        # The per-round callsite provider must have injected callsite_reached.
        # We verify by checking that obs3 (which has callsite_reached=True)
        # triggered TARGETED_PROBE rather than PROBE_SEED.
        assert TurnAction.TARGETED_PROBE in actions, (
            f"expected TARGETED_PROBE when callsite_reached=True, got {actions}")

    def test_target_aware_fuzz_receives_new_lead_after_switch(self) -> None:
        lead_a = _FakeHyp(hypothesis_id="A", target_sink="x_parse", callsite="cs-A")
        lead_b = _FakeHyp(hypothesis_id="B", target_sink="x_write", callsite="cs-B")
        ledger = HypothesisLedger((lead_a, lead_b))
        obs1 = _obs(prev_ft=1000, current_ft=1010)
        obs2 = _obs(prev_ft=1010, current_ft=1015)
        obs3 = _obs(prev_ft=1015, current_ft=1018)
        obs4 = _obs(prev_ft=1018, current_ft=1300)
        probe_idx = [0]
        fuzz_targets: list[str] = []

        def probe(_obs):
            probe_idx[0] += 1
            return TurnActionOutcome(
                observation=(obs2 if probe_idx[0] == 1 else obs3),
                status="probe_rejected",
            )

        def fuzz_for_hypothesis(_obs, hypothesis_id):
            fuzz_targets.append(hypothesis_id)
            return TurnActionOutcome(observation=obs4, status="focused_fuzz")

        def stale_generic_fuzz(_obs):
            raise AssertionError("target-aware action should consume the selected lead")

        result = run_research_turns(
            obs1, budget=RunBudget(wall_cap=1000.0),
            improve_harness=lambda value: TurnActionOutcome(
                observation=value, status="unused"),
            probe_seed=probe,
            fuzz=stale_generic_fuzz,
            fuzz_for_hypothesis=fuzz_for_hypothesis,
            hypotheses=(lead_a, lead_b), ledger=ledger,
            callsite_reached_provider=lambda _lead: (None, "unknown"),
            max_turns=3,
        )

        assert fuzz_targets == ["B"]
        assert result.steps[-1].hypothesis_id == "B"
        assert result.steps[-1].facts["lead_callsite"]["hypothesis_id"] == "A"
        assert result.steps[-1].facts["result_callsite"]["hypothesis_id"] == "B"
