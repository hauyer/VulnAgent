"""Stage IV-2 (P0-3 corrected): Reflexion hypothesis loop.

Roadmap 2026-10-14 P0-3: the old loop collapsed every "not covered" into
``falsified`` and rebuilt the chain as ``entry=sink, path=(sink,)``. That made
"we did not observe it" indistinguishable from "the hypothesis is disproven".
This rewrite separates the states that matter:

    * simulated        - the runner is a Mock; it only validates wiring, it
                          never produces a confirm / refute / "safe" verdict.
    * untestable        - the harness does not call the target API; the
                          hypothesis must not be logged as "tested".
    * confirmed_candidate - sink covered AND crash observed AND the fault is
                          causally consistent with the hypothesis.
    * not_observed      - sink not covered, or an inconsistent crash; budget
                          exhausted inconclusive (NOT falsified).
    * closed_unresolved - sink covered but no crash; inconclusive.
    * environment_blocked - the run itself failed (crash of harness, timeout).

Only Verification may later turn a confirmed_candidate into CONFIRMED/REJECTED
on the frozen VulnerabilityCandidate protocol.

WP3 note: this module is the per-experiment *execution capability* — it runs
ONE hypothesis through derive-seed -> run -> judge and returns an Observation.
It is not itself a research loop; the single formal turn controller
(:mod:`vulnagent.research.turn_controller`) calls ``run_reflexion`` once per
turn and decides adjust/stop from the Observation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, NamedTuple, Sequence

from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.reach_seed import derive_reach_seeds
from vulnagent.research.reachability import ReachChain

__all__ = ["FuzzOutcome", "HypothesisResult", "run_reflexion"]


class FuzzOutcome(NamedTuple):
    """What one injected fuzz run returns for a derived seed.

    Attributes:
        sink_covered: whether the target sink was reached.
        crashed: whether a crash/fault was observed.
        source: "real" (live harness) or "simulated" (Mock).
        harness_calls_target: whether the harness actually invokes the target
            API. If False the hypothesis is untestable.
        fault_consistent: whether the observed fault is causally consistent
            with the hypothesis (an unrelated crash must not confirm it).
        coverage_delta: optional edge/ft delta.
        artifacts: raw evidence artifacts returned by a REAL runner. Each
            item is a dict with ``kind`` (input|log|stack|sanitizer|coverage|
            config), ``path``, ``hash`` (sha256 hex, at least 16 chars) and
            optional ``note``. A simulated runner returns ().
    """

    sink_covered: bool
    crashed: bool
    source: str = "real"
    harness_calls_target: bool = True
    fault_consistent: bool = True
    coverage_delta: int = 0
    artifacts: tuple[dict, ...] = ()


@dataclass(frozen=True, slots=True)
class HypothesisResult:
    hypothesis_id: str
    status: str  # simulated | untestable | confirmed_candidate
                 # | not_observed | closed_unresolved | environment_blocked
    reason: str
    sink_covered: bool
    crashed: bool
    simulated: bool = False
    artifacts: tuple[dict, ...] = ()


#: A fuzz runner maps a seed text to an outcome.
FuzzRunner = Callable[[str], FuzzOutcome]


def _chain_for(hypothesis: Hypothesis) -> ReachChain:
    """Use the hypothesis's real reach chain; fall back to a degenerate chain
    only when no chain is recorded. Never silently rewrite path=(sink,)."""
    if hypothesis.reach_chain:
        return ReachChain(
            entry=hypothesis.reach_chain[0],
            path=tuple(hypothesis.reach_chain),
            sink=hypothesis.target_sink,
        )
    return ReachChain(entry=hypothesis.target_sink, path=(hypothesis.target_sink,),
                      sink=hypothesis.target_sink)


def run_reflexion(
    hypothesis: Hypothesis,
    fuzz_runner: FuzzRunner,
    *,
    key_features: dict[str, tuple[str, ...]] | None = None,
) -> HypothesisResult:
    """Execute one hypothesis through derive-seed -> run -> judge.

    The judgement is deliberately conservative: under-observation never becomes
    a refutation, a Mock never produces a verdict, and a harness that does not
    call the target API marks the hypothesis untestable.
    """
    chain = _chain_for(hypothesis)
    seeds = derive_reach_seeds(chain, key_features or {})
    seed_text = seeds[0].seed_text if seeds else hypothesis.target_sink

    try:
        outcome = fuzz_runner(seed_text)
    except Exception as exc:  # noqa: BLE001 - runner failure is an env verdict
        return HypothesisResult(
            hypothesis_id=hypothesis.hypothesis_id,
            status="environment_blocked",
            reason=(
                f"runner environment failure: {type(exc).__name__}: {exc}; "
                "the run itself failed, this is not a finding"
            ),
            sink_covered=False,
            crashed=False,
            artifacts=(),
        )

    # 1. Mock: validate wiring only, never a verdict.
    if outcome.source == "simulated":
        return HypothesisResult(
            hypothesis_id=hypothesis.hypothesis_id,
            status="simulated",
            reason="runner is a Mock; wiring validated, no confirm/refute verdict",
            sink_covered=outcome.sink_covered,
            crashed=outcome.crashed,
            simulated=True,
            artifacts=(),
        )

    # 2. Untestable: harness does not invoke the target API.
    if not outcome.harness_calls_target:
        return HypothesisResult(
            hypothesis_id=hypothesis.hypothesis_id,
            status="untestable",
            reason=f"harness does not call {hypothesis.target_sink}; not logged as tested",
            sink_covered=outcome.sink_covered,
            crashed=outcome.crashed,
            artifacts=outcome.artifacts,
        )

    # 3. Confirmed candidate: covered + crashed + causally consistent.
    if outcome.sink_covered and outcome.crashed:
        if not outcome.fault_consistent:
            return HypothesisResult(
                hypothesis_id=hypothesis.hypothesis_id,
                status="not_observed",
                reason="crash observed but not consistent with hypothesis; cannot confirm",
                sink_covered=outcome.sink_covered,
                crashed=True,
                artifacts=outcome.artifacts,
            )
        return HypothesisResult(
            hypothesis_id=hypothesis.hypothesis_id,
            status="confirmed_candidate",
            reason="sink covered and causally-consistent crash; hand to Verification",
            sink_covered=True,
            crashed=True,
            artifacts=outcome.artifacts,
        )

    # 4. Covered, no crash: inconclusive, not falsified.
    if outcome.sink_covered:
        return HypothesisResult(
            hypothesis_id=hypothesis.hypothesis_id,
            status="closed_unresolved",
            reason="sink covered but no crash; budget inconclusive",
            sink_covered=True,
            crashed=False,
            artifacts=outcome.artifacts,
        )

    # 5. Not covered: under-observation, NOT a refutation.
    return HypothesisResult(
        hypothesis_id=hypothesis.hypothesis_id,
        status="not_observed",
        reason="sink not observed within budget; under-observation, not falsified",
        sink_covered=False,
        crashed=outcome.crashed,
        artifacts=outcome.artifacts,
    )
