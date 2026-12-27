"""Stage P0: end-to-end research pipeline (roadmap capability uplift).

.. admonition:: WP3 convergence

   This entry is kept for compatibility / research reproducibility only. It is
   **not** a second formal research loop: the formal turn cycle lives in
   :mod:`vulnagent.research.turn_controller`. This module keeps its pure
   analysis functions (coverage profile, reachability, reach seeds) and its
   one-shot report assembly; it no longer competes as an independent
   driver of a complete loop.

Ties every research capability built so far into one executable loop:

    ProgramMap
      -> coverage_profile   : complex functions + reachable/uncalled sinks
      -> reachability       : classify sinks into reachable / uncalled / dead
      -> reach_seed         : derive seeds expected to walk the chains
      -> hypothesis         : structured, self-falsifying hypotheses
      -> reflexion_loop     : run each hypothesis against an injected fuzz runner
      -> crash attribution  : cluster + root cause + variant query
      -> ResearchReport     : one bundled artifact

The fuzz runner is injected (Dependency Inversion), so the pipeline itself is
pure Python and unit-testable with a mock. It never writes the discovery state
machine; it produces a report for the caller / Verification layer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from vulnagent.research.coverage_profile import build_profile
from vulnagent.research.bounded_propagation import extract_bounded_propagation
from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.reach_seed import derive_reach_seeds
from vulnagent.research.reachability import (
    ReachChain,
    classify_reachable,
    reachable_chains,
)
from vulnagent.research.reflexion_loop import FuzzOutcome, run_reflexion

__all__ = ["ResearchReport", "run_research_pipeline"]


FuzzRunner = Callable[[str], FuzzOutcome]


@dataclass(frozen=True, slots=True)
class ResearchReport:
    """Bundled output of one research pipeline run."""

    profile_summary: str
    reachable_sinks: tuple[str, ...]
    reachable_uncalled_sinks: tuple[str, ...]
    focus_targets: tuple[str, ...]
    hypotheses: tuple[Hypothesis, ...]
    reflexion_results: tuple[dict, ...]
    suggested_dictionary: tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "profile_summary": self.profile_summary,
            "reachable_sinks": list(self.reachable_sinks),
            "reachable_uncalled_sinks": list(self.reachable_uncalled_sinks),
            "focus_targets": [c for c in self.focus_targets],
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "reflexion_results": list(self.reflexion_results),
            "suggested_dictionary": list(self.suggested_dictionary),
        }


def _default_fuzz_runner(seed_text: str) -> FuzzOutcome:
    """Default mock: nothing reaches any sink, no crash, source=simulated.
    Used when the caller does not inject a real runner (tests / dry-run). It
    must NOT produce a confirm/refute verdict (P0-3)."""
    return FuzzOutcome(sink_covered=False, crashed=False, source="simulated")


def run_research_pipeline(
    program_map: Any,
    *,
    covered: set[str] | None = None,
    fuzz_runner: FuzzRunner | None = None,
    top_n: int = 10,
) -> ResearchReport:
    """Run the full research pipeline over a ProgramMap.

    Args:
        program_map: the built ProgramMap.
        covered: function names observed in the coverage snapshot.
        fuzz_runner: injected runner (mock in tests, real in production).
        top_n: how many complex functions to surface.

    Returns:
        A ResearchReport bundling profile, reachability, focus targets,
        hypotheses, reflexion outcomes, and the suggested dictionary.
    """
    runner = fuzz_runner or _default_fuzz_runner

    # 1. Coverage profile (complex functions + reachable/uncalled).
    #    ``covered=None`` stays None: missing coverage is never rewritten to
    #    "nothing was called".
    profile = build_profile(program_map, top_n=top_n, covered=covered)

    # 2. Reachability classification over the dangerous sinks.
    sink_names = {site.sink.name for site in profile.sink_sites}
    classified = classify_reachable(program_map, sink_names, covered=covered)

    # 3. Build one hypothesis per reachable-but-uncalled sink. The chain is
    #    the REAL entry->...->sink path for that sink (from reachable_chains),
    #    never the flat list of all reachable sink names.
    chains_by_sink: dict[str, tuple[str, ...]] = {}
    for sink in classified["reachable_uncalled"]:
        chains, _ = reachable_chains(program_map, {sink})
        if chains:
            chains_by_sink[sink] = chains[0].path
    hypotheses: list[Hypothesis] = []
    # Stage 3 (dev doc §6.2): fill executable-experiment fields from the
    # bounded propagation facts (argument origins at the sink call site) and
    # the real reach chain. Unknown stays unknown; nothing is invented.
    # Lazy wiring: a ProgramMap built without propagation_facts derives them
    # here from its call facts / lifecycle facts (keeps the pipeline the
    # single consumption point).
    prop_facts = getattr(program_map, "propagation_facts", ()) or ()
    if not prop_facts and getattr(program_map, "call_facts", ()):
        prop_facts = extract_bounded_propagation(program_map).facts
    sink_args: dict[str, tuple[str, str]] = {}  # sink -> (arg_name, file:line)
    for fact in prop_facts:
        if getattr(fact, "kind", "") == "call_argument":
            target = str(getattr(fact, "target", ""))
            if target in sink_names and target not in sink_args:
                sink_args[target] = (
                    str(getattr(fact, "source", "")),
                    f"{getattr(fact, 'file', '?')}:{getattr(fact, 'line', '?')}",
                )
    for sink in classified["reachable_uncalled"]:
        chain = chains_by_sink.get(sink, (sink,))
        arg_name, callsite = sink_args.get(sink, ("", ""))
        hypotheses.append(
            Hypothesis(
                hypothesis_id=f"h-{sink}",
                cwe=_cwe_for_sink(sink),
                target_sink=sink,
                reach_chain=chain,
                needed_seed_features=(),
                expected_coverage_gain=f"expect to cover {sink}",
                falsification=(
                    f"if {sink} remains uncovered after the budget, hypothesis dies"
                ),
                target_object=arg_name,
                callsite=callsite,
                required_conditions=(
                    f"an argument reaching {sink} must satisfy its precondition"
                    if arg_name
                    else "unknown — no argument origin fact extracted"
                ),
                harness_executes=(
                    f"reach chain {chain} shows a call path, but harness "
                    "execution of the exact API/order must be confirmed by the run"
                ),
                expected_observation=(
                    f"coverage of {sink} plus a sanitizer signal if the "
                    "precondition is violated; an environment failure is only "
                    "reported as env_blocked, never as a negative result"
                ),
                kept_unknown=(
                    "no crash in this run does not refute the hypothesis "
                    "(closed_unresolved, not falsified)"
                ),
            )
        )

    # 4. Derive reach seeds (for the report's reproducibility record).
    #    (Chains are derived from reachability; seeds are recorded per chain.)
    seed_records: list[str] = []
    for sink in classified["reachable"]:
        chain = ReachChain(entry=sink, path=(sink,), sink=sink)
        for seed in derive_reach_seeds(chain, {}):
            seed_records.append(seed.seed_text)

    # 5. Run reflexion for each hypothesis.
    results: list[dict] = []
    for hyp in hypotheses:
        res = run_reflexion(hyp, runner)
        results.append(
            {
                "hypothesis_id": res.hypothesis_id,
                "status": res.status,
                "reason": res.reason,
                "sink_covered": res.sink_covered,
                "crashed": res.crashed,
            }
        )

    return ResearchReport(
        profile_summary=profile.summary_text(),
        reachable_sinks=tuple(classified["reachable"]),
        reachable_uncalled_sinks=tuple(classified["reachable_uncalled"]),
        focus_targets=tuple(c.name for c in profile.focus_targets),
        hypotheses=tuple(hypotheses),
        reflexion_results=tuple(results),
        suggested_dictionary=profile.suggested_dictionary,
    )


def _cwe_for_sink(sink: str) -> str:
    """Best-effort CWE label for a sink name (kept as a hint, not a verdict)."""
    table = {
        "strcpy": "CWE-120", "strcat": "CWE-120", "sprintf": "CWE-120",
        "gets": "CWE-120", "memcpy": "CWE-119", "memmove": "CWE-119",
        "printf": "CWE-134", "malloc": "CWE-190", "calloc": "CWE-190",
    }
    return table.get(sink, "CWE-unknown")
