"""Stage 2: Feedback loop — LLM near-solutions feed the fuzz corpus.

When LLM-generated inputs don't trigger a crash, they're still valuable:
they're near-solutions that fuzzing can mutate into real PoVs. This module
converts them into FuzzSeeds and prioritizes by distance-to-sink.

WP6 CONVERGENCE NOTE: legacy list buffer, no production caller. It dedupes by
text and keeps no parent / coverage / cost identity. The authoritative
accumulating corpus for a feedback round is
:class:`vulnagent.research.mutator_corpus.CorpusStore`, owned per run by
:class:`vulnagent.research.run_campaign.CampaignSession`. Kept for its existing
unit tests; do not merge new near-solutions through this class.
"""

from __future__ import annotations

from dataclasses import dataclass

from vulnagent.fuzz.directed_fuzzer import FuzzSeed

__all__ = ["NearSolution", "FeedbackLoop"]


@dataclass(frozen=True, slots=True)
class NearSolution:
    input_text: str
    reached_function: str
    failure_reason: str
    source: str = "llm"


class FeedbackLoop:
    """Collect near-solutions and merge them into the fuzz corpus."""

    def __init__(self, corpus: list[FuzzSeed] | None = None):
        self.corpus: list[FuzzSeed] = list(corpus or [])
        self._seen: set[str] = {s.text for s in self.corpus}

    def collect_near_solutions(self, results: list[NearSolution]) -> None:
        """Convert near-solutions into FuzzSeeds and append to corpus."""
        for r in results:
            if r.input_text in self._seen:
                continue
            seed = FuzzSeed(
                text=r.input_text,
                energy=0.5,  # near-solutions start at medium energy
                source=f"feedback:{r.source}",
            )
            self.corpus.append(seed)
            self._seen.add(r.input_text)

    def prioritize_near_solutions(self) -> list[FuzzSeed]:
        """Return near-solution seeds sorted by energy descending."""
        near = [s for s in self.corpus if s.source.startswith("feedback:")]
        return sorted(near, key=lambda s: s.energy, reverse=True)
