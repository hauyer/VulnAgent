"""Stage II-4: reachability-driven seed back-derivation (roadmap §3 II-4).

Given an entry-to-sink ReachChain (II-2), this module back-derives a *seed*
that is likely to walk that chain: it collects the branch tokens each node on
the chain needs to be satisfied, then emits a seed carrying them, on top of a
minimal valid skeleton. The seed is expected to make the fuzz campaign reach
the chain's sink.

This is a rule-level skeleton: without per-function branch conditions from
real source, it produces a *candidate* seed that still parses. The LLM or a
later coverage-feedback loop refines it. It never fabricates a trigger.
"""

from __future__ import annotations

from dataclasses import dataclass

from vulnagent.research.reachability import ReachChain

__all__ = ["ReachSeed", "derive_reach_seeds"]


@dataclass(frozen=True, slots=True)
class ReachSeed:
    """A seed expected to walk one reachability chain to its sink."""

    entry: str
    target_sink: str
    seed_text: str
    expected_to_reach: tuple[str, ...] = ()


def derive_reach_seeds(
    chain: ReachChain,
    key_features: dict[str, tuple[str, ...]],
) -> list[ReachSeed]:
    """Back-derive seeds for a chain by collecting per-node branch tokens.

    Args:
        chain: an entry-to-sink ReachChain.
        key_features: map of function name -> tokens that function's branch
                      conditions need to be satisfied.

    Returns:
        A ReachSeed whose text embeds the union of every node's key tokens,
        on top of a minimal valid skeleton, with the chain nodes as expected
        reach targets.
    """
    needed: list[str] = []
    for node in chain.path:
        for tok in key_features.get(node, ()):
            if tok not in needed:
                needed.append(tok)

    # Minimal valid skeleton (a JSON object) + a field carrying the tokens.
    body = ",".join(f'"{t}"' for t in needed)
    seed_text = "{" + f'"probe":[{body}]' + "}"

    return [
        ReachSeed(
            entry=chain.entry,
            target_sink=chain.sink,
            seed_text=seed_text,
            expected_to_reach=tuple(chain.path),
        )
    ]
