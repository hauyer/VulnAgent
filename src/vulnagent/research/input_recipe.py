"""WP4: inputs generated from a recipe, selected from observations.

The old closed loop effectively ran a fixed sequence: the second input was
preselected, not derived from what the first run observed. This module makes
the input causal chain explicit:

  * :class:`InputRecipe` — a small, explainable input specification:
    structure / field offsets / variable ranges / length partitions /
    required syntax / target predicate / why this input changes.
  * boundary generators — capacity edges (C-1/C/C+1), empty/minimal/maximal,
    signed-integer boundaries, and pre/post-free sequences.
  * :class:`InputProvenance` — every input records its source (manual / seed /
    mutation / recipe / previous-input mutation), its parent hash and the
    generation parameters.
  * :class:`Observation` — a normalized observation of one run (entry
    reached, call site reached, predicate, coverage delta, exit code, fault
    signature, stack frames, environment failure; unknown is allowed).
  * :func:`select_next_input` — the next plan must cite the prior
    observation ("which new information -> which change"); when no causal
    link exists the sequence is labeled a planned/static sequence, never
    "feedback-driven".
  * :func:`critic_refute` — the Critic rebuts a specific hypothesis and
    proposes the lowest-cost distinguishing experiment, which still passes
    the ExperimentSpec gate.

No external model is required: every rule here is deterministic.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum

__all__ = [
    "InputRecipe",
    "InputProvenance",
    "Observation",
    "capacity_boundaries",
    "empty_minimal_maximal",
    "integer_signed_boundaries",
    "free_sequence",
    "materialize",
    "select_next_input",
    "critic_refute",
    "FeedbackDecision",
]


class InputSource(str, Enum):
    MANUAL = "manual"
    SEED = "seed"
    MUTATION = "mutation"
    RECIPE = "recipe"
    PREV_MUTATION = "previous_input_mutation"


@dataclass(frozen=True, slots=True)
class InputRecipe:
    """A small, explainable input specification.

    Attributes:
        recipe_id: stable id.
        structure: named structural parts and their byte content (e.g.
            {"header": "len-prefix", "body": "variable"}).
        field_offsets: field name -> byte offset.
        variable_ranges: variable name -> (min, max) inclusive range.
        length_partitions: length values to try (e.g. C-1/C/C+1).
        required_syntax: tokens that must appear for the parser to accept.
        target_predicate: the predicate this input is meant to exercise.
        change_reason: why this input differs from the previous one.
    """

    recipe_id: str
    structure: dict = field(default_factory=dict)
    field_offsets: dict = field(default_factory=dict)
    variable_ranges: dict = field(default_factory=dict)
    length_partitions: tuple[int, ...] = ()
    required_syntax: tuple[str, ...] = ()
    target_predicate: str = ""
    change_reason: str = ""


@dataclass(frozen=True, slots=True)
class InputProvenance:
    """Provenance of one concrete input."""

    source: InputSource
    content_hash: str
    parent_hash: str | None = None
    generation_params: dict = field(default_factory=dict)
    recipe_id: str = ""

    def as_dict(self) -> dict:
        return {
            "source": self.source.value,
            "content_hash": self.content_hash,
            "parent_hash": self.parent_hash,
            "generation_params": self.generation_params,
            "recipe_id": self.recipe_id,
        }


# ---------------------------------------------------------------------------
# boundary generators
# ---------------------------------------------------------------------------


def capacity_boundaries(capacity: int) -> tuple[int, int, int]:
    """Capacity edge lengths: C-1, C, C+1."""
    return (capacity - 1, capacity, capacity + 1)


def empty_minimal_maximal(max_len: int) -> tuple[int, int, int]:
    """Empty (0), minimal (1), and maximal (max_len) lengths."""
    return (0, 1, max_len)


def integer_signed_boundaries(bits: int) -> tuple[int, ...]:
    """Signed-integer edge values for a given bit width (and 0)."""
    lo = -(2 ** (bits - 1))
    hi = 2 ** (bits - 1) - 1
    return (lo, lo + 1, 0, hi - 1, hi)


def free_sequence() -> tuple[str, str]:
    """Operation order around a free: use-before-free and use-after-free."""
    return ("use->free", "free->use")


# ---------------------------------------------------------------------------
# materialization
# ---------------------------------------------------------------------------


def materialize(
    recipe: InputRecipe,
    *,
    length: int,
    fill: bytes = b"\x41",
) -> bytes:
    """Produce concrete input bytes for a recipe at a given length.

    P1-A: the recipe is now honored, not just padded. Required-syntax tokens
    are placed up front so the parser actually accepts the input (a bare
    padding byte is rejected by most grammars), and boundary values from
    ``variable_ranges`` are encoded in little-endian at their field offsets.
    The result is still padded to ``length``; the caller attaches an
    :class:`InputProvenance` with the content hash.
    """
    if length <= 0:
        return b""
    body = bytearray(length)
    written = bytearray(length)  # 1 where an explicit recipe value was placed
    # 1) Required syntax / structural tokens up front (acceptance check).
    offset = 0
    for token in recipe.required_syntax:
        tb = token.encode("utf-8", errors="replace")
        room = length - offset
        if room <= 0:
            break
        n = min(len(tb), room)
        body[offset:offset + n] = tb[:n]
        written[offset:offset + n] = b"\x01" * n
        offset += n
    # 2) Boundary / range values at their field offsets (little-endian int).
    for var_name, rng in (recipe.variable_ranges or {}).items():
        field_off = int(recipe.field_offsets.get(var_name, -1))
        if field_off < 0 or field_off >= length:
            continue
        # Use the upper edge of the range as the pressure value.
        try:
            value = int(rng[1])
        except (TypeError, ValueError, IndexError):
            continue
        encoded = value.to_bytes(4, byteorder="little", signed=True)
        room = length - field_off
        n = min(len(encoded), room)
        body[field_off:field_off + n] = encoded[:n]
        written[field_off:field_off + n] = b"\x01" * n
    # 3) Fill only the positions NOT explicitly written above.
    for i in range(length):
        if not written[i]:
            body[i] = fill[0]
    return bytes(body)


def hash_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


# ---------------------------------------------------------------------------
# normalized observation
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Observation:
    """Normalized observation of one run. Unknown is allowed (None).

    Attributes:
        input_hash: the input this run consumed.
        entry_reached: the harness entry was reached.
        callsite_reached: the target call site was reached.
        predicate: the predicate under test was satisfied (True/False/None).
        coverage_delta: newly covered features vs. the previous run.
        exit_code: process exit code.
        fault_signature: detected fault signature (e.g. heap-buffer-overflow).
        stack_frames: relevant stack frames.
        environment_failure: a toolchain/sandbox failure (not a result).
    """

    input_hash: str
    input_length: int | None = None
    entry_reached: bool | None = None
    callsite_reached: bool | None = None
    predicate: bool | None = None
    coverage_delta: int = 0
    exit_code: int | None = None
    fault_signature: str | None = None
    stack_frames: tuple[str, ...] = ()
    environment_failure: bool = False

    @property
    def new_information(self) -> list[str]:
        """The concrete new facts this observation contributes."""
        info: list[str] = []
        if self.callsite_reached is False:
            info.append("callsite_not_reached")
        if self.predicate is False:
            info.append("predicate_false")
        if self.coverage_delta:
            info.append(f"coverage+{self.coverage_delta}")
        if self.fault_signature:
            info.append(f"fault:{self.fault_signature}")
        if self.environment_failure:
            info.append("environment_failure")
        return info


# ---------------------------------------------------------------------------
# feedback-driven selection
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FeedbackDecision:
    """The next input and the explicit causal justification.

    mode is "feedback_driven" only when a prior observation caused the
    change; otherwise it is "planned_sequence" / "static_plan" and must not
    be called feedback-driven.
    """

    recipe_id: str
    length: int
    mode: str
    justification: str
    parent_hash: str | None = None


def select_next_input(
    recipe: InputRecipe,
    prior: Observation | None,
    *,
    lengths: tuple[int, ...],
) -> FeedbackDecision:
    """Select the next input from the prior observation.

    The decision cites which new information drove which change. With no
    prior observation (or no new information) the length is simply the next
    in the planned partition and the mode is ``planned_sequence`` — never
    feedback-driven.
    """
    if prior is None or not prior.new_information:
        return FeedbackDecision(
            recipe_id=recipe.recipe_id, length=lengths[0],
            mode="planned_sequence",
            justification=(
                "no prior observation; first value of the planned partition"
            ),
            parent_hash=None,
        )
    info = prior.new_information
    # Targeted reaction:
    # * call site reached but predicate false -> grow to the next edge to
    #   try to satisfy the predicate;
    # * coverage increased without a fault -> continue the edge walk;
    # * a fault was observed -> repeat the same edge to confirm stability.
    if prior.fault_signature:
        length = lengths[min(len(lengths) - 1, _index_of(prior, lengths))]
        return FeedbackDecision(
            recipe_id=recipe.recipe_id, length=length,
            mode="feedback_driven",
            justification=(
                f"prior observation {info}: fault observed; repeat edge "
                "to confirm stability"
            ),
            parent_hash=prior.input_hash,
        )
    nxt = _next_length(prior, lengths)
    if "callsite_not_reached" in info or "predicate_false" in info:
        why = "reach/predicate not satisfied"
    else:
        why = "coverage increased without fault"
    return FeedbackDecision(
        recipe_id=recipe.recipe_id, length=nxt,
        mode="feedback_driven",
        justification=(
            f"prior observation {info}: {why} -> advance to next edge {nxt}"
        ),
        parent_hash=prior.input_hash,
    )


def _index_of(prior: Observation, lengths: tuple[int, ...]) -> int:
    """Locate the prior input's position in the planned partition.

    P1-A: the observation now records ``input_length``; without it we could
    never repeat the same edge (a fault at the 2nd/3rd boundary was
    unreproducible) or advance past it. Falls back to 0 only when the length
    was not recorded.
    """
    if prior.input_length is not None:
        for idx, val in enumerate(lengths):
            if val == prior.input_length:
                return idx
    return 0


def _next_length(prior: Observation, lengths: tuple[int, ...]) -> int:
    """Advance one edge in the partition; stay at the last edge when the
    walk is exhausted.

    P1-A: advances from the PRIOR input's recorded length, not hard-coded to
    the second element, so a third/fourth round keeps walking the partition.
    """
    if not lengths:
        return 0
    idx = _index_of(prior, lengths)
    nxt = min(len(lengths) - 1, idx + 1)
    return lengths[nxt]


# ---------------------------------------------------------------------------
# Critic
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CriticVerdict:
    """The Critic's rebuttal and the lowest-cost distinguishing experiment."""

    hypothesis_id: str
    challenged: bool
    reason: str
    cheapest_experiment: dict
    gate_status: str  # must still pass the ExperimentSpec gate


def critic_refute(
    hypothesis_id: str,
    observations: list[Observation],
    *,
    candidates: tuple[int, ...],
) -> CriticVerdict:
    """Rebut a specific hypothesis and propose the cheapest experiment that
    would distinguish the competing explanations.

    The experiment is a specification (an edge to try), not a direct run:
    it still passes the ExperimentSpec gate. When the call site was never
    reached, the cheapest experiment is the smallest edge that reaches it;
    when it was reached without a fault, the next edge is proposed.
    """
    latest = observations[-1] if observations else None
    if latest is None:
        return CriticVerdict(
            hypothesis_id, True,
            "no observation yet; hypothesis is ungrounded",
            {"length": candidates[0], "action": "try_smallest_edge"},
            gate_status="ready",
        )
    if latest.callsite_reached is False or latest.entry_reached is False:
        return CriticVerdict(
            hypothesis_id, True,
            "entry/call site not reached; the mechanism cannot have been tested",
            {"length": candidates[0], "action": "reach_with_minimal_edge"},
            gate_status="ready",
        )
    if latest.fault_signature:
        return CriticVerdict(
            hypothesis_id, False,
            "fault observed; hypothesis supported, confirm stability",
            {"length": candidates[0], "action": "repeat_edge"},
            gate_status="ready",
        )
    nxt = candidates[1] if len(candidates) > 1 else candidates[0]
    return CriticVerdict(
        hypothesis_id, True,
        "call site reached without a fault; test the next edge to distinguish "
        "a benign guard from a missing one",
        {"length": nxt, "action": "next_edge"},
        gate_status="ready",
    )
