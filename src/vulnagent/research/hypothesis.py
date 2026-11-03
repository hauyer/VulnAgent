"""Stage IV-1: structured research hypothesis (roadmap §5 IV-1).

The Lead agent used to emit a free-text CWE label and stop. Roadmap IV-1
requires every hypothesis to be a *structured* object that already carries its
own falsification condition: what seed to run, what sink/coverage to observe,
and what outcome proves the hypothesis wrong. This makes the Reflexion loop
(IV-2) able to auto-falsify and write back without an LLM re-read.

A hypothesis is a lead, never a verdict. It does not touch the frozen contracts
and never promotes a candidate to CONFIRMED.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

__all__ = ["Hypothesis", "HypothesisError"]


class HypothesisError(ValueError):
    """Raised when a hypothesis is missing a falsification condition."""


@dataclass(frozen=True, slots=True)
class Hypothesis:
    """One structured, self-falsifying research hypothesis."""

    hypothesis_id: str
    cwe: str
    target_sink: str
    reach_chain: tuple[str, ...] = ()
    needed_seed_features: tuple[str, ...] = ()
    expected_coverage_gain: str = ""
    #: The falsification condition — REQUIRED. Without it a hypothesis cannot
    #: enter the Reflexion loop.
    falsification: str = ""
    #: Stage 3 (dev doc §6.2): WHICH object / callsite may violate what.
    target_object: str = ""
    callsite: str = ""  # file:line of the suspected call
    #: Stable identity of the physical callsite. ``callsite`` stays a readable
    #: display locator; execution and cross-module joins must use this ID.
    callsite_id: str = ""
    #: What input or lifecycle conditions are needed (beyond seed features).
    required_conditions: str = ""
    #: Whether the harness actually executes the API + required operation order.
    harness_executes: str = ""
    #: Expected observation that distinguishes a target fault from an
    #: environment failure.
    expected_observation: str = ""
    #: Which independent counterexample refutes it, and which situations can
    #: only stay unknown.
    kept_unknown: str = ""
    #: Reachability status for the target sink in the current static snapshot.
    #: Fixed vocabulary: ``reachable`` / ``unknown``. A bounded static analysis
    #: never claims ``unreachable`` and never rejects a candidate.
    reachability_status: str = "unknown"

    def __post_init__(self) -> None:
        if not self.falsification or not self.falsification.strip():
            raise HypothesisError(
                "hypothesis must carry a falsification condition; "
                "state what seed to run and what outcome proves it wrong"
            )
        if self.reachability_status not in {"reachable", "unknown"}:
            raise HypothesisError(
                "reachability_status must be 'reachable' or 'unknown'; "
                "static reachability never rejects a hypothesis"
            )

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Hypothesis":
        return cls(
            hypothesis_id=str(data.get("hypothesis_id", "")),
            cwe=str(data.get("cwe", "")),
            target_sink=str(data.get("target_sink", "")),
            reach_chain=tuple(data.get("reach_chain", ())),
            needed_seed_features=tuple(data.get("needed_seed_features", ())),
            expected_coverage_gain=str(data.get("expected_coverage_gain", "")),
            falsification=str(data.get("falsification", "")),
            target_object=str(data.get("target_object", "")),
            callsite=str(data.get("callsite", "")),
            callsite_id=str(data.get("callsite_id", "")),
            required_conditions=str(data.get("required_conditions", "")),
            harness_executes=str(data.get("harness_executes", "")),
            expected_observation=str(data.get("expected_observation", "")),
            kept_unknown=str(data.get("kept_unknown", "")),
            reachability_status=str(data.get("reachability_status", "unknown")),
        )
