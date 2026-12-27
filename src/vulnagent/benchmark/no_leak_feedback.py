"""No-leak feedback for the P1 blind-discovery loop (docs 3.2).

The feedback generator turns one round of fuzz *observations* (exit_kind
distribution from the runner trace) into a small, label-free summary the
agent can act on.  Honesty rules:

  * it never names a vulnerability, mechanism, CVE, ground-truth trigger or
    crash-address exploitation detail;
  * ``input_face_confirmed`` is only asserted from runtime evidence
    (effective-input ratio and dominant exit kind), never from target
    internals;
  * when evidence is insufficient the policy selector *falls back* to the
    caller's default instead of guessing an input face.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from vulnagent.benchmark.discovery_ports import FAULT_KINDS


@dataclass(frozen=True)
class NoLeakFeedback:
    """Observational summary of one fuzz round; safe to feed an agent.

    Fields:
        dominant_exit_kind: most frequent observed exit kind.
        effective_input_ratio: fraction of inputs that reached the target
            (clean or fault) instead of being rejected before execution.
        input_face_confirmed: True only when runtime evidence shows the
            current policy's input face is being executed.
        note: plain-language summary, no labels.
    """

    dominant_exit_kind: str | None = None
    effective_input_ratio: float = 0.0
    input_face_confirmed: bool = False
    note: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "dominant_exit_kind": self.dominant_exit_kind,
            "effective_input_ratio": self.effective_input_ratio,
            "input_face_confirmed": self.input_face_confirmed,
            "note": self.note,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True)


def generate_no_leak_feedback(
    trace_rows: Sequence[Mapping[str, object]],
) -> NoLeakFeedback:
    """Build a label-free feedback from runner trace rows.

    Uses only the ``exit_kind`` field (already classified by
    ``classify_observation``).  No input samples, no target internals.
    """
    counts: dict[str, int] = {}
    for row in trace_rows:
        kind = row.get("exit_kind")
        if isinstance(kind, str):
            counts[kind] = counts.get(kind, 0) + 1
    total = sum(counts.values())
    if total == 0:
        return NoLeakFeedback(
            dominant_exit_kind=None,
            effective_input_ratio=0.0,
            input_face_confirmed=False,
            note="no observations",
        )
    dominant = max(counts, key=counts.get) if counts else None
    effective = sum(
        n for kind, n in counts.items() if kind == "clean" or kind in FAULT_KINDS
    )
    ratio = effective / total
    confirmed = ratio >= 0.5 and dominant in {"clean", *FAULT_KINDS}
    note = (
        f"{dominant} dominant ({ratio:.0%} effective input); input face "
        "confirmed by runtime evidence"
        if confirmed
        else (
            f"{dominant} dominant ({ratio:.0%} effective input); input face "
            "NOT confirmed -- fall back, do not guess"
        )
    )
    return NoLeakFeedback(
        dominant_exit_kind=dominant,
        effective_input_ratio=round(ratio, 4),
        input_face_confirmed=confirmed,
        note=note,
    )


def select_policy_from_feedback(
    feedback: NoLeakFeedback,
    *,
    current: Any,
    default: Any,
) -> Any:
    """Keep the current policy only on runtime confirmation, else fall back.

    Mirrors ``select_policy_from_hints`` but is driven by *runtime evidence*
    instead of static strings.  Never guesses an input face: without
    confirmation it returns ``default``.
    """
    if feedback.input_face_confirmed:
        return current
    return default


__all__ = [
    "NoLeakFeedback",
    "generate_no_leak_feedback",
    "select_policy_from_feedback",
]
