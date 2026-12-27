"""P1: evidence-carrying risk hints from static observation to fuzz.

The blind loop's binary agent currently emits only hash / size / strings and
deliberately no findings, so the fuzz agent starts from a fixed generic
policy with no input-shape focus.  This module adds the *minimal* collaboration
channel the P1 route requires (docs/05_development/VulnAgent_课程高分能力提升路线_2026-09-27.md
§3.1): a bounded, deterministic, label-free ``RiskHint`` that tells the fuzz
side which neutral entry / input shape the static observation points at.

Discipline: hints never contain CVE ids, patch names, mechanism strings or
ground truth.  ``suspected_failure_mode`` stays ``None`` unless a static fact
supports it, because strings observation alone cannot name a failure mode.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Protocol

# Neutral, label-free input-shape classes (no CVE / mechanism knowledge).
_JS_MARKERS = (
    b"SyntaxError",
    b"ReferenceError",
    b"TypeError",
    b"prototype",
    b"eval",
    b"JSON.parse",
    b"quickjs",
    b"qjs",
    b"JavaScript",
)
_WASM_MARKERS = (
    b"WebAssembly",
    b"wasm",
    b"module",
    b"i32",
    b"i64",
    b"runtime",
    b"stack",
    b"memory",
)
_PRINTABLE = re.compile(rb"[ -~]{6,}")


@dataclass(frozen=True, slots=True)
class RiskHint:
    """A bounded, provider-neutral hint from static observation to fuzz."""

    entry_id: str                # neutral entry (e.g. "input_parser")
    input_shape: str | None      # "javascript_source" | "wasm_binary" | None
    source_spans: tuple[str, ...] = ()          # file/address spans; each has a hash
    suspected_failure_mode: str | None = None   # None unless evidence supports it
    supporting_evidence_ids: tuple[str, ...] = ()
    confidence: float = 0.5
    note: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "entry_id": self.entry_id,
            "input_shape": self.input_shape,
            "source_spans": list(self.source_spans),
            "suspected_failure_mode": self.suspected_failure_mode,
            "supporting_evidence_ids": list(self.supporting_evidence_ids),
            "confidence": self.confidence,
            "note": self.note,
        }


class RiskHintProvider(Protocol):
    def derive(
        self,
        facts: Mapping[str, object],
        *,
        evidence_id: str | None = None,
        budget: int = 8,
    ) -> list[RiskHint]:
        """Derive bounded hints from observed facts; empty when no evidence."""


class StaticRiskHintProvider:
    """Deterministic input-shape hints from strings observation.

    Purely advisory: hints only suggest which neutral input class to focus
    on.  They never name a vulnerability, mechanism or CVE.
    """

    def derive(
        self,
        facts: Mapping[str, object],
        *,
        evidence_id: str | None = None,
        budget: int = 8,
    ) -> list[RiskHint]:
        sample = facts.get("strings_sample")
        if not isinstance(sample, list):
            return []
        parts: list[bytes] = []
        for item in sample:
            parts.extend(
                _PRINTABLE.findall(str(item).encode("utf-8", "replace"))
            )
        blob = b"\n".join(parts).lower()
        shape: str | None = None
        if any(marker in blob for marker in _JS_MARKERS):
            shape = "javascript_source"
        elif any(marker in blob for marker in _WASM_MARKERS):
            shape = "wasm_binary"
        if shape is None:
            return []
        evidence_ids = (evidence_id,) if evidence_id else ()
        return [
            RiskHint(
                entry_id="input_parser",
                input_shape=shape,
                source_spans=(),
                suspected_failure_mode=None,
                supporting_evidence_ids=evidence_ids,
                confidence=0.55,
                note=(
                    "static strings sample suggests a neutral input class; "
                    "advisory only, no vulnerability claim"
                ),
            )
        ][: max(1, budget)]


def select_policy_from_hints(
    hints: Sequence[Mapping[str, object]],
    *,
    default: Any | None = None,
) -> Any:
    """Route a fuzz policy from neutral input-shape hints (P1 step ③).

    Purely input-face routing: ``javascript_source`` selects the target-neutral
    JavaScript policy (NeutralJSPolicy), ``wasm_binary`` the wasm byte-mutation
    policy, anything else (or no hints) keeps the caller's ``default``.
    The hints never name a vulnerability, mechanism or CVE -- this function
    only picks the language-level input shape to fuzz with.

    De-mechanization (route 2026-09-28): the R1 overlap template moved to
    MechanismGuidedJSPolicy; this blind routing must never select it.
    """
    from vulnagent.benchmark.runner import (
        GenericWasmPolicy,
        NeutralJSPolicy,
    )

    for hint in hints:
        shape = hint.get("input_shape")
        if shape == "javascript_source":
            return NeutralJSPolicy()
        if shape == "wasm_binary":
            return GenericWasmPolicy()
    return default


__all__ = [
    "RiskHint",
    "RiskHintProvider",
    "StaticRiskHintProvider",
    "select_policy_from_hints",
]
