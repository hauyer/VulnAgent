"""One usage parser for every remote model client (COST-05, COST-17).

The audit reproduced five different failure modes in the retrieval client alone:
a 200 response without ``usage`` was reported as "0 tokens", an
``input_tokens``-only response was also reported as 0, an error body could reach
telemetry, retries were not counted, and HTTP 4xx/5xx bodies were truncated
rather than classified. Chat adapters already had ``_parse_usage`` but with a
different (silently defaulting) policy, so the same provider answer could mean
two different things depending on which client saw it.

This module is the shared answer:

* :func:`reported_tokens` never turns "unknown" into zero. It returns
  ``(None, status)`` unless the provider actually reported a total, or reported
  both halves from which a total can be derived;
* :class:`UsageTotals` keeps per-currency cost buckets so USD, CNY and platform
  points can never be summed into one meaningless number;
* :func:`usage_state` names the aggregate state a UI/manifest may display.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

UsageStatus = Literal[
    "reported",
    "derived",
    "partial",
    "missing",
    "invalid",
    "inconsistent",
    "estimated",
    "reconciled",
]

UsageState = Literal["complete", "partial", "unknown", "inconsistent"]

#: Statuses that carry a trustworthy *total* count.
COMPLETE_STATUSES = frozenset({"reported", "derived", "reconciled"})


def reported_tokens(usage: object) -> tuple[int | None, str]:
    """Return the provider-reported total and how trustworthy it is.

    ``(None, "missing")`` means the provider said nothing — which is *not* zero
    consumption. ``(0, "reported")`` means the provider explicitly reported a
    zero total. Callers must keep that distinction in their telemetry.

    The function is intentionally strict: booleans, floats, negative values and
    mutually contradicting fields are rejected instead of coerced.
    """

    if not isinstance(usage, dict):
        return None, "missing"

    def field(*names: str) -> int | None:
        values = [
            usage[key]
            for key in names
            if key in usage and usage[key] is not None
        ]
        if any(type(value) is not int or value < 0 for value in values):
            raise ValueError("usage field is not a non-negative integer")
        if len(set(values)) > 1:
            raise ValueError("usage aliases disagree")
        return values[0] if values else None

    try:
        total = field("total_tokens")
        prompt = field("prompt_tokens", "input_tokens")
        completion = field("completion_tokens", "output_tokens")
    except ValueError:
        return None, "invalid"

    if total is not None:
        if total < (prompt or 0) + (completion or 0):
            return None, "inconsistent"
        return total, "reported"
    if prompt is not None and completion is not None:
        return prompt + completion, "derived"
    if prompt is not None or completion is not None:
        return None, "partial"
    return None, "missing"


def usage_state(
    *,
    known_total_tokens: int | None,
    metered_responses: int,
    unknown_usage_responses: int,
    invalid_usage_responses: int,
    unresolved_attempts: int = 0,
) -> UsageState:
    """Name the aggregate state without ever inventing a total."""

    if invalid_usage_responses:
        return "inconsistent"
    if unknown_usage_responses or unresolved_attempts:
        return "partial"
    if metered_responses == 0 or known_total_tokens is None:
        return "unknown"
    return "complete"


@dataclass(slots=True)
class UsageTotals:
    """Accumulate usage records with explicit unknowns and per-currency cost.

    Costs are kept in ``cost_by_currency``; ``estimated_cost`` is only exposed
    when exactly one currency was observed. That is the mechanical guarantee
    behind "never add USD, CNY, platform points and cache-hit tokens".
    """

    logical_calls: int = 0
    metered_calls: int = 0
    unknown_usage_calls: int = 0
    invalid_usage_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    cached_prompt_tokens: int = 0
    cost_by_currency: dict[str, float] = field(default_factory=dict)
    unpriced_calls: int = 0

    def add(self, usage: object) -> None:
        """Add one provider ``usage`` mapping or a pre-normalized record."""

        self.logical_calls += 1
        if not isinstance(usage, dict):
            self.unknown_usage_calls += 1
            return
        total, status = reported_tokens(usage)
        if status == "invalid":
            self.invalid_usage_calls += 1
        elif total is None:
            self.unknown_usage_calls += 1
        else:
            self.metered_calls += 1
            self.total_tokens += total
        for key in ("prompt_tokens", "completion_tokens", "cached_prompt_tokens"):
            value = usage.get(key)
            if type(value) is int and value >= 0:
                setattr(self, key, getattr(self, key) + value)
        cost = usage.get("cost")
        currency = usage.get("currency")
        if isinstance(cost, (int, float)) and not isinstance(cost, bool) and currency:
            self.cost_by_currency[str(currency)] = round(
                self.cost_by_currency.get(str(currency), 0.0) + float(cost), 9)
        elif cost is not None:
            self.unpriced_calls += 1

    @property
    def cost(self) -> float | None:
        if len(self.cost_by_currency) != 1:
            return None
        return round(next(iter(self.cost_by_currency.values())), 9)

    @property
    def currency(self) -> str | None:
        if len(self.cost_by_currency) != 1:
            return "mixed" if self.cost_by_currency else None
        return next(iter(self.cost_by_currency))

    def snapshot(self) -> dict[str, Any]:
        return {
            "logical_calls": self.logical_calls,
            "metered_calls": self.metered_calls,
            "unknown_usage_calls": self.unknown_usage_calls,
            "invalid_usage_calls": self.invalid_usage_calls,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "cached_prompt_tokens": self.cached_prompt_tokens,
            "cost": self.cost,
            "currency": self.currency,
            "cost_by_currency": dict(self.cost_by_currency),
            "usage_complete": (
                self.logical_calls > 0
                and self.unknown_usage_calls == 0
                and self.invalid_usage_calls == 0
            ),
        }


__all__ = [
    "COMPLETE_STATUSES",
    "UsageState",
    "UsageStatus",
    "UsageTotals",
    "reported_tokens",
    "usage_state",
]
