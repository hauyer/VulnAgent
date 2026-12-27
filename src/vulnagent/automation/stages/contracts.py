"""Frozen contract shared by the extracted ``_discover`` stages.

The artifact is deliberately *data only*: a stage reports what it did, on which
inputs, and with which output, so an ablated / skipped / failed stage can never
be read as an executed one. Nothing here decides whether a campaign succeeded.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

from vulnagent.contracts import Evidence

__all__ = [
    "STAGE_STATUSES",
    "ModelLedgerHooks",
    "StageArtifact",
    "digest_payload",
]

#: The only statuses a stage may report. ``ablated`` is reserved for a stage
#: switched off through ``ablated_stages``; it is never interchangeable with
#: ``executed``.
STAGE_STATUSES = frozenset({"executed", "ablated", "skipped", "failed"})


@dataclass(frozen=True, slots=True)
class ModelLedgerHooks:
    """The run's model-call recorder surface, injected (never re-implemented).

    Stages that call the model receive this instead of the recorder itself, so
    call ids, ordering, dedupe and consumption stay owned by the caller: a stage
    can only record a call through the run's single ledger, never a second one.
    """

    generate: Callable[..., str]
    refs: Callable[[Sequence[dict[str, object]]], list[dict[str, object]]]
    consumption: Callable[..., Evidence | None]
    call_count: Callable[[], int]
    model_available: Callable[[], tuple[bool, str]]
    summaries: list[dict[str, object]] = field(default_factory=list)


def digest_payload(payload: Any) -> str:
    """Stable digest of a JSON-able payload (sorted keys, no whitespace).

    Non-JSON values are stringified so a digest is always produced; this is an
    identity aid, not a security boundary.
    """
    try:
        text = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str,
                          separators=(",", ":"))
    except (TypeError, ValueError):
        text = repr(payload)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class StageArtifact:
    """What one stage did, with the identity of its input and output."""

    stage_name: str
    status: str
    elapsed_seconds: float
    input_digest: str
    output_digest: str
    payload: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.stage_name:
            raise ValueError("stage_name is required")
        if self.status not in STAGE_STATUSES:
            raise ValueError(
                f"unknown stage status {self.status!r}; expected one of "
                f"{sorted(STAGE_STATUSES)}",
            )
        if self.elapsed_seconds < 0:
            raise ValueError("elapsed_seconds cannot be negative")

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "stage_name": self.stage_name,
            "status": self.status,
            "elapsed_seconds": round(float(self.elapsed_seconds), 3),
            "input_digest": self.input_digest,
            "output_digest": self.output_digest,
            "payload": self.payload,
        }