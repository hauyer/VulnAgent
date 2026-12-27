"""Stage ablation (``--ablate <stage>``) -- the single whitelist and its rules.

Ablation exists to measure a mechanism's marginal contribution: switch exactly
one stage off, keep everything else identical, and compare. It is therefore
fail-closed by construction:

* only names in :data:`ABLATABLE_STAGES` are accepted -- a typo raises instead of
  silently running everything;
* an accepted name that has no consumer yet is refused too
  (:data:`WIRED_ABLATIONS`), so a flag can never look applied while doing
  nothing;
* an ablated stage must publish ``status="ablated"`` *and* record an Evidence
  event saying so (AGENTS.md section 8). It is never rewritten as ``executed``,
  ``no_path`` or ``skipped``.

Nothing here decides a vulnerability.
"""

from __future__ import annotations

from typing import Any, Iterable

__all__ = [
    "ABLATABLE_STAGES",
    "WIRED_ABLATIONS",
    "ablated_payload",
    "is_ablated",
    "normalize_ablated_stages",
]

#: Every stage ``--ablate`` may name, now or after the remaining 4.1 batches.
#: Growing this set requires the consuming branch in the same change.
ABLATABLE_STAGES: frozenset[str] = frozenset({
    "reachability",
    "taint",
    "pre_execution_hypotheses",
    "seed_corpus",
    "direction_triage",
})

#: Subset of :data:`ABLATABLE_STAGES` that currently has a consuming branch.
#: ``direction_triage`` joined this set with its extraction (Batch C-2).
WIRED_ABLATIONS: frozenset[str] = frozenset({
    "reachability",
    "taint",
    "pre_execution_hypotheses",
    "seed_corpus",
    "direction_triage",
})


def normalize_ablated_stages(raw: Any) -> frozenset[str]:
    """Validate a user-supplied ablation list; raise ``ValueError`` on abuse.

    Accepts ``None`` / empty (no ablation), a single string, or an iterable of
    strings. Duplicates collapse. Unknown names and not-yet-wired names are
    rejected: a request must never degrade into "ran everything anyway".
    """
    if raw is None:
        return frozenset()
    if isinstance(raw, str):
        values: Iterable[Any] = (raw,)
    elif isinstance(raw, Iterable):
        values = raw
    else:
        raise ValueError(
            "ablated_stages must be a list of stage names, got "
            f"{type(raw).__name__}",
        )
    names: set[str] = set()
    for item in values:
        if not isinstance(item, str):
            raise ValueError(
                f"ablated stage names must be strings, got {type(item).__name__}",
            )
        name = item.strip()
        if not name:
            continue
        names.add(name)
    unknown = sorted(names - ABLATABLE_STAGES)
    if unknown:
        raise ValueError(
            "unknown --ablate stage(s): " + ", ".join(unknown)
            + "; allowed: " + ", ".join(sorted(ABLATABLE_STAGES)),
        )
    unwired = sorted(names - WIRED_ABLATIONS)
    if unwired:
        raise ValueError(
            "--ablate stage(s) not wired yet: " + ", ".join(unwired)
            + "; currently wired: " + ", ".join(sorted(WIRED_ABLATIONS)),
        )
    return frozenset(names)


def is_ablated(ablated: Iterable[str] | None, stage: str) -> bool:
    """True when ``stage`` was explicitly switched off for this run."""
    return bool(ablated) and stage in frozenset(ablated)


def ablated_payload(stage: str, **extra: Any) -> dict[str, Any]:
    """The honest evidence payload every ablated stage records.

    ``status`` is ``ablated`` -- never a computed outcome. Callers may add
    context (``reason``), but must not overwrite ``status`` or
    ``ablated_by_request``.
    """
    payload: dict[str, Any] = {
        "status": "ablated",
        "ablated_by_request": True,
        "stage": stage,
        "reason": f"ablated_by_request:{stage}",
    }
    for key, value in extra.items():
        if key in payload:
            raise ValueError(f"ablated payload cannot override {key!r}")
        payload[key] = value
    return payload