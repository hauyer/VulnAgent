"""Stage IV-4: negative-experience memory (roadmap §5 IV-4).

Persist failed hypotheses keyed by ``sink × cwe × failure reason``. Before the
Lead agent spends budget on a new hypothesis, it checks this memory: if the
same sink×cwe combination already failed in the same way, skip it. This stops
the Reflexion loop from re-running the same dead end and wasting budget.

It is a read-only advisory structure for the Lead; it never blocks or writes
the discovery state machine.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

__all__ = ["NegativeRecord", "NegativeMemory"]


@dataclass(frozen=True, slots=True)
class NegativeRecord:
    """One remembered failed hypothesis, bound to a target identity.

    P1-4: the record carries target/source_hash/harness/config so a "not
    observed" from one version does NOT get generalized into a verdict about
    another version or harness.
    """

    sink: str
    cwe: str
    reason: str
    target: str = ""
    source_hash: str = ""
    harness_hash: str = ""
    config: str = ""


class NegativeMemory:
    """Append-only store of failed hypotheses, identity-scoped."""

    def __init__(self, records: list[NegativeRecord] | None = None) -> None:
        self._records: list[NegativeRecord] = list(records or [])

    def remember(
        self,
        sink: str,
        cwe: str,
        reason: str,
        *,
        target: str = "",
        source_hash: str = "",
        harness_hash: str = "",
        config: str = "",
    ) -> None:
        self._records.append(
            NegativeRecord(
                sink=sink, cwe=cwe, reason=reason,
                target=target, source_hash=source_hash,
                harness_hash=harness_hash, config=config,
            )
        )

    def is_repeated(
        self,
        sink: str,
        cwe: str,
        *,
        target: str = "",
        source_hash: str = "",
        harness_hash: str = "",
        config: str = "",
    ) -> bool:
        """True only when the SAME sink×cwe failed for the SAME target identity.

        A different target/source/harness/config is NOT a repeat — it is a
        different experiment, so we do not generalize the old failure onto it.
        """
        return any(
            r.sink == sink
            and r.cwe == cwe
            and r.target == target
            and r.source_hash == source_hash
            and r.harness_hash == harness_hash
            and r.config == config
            for r in self._records
        )

    def known_failures(self) -> list[NegativeRecord]:
        return list(self._records)

    def to_json(self, path: str | Path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = [
            {
                "sink": r.sink, "cwe": r.cwe, "reason": r.reason,
                "target": r.target, "source_hash": r.source_hash,
                "harness_hash": r.harness_hash, "config": r.config,
            }
            for r in self._records
        ]
        p.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    @classmethod
    def from_json(cls, path: str | Path) -> "NegativeMemory":
        p = Path(path)
        if not p.is_file():
            return cls()
        data = json.loads(p.read_text(encoding="utf-8"))
        records = []
        for d in data:
            # Tolerate legacy records without identity fields.
            records.append(
                NegativeRecord(
                    sink=d.get("sink", ""), cwe=d.get("cwe", ""), reason=d.get("reason", ""),
                    target=d.get("target", ""), source_hash=d.get("source_hash", ""),
                    harness_hash=d.get("harness_hash", ""), config=d.get("config", ""),
                )
            )
        return cls(records)
