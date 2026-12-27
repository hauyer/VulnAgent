"""Stage IV-4: negative-experience memory (roadmap §5 IV-4).

Persist failed experiments keyed by a FIVE-KEY identity so the lead agent does
not repeat the same dead end. A later probe may skip the combination ONLY when
the whole identity matches:

    目标标识 (target + source snapshot)
      x Harness 版本 hash
      x 种子 hash
      x 动作类型 (action_type: seed_probe / harness_improve / fuzz_block / ...)
      x 失败类别 (failure_category: coverage_flat / build_failed / ...)

A failure remembered under one Harness version, seed corpus or action type must
NEVER block a DIFFERENT experiment on a later identity -- e.g. a no-gain seed
probe against harness-v0 does not forbid probing the same input after harness-v1.

Match semantics: a non-empty identity field must be EQUAL; an empty field is a
wildcard (legacy records written before this contract carry empty fields and
still match a query that omits the same dimension). The free-text ``reason`` is
a human explanation, NOT part of the dedup key.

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
    """One remembered failed experiment, bound to a five-key identity.

    P1-4: the record carries target/source_hash/harness/config so a "not
    observed" from one version does NOT get generalized onto another version or
    harness. Stage C adds seed_hash / action_type / failure_category: the skip
    decision is now per experiment identity, not per sink x cwe.
    """

    sink: str
    cwe: str
    reason: str
    target: str = ""
    source_hash: str = ""
    harness_hash: str = ""
    config: str = ""
    #: sha256 of the corpus/seed input identity the action ran against.
    seed_hash: str = ""
    #: action type that failed: seed_probe | harness_improve | fuzz_block | ...
    action_type: str = ""
    #: stable failure category (coverage_flat / build_failed / harness_rejected).
    failure_category: str = ""


def _identity_matches(record: NegativeRecord, query: NegativeRecord) -> bool:
    """Non-empty conjunction: every non-empty shared field must be equal.

    A field left empty on either side is a wildcard, so legacy records (written
    before the seed/action/category fields existed) still match queries that do
    not constrain those dimensions.
    """
    for r, q in (
        (record.sink, query.sink),
        (record.cwe, query.cwe),
        (record.target, query.target),
        (record.source_hash, query.source_hash),
        (record.harness_hash, query.harness_hash),
        (record.config, query.config),
        (record.seed_hash, query.seed_hash),
        (record.action_type, query.action_type),
        (record.failure_category, query.failure_category),
    ):
        if r and q and r != q:
            return False
    return True


class NegativeMemory:
    """Append-only store of failed experiments, identity-scoped."""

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
        seed_hash: str = "",
        action_type: str = "",
        failure_category: str = "",
    ) -> None:
        self._records.append(
            NegativeRecord(
                sink=sink, cwe=cwe, reason=reason,
                target=target, source_hash=source_hash,
                harness_hash=harness_hash, config=config,
                seed_hash=seed_hash, action_type=action_type,
                failure_category=failure_category,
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
        seed_hash: str = "",
        action_type: str = "",
        failure_category: str = "",
    ) -> bool:
        """True only when a remembered failure shares the whole identity.

        A different target/source/harness/seed/action/category is NOT a repeat
        -- it is a different experiment, so we never generalize the old failure
        onto it. Empty query dimensions are wildcards.
        """
        probe = NegativeRecord(
            sink=sink, cwe=cwe, reason="",
            target=target, source_hash=source_hash,
            harness_hash=harness_hash, config=config,
            seed_hash=seed_hash, action_type=action_type,
            failure_category=failure_category,
        )
        return any(_identity_matches(r, probe) for r in self._records)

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
                "seed_hash": r.seed_hash, "action_type": r.action_type,
                "failure_category": r.failure_category,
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
                    seed_hash=d.get("seed_hash", ""), action_type=d.get("action_type", ""),
                    failure_category=d.get("failure_category", ""),
                )
            )
        return cls(records)
