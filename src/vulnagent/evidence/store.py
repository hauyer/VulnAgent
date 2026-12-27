"""In-memory evidence persistence with deterministic de-duplication."""

from __future__ import annotations

import hashlib
import json
from contextlib import contextmanager

from vulnagent.contracts import Evidence
from vulnagent.storage.memory import InMemoryStorage


def evidence_fingerprint(evidence: Evidence) -> str:
    """Return the stable content fingerprint used by every Evidence consumer.

    The id and creation time are excluded so the same semantic Evidence keeps
    the same identity across reruns, while any content change produces a new
    fingerprint (and therefore a new evidence id when callers derive one).
    """

    payload = evidence.model_dump(mode="json", exclude={"evidence_id", "created_at"})
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


class InMemoryEvidenceStore:
    """Store evidence independently from findings."""

    def __init__(self, storage: InMemoryStorage[Evidence] | None = None) -> None:
        self._storage = storage or InMemoryStorage()
        self._fingerprints: dict[str, str] = {}

    def add(self, evidence: Evidence) -> Evidence:
        return self.save(evidence)

    @contextmanager
    def memory_transaction(self):
        """Restore both the content index and rows if a bundle fails."""
        with self._storage.transaction():
            before = self._fingerprints.copy()
            try:
                yield
            except BaseException:
                self._fingerprints = before
                raise

    def save(self, evidence: Evidence) -> Evidence:
        """Persist evidence, returning an existing semantic duplicate when present.

        Evidence producers create IDs independently.  A stable fingerprint prevents
        an identical tool result from becoming several misleadingly independent
        pieces of evidence while leaving evidence with different provenance intact.

        W2: evidence is content-addressed AND immutable.  Re-using an
        ``evidence_id`` for DIFFERENT content is a corruption bug (it would make
        an earlier sealed evidence hash silently point at new bytes), so it raises
        instead of overwriting.  An identical re-save (same id, same content)
        returns the stored evidence.
        """
        existing = self._storage.get(evidence.evidence_id)
        if existing is not None and self._fingerprint(existing) != self._fingerprint(evidence):
            raise ValueError(
                f"evidence_id {evidence.evidence_id} already sealed with different "
                "content; evidence is immutable -- use a new evidence_id"
            )
        fingerprint = self._fingerprint(evidence)
        existing_id = self._fingerprints.get(fingerprint)
        if existing_id is not None:
            stored = self._storage.get(existing_id)
            if stored is not None:
                return stored
        for known_fingerprint, known_id in list(self._fingerprints.items()):
            if known_id == evidence.evidence_id:
                del self._fingerprints[known_fingerprint]
        self._fingerprints[fingerprint] = evidence.evidence_id
        return self._storage.save(evidence.evidence_id, evidence)

    def _fingerprint(self, evidence: Evidence) -> str:
        return evidence_fingerprint(evidence)

    def get(self, evidence_id: str) -> Evidence | None:
        return self._storage.get(evidence_id)

    def list_by_task(self, task_id: str) -> list[Evidence]:
        return [item for item in self._storage.list_all() if item.task_id == task_id]

    def list_by_finding(self, finding_id: str) -> list[Evidence]:
        """Return evidence explicitly associated through public evidence metadata.

        Producers may use either ``finding_id`` or ``finding_ids`` in ``data``.
        This convention avoids adding a P9-specific field to the frozen Evidence
        contract while supporting one-to-many evidence chains.
        """
        return [
            item
            for item in self._storage.list_all()
            if item.data.get("finding_id") == finding_id
            or finding_id in item.data.get("finding_ids", [])
        ]
