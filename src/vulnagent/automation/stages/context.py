"""Per-run context shared by the extracted ``_discover`` stages.

``_discover`` used to thread a dozen locals (workspace, metadata, run_id, the
``stages`` report map, the evidence ``record`` closure, the budget) through one
12k-line function. This object groups only those *stable run facts* so an
extracted stage takes one argument instead of ten, and so every stage publishes
its :class:`StageArtifact` in exactly one place.

It is deliberately not a second orchestrator: it holds no decisions, no budget
arithmetic and no verdict. The episode loop still owns the run.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from vulnagent.automation.stages.contracts import StageArtifact, digest_payload

__all__ = ["DiscoveryContext"]

RecordCallable = Callable[..., Any]


@dataclass(slots=True)
class DiscoveryContext:
    """Stable facts one discovery run needs; no state machine, no verdicts."""

    request: Any
    workspace: Path
    metadata: dict[str, Any]
    run_id: str
    record: RecordCallable
    stages: dict[str, Any]
    task_budget: Any | None = None
    spec: Any | None = None
    ingest: Any | None = None
    src_dir: Path | None = None
    #: Artifacts published so far, keyed by stage name (one per stage).
    artifacts: dict[str, StageArtifact] = field(default_factory=dict)
    #: Stage names explicitly ablated for this run (read-only; empty by default).
    #: Batch C wires ``--ablate <stage>`` onto this field. Consumers must treat
    #: it as an *input*: an ablated stage publishes ``status="ablated"`` and no
    #: side effect, never a silently missing key.
    ablated_stages: frozenset[str] = frozenset()

    @property
    def task_id(self) -> str:
        return str(getattr(self.request, "task_id", "") or "")

    def publish(
        self,
        stage_name: str,
        payload: dict[str, Any],
        *,
        path: Path | None = None,
        status: str = "executed",
        elapsed_seconds: float = 0.0,
        input_digest: str = "",
        record_evidence: bool = True,
    ) -> StageArtifact:
        """Store the stage payload, record its evidence, return its artifact.

        ``record_evidence=False`` is for stages whose artifact is derived from
        evidence already recorded by a lower-level writer; it never suppresses
        a stage event that used to exist.
        """
        self.stages[stage_name] = payload
        if record_evidence:
            self.record(stage_name, payload, path)
        artifact = StageArtifact(
            stage_name=stage_name,
            status=status,
            elapsed_seconds=max(0.0, elapsed_seconds),
            input_digest=input_digest or digest_payload(
                {"run_id": self.run_id, "stage": stage_name}),
            output_digest=digest_payload(payload),
            payload=payload,
        )
        self.artifacts[stage_name] = artifact
        return artifact

    def timed(self) -> float:
        """Start marker for ``elapsed_seconds`` (kept tiny and explicit)."""
        return time.monotonic()

    def artifacts_payload(self) -> dict[str, Any]:
        """Serialisable view of every published artifact, for the run report."""
        return {name: art.to_public_dict() for name, art in self.artifacts.items()}