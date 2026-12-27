"""Test harness for the P0-3 replay gate in V0.3 end-to-end tests.

These e2e tests predate the independent-replay gate. On the formal service path
a rule-layer ``CONFIRMED`` that carries no independent second execution is
downgraded to ``UNCERTAIN`` (``failure_classification=insufficient_evidence``).
That gate is intentional and must NOT be relaxed.

To keep exercising the *full confirmed* path without weakening the gate, the
harness plays the role of the fuzz/pipeline that would accompany a reproducible
crash:

* it attaches a minimal ``replay_context`` to the candidate (the hook the real
  :class:`ReplayVerifier` reads to decide whether a second run is possible);
* it plugs a confirming ``ReplayVerifier`` stub that represents a clean rebuild
  with the same input reproducing the fault, with the signature cross-checked.

The production :class:`ReplayBackedVerifier`` (``require_independent_replay=True``,
downgrade branch intact) still runs the rule layer first and only promotes to
``CONFIRMED`` when this independent second execution agrees. Nothing here flips
the default to False, deletes the downgrade branch, or back-doors the base
``EvidenceVerifier``.
"""

from __future__ import annotations

from vulnagent.bootstrap import REPOSITORY_ROOT
from vulnagent.contracts import (
    VerificationContext,
    VerificationResult,
    VulnerabilityStatus,
)
from vulnagent.verification.evidence_verifier import EvidenceVerifier
from vulnagent.verification.replay_backed_verifier import ReplayBackedVerifier


class ConfirmingReplayVerifier:
    """Stub independent ReplayVerifier: the clean rebuild with the same input
    reproduces the fault and the signature matches the candidate root cause."""

    def __init__(self) -> None:
        self.second_executions = 0

    async def verify(
        self,
        candidate: object,
        context: VerificationContext,
    ) -> VerificationResult:
        self.second_executions += 1
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,  # type: ignore[attr-defined]
            task_id=context.task_id,
            status=VulnerabilityStatus.CONFIRMED,
            confidence=0.9,
            rationale=(
                "Independent clean rebuild with the same input reproduced the "
                "fault and the sanitizer signature was cross-checked against "
                "the candidate root cause (test harness second execution)."
            ),
            evidence_ids=list(candidate.evidence_ids),  # type: ignore[attr-defined]
            metadata={
                "independent_replay": True,
                "replay": {
                    "second_execution": True,
                    "replayed_crash": True,
                    "signature": "test-harness-repro",
                },
            },
        )


class _GatedWithReplayContext:
    """Attach the harness replay_context, then run the gated verifier unchanged."""

    def __init__(self, gated: ReplayBackedVerifier) -> None:
        self._gated = gated

    async def verify(
        self,
        candidate: object,
        context: VerificationContext,
    ) -> VerificationResult:
        meta = getattr(candidate, "metadata", None)
        if isinstance(meta, dict) and not meta.get("replay_context"):
            meta["replay_context"] = {
                "harness": "test-stub",
                "expected_signature": "test-harness-repro",
            }
        return await self._gated.verify(candidate, context)  # type: ignore[arg-type]


def install_gated_replay_confirmer(services: object) -> ConfirmingReplayVerifier:
    """Swap the verification agent's verifier for a gated one whose independent
    second execution is the confirming harness stub.

    The P0-3 gate is preserved end-to-end; only the *second execution* is the
    in-test harness. Returns the stub so a test can assert a replay actually ran.
    """
    replay = ConfirmingReplayVerifier()
    gated = ReplayBackedVerifier(
        base=EvidenceVerifier(
            artifact_root=str(REPOSITORY_ROOT / "artifacts"),
            enforce_artifact_identity=True,
        ),
        replay=replay,
    )
    verifier_agent = services.agent_registry.get("verification")  # type: ignore[attr-defined]
    verifier_agent.verifier = _GatedWithReplayContext(gated)
    orig_run = verifier_agent.run

    async def _run_with_test_replay_surface(task: object, context: object):
        meta = getattr(context, "metadata", None)
        if isinstance(meta, dict) and not meta.get("replay_config"):
            meta["replay_config"] = {
                "input_path": "test-stub-input",
                "target": "test-stub-target",
            }
        return await orig_run(task, context)

    verifier_agent.run = _run_with_test_replay_surface
    return replay
