"""Site 3.3: target admission must fail closed on real profiles.

Before this change ``metadata.get("admitted", True)`` meant "no marker" read as
"admitted", so a task that never went through intake could still drive the
dynamic loop. These tests pin the fail-closed behaviour plus the digest audit
fields that record the admission decision.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnagent.agent_runtime.evidence_gap import EvidenceGapPlanner
from vulnagent.agent_runtime.observation_loop import ObservationLoopPlanner
from vulnagent.contracts import AnalysisContext, Target, TargetType, Task
from vulnagent.intake.models import (
    Authorization,
    DatasetRole,
    IntakeDecision,
    TargetManifest,
)
from vulnagent.intake.profile import DefaultTargetProfiler, StudyTrack


def _task(metadata: dict | None) -> Task:
    target = Target(
        target_id="t-admission",
        path="samples/source_demo",
        target_type=TargetType.SOURCE,
        metadata=dict(metadata or {}),
    )
    return Task(task_id="task-admission", target=target)


def _planner_state() -> dict:
    return {}


class TestObservationLoopAdmission:
    def test_missing_marker_blocks_a_real_profile(self):
        planner = ObservationLoopPlanner(require_admission=True)
        plan = planner.plan(_task({}), AnalysisContext(task=_task({})), _planner_state())
        blocked = [t for t in plan.targets if t.gap_kind.value == "target_blocked"]
        assert blocked, "a task without an admission marker must be blocked"
        assert blocked[0].action.value == "stop_blocked"
        assert blocked[0].parameters["admitted"] is False
        assert blocked[0].parameters["admission_marker_missing"] is True

    def test_explicit_marker_is_respected(self):
        planner = ObservationLoopPlanner(require_admission=True)
        task = _task({"admitted": True})
        plan = planner.plan(task, AnalysisContext(task=task), _planner_state())
        assert not any(t.gap_kind.value == "target_blocked" for t in plan.targets)

    def test_mock_planner_keeps_legacy_default(self):
        planner = ObservationLoopPlanner(require_admission=False)
        task = _task({})
        plan = planner.plan(task, AnalysisContext(task=task), _planner_state())
        assert not any(t.gap_kind.value == "target_blocked" for t in plan.targets)


class TestEvidenceGapAdmission:
    def test_missing_marker_blocks_a_real_profile(self):
        planner = EvidenceGapPlanner(require_admission=True)
        task = _task({})
        decision = planner.plan(task, AnalysisContext(task=task))
        assert decision.action.value == "stop_blocked"
        assert decision.gap_kind.value == "target_blocked"

    def test_explicit_marker_passes(self):
        planner = EvidenceGapPlanner(require_admission=True)
        task = _task({"admitted": True})
        decision = planner.plan(task, AnalysisContext(task=task))
        assert decision.action.value != "stop_blocked"

    def test_mock_planner_keeps_legacy_default(self):
        planner = EvidenceGapPlanner(require_admission=False)
        task = _task({})
        decision = planner.plan(task, AnalysisContext(task=task))
        assert decision.action.value != "stop_blocked"


class TestProfileDigest:
    def _manifest(self, tmp_path: Path) -> TargetManifest:
        target = tmp_path / "target.c"
        target.write_text("int main(void){return 0;}\n", encoding="utf-8")
        return TargetManifest(
            sample_id="case-001",
            source_name="demo",
            role=DatasetRole.EXPLORATORY,
            revision="r1",
            target_path=str(target),
            target_sha256="a" * 64,
            license_record="mit",
            language="c",
            authorization=Authorization(statement="course reproduction", static_read=True),
        )

    def _decision(self, path: str) -> IntakeDecision:
        return IntakeDecision(
            sample_id="case-001",
            accepted=True,
            normalized_path=path,
            checked_sha256="b" * 64,
        )

    def test_digest_records_admission_identity(self, tmp_path):
        manifest = self._manifest(tmp_path)
        decision = self._decision(manifest.target_path)
        profile = DefaultTargetProfiler().profile(
            decision, manifest, track=StudyTrack.GUIDED_VARIANT)
        digest = profile.digest()

        assert digest["admitted"] is True
        assert digest["admission_id"].startswith("adm-case-001-")
        assert digest["admission_verdict"] == "admitted"
        assert digest["max_seconds"] == profile.max_seconds
        assert digest["root"] == str(profile.root)

    def test_digest_roundtrip(self, tmp_path):
        manifest = self._manifest(tmp_path)
        decision = self._decision(manifest.target_path)
        profile = DefaultTargetProfiler().profile(decision, manifest)
        rebuilt = DefaultTargetProfiler().profile_from_digest(profile.digest())
        assert rebuilt.admitted is True
        assert rebuilt.admission_id == profile.admission_id

    def test_digest_without_admission_marker_is_rejected(self, tmp_path):
        manifest = self._manifest(tmp_path)
        decision = self._decision(manifest.target_path)
        digest = DefaultTargetProfiler().profile(decision, manifest).digest()
        digest.pop("admitted")
        with pytest.raises(ValueError, match="not admitted"):
            DefaultTargetProfiler().profile_from_digest(digest)

    def test_rejected_decision_cannot_produce_a_profile(self, tmp_path):
        manifest = self._manifest(tmp_path)
        decision = IntakeDecision(sample_id="case-001", accepted=False, issues=["bad"])
        with pytest.raises(ValueError, match="not admitted"):
            DefaultTargetProfiler().profile(decision, manifest)