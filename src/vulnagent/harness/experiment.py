"""WP3: course-experiment workspace layout with ground-truth isolation.

For course-learning experiments the agent/runtime must never see ground
truth or repository answers.  This module creates the canonical layout:

    <experiment_root>/
        snapshot/      target source snapshot (read-only)
        outputs/       run artifacts / evidence (writable)
        harness/       agent-authored harnesses

and refuses to proceed unless no ground-truth path is inside the runnable
workspace (nor a parent of it).  Fail-closed: if isolation cannot be
verified, no experiment is created.
"""

from __future__ import annotations

from pathlib import Path
import shutil
from typing import Sequence

from .run_manifest import AdmissionPolicy, AdmissionVerdict


class CourseExperimentError(RuntimeError):
    """Raised when an experiment workspace cannot be safely created."""


def _same_or_descendant(path: Path, ancestor: Path) -> bool:
    try:
        path.resolve().relative_to(ancestor.resolve())
        return True
    except ValueError:
        return False


def assert_gt_isolated(workspace: Path, ground_truth_paths: Sequence[str]) -> None:
    """Raise unless every GT path is outside the runnable workspace.

    Checks both directions: GT under workspace, and workspace under GT —
    either would let the runner read answers from its working directory.
    """
    ws = Path(workspace).resolve()
    for raw in ground_truth_paths:
        if not raw:
            continue
        gt = Path(raw).resolve()
        if _same_or_descendant(gt, ws):
            raise CourseExperimentError(
                f"ground truth inside runnable workspace: {gt}"
            )
        if _same_or_descendant(ws, gt):
            raise CourseExperimentError(
                f"workspace inside ground-truth tree: {gt}"
            )


class CourseExperiment:
    """Create and verify one isolated course-learning experiment."""

    def __init__(
        self,
        root: Path,
        *,
        ground_truth_paths: Sequence[str] = (),
    ) -> None:
        self.root = Path(root).resolve()
        self.ground_truth_paths = list(ground_truth_paths)
        self.snapshot_dir = self.root / "snapshot"
        self.outputs_dir = self.root / "outputs"
        self.harness_dir = self.root / "harness"

    def prepare(self, *, wipe_existing: bool = False) -> Path:
        """Create the layout and verify GT isolation; return workspace root."""
        assert_gt_isolated(self.root, self.ground_truth_paths)
        if self.root.exists():
            if not wipe_existing:
                raise CourseExperimentError(
                    f"experiment root already exists: {self.root} (pass wipe_existing)"
                )
            shutil.rmtree(self.root)
        self.snapshot_dir.mkdir(parents=True)
        self.outputs_dir.mkdir(parents=True)
        self.harness_dir.mkdir(parents=True)
        return self.root

    def copy_target(self, source: Path, *, target_name: str = "src") -> Path:
        """Copy the authorized target source into snapshot/ (read-only)."""
        dest = self.snapshot_dir / target_name
        shutil.copytree(source, dest)
        return dest

    def admission_verdict(self) -> AdmissionVerdict:
        """Re-check isolation + default limits via AdmissionPolicy."""
        policy = AdmissionPolicy(require_read_only=True)
        return policy.check(
            limits={"network": "none", "memory_limit": "4g", "cpus": 2.0, "pids_limit": 512, "read_only": True},
            mounts=[self.root.as_posix(), self.snapshot_dir.as_posix()],
            ground_truth_paths=self.ground_truth_paths,
        )


__all__ = [
    "CourseExperiment",
    "CourseExperimentError",
    "assert_gt_isolated",
]
