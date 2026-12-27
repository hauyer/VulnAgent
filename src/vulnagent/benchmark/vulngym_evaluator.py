"""Bounded adapter for the repository's official VulnGym evaluator."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

from vulnagent.benchmark.course_vulngym_batch import (
    _evaluation_summary_error,
)
from vulnagent.contracts import CourseEvaluationState

MAX_EVALUATOR_INPUT_BYTES = 64 * 1024 * 1024
MAX_EVALUATOR_FINDINGS = 20_000


def candidate_pair_precision(
    official_report: dict[str, Any], finding_count: int,
) -> dict[str, Any]:
    """Summarize candidate-level matches from a completed official report.

    This is a post-discovery diagnostic, not a change to the official recall
    score. A candidate is a true positive when the official evaluator matched
    it to at least one usable entry. An empty candidate set has undefined
    precision rather than zero precision.
    """
    if not isinstance(official_report, dict):
        raise ValueError("official report must be an object")
    if (isinstance(finding_count, bool) or not isinstance(finding_count, int)
            or finding_count < 0):
        raise ValueError("finding_count must be a non-negative integer")
    totals = official_report.get("totals")
    rows = official_report.get("findings")
    if (not isinstance(totals, dict)
            or isinstance(totals.get("findings"), bool)
            or not isinstance(totals.get("findings"), int)
            or totals.get("findings") != finding_count
            or not isinstance(rows, list)
            or len(rows) != finding_count):
        raise ValueError("official finding details do not match candidate count")
    matched_count = 0
    for row in rows:
        matched_ids = row.get("matched_entry_ids") if isinstance(row, dict) else None
        if (not isinstance(matched_ids, list)
                or any(not isinstance(item, str) or not item for item in matched_ids)
                or len(matched_ids) != len(set(matched_ids))):
            raise ValueError("official finding match details are invalid")
        matched_count += int(bool(matched_ids))
    return {
        "status": "available" if finding_count else "undefined_no_findings",
        "numerator": matched_count,
        "denominator": finding_count,
        "value": matched_count / finding_count if finding_count else None,
        "definition": (
            "reported candidates matched by the official evaluator to at least "
            "one selected usable entry, divided by all reported candidates"
        ),
    }


@dataclass(frozen=True, slots=True)
class VulnGymEvaluationOutcome:
    """Evaluator result and provenance for one target repository revision."""

    evaluation_state: CourseEvaluationState
    summary: dict[str, Any]
    artifact_path: Path
    evaluator_sha256: str
    entries_sha256: str
    reason_code: str | None = None


class VulnGymOfficialEvaluator:
    """Run the official evaluator function against one target identity.

    Ground-truth entries are loaded only after the candidate file has been
    finalized by the discovery runner. Filtering uses the public repository
    URL and commit from that run; labels and locations are consumed only by
    the official evaluator function.
    """

    def __init__(
        self,
        vendor_root: str | Path,
        *,
        entries_path: str | Path | None = None,
        evaluator_path: str | Path | None = None,
    ) -> None:
        self.vendor_root = Path(vendor_root).resolve()
        self.entries_path = (
            Path(entries_path).resolve()
            if entries_path is not None
            else self.vendor_root / "data" / "entries.jsonl"
        )
        self.evaluator_path = (
            Path(evaluator_path).resolve()
            if evaluator_path is not None
            else self.vendor_root / "examples" / "evaluate.py"
        )

    def preflight(self) -> None:
        """Check evaluator availability without reading ground-truth entries."""
        self._regular_file(self.entries_path, "entries")
        evaluator_path = self._regular_file(self.evaluator_path, "evaluator")
        self._load_official_evaluator(evaluator_path)

    def evaluate(
        self,
        findings_path: str | Path,
        *,
        repo_url: str,
        commit: str,
        output_path: str | Path,
    ) -> VulnGymEvaluationOutcome:
        """Score finalized findings and atomically publish its full report."""
        from vulnagent.benchmark.course_vulngym import (
            normalize_commit,
            normalize_repo,
        )

        findings_file = self._regular_file(Path(findings_path), "findings")
        entries_file = self._regular_file(self.entries_path, "entries")
        evaluator_file = self._regular_file(self.evaluator_path, "evaluator")
        if findings_file.stat().st_size > MAX_EVALUATOR_INPUT_BYTES:
            raise ValueError("findings_exceed_evaluator_input_limit")
        if entries_file.stat().st_size > MAX_EVALUATOR_INPUT_BYTES:
            raise ValueError("entries_exceed_evaluator_input_limit")

        repo_key = normalize_repo(repo_url)
        commit_key = normalize_commit(commit)
        if not repo_key or not re.fullmatch(r"[a-f0-9]{7,64}", commit_key):
            raise ValueError("evaluator_target_identity_invalid")

        module = self._load_official_evaluator(evaluator_file)
        entries = module.load_jsonl(entries_file)
        if len(entries) > MAX_EVALUATOR_FINDINGS * 10:
            raise ValueError("official_entries_exceed_evaluator_limit")
        selected_entries = [
            item for item in entries
            if isinstance(item, dict)
            and normalize_repo(item.get("repo_url", "")) == repo_key
            and normalize_commit(item.get("commit", "")) == commit_key
        ]
        findings = module.load_jsonl(findings_file)
        if len(findings) > MAX_EVALUATOR_FINDINGS:
            raise ValueError("findings_exceed_evaluator_count_limit")
        for finding in findings:
            if (
                not isinstance(finding, dict)
                or normalize_repo(finding.get("repo_url", "")) != repo_key
                or normalize_commit(finding.get("commit", "")) != commit_key
            ):
                raise ValueError("finding_target_identity_mismatch")

        evaluator_sha256 = self._sha256(evaluator_file)
        entries_sha256 = self._sha256(entries_file)
        output = Path(output_path)
        if (
            not output.is_absolute()
            or output.exists()
            or any(parent.is_symlink() for parent in (output, *output.parents))
        ):
            raise ValueError("evaluation_output_already_exists")

        if not selected_entries:
            state = CourseEvaluationState.UNAVAILABLE
            reason_code = "no_official_entries_for_target_identity"
            report: dict[str, Any] = {
                "schema": "vulngym-task-evaluation/1",
                "evaluation_state": state.value,
                "reason_code": reason_code,
                "target": {"repo_url": repo_url, "commit": commit},
                "selected_entry_count": 0,
                "evaluator_sha256": evaluator_sha256,
                "entries_sha256": entries_sha256,
            }
            summary: dict[str, Any] = {"selected_entry_count": 0}
        else:
            raw_summary = module.evaluate(
                selected_entries,
                findings,
                tolerance=module.DEFAULT_TOLERANCE,
            )
            schema_error = _evaluation_summary_error(raw_summary)
            if schema_error:
                raise ValueError(f"official_evaluator_invalid_result:{schema_error}")
            state = CourseEvaluationState.SCORED
            reason_code = None
            summary = {
                "selected_entry_count": len(selected_entries),
                "totals": raw_summary["totals"],
                "recall": raw_summary["recall"],
                "candidate_pair_precision": candidate_pair_precision(
                    raw_summary, len(findings),
                ),
            }
            report = {
                "schema": "vulngym-task-evaluation/1",
                "evaluation_state": state.value,
                "target": {"repo_url": repo_url, "commit": commit},
                "selected_entry_count": len(selected_entries),
                "evaluator": str(evaluator_file),
                "evaluator_sha256": evaluator_sha256,
                "entries": str(entries_file),
                "entries_sha256": entries_sha256,
                "line_tolerance": module.DEFAULT_TOLERANCE,
                "ground_truth_read_after_discovery": True,
                "official_report": raw_summary,
            }

        report["evaluator_sha256"] = evaluator_sha256
        report["entries_sha256"] = entries_sha256
        self._write_json_atomically(output, report)
        return VulnGymEvaluationOutcome(
            evaluation_state=state,
            summary=summary,
            artifact_path=output.resolve(strict=True),
            evaluator_sha256=evaluator_sha256,
            entries_sha256=entries_sha256,
            reason_code=reason_code,
        )

    @staticmethod
    def _regular_file(path: Path, label: str) -> Path:
        if (
            not path.is_absolute()
            or path.is_symlink()
            or any(parent.is_symlink() for parent in path.parents)
            or not path.is_file()
        ):
            raise FileNotFoundError(f"official_evaluator_{label}_unavailable")
        return path.resolve(strict=True)

    @staticmethod
    def _load_official_evaluator(path: Path) -> ModuleType:
        digest = VulnGymOfficialEvaluator._sha256(path)
        module_name = f"vulngym_official_evaluator_{digest[:16]}"
        spec = importlib.util.spec_from_file_location(module_name, path)
        if spec is None or spec.loader is None:
            raise ImportError("official_evaluator_module_unavailable")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        required = ("load_jsonl", "evaluate", "DEFAULT_TOLERANCE")
        if any(not hasattr(module, name) for name in required):
            raise ImportError("official_evaluator_api_invalid")
        return module

    @staticmethod
    def _sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        return digest.hexdigest()

    @staticmethod
    def _write_json_atomically(path: Path, value: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
        try:
            with temporary.open("x", encoding="utf-8", newline="\n") as stream:
                json.dump(value, stream, ensure_ascii=False, indent=2, allow_nan=False)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass


__all__ = ["VulnGymEvaluationOutcome", "VulnGymOfficialEvaluator"]
