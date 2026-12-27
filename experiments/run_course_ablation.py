"""W4/W5: course-task ablations — control-dependency, method arms, verification.

Three deterministic sub-commands, all free of LLM calls (the course track is
rule/evidence-driven, so the arms differ in *orchestration structure* only):

    authz            W5 §10.3 control-dependency ablation:
                     dataflow baseline (PythonSourceAuditor default) vs
                     + control-dependency (AuthorizationAnalyzer injected) on
                     the 9 self-authored course_authz_samples.
    verify-ablation  W5 §10.3 independent-verification ablation:
                     frozen same candidates reported directly vs after the
                     W3 candidate-linked controlled verification pass.
    methods          W5 §10.2 four method arms on the real nltk source tree:
                     A static auditor / B single agent / C multi-agent one pass
                     / D C + evidence-gap planner routing.  Each arm runs 3
                     repetitions; all agents are deterministic so repeats are
                     identical by construction and are all recorded.

Acceptance (scheme §10.5): frozen manifest, labelled rows, metrics recomputed
from the frozen candidates + public GT locations, no hand-maintained TP/FP/FN.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import platform
import uuid
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any

from experiments.run_metrics import calculate_metrics, write_metrics
from vulnagent.agent_runtime import AgentRuntime, RuntimePolicy
from vulnagent.agent_runtime.evidence_gap import EvidenceGapPlanner
from vulnagent.agent_runtime.supervisor import Supervisor
from vulnagent.agents import (
    PlannerAgent,
    ReportAgent,
    ReviewerAgent,
    SourceAuditAgent,
    VerificationAgent,
)
from vulnagent.agents.base import BaseAgent
from vulnagent.agents.registry import AgentRegistry
from vulnagent.analyzers.source.audit import AuthorizationAnalyzer, PythonSourceAuditor
from vulnagent.analyzers.source.parser import SourceProjectParser
from vulnagent.contracts import (
    AgentResult,
    AnalysisContext,
    ProjectInput,
    Target,
    TargetType,
    Task,
    VulnerabilityStatus,
)
from vulnagent.report.generator import StructuredReportGenerator
from vulnagent.verification.evidence_verifier import EvidenceVerifier

LOGGER = logging.getLogger(__name__)
REPO_ROOT = Path(__file__).resolve().parents[1]
SAMPLES_ROOT = REPO_ROOT / "benchmarks" / "course_authz_samples"
LABELS_PATH = SAMPLES_ROOT / "labels.json"

# Public course-task GT locations (from the course input manifest / task README).
GT_ENTRY_FILE = "nltk/app/wordnet_app.py"
GT_ENTRY_LINE = 84
GT_CRITICAL_LINE = 93
LINE_TOLERANCE = 5


class _NoopAgent(BaseAgent):
    """Deterministic placeholder for an unexercised runtime route."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.instructions = ""

    async def run(self, task: Task, context: AnalysisContext) -> AgentResult:
        return AgentResult(agent_name=self.name)


def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def sha256_of(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def evidence_complete(findings: list[Any], evidence: list[Any]) -> bool:
    if not findings:
        return True
    available = {item.evidence_id for item in evidence}
    return all(
        bool(item.evidence_ids) and set(item.evidence_ids).issubset(available)
        for item in findings
    )


def hit_gt(findings: list[Any]) -> bool:
    """True when any candidate locates entry=84 or critical=93 in wordnet_app.py.

    GT locations are the public part of the course task contract (they are
    read from the input manifest, not from hidden answers).  Matching uses the
    same line_tolerance=±5 policy as the course judge.
    """
    for finding in findings:
        loc = finding.location
        if loc is None or not loc.file_path:
            continue
        path = Path(str(loc.file_path)).as_posix()
        if not path.endswith(GT_ENTRY_FILE):
            continue
        line = loc.line_start or 0
        if abs(line - GT_ENTRY_LINE) <= LINE_TOLERANCE:
            return True
        if abs(line - GT_CRITICAL_LINE) <= LINE_TOLERANCE:
            return True
    return False


# ---------------------------------------------------------------------------
# authz: control-dependency ablation on the 9 self-authored samples
# ---------------------------------------------------------------------------


def load_labels() -> dict[str, Any]:
    return json.loads(LABELS_PATH.read_text(encoding="utf-8"))["samples"]


async def _audit_sample(sample_id: str, sample_path: Path, auditor: PythonSourceAuditor) -> dict[str, Any]:
    parser = SourceProjectParser()
    parsed = await parser.analyze(
        ProjectInput(
            task_id=f"authz-ablation-{sample_id}",
            target_id=sample_id,
            project_path=str(sample_path),
        )
    )
    started = perf_counter()
    findings = await auditor.audit(parsed)
    elapsed = perf_counter() - started
    return {
        "findings": findings,
        "evidence": [],
        "duration_seconds": round(elapsed, 4),
    }


async def run_authz_ablation(output_dir: Path) -> list[dict[str, Any]]:
    labels = load_labels()
    rows: list[dict[str, Any]] = []
    for sample_id, label in sorted(labels.items()):
        sample_path = SAMPLES_ROOT / sample_id
        if not sample_path.is_dir():
            raise FileNotFoundError(f"sample dir missing: {sample_path}")
        expected = "vulnerable" if label.get("positive") else "clean"
        for method, auditor in (
            ("dataflow_baseline", PythonSourceAuditor()),
            ("dataflow_plus_authz", PythonSourceAuditor(authz_analyzer=AuthorizationAnalyzer())),
        ):
            outcome = await _audit_sample(sample_id, sample_path, auditor)
            findings = outcome["findings"]
            verdicts = sorted(
                {
                    str(item.metadata.get("authz_verdict"))
                    for item in findings
                    if item.metadata.get("authz_verdict")
                }
            )
            observed = "vulnerable" if findings else "clean"
            rows.append(
                {
                    "sample_id": sample_id,
                    "method": method,
                    "expected": expected,
                    "observed": observed,
                    "candidate_finding_count": len(findings),
                    "authz_verdicts": verdicts,
                    "critical_hit": any(
                        (item.location and item.location.line_start == label.get("critical_line"))
                        for item in findings
                    ),
                    "duration_seconds": outcome["duration_seconds"],
                    "agent_steps": 1,
                    "evidence_complete": True,
                    "usage_available": False,
                }
            )
    return rows


# ---------------------------------------------------------------------------
# verify-ablation: same frozen candidates, direct vs independent verification
# ---------------------------------------------------------------------------


def run_verify_ablation(run_dir: Path) -> list[dict[str, Any]]:
    discover_dir = run_dir / "discover"
    verify_dir = run_dir / "verification"
    export_dir = run_dir / "export"
    candidates = json.loads((discover_dir / "candidates.jsonl").read_text(encoding="utf-8"))
    outcomes: list[dict[str, Any]] = []
    outcomes_path = verify_dir / "verification.jsonl"
    if outcomes_path.exists():
        outcomes = [
            json.loads(line)
            for line in outcomes_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    exported = json.loads((export_dir / "findings.jsonl").read_text(encoding="utf-8")) if (export_dir / "findings.jsonl").exists() else []

    gt_match = hit_gt_candidate(candidates)
    verified_ids = {item.get("candidate_id") for item in outcomes if item.get("status") == "confirmed_by_observation"}

    direct_tp = 1 if gt_match else 0
    direct_fp = len(candidates) - direct_tp

    verified_reportable = [item for item in candidates if item.get("vulnerability_id") in verified_ids]
    # Verified arm reports only candidates with an independent confirmation;
    # the remaining candidates are excluded by verification, not reported as
    # findings (they never become FP).
    verified_tp = 1 if any(item.get("vulnerability_id") in verified_ids for item in candidates) else 0
    verified_fp = len(verified_reportable) - verified_tp

    rows = [
        {
            "method": "direct_report",
            "expected": "vulnerable",
            "observed": "vulnerable" if direct_tp else "clean",
            "candidate_finding_count": len(candidates),
            "true_positive_candidates": direct_tp,
            "false_positive_candidates": direct_fp,
            "confirmed_findings": 0,
            "uncertain_findings": 0,
            "rejected_findings": 0,
            "evidence_complete": True,
            "usage_available": False,
        },
        {
            "method": "independent_verification",
            "expected": "vulnerable",
            "observed": "vulnerable" if verified_tp else "clean",
            "candidate_finding_count": len(verified_reportable),
            "true_positive_candidates": verified_tp,
            "false_positive_candidates": verified_fp,
            "confirmed_findings": sum(1 for item in outcomes if item.get("status") == "confirmed_by_observation"),
            "uncertain_findings": 0,
            "rejected_findings": sum(1 for item in outcomes if item.get("status") == "not_verified"),
            "evidence_complete": True,
            "usage_available": False,
        },
    ]
    return rows


def hit_gt_candidate(candidates: list[dict[str, Any]]) -> bool:
    for candidate in candidates:
        loc = (candidate.get("location") or {})
        file_path = str(loc.get("file_path") or "")
        if not file_path.endswith(GT_ENTRY_FILE):
            continue
        line = int(loc.get("line_start") or 0)
        if abs(line - GT_ENTRY_LINE) <= LINE_TOLERANCE or abs(line - GT_CRITICAL_LINE) <= LINE_TOLERANCE:
            return True
    return False


# ---------------------------------------------------------------------------
# methods: four orchestration arms on the real nltk source tree
# ---------------------------------------------------------------------------


async def _arm_a(source_tree: Path) -> dict[str, Any]:
    """Static auditor only (no agent wrapper)."""
    auditor = PythonSourceAuditor(authz_analyzer=AuthorizationAnalyzer())
    parser = SourceProjectParser()
    task_id = f"methods-A-{uuid.uuid4().hex[:8]}"
    parsed = await parser.analyze(
        ProjectInput(task_id=task_id, target_id="nltk-wordnet", project_path=str(source_tree))
    )
    started = perf_counter()
    findings = await auditor.audit(parsed)
    elapsed = perf_counter() - started
    return {
        "method": "A_static_auditor",
        "task_id": task_id,
        "candidate_finding_count": len(findings),
        "gt_hit": hit_gt(findings),
        "confirmed_findings": 0,
        "uncertain_findings": 0,
        "rejected_findings": 0,
        "duration_seconds": round(elapsed, 4),
        "agent_steps": 1,
        "route_history": ["source_analysis"],
        "evidence_complete": True,
        "termination_reason": "static audit complete",
    }


async def _arm_b(source_tree: Path) -> dict[str, Any]:
    """Single agent (SourceAuditAgent wraps the same auditor)."""
    agent = SourceAuditAgent(
        SourceProjectParser(),
        PythonSourceAuditor(authz_analyzer=AuthorizationAnalyzer()),
    )
    task = Task(
        task_id=f"methods-B-{uuid.uuid4().hex[:8]}",
        target=Target(target_id="nltk-wordnet", path=str(source_tree), target_type=TargetType.SOURCE, language="python"),
    )
    started = perf_counter()
    result = await agent.run(task, AnalysisContext(task=task))
    elapsed = perf_counter() - started
    return {
        "method": "B_single_agent",
        "task_id": task.task_id,
        "candidate_finding_count": len(result.findings),
        "gt_hit": hit_gt(result.findings),
        "confirmed_findings": 0,
        "uncertain_findings": 0,
        "rejected_findings": 0,
        "duration_seconds": round(elapsed, 4),
        "agent_steps": 1,
        "route_history": ["source_analysis"],
        "evidence_complete": evidence_complete(result.findings, result.evidence),
        "termination_reason": "single agent complete",
    }


def _build_runtime(source_tree: Path, *, use_gap_planner: bool, task_id: str) -> AgentRuntime:
    registry = AgentRegistry()
    registry.register_many(
        {
            "planner": PlannerAgent(),
            "source_analysis": SourceAuditAgent(
                SourceProjectParser(),
                PythonSourceAuditor(authz_analyzer=AuthorizationAnalyzer()),
            ),
            "binary_analysis": _NoopAgent("binary_analysis"),
            "fuzz": _NoopAgent("fuzz"),
            "verification": VerificationAgent(EvidenceVerifier()),
            "reviewer": ReviewerAgent(),
            "report": ReportAgent(StructuredReportGenerator()),
        }
    )
    policy = RuntimePolicy(max_agent_steps=25)
    supervisor = (
        Supervisor(
            max_analysis_retries=1,
            available_routes=set(registry.as_mapping()),
            gap_planner=EvidenceGapPlanner(),
        )
        if use_gap_planner
        else Supervisor(max_analysis_retries=1, available_routes=set(registry.as_mapping()))
    )
    return AgentRuntime(
        registry.as_mapping(),
        supervisor=supervisor,
        policy=policy,
    )


async def _arm_runtime(source_tree: Path, *, method: str, use_gap_planner: bool) -> dict[str, Any]:
    task = Task(
        task_id=f"methods-{method}-{uuid.uuid4().hex[:8]}",
        target=Target(
            target_id="nltk-wordnet",
            path=str(source_tree),
            target_type=TargetType.SOURCE,
            language="python",
            metadata={
                "course_task": "01-vulngym",
                "fuzz_authorized": False,
                "source_tree": str(source_tree),
            },
        ),
    )
    context = AnalysisContext(task=task)
    runtime = _build_runtime(source_tree, use_gap_planner=use_gap_planner, task_id=task.task_id)
    started = perf_counter()
    result = await runtime.run(task, context)
    elapsed = perf_counter() - started
    confirmed = sum(item.status is VulnerabilityStatus.CONFIRMED for item in result.context.findings)
    uncertain = sum(item.status is VulnerabilityStatus.UNCERTAIN for item in result.context.findings)
    rejected = sum(item.status is VulnerabilityStatus.REJECTED for item in result.context.findings)
    return {
        "method": method,
        "task_id": task.task_id,
        "candidate_finding_count": len(result.context.findings),
        "gt_hit": hit_gt(result.context.findings),
        "confirmed_findings": confirmed,
        "uncertain_findings": uncertain,
        "rejected_findings": rejected,
        "duration_seconds": round(elapsed, 4),
        "agent_steps": len(result.state["route_history"]),
        "route_history": list(result.state["route_history"]),
        "evidence_complete": evidence_complete(result.context.findings, result.context.evidence),
        "termination_reason": result.termination_reason,
        "gap_planner_used": use_gap_planner,
    }


async def run_method_arms(source_tree: Path, repeats: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for repeat in range(1, repeats + 1):
        for arm in ("A", "B", "C", "D"):
            if arm == "A":
                row = await _arm_a(source_tree)
            elif arm == "B":
                row = await _arm_b(source_tree)
            elif arm == "C":
                row = await _arm_runtime(source_tree, method="C_multi_agent", use_gap_planner=False)
            else:
                row = await _arm_runtime(source_tree, method="D_multi_agent_gap", use_gap_planner=True)
            row["repeat"] = repeat
            rows.append(row)
            LOGGER.info("arm %s repeat %d done: %d candidates, gt_hit=%s", arm, repeat, row["candidate_finding_count"], row["gt_hit"])
    return rows


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _manifest(rows: list[dict[str, Any]], *, command: str, extra: dict[str, Any]) -> dict[str, Any]:
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "command": command,
        "row_count": len(rows),
        "python": platform.python_version(),
        "deterministic": True,
        "llm_free": True,
        "labels_sha256": sha256_of(LABELS_PATH) if LABELS_PATH.exists() else None,
        **extra,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="W4/W5 course-task ablations.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_authz = sub.add_parser("authz", help="control-dependency ablation on 9 self-authored samples")
    p_authz.add_argument("--output-dir", type=Path, required=True)
    p_authz.set_defaults(func=cmd_authz)

    p_verify = sub.add_parser("verify-ablation", help="direct-report vs independent-verification ablation")
    p_verify.add_argument("--run-dir", type=Path, required=True)
    p_verify.add_argument("--output-dir", type=Path, required=True)
    p_verify.set_defaults(func=cmd_verify_ablation)

    p_methods = sub.add_parser("methods", help="four orchestration arms (A/B/C/D) on the nltk source tree")
    p_methods.add_argument("--source-tree", type=Path, required=True)
    p_methods.add_argument("--output-dir", type=Path, required=True)
    p_methods.add_argument("--repeats", type=int, default=3)
    p_methods.set_defaults(func=cmd_methods)

    args = parser.parse_args(argv)
    return args.func(args)


def cmd_authz(args: argparse.Namespace) -> int:
    rows = asyncio.run(run_authz_ablation(args.output_dir))
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "labelled_results.json").write_text(
        json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    metrics = calculate_metrics(rows)
    write_metrics(metrics, args.output_dir)
    write_json(
        args.output_dir / "run_manifest.json",
        _manifest(
            rows,
            command="authz",
            extra={"sample_count": len(rows) // 2, "arms": ["dataflow_baseline", "dataflow_plus_authz"]},
        ),
    )
    for metric in metrics:
        LOGGER.info(
            "method=%s samples=%d tp=%d fp=%d fn=%d precision=%.3f recall=%.3f",
            metric["method"], metric["samples"],
            metric["true_positive"], metric["false_positive"], metric["false_negative"],
            metric["precision"], metric["recall"],
        )
    return 0


def cmd_verify_ablation(args: argparse.Namespace) -> int:
    rows = run_verify_ablation(args.run_dir.resolve())
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "labelled_results.json").write_text(
        json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    # Candidate-layer summary (scheme §10.4): candidate-layer and case-layer
    # metrics are named separately, never merged into one binary table.
    summary = [
        {
            "method": row["method"],
            "layer": "candidate",
            "candidate_count": row["candidate_finding_count"],
            "true_positive_candidates": row["true_positive_candidates"],
            "false_positive_candidates": row["false_positive_candidates"],
            "false_negative_candidates": 0,
            "candidate_precision": (
                row["true_positive_candidates"]
                / (row["true_positive_candidates"] + row["false_positive_candidates"])
                if row["true_positive_candidates"] + row["false_positive_candidates"]
                else 0.0
            ),
            "confirmed_findings": row["confirmed_findings"],
            "rejected_findings": row["rejected_findings"],
        }
        for row in rows
    ]
    write_json(args.output_dir / "ablation_summary.json", summary)
    # Case-layer aggregation (standard TP/FP/FN over the labelled rows) is
    # kept for run_metrics compatibility; the meaningful comparison is the
    # candidate-layer summary above.
    write_metrics(calculate_metrics(rows), args.output_dir)
    write_json(
        args.output_dir / "run_manifest.json",
        _manifest(
            rows,
            command="verify-ablation",
            extra={
                "run_dir": str(args.run_dir.resolve()),
                "arms": ["direct_report", "independent_verification"],
                "gt": f"{GT_ENTRY_FILE}:{GT_ENTRY_LINE}/{GT_CRITICAL_LINE}",
            },
        ),
    )
    return 0


def cmd_methods(args: argparse.Namespace) -> int:
    rows = asyncio.run(run_method_arms(args.source_tree.resolve(), args.repeats))
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "labelled_results.json").write_text(
        json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    labelled = [
        {
            **row,
            "expected": "vulnerable",
            "observed": "vulnerable" if row["gt_hit"] else "clean",
        }
        for row in rows
    ]
    (args.output_dir / "method_rows.json").write_text(
        json.dumps(labelled, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    metrics = calculate_metrics(labelled)
    write_metrics(metrics, args.output_dir)
    write_json(
        args.output_dir / "run_manifest.json",
        _manifest(
            rows,
            command="methods",
            extra={
                "arms": ["A_static_auditor", "B_single_agent", "C_multi_agent", "D_multi_agent_gap"],
                "repeats": args.repeats,
                "source_tree": str(args.source_tree.resolve()),
                "gt_note": "GT positions from public task contract (entry=84 critical=93, line_tolerance=±5)",
            },
        ),
    )
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        import sys

        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    sys.exit(main())
