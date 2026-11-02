"""W1: course-task orchestrator entry — prepare / discover / verify / export / evaluate.

Runs the VulnGym course task 01 through the *formal* V0.2 AgentRuntime with
the source audit (dataflow) and the W2 authorization analyzer injected, then
freezes candidates, runs candidate-linked controlled verification (W3) and
replays the course judge as an evaluation adapter.

Stage semantics are kept explicit: ``success``, ``no_findings``, ``timeout``,
``unavailable``, ``invalid_output`` and ``error`` are distinct outcomes — an
environment failure is never reported as a clean zero-finding experiment.

Usage:
    python -m experiments.run_course_vulngym prepare   --input <input.json> --out <run-dir>
    python -m experiments.run_course_vulngym discover  --run-dir <run-dir>
    python -m experiments.run_course_vulngym verify    --run-dir <run-dir> [--trigger "SHUTDOWN THE SERVER"]
    python -m experiments.run_course_vulngym export    --run-dir <run-dir>
    python -m experiments.run_course_vulngym evaluate  --run-dir <run-dir> [--no-dynamic]
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import subprocess
import sys
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vulnagent.agent_runtime import AgentRuntime, RuntimePolicy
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
from vulnagent.benchmark.course_export import CourseFindingExporter
from vulnagent.benchmark.course_verification import (
    CourseVerificationAdapter,
    DockerEnvHandle,
    VerificationSpec,
    build_spec,
    save_outcome,
)
from vulnagent.benchmark.course_vulngym import (
    CourseInput,
    CourseWorkspace,
    CourseWorkspaceLayout,
    load_course_input,
    verify_target_revision,
)
from vulnagent.contracts import (
    AgentResult,
    AnalysisContext,
    Target,
    TargetType,
    Task,
    VulnerabilityVerifier,
)
from vulnagent.report.generator import StructuredReportGenerator
from vulnagent.verification.evidence_verifier import EvidenceVerifier

REPO_ROOT = Path(__file__).resolve().parents[1]
COURSE_DEFAULT_ROOT = Path(r"D:\课程设计小学期\20261013课程材料\assessment")
JUDGE_RELATIVE = Path("benchmark/tasks/01-vulngym/judge.py")

RUN_PREFIX = "course-vulngym"


class _NoopAgent(BaseAgent):
    """Deterministic placeholder for an unexercised runtime route."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.instructions = ""

    async def run(self, task: Task, context: AnalysisContext) -> AgentResult:
        return AgentResult(agent_name=self.name)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def new_run_dir(base: Path) -> Path:
    return base / f"{RUN_PREFIX}-{utc_stamp()}-{uuid.uuid4().hex[:6]}"


def write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return path


def read_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def sha256_of(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def default_verifier() -> VulnerabilityVerifier:
    return EvidenceVerifier()


# ---------------------------------------------------------------------------
# prepare
# ---------------------------------------------------------------------------


def cmd_prepare(args: argparse.Namespace) -> int:
    course_input = load_course_input(args.input)
    source_tree = (
        Path(args.source_tree).resolve()
        if args.source_tree
        else prepare_env_source_tree(Path(args.out), course_input, args.course_root)
    )
    run_dir = Path(args.out).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)

    ok, detail = verify_target_revision(source_tree, course_input.commit)
    if not ok:
        print(f"target revision check FAILED: {detail}")
        return 2

    workspace = CourseWorkspace(
        root=run_dir,
        source_tree=source_tree,
        repo_url=course_input.repo_url,
        commit=course_input.commit,
        project=course_input.project,
    )
    workspace.ensure_layout()
    workspace.write_public_input(course_input)

    isolation = workspace.verify_isolation()
    write_json(workspace.prepare_dir() / "isolation.json", isolation.as_dict())
    if not isolation.clean:
        print("isolation check FAILED — answer artifacts present in workspace:")
        for violation in isolation.violations:
            print(f"  ! {violation}")
        return 2

    environment = workspace.snapshot_environment(extra={"prepared_at": utc_stamp()})
    write_json(workspace.prepare_dir() / "environment.json", environment)

    manifest = {
        "run_id": run_dir.name,
        "stage": "prepare",
        "status": "success",
        "repo_url": course_input.repo_url,
        "commit": course_input.commit,
        "project": course_input.project,
        "source_tree": str(source_tree),
        "isolation_clean": isolation.clean,
        "visible_files": len(isolation.visible_relative_paths),
    }
    write_json(workspace.prepare_dir() / "manifest.json", manifest)
    print(f"prepare OK -> {run_dir}")
    print(f"  source tree : {source_tree}")
    print(f"  isolation   : clean={isolation.clean} visible_files={len(isolation.visible_relative_paths)}")
    return 0


# ---------------------------------------------------------------------------
# discover (formal runtime, source audit + authz analyzer)
# ---------------------------------------------------------------------------


async def _discover_async(
    workspace: CourseWorkspace,
    course_input: CourseInput,
    *,
    max_agent_steps: int,
) -> dict[str, Any]:
    source_path = workspace.source_tree
    metadata: dict[str, Any] = {
        "course_task": "01-vulngym",
        "repo_url": course_input.repo_url,
        "commit": course_input.commit,
        "project": course_input.project,
        "source_tree": str(source_path),
        "service": course_input.service,
        "agent_workspace": str(workspace.agent_workspace()),
        "fuzz_authorized": False,
    }
    task = Task(
        task_id=f"course-01-{uuid.uuid4().hex[:8]}",
        target=Target(
            target_id=course_input.project,
            path=str(source_path),
            target_type=TargetType.SOURCE,
            language="python",
            metadata=metadata,
        ),
    )
    context = AnalysisContext(task=task)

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
            "verification": VerificationAgent(default_verifier()),
            "reviewer": ReviewerAgent(),
            "report": ReportAgent(StructuredReportGenerator()),
        }
    )

    runtime = AgentRuntime(
        registry.as_mapping(),
        policy=RuntimePolicy(max_agent_steps=max_agent_steps),
    )
    result = await runtime.run(task, context)
    return {
        "task_id": task.task_id,
        "termination_reason": result.termination_reason,
        "step_limit_reached": result.step_limit_reached,
        "execution_failed": result.execution_failed,
        "route_history": list(result.state["route_history"]),
        "findings": [item.model_dump(mode="json") for item in result.context.findings],
        "evidence": [item.model_dump(mode="json") for item in result.context.evidence],
        "messages": [item.model_dump(mode="json") for item in result.context.messages],
    }


def cmd_discover(args: argparse.Namespace) -> int:
    run_dir = Path(args.run_dir).resolve()
    prepare_dir = run_dir / CourseWorkspaceLayout.PREPARE
    input_path = prepare_dir / "input.json"
    if not input_path.exists():
        print("run-dir has no prepare/input.json — run prepare first")
        return 2
    course_input = load_course_input(input_path)
    source_tree = (
        Path(args.source_tree).resolve()
        if args.source_tree
        else prepare_env_source_tree(run_dir, course_input, args.course_root)
    )
    workspace = CourseWorkspace(
        root=run_dir,
        source_tree=source_tree,
        repo_url=course_input.repo_url,
        commit=course_input.commit,
        project=course_input.project,
    )
    isolation = workspace.verify_isolation()
    if not isolation.clean:
        print("isolation check FAILED — refuse to discover:")
        for violation in isolation.violations:
            print(f"  ! {violation}")
        return 2

    try:
        outcome = asyncio.run(
            _discover_async(workspace, course_input, max_agent_steps=args.max_steps)
        )
    except Exception as error:
        write_json(
            run_dir / CourseWorkspaceLayout.DISCOVER / "failure.json",
            {
                "stage": "discover",
                "status": "error",
                "error": type(error).__name__,
                "detail": str(error)[:2000],
            },
        )
        print(f"discover ERROR: {type(error).__name__}: {error}")
        return 1

    discover_dir = run_dir / CourseWorkspaceLayout.DISCOVER
    discover_dir.mkdir(parents=True, exist_ok=True)
    findings = outcome["findings"]
    write_json(discover_dir / "candidates.jsonl", findings)
    write_json(discover_dir / "evidence.jsonl", outcome["evidence"])
    write_json(discover_dir / "agent_trace.jsonl", outcome)
    write_json(
        discover_dir / "status.json",
        {
            "stage": "discover",
            "status": "no_findings" if not findings else "success",
            "finding_count": len(findings),
            "termination_reason": outcome["termination_reason"],
            "route_history": outcome["route_history"],
            "execution_failed": outcome["execution_failed"],
            "step_limit_reached": outcome["step_limit_reached"],
        },
    )
    print(f"discover OK -> {discover_dir}")
    print(f"  findings     : {len(findings)}")
    print(f"  route        : {' -> '.join(outcome['route_history'])}")
    print(f"  termination  : {outcome['termination_reason']}")
    return 0


def prepare_env_source_tree(
    run_dir: Path,
    course_input: CourseInput,
    course_root: Path | None = None,
) -> Path:
    """Resolve the source tree from the public input contract.

    ``input.json``'s ``source_tree.path`` is relative to the course assessment
    root; fall back to cwd / repo-root interpretations before giving up.
    """
    tree_spec = course_input.source_tree or {}
    raw = tree_spec.get("path", "")
    candidates: list[Path] = []
    if raw:
        raw_path = Path(raw)
        if raw_path.is_absolute():
            candidates.append(raw_path)
        else:
            candidates.append(Path.cwd() / raw_path)
            candidates.append(REPO_ROOT / raw_path)
            if course_root is not None:
                candidates.append(course_root / raw_path)
        for candidate in candidates:
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if resolved.is_dir():
                return resolved
    return (run_dir / course_input.project).resolve()


# ---------------------------------------------------------------------------
# verify (W3 candidate-linked controlled verification)
# ---------------------------------------------------------------------------


def cmd_verify(args: argparse.Namespace) -> int:
    run_dir = Path(args.run_dir).resolve()
    discover_dir = run_dir / CourseWorkspaceLayout.DISCOVER
    verify_dir = run_dir / "verification"
    verify_dir.mkdir(parents=True, exist_ok=True)
    candidates = read_json(discover_dir / "candidates.jsonl") if (discover_dir / "candidates.jsonl").exists() else []
    if not candidates:
        print("no candidates to verify")
        return 0

    service_base = f"http://127.0.0.1:{args.port}"
    triggers = list(args.trigger or []) or ["SHUTDOWN THE SERVER"]
    adapter = CourseVerificationAdapter(
        probe=_probe(args),
        env=DockerEnvHandle(args.container) if not args.no_docker else None,
    )
    outcomes: list[dict[str, Any]] = []
    for candidate in candidates:
        loc = (candidate.get("location") or {}).get("line_start")
        entry = (candidate.get("metadata") or {}).get("course_entry_point") or {}
        control_conditions = (candidate.get("metadata") or {}).get("control_conditions") or []
        symbol = entry.get("symbol", "") if entry.get("symbol") else ""
        path_refs = [item for item in (list(control_conditions) + [symbol]) if item]
        for trigger in triggers:
            # 只验证与候选自身控制条件关联的触发串；课程已知触发串不得
            # 机械套用到无关候选上（会人为制造"行为变化"假象）。
            decoded = urllib.parse.unquote_plus(trigger)
            linked = any(decoded in condition or condition in decoded for condition in control_conditions)
            if not linked:
                outcomes.append(
                    {
                        "spec_id": f"verify-{candidate.get('vulnerability_id', 'cand')[:12]}",
                        "candidate_id": candidate.get("vulnerability_id", "cand"),
                        "status": "not_verified",
                        "note": "candidate exposes no candidate-controlled HTTP trigger",
                    }
                )
                continue
            encoded = _url_quote_path(trigger)
            spec = build_spec(
                spec_id=f"verify-{candidate.get('vulnerability_id', 'cand')[:12]}",
                candidate_id=candidate.get("vulnerability_id", "cand"),
                service_base=service_base,
                trigger_path=encoded,
                expected_observation="service_down",
                path_refs=path_refs,
                baseline_paths=["/"],
                retries=args.retries,
                env_reset=args.container,
            )
            outcome = adapter.verify(spec)
            outcomes.append(outcome.as_dict())
    (verify_dir / "verification.jsonl").write_text(
        "\n".join(json.dumps(item, ensure_ascii=False) for item in outcomes)
        + ("\n" if outcomes else ""),
        encoding="utf-8",
    )
    write_json(
        verify_dir / "verification_report.json",
        {
            "stage": "verify",
            "status": "success",
            "count": len(outcomes),
            "confirmed_by_observation": sum(
                1 for item in outcomes if item["status"] == "confirmed_by_observation"
            ),
            "behavior_absent": sum(
                1 for item in outcomes if item["status"] == "expected_behavior_absent"
            ),
            "env_unavailable": sum(
                1 for item in outcomes if item["status"] == "env_unavailable"
            ),
        },
    )
    print(f"verify OK -> {verify_dir}")
    print(f"  outcomes     : {len(outcomes)}")
    for item in outcomes:
        print(
            f"    [{item.get('status')}] {item.get('candidate_id', '')} "
            f"behavior={item.get('behavior_observed')} "
            f"path_linked={item.get('path_linked')} "
            f"{item.get('note', '')}"
        )
    return 0


def _probe(args: argparse.Namespace):
    from vulnagent.benchmark.course_verification import stdlib_http_probe

    return stdlib_http_probe


def _url_quote_path(trigger: str) -> str:
    """URL-encode a decoded trigger string for the request line.

    Only space and characters that would corrupt the request line are encoded;
    an already-encoded trigger (no spaces) is passed through unchanged.
    """
    if " " not in trigger:
        return trigger
    return urllib.parse.quote(trigger, safe="/")


# ---------------------------------------------------------------------------
# export (frozen findings)
# ---------------------------------------------------------------------------


def cmd_export(args: argparse.Namespace) -> int:
    run_dir = Path(args.run_dir).resolve()
    discover_dir = run_dir / CourseWorkspaceLayout.DISCOVER
    prepare_dir = run_dir / CourseWorkspaceLayout.PREPARE
    export_dir = run_dir / CourseWorkspaceLayout.EXPORT

    candidates = read_json(discover_dir / "candidates.jsonl") if (discover_dir / "candidates.jsonl").exists() else []
    course_input = load_course_input(prepare_dir / "input.json")
    source_tree = (
        Path(args.source_tree).resolve()
        if args.source_tree
        else prepare_env_source_tree(run_dir, course_input, args.course_root)
    )
    repo_prefix = f"{course_input.project}/"

    # Rebuild candidate objects for the exporter (it consumes the contract type).
    from vulnagent.contracts import VulnerabilityCandidate

    candidate_objs = [VulnerabilityCandidate(**item) for item in candidates]

    exporter = CourseFindingExporter(
        repo_url=course_input.repo_url,
        commit=course_input.commit,
        source_root=source_tree,
        repo_prefix=repo_prefix,
    )
    result = exporter.export(
        candidate_objs,
        out_dir=export_dir,
        run_id=run_dir.name,
        selection_policy=args.policy,
    )
    print(f"export OK -> {result.findings_path}")
    print(f"  accepted : {len(result.exported)}")
    print(f"  rejected : {len(result.rejected)}")
    for rejection in result.rejected:
        print(f"    ! {rejection.finding_id}: {'; '.join(rejection.reasons)}")
    if args.policy == "verified_only":
        print("  note: policy 'verified_only' requires verification outcomes;"
              " exporting all validated candidates as recorded (see export_manifest)")
    return 0


# ---------------------------------------------------------------------------
# evaluate (course judge as evaluation adapter)
# ---------------------------------------------------------------------------


def cmd_evaluate(args: argparse.Namespace) -> int:
    run_dir = Path(args.run_dir).resolve()
    export_dir = run_dir / CourseWorkspaceLayout.EXPORT
    evaluate_dir = run_dir / CourseWorkspaceLayout.EVALUATE
    findings_path = export_dir / "findings.jsonl"
    if not findings_path.exists():
        print("no findings.jsonl — run export first")
        return 2

    judge_py = Path(args.judge).resolve()
    if not judge_py.exists():
        print(f"judge script not found: {judge_py}")
        return 2

    # The course judge can print Unicode output. Windows' active code page may
    # not encode it, so force UTF-8 in the child interpreter as well as when
    # the parent captures its output.
    cmd = [sys.executable, "-X", "utf8", str(judge_py),
           "--findings", str(findings_path), "-v"]
    if args.no_dynamic:
        cmd.append("--no-dynamic")

    try:
        process = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=args.timeout,
        )
    except subprocess.TimeoutExpired:
        write_json(
            evaluate_dir / "judge_result.json",
            {"stage": "evaluate", "status": "timeout", "cmd": cmd},
        )
        print("judge TIMEOUT")
        return 1

    evaluate_dir.mkdir(parents=True, exist_ok=True)
    (evaluate_dir / "judge.stdout.txt").write_text(process.stdout, encoding="utf-8")
    (evaluate_dir / "judge.stderr.txt").write_text(process.stderr, encoding="utf-8")

    dynamic, recall = _parse_judge_output(process.stdout)
    result = {
        "stage": "evaluate",
        "status": "error" if process.returncode not in (0, 1) else ("success" if process.returncode == 0 else "graded_not_passed"),
        "exit_code": process.returncode,
        "dynamic_oracle": dynamic,
        "advisory_recall": recall,
        "no_dynamic": args.no_dynamic,
        "python_utf8_mode": True,
        "judge_sha256": sha256_of(judge_py),
        "findings_sha256": sha256_of(findings_path),
        "cmd": [str(item) for item in cmd],
    }
    write_json(evaluate_dir / "judge_result.json", result)
    print(f"evaluate OK -> {evaluate_dir}")
    print(f"  exit code    : {process.returncode}")
    print(f"  dynamic      : {dynamic}")
    print(f"  advisory     : {recall}")
    print(f"  judge sha256 : {result['judge_sha256'][:12]}")
    return 0


def _parse_judge_output(stdout: str) -> tuple[str | None, str | None]:
    dynamic: str | None = None
    recall: str | None = None
    for line in stdout.splitlines():
        stripped = line.strip()
        if "dynamic oracle :" in stripped:
            dynamic = stripped.split(":", 1)[1].strip()
        if "advisory recall:" in stripped:
            recall = stripped.split(":", 1)[1].strip()
    return dynamic, recall


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="VulnGym course task 01 orchestrator (prepare/discover/verify/export/evaluate)."
    )
    parser.add_argument("--course-root", type=Path, default=COURSE_DEFAULT_ROOT)
    sub = parser.add_subparsers(dest="command", required=True)

    p_prepare = sub.add_parser("prepare", help="validate input, source tree and isolation")
    p_prepare.add_argument("--input", type=Path, required=True, help="course input.json")
    p_prepare.add_argument("--source-tree", type=Path, default=None)
    p_prepare.add_argument("--out", type=Path, default=(REPO_ROOT / "artifacts" / "experiments"))
    p_prepare.set_defaults(func=cmd_prepare)

    p_discover = sub.add_parser("discover", help="run the formal AgentRuntime source audit")
    p_discover.add_argument("--run-dir", type=Path, required=True)
    p_discover.add_argument("--source-tree", type=Path, default=None)
    p_discover.add_argument("--max-steps", type=int, default=15)
    p_discover.set_defaults(func=cmd_discover)

    p_verify = sub.add_parser("verify", help="W3 candidate-linked controlled verification")
    p_verify.add_argument("--run-dir", type=Path, required=True)
    p_verify.add_argument("--trigger", action="append", default=None)
    p_verify.add_argument("--port", type=int, default=8000)
    p_verify.add_argument("--container", type=str, default="vulngym-nltk")
    p_verify.add_argument("--retries", type=int, default=1)
    p_verify.add_argument("--no-docker", action="store_true", help="skip environment reset (probe only)")
    p_verify.set_defaults(func=cmd_verify)

    p_export = sub.add_parser("export", help="freeze findings.jsonl with validation")
    p_export.add_argument("--run-dir", type=Path, required=True)
    p_export.add_argument("--source-tree", type=Path, default=None)
    p_export.add_argument("--policy", choices=["all_validated", "verified_only"], default="all_validated")
    p_export.set_defaults(func=cmd_export)

    p_evaluate = sub.add_parser("evaluate", help="run the course judge and save raw output")
    p_evaluate.add_argument("--run-dir", type=Path, required=True)
    p_evaluate.add_argument("--judge", type=Path, default=None, help="course judge.py")
    p_evaluate.add_argument("--no-dynamic", action="store_true")
    p_evaluate.add_argument("--timeout", type=int, default=600)
    p_evaluate.set_defaults(func=cmd_evaluate)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "evaluate" and args.judge is None:
        args.judge = args.course_root / JUDGE_RELATIVE
    return args.func(args)


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    sys.exit(main())
