"""Compare fixed-budget generic fuzzing with static-risk-guided fuzzing."""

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
from typing import Any, Callable

from experiments.run_metrics import calculate_metrics, write_metrics
from experiments.run_source_ablation import load_manifest
from experiments.research.experiment_report import (
    SCHEMA_VERSION as EXPERIMENT_SCHEMA_VERSION,
    build_experiment_report,
    render_markdown,
)
from vulnagent.agents import FuzzAgent, SourceAuditAgent
from vulnagent.analyzers.source.audit import PythonSourceAuditor
from vulnagent.analyzers.source.parser import SourceProjectParser
from vulnagent.contracts import (
    AnalysisContext,
    EvidenceType,
    FuzzRequest,
    Target,
    TargetType,
    Task,
)
from vulnagent.fuzz.engine import ControlledFuzzEngine


LOGGER = logging.getLogger(__name__)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sha256_tree(path: Path) -> str:
    """Hash a directory by relative path and content; reject special entries."""
    if not path.is_dir() or path.is_symlink():
        raise ValueError(f"identity directory is unavailable: {path}")
    digest = hashlib.sha256()
    entries = sorted(path.rglob("*"), key=lambda p: p.relative_to(path).as_posix())
    files = []
    for entry in entries:
        if entry.is_symlink():
            raise ValueError(f"identity directory contains a symlink: {entry}")
        if entry.is_dir():
            continue
        if not entry.is_file():
            raise ValueError(f"identity directory contains a special entry: {entry}")
        files.append(entry)
    if not files:
        raise ValueError(f"identity directory has no files: {path}")
    for entry in files:
        relative = entry.relative_to(path).as_posix().encode("utf-8")
        digest.update(len(relative).to_bytes(4, "big"))
        digest.update(relative)
        digest.update(bytes.fromhex(_sha256_file(entry)))
    return digest.hexdigest()


def _implementation_sha256() -> str:
    source_root = Path(__file__).resolve().parents[1]
    package_root = source_root / "src/vulnagent"
    inputs = sorted(
        [Path(__file__).resolve(),
         source_root / "experiments/research/experiment_report.py",
         source_root / "experiments/run_metrics.py",
         *package_root.rglob("*.py")],
        key=lambda item: item.relative_to(source_root).as_posix(),
    )
    digest = hashlib.sha256()
    for path in inputs:
        if not path.is_file():
            raise ValueError(f"experiment implementation identity is unavailable: {path.name}")
        relative = path.relative_to(source_root).as_posix().encode("utf-8")
        digest.update(len(relative).to_bytes(4, "big"))
        digest.update(relative)
        digest.update(bytes.fromhex(_sha256_file(path)))
    return digest.hexdigest()


def _current_experiment_identity(
    *, manifest_path: Path, target_path: Path, seed_dir: Path,
) -> dict[str, Any]:
    return {
        "target_sha256": _sha256_file(target_path),
        "seed_corpus_sha256": _sha256_tree(seed_dir),
        "implementation_sha256": _implementation_sha256(),
        "manifest_sha256": _sha256_file(manifest_path),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "runner": "ControlledFuzzEngine on host",
    }


def build_experiment_protocol(
    *, manifest_path: Path, sample: dict[str, Any], target_path: Path,
    seed_dir: Path, trials: int, mutation_count: int,
    experiment_id: str | None = None,
) -> dict[str, Any]:
    """Create the immutable comparison plan before any target execution."""
    authorization = str(sample.get("authorization", ""))
    if "controlled execution explicitly allowed" not in authorization.casefold():
        raise ValueError("fuzz experiment requires explicit controlled-execution authorization")
    experiment_id = experiment_id or f"fuzz-guidance-{uuid.uuid4().hex[:12]}"
    base_identity = _current_experiment_identity(
        manifest_path=manifest_path, target_path=target_path, seed_dir=seed_dir,
    )
    arms = {
        "traditional_random_fuzz": "traditional_random_fuzz",
        "agent_guided_fuzz": "agent_guided_fuzz",
    }
    runs = []
    for trial in range(trials):
        pair_id = f"trial-{trial:03d}"
        for arm in arms:
            run_id = f"{experiment_id}-{pair_id}-{arm}"
            runs.append({
                "run_id": run_id,
                "arm": arm,
                "case_id": str(sample["sample_id"]),
                "pair_id": pair_id,
                "status": "planned",
                "identity": {**base_identity, "strategy": arm},
                "budget": {"seed": trial, "mutation_count": mutation_count},
                "metrics": {},
                "artifact_sha256": {},
            })
    return {
        "schema_version": EXPERIMENT_SCHEMA_VERSION,
        "experiment_id": experiment_id,
        "registered_at": datetime.now(timezone.utc).isoformat(),
        "fresh_case_required": False,
        "protocol": {
            "design": "paired",
            "arms": {"control": arms["traditional_random_fuzz"], "treatment": arms["agent_guided_fuzz"]},
            "primary_metric": {"name": "coverage", "unit": "coverage proxy", "direction": "maximize"},
            "planned_repeats_per_arm": trials,
            "controlled_fields": [
                "identity.target_sha256", "identity.seed_corpus_sha256",
                "identity.implementation_sha256", "identity.manifest_sha256",
                "identity.python_version", "identity.platform",
                "budget.seed", "budget.mutation_count",
                "budget.actual_mutation_count",
            ],
            "variant_fields": ["identity.strategy"],
        },
        "protocol_notes": [
            "The paired budget is equal mutation_count with the same trial seed; total wall-clock is recorded as an outcome and is not held constant.",
            "This is a self-authored local teaching fixture, not a real-world vulnerability discovery benchmark.",
        ],
        "case_ledger": [{
            "case_id": str(sample["sample_id"]),
            "prior_status": "unknown",
            "authorization_status": "authorized",
            "selected": True,
            "post_status": "selected",
            "authorization_evidence": authorization,
        }],
        "runs": runs,
    }


def _write_json_atomic(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    temp.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temp.replace(path)


def _resolve_target(repo_root: Path, relative_path: str) -> Path:
    target = (repo_root / relative_path).resolve()
    if not target.is_relative_to(repo_root):
        raise ValueError(f"benchmark target escapes repository root: {relative_path}")
    if not target.is_file():
        raise FileNotFoundError(f"fuzz benchmark target is not a file: {target}")
    return target


async def _discover(task: Task) -> AnalysisContext:
    result = await SourceAuditAgent(
        SourceProjectParser(),
        PythonSourceAuditor(),
    ).run(task, AnalysisContext(task=task))
    if not result.findings:
        raise RuntimeError("guided fuzz benchmark requires a real static candidate")
    return AnalysisContext(
        task=task,
        messages=result.messages,
        findings=result.findings,
        evidence=result.evidence,
    )


def _row(
    *,
    method: str,
    trial: int,
    elapsed: float,
    crashes: int,
    coverage: float | None,
    metadata: dict[str, Any],
    evidence_complete: bool,
    agent_steps: int,
) -> dict[str, Any]:
    return {
        "sample_id": f"py-fuzz-guidance-001-{method}-trial-{trial:03d}",
        "trial": trial,
        "method": method,
        "status": "completed",
        "expected": "vulnerable",
        "observed": "vulnerable" if crashes else "clean",
        "duration_seconds": elapsed,
        "agent_steps": agent_steps,
        "token_cost": None,
        "coverage": coverage,
        "crashes": crashes,
        "unique_crashes": len(metadata.get("crash_fingerprints", [])),
        "crash_fingerprints": metadata.get("crash_fingerprints", []),
        "confirmed_findings": 0,
        "uncertain_findings": 0,
        "evidence_complete": evidence_complete,
        "attempts": metadata.get("attempts", 0),
        "guided_mutations": metadata.get("guided_mutations", 0),
        "generic_mutations": metadata.get("generic_mutations", 0),
        "mutation_strategy": metadata.get("mutation_strategy"),
        "guidance_risk_types": metadata.get("guidance_risk_types", []),
        "sandbox_profiles": metadata.get("sandbox_profiles", []),
    }


def _collect_sandbox_profiles(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return one stable, non-secret capability record per sandbox backend."""

    profiles: dict[str, dict[str, Any]] = {}
    for row in rows:
        for raw_profile in row.get("sandbox_profiles", []):
            if not isinstance(raw_profile, dict):
                continue
            backend_name = raw_profile.get("backend_name")
            if isinstance(backend_name, str) and backend_name:
                profiles[backend_name] = dict(raw_profile)
    return [profiles[name] for name in sorted(profiles)]


async def run_suite(
    manifest_path: Path,
    *,
    repo_root: Path | None = None,
    trials: int = 10,
    mutation_count: int = 8,
    on_arm_started: Callable[[int, str], None] | None = None,
    on_arm_result: Callable[[dict[str, Any]], None] | None = None,
) -> list[dict[str, Any]]:
    """Run both methods with identical targets, seeds and execution budgets."""
    if trials <= 0 or mutation_count <= 0:
        raise ValueError("trials and mutation_count must be positive")
    manifest = load_manifest(manifest_path)
    if len(manifest["samples"]) != 1:
        raise ValueError("fuzz guidance MVP manifest must contain exactly one sample")
    sample = manifest["samples"][0]
    root = (repo_root or Path(__file__).resolve().parents[1]).resolve()
    target_path = _resolve_target(root, str(sample["path"]))
    seed_dir = target_path.parent / "seeds"
    if not seed_dir.is_dir():
        raise FileNotFoundError(f"seed directory does not exist: {seed_dir}")

    task = Task(
        task_id="fuzz-ablation-discovery",
        target=Target(
            target_id=str(sample["sample_id"]),
            path=str(target_path),
            target_type=TargetType.SOURCE,
            language="python",
            metadata={
                "fuzz_authorized": True,
                "dynamic_validation": True,
                "seed_dir": str(seed_dir),
            },
        ),
    )
    discovery_context = await _discover(task)
    rows: list[dict[str, Any]] = []
    for trial in range(trials):
        generic_engine = ControlledFuzzEngine(
            mutation_count=mutation_count,
            seed=trial,
        )
        if on_arm_started is not None:
            on_arm_started(trial, "traditional_random_fuzz")
        started = perf_counter()
        generic = await generic_engine.run(
            FuzzRequest(
                task_id=f"fuzz-generic-{trial}",
                target_id=task.target.target_id,
                target_path=str(target_path),
                authorized=True,
                metadata={"seed_dir": str(seed_dir)},
            )
        )
        elapsed = perf_counter() - started
        rows.append(
            _row(
                method="traditional_random_fuzz",
                trial=trial,
                elapsed=elapsed,
                crashes=generic.crashes,
                coverage=generic.coverage,
                metadata=generic.metadata,
                evidence_complete=bool(generic.evidence),
                agent_steps=1,
            )
        )
        if on_arm_result is not None:
            on_arm_result(rows[-1])

        guided_engine = ControlledFuzzEngine(
            mutation_count=mutation_count,
            seed=trial,
        )
        if on_arm_started is not None:
            on_arm_started(trial, "agent_guided_fuzz")
        started = perf_counter()
        guided_result = await FuzzAgent(guided_engine).run(
            task,
            discovery_context,
        )
        elapsed = perf_counter() - started
        payload = guided_result.messages[-1].payload
        crash_evidence = [
            item
            for item in guided_result.evidence
            if item.evidence_type is EvidenceType.CRASH_LOG
        ]
        evidence_ids = {item.evidence_id for item in guided_result.evidence}
        evidence_complete = bool(guided_result.evidence) and all(
            set(finding.evidence_ids).issubset(evidence_ids)
            for finding in guided_result.findings
        )
        rows.append(
            _row(
                method="agent_guided_fuzz",
                trial=trial,
                elapsed=elapsed,
                crashes=int(payload.get("crashes", len(crash_evidence))),
                coverage=payload.get("coverage"),
                metadata=dict(payload.get("metadata", {})),
                evidence_complete=evidence_complete,
                agent_steps=2,
            )
        )
        if on_arm_result is not None:
            on_arm_result(rows[-1])
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--trials", type=int, default=10)
    parser.add_argument("--mutation-count", type=int, default=8)
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    manifest_path = args.manifest.resolve()
    if args.trials <= 0 or args.mutation_count <= 0:
        parser.error("--trials and --mutation-count must be positive")
    input_manifest = load_manifest(manifest_path)
    if len(input_manifest["samples"]) != 1:
        parser.error("fuzz guidance MVP manifest must contain exactly one sample")
    sample = input_manifest["samples"][0]
    repo_root = Path(__file__).resolve().parents[1]
    target_path = _resolve_target(repo_root, str(sample["path"]))
    seed_dir = target_path.parent / "seeds"
    if not seed_dir.is_dir():
        parser.error("benchmark seed directory is missing")
    try:
        protocol = build_experiment_protocol(
            manifest_path=manifest_path,
            sample=sample,
            target_path=target_path,
            seed_dir=seed_dir,
            trials=args.trials,
            mutation_count=args.mutation_count,
        )
    except (OSError, ValueError) as exc:
        parser.error(f"cannot establish experiment identity: {exc}")

    experiment_dir = args.output_dir.resolve() / protocol["experiment_id"]
    experiment_dir.mkdir(parents=True, exist_ok=False)
    protocol_path = experiment_dir / "experiment_protocol.json"
    run_dir = experiment_dir / "runs"
    _write_json_atomic(protocol_path, protocol)
    run_records = {
        (int(run["pair_id"].removeprefix("trial-")), run["arm"]): run
        for run in protocol["runs"]
    }
    completed_rows: list[dict[str, Any]] = []

    def save_protocol() -> None:
        _write_json_atomic(protocol_path, protocol)

    def arm_started(trial: int, arm: str) -> None:
        record = run_records[(trial, arm)]
        current = _current_experiment_identity(
            manifest_path=manifest_path, target_path=target_path, seed_dir=seed_dir,
        )
        for key, expected in record["identity"].items():
            if key != "strategy" and current.get(key) != expected:
                raise ValueError("experiment input identity changed before arm start")
        record["status"] = "running"
        record["started_at"] = datetime.now(timezone.utc).isoformat()
        protocol["case_ledger"][0]["post_status"] = "consumed"
        save_protocol()

    def arm_result(row: dict[str, Any]) -> None:
        trial, arm = int(row["trial"]), str(row["method"])
        record = run_records[(trial, arm)]
        post_identity = _current_experiment_identity(
            manifest_path=manifest_path, target_path=target_path, seed_dir=seed_dir,
        )
        record["status"] = str(row.get("status", "completed"))
        record["completed_at"] = datetime.now(timezone.utc).isoformat()
        record["budget"]["actual_mutation_count"] = row.get("attempts")
        record["budget"]["elapsed_seconds"] = row.get("duration_seconds")
        record["post_identity"] = post_identity
        record["metrics"] = {
            "coverage": row.get("coverage"),
            "crash_count": row.get("crashes"),
            "unique_crash_count": row.get("unique_crashes"),
        }
        row_path = run_dir / f"{record['run_id']}.json"
        _write_json_atomic(row_path, row)
        record["artifact_sha256"] = {row_path.name: _sha256_file(row_path)}
        completed_rows.append(row)
        save_protocol()

    suite_error: Exception | None = None
    try:
        asyncio.run(run_suite(
            manifest_path,
            trials=args.trials,
            mutation_count=args.mutation_count,
            on_arm_started=arm_started,
            on_arm_result=arm_result,
        ))
    except Exception as exc:  # noqa: BLE001
        suite_error = exc
        for record in protocol["runs"]:
            if record["status"] == "running":
                record["status"] = "failed"
                record["failure_class"] = type(exc).__name__
            elif record["status"] == "planned":
                record["status"] = "skipped"
                record["failure_class"] = "not_started_after_prior_failure"
        protocol["termination"] = {"status": "failed", "failure_class": type(exc).__name__}
        save_protocol()
    else:
        protocol["termination"] = {"status": "completed"}
        save_protocol()

    _write_json_atomic(experiment_dir / "labelled_results.json", completed_rows)
    write_metrics(calculate_metrics(completed_rows), experiment_dir)
    report = build_experiment_report(protocol)
    _write_json_atomic(experiment_dir / "experiment_report.json", report)
    markdown_path = experiment_dir / "experiment_report.md"
    markdown_temp = markdown_path.with_name(f".{markdown_path.name}.{uuid.uuid4().hex}.tmp")
    markdown_temp.write_text(render_markdown(report), encoding="utf-8")
    markdown_temp.replace(markdown_path)
    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "manifest_path": str(manifest_path),
        "manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
        "python": platform.python_version(),
        "trials": args.trials,
        "mutation_count_per_trial": args.mutation_count,
        "methods": ["traditional_random_fuzz", "agent_guided_fuzz"],
        "authorization": "self-authored local target only",
        "network_policy": "declared_disabled_not_os_enforced",
        "payload_policy": "inert_markers_and_parser_boundaries",
        "sandbox_profiles": _collect_sandbox_profiles(completed_rows),
        "experiment_protocol": "experiment_protocol.json",
        "experiment_protocol_sha256": _sha256_file(protocol_path),
        "experiment_report": "experiment_report.json",
    }
    _write_json_atomic(experiment_dir / "run_manifest.json", manifest)
    LOGGER.info("Experiment artifacts written to %s", experiment_dir)
    if suite_error is not None:
        raise SystemExit(
            f"Experiment stopped after {type(suite_error).__name__}; partial results were preserved."
        )


if __name__ == "__main__":
    main()
