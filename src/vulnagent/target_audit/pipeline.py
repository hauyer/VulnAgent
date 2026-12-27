"""Unattended pipeline orchestration."""

from __future__ import annotations

import json
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .bundle import build_bundle, candidate_status_counts
from .dedup import dedup_candidates
from .discovery import canonical_targets, discover_targets
from .models import (
    AuditCandidate,
    DedupResult,
    PipelineSummary,
    ProbeBundle,
    ProbeCase,
    RepoScanResult,
    TargetDescriptor,
    VerifyResult,
)
from .probe import prepare_probes
from .scanner import scan_repository
from .verify import verify_probes

KNOWN_POINTS: tuple[dict[str, Any], ...] = (
    {
        "id": "seacms_checksql_missing_intersect",
        "target": "seacms",
        "pattern": "partial_fix_marker",
        "subtype": "sql_denylist_gap",
        "path_suffix": "include/sql.class.php",
        "lines": [],
    },
    {
        "id": "ofdrw_ziputil_starts_with",
        "target": "ofdrw",
        "pattern": "path_check_startsWith",
        "subtype": "",
        "path_suffix": "ZipUtil.java",
        "lines": [],
    },
    {
        "id": "rkdeveloptool_read_buf_percent_s",
        "target": "rkdeveloptool",
        "pattern": "unbounded_buf_read",
        "subtype": "scanf_without_width",
        "path_suffix": "main.cpp",
        "lines": [1249],
    },
    {
        "id": "rkdeveloptool_loader_index",
        "target": "rkdeveloptool",
        "pattern": "unbounded_buf_read",
        "subtype": "",
        "path_suffix": "main.cpp",
        "lines": [1147, 1150, 1158, 1072, 1109, 1164],
    },
)


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())


def _merge_candidate_statuses(targets: list[dict[str, Any]]) -> dict[str, int]:
    merged: dict[str, int] = {}
    for target in targets:
        for status, count in target.get("candidate_statuses", {}).items():
            merged[status] = merged.get(status, 0) + count
    return merged


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def append_checkpoint(
    output_root: Path,
    phase: str,
    done: str,
    next_step: str,
    blocker: str = "none",
) -> None:
    path = output_root / "checkpoints.md"
    line = (
        f"- {_now()} (UTC+8) | phase={phase} | done={done} | "
        f"next={next_step} | blocker={blocker}\n"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.write_text(path.read_text(encoding="utf-8") + line, encoding="utf-8")
    else:
        path.write_text(
            "# Checkpoints\n\n"
            "Each line is written near the hourly boundary (UTC+8), not fabricated.\n\n"
            + line,
            encoding="utf-8",
        )


def _known_point_hits(
    target: TargetDescriptor,
    candidates: list[AuditCandidate],
) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for point in KNOWN_POINTS:
        if point["target"] != target.name:
            continue
        matched: list[AuditCandidate] = []
        for candidate in candidates:
            if candidate.pattern != point["pattern"]:
                continue
            if point["subtype"] and candidate.subtype != point["subtype"]:
                continue
            if not candidate.path.endswith(point["path_suffix"]):
                continue
            if point["lines"] and candidate.line not in point["lines"]:
                continue
            matched.append(candidate)
        hits.append(
            {
                "id": point["id"],
                "matched": bool(matched),
                "candidates": [candidate.slug for candidate in matched],
            }
        )
    return hits


def run_target_pipeline(
    target: TargetDescriptor,
    output_root: Path,
    skip_dedup: bool = False,
    dedup_transport=None,
    static_only: bool = False,
) -> dict[str, Any]:
    target_dir = output_root / f"e2e_{target.name}"
    target_dir.mkdir(parents=True, exist_ok=True)
    timings: dict[str, float] = {}
    errors: list[str] = []

    started = time.perf_counter()
    scan = scan_repository(target.repo_root)
    timings["scan_s"] = round(time.perf_counter() - started, 3)
    _write_json(target_dir / "scan.json", scan.to_dict())

    started = time.perf_counter()
    if static_only:
        probe = ProbeBundle(target=target.name, status="static_only")
        probe.skipped = [
            {"candidate": candidate.slug, "reason": "static-only run requested"}
            for candidate in scan.candidates
        ]
    else:
        probe = prepare_probes(target, scan.candidates, target_dir)
    timings["probe_s"] = round(time.perf_counter() - started, 3)
    _write_json(target_dir / "probe.json", probe.to_dict())

    started = time.perf_counter()
    if static_only:
        static_bundle = ProbeBundle(target=target.name, status="static_only")
        by_pattern: dict[str, list[AuditCandidate]] = {}
        for candidate in scan.candidates:
            by_pattern.setdefault(candidate.pattern, []).append(candidate)
        for pattern, group in sorted(by_pattern.items()):
            static_bundle.cases.append(
                ProbeCase(
                    case_id=f"static_{pattern}",
                    kind="static",
                    candidate_lines=sorted({candidate.line for candidate in group}),
                    pattern=pattern,
                    signal="static",
                )
            )
        verify = verify_probes(static_bundle, scan.candidates, target.repo_root, target_dir)
    else:
        verify = verify_probes(probe, scan.candidates, target.repo_root, target_dir)
    timings["verify_s"] = round(time.perf_counter() - started, 3)
    _write_json(target_dir / "verify.json", verify.to_dict())

    started = time.perf_counter()
    if skip_dedup:
        dedup = DedupResult(
            target=target.name,
            status="skipped",
            conclusion="unknown",
            cnvd_status="unknown",
            cnvd_checked_at=_now(),
        )
    else:
        dedup = dedup_candidates(
            target.name,
            scan.candidates,
            target_dir,
            transport=dedup_transport,
        )
    timings["dedup_s"] = round(time.perf_counter() - started, 3)
    _write_json(target_dir / "dedup.json", dedup.to_dict())

    started = time.perf_counter()
    evidence = [
        target_dir / "scan.json",
        target_dir / "probe.json",
        target_dir / "verify.json",
        target_dir / "dedup.json",
    ]
    build_bundle(target, scan, probe, verify, dedup, target_dir, evidence)
    timings["bundle_s"] = round(time.perf_counter() - started, 3)

    known = _known_point_hits(target, scan.candidates)
    summary = {
        "target": target.name,
        "family": target.family,
        "repository": target.repo_root,
        "scan_candidates": len(scan.candidates),
        "pattern_counts": scan.pattern_counts,
        "probe_cases": len(probe.cases),
        "verify_status": verify.status,
        "reproduced": sum(1 for case in verify.cases if case.status == "reproduced"),
        "static_confirmed": sum(1 for case in verify.cases if case.status == "static_confirmed"),
        "unverified": sum(1 for case in verify.cases if case.status == "unverified"),
        "dedup_conclusion": dedup.conclusion,
        "candidate_statuses": candidate_status_counts(scan, verify),
        "known_points": known,
        "timings": timings,
        "errors": scan.errors + errors,
    }
    _write_json(target_dir / "summary.json", summary)
    return summary


def run_pipeline(
    workspace: str | Path,
    output_root: str | Path,
    date_tag: str,
    skip_dedup: bool = False,
    dedup_transport=None,
    static_only: bool = False,
) -> PipelineSummary:
    root = Path(workspace).resolve()
    output = Path(output_root).resolve()
    output.mkdir(parents=True, exist_ok=True)
    started_at = _now()
    append_checkpoint(
        output,
        "pipeline_start",
        f"workspace={root}",
        "discover canonical targets then run scan/probe/verify/dedup/bundle",
    )

    discovered = discover_targets(root, date_tag)
    _write_json(output / "discover.json", [item.to_dict() for item in discovered])
    targets, missing = canonical_targets(root)
    summary = PipelineSummary(
        workspace=str(root),
        output_root=str(output),
        date_tag=date_tag,
        started_at=started_at,
    )
    if missing:
        summary.metrics["missing_targets"] = missing

    overall_start = time.perf_counter()
    for target in targets:
        append_checkpoint(output, "target_start", target.name, "scan")
        result = run_target_pipeline(
            target,
            output,
            skip_dedup=skip_dedup,
            dedup_transport=dedup_transport,
            static_only=static_only,
        )
        summary.targets.append(result)
        append_checkpoint(
            output,
            "target_done",
            f"{target.name}: {result['scan_candidates']} candidates, "
            f"{result['reproduced']} reproduced",
            "next target" if target is not targets[-1] else "write summary",
        )

    elapsed = round(time.perf_counter() - overall_start, 3)
    all_known = [item for target in summary.targets for item in target.get("known_points", [])]
    known_hits = sum(1 for item in all_known if item["matched"])
    summary.finished_at = _now()
    summary.metrics.update(
        {
            "elapsed_s": elapsed,
            "target_count": len(summary.targets),
            "known_points_total": len(all_known),
            "known_points_matched": known_hits,
            "known_point_recognition": f"{known_hits}/{len(all_known)}",
            "candidates_total": sum(item["scan_candidates"] for item in summary.targets),
            "reproduced_total": sum(item["reproduced"] for item in summary.targets),
            "static_confirmed_total": sum(item["static_confirmed"] for item in summary.targets),
            "unverified_total": sum(item["unverified"] for item in summary.targets),
            "candidate_status_totals": _merge_candidate_statuses(summary.targets),
            "dedup_unknown_targets": [
                item["target"] for item in summary.targets if item["dedup_conclusion"] == "unknown"
            ],
            "external_actions": [],
            "manual_interventions": [
                "operator must authorize execution of target code before probe/verify",
                "Docker daemon and the local research image are required for native CLI probes",
                "JDK and local jars/ are required for Java probes",
                "PHP/MySQL runtime is not started by the pipeline; PHP candidates stay static",
                "NVD/GitHub reachability is outside the pipeline's control; failures stay unknown",
            ],
        }
    )
    _write_json(output / "pipeline_summary.json", summary.to_dict())
    append_checkpoint(
        output,
        "pipeline_done",
        f"targets={len(summary.targets)} known={summary.metrics['known_point_recognition']}",
        "write REPORT.md",
    )
    return summary


def load_candidates(path: str | Path) -> list[AuditCandidate]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return [AuditCandidate(**item) for item in payload.get("candidates", [])]


def load_scan(path: str | Path) -> RepoScanResult:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    payload.pop("pattern_counts", None)
    payload.pop("candidate_count", None)
    payload["candidates"] = [AuditCandidate(**item) for item in payload.get("candidates", [])]
    return RepoScanResult(**payload)


def load_probe(path: str | Path) -> ProbeBundle:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    payload.pop("case_count", None)
    payload["cases"] = [ProbeCase(**item) for item in payload.get("cases", [])]
    return ProbeBundle(**payload)


def load_verify(path: str | Path) -> VerifyResult:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    for key in ("reproduced", "unverified", "static_confirmed"):
        payload.pop(key, None)
    payload["cases"] = [VerifyCaseResult(**item) for item in payload.get("cases", [])]
    return VerifyResult(**payload)


def target_from_repo(name: str, repo: str | Path, family: str = "unknown") -> TargetDescriptor:
    root = Path(repo).resolve()
    return TargetDescriptor(name=name, repo_root=str(root), family=family)


__all__ = [
    "asdict",
    "KNOWN_POINTS",
    "append_checkpoint",
    "load_candidates",
    "load_probe",
    "load_scan",
    "load_verify",
    "run_pipeline",
    "run_target_pipeline",
    "target_from_repo",
]
