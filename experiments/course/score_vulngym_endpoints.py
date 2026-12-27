"""Post-run endpoint diagnostics for completed VulnGym runs.

This tool reads evaluator labels only after localization has finished. It
validates run-scoped artifact identities, recomputes the official evaluator
report, then adds endpoint-level diagnostics without changing that report.
Both VulnGym batch runs and formal CourseTask exports are supported.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))


class ScoreArtifactError(ValueError):
    """A run artifact is incomplete, inconsistent, or not eligible to score."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ScoreArtifactError(f"invalid JSON artifact: {path.name}") from exc
    if not isinstance(data, dict):
        raise ScoreArtifactError(f"JSON artifact must be an object: {path.name}")
    return data


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        with path.open(encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                value = json.loads(line)
                if not isinstance(value, dict):
                    raise ScoreArtifactError(
                        f"JSONL row must be an object: {path.name}:{line_number}"
                    )
                rows.append(value)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ScoreArtifactError(f"invalid JSONL artifact: {path.name}") from exc
    return rows


def _artifact_path(root: Path, relative: Any) -> Path:
    if not isinstance(relative, str) or not relative:
        raise ScoreArtifactError("artifact path is missing")
    posix = PurePosixPath(relative)
    if posix.is_absolute() or ".." in posix.parts or "" in posix.parts:
        raise ScoreArtifactError("artifact path escapes the run directory")
    candidate = root
    for part in posix.parts:
        candidate = candidate / part
        if candidate.is_symlink():
            raise ScoreArtifactError("artifact path contains a symlink")
    resolved = candidate.resolve(strict=True)
    if not resolved.is_relative_to(root.resolve()):
        raise ScoreArtifactError("artifact path escapes the run directory")
    if not resolved.is_file():
        raise ScoreArtifactError("artifact path is not a file")
    return resolved


def _require_digest(path: Path, expected: Any, name: str) -> str:
    actual = _sha256(path)
    if not isinstance(expected, str) or actual != expected:
        raise ScoreArtifactError(f"{name} hash mismatch")
    return actual


def _course_artifact_path(root: Path, raw_path: Any) -> Path:
    """Resolve an absolute CourseTask ArtifactRef without following symlinks."""
    if not isinstance(raw_path, str) or not raw_path:
        raise ScoreArtifactError("course artifact path is missing")
    candidate = Path(raw_path)
    if not candidate.is_absolute() or ".." in candidate.parts:
        raise ScoreArtifactError("course artifact path is not a safe absolute path")
    root = root.resolve(strict=True)
    try:
        relative = candidate.relative_to(root)
    except ValueError as exc:
        raise ScoreArtifactError("course artifact escapes the run directory") from exc
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ScoreArtifactError("course artifact path contains a symlink")
    resolved = candidate.resolve(strict=True)
    if not resolved.is_relative_to(root) or not resolved.is_file():
        raise ScoreArtifactError("course artifact is not a file inside the run directory")
    return resolved


def _verify_size(path: Path, expected: Any, name: str) -> None:
    if isinstance(expected, bool) or not isinstance(expected, int) or expected < 0:
        raise ScoreArtifactError(f"{name} size is invalid")
    if path.stat().st_size != expected:
        raise ScoreArtifactError(f"{name} size mismatch")


def _course_export_manifest(
    task_id: str, run_id: str, export_dir: Path | None,
) -> tuple[Path, dict[str, Any]]:
    """Find the unique exported Task bundle matching one formal CourseTask run."""
    if export_dir is not None:
        supplied = Path(export_dir)
        if supplied.is_symlink():
            raise ScoreArtifactError("CourseTask export directory cannot be a symlink")
        candidates = [supplied.resolve(strict=True)]
    else:
        exam_root = ROOT / "artifacts" / "course_exam"
        if not exam_root.is_dir():
            raise ScoreArtifactError("CourseTask export directory is unavailable")
        manifests = list(exam_root.glob("*/export_manifest.json"))
        if len(manifests) > 512:
            raise ScoreArtifactError("CourseTask export inventory exceeds its bound")
        candidates = [path.parent for path in manifests]

    matches: list[tuple[Path, dict[str, Any]]] = []
    for directory in candidates:
        if directory.is_symlink():
            if export_dir is not None:
                raise ScoreArtifactError("CourseTask export directory cannot be a symlink")
            continue
        manifest_path = directory / "export_manifest.json"
        if manifest_path.is_symlink():
            if export_dir is not None:
                raise ScoreArtifactError("CourseTask export manifest cannot be a symlink")
            continue
        if not manifest_path.is_file():
            if export_dir is not None:
                raise ScoreArtifactError("CourseTask export manifest is missing")
            continue
        try:
            export_manifest = _read_json(manifest_path)
        except ScoreArtifactError:
            if export_dir is not None:
                raise
            continue
        identity = export_manifest.get("identity")
        if (isinstance(identity, dict) and identity.get("task_id") == task_id
                and identity.get("run_id") == run_id):
            matches.append((directory, export_manifest))
    if len(matches) != 1:
        raise ScoreArtifactError(
            "CourseTask export identity is missing or ambiguous; pass --course-export-dir"
        )
    return matches[0]


def _course_export_files(
    export_dir: Path, export_manifest: dict[str, Any],
) -> dict[str, Path]:
    files = export_manifest.get("files")
    if not isinstance(files, dict) or not files or len(files) > 32:
        raise ScoreArtifactError("CourseTask export file inventory is invalid")
    resolved_files: dict[str, Path] = {}
    for name, item in files.items():
        if not isinstance(name, str) or not isinstance(item, dict):
            raise ScoreArtifactError("CourseTask export file entry is invalid")
        path = _artifact_path(export_dir, item.get("path"))
        _require_digest(path, item.get("sha256"), f"export {name}")
        _verify_size(path, item.get("size_bytes"), f"export {name}")
        resolved_files[name] = path
    if not {"task.json", "evidence.json"}.issubset(resolved_files):
        raise ScoreArtifactError("CourseTask export lacks task/evidence inventory")
    return resolved_files


def _course_artifact_refs(run_dir: Path, result: dict[str, Any]) -> dict[str, Path]:
    refs = result.get("artifacts")
    if not isinstance(refs, list) or not refs or len(refs) > 256:
        raise ScoreArtifactError("CourseTask ArtifactRef inventory is invalid")
    by_kind: dict[str, Path] = {}
    artifact_ids: set[str] = set()
    for ref in refs:
        if not isinstance(ref, dict):
            raise ScoreArtifactError("CourseTask ArtifactRef entry is invalid")
        artifact_id = ref.get("artifact_id")
        if (not isinstance(artifact_id, str) or not artifact_id.startswith("course:")
                or artifact_id in artifact_ids):
            raise ScoreArtifactError("CourseTask ArtifactRef ID is invalid or duplicated")
        artifact_ids.add(artifact_id)
        parts = artifact_id.split(":", 2)
        if len(parts) != 3 or not parts[1]:
            raise ScoreArtifactError("CourseTask ArtifactRef kind is invalid")
        kind = parts[1]
        if kind in by_kind:
            raise ScoreArtifactError("CourseTask ArtifactRef kind is duplicated")
        path = _course_artifact_path(run_dir, ref.get("path"))
        _require_digest(path, ref.get("sha256"), f"CourseTask {kind}")
        _verify_size(path, ref.get("size_bytes"), f"CourseTask {kind}")
        by_kind[kind] = path
    required = {
        "course_run_manifest", "localization_candidates",
        "pre_relation_candidates", "official_vulngym_evaluation",
    }
    if not required.issubset(by_kind):
        raise ScoreArtifactError("CourseTask lacks required scoring ArtifactRefs")
    return by_kind


def _canonical_json_sha256(value: Any) -> str:
    """Hash a JSON value independently of whitespace and object key order."""
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _load_evaluator(path: Path):
    spec = importlib.util.spec_from_file_location(
        "vulngym_official_evaluator_for_postrun_metrics", path,
    )
    if spec is None or spec.loader is None:
        raise ScoreArtifactError("official evaluator cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise ScoreArtifactError(
            f"official evaluator failed to load ({type(exc).__name__})"
        ) from exc
    if not callable(getattr(module, "evaluate", None)):
        raise ScoreArtifactError("official evaluator has no evaluate function")
    return module


def _endpoint_match(evaluator: Any, finding: dict[str, Any], entry: dict[str, Any],
                    role: str, tolerance: int) -> bool:
    return evaluator._endpoint_match(
        finding.get(role, {}), entry.get(role, {}), tolerance,
    )


def _same_target(evaluator: Any, finding: dict[str, Any],
                 entry: dict[str, Any]) -> bool:
    return (
        evaluator.normalize_repo(finding.get("repo_url", ""))
        == evaluator.normalize_repo(entry.get("repo_url", ""))
        and evaluator.normalize_commit(finding.get("commit", ""))
        == evaluator.normalize_commit(entry.get("commit", ""))
    )


def _endpoint_metrics(evaluator: Any, entries: list[dict[str, Any]],
                      findings: list[dict[str, Any]], tolerance: int,
                      official_subset: dict[str, Any]) -> dict[str, Any]:
    usable = [
        entry for entry in entries
        if entry.get("entry_point", {}).get("line") != 0
        and entry.get("critical_operation", {}).get("line") != 0
    ]
    entry_hits = sink_hits = independent_joint_hits = 0
    for entry in usable:
        target_findings = [
            finding for finding in findings
            if _same_target(evaluator, finding, entry)
        ]
        entry_hit = any(
            _endpoint_match(evaluator, finding, entry, "entry_point", tolerance)
            for finding in target_findings
        )
        sink_hit = any(
            _endpoint_match(
                evaluator, finding, entry, "critical_operation", tolerance,
            )
            for finding in target_findings
        )
        entry_hits += int(entry_hit)
        sink_hits += int(sink_hit)
        independent_joint_hits += int(entry_hit and sink_hit)

    evaluated_findings = official_subset.get("findings", [])
    if len(evaluated_findings) != len(findings):
        raise ScoreArtifactError("official endpoint report/findings count mismatch")
    pair_tp = sum(bool(row.get("matched_entry_ids")) for row in evaluated_findings)
    pair_recall = official_subset.get("recall", {}).get("entry_level", {})
    return {
        "entry_point_recall": {
            "numerator": entry_hits,
            "denominator": len(usable),
            "value": entry_hits / len(usable) if usable else None,
        },
        "critical_operation_recall": {
            "numerator": sink_hits,
            "denominator": len(usable),
            "value": sink_hits / len(usable) if usable else None,
        },
        "independent_two_endpoint_hit_recall": {
            "numerator": independent_joint_hits,
            "denominator": len(usable),
            "value": independent_joint_hits / len(usable) if usable else None,
            "definition": "both endpoint roles match somewhere, possibly in different findings",
        },
        "same_finding_pair_recall": pair_recall,
        "pair_precision": {
            "numerator": pair_tp,
            "denominator": len(findings),
            "value": pair_tp / len(findings) if findings else None,
            "definition": "reported findings matched to at least one selected ground-truth entry",
        },
    }


def _trace_metrics(run_dir: Path, manifest: dict[str, Any],
                   selected_ids: list[str]) -> dict[str, Any]:
    artifacts = manifest.get("decision_trace_artifacts")
    if not isinstance(artifacts, list):
        raise ScoreArtifactError("decision trace artifact inventory is missing")
    by_entry: dict[str, dict[str, Any]] = {}
    for item in artifacts:
        if not isinstance(item, dict):
            raise ScoreArtifactError("invalid decision trace artifact entry")
        entry_id = item.get("entry_id")
        if not isinstance(entry_id, str) or entry_id in by_entry:
            raise ScoreArtifactError("duplicate or invalid decision trace entry ID")
        path = _artifact_path(run_dir, item.get("path"))
        _require_digest(path, item.get("sha256"), "decision trace")
        try:
            events = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ScoreArtifactError("decision trace is unreadable") from exc
        if not isinstance(events, list):
            raise ScoreArtifactError("decision trace root must be a list")
        by_entry[entry_id] = {"events": events}
    if set(by_entry) != set(selected_ids):
        raise ScoreArtifactError("decision trace inventory differs from selected cases")

    requested = received = response_status_unknown = request_status_unknown = 0
    final_content_requested = final_content_received = 0
    final_content_status_unknown = 0
    range_entries = range_seen = range_scorable = 0
    synthesis_entries = synthesis_truncated = synthesis_saturated = 0
    augmentation_capped = final_output_saturated = 0
    truncation_known = saturation_known = augmentation_known = final_output_known = 0
    truncation_unknown = saturation_unknown = augmentation_unknown = 0
    final_output_unknown = 0
    for entry_id in selected_ids:
        events = by_entry[entry_id]["events"]
        if not events or not isinstance(events[0], dict):
            continue
        model = events[0].get("model")
        if isinstance(model, dict):
            attempted = model.get("request_attempted")
            response = model.get("provider_response_received")
            if isinstance(attempted, bool) and attempted:
                if isinstance(response, bool):
                    requested += 1
                    received += int(response)
                else:
                    response_status_unknown += 1
            elif not isinstance(attempted, bool):
                request_status_unknown += 1
            if isinstance(attempted, bool) and attempted:
                final_content_requested += 1
                final_content = model.get("provider_final_content_received")
                if isinstance(final_content, bool):
                    final_content_received += int(final_content)
                else:
                    final_content_status_unknown += 1
            ranges = model.get("location_range_parsing")
            if isinstance(ranges, dict) and ranges.get("status") == "available":
                seen = ranges.get("range_values_seen")
                scorable = ranges.get("range_values_scorable")
                if (isinstance(seen, int) and not isinstance(seen, bool)
                        and isinstance(scorable, int) and not isinstance(scorable, bool)
                        and 0 <= scorable <= seen):
                    range_entries += 1
                    range_seen += seen
                    range_scorable += scorable

        synthesis = events[0].get("synthesize")
        if not isinstance(synthesis, dict):
            continue
        synthesis_entries += 1
        truncated = synthesis.get("candidates_truncated_by_cap")
        if (isinstance(truncated, int) and not isinstance(truncated, bool)
                and truncated >= 0):
            truncation_known += 1
            synthesis_truncated += max(0, truncated)
        else:
            truncation_unknown += 1
        cap_saturated = synthesis.get("cap_saturated")
        if isinstance(cap_saturated, bool):
            saturation_known += 1
            synthesis_saturated += int(cap_saturated)
        else:
            saturation_unknown += 1
        augmentation_reached = synthesis.get("static_augmentation_limit_reached")
        if isinstance(augmentation_reached, bool):
            augmentation_known += 1
            augmentation_capped += int(augmentation_reached)
        else:
            augmentation_unknown += 1
        final_saturated = synthesis.get("final_output_cap_saturated")
        if isinstance(final_saturated, bool):
            final_output_known += 1
            final_output_saturated += int(final_saturated)
        else:
            final_output_unknown += 1

    return {
        "model_provider_response_availability": {
            "status": (
                "available" if requested and not response_status_unknown
                else "partial_or_unknown" if requested or response_status_unknown
                else "not_requested" if not request_status_unknown
                else "unknown"
            ),
            "responses_received": received,
            "requests_attempted": requested,
            "rate": received / requested if requested else None,
            "response_status_unknown_count": response_status_unknown,
            "request_status_unknown_count": request_status_unknown,
        },
        "model_final_content_availability": {
            "known_responses": max(
                0, final_content_requested - final_content_status_unknown,
            ),
            "status": (
                "available" if final_content_requested
                and not final_content_status_unknown
                else "partial_or_unknown" if final_content_requested
                or final_content_status_unknown
                else "not_requested" if not request_status_unknown
                else "unknown"
            ),
            "final_contents_received": final_content_received,
            "requests_attempted": final_content_requested,
            "rate": (
                final_content_received / (
                    final_content_requested - final_content_status_unknown
                ) if final_content_requested > final_content_status_unknown else None
            ),
            "final_content_status_unknown_count": final_content_status_unknown,
        },
        "model_location_range_scorability": {
            "status": (
                "available_with_ranges" if range_seen
                else "available_no_ranges_observed" if range_entries
                else "no_range_diagnostics"
            ),
            "entries_with_diagnostics": range_entries,
            "range_values_scorable": range_scorable,
            "range_values_seen": range_seen,
            "rate": range_scorable / range_seen if range_seen else None,
        },
        "candidate_generation": {
            "entries_with_synthesis": synthesis_entries,
            "entries_without_synthesis": len(selected_ids) - synthesis_entries,
            "synthesis_cap_saturated_entries": synthesis_saturated,
            "synthesis_cap_saturation_known_entries": saturation_known,
            "synthesis_cap_saturation_unknown_entries": saturation_unknown,
            "candidates_truncated_by_synthesis_cap": synthesis_truncated,
            "candidate_truncation_known_entries": truncation_known,
            "candidate_truncation_unknown_entries": truncation_unknown,
            "static_augmentation_limit_reached_entries": augmentation_capped,
            "static_augmentation_limit_known_entries": augmentation_known,
            "static_augmentation_limit_unknown_entries": augmentation_unknown,
            "final_output_cap_saturated_entries": final_output_saturated,
            "final_output_cap_known_entries": final_output_known,
            "final_output_cap_unknown_entries": final_output_unknown,
            "synthesis_cap_saturation_rate": (
                synthesis_saturated / saturation_known if saturation_known else None
            ),
            "static_augmentation_cap_rate": (
                augmentation_capped / augmentation_known if augmentation_known else None
            ),
            "final_output_cap_saturation_rate": (
                final_output_saturated / final_output_known if final_output_known else None
            ),
        },
    }


def _relation_stage_ablation(
    run_dir: Path, manifest: dict[str, Any], selected_ids: list[str],
    evaluator: Any, selected_entries: list[dict[str, Any]],
    post_findings: list[dict[str, Any]], tolerance: int,
    post_metrics: dict[str, Any],
) -> dict[str, Any]:
    """Compare the same run's candidates immediately before and after relations."""
    artifact_ref = manifest.get("pre_relation_candidates_path")
    artifact_hash = manifest.get("pre_relation_candidates_sha256")
    if not artifact_ref or not artifact_hash:
        return {
            "status": "unavailable",
            "reason": "pre_relation_candidate_artifact_missing",
            "causal_interpretation": "not_available",
        }
    path = _artifact_path(run_dir, artifact_ref)
    _require_digest(path, artifact_hash, "pre-relation candidates")
    rows = _read_jsonl(path)
    expected_count = manifest.get("n_pre_relation_candidates")
    if (isinstance(expected_count, bool) or not isinstance(expected_count, int)
            or expected_count != len(rows)):
        raise ScoreArtifactError("pre-relation candidate count mismatch")
    candidates: list[dict[str, Any]] = []
    selected = set(selected_ids)
    for row in rows:
        if row.get("run_id") != manifest.get("run_id"):
            raise ScoreArtifactError("pre-relation candidate run ID mismatch")
        if row.get("entry_id") not in selected:
            raise ScoreArtifactError("pre-relation candidate is outside selected cases")
        candidate = row.get("candidate")
        if not isinstance(candidate, dict):
            raise ScoreArtifactError("pre-relation candidate row is malformed")
        candidates.append(candidate)
    pre_report = evaluator.evaluate(selected_entries, candidates, tolerance)
    pre_metrics = _endpoint_metrics(
        evaluator, selected_entries, candidates, tolerance, pre_report,
    )
    def _origin_metrics(
        origins: str | tuple[str, ...],
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        accepted = {origins} if isinstance(origins, str) else set(origins)
        subset = [candidate for candidate in candidates
                  if candidate.get("origin") in accepted]
        subset_report = evaluator.evaluate(selected_entries, subset, tolerance)
        return subset, _endpoint_metrics(
            evaluator, selected_entries, subset, tolerance, subset_report,
        )

    route_recovery_origins = (
        "typescript_route_sink_recovery",
        "python_route_sink_recovery",
    )
    route_recovery_candidates, route_recovery_metrics = _origin_metrics(
        route_recovery_origins,
    )
    route_recovery_by_origin = {}
    for origin in route_recovery_origins:
        subset, metrics = _origin_metrics(origin)
        route_recovery_by_origin[origin] = {
            "candidate_count": len(subset),
            "metrics": metrics,
        }
    empty_pool_fallback_candidates, empty_pool_fallback_metrics = _origin_metrics(
        (
            "typescript_route_sink_empty_pool_fallback",
            "python_route_sink_empty_pool_fallback",
        ),
    )
    empty_pool_fallback_by_origin = {}
    for origin in (
        "typescript_route_sink_empty_pool_fallback",
        "python_route_sink_empty_pool_fallback",
    ):
        subset, metrics = _origin_metrics(origin)
        empty_pool_fallback_by_origin[origin] = {
            "candidate_count": len(subset),
            "metrics": metrics,
        }

    def _rate(metric_set: dict[str, Any], key: str) -> float | None:
        value = metric_set.get(key, {}).get("value")
        return float(value) if isinstance(value, (int, float)) else None

    deltas: dict[str, float | None] = {}
    for key in (
        "pair_precision", "entry_point_recall", "critical_operation_recall",
        "independent_two_endpoint_hit_recall", "same_finding_pair_recall",
    ):
        before = _rate(pre_metrics, key)
        after = _rate(post_metrics, key)
        deltas[key] = after - before if before is not None and after is not None else None

    removed = max(0, len(candidates) - len(post_findings))
    return {
        "status": "available_same_run_candidate_ablation",
        "intervention": "endpoint_relation_filter_and_canonicalization_after_candidate_recovery",
        "pre_relation_candidate_count": len(candidates),
        "pre_relation_route_recovery_candidate_count": len(route_recovery_candidates),
        "route_recovery_candidate_metrics": route_recovery_metrics,
        "route_recovery_by_origin": route_recovery_by_origin,
        "pre_relation_empty_pool_fallback_candidate_count": len(
            empty_pool_fallback_candidates,
        ),
        "empty_pool_fallback_candidate_metrics": empty_pool_fallback_metrics,
        "empty_pool_fallback_by_origin": empty_pool_fallback_by_origin,
        "post_relation_candidate_count": len(post_findings),
        "candidate_count_reduction": removed,
        "candidate_reduction_rate": removed / len(candidates) if candidates else None,
        "pre_relation_metrics": pre_metrics,
        "post_relation_metrics": post_metrics,
        "post_minus_pre_rate_delta": deltas,
        "controls": [
            "same selected cases and source snapshots",
            "same pre-relation candidate artifact, including any route-recovery candidates",
            "same run budget and relation-filter path",
        ],
        "causal_interpretation": (
            "compares relation filtering and canonicalization on this run's pre-relation pool; "
            "route-recovery-only metrics are descriptive and do not estimate its incremental "
            "causal effect; neither result establishes average benefit across fresh cases"
        ),
    }


def _course_task_relation_ablation(
    evaluator: Any, selected_entries: list[dict[str, Any]],
    pre_candidates: list[dict[str, Any]], post_candidates: list[dict[str, Any]],
    tolerance: int, post_metrics: dict[str, Any],
) -> dict[str, Any]:
    """Score the formal CourseTask pool before/after endpoint relation filtering."""
    pre_report = evaluator.evaluate(selected_entries, pre_candidates, tolerance)
    pre_metrics = _endpoint_metrics(
        evaluator, selected_entries, pre_candidates, tolerance, pre_report,
    )

    def origin_metrics(origins: str | tuple[str, ...]):
        accepted = {origins} if isinstance(origins, str) else set(origins)
        subset = [item for item in pre_candidates if item.get("origin") in accepted]
        report = evaluator.evaluate(selected_entries, subset, tolerance)
        return subset, _endpoint_metrics(
            evaluator, selected_entries, subset, tolerance, report,
        )

    route_origins = (
        "typescript_route_sink_recovery", "python_route_sink_recovery",
    )
    route_candidates, route_metrics = origin_metrics(route_origins)
    route_by_origin = {}
    for origin in route_origins:
        subset, metrics = origin_metrics(origin)
        route_by_origin[origin] = {"candidate_count": len(subset), "metrics": metrics}
    fallback_origins = (
        "typescript_route_sink_empty_pool_fallback",
        "python_route_sink_empty_pool_fallback",
    )
    fallback_candidates, fallback_metrics = origin_metrics(fallback_origins)
    fallback_by_origin = {}
    for origin in fallback_origins:
        subset, metrics = origin_metrics(origin)
        fallback_by_origin[origin] = {"candidate_count": len(subset), "metrics": metrics}

    def rate(metrics: dict[str, Any], key: str) -> float | None:
        value = metrics.get(key, {}).get("value")
        return float(value) if isinstance(value, (int, float)) else None

    deltas: dict[str, float | None] = {}
    for key in (
        "pair_precision", "entry_point_recall", "critical_operation_recall",
        "independent_two_endpoint_hit_recall", "same_finding_pair_recall",
    ):
        before, after = rate(pre_metrics, key), rate(post_metrics, key)
        deltas[key] = after - before if before is not None and after is not None else None
    removed = max(0, len(pre_candidates) - len(post_candidates))
    return {
        "status": "available_same_run_candidate_ablation",
        "intervention": "endpoint_relation_filter_and_canonicalization_after_candidate_recovery",
        "pre_relation_candidate_count": len(pre_candidates),
        "pre_relation_route_recovery_candidate_count": len(route_candidates),
        "route_recovery_candidate_metrics": route_metrics,
        "route_recovery_by_origin": route_by_origin,
        "pre_relation_empty_pool_fallback_candidate_count": len(fallback_candidates),
        "empty_pool_fallback_candidate_metrics": fallback_metrics,
        "empty_pool_fallback_by_origin": fallback_by_origin,
        "post_relation_candidate_count": len(post_candidates),
        "candidate_count_reduction": removed,
        "candidate_reduction_rate": removed / len(pre_candidates) if pre_candidates else None,
        "pre_relation_metrics": pre_metrics,
        "post_relation_metrics": post_metrics,
        "post_minus_pre_rate_delta": deltas,
        "controls": [
            "same CourseTask target repo/commit and official selected entries",
            "same-run pre-relation candidate ArtifactRef",
            "same completed execution and endpoint-relation stage",
        ],
        "causal_interpretation": (
            "descriptive same-run comparison only; candidate rows do not identify an independent "
            "source case, and this single possibly repeated task does not estimate fresh-case benefit"
        ),
    }


def _build_course_task_report(
    run_dir: Path, *, entries_path: Path | None = None,
    course_export_dir: Path | None = None,
) -> dict[str, Any]:
    """Validate and score a completed formal CourseTask VulnGym run."""
    if run_dir.name.casefold() != "vulngym":
        raise ScoreArtifactError("formal CourseTask run directory must be the VulnGym run folder")
    task_id = run_dir.parent.name
    manifest_path = run_dir / "manifest.json"
    manifest = _read_json(manifest_path)
    run_id = manifest.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        raise ScoreArtifactError("CourseTask run ID is missing")
    if manifest.get("execution_state") != "completed":
        raise ScoreArtifactError("CourseTask execution is not completed")
    if manifest.get("ground_truth_read") is not False:
        raise ScoreArtifactError("CourseTask discovery did not attest label isolation")
    code_identity = manifest.get("code_identity")
    code_identity_sha = code_identity.get("sha256") if isinstance(code_identity, dict) else None
    if (not isinstance(code_identity_sha, str) or len(code_identity_sha) != 64
            or any(char not in "0123456789abcdef" for char in code_identity_sha.lower())):
        raise ScoreArtifactError("CourseTask code identity SHA-256 is invalid")
    source_snapshot_sha = manifest.get("source_tree_sha256")
    if (not isinstance(source_snapshot_sha, str) or len(source_snapshot_sha) != 64
            or any(char not in "0123456789abcdef" for char in source_snapshot_sha.lower())):
        raise ScoreArtifactError("CourseTask source snapshot SHA-256 is invalid")
    repo_url, commit = manifest.get("repo_url"), manifest.get("commit")
    if not isinstance(repo_url, str) or not repo_url or not isinstance(commit, str) or not commit:
        raise ScoreArtifactError("CourseTask target repo/commit identity is incomplete")

    export_dir, export_manifest = _course_export_manifest(
        task_id, run_id, course_export_dir,
    )
    export_identity = export_manifest.get("identity", {})
    target_id = export_identity.get("target_id")
    if not isinstance(target_id, str) or not target_id:
        raise ScoreArtifactError("CourseTask export target identity is missing")
    export_files = _course_export_files(export_dir, export_manifest)
    try:
        evidence_rows = json.loads(export_files["evidence.json"].read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ScoreArtifactError("CourseTask evidence export is unreadable") from exc
    if not isinstance(evidence_rows, list):
        raise ScoreArtifactError("CourseTask evidence export must be a list")
    execution_evidence = [
        row for row in evidence_rows
        if isinstance(row, dict) and row.get("source") == "course_task_execution"
    ]
    if len(execution_evidence) != 1:
        raise ScoreArtifactError("CourseTask execution Evidence is missing or ambiguous")
    evidence = execution_evidence[0]
    if evidence.get("task_id") != task_id:
        raise ScoreArtifactError("CourseTask Evidence task ID mismatch")
    evidence_data = evidence.get("data")
    result = evidence_data.get("course_task_result") if isinstance(evidence_data, dict) else None
    if not isinstance(result, dict):
        raise ScoreArtifactError("CourseTask execution result is missing")
    if (result.get("task_id") != task_id or result.get("target_id") != target_id
            or result.get("dataset") != "vulngym" or result.get("run_id") != run_id
            or result.get("execution_state") != "completed"
            or result.get("evaluation_state") != "scored"):
        raise ScoreArtifactError("CourseTask result identity or terminal state mismatch")

    task_document = _read_json(export_files["task.json"])
    task_target = task_document.get("target")
    if (task_document.get("task_id") != task_id
            or str(task_document.get("status", "")).casefold() != "completed"
            or not isinstance(task_target, dict)
            or task_target.get("target_id") != target_id):
        raise ScoreArtifactError("exported Task identity or terminal state mismatch")
    task_metadata = task_target.get("metadata", {})
    course_metadata = task_metadata.get("course_task", {}) if isinstance(task_metadata, dict) else {}
    if not isinstance(course_metadata, dict) or course_metadata.get("dataset") != "vulngym":
        raise ScoreArtifactError("exported Task does not identify the VulnGym dataset")
    if export_identity.get("task_id") != task_id or export_identity.get("run_id") != run_id:
        raise ScoreArtifactError("CourseTask export identity mismatch")

    summary = result.get("summary")
    if not isinstance(summary, dict) or summary.get("discovery_ground_truth_read") is not False:
        raise ScoreArtifactError("CourseTask summary does not attest discovery label isolation")
    task_evaluation_summary = summary.get("evaluation")
    if not isinstance(task_evaluation_summary, dict):
        raise ScoreArtifactError("CourseTask official evaluation summary is missing")
    task_relation = summary.get("endpoint_relation")
    manifest_relation = manifest.get("endpoint_relation")
    if (not isinstance(task_relation, dict) or not isinstance(manifest_relation, dict)
            or task_relation.get("source_snapshot_id") != source_snapshot_sha
            or manifest_relation.get("source_snapshot_id") != source_snapshot_sha
            or manifest_relation.get("source_tree_sha256") != source_snapshot_sha
            or manifest_relation.get("source_commit") != commit
            or manifest_relation.get("project_identity") != repo_url):
        raise ScoreArtifactError("CourseTask source snapshot/relation identity mismatch")
    reservation = summary.get("course_task_reservation")
    if (not isinstance(reservation, dict) or reservation.get("run_id") != run_id
            or reservation.get("dataset") != "vulngym"):
        raise ScoreArtifactError("CourseTask run reservation identity is missing")
    manifest_reservation = manifest.get("course_task_reservation")
    if (not isinstance(manifest_reservation, dict)
            or manifest_reservation.get("run_id") != run_id
            or manifest_reservation.get("dataset") != "vulngym"
            or manifest_reservation.get("parent_run_id") != reservation.get("parent_run_id")
            or manifest_reservation.get("authorization") != reservation.get("authorization")):
        raise ScoreArtifactError("CourseTask manifest/Evidence reservation identity mismatch")
    if (manifest.get("model_provider") not in (None, result.get("model_provider"))
            or manifest.get("model") not in (None, result.get("model"))):
        raise ScoreArtifactError("CourseTask model identity differs between manifest and Evidence")

    artifact_refs = _course_artifact_refs(run_dir, result)
    expected_paths = {
        "course_run_manifest": manifest_path,
        "localization_candidates": run_dir / "export" / "findings.jsonl",
        "pre_relation_candidates": run_dir / "discover" / "pre_relation_findings.jsonl",
        "official_vulngym_evaluation": run_dir / "evaluation" / "official_evaluation.json",
    }
    for kind, expected in expected_paths.items():
        if artifact_refs[kind] != expected.resolve(strict=True):
            raise ScoreArtifactError(f"CourseTask {kind} ArtifactRef path mismatch")
    relation_artifacts = manifest.get("endpoint_relation_artifacts", {})
    if not isinstance(relation_artifacts, dict):
        raise ScoreArtifactError("CourseTask relation artifact inventory is invalid")
    for manifest_key, artifact_kind in (
        ("pre_relation_findings", "pre_relation_candidates"),
        ("exploration", "endpoint_exploration"),
        ("evidence", "endpoint_relation_evidence"),
    ):
        if artifact_kind in artifact_refs:
            recorded_path = _course_artifact_path(
                run_dir, relation_artifacts.get(manifest_key),
            )
            if recorded_path != artifact_refs[artifact_kind]:
                raise ScoreArtifactError(
                    f"CourseTask relation {manifest_key} path differs from its ArtifactRef"
                )
    relation_summary = manifest_relation
    if "pre_relation_candidates" in artifact_refs:
        recorded_pre = _course_artifact_path(
            run_dir, relation_summary.get("pre_relation_findings_path"),
        )
        if recorded_pre != artifact_refs["pre_relation_candidates"]:
            raise ScoreArtifactError("CourseTask relation pre-candidate path mismatch")

    findings_path = artifact_refs["localization_candidates"]
    pre_candidates_path = artifact_refs["pre_relation_candidates"]
    evaluation_path = artifact_refs["official_vulngym_evaluation"]
    findings = _read_jsonl(findings_path)
    pre_candidates = _read_jsonl(pre_candidates_path)
    evaluation = _read_json(evaluation_path)
    if (manifest.get("n_findings") != len(findings)
            or summary.get("finding_count") != len(findings)
            or summary.get("pre_relation_candidate_count") != len(pre_candidates)
            or manifest.get("pre_relation_candidate_count") != len(pre_candidates)):
        raise ScoreArtifactError("CourseTask candidate counts disagree across sealed artifacts")

    evaluator_path = ROOT / "vendor" / "VulnGym" / "examples" / "evaluate.py"
    if entries_path is None:
        entries_path = ROOT / "vendor" / "VulnGym" / "data" / "entries.jsonl"
    evaluator_path = evaluator_path.resolve(strict=True)
    entries_path = Path(entries_path).resolve(strict=True)
    evaluator_hash, entries_hash = _sha256(evaluator_path), _sha256(entries_path)
    evaluator = _load_evaluator(evaluator_path)
    if (evaluation.get("schema") != "vulngym-task-evaluation/1"
            or evaluation.get("evaluation_state") != "scored"
            or evaluation.get("ground_truth_read_after_discovery") is not True
            or evaluation.get("evaluator_sha256") != evaluator_hash
            or evaluation.get("entries_sha256") != entries_hash):
        raise ScoreArtifactError("CourseTask official evaluator/dataset identity is invalid")
    evaluation_target = evaluation.get("target")
    if (not isinstance(evaluation_target, dict)
            or not _same_target(
                evaluator, {"repo_url": repo_url, "commit": commit}, evaluation_target,
            )):
        raise ScoreArtifactError("CourseTask official evaluation target mismatch")
    tolerance = evaluation.get("line_tolerance")
    if isinstance(tolerance, bool) or not isinstance(tolerance, int) or tolerance < 0:
        raise ScoreArtifactError("CourseTask evaluation line tolerance is invalid")

    all_entries = _read_jsonl(entries_path)
    selected_entries = [
        entry for entry in all_entries
        if _same_target(evaluator, entry, {"repo_url": repo_url, "commit": commit})
    ]
    if (not selected_entries
            or evaluation.get("selected_entry_count") != len(selected_entries)
            or task_evaluation_summary.get("selected_entry_count") != len(selected_entries)):
        raise ScoreArtifactError("CourseTask official selected-entry count mismatch")
    if any(not _same_target(evaluator, item, {"repo_url": repo_url, "commit": commit})
           for item in findings + pre_candidates):
        raise ScoreArtifactError("CourseTask candidate target differs from run identity")

    official_report = evaluation.get("official_report")
    if not isinstance(official_report, dict):
        raise ScoreArtifactError("CourseTask official report is missing")
    recomputed = evaluator.evaluate(selected_entries, findings, tolerance)
    if recomputed != official_report:
        raise ScoreArtifactError("CourseTask official report does not match current inputs")
    official_totals = official_report.get("totals")
    summary_totals = task_evaluation_summary.get("totals")
    if (not isinstance(official_totals, dict) or not isinstance(summary_totals, dict)
            or official_totals.get("findings") != len(findings)
            or summary_totals.get("findings") != len(findings)
            or task_evaluation_summary.get("recall") != official_report.get("recall")):
        raise ScoreArtifactError("CourseTask evaluation summary disagrees with official report")

    # If the runner's convenience copy exists, reject disagreement with its sealed export.
    root_findings_path = run_dir / "findings.jsonl"
    if root_findings_path.exists() and _read_jsonl(root_findings_path) != findings:
        raise ScoreArtifactError("CourseTask findings copies disagree")

    endpoint_metrics = _endpoint_metrics(
        evaluator, selected_entries, findings, tolerance, recomputed,
    )
    pre_report = evaluator.evaluate(selected_entries, pre_candidates, tolerance)
    post_relation = _course_task_relation_ablation(
        evaluator, selected_entries, pre_candidates, findings, tolerance,
        endpoint_metrics,
    )
    model_call = manifest.get("model_call_outcome", {})
    relation = manifest.get("endpoint_relation", {})
    if not isinstance(model_call, dict) or not isinstance(relation, dict):
        raise ScoreArtifactError("CourseTask operational telemetry is malformed")
    repeated_parent = reservation.get("parent_run_id")
    return {
        "schema": "vulnagent.vulngym-endpoint-metrics/1",
        "execution_route": "formal_course_task",
        "task_id": task_id,
        "target_id": target_id,
        "run_id": run_id,
        "case_scope": {
            "selected_entry_count": len(selected_entries),
            "selected_entry_ids": [item.get("entry_id") for item in selected_entries],
            "fresh_case_eligible": False,
            "selection_mode": "course_task_nonblind",
            "repeated_case": True if repeated_parent else None,
            "repetition_status": "known_repeat" if repeated_parent else "unknown",
            "repeat_parent_run_id": repeated_parent,
            "sampling_representativeness": "not_assessed",
            "eligibility_note": (
                "diagnostic only: formal CourseTask has no blind case-selection receipt; "
                "this run is not eligible as a fresh sample"
            ),
        },
        "identities": {
            "manifest_sha256": _sha256(manifest_path),
            "task_export_evidence_sha256": _sha256(export_files["evidence.json"]),
            "task_export_manifest_sha256": _sha256(export_dir / "export_manifest.json"),
            "findings_sha256": _sha256(findings_path),
            "pre_relation_candidates_sha256": _sha256(pre_candidates_path),
            "official_evaluation_sha256": _sha256(evaluation_path),
            "recomputed_evaluation_report_sha256": _canonical_json_sha256(recomputed),
            "entries_sha256": entries_hash,
            "evaluator_sha256": evaluator_hash,
            "line_tolerance": tolerance,
            "target_repo_url": repo_url,
            "target_commit": commit,
            "code_identity_sha256": code_identity_sha,
        },
        "official_selected_case_metrics": recomputed,
        "evaluation_status": "succeeded",
        "endpoint_metrics": endpoint_metrics,
        "same_run_relation_stage_ablation": post_relation,
        "operational_metrics": {
            "model_call": {
                "provider": result.get("model_provider"),
                "model": result.get("model"),
                "call_status": model_call.get("call_status"),
                "provider_response_received": model_call.get("provider_response_received"),
                "final_content_received": model_call.get("content_is_final"),
                "usage_status": model_call.get("usage_status"),
                "usage": model_call.get("usage"),
                "duration_ms": model_call.get("duration_ms"),
                "max_output_tokens": model_call.get("max_output_tokens"),
                "fallback_action": model_call.get("fallback_action"),
            },
            "candidate_generation": {
                "pre_relation_candidate_count": len(pre_candidates),
                "candidate_generation_budget": summary.get("candidate_generation_budget"),
                "candidate_generation_limit_reached": manifest.get(
                    "candidate_generation_limit_reached",
                ),
                "route_recovery_budget": summary.get("route_recovery_budget"),
                "route_recovery_limit_reached": manifest.get("route_recovery_limit_reached"),
                "final_finding_count": len(findings),
                "finding_limit_reached": manifest.get("finding_limit_reached"),
            },
            "endpoint_relation": {
                "status": relation.get("status"),
                "resolved_candidate_count": relation.get("resolved_candidate_count"),
                "exploration_candidate_count": relation.get("exploration_candidate_count"),
                "counts": relation.get("counts"),
                "generated_candidate_count": relation.get("generated_candidate_count"),
                "route_sink_generation": relation.get("route_sink_generation"),
            },
        },
        "interpretation": (
            "Post-run diagnostic only. Official labels were read after discovery and the sealed "
            "official report was independently recomputed. Same-run candidate ablation and this "
            "possibly repeated single task do not establish fresh-case quality or causal benefit."
        ),
    }


def build_report(
    run_dir: Path, *, entries_path: Path | None = None,
    course_export_dir: Path | None = None,
) -> dict[str, Any]:
    """Validate a completed batch or CourseTask run and compute post-run metrics."""
    run_dir = Path(run_dir).resolve(strict=True)
    if not run_dir.is_dir():
        raise ScoreArtifactError("run directory is not a directory")
    if not (run_dir / "run_state.json").exists():
        return _build_course_task_report(
            run_dir, entries_path=entries_path, course_export_dir=course_export_dir,
        )
    manifest_path = run_dir / "manifest.json"
    manifest = _read_json(manifest_path)
    run_state = _read_json(run_dir / "run_state.json")
    run_id = manifest.get("run_id")
    if (not isinstance(run_id, str) or not run_id
            or run_state.get("run_id") != run_id
            or run_state.get("status") != "completed"):
        raise ScoreArtifactError("run state is not completed for this manifest")
    _require_digest(manifest_path, run_state.get("manifest_sha256"), "manifest")
    if manifest.get("ground_truth_read") is True or manifest.get(
            "discovery_ground_truth_read") is True:
        raise ScoreArtifactError("run used reference labels during discovery")
    evaluation_status = manifest.get("evaluation_status")
    evaluation_succeeded = evaluation_status == "succeeded"
    empty_findings_evaluation_deferred = (
        evaluation_status == "not_run_no_findings"
        and manifest.get("n_findings") == 0
        and manifest.get("evaluation_reads_reference_labels") is False
        and manifest.get("evaluation_output_path") is None
        and manifest.get("evaluation_output_sha256") is None
    )
    if not evaluation_succeeded and not empty_findings_evaluation_deferred:
        raise ScoreArtifactError("official evaluation did not succeed")
    if evaluation_succeeded and manifest.get(
            "evaluation_reads_reference_labels") is not True:
        raise ScoreArtifactError("manifest does not attest official post-run evaluation")

    selection_path = _artifact_path(run_dir, manifest.get("case_selection_path"))
    _require_digest(selection_path, manifest.get("case_selection_sha256"), "case selection")
    selection = _read_json(selection_path)
    if selection.get("run_id") != run_id:
        raise ScoreArtifactError("case selection run ID mismatch")
    selected_ids = selection.get("selected_entry_ids")
    if (not isinstance(selected_ids, list) or not selected_ids
            or not all(isinstance(item, str) and item for item in selected_ids)
            or len(selected_ids) != len(set(selected_ids))
            or manifest.get("selected_entry_ids") != selected_ids):
        raise ScoreArtifactError("selected case inventory is invalid")

    prior_entry_values = selection.get("prior_used_entry_ids", [])
    prior_report_values = selection.get("prior_used_report_ids", [])
    selected_report_values = selection.get("selected_report_ids", [])
    if any(not isinstance(value, list) or not all(
            isinstance(item, str) and item for item in value
    ) for value in (prior_entry_values, prior_report_values, selected_report_values)):
        raise ScoreArtifactError("case selection history inventory is invalid")
    prior_entries = set(prior_entry_values)
    prior_reports = set(prior_report_values)
    selected_reports = set(selected_report_values)
    repeated_ids = sorted(prior_entries.intersection(selected_ids))
    repeated_reports = sorted(prior_reports.intersection(selected_reports))
    fresh = (
        selection.get("selection_mode") == "blind_public"
        and manifest.get("selection_mode") == "blind_public"
        and manifest.get("strict_blind") is True
        and not manifest.get("manual_report_filter")
        and not repeated_ids and not repeated_reports
    )

    vendor_dir = Path(str(manifest.get("vendor_dir", ""))).resolve(strict=True)
    evaluator_path = vendor_dir / "examples" / "evaluate.py"
    if entries_path is None:
        entries_path = vendor_dir / "data" / "entries.jsonl"
    entries_path = Path(entries_path).resolve(strict=True)
    evaluator_hash = _sha256(evaluator_path)
    entries_hash = _sha256(entries_path)
    identity = manifest.get("evaluation_identity")
    if (not isinstance(identity, dict)
            or identity.get("evaluator_sha256") != evaluator_hash
            or identity.get("entries_sha256") != entries_hash):
        raise ScoreArtifactError("official evaluator or label dataset identity changed")

    findings_path = _artifact_path(run_dir, "findings.jsonl")
    _require_digest(findings_path, manifest.get("finding_output_sha256"), "findings")
    findings = _read_jsonl(findings_path)
    evaluator = _load_evaluator(evaluator_path)
    all_entries = _read_jsonl(entries_path)
    tolerance = identity.get("line_tolerance")
    if isinstance(tolerance, bool) or not isinstance(tolerance, int) or tolerance < 0:
        raise ScoreArtifactError("evaluation line tolerance is invalid")
    recomputed = evaluator.evaluate(all_entries, findings, tolerance)
    evaluation_path: Path | None = None
    if evaluation_succeeded:
        evaluation_path = _artifact_path(
            run_dir, manifest.get("evaluation_output_path"),
        )
        _require_digest(
            evaluation_path, manifest.get("evaluation_output_sha256"),
            "official evaluation",
        )
        official_report = _read_json(evaluation_path)
        if recomputed != official_report:
            raise ScoreArtifactError(
                "official evaluator report does not match current inputs"
            )
    elif findings:
        raise ScoreArtifactError(
            "run deferred evaluation despite containing findings"
        )

    entry_by_id = {entry.get("entry_id"): entry for entry in all_entries}
    if not set(selected_ids).issubset(entry_by_id):
        raise ScoreArtifactError("selected cases are missing from the label dataset")
    selected_entries = [entry_by_id[item] for item in selected_ids]
    selected_report = evaluator.evaluate(selected_entries, findings, tolerance)
    if (manifest.get("n_entries_processed") != len(selected_ids)
            or manifest.get("n_findings") != len(findings)):
        raise ScoreArtifactError("run manifest counts disagree with selected artifacts")

    endpoint_metrics = _endpoint_metrics(
        evaluator, selected_entries, findings, tolerance, selected_report,
    )
    return {
        "schema": "vulnagent.vulngym-endpoint-metrics/1",
        "run_id": run_id,
        "case_scope": {
            "selected_entry_count": len(selected_ids),
            "selected_entry_ids": selected_ids,
            "fresh_case_eligible": fresh,
            "selection_mode": selection.get("selection_mode"),
            "strict_blind": manifest.get("strict_blind"),
            "sampling_representativeness": "not_assessed",
            "repeated_entry_ids": repeated_ids,
            "repeated_report_ids": repeated_reports,
            "eligibility_note": (
                "ledger freshness checks passed; selection representativeness "
                "and cache-conditioning were not assessed"
                if fresh else
                "diagnostic only: selection is not a fresh blind case set"
            ),
        },
        "identities": {
            "manifest_sha256": _sha256(manifest_path),
            "case_selection_sha256": _sha256(selection_path),
            "findings_sha256": _sha256(findings_path),
            "pre_relation_candidates_sha256": manifest.get(
                "pre_relation_candidates_sha256",
            ),
            "official_evaluation_sha256": (
                _sha256(evaluation_path) if evaluation_path is not None else None
            ),
            "recomputed_evaluation_report_sha256": _canonical_json_sha256(
                recomputed,
            ),
            "evaluation_source": (
                "run_artifact" if evaluation_succeeded
                else "postrun_recomputed_empty_findings"
            ),
            "entries_sha256": entries_hash,
            "evaluator_sha256": evaluator_hash,
            "line_tolerance": tolerance,
        },
        "official_selected_case_metrics": selected_report,
        "evaluation_status": (
            "succeeded" if evaluation_succeeded
            else "postrun_recomputed_empty_findings"
        ),
        "endpoint_metrics": endpoint_metrics,
        "same_run_relation_stage_ablation": _relation_stage_ablation(
            run_dir, manifest, selected_ids, evaluator, selected_entries,
            findings, tolerance, endpoint_metrics,
        ),
        "operational_metrics": _trace_metrics(run_dir, manifest, selected_ids),
        "interpretation": (
            "Post-run diagnostics only. Evaluator labels were read after the completed run; "
            "these metrics do not establish causal improvement without a controlled fresh-case comparison."
        ),
    }


def _atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent,
    )
    temporary = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Score endpoint quality from a completed VulnGym run or CourseTask",
    )
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--entries", type=Path, default=None)
    parser.add_argument(
        "--course-export-dir", type=Path, default=None,
        help="disambiguate the matching formal CourseTask export bundle",
    )
    args = parser.parse_args(argv)
    try:
        report = build_report(
            args.run_dir, entries_path=args.entries,
            course_export_dir=args.course_export_dir,
        )
        output = args.out or (args.run_dir / "endpoint_metrics.json")
        _atomic_json(output, report)
    except (OSError, ScoreArtifactError, ValueError) as exc:
        print(f"endpoint scoring failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(f"endpoint metrics: {output}")
    print(json.dumps(report["endpoint_metrics"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
