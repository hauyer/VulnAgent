"""Exact-input cache for validated pre-execution direction rankings."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from pathlib import Path

from vulnagent.research.direction_triage import (
    PreExecutionDirectionTriage,
    _validate_ranking,
)


_SCHEMA = "validated-direction-triage-memo/1"
_DIRECTIONS = ("rar5", "7z", "xz")


def direction_triage_memo_key(
    *,
    target_tree_hash: str,
    facts: dict[str, dict[str, object]],
    model_identity: dict[str, object],
) -> str | None:
    """Hash the exact semantic facts and model recipe, excluding run-local IDs."""
    if not re.fullmatch(r"[a-f0-9]{64}", target_tree_hash or "") or not model_identity:
        return None
    semantic_facts = _semantic_facts(facts)
    identity = {
        "schema": _SCHEMA,
        "target_tree_hash": target_tree_hash,
        "facts": semantic_facts,
        "model": model_identity,
    }
    try:
        encoded = json.dumps(
            identity, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        )
    except (TypeError, ValueError):
        return None
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def cache_validated_triage(
    triage: PreExecutionDirectionTriage,
    facts: dict[str, dict[str, object]],
) -> dict[str, Any] | None:
    """Serialize only a validated model ranking and semantic citation locations."""
    if triage.source != "configured_model":
        return None
    try:
        rows = _validate_ranking(
            {"ranked_directions": list(triage.ranked_directions)}, facts,
        )
    except ValueError:
        return None
    locations: dict[str, dict[str, dict[str, object]]] = {
        direction: {} for direction in _DIRECTIONS
    }
    for direction in _DIRECTIONS:
        for site in facts.get(direction, {}).get("indexed_callsites", []):
            if not isinstance(site, dict):
                continue
            callsite_id = str(site.get("callsite_id") or "")
            semantic_location = _location(site)
            if callsite_id and semantic_location is not None:
                locations[direction][callsite_id] = semantic_location
    encoded_rows: list[dict[str, object]] = []
    for row in rows:
        selected_locations = [
            locations[str(row["direction"])][callsite_id]
            for callsite_id in row["evidence_callsite_ids"]
            if callsite_id in locations[str(row["direction"])]
        ]
        if len(selected_locations) != len(row["evidence_callsite_ids"]):
            return None
        encoded_rows.append({
            "direction": row["direction"],
            "rationale": row["rationale"],
            "evidence_locations": selected_locations,
        })
    return {
        "schema": _SCHEMA,
        "selected_direction": triage.selected_direction,
        "ranked_directions": encoded_rows,
        "rationale": triage.rationale[:500],
    }


def restore_validated_triage(
    payload: dict[str, Any],
    facts: dict[str, dict[str, object]],
) -> PreExecutionDirectionTriage | None:
    """Rebind cached citations to current callsite IDs and validate the schema."""
    if not isinstance(payload, dict) or payload.get("schema") != _SCHEMA:
        return None
    raw_rows = payload.get("ranked_directions")
    if not isinstance(raw_rows, list) or len(raw_rows) != len(_DIRECTIONS):
        return None
    rows: list[dict[str, object]] = []
    for row in raw_rows:
        if not isinstance(row, dict):
            return None
        direction = row.get("direction")
        if direction not in _DIRECTIONS:
            return None
        by_location: dict[str, list[str]] = {}
        for site in facts.get(str(direction), {}).get("indexed_callsites", []):
            if not isinstance(site, dict) or not site.get("callsite_id"):
                continue
            location = _location(site)
            if location is None:
                continue
            location_key = _stable_json(location)
            by_location.setdefault(location_key, []).append(str(site["callsite_id"]))
        references = row.get("evidence_locations", [])
        if not isinstance(references, list):
            return None
        ids: list[str] = []
        for reference in references:
            if not isinstance(reference, dict):
                return None
            matches = by_location.get(_stable_json(reference), [])
            if len(matches) != 1:
                return None
            ids.append(matches[0])
        rows.append({
            "direction": direction,
            "rationale": row.get("rationale"),
            "evidence_callsite_ids": ids,
        })
    try:
        ranked = _validate_ranking({"ranked_directions": rows}, facts)
    except ValueError:
        return None
    selected = payload.get("selected_direction")
    if selected is not None and selected not in _DIRECTIONS:
        return None
    expected_selected = next(
        (str(row["direction"]) for row in ranked
         if int(facts[str(row["direction"])].get("seed_count", 0)) > 0),
        None,
    )
    if selected != expected_selected:
        return None
    rationale = payload.get("rationale")
    if not isinstance(rationale, str) or not rationale.strip():
        return None
    return PreExecutionDirectionTriage(
        selected_direction=selected,
        ranked_directions=tuple(ranked),
        source="validated_model_cache",
        rationale=rationale[:500],
    )


def find_legacy_direction_triage(
    *,
    artifacts_root: Path,
    target_tree_hash: str,
    facts: dict[str, dict[str, object]],
    model_identity: dict[str, object],
    limit: int = 128,
) -> dict[str, Any] | None:
    """Migrate an exact, previously validated run artifact into the compact cache."""
    root = Path(artifacts_root) / "research_runs"
    if not root.is_dir() or limit < 1:
        return None
    semantic_key = _stable_json(_semantic_facts(facts))
    try:
        candidates = list(root.glob("*/runs/*/run_identity.json"))
        candidates.sort(key=lambda path: path.stat().st_mtime, reverse=True)
    except OSError:
        return None
    for identity_path in candidates[:limit]:
        try:
            run_identity = json.loads(identity_path.read_text(encoding="utf-8"))
            if not isinstance(run_identity, dict):
                continue
            if run_identity.get("target_tree_hash") != target_tree_hash:
                continue
            if run_identity.get("llm_provider") != model_identity.get("primary_provider"):
                continue
            if run_identity.get("llm_model") != model_identity.get("primary_model"):
                continue
            workspace = identity_path.parent / "workspace"
            triage_path = workspace / "pre_execution_direction_triage.json"
            if not triage_path.is_file():
                continue
            artifact = json.loads(triage_path.read_text(encoding="utf-8"))
            if not isinstance(artifact, dict) or artifact.get("source") != "configured_model":
                continue
            old_facts = artifact.get("facts")
            if not isinstance(old_facts, dict):
                continue
            if _stable_json(_semantic_facts(old_facts)) != semantic_key:
                continue
            roles = artifact.get("model_roles")
            if not isinstance(roles, dict):
                continue
            primary = roles.get("primary")
            assistant = roles.get("local_assistant")
            if not isinstance(primary, dict) or not isinstance(assistant, dict):
                continue
            if (
                primary.get("provider") != model_identity.get("primary_provider")
                or primary.get("model") != model_identity.get("primary_model")
                or bool(assistant.get("configured"))
                != bool(model_identity.get("assistant_enabled"))
                or assistant.get("provider") != model_identity.get("assistant_provider")
                or assistant.get("model") != model_identity.get("assistant_model")
            ):
                continue
            params = run_identity.get("model_params")
            if not isinstance(params, dict):
                continue
            reasoning = params.get("reasoning")
            structuring = params.get("structuring")
            if not isinstance(reasoning, dict) or not isinstance(structuring, dict):
                continue
            if (
                reasoning.get("reasoning_effort")
                != model_identity.get("reasoning_effort")
                or structuring.get("reasoning_effort")
                != model_identity.get("structuring_effort")
            ):
                continue
            converted = _convert_legacy_artifact(artifact, old_facts)
            if converted is None or restore_validated_triage(converted, facts) is None:
                continue
            return converted
        except (OSError, TypeError, ValueError):
            continue
    return None


def _semantic_facts(facts: dict[str, dict[str, object]]) -> dict[str, object]:
    normalized: dict[str, object] = {}
    for direction in _DIRECTIONS:
        raw = facts.get(direction)
        if not isinstance(raw, dict):
            return {}
        sites = raw.get("indexed_callsites", [])
        if not isinstance(sites, list):
            return {}
        normalized[direction] = {
            key: value for key, value in raw.items()
            if key != "indexed_callsites"
        }
        normalized[direction]["indexed_callsites"] = [
            {key: value for key, value in site.items() if key != "callsite_id"}
            for site in sites if isinstance(site, dict)
        ]
    return normalized


def _convert_legacy_artifact(
    artifact: dict[str, Any],
    old_facts: dict[str, Any],
) -> dict[str, Any] | None:
    old_rows = artifact.get("ranked_directions")
    if not isinstance(old_rows, list):
        return None
    rows: list[dict[str, object]] = []
    for row in old_rows:
        if not isinstance(row, dict) or row.get("direction") not in _DIRECTIONS:
            return None
        direction = str(row["direction"])
        direction_facts = old_facts.get(direction)
        if not isinstance(direction_facts, dict):
            return None
        sites = direction_facts.get("indexed_callsites", [])
        if not isinstance(sites, list):
            return None
        by_id = {
            str(site.get("callsite_id")): _location(site)
            for site in sites
            if isinstance(site, dict) and site.get("callsite_id")
        }
        raw_ids = row.get("evidence_callsite_ids", [])
        if not isinstance(raw_ids, list):
            return None
        locations: list[dict[str, object]] = []
        for item in raw_ids:
            location = by_id.get(str(item))
            if location is None:
                return None
            locations.append(location)
        rows.append({
            "direction": direction,
            "rationale": row.get("rationale"),
            "evidence_locations": locations,
        })
    rationale = artifact.get("rationale")
    if not isinstance(rationale, str) or not rationale.strip():
        return None
    return {
        "schema": _SCHEMA,
        "selected_direction": artifact.get("selected_direction"),
        "ranked_directions": rows,
        "rationale": rationale[:500],
    }


def _location(site: dict[str, object]) -> dict[str, object] | None:
    file_name, line, callee = site.get("file"), site.get("line"), site.get("callee")
    if not isinstance(file_name, str) or not file_name or type(line) is not int:
        return None
    if not isinstance(callee, str) or not callee:
        return None
    return {
        "file": file_name.replace("\\", "/"),
        "line": line,
        "callee": callee,
        "enclosing_function": str(site.get("enclosing_function") or ""),
    }


def _stable_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


__all__ = [
    "cache_validated_triage",
    "direction_triage_memo_key",
    "find_legacy_direction_triage",
    "restore_validated_triage",
]
