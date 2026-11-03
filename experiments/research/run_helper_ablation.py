"""Run a fresh-case four-arm local-helper ablation through the formal Task CLI.

This experiment coordinator does not create a second Task lifecycle. Every arm
uses ``automation.cli.run_pipeline`` and the normal bootstrap/Orchestrator path.
The command requires an explicit fresh-case declaration and ``--execute``;
cases started by this coordinator are never silently rerun.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import re
import sys
import time
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src"
for import_root in (SRC_ROOT, REPO_ROOT / "experiments" / "research"):
    if str(import_root) not in sys.path:
        sys.path.insert(0, str(import_root))

from experiment_report import build_experiment_report  # noqa: E402
from vulnagent.automation.cli import (  # noqa: E402
    load_target_input_constraints,
    run_pipeline,
    validate_target_input_constraints,
)
from vulnagent.bootstrap import ApplicationServices, build_research_application  # noqa: E402
from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE  # noqa: E402
from vulnagent.llm.base import normalize_provider_identity  # noqa: E402
from vulnagent.llm.ollama_local import (  # noqa: E402
    OllamaLocalClient,
    OllamaLocalError,
    OllamaModelInfo,
    validate_ollama_base_url,
)
from vulnagent.research.content_manifest import build_content_manifest  # noqa: E402
from vulnagent.research.run_identity import (  # noqa: E402
    collect_target_input_constraints_identity,
)
from vulnagent.settings import Settings, get_settings  # noqa: E402


ARM_CONFIGS: dict[str, dict[str, bool]] = {
    "main_only": {
        "research_fact_enabled": False,
        "research_assistant_enabled": False,
        "research_critic_enabled": False,
    },
    "plus_3b_facts": {
        "research_fact_enabled": True,
        "research_assistant_enabled": False,
        "research_critic_enabled": False,
    },
    "plus_7b_critic": {
        "research_fact_enabled": False,
        # The 7B critic is an independent role. Keep Harness generation off so
        # this arm changes only the critic variable against main_only.
        "research_assistant_enabled": False,
        "research_critic_enabled": True,
    },
    "gated_3b_7b": {
        "research_fact_enabled": True,
        # This arm adds 3B fact selection and 7B critique, not Harness writing.
        "research_assistant_enabled": False,
        "research_critic_enabled": True,
    },
}
TREATMENT_ARMS = tuple(name for name in ARM_CONFIGS if name != "main_only")
MINIMUM_FORMAL_TASK_BUDGET_SECONDS = 1_200
DEFAULT_TOTAL_BUDGET_CAP_SECONDS = 4_800
MAX_TOTAL_BUDGET_CAP_SECONDS = 18_000
LOCAL_HELPER_INVENTORY_SCHEMA = "local-helper-model-inventory/1"


def _build_research_application(settings: Settings) -> ApplicationServices:
    """Adapt the keyword-only bootstrap constructor to the experiment port."""

    return build_research_application(settings=settings)


def inspect_local_helper_models(settings: Settings) -> dict[str, Any]:
    """Verify both treatment models are locally available before reserving a case.

    The inventory request only targets credential-free loopback Ollama
    endpoints. It does not load a model, create a Task, or pull missing weights.
    """
    endpoint_by_role = {
        "fact_extraction": (
            settings.research_fact_base_url
            or settings.research_assistant_base_url
            or settings.ollama_base_url
        ),
        "critic_review": (
            settings.research_assistant_base_url or settings.ollama_base_url
        ),
    }
    model_by_role = {
        "fact_extraction": settings.research_fact_model.strip(),
        "critic_review": settings.research_assistant_model.strip(),
    }
    timeout_by_role = {
        "fact_extraction": settings.research_fact_timeout_seconds,
        "critic_review": settings.research_assistant_timeout_seconds,
    }
    inventories: dict[str, list[OllamaModelInfo]] = {}
    records: dict[str, dict[str, object]] = {}
    for role, configured_model in model_by_role.items():
        if not configured_model:
            raise ValueError(f"local helper model unavailable: role={role}:model_unconfigured")
        try:
            endpoint = validate_ollama_base_url(endpoint_by_role[role])
        except ValueError:
            raise ValueError(
                f"local helper model inventory rejected: role={role}:endpoint_not_loopback"
            ) from None
        if endpoint not in inventories:
            client = OllamaLocalClient(
                base_url=endpoint,
                timeout_seconds=min(5.0, float(timeout_by_role[role])),
                response_limit=256,
                num_gpu=0,
                num_thread=1,
            )
            try:
                inventories[endpoint] = asyncio.run(client.list_model_inventory())
            except (OllamaLocalError, OSError, RuntimeError, ValueError) as exc:
                category = getattr(exc, "category", type(exc).__name__)
                if not isinstance(category, str) or re.fullmatch(
                    r"[A-Za-z0-9_-]{1,64}", category,
                ) is None:
                    category = type(exc).__name__
                raise RuntimeError(
                    "local helper model inventory unavailable: "
                    f"role={role}:category={category}"
                ) from None
        normalized_config = configured_model.casefold()
        matches = [
            item for item in inventories[endpoint]
            if item.name.casefold() == normalized_config
            or (
                ":" not in configured_model
                and item.name.casefold() == f"{normalized_config}:latest"
            )
        ]
        if not matches:
            raise RuntimeError(
                "local helper model unavailable before case reservation: "
                f"role={role}:model_tag_missing"
            )
        if len(matches) != 1:
            raise RuntimeError(
                "local helper model inventory ambiguous before case reservation: "
                f"role={role}:duplicate_model_tag"
            )
        selected = matches[0]
        if (
            selected.digest is None
            or selected.size_bytes is None
            or selected.size_bytes <= 0
        ):
            raise RuntimeError(
                "local helper model identity unavailable before case reservation: "
                f"role={role}:manifest_identity_missing"
            )
        records[role] = {
            "provider": "ollama",
            "model": selected.name,
            "manifest_digest": selected.digest,
            "size_bytes": selected.size_bytes,
            "endpoint_sha256": hashlib.sha256(
                endpoint.encode("utf-8")
            ).hexdigest(),
        }
    return {
        "schema": LOCAL_HELPER_INVENTORY_SCHEMA,
        "status": "verified",
        "roles": records,
        "runtime_request": {
            "num_gpu": settings.research_helper_num_gpu,
            "cpu_threads": settings.research_helper_cpu_threads,
            "fact_timeout_seconds": settings.research_fact_timeout_seconds,
            "critic_timeout_seconds": settings.research_assistant_timeout_seconds,
        },
    }


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _stable_json_sha256(value: Any) -> str:
    """Match the canonical hash used by ModelCallRecorder records."""
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _atomic_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    temporary.replace(path)


def _read_json_value(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _read_json(path: Path) -> dict[str, Any] | None:
    value = _read_json_value(path)
    return value if isinstance(value, dict) else None


def _target_tree_hash(target: Path) -> str:
    manifest = build_content_manifest(target)
    digest = manifest.get("tree_hash")
    if not isinstance(digest, str) or len(digest) != 64:
        raise ValueError("target tree identity is unavailable")
    return digest


def _known_target_hashes(artifact_roots: tuple[Path, ...]) -> set[str]:
    """Read prior formal run identities without traversing cached source trees."""
    known: set[str] = set()
    for root in artifact_roots:
        if not root.is_dir():
            continue
        for identity_path in root.rglob("run_identity.json"):
            identity = _read_json(identity_path)
            digest = identity.get("target_tree_hash") if identity else None
            if isinstance(digest, str) and len(digest) == 64:
                known.add(digest)
    return known


def _previously_registered_case(output_root: Path, case_id: str) -> bool:
    if not output_root.is_dir():
        return False
    for manifest_path in output_root.glob("*/experiment.json"):
        manifest = _read_json(manifest_path)
        case = manifest.get("case") if manifest else None
        if isinstance(case, dict) and case.get("case_id") == case_id:
            return True
    return False


def _vulngym_case_history_ids(history_root: Path) -> set[str]:
    """Reuse the benchmark's public-only, answer-excluding case history."""
    from vulnagent.benchmark.course_vulngym_batch import load_consumed_case_history

    history = load_consumed_case_history(history_root)
    return {
        case_id.casefold()
        for case_id in (*history.entry_ids, *history.report_ids)
    }


def _case_registered_in_vulngym_history(case_id: str) -> bool:
    repository_root = REPO_ROOT.resolve(strict=True)
    history_root = repository_root / "artifacts" / "course_exam"
    if not history_root.exists() and not history_root.is_symlink():
        return False
    if history_root.is_symlink():
        raise ValueError("VulnGym case-history root is linked")
    resolved_history_root = history_root.resolve(strict=True)
    if not resolved_history_root.is_relative_to(repository_root):
        raise ValueError("VulnGym case-history root escapes the repository")
    return case_id.casefold() in _vulngym_case_history_ids(resolved_history_root)


def _case_registry_key(case_id: str) -> str:
    return hashlib.sha256(case_id.casefold().encode("utf-8")).hexdigest()


def create_fresh_case_record(
    *,
    target: Path,
    case_id: str,
    output_root: Path,
    authorization_evidence: str,
    fresh_case_confirmed: bool,
    execute_authorized: bool,
    artifact_roots: tuple[Path, ...] | None = None,
    case_registry_root: Path | None = None,
) -> Path:
    """Persist an operator-attested fresh-case record without running a target."""
    target = target.resolve(strict=True)
    case_id = case_id.strip()
    evidence = authorization_evidence.strip()
    root = output_root.resolve()
    if not target.is_dir() or not case_id:
        raise ValueError("a local target directory and non-empty case_id are required")
    if not fresh_case_confirmed or not execute_authorized:
        raise ValueError("case registration requires explicit fresh-case and execute authorization")
    if not evidence or len(evidence) > 2_000:
        raise ValueError("authorization_evidence must be non-empty and at most 2000 characters")
    if root == target or target in root.parents:
        raise ValueError("output-root must be outside the target tree")
    known_roots = artifact_roots if artifact_roots is not None else (
        REPO_ROOT / "artifacts" / "research_runs",
        REPO_ROOT / "artifacts" / "experiments" / "research-helper-ablation",
    )
    if any(_previously_registered_case(candidate, case_id)
           for candidate in (root, *known_roots)):
        raise ValueError(f"case_id {case_id!r} was already registered in a known history root")
    if _case_registered_in_vulngym_history(case_id):
        raise ValueError(
            f"case_id {case_id!r} already appears in VulnGym selection history"
        )
    target_hash = _target_tree_hash(target)
    if target_hash in _known_target_hashes(known_roots):
        raise ValueError("target tree hash already appears in a prior formal run")
    reservation_root = (
        Path(case_registry_root).resolve() if case_registry_root is not None else
        REPO_ROOT / "artifacts" / "experiments" / "research-helper-ablation"
    )
    reservation = reservation_root / ".case_registry" / f"{_case_registry_key(case_id)}.json"
    if reservation.exists():
        raise ValueError(f"case_id {case_id!r} already has a durable reservation")
    record_path = root / "case_records" / f"{_case_registry_key(case_id)}.json"
    record_path.parent.mkdir(parents=True, exist_ok=True)
    value = {
        "schema_version": "vulnagent.case-ledger-entry/1",
        "case_id": case_id,
        "target_tree_hash": target_hash,
        "prior_status": "unseen",
        "authorization_status": "authorized",
        "selected": True,
        "authorization_evidence": evidence,
        "fresh_case_confirmed": True,
        "execution_authorized": True,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "attestation_source": "explicit_cli_confirmation",
    }
    try:
        with record_path.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
    except FileExistsError as exc:
        raise ValueError(
            f"case record for {case_id!r} already exists at {record_path}"
        ) from exc
    return record_path


def arm_settings(
    base: Settings,
    *,
    arm: str,
    arm_root: Path,
    primary_provider: str,
    primary_model: str,
) -> Settings:
    """Create an isolated formal-application configuration for one arm."""
    if arm not in ARM_CONFIGS:
        raise ValueError(f"unknown helper ablation arm: {arm}")
    updates: dict[str, object] = {
        "vulnagent_profile": "research",
        "storage_backend": "memory",
        "research_workspace_root": str(arm_root / "runs"),
        "research_snapshots_root": str(arm_root / "snapshots"),
        "research_memo_path": str(arm_root / "research_memo.sqlite3"),
        "llm_provider": primary_provider,
        "reasoner_provider": primary_provider,
        **ARM_CONFIGS[arm],
    }
    if primary_model:
        updates["reasoner_model"] = primary_model
        provider_model_field = {
            "deepseek": "deepseek_model",
            "glm": "glm_model",
            "kimi": "kimi_model",
        }.get(primary_provider)
        if provider_model_field:
            updates[provider_model_field] = primary_model
    return base.model_copy(update=updates)


def _load_call_records(
    evidence_path: Path,
    *,
    allowed_root: Path,
) -> tuple[list[dict[str, Any]], int]:
    evidence = _read_json_value(evidence_path)
    if not isinstance(evidence, list):
        return [], 1
    references: list[tuple[Path, dict[str, Any], dict[str, Any]]] = []
    unresolved = 0
    for item in evidence:
        if not isinstance(item, dict):
            continue
        data = item.get("data")
        artifact = item.get("artifact_path")
        if not isinstance(data, dict) or data.get("stage") != "model_call":
            continue
        if not isinstance(artifact, str) or not artifact:
            unresolved += 1
            continue
        if (not isinstance(data.get("artifact_sha256"), str)
                or re.fullmatch(r"[0-9a-f]{64}", data["artifact_sha256"]) is None
                or not isinstance(data.get("call_id"), str)
                or not isinstance(data.get("record_sha256"), str)
                or re.fullmatch(r"[0-9a-f]{64}", data["record_sha256"]) is None):
            unresolved += 1
            continue
        path = Path(artifact)
        if not path.is_absolute():
            path = evidence_path.parent / path
        try:
            if path.is_symlink():
                raise ValueError("linked model-call artifact")
            path = path.resolve(strict=True)
            path.relative_to(allowed_root.resolve(strict=True))
        except (OSError, RuntimeError, ValueError):
            unresolved += 1
            continue
        if not path.is_file() or path.stat().st_size > 1_000_000:
            unresolved += 1
            continue
        references.append((path, data, item))

    records: list[dict[str, Any]] = []
    seen_calls: set[tuple[str, str]] = set()
    for path, data, item in references:
        try:
            if _sha256(path) != data["artifact_sha256"]:
                raise ValueError("model-call artifact digest mismatch")
            text = path.read_text(encoding="utf-8")
        except OSError:
            unresolved += 1
            continue
        except ValueError:
            unresolved += 1
            continue
        candidates: list[dict[str, Any]] = []
        try:
            decoded = json.loads(text)
        except json.JSONDecodeError:
            decoded = None
        if isinstance(decoded, dict):
            candidates.append(decoded)
        else:
            for line in text.splitlines():
                try:
                    value = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(value, dict):
                    candidates.append(value)
        matched = False
        for candidate in candidates:
            call_id = data.get("call_id")
            record_digest = data.get("record_sha256")
            if (candidate.get("call_id") != call_id
                    or candidate.get("record_sha256") != record_digest
                    or not candidate.get("purpose")):
                continue
            body = dict(candidate)
            body.pop("record_sha256", None)
            if _stable_json_sha256(body) != record_digest:
                continue
            if (data.get("run_id") is not None
                    and candidate.get("run_id") != data.get("run_id")):
                continue
            task_id = item.get("task_id")
            if task_id is not None and candidate.get("task_id") != task_id:
                continue
            context_id = data.get("context_manifest_id")
            if (context_id is not None
                    and candidate.get("context_manifest_id") != context_id):
                continue
            key = (str(call_id), str(record_digest))
            if key not in seen_calls:
                records.append(candidate)
                seen_calls.add(key)
            matched = True
        if not matched:
            unresolved += 1
    return records, unresolved


def _primary_model_identity_fingerprint(
    identity: dict[str, Any], calls: list[dict[str, Any]],
) -> tuple[dict[str, str] | None, str, list[str]]:
    """Resolve a real model identity without treating a backend ID as weights.

    Local content digests take precedence. When a hosted provider has no
    content digest, one stable provider-reported backend fingerprint can bind
    the observed run. Missing or mixed fingerprints remain unknown.
    """
    digest = identity.get("model_digest")
    if (isinstance(digest, str) and digest.strip()
            and digest.strip().casefold() != "unknown"
            and not digest.strip().casefold().startswith("unavailable:")):
        return {"kind": "model_content_digest", "value": digest.strip()}, (
            "content_digest", []
        )

    provider = normalize_provider_identity(
        str(identity.get("llm_provider") or ""),
    )
    model = str(identity.get("llm_model") or "").strip().casefold()
    fingerprints = sorted({
        value.strip()
        for call in calls
        if normalize_provider_identity(str(call.get("provider") or "")) == provider
        and str(call.get("model") or "").strip().casefold() == model
        and isinstance((value := call.get("provider_fingerprint")), str)
        and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value.strip())
    })
    if len(fingerprints) == 1:
        return {
            "kind": "provider_backend_fingerprint",
            "value": fingerprints[0],
        }, "single_provider_fingerprint", fingerprints
    if len(fingerprints) > 1:
        return None, "mixed_provider_fingerprints", fingerprints
    return None, "unavailable", []


def _collect_helper_delivery_metrics(
    evidence_path: Path,
    *,
    allowed_root: Path,
    expected_run_id: str | None,
    expected_task_id: str | None,
) -> dict[str, int]:
    """Count helper results that reached and were dispositioned by action selection.

    A successful local response is only an attempt. The context manifest proves
    projection/advisory delivery into an action-selection context, while the
    turn-decision trace records whether the primary model used or rejected each
    role independently. Artifact paths and hashes are revalidated before counting.
    """
    metrics = {
        "local_fact_projection_applied_count": 0,
        "local_fact_helper_consumed_count": 0,
        "local_critic_validated_context_count": 0,
        "local_critic_helper_consumed_count": 0,
        "helper_bundle_disposition_used_count": 0,
        "helper_bundle_disposition_rejected_count": 0,
        "helper_bundle_disposition_mixed_count": 0,
        "helper_context_manifest_unverified_count": 0,
    }
    evidence = _read_json_value(evidence_path)
    if not isinstance(evidence, list):
        metrics["helper_context_manifest_unverified_count"] = 1
        return metrics
    try:
        root = allowed_root.resolve(strict=True)
    except (OSError, RuntimeError):
        metrics["helper_context_manifest_unverified_count"] = 1
        return metrics

    manifests: dict[str, dict[str, Any]] = {}
    dispositions: dict[str, dict[str, list[str]]] = {}
    for item in evidence:
        if not isinstance(item, dict) or not isinstance(item.get("data"), dict):
            continue
        data = item["data"]
        if data.get("stage") == "model_context_manifest":
            artifact = item.get("artifact_path")
            try:
                if not isinstance(artifact, str) or not artifact:
                    raise ValueError("missing manifest artifact")
                path = Path(artifact)
                if not path.is_absolute():
                    path = evidence_path.parent / path
                if path.is_symlink():
                    raise ValueError("linked manifest artifact")
                path = path.resolve(strict=True)
                path.relative_to(root)
                if not path.is_file() or path.stat().st_size > 1_000_000:
                    raise ValueError("manifest artifact unavailable or oversized")
                if data.get("artifact_sha256") != _sha256(path):
                    raise ValueError("manifest evidence digest mismatch")
                manifest = _read_json(path)
                if not isinstance(manifest, dict):
                    raise ValueError("manifest is not an object")
                if (
                    expected_run_id is not None
                    and (data.get("run_id") != expected_run_id
                         or manifest.get("run_id") != expected_run_id)
                ):
                    raise ValueError("manifest run identity mismatch")
                if (
                    expected_task_id is not None
                    and (item.get("task_id") != expected_task_id
                         or manifest.get("task_id") != expected_task_id)
                ):
                    raise ValueError("manifest task identity mismatch")
                manifest_id = manifest.get("context_manifest_id")
                if (not isinstance(manifest_id, str) or not manifest_id
                        or data.get("context_manifest_id") != manifest_id):
                    raise ValueError("manifest identity mismatch")
                manifests[manifest_id] = manifest
            except (OSError, RuntimeError, ValueError):
                metrics["helper_context_manifest_unverified_count"] += 1
        elif data.get("stage") == "turn_decision":
            if expected_run_id is not None and data.get("run_id") != expected_run_id:
                continue
            if expected_task_id is not None and item.get("task_id") != expected_task_id:
                continue
            steps = data.get("steps")
            if not isinstance(steps, list):
                continue
            for step in steps:
                if not isinstance(step, dict):
                    continue
                facts = step.get("facts")
                if not isinstance(facts, dict):
                    continue
                reasoning = facts.get("focus_action_reasoning")
                if not isinstance(reasoning, dict):
                    continue
                reference = reasoning.get("context_manifest_ref")
                manifest_id = (
                    reference.get("context_manifest_id")
                    if isinstance(reference, dict) else None
                )
                if not isinstance(manifest_id, str) or not manifest_id:
                    continue
                role_items = reasoning.get("helper_dispositions")
                parsed_items: list[tuple[str, str]] = []
                if isinstance(role_items, list):
                    for role_item in role_items:
                        if not isinstance(role_item, dict):
                            continue
                        role = role_item.get("role")
                        disposition = role_item.get("disposition")
                        if (
                            isinstance(role, str)
                            and role in {"fact_extraction", "critic_review"}
                            and isinstance(disposition, str)
                            and disposition in {"used", "rejected"}
                        ):
                            parsed_items.append((role, disposition))
                if not parsed_items:
                    # Existing single-bundle traces remain readable. Their
                    # disposition applies only to helper roles delivered by
                    # the matching context manifest.
                    disposition = reasoning.get("helper_disposition")
                    if disposition in {"used", "rejected"}:
                        parsed_items.append(("helper_bundle", disposition))
                per_role = dispositions.setdefault(manifest_id, {})
                for role, disposition in parsed_items:
                    per_role.setdefault(role, []).append(disposition)

    for manifest_id, manifest in manifests.items():
        fact_context = manifest.get("local_fact_extract")
        fact_context = fact_context if isinstance(fact_context, dict) else {}
        fact_compaction = manifest.get("fact_compaction")
        fact_compaction = fact_compaction if isinstance(fact_compaction, dict) else {}
        critic_context = manifest.get("local_critic")
        critic_context = critic_context if isinstance(critic_context, dict) else {}
        fact_applied = (
            fact_context.get("status") == "validated_success"
            and fact_compaction.get("status") == "applied"
        )
        critic_delivered = (
            manifest.get("purpose") == "action_select"
            and critic_context.get("status") == "validated_success"
            and isinstance(critic_context.get("advisory"), dict)
        )
        decisions = dispositions.get(manifest_id, {})

        def _role_was_used(role: str) -> bool:
            role_decisions = decisions.get(role)
            if role_decisions is None:
                role_decisions = decisions.get("helper_bundle", [])
            return "used" in role_decisions

        delivered_roles: list[tuple[str, bool]] = []
        if fact_applied:
            metrics["local_fact_projection_applied_count"] += 1
            fact_used = _role_was_used("fact_extraction")
            delivered_roles.append(("fact_extraction", fact_used))
            if fact_used:
                metrics["local_fact_helper_consumed_count"] += 1
        if critic_delivered:
            metrics["local_critic_validated_context_count"] += 1
            critic_used = _role_was_used("critic_review")
            delivered_roles.append(("critic_review", critic_used))
            if critic_used:
                metrics["local_critic_helper_consumed_count"] += 1

        role_decisions = [
            decision
            for role, _used in delivered_roles
            for decision in (
                decisions.get(role)
                if decisions.get(role) is not None
                else decisions.get("helper_bundle", [])
            )
        ]
        used = any(value == "used" for value in role_decisions)
        rejected = any(value == "rejected" for value in role_decisions)
        if used and rejected:
            metrics["helper_bundle_disposition_mixed_count"] += 1
        elif used:
            metrics["helper_bundle_disposition_used_count"] += 1
        elif rejected:
            metrics["helper_bundle_disposition_rejected_count"] += 1
    return metrics


def _usage_metrics(calls: list[dict[str, Any]]) -> dict[str, Any]:
    known = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    unknown = 0
    inconsistent = 0
    consistent = 0
    for call in calls:
        usage = call.get("usage")
        if call.get("usage_status") != "available" or not isinstance(usage, dict):
            unknown += 1
            continue
        values: dict[str, int] = {}
        call_usage_unknown = False
        for key in known:
            value = usage.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                known[key] += value
                values[key] = value
            else:
                call_usage_unknown = True
        if call_usage_unknown:
            unknown += 1
            continue
        if values["prompt_tokens"] + values["completion_tokens"] != values["total_tokens"]:
            inconsistent += 1
        else:
            consistent += 1
    return {
        **known,
        "known_call_count": consistent,
        "unknown_usage_count": unknown,
        "inconsistent_usage_count": inconsistent,
        "token_consistency_status": (
            "inconsistent" if inconsistent else
            "partial" if unknown else "consistent"
        ),
    }


def _read_completed_episode_records(
    artifact_directory: Path,
    *,
    allowed_root: Path,
    expected_run_id: str | None = None,
    expected_task_id: str | None = None,
    rejected_identity_records: list[str] | None = None,
    rejected_artifact_records: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Read completed Episode observations durably stored inside one arm.

    ``campaign_summary.summary.episode_count`` is a campaign counter, not the
    authoritative inventory of short Episode results. Each result is sealed
    separately under ``workspace/episodes`` and can exist while that counter
    remains zero (for example, when a later turn stops as ``no_signal``).
    """
    episode_root = artifact_directory / "workspace" / "episodes"
    try:
        allowed_root = allowed_root.resolve(strict=True)
        if episode_root.is_symlink():
            return []
        episode_root = episode_root.resolve(strict=True)
        episode_root.relative_to(allowed_root)
    except (OSError, RuntimeError, ValueError):
        return []
    if not episode_root.is_dir():
        return []

    completed: list[dict[str, Any]] = []
    try:
        episode_dirs = sorted(episode_root.iterdir(), key=lambda item: item.name)
    except OSError:
        return []
    for episode_dir in episode_dirs:
        if episode_dir.is_symlink() or not episode_dir.is_dir():
            continue
        record_path = episode_dir / "episode_record.json"
        try:
            if record_path.is_symlink():
                continue
            resolved_record = record_path.resolve(strict=True)
            resolved_record.relative_to(allowed_root)
        except (OSError, RuntimeError, ValueError):
            continue
        record = _read_json(resolved_record)
        if not isinstance(record, dict):
            continue
        inventory_status = "unavailable"
        verified_inventory_file_count = 0
        if record.get("file_inventory_schema") == "content-file-inventory/2":
            inventory = record.get("files")
            total_inventory_bytes = 0
            inventory_ok = (
                isinstance(inventory, list)
                and 0 < len(inventory) <= 4096
            )
            seen_inventory_paths: set[str] = set()
            try:
                resolved_episode_dir = episode_dir.resolve(strict=True)
                resolved_episode_dir.relative_to(allowed_root)
            except (OSError, RuntimeError, ValueError):
                inventory_ok = False
                resolved_episode_dir = episode_dir
            if inventory_ok:
                for entry in inventory:
                    if not isinstance(entry, dict):
                        inventory_ok = False
                        break
                    raw_relative = entry.get("path")
                    expected_digest = entry.get("sha256")
                    expected_size = entry.get("size_bytes")
                    if (not isinstance(raw_relative, str) or not raw_relative
                            or "\\" in raw_relative or "\x00" in raw_relative
                            or raw_relative in seen_inventory_paths):
                        inventory_ok = False
                        break
                    relative = PurePosixPath(raw_relative)
                    if (relative.is_absolute()
                            or not relative.parts
                            or any(part in {".", ".."} for part in relative.parts)
                            or str(relative) != raw_relative):
                        inventory_ok = False
                        break
                    seen_inventory_paths.add(raw_relative)
                    candidate_path = resolved_episode_dir.joinpath(*relative.parts)
                    cursor = resolved_episode_dir
                    for part in relative.parts:
                        cursor = cursor / part
                        if cursor.is_symlink():
                            inventory_ok = False
                            break
                    if not inventory_ok:
                        break
                    try:
                        resolved_candidate = candidate_path.resolve(strict=True)
                        resolved_candidate.relative_to(resolved_episode_dir)
                        size = resolved_candidate.stat().st_size
                        if (not resolved_candidate.is_file()
                                or not isinstance(expected_size, int)
                                or isinstance(expected_size, bool)
                                or expected_size < 0 or size != expected_size
                                or not isinstance(expected_digest, str)
                                or not re.fullmatch(r"[0-9a-f]{64}", expected_digest)
                                or _sha256(resolved_candidate) != expected_digest):
                            inventory_ok = False
                            break
                        total_inventory_bytes += size
                        if total_inventory_bytes > 128 * 1024 * 1024:
                            inventory_ok = False
                            break
                        verified_inventory_file_count += 1
                    except (OSError, RuntimeError, ValueError):
                        inventory_ok = False
                        break
            if inventory_ok:
                inventory_status = "verified"
            else:
                inventory_status = "invalid"
                if rejected_artifact_records is not None:
                    rejected_artifact_records.append(
                        resolved_record.relative_to(allowed_root).as_posix()
                    )
                continue
        identity_values = (record.get("run_id"), record.get("task_id"))
        expected_values = (expected_run_id, expected_task_id)
        if any(
            expected is not None and observed is not None and observed != expected
            for observed, expected in zip(identity_values, expected_values)
        ):
            if rejected_identity_records is not None:
                rejected_identity_records.append(
                    resolved_record.relative_to(allowed_root).as_posix()
                )
            continue
        identity_status = (
            "matched" if all(
                expected is None or observed == expected
                for observed, expected in zip(identity_values, expected_values)
            ) else "missing"
        )
        observation = record.get("episode_observation")
        if not isinstance(observation, dict) or observation.get("status") != "completed":
            continue
        rounds = observation.get("rounds")
        if not isinstance(rounds, list) or not rounds:
            continue
        observed_rounds: list[dict[str, Any]] = []
        execution_counts: list[int] = []
        for item in rounds:
            if not isinstance(item, dict):
                continue
            execution_count = item.get("executed")
            if execution_count is None:
                # Accept the historical experiment-fixture spelling while
                # treating the formal Episode Observation's `executed` as
                # canonical.
                execution_count = item.get("executions")
            count_is_complete = (
                isinstance(execution_count, int)
                and not isinstance(execution_count, bool)
                and execution_count > 0
                and item.get("execution_count_complete") is True
            )
            if count_is_complete:
                execution_counts.append(execution_count)
            if count_is_complete or item.get("crashed") is True:
                observed_rounds.append(item)
        if not observed_rounds:
            continue
        nested_record = record.get("episode_record")
        nested_record = nested_record if isinstance(nested_record, dict) else {}
        completed.append({
            "episode_id": record.get("episode_id") or nested_record.get("episode_id"),
            "record_identity_status": identity_status,
            "record_relative_path": resolved_record.relative_to(allowed_root).as_posix(),
            "record_sha256": _sha256(resolved_record),
            "artifact_inventory_status": inventory_status,
            "artifact_inventory_file_count": verified_inventory_file_count,
            "round_count": len(rounds),
            "observed_round_count": len(observed_rounds),
            "execution_count": sum(execution_counts) if execution_counts else None,
            "execution_count_known_rounds": len(execution_counts),
            "execution_count_unknown_rounds": len(rounds) - len(execution_counts),
            "crash_count": observation.get("crash_count", 0),
            "coverage_status": observation.get("coverage_status", "unknown"),
            "last_inline_cov": next((
                item.get("cov") for item in reversed(observed_rounds)
                if isinstance(item.get("cov"), int)
                and not isinstance(item.get("cov"), bool)
                and item.get("cov") >= 0
            ), None),
            "last_inline_ft": next((
                item.get("ft") for item in reversed(observed_rounds)
                if isinstance(item.get("ft"), int)
                and not isinstance(item.get("ft"), bool)
                and item.get("ft") >= 0
            ), None),
        })
    return completed


def collect_run_result(arm_root: Path, *, wall_seconds: float) -> dict[str, Any]:
    """Summarize persisted formal outputs without recomputing Task conclusions."""
    verdict_path = arm_root / "verdict.json"
    verdict = _read_json(verdict_path) or {}
    report = verdict.get("report") if isinstance(verdict.get("report"), dict) else {}
    content = report.get("content") if isinstance(report.get("content"), dict) else {}
    summary = content.get("summary") if isinstance(content.get("summary"), dict) else {}
    evidence_path = arm_root / "evidence.json"
    calls, unresolved_call_artifacts = _load_call_records(
        evidence_path, allowed_root=arm_root,
    )
    purpose_counts: dict[str, int] = {}
    status_counts: dict[str, int] = {}
    duration_values: list[int] = []
    for call in calls:
        purpose = str(call.get("purpose") or "unknown")
        status = str(call.get("status") or "unknown")
        purpose_counts[purpose] = purpose_counts.get(purpose, 0) + 1
        status_counts[status] = status_counts.get(status, 0) + 1
        duration = call.get("duration_ms")
        if isinstance(duration, int) and not isinstance(duration, bool) and duration >= 0:
            duration_values.append(duration)
    artifacts = {
        name: _sha256(arm_root / name)
        for name in (
            "verdict.json", "task.json", "context.json", "evidence.json",
            "report.json", "conclusion.md",
        )
        if (arm_root / name).is_file()
    }
    artifact_directory = Path(str(verdict.get("artifact_directory") or ""))
    if not artifact_directory.is_absolute():
        artifact_directory = arm_root / artifact_directory
    try:
        artifact_directory = artifact_directory.resolve()
        artifact_directory.relative_to(arm_root.resolve())
        identity_path = artifact_directory / "run_identity.json"
        identity_path_is_scoped = True
    except (OSError, RuntimeError, ValueError):
        identity_path = arm_root / "__identity_outside_arm_root__"
        identity_path_is_scoped = False
    identity = _read_json(identity_path) if identity_path_is_scoped and identity_path.is_file() else None
    if identity_path.is_file():
        artifacts["run_identity.json"] = _sha256(identity_path)
    call_log_path = identity_path.parent / "model_calls.jsonl"
    if call_log_path.is_file():
        artifacts["model_calls.jsonl"] = _sha256(call_log_path)
    campaign_summary: dict[str, Any] | None = None
    workspace_root = artifact_directory / "workspace"
    campaign_snapshot_path = workspace_root / "campaign_summary.json"
    final_summary_path = workspace_root / "campaign_summary_final.json"
    campaign_summary_path = (
        final_summary_path
        if final_summary_path.exists() or final_summary_path.is_symlink()
        else campaign_snapshot_path
    )
    campaign_summary_artifact_name = campaign_summary_path.name
    if identity_path_is_scoped:
        try:
            if campaign_summary_path.is_symlink():
                raise ValueError("campaign summary is linked")
            campaign_summary_path = campaign_summary_path.resolve(strict=True)
            campaign_summary_path.relative_to(arm_root.resolve())
            campaign_summary = _read_json(campaign_summary_path)
            if campaign_summary_artifact_name == "campaign_summary_final.json":
                expected_snapshot_sha = (
                    _sha256(campaign_snapshot_path)
                    if campaign_snapshot_path.is_file()
                    and not campaign_snapshot_path.is_symlink()
                    else None
                )
                if (
                    not isinstance(campaign_summary, dict)
                    or campaign_summary.get("schema")
                    != "research-campaign-summary-final/1"
                    or campaign_summary.get("run_id") != verdict.get("run_id")
                    or campaign_summary.get("task_id") != verdict.get("task_id")
                    or campaign_summary.get("campaign_snapshot_sha256")
                    != expected_snapshot_sha
                    or not isinstance(campaign_summary.get("cost_ledger"), dict)
                ):
                    raise ValueError("final campaign summary identity is invalid")
        except (OSError, RuntimeError, ValueError):
            campaign_summary = None
    if campaign_summary is not None:
        artifacts[campaign_summary_artifact_name] = _sha256(campaign_summary_path)
    rejected_episode_identity_records: list[str] = []
    rejected_episode_artifact_records: list[str] = []
    episode_records = (
        _read_completed_episode_records(
            artifact_directory,
            allowed_root=arm_root,
            expected_run_id=(
                str(verdict.get("run_id")) if verdict.get("run_id") else None
            ),
            expected_task_id=(
                str(verdict.get("task_id")) if verdict.get("task_id") else None
            ),
            rejected_identity_records=rejected_episode_identity_records,
            rejected_artifact_records=rejected_episode_artifact_records,
        )
        if identity_path_is_scoped else []
    )
    if episode_records:
        artifacts["episode_records.json"] = hashlib.sha256(
            json.dumps(episode_records, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
    campaign_result = (
        campaign_summary.get("summary")
        if isinstance(campaign_summary, dict)
        and isinstance(campaign_summary.get("summary"), dict)
        else {}
    )
    campaign_episode_count = campaign_result.get("episode_count")
    if (
        not isinstance(campaign_episode_count, int)
        or isinstance(campaign_episode_count, bool)
        or campaign_episode_count < 0
    ):
        campaign_episode_count = None
    campaign_crashes = campaign_result.get("crashes")
    if (
        not isinstance(campaign_crashes, int)
        or isinstance(campaign_crashes, bool)
        or campaign_crashes < 0
    ):
        campaign_crashes = None
    campaign_stop_reason = (
        campaign_summary.get("stopped_reason")
        if isinstance(campaign_summary, dict)
        and isinstance(campaign_summary.get("stopped_reason"), str)
        else None
    )
    observed_episode_count = len(episode_records)
    observed_episode_crashes = sum(
        item["crash_count"]
        for item in episode_records
        if isinstance(item.get("crash_count"), int)
        and not isinstance(item.get("crash_count"), bool)
        and item["crash_count"] >= 0
    )
    known_episode_execution_counts = [
        item["execution_count"] for item in episode_records
        if isinstance(item.get("execution_count"), int)
        and not isinstance(item.get("execution_count"), bool)
        and item["execution_count"] >= 0
    ]
    observed_execution_count = (
        sum(known_episode_execution_counts)
        if known_episode_execution_counts else None
    )
    unknown_execution_round_count = sum(
        item.get("execution_count_unknown_rounds", 0)
        for item in episode_records
        if isinstance(item.get("execution_count_unknown_rounds"), int)
        and not isinstance(item.get("execution_count_unknown_rounds"), bool)
        and item["execution_count_unknown_rounds"] >= 0
    )
    # Only sealed Episode records prove actual dynamic execution. The legacy
    # campaign counters describe offline mutation/campaign bookkeeping and
    # must never be promoted to fuzz observations or crashes.
    if observed_episode_count > 0:
        measurement_status = "dynamic_observation"
    elif campaign_summary is None:
        measurement_status = "unavailable"
    elif campaign_stop_reason == "budget_exhausted":
        measurement_status = "budget_deferred"
    else:
        measurement_status = "no_dynamic_observation"
    ledger = (
        campaign_summary.get("cost_ledger")
        if isinstance(campaign_summary, dict)
        and isinstance(campaign_summary.get("cost_ledger"), dict)
        else {}
    )
    stage_calls = ledger.get("stage_calls") if isinstance(ledger.get("stage_calls"), dict) else {}
    stage_tokens = ledger.get("stage_tokens") if isinstance(ledger.get("stage_tokens"), dict) else {}
    stage_wall = ledger.get("stage_wall") if isinstance(ledger.get("stage_wall"), dict) else {}
    unknown_stages = ledger.get("stage_tokens_unknown")
    model_call_count = stage_calls.get("model")
    if not isinstance(model_call_count, int) or isinstance(model_call_count, bool) or model_call_count < 0:
        model_call_count = ledger.get("llm_calls")
    if not isinstance(model_call_count, int) or isinstance(model_call_count, bool) or model_call_count < 0:
        model_call_count = len(calls)
    model_total_tokens = stage_tokens.get("model")
    if (
        not isinstance(model_total_tokens, int)
        or isinstance(model_total_tokens, bool)
        or model_total_tokens < 0
        or (isinstance(unknown_stages, list) and "model" in unknown_stages)
    ):
        model_total_tokens = None
    model_wall_seconds = stage_wall.get("model")
    if (
        not isinstance(model_wall_seconds, (int, float))
        or isinstance(model_wall_seconds, bool)
        or model_wall_seconds < 0
    ):
        model_wall_seconds = None
    detail_coverage = (
        "summary_unavailable" if campaign_summary is None else
        "complete" if len(calls) == model_call_count else
        "aggregate_only" if not calls else "partial"
    )
    finding_count = summary.get("finding_count")
    if not isinstance(finding_count, int) or isinstance(finding_count, bool) or finding_count < 0:
        finding_count = None
    helper_calls = {
        "local_fact_helper_call_count": 0,
        "local_fact_helper_validated_count": 0,
        "local_critic_helper_call_count": 0,
        "local_critic_helper_validated_count": 0,
    }
    for call in calls:
        provider = normalize_provider_identity(str(call.get("provider") or ""))
        purpose = str(call.get("purpose") or "").strip().casefold().replace("-", "_")
        if provider != "ollama":
            continue
        if purpose == "fact_extract":
            helper_calls["local_fact_helper_call_count"] += 1
            if call.get("status") == "validated_success":
                helper_calls["local_fact_helper_validated_count"] += 1
        elif purpose == "critic":
            helper_calls["local_critic_helper_call_count"] += 1
            if call.get("status") == "validated_success":
                helper_calls["local_critic_helper_validated_count"] += 1
    helper_delivery = _collect_helper_delivery_metrics(
        evidence_path,
        allowed_root=arm_root,
        expected_run_id=(
            str(verdict.get("run_id")) if verdict.get("run_id") else None
        ),
        expected_task_id=(
            str(verdict.get("task_id")) if verdict.get("task_id") else None
        ),
    )
    primary_model_fingerprint, fingerprint_status, observed_fingerprints = (
        _primary_model_identity_fingerprint(identity or {}, calls)
    )
    return {
        "task_id": verdict.get("task_id"),
        "task_status": verdict.get("task_status", "unknown"),
        "return_status": "completed" if verdict_path.is_file() else "failed",
        "wall_clock_seconds": round(wall_seconds, 3),
        "finding_count": finding_count,
        "verification_count": summary.get("verification_count"),
        "run_id": verdict.get("run_id"),
        "artifact_directory": verdict.get("artifact_directory"),
        "run_identity": identity or {},
        "execution": {
            "measurement_status": measurement_status,
            "episode_count": observed_episode_count or None,
            "campaign_episode_count": campaign_episode_count,
            "campaign_offline_mutation_count": campaign_episode_count,
            "episode_record_count": observed_episode_count,
            "episode_records": episode_records,
            "rejected_episode_identity_record_count": len(
                rejected_episode_identity_records
            ),
            "rejected_episode_identity_record_paths": rejected_episode_identity_records,
            "rejected_episode_artifact_record_count": len(
                rejected_episode_artifact_records
            ),
            "execution_count": observed_execution_count,
            "execution_count_unknown_rounds": (
                unknown_execution_round_count if episode_records else None
            ),
            "crash_count": observed_episode_crashes if episode_records else None,
            "campaign_crash_count": campaign_crashes,
            "stopped_reason": campaign_stop_reason,
        },
        "run_identity_status": (
            "available" if identity else
            "outside_arm_root" if not identity_path_is_scoped else
            "unavailable"
        ),
        "model_calls": {
            # The shared Task budget ledger counts every provider-boundary
            # model call, including Harness/seed generation before the
            # per-decision Evidence trace begins. Prefer that aggregate while
            # preserving call-level records and explicitly exposing gaps.
            # A call-level Evidence row is itself a verified attempted call.
            # The campaign snapshot can predate later RCA/verification work,
            # so a stale aggregate must not erase durable call records.
            "count": max(model_call_count, len(calls)),
            "detail_count": len(calls),
            "detail_coverage": (
                detail_coverage if len(calls) == model_call_count else
                "aggregate_stale" if len(calls) > model_call_count else
                detail_coverage
            ),
            "unresolved_artifact_count": unresolved_call_artifacts,
            "trace_status": "partial" if unresolved_call_artifacts else "complete",
            "purpose_counts": purpose_counts,
            "status_counts": status_counts,
            **helper_calls,
            **helper_delivery,
            "latency_ms_known_sum": sum(duration_values),
            "latency_ms_unknown_count": max(0, model_call_count - len(duration_values)),
            "usage": _usage_metrics(calls),
            "execution_aggregate": {
                "source": (
                    f"workspace/{campaign_summary_artifact_name}/cost_ledger"
                    if campaign_summary else None
                ),
                "total_tokens": model_total_tokens,
                "wall_seconds": model_wall_seconds,
                "token_status": "available" if model_total_tokens is not None else "unknown",
            },
            "primary_model_identity_fingerprint": primary_model_fingerprint,
            "primary_model_backend_fingerprint_status": fingerprint_status,
            "primary_model_backend_fingerprints": observed_fingerprints,
        },
        "artifact_sha256": artifacts,
    }


def _pair_protocol(
    *, experiment_id: str,
    case_id: str,
    prior_status: str,
    authorization_status: str,
    baseline: dict[str, Any],
    treatment: dict[str, Any],
    treatment_arm: str,
    pair_id: str,
    seed: int,
    rounds: list[int],
    image: str,
    local_helper_model_inventory_sha256: str | None = None,
) -> dict[str, Any]:
    run_records: list[dict[str, Any]] = []
    for arm, result in (("main_only", baseline), (treatment_arm, treatment)):
        identity = result.get("run_identity", {})
        if not isinstance(identity, dict):
            identity = {}
        run_id = str(result.get("run_id") or f"{arm}-not-started")
        if run_id in {item["run_id"] for item in run_records}:
            run_id = f"{run_id}-{arm}"
        task_status = result.get("task_status")
        status = (
            "planned" if result.get("return_status") == "not_started" else
            "completed" if result.get("return_status") == "completed"
            and task_status != "failed" else "failed"
        )
        model_digest = identity.get("model_digest")
        if (not isinstance(model_digest, str) or not model_digest.strip()
                or model_digest.strip().casefold() == "unknown"
                or model_digest.strip().casefold().startswith("unavailable:")):
            model_digest = None
        model_calls = result.get("model_calls", {})
        if not isinstance(model_calls, dict):
            model_calls = {}
        model_identity_fingerprint = model_calls.get(
            "primary_model_identity_fingerprint",
        )
        if not isinstance(model_identity_fingerprint, dict) or set(
            model_identity_fingerprint
        ) != {"kind", "value"}:
            model_identity_fingerprint = (
                {"kind": "model_content_digest", "value": model_digest}
                if model_digest is not None else None
            )
        primary_model = (
            f"{identity.get('llm_provider', '')}/{identity.get('llm_model', '')}"
            if identity.get("llm_provider") and identity.get("llm_model") else None
        )
        runner_hash = identity.get("runner_identity_sha256")
        if not isinstance(runner_hash, str) or not runner_hash.strip():
            runner_hash = None
        run_identity = {
            "target_tree_hash": identity.get("target_tree_hash"),
            "image_digest": identity.get("image_digest"),
            "image_reference": identity.get("image"),
            "code_manifest_tree_hash": identity.get("code_manifest_tree_hash"),
            "application_code_commit": identity.get("code_commit"),
            "application_code_tree_hash": identity.get("code_tree_hash"),
            "harness_hash": identity.get("harness_hash"),
            "seed_corpus_hash": identity.get("seed_corpus_hash"),
            "build_config": identity.get("build_config"),
            "sanitizer": identity.get("sanitizer"),
            "toolchain": identity.get("toolchain"),
            "model_generation_enabled": identity.get("model_generation_enabled"),
            "harness_generation_requested": identity.get(
                "harness_generation_requested"
            ),
            "harness_model_call_count": identity.get("harness_model_call_count"),
            "llm_seed_generation_enabled": identity.get(
                "llm_seed_generation_enabled"
            ),
            "llm_seed_generation_call_count": identity.get(
                "llm_seed_generation_call_count"
            ),
            "model_digest": model_digest,
            "model_identity_fingerprint": model_identity_fingerprint,
            "primary_model": primary_model,
            "research_random_seed": identity.get("research_random_seed"),
            "target_input_constraints_status": identity.get(
                "target_input_constraints_status"
            ),
            "target_input_constraints_sha256": identity.get(
                "target_input_constraints_sha256"
            ),
            "helper_arm": arm,
            "local_helper_model_inventory_sha256": local_helper_model_inventory_sha256,
            "runner_config_hash": runner_hash,
        }
        execution = result.get("execution", {})
        if not isinstance(execution, dict):
            execution = {}
        run_records.append({
            "run_id": run_id,
            "arm": arm,
            "case_id": case_id,
            "pair_id": pair_id,
            "status": status,
            "failure_class": (
                result.get("failure_class")
                or ("formal_task_failed" if status == "failed" else None)
            ),
            "identity": run_identity,
            "post_identity": dict(run_identity),
            "budget": {
                "total_seconds": sum(rounds),
                "rounds": list(rounds),
            },
            "metrics": {
                "finding_count": result.get("finding_count"),
                "model_call_count": result.get("model_calls", {}).get("count"),
                "model_total_tokens": result.get("model_calls", {}).get("execution_aggregate", {}).get("total_tokens"),
                "model_wall_seconds": result.get("model_calls", {}).get("execution_aggregate", {}).get("wall_seconds"),
                "model_call_detail_coverage": result.get("model_calls", {}).get("detail_coverage"),
                "dynamic_episode_count": execution.get("episode_count"),
                "observed_episode_record_count": execution.get("episode_record_count"),
                "dynamic_execution_count": execution.get("execution_count"),
                "execution_count_unknown_rounds": execution.get("execution_count_unknown_rounds"),
                "observed_crash_count": execution.get("crash_count"),
                "campaign_offline_mutation_count": execution.get("campaign_offline_mutation_count"),
                "campaign_crash_count": execution.get("campaign_crash_count"),
                "local_fact_helper_call_count": model_calls.get("local_fact_helper_call_count"),
                "local_fact_helper_validated_count": model_calls.get("local_fact_helper_validated_count"),
                "local_critic_helper_call_count": model_calls.get("local_critic_helper_call_count"),
                "local_critic_helper_validated_count": model_calls.get("local_critic_helper_validated_count"),
                "local_fact_projection_applied_count": model_calls.get(
                    "local_fact_projection_applied_count"
                ),
                "local_fact_helper_consumed_count": model_calls.get(
                    "local_fact_helper_consumed_count"
                ),
                "local_critic_validated_context_count": model_calls.get(
                    "local_critic_validated_context_count"
                ),
                "local_critic_helper_consumed_count": model_calls.get(
                    "local_critic_helper_consumed_count"
                ),
                "helper_bundle_disposition_used_count": model_calls.get(
                    "helper_bundle_disposition_used_count"
                ),
                "helper_bundle_disposition_rejected_count": model_calls.get(
                    "helper_bundle_disposition_rejected_count"
                ),
                "helper_bundle_disposition_mixed_count": model_calls.get(
                    "helper_bundle_disposition_mixed_count"
                ),
                "measurement_status": execution.get("measurement_status"),
            },
            "artifact_sha256": result.get("artifact_sha256", {}),
        })
    run_statuses = [item["status"] for item in run_records]
    termination_status = (
        "completed" if all(status == "completed" for status in run_statuses) else
        "failed" if any(status == "failed" for status in run_statuses) else
        "incomplete"
    )
    return {
        "schema_version": "vulnagent.experiment/1",
        "experiment_id": f"{experiment_id}-{treatment_arm}",
        "registered_at": datetime.now(timezone.utc).isoformat(),
        "fresh_case_required": True,
        "protocol_notes": [
            "One paired case is descriptive only; no inferential claim is allowed.",
            "The shared main_only run is reused across three pairwise reports.",
            "finding_count is not recall, precision, or proof of vulnerability absence.",
            "Harness and LLM-guided seed generation are disabled so helper arms share deterministic harness and seed paths.",
            "When multiple helper roles are delivered, primary-model consumption is recorded independently for each role.",
        ],
        "termination": {"status": termination_status},
        "protocol": {
            "design": "paired",
            "arms": {"control": "main_only", "treatment": treatment_arm},
            "primary_metric": {
                "name": "finding_count", "unit": "reported findings",
                "direction": "maximize",
            },
            "planned_repeats_per_arm": 1,
            "controlled_fields": [
                "identity.target_tree_hash", "identity.image_reference",
                "identity.image_digest", "identity.code_manifest_tree_hash",
                "identity.application_code_commit",
                "identity.application_code_tree_hash",
                "identity.harness_hash",
                "identity.seed_corpus_hash",
                "identity.build_config",
                "identity.sanitizer",
                "identity.toolchain",
                "identity.model_generation_enabled",
                "identity.harness_generation_requested",
                "identity.harness_model_call_count",
                "identity.llm_seed_generation_enabled",
                "identity.llm_seed_generation_call_count",
                "identity.model_identity_fingerprint",
                "identity.local_helper_model_inventory_sha256",
                "identity.primary_model", "identity.research_random_seed",
                "identity.target_input_constraints_status",
                "identity.target_input_constraints_sha256",
                "identity.runner_config_hash",
                "budget.total_seconds", "budget.rounds",
            ],
            "variant_fields": ["identity.helper_arm"],
            "treatment_delivery_gate": {
                "arm": treatment_arm,
                "required_metrics": {
                    key: 1 for key in {
                        "plus_3b_facts": (
                            "local_fact_helper_validated_count",
                            "local_fact_projection_applied_count",
                            "local_fact_helper_consumed_count",
                        ),
                        "plus_7b_critic": (
                            "local_critic_helper_validated_count",
                            "local_critic_validated_context_count",
                            "local_critic_helper_consumed_count",
                        ),
                        "gated_3b_7b": (
                            "local_fact_helper_validated_count",
                            "local_critic_helper_validated_count",
                            "local_fact_projection_applied_count",
                            "local_critic_validated_context_count",
                            "local_fact_helper_consumed_count",
                            "local_critic_helper_consumed_count",
                        ),
                    }[treatment_arm]
                },
            },
        },
        "case_ledger": [{
            "case_id": case_id,
            "prior_status": prior_status,
            "authorization_status": authorization_status,
            "selected": True,
            "post_status": (
                "consumed" if any(
                    item["status"] in {"running", "completed", "failed"}
                    for item in run_records
                ) else "selected"
            ),
        }],
        "runs": run_records,
    }


def run_four_arm_ablation(
    *,
    target: Path,
    case_id: str,
    fresh_case_record: Path,
    output_root: Path,
    rounds: list[int],
    total_budget_cap_seconds: int = DEFAULT_TOTAL_BUDGET_CAP_SECONDS,
    seed: int,
    image: str,
    primary_provider: str,
    primary_model: str,
    fresh_case_confirmed: bool,
    execute_authorized: bool,
    target_input_constraints: Mapping[str, str] | None = None,
    base_settings: Settings | None = None,
    helper_model_inventory: Mapping[str, Any] | None = None,
    services_factory: Callable[[Settings], ApplicationServices] = _build_research_application,
    pipeline_runner: Callable[..., int] = run_pipeline,
    artifact_roots: tuple[Path, ...] | None = None,
    case_registry_root: Path | None = None,
) -> Path:
    """Run four sequential formal Tasks; each started case is permanently consumed."""
    normalized_constraints = (
        validate_target_input_constraints(target_input_constraints)
        if target_input_constraints is not None else None
    )
    constraints_identity = collect_target_input_constraints_identity(
        normalized_constraints,
    )
    target = target.resolve(strict=True)
    case_id = case_id.strip()
    if not target.is_dir() or not case_id:
        raise ValueError("a local target directory and non-empty case_id are required")
    if not fresh_case_confirmed:
        raise ValueError("fresh-case status must be explicitly confirmed before selection")
    if not execute_authorized:
        raise ValueError("dynamic execution requires explicit local authorization")
    if not isinstance(primary_provider, str) or not primary_provider.strip():
        raise ValueError("primary_provider must be a non-empty provider name")
    if not isinstance(image, str) or not image.strip():
        raise ValueError("image must be a non-empty local image reference")
    base = base_settings or get_settings()
    case_record_path = fresh_case_record.resolve(strict=True)
    if target == case_record_path or target in case_record_path.parents:
        raise ValueError("fresh-case record must be outside the target tree")
    source_case_record = _read_json(case_record_path)
    if not source_case_record:
        raise ValueError("fresh-case record must be a readable JSON object")
    if (not rounds or any(
        isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 3600
        for value in rounds
    )):
        raise ValueError("rounds must contain 1..8 integer budgets in 1..3600 seconds")
    if len(rounds) > 8:
        raise ValueError("at most eight rounds may be requested")
    if (
        isinstance(total_budget_cap_seconds, bool)
        or not isinstance(total_budget_cap_seconds, int)
        or not 1 <= total_budget_cap_seconds <= MAX_TOTAL_BUDGET_CAP_SECONDS
    ):
        raise ValueError(
            "total budget cap must be an integer in 1..18000 seconds"
        )
    planned_total_budget = len(ARM_CONFIGS) * sum(rounds)
    if planned_total_budget > total_budget_cap_seconds:
        raise ValueError(
            f"four-arm budget {planned_total_budget}s exceeds cap "
            f"{total_budget_cap_seconds}s"
        )
    if pipeline_runner is run_pipeline and sum(rounds) < MINIMUM_FORMAL_TASK_BUDGET_SECONDS:
        raise ValueError(
            "formal helper ablation needs at least 1200 seconds per Task; "
            "the measured initial Episode can use about 215 seconds before "
            "the 420-second directed-fuzz reserve, plus target preparation "
            "and model latency"
        )
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= 0x7FFFFFFF:
        raise ValueError("seed must be an integer in 0..2^31-1")

    target_hash = _target_tree_hash(target)
    required_case_record = {
        "schema_version": "vulnagent.case-ledger-entry/1",
        "case_id": case_id,
        "target_tree_hash": target_hash,
        "prior_status": "unseen",
        "authorization_status": "authorized",
        "selected": True,
    }
    mismatched_case_fields = [
        key for key, expected in required_case_record.items()
        if source_case_record.get(key) != expected
    ]
    if mismatched_case_fields:
        raise ValueError(
            "fresh-case record is stale, consumed, unauthorized, or mismatched: "
            + ", ".join(mismatched_case_fields)
        )
    if not isinstance(source_case_record.get("authorization_evidence"), str) or not source_case_record[
        "authorization_evidence"
    ].strip():
        raise ValueError("fresh-case record must cite authorization_evidence")
    root = output_root.resolve()
    if root == target or target in root.parents:
        raise ValueError("output-root must be outside the target tree")
    known_roots = artifact_roots if artifact_roots is not None else (
        REPO_ROOT / "artifacts" / "research_runs",
        REPO_ROOT / "artifacts" / "experiments" / "research-helper-ablation",
    )
    if any(_previously_registered_case(Path(candidate), case_id)
           for candidate in (root, *known_roots)):
        raise ValueError(f"case_id {case_id!r} was already registered by this runner")
    if _case_registered_in_vulngym_history(case_id):
        raise ValueError(
            f"case_id {case_id!r} already appears in VulnGym selection history"
        )
    if target_hash in _known_target_hashes(tuple(Path(path) for path in known_roots)):
        raise ValueError("target tree hash already appears in a prior formal run")

    helper_inventory = (
        dict(helper_model_inventory)
        if helper_model_inventory is not None
        else inspect_local_helper_models(base)
    )
    expected_helper_models = {
        "fact_extraction": base.research_fact_model.strip(),
        "critic_review": base.research_assistant_model.strip(),
    }
    if (
        helper_inventory.get("schema") != LOCAL_HELPER_INVENTORY_SCHEMA
        or helper_inventory.get("status") != "verified"
        or not isinstance(helper_inventory.get("roles"), dict)
        or set(helper_inventory["roles"]) != set(expected_helper_models)
    ):
        raise ValueError("local helper model inventory is malformed")
    for role, expected_model in expected_helper_models.items():
        role_record = helper_inventory["roles"].get(role)
        observed_model = role_record.get("model") if isinstance(role_record, dict) else None
        if (
            not isinstance(role_record, dict)
            or role_record.get("provider") != "ollama"
            or not isinstance(observed_model, str)
            or observed_model.casefold() != expected_model.casefold()
            or not isinstance(role_record.get("manifest_digest"), str)
            or re.fullmatch(r"sha256:[0-9a-f]{64}", role_record["manifest_digest"]) is None
            or type(role_record.get("size_bytes")) is not int
            or role_record["size_bytes"] <= 0
            or not isinstance(role_record.get("endpoint_sha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", role_record["endpoint_sha256"]) is None
        ):
            raise ValueError(f"local helper model identity malformed: role={role}")
    runtime_request = helper_inventory.get("runtime_request")
    if (
        not isinstance(runtime_request, dict)
        or runtime_request.get("num_gpu") != base.research_helper_num_gpu
        or runtime_request.get("cpu_threads") != base.research_helper_cpu_threads
        or runtime_request.get("fact_timeout_seconds")
        != base.research_fact_timeout_seconds
        or runtime_request.get("critic_timeout_seconds")
        != base.research_assistant_timeout_seconds
    ):
        raise ValueError("local helper runtime identity malformed")
    helper_model_inventory_sha256 = (
        "sha256:" + _stable_json_sha256(helper_inventory)
    )

    registry_root = (
        Path(case_registry_root).resolve()
        if case_registry_root is not None else
        REPO_ROOT / "artifacts" / "experiments" / "research-helper-ablation"
    )
    registry_dir = registry_root / ".case_registry"
    registry_dir.mkdir(parents=True, exist_ok=True)
    reservation_path = registry_dir / f"{_case_registry_key(case_id)}.json"
    reservation = {
        "schema_version": "vulnagent.case-reservation/1",
        "case_id": case_id,
        "target_tree_hash": target_hash,
        "status": "reserved",
        "registered_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        with reservation_path.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(reservation, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
    except FileExistsError as exc:
        raise ValueError(f"case_id {case_id!r} already has a durable reservation") from exc

    experiment_id = f"helper-ablation-{datetime.now(timezone.utc):%Y%m%dT%H%M%S}-{uuid.uuid4().hex[:8]}"
    experiment_root = root / experiment_id
    experiment_root.mkdir(parents=True, exist_ok=False)
    constraints_artifact_path: Path | None = None
    constraints_artifact_sha256 = ""
    if normalized_constraints is not None:
        constraints_artifact_path = experiment_root / "target_input_constraints.json"
        _atomic_json(constraints_artifact_path, normalized_constraints)
        constraints_artifact_sha256 = _sha256(constraints_artifact_path)

    def verify_constraints_snapshot() -> None:
        if normalized_constraints is None:
            return
        if (
            constraints_artifact_path is None
            or constraints_artifact_path.is_symlink()
            or not constraints_artifact_path.is_file()
            or _sha256(constraints_artifact_path) != constraints_artifact_sha256
        ):
            raise RuntimeError("target input constraints artifact changed during experiment")
        observed_constraints = load_target_input_constraints(
            constraints_artifact_path,
        )
        observed_identity = collect_target_input_constraints_identity(
            observed_constraints,
        )
        if observed_identity != constraints_identity:
            raise RuntimeError("target input constraints identity changed during experiment")

    manifest: dict[str, Any] = {
        "schema_version": "vulnagent.helper-ablation/1",
        "experiment_id": experiment_id,
        "registered_at": datetime.now(timezone.utc).isoformat(),
        "case": {
            **required_case_record,
            "authorization_evidence": source_case_record["authorization_evidence"],
            "record_path": str(case_record_path),
            "record_sha256": _sha256(case_record_path),
            "reservation_path": str(reservation_path),
            "post_status": "selected",
        },
        "protocol": {
            "design": "paired_four_arm",
            "arms": list(ARM_CONFIGS),
            "primary_provider": primary_provider,
            "primary_model": primary_model,
            "rounds": list(rounds),
            "total_budget_seconds": sum(rounds),
            "planned_total_budget_seconds": planned_total_budget,
            "total_budget_cap_seconds": total_budget_cap_seconds,
            "random_seed": seed,
            "image": image,
            "target_input_constraints": {
                **constraints_identity,
                "artifact_path": (
                    constraints_artifact_path.relative_to(experiment_root).as_posix()
                    if constraints_artifact_path is not None else None
                ),
                "artifact_sha256": constraints_artifact_sha256 or None,
            },
            "same_build_per_task": True,
            "harness_generation_enabled": False,
            "llm_seed_generation_enabled": False,
            "execution_authorization": "explicit_local_execute",
            "local_helper_model_inventory": helper_inventory,
            "local_helper_model_inventory_sha256": helper_model_inventory_sha256,
        },
        "status": "planned",
        "runs": [
            {"arm": arm, "status": "planned", "settings": dict(ARM_CONFIGS[arm])}
            for arm in ARM_CONFIGS
        ],
        "pairwise_reports": {},
    }
    manifest_path = experiment_root / "experiment.json"
    _atomic_json(manifest_path, manifest)

    arm_results: dict[str, dict[str, Any]] = {}
    arm_order = tuple(ARM_CONFIGS)
    for arm_index, arm in enumerate(arm_order):
        if arm_index > 0:
            try:
                observed_inventory = inspect_local_helper_models(base)
            except (OSError, RuntimeError, ValueError) as exc:
                manifest["status"] = "failed_helper_model_inventory_unavailable"
                manifest["case"]["post_status"] = "consumed"
                manifest["failure_category"] = type(exc).__name__
                _atomic_json(manifest_path, manifest)
                raise RuntimeError(
                    "local helper model inventory became unavailable between arms"
                ) from None
            if observed_inventory != helper_inventory:
                manifest["status"] = "failed_helper_model_identity_changed"
                manifest["case"]["post_status"] = "consumed"
                manifest["failure_category"] = "helper_model_manifest_drift"
                _atomic_json(manifest_path, manifest)
                raise RuntimeError(
                    "local helper model inventory changed between matched arms"
                )
        if _target_tree_hash(target) != target_hash:
            manifest["status"] = "failed_target_identity_changed"
            manifest["case"]["post_status"] = "consumed" if manifest["runs"] else "selected"
            _atomic_json(manifest_path, manifest)
            raise RuntimeError("target tree changed between matched arms")

        arm_root = experiment_root / arm
        record = next(item for item in manifest["runs"] if item["arm"] == arm)
        record["status"] = "running"
        record["started_at"] = datetime.now(timezone.utc).isoformat()
        manifest["status"] = "running"
        manifest["case"]["post_status"] = "consumed"
        reservation["status"] = "consumed"
        reservation["experiment_id"] = experiment_id
        _atomic_json(reservation_path, reservation)
        _atomic_json(manifest_path, manifest)

        started = time.perf_counter()
        failure_stage = "arm_settings"
        try:
            verify_constraints_snapshot()
            settings = arm_settings(
                base,
                arm=arm,
                arm_root=arm_root,
                primary_provider=primary_provider,
                primary_model=primary_model,
            )
            failure_stage = "service_composition"
            services = services_factory(settings)
            argv = [
                "--target", str(target), "--out", str(arm_root),
                "--provider", primary_provider,
                "--rounds", ",".join(str(value) for value in rounds),
                "--random-seed", str(seed), "--image", image, "--execute",
                "--no-generate-harness",
                "--no-llm-guided-seeds",
            ]
            if primary_model:
                argv.extend(["--model", primary_model])
            if constraints_artifact_path is not None:
                argv.extend([
                    "--target-input-constraints",
                    str(constraints_artifact_path),
                ])
            failure_stage = "formal_task_cli"
            return_code = pipeline_runner(argv, services=services)
            verify_constraints_snapshot()
            failure_stage = "result_collection"
            result = collect_run_result(
                arm_root, wall_seconds=time.perf_counter() - started,
            )
            result["return_code"] = return_code
            failure_stage = "helper_model_identity_postcheck"
            try:
                post_task_inventory = inspect_local_helper_models(base)
            except (OSError, RuntimeError, ValueError) as exc:
                post_task_inventory_status = "unavailable"
                post_task_inventory_failure = type(exc).__name__
            else:
                post_task_inventory_status = (
                    "verified" if post_task_inventory == helper_inventory
                    else "identity_changed"
                )
                post_task_inventory_failure = (
                    None if post_task_inventory_status == "verified"
                    else "helper_model_manifest_drift"
                )
            result["helper_model_inventory_check"] = {
                "status": post_task_inventory_status,
                "failure_class": post_task_inventory_failure,
            }
            identity = result.get("run_identity") or {}
            identity_mismatches = []
            if identity.get("target_tree_hash") not in {None, "", target_hash}:
                identity_mismatches.append("target_tree_hash")
            if identity.get("research_random_seed") not in {None, seed}:
                identity_mismatches.append("research_random_seed")
            if identity.get("image") not in {None, "", image}:
                identity_mismatches.append("image")
            actual_provider = identity.get("llm_provider")
            if (
                actual_provider not in {None, ""}
                and normalize_provider_identity(str(actual_provider))
                != normalize_provider_identity(primary_provider)
            ):
                identity_mismatches.append("llm_provider")
            if primary_model and identity.get("llm_model") not in {None, "", primary_model}:
                identity_mismatches.append("llm_model")
            if normalized_constraints is not None and (
                identity.get("target_input_constraints_status")
                != constraints_identity["status"]
                or identity.get("target_input_constraints_sha256")
                != constraints_identity["sha256"]
            ):
                identity_mismatches.append("target_input_constraints")
            if post_task_inventory_status != "verified":
                identity_mismatches.append("local_helper_model_inventory")
            if identity.get("harness_generation_requested") is not False:
                identity_mismatches.append("harness_generation_requested")
            if identity.get("harness_model_call_count") != 0:
                identity_mismatches.append("harness_model_call_count")
            if identity.get("llm_seed_generation_enabled") is not False:
                identity_mismatches.append("llm_seed_generation_enabled")
            if identity.get("llm_seed_generation_call_count") != 0:
                identity_mismatches.append("llm_seed_generation_call_count")
            result["identity_check"] = {
                "status": (
                    "mismatch"
                    if identity_mismatches or post_task_inventory_status != "verified"
                    else "no_known_mismatch"
                ),
                "mismatches": identity_mismatches,
            }
            if post_task_inventory_status != "verified":
                result["return_status"] = "failed"
                result["failure_class"] = (
                    "helper_model_inventory_unavailable"
                    if post_task_inventory_status == "unavailable"
                    else "helper_model_identity_changed"
                )
                result["failure_stage"] = failure_stage
            elif identity_mismatches:
                result["return_status"] = "failed"
                result["failure_class"] = "formal_run_identity_mismatch"
            elif return_code != 0 or result.get("task_status") == "failed":
                result["return_status"] = "failed"
                result["failure_class"] = "formal_task_failed"
            elif result.get("execution", {}).get("measurement_status") != "dynamic_observation":
                measurement_status = result.get("execution", {}).get("measurement_status")
                result["return_status"] = "failed"
                result["failure_class"] = (
                    "dynamic_measurement_deferred_by_budget"
                    if measurement_status == "budget_deferred"
                    else "dynamic_measurement_unavailable"
                )
            arm_results[arm] = result
            record.update({
                "status": (
                    "completed" if result["return_status"] == "completed"
                    and return_code == 0 else "failed"
                ),
                "completed_at": datetime.now(timezone.utc).isoformat(),
                "result": result,
            })
        except Exception as exc:  # preserve status without serializing exception content
            result = {
                "return_status": "failed",
                "failure_class": type(exc).__name__,
                "failure_stage": failure_stage,
                "wall_clock_seconds": round(time.perf_counter() - started, 3),
                "artifact_sha256": {},
                "run_identity": {},
            }
            arm_results[arm] = result
            record.update({
                "status": "failed",
                "completed_at": datetime.now(timezone.utc).isoformat(),
                "result": result,
            })
        _atomic_json(manifest_path, manifest)

        if _target_tree_hash(target) != target_hash:
            record["status"] = "failed"
            record["failure_class"] = "target_identity_changed_after_arm"
            manifest["status"] = "failed_target_identity_changed"
            _atomic_json(manifest_path, manifest)
            break
        if record["status"] == "failed":
            manifest["status"] = "failed_arm"
            break

    for arm in arm_order:
        if arm not in arm_results:
            arm_results[arm] = {
                "return_status": "not_started",
                "run_identity": {},
                "artifact_sha256": {},
                "finding_count": None,
            }
            record = next(item for item in manifest["runs"] if item["arm"] == arm)
            record.update({
                "status": "skipped",
                "reason": "an earlier arm failed or target identity changed",
            })

    report_errors: list[str] = []
    for treatment_arm in TREATMENT_ARMS:
        pair_protocol = _pair_protocol(
            experiment_id=experiment_id,
            case_id=case_id,
            prior_status="unseen",
            authorization_status="authorized",
            baseline=arm_results["main_only"],
            treatment=arm_results[treatment_arm],
            treatment_arm=treatment_arm,
            pair_id=f"{case_id}:{treatment_arm}",
            seed=seed,
            rounds=rounds,
            image=image,
            local_helper_model_inventory_sha256=helper_model_inventory_sha256,
        )
        pair_dir = experiment_root / "pairwise"
        pair_dir.mkdir(parents=True, exist_ok=True)
        pair_name = f"main_only-vs-{treatment_arm}"
        protocol_path = pair_dir / f"{pair_name}.protocol.json"
        report_path = pair_dir / f"{pair_name}.report.json"
        _atomic_json(protocol_path, pair_protocol)
        try:
            report = build_experiment_report(pair_protocol)
            _atomic_json(report_path, report)
            manifest["pairwise_reports"][treatment_arm] = {
                "status": "completed",
                "protocol": f"pairwise/{pair_name}.protocol.json",
                "report": f"pairwise/{pair_name}.report.json",
                "causal_comparison_eligible": report["causal_comparison_eligible"],
            }
        except Exception as exc:
            report_errors.append(treatment_arm)
            manifest["pairwise_reports"][treatment_arm] = {
                "status": "failed",
                "protocol": f"pairwise/{pair_name}.protocol.json",
                "failure_class": type(exc).__name__,
            }
            _atomic_json(manifest_path, manifest)

    all_tasks_completed = (
        len(arm_results) == len(ARM_CONFIGS)
        and all(result.get("return_status") == "completed" for result in arm_results.values())
    )
    if all_tasks_completed:
        manifest["status"] = "completed_report_error" if report_errors else "completed"
    manifest["case"]["post_status"] = "consumed"
    reservation["status"] = "consumed"
    reservation["experiment_id"] = experiment_id
    reservation["completed_at"] = datetime.now(timezone.utc).isoformat()
    _atomic_json(reservation_path, reservation)
    _atomic_json(manifest_path, manifest)
    return experiment_root


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--case-id", required=True)
    parser.add_argument(
        "--fresh-case-record", type=Path,
        help="Existing JSON ledger entry; otherwise one is written under output-root/case_records/.",
    )
    parser.add_argument(
        "--fresh-case-confirmed", action="store_true",
        help="Confirm the selected local case is unseen in the project case ledger.",
    )
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument(
        "--authorization-evidence", default="",
        help="Required when auto-writing a case record; cite the local authorization record.",
    )
    parser.add_argument("--rounds", default="60,60,120,960")
    parser.add_argument(
        "--max-total-seconds", type=int,
        default=DEFAULT_TOTAL_BUDGET_CAP_SECONDS,
        help="Maximum combined Task budget across all four arms (default: 4800).",
    )
    parser.add_argument("--random-seed", type=int, required=True)
    parser.add_argument("--image", default=DEFAULT_RESEARCH_IMAGE)
    parser.add_argument(
        "--target-input-constraints", type=Path, default=None,
        help="Bounded local recipe JSON copied into the immutable experiment root and shared by all arms.",
    )
    parser.add_argument("--provider", choices=("deepseek", "glm", "kimi", "ollama"), default="deepseek")
    parser.add_argument("--model", default="")
    parser.add_argument(
        "--execute", action="store_true",
        help="Explicitly authorize dynamic execution of this local target.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        rounds = [int(value.strip()) for value in args.rounds.split(",")]
    except ValueError as exc:
        raise SystemExit("--rounds must be comma-separated integers") from exc
    try:
        if (not 1 <= len(rounds) <= 8
                or any(not 1 <= value <= 3600 for value in rounds)):
            raise ValueError("--rounds requires 1 to 8 budgets in 1..3600")
        if (not 1 <= args.max_total_seconds <= MAX_TOTAL_BUDGET_CAP_SECONDS
                or len(ARM_CONFIGS) * sum(rounds) > args.max_total_seconds):
            raise ValueError("four-arm Task budget exceeds --max-total-seconds")
        if sum(rounds) < MINIMUM_FORMAL_TASK_BUDGET_SECONDS:
            raise ValueError(
                "formal helper ablation needs at least 1200 seconds per Task "
                "to cover the measured initial Episode, target preparation, "
                "model latency and directed-fuzz reserve"
            )
        if not 0 <= args.random_seed <= 0x7FFFFFFF:
            raise ValueError("--random-seed must be in 0..2^31-1")
        base_settings = get_settings()
        helper_inventory = inspect_local_helper_models(base_settings)
        target_input_constraints = None
        if args.target_input_constraints is not None:
            target_input_constraints = load_target_input_constraints(
                args.target_input_constraints,
            )
            target_root = args.target.resolve(strict=True)
            constraints_source = args.target_input_constraints.resolve(strict=True)
            if constraints_source == target_root or target_root in constraints_source.parents:
                raise ValueError(
                    "target input constraints file must be outside the target tree"
                )
        case_record = args.fresh_case_record
        if case_record is None:
            case_record = create_fresh_case_record(
                target=args.target,
                case_id=args.case_id,
                output_root=args.output_root,
                authorization_evidence=args.authorization_evidence,
                fresh_case_confirmed=args.fresh_case_confirmed,
                execute_authorized=args.execute,
            )
        output = run_four_arm_ablation(
            target=args.target,
            case_id=args.case_id,
            fresh_case_record=case_record,
            output_root=args.output_root,
            rounds=rounds,
            total_budget_cap_seconds=args.max_total_seconds,
            seed=args.random_seed,
            image=args.image,
            primary_provider=args.provider,
            primary_model=args.model,
            fresh_case_confirmed=args.fresh_case_confirmed,
            execute_authorized=args.execute,
            target_input_constraints=target_input_constraints,
            base_settings=base_settings,
            helper_model_inventory=helper_inventory,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        raise SystemExit(f"helper ablation not run: {type(exc).__name__}: {exc}") from exc
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
