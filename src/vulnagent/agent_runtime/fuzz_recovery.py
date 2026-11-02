"""Durable handoffs for completed Discovery and FuzzAgent results.

The Discovery receipt closes the gap after the engine has persisted its final
result but before FuzzAgent adapts it. The FuzzAgent receipt closes the later
gap before AgentRuntime commits the READY route cursor. Neither receipt
authorizes replay of an action whose result is unknown.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from vulnagent.contracts import (
    AgentMessageType,
    AgentResult,
    Evidence,
    EvidenceType,
    FuzzResult,
)
from vulnagent.utils.ids import new_evidence_id

_SCHEMA = "fuzz-agent-result-checkpoint/1"
DISCOVERY_FUZZ_RESULT_CHECKPOINT_SCHEMA = "discovery-fuzz-result-checkpoint/1"
FUZZ_RESULT_CHECKPOINT_SOURCE = "agent_runtime.fuzz_result_checkpoint"
_MAX_PAYLOAD_BYTES = 1_000_000


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _evidence_sha256(evidence: Evidence) -> str:
    material = evidence.model_dump(mode="json", exclude={"created_at"})
    return hashlib.sha256(_canonical_bytes(material)).hexdigest()


def restore_discovery_fuzz_result_checkpoint(
    checkpoint: Evidence,
    *,
    task_id: str,
    target_id: str,
    run_id: str,
    evidence_by_id: dict[str, Evidence],
) -> FuzzResult:
    """Restore a persisted Discovery result without repeating its engine run."""
    def invalid(reason: str) -> ValueError:
        return ValueError(f"Discovery Fuzz result checkpoint rejected: {reason}")

    if checkpoint.task_id != task_id or checkpoint.source != "research.discovery":
        raise invalid("checkpoint_task_or_source_mismatch")
    if checkpoint.evidence_type is not EvidenceType.TOOL_RESULT:
        raise invalid("checkpoint_type_invalid")
    data = checkpoint.data
    if (
        not isinstance(data, dict)
        or data.get("schema") != DISCOVERY_FUZZ_RESULT_CHECKPOINT_SCHEMA
        or data.get("stage") != "fuzz_result_checkpoint"
    ):
        raise invalid("checkpoint_schema_invalid")
    if data.get("status") != "available":
        raise invalid("checkpoint_result_unavailable")
    if (
        data.get("task_id") != task_id
        or data.get("target_id") != target_id
        or data.get("run_id") != run_id
    ):
        raise invalid("checkpoint_identity_mismatch")
    payload = data.get("result_payload")
    digest = data.get("result_sha256")
    if not isinstance(payload, dict) or not isinstance(digest, str):
        raise invalid("checkpoint_payload_missing")
    try:
        encoded = _canonical_bytes(payload)
    except (TypeError, ValueError, UnicodeError) as exc:
        raise invalid("checkpoint_payload_not_canonical_json") from exc
    if len(encoded) > _MAX_PAYLOAD_BYTES:
        raise invalid("checkpoint_payload_size_limit")
    if hashlib.sha256(encoded).hexdigest() != digest:
        raise invalid("checkpoint_payload_digest_mismatch")
    if (
        payload.get("schema") != DISCOVERY_FUZZ_RESULT_CHECKPOINT_SCHEMA
        or payload.get("task_id") != task_id
        or payload.get("target_id") != target_id
        or payload.get("run_id") != run_id
    ):
        raise invalid("payload_identity_mismatch")
    raw_result = payload.get("result")
    raw_refs = payload.get("evidence_refs")
    if not isinstance(raw_result, dict) or not isinstance(raw_refs, list):
        raise invalid("result_or_evidence_references_malformed")

    resolved: list[Evidence] = []
    seen: set[str] = set()
    for ref in raw_refs:
        if not isinstance(ref, dict) or set(ref) != {"evidence_id", "sha256"}:
            raise invalid("evidence_reference_malformed")
        evidence_id = ref.get("evidence_id")
        expected_hash = ref.get("sha256")
        if (
            not isinstance(evidence_id, str)
            or not evidence_id
            or evidence_id == checkpoint.evidence_id
            or evidence_id in seen
            or not isinstance(expected_hash, str)
            or re.fullmatch(r"[0-9a-f]{64}", expected_hash) is None
        ):
            raise invalid("evidence_reference_identity_invalid")
        seen.add(evidence_id)
        evidence = evidence_by_id.get(evidence_id)
        if evidence is None or evidence.task_id != task_id:
            raise invalid("referenced_evidence_missing_or_cross_task")
        if _evidence_sha256(evidence) != expected_hash:
            raise invalid("referenced_evidence_digest_mismatch")
        resolved.append(evidence)

    try:
        result = FuzzResult.model_validate({
            **raw_result,
            "evidence": [*resolved, checkpoint],
        })
    except Exception as exc:
        raise invalid("fuzz_result_contract_invalid") from exc
    metadata = result.metadata
    if (
        result.task_id != task_id
        or result.target_id != target_id
        or not isinstance(metadata, dict)
        or metadata.get("run_id") != run_id
        or any(item.task_id != task_id for item in result.evidence)
    ):
        raise invalid("fuzz_result_identity_invalid")
    return result


def create_fuzz_agent_result_checkpoint(
    result: AgentResult,
    *,
    run_id: str,
    request_id: str,
) -> Evidence:
    """Create a bounded result receipt referencing already-persisted Evidence."""
    if re.fullmatch(r"[0-9a-f]{20}", run_id) is None:
        raise ValueError("Fuzz result checkpoint requires a stable Task run ID")
    if not isinstance(request_id, str) or not request_id:
        raise ValueError("Fuzz result checkpoint requires its request message ID")
    if result.agent_name != "fuzz":
        raise ValueError("only FuzzAgent results may use this checkpoint")
    if len(result.messages) != 1:
        raise ValueError("Fuzz result checkpoint requires exactly one result message")
    message = result.messages[0]
    if (
        message.sender != "fuzz"
        or message.message_type is not AgentMessageType.FUZZ_RESULT
        or not isinstance(message.payload, dict)
    ):
        raise ValueError("Fuzz result checkpoint message identity is invalid")
    task_id = result.messages[0].task_id
    if any(message.task_id != task_id for message in result.messages):
        raise ValueError("Fuzz result messages have conflicting Task identities")

    evidence_refs: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in result.evidence:
        if item.task_id != task_id or item.evidence_id in seen:
            raise ValueError("Fuzz result Evidence references are invalid")
        seen.add(item.evidence_id)
        evidence_refs.append({
            "evidence_id": item.evidence_id,
            "sha256": _evidence_sha256(item),
        })
    result_payload = result.model_dump(mode="json", exclude={"evidence"})
    sealed_payload: dict[str, Any] = {
        "schema": _SCHEMA,
        "task_id": task_id,
        "target_id": "",
        "run_id": run_id,
        "request_id": request_id,
        "result": result_payload,
        "evidence_refs": evidence_refs,
    }
    sealed_payload["task_id"] = message.task_id
    fuzz_result = message.payload
    if fuzz_result.get("task_id") != task_id:
        raise ValueError("Fuzz result payload Task identity is invalid")
    target = fuzz_result.get("target_id")
    if not isinstance(target, str) or not target:
        raise ValueError("Fuzz result payload target identity is invalid")
    sealed_payload["target_id"] = target
    result_metadata = fuzz_result.get("metadata")
    task_run = result_metadata.get("task_run_id") if isinstance(result_metadata, dict) else None
    if isinstance(task_run, str) and task_run and task_run != run_id:
        raise ValueError("Fuzz result message run ID does not match checkpoint")
    if set(message.evidence_ids) != seen:
        raise ValueError("Fuzz result message Evidence references do not match result")

    available = True
    reason: str | None = None
    try:
        encoded = _canonical_bytes(sealed_payload)
        if len(encoded) > _MAX_PAYLOAD_BYTES:
            available = False
            reason = "result_payload_size_limit"
    except (TypeError, ValueError, UnicodeError):
        available = False
        reason = "result_payload_not_canonical_json"

    data: dict[str, Any] = {
        "schema": _SCHEMA,
        "status": "available" if available else "unavailable",
        "task_id": sealed_payload["task_id"],
        "target_id": sealed_payload["target_id"],
        "run_id": run_id,
        "request_id": request_id,
    }
    if available:
        data["result_sha256"] = hashlib.sha256(encoded).hexdigest()
        data["result_payload"] = sealed_payload
    else:
        data["reason"] = reason

    return Evidence(
        evidence_id=new_evidence_id(),
        task_id=sealed_payload["task_id"],
        evidence_type=EvidenceType.TOOL_RESULT,
        source=FUZZ_RESULT_CHECKPOINT_SOURCE,
        description=(
            "Identity-bound receipt for a completed FuzzAgent result; it can "
            "close a READY checkpoint commit gap without rerunning the target."
        ),
        data=data,
        reliability=1.0,
        created_by="fuzz",
    )


def restore_fuzz_agent_result(
    checkpoint: Evidence,
    *,
    task_id: str,
    target_id: str,
    run_id: str,
    request_id: str,
    evidence_by_id: dict[str, Evidence],
) -> AgentResult:
    """Validate and reconstruct a completed FuzzAgent result from its receipt."""
    def invalid(reason: str) -> ValueError:
        return ValueError(f"FuzzAgent result checkpoint rejected: {reason}")

    if checkpoint.task_id != task_id or checkpoint.source != FUZZ_RESULT_CHECKPOINT_SOURCE:
        raise invalid("checkpoint_task_or_source_mismatch")
    if checkpoint.evidence_type is not EvidenceType.TOOL_RESULT:
        raise invalid("checkpoint_type_invalid")
    data = checkpoint.data
    if not isinstance(data, dict) or data.get("schema") != _SCHEMA:
        raise invalid("checkpoint_schema_invalid")
    if data.get("status") != "available":
        raise invalid("checkpoint_result_unavailable")
    if (data.get("task_id") != task_id or data.get("target_id") != target_id
            or data.get("run_id") != run_id
            or data.get("request_id") != request_id):
        raise invalid("checkpoint_identity_mismatch")
    payload = data.get("result_payload")
    digest = data.get("result_sha256")
    if not isinstance(payload, dict) or not isinstance(digest, str):
        raise invalid("checkpoint_payload_missing")
    try:
        encoded = _canonical_bytes(payload)
    except (TypeError, ValueError, UnicodeError) as exc:
        raise invalid("checkpoint_payload_not_canonical_json") from exc
    if len(encoded) > _MAX_PAYLOAD_BYTES:
        raise invalid("checkpoint_payload_size_limit")
    if hashlib.sha256(encoded).hexdigest() != digest:
        raise invalid("checkpoint_payload_digest_mismatch")
    if (
        payload.get("schema") != _SCHEMA
        or payload.get("task_id") != task_id
        or payload.get("target_id") != target_id
        or payload.get("run_id") != run_id
        or payload.get("request_id") != request_id
    ):
        raise invalid("payload_identity_mismatch")
    raw_result = payload.get("result")
    raw_refs = payload.get("evidence_refs")
    if not isinstance(raw_result, dict) or not isinstance(raw_refs, list):
        raise invalid("result_or_evidence_references_malformed")

    resolved_evidence: list[Evidence] = []
    seen: set[str] = set()
    for ref in raw_refs:
        if not isinstance(ref, dict) or set(ref) != {"evidence_id", "sha256"}:
            raise invalid("evidence_reference_malformed")
        evidence_id = ref.get("evidence_id")
        expected_hash = ref.get("sha256")
        if (not isinstance(evidence_id, str) or not evidence_id
                or evidence_id in seen
                or not isinstance(expected_hash, str)
                or re.fullmatch(r"[0-9a-f]{64}", expected_hash) is None):
            raise invalid("evidence_reference_identity_invalid")
        seen.add(evidence_id)
        item = evidence_by_id.get(evidence_id)
        if item is None or item.task_id != task_id:
            raise invalid("referenced_evidence_missing_or_cross_task")
        if _evidence_sha256(item) != expected_hash:
            raise invalid("referenced_evidence_digest_mismatch")
        resolved_evidence.append(item)

    try:
        result = AgentResult.model_validate({
            **raw_result,
            "evidence": resolved_evidence,
        })
    except Exception as exc:  # schema details stay internal and bounded
        raise invalid("agent_result_contract_invalid") from exc
    if result.agent_name != "fuzz" or len(result.messages) != 1:
        raise invalid("agent_result_route_invalid")
    if result.verifications or result.reports or result.artifacts:
        raise invalid("agent_result_unauthorized_outputs")
    if any(
        message.task_id != task_id
        or message.sender != "fuzz"
        or message.message_type is not AgentMessageType.FUZZ_RESULT
        or message.payload.get("task_id") != task_id
        or message.payload.get("target_id") != target_id
        for message in result.messages
    ):
        raise invalid("agent_result_message_identity_invalid")
    evidence_ids = {item.evidence_id for item in resolved_evidence}
    if set(result.messages[0].evidence_ids) != evidence_ids:
        raise invalid("agent_result_evidence_reference_mismatch")
    for finding in result.findings:
        if (
            finding.task_id != task_id
            or finding.target_id != target_id
            or finding.source_agent != "fuzz"
            or finding.status.value != "candidate"
            or not finding.evidence_ids
            or not set(finding.evidence_ids).issubset(evidence_ids)
        ):
            raise invalid("agent_result_finding_authority_invalid")
    return result


__all__ = [
    "DISCOVERY_FUZZ_RESULT_CHECKPOINT_SCHEMA",
    "FUZZ_RESULT_CHECKPOINT_SOURCE",
    "create_fuzz_agent_result_checkpoint",
    "restore_discovery_fuzz_result_checkpoint",
    "restore_fuzz_agent_result",
]
