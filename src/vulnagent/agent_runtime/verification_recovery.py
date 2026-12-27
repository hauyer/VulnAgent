"""Identity-bound receipts for completed VerificationAgent results.

The receipt closes only the gap after VerificationAgent has returned a complete
result and its Evidence has been persisted, but before AgentRuntime commits the
READY route cursor. It never authorizes rerunning an interrupted verifier.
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
    FINAL_VULNERABILITY_STATUSES,
    VerificationResult,
    VulnerabilityCandidate,
)
from vulnagent.utils.ids import new_evidence_id

_SCHEMA = "verification-agent-result-checkpoint/1"
VERIFICATION_RESULT_CHECKPOINT_SOURCE = (
    "agent_runtime.verification_result_checkpoint"
)
_MAX_PAYLOAD_BYTES = 1_000_000
_FINAL_STATUSES = FINAL_VULNERABILITY_STATUSES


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


def candidate_set_sha256(findings: list[VulnerabilityCandidate]) -> str:
    """Hash the exact ordered candidate snapshot presented to Verification."""
    material = [item.model_dump(mode="json") for item in findings]
    return hashlib.sha256(_canonical_bytes(material)).hexdigest()


def create_verification_agent_result_checkpoint(
    result: AgentResult,
    *,
    target_id: str,
    run_id: str,
    request_id: str,
    input_findings: list[VulnerabilityCandidate],
    input_evidence: list[Evidence],
) -> Evidence:
    """Seal a completed VerificationAgent result after validating its shape."""
    if re.fullmatch(r"[0-9a-f]{20}", run_id) is None:
        raise ValueError("Verification result checkpoint requires a stable Task run ID")
    if not isinstance(request_id, str) or not request_id:
        raise ValueError("Verification result checkpoint requires its request message ID")
    try:
        input_candidate_sha256 = candidate_set_sha256(input_findings)
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ValueError(
            "Verification result checkpoint requires a canonical candidate snapshot"
        ) from exc
    if result.agent_name != "verification" or not result.success:
        raise ValueError("only successful VerificationAgent results may be checkpointed")
    if result.reports or result.artifacts or result.error is not None:
        raise ValueError("Verification result checkpoint contains unauthorized outputs")
    if len(result.messages) != 1:
        raise ValueError("Verification result checkpoint requires exactly one result message")
    message = result.messages[0]
    if (
        message.sender != "verification"
        or message.receiver != "reviewer"
        or message.message_type is not AgentMessageType.VERIFICATION_RESULT
        or not isinstance(message.payload, dict)
    ):
        raise ValueError("Verification result checkpoint message identity is invalid")
    task_id = message.task_id
    if any(item.task_id != task_id for item in result.messages):
        raise ValueError("Verification result messages have conflicting Task identities")

    input_evidence_refs: list[dict[str, str]] = []
    input_ids: set[str] = set()
    for item in input_evidence:
        if item.task_id != task_id or item.evidence_id in input_ids:
            raise ValueError("Verification input Evidence references are invalid")
        input_ids.add(item.evidence_id)
        input_evidence_refs.append({
            "evidence_id": item.evidence_id,
            "sha256": _evidence_sha256(item),
        })

    finding_by_id = {item.vulnerability_id: item for item in result.findings}
    verdict_by_id = {item.vulnerability_id: item for item in result.verifications}
    if len(finding_by_id) != len(result.findings) or len(verdict_by_id) != len(result.verifications):
        raise ValueError("Verification result contains duplicate candidate identities")
    if finding_by_id.keys() != verdict_by_id.keys():
        raise ValueError("Verification findings and verdicts do not match")
    input_candidate_ids = {item.vulnerability_id for item in input_findings}
    if not finding_by_id.keys() <= input_candidate_ids:
        raise ValueError("Verification result contains a candidate absent from its input")
    for candidate_id, finding in finding_by_id.items():
        verdict = verdict_by_id[candidate_id]
        if (
            finding.task_id != task_id
            or finding.target_id != target_id
            or finding.status not in _FINAL_STATUSES
            or verdict.task_id != task_id
            or verdict.status is not finding.status
        ):
            raise ValueError("Verification result candidate/verdict identity is invalid")
    expected_statuses = {
        item.vulnerability_id: item.status.value for item in result.findings
    }
    if message.payload.get("statuses") != expected_statuses:
        raise ValueError("Verification result message statuses do not match findings")

    evidence_refs: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in result.evidence:
        if item.task_id != task_id or item.evidence_id in seen:
            raise ValueError("Verification result Evidence references are invalid")
        seen.add(item.evidence_id)
        evidence_refs.append({
            "evidence_id": item.evidence_id,
            "sha256": _evidence_sha256(item),
        })
    if set(message.evidence_ids) != seen:
        raise ValueError("Verification message Evidence references do not match result")
    available_ids = input_ids | seen
    if any(
        not set(finding.evidence_ids).issubset(available_ids)
        or not set(verdict_by_id[finding.vulnerability_id].evidence_ids).issubset(
            available_ids,
        )
        for finding in result.findings
    ):
        raise ValueError("Verification result references unavailable Evidence")

    sealed_payload: dict[str, Any] = {
        "schema": _SCHEMA,
        "task_id": task_id,
        "target_id": target_id,
        "run_id": run_id,
        "request_id": request_id,
        "input_candidate_sha256": input_candidate_sha256,
        "input_evidence_refs": input_evidence_refs,
        "result": result.model_dump(mode="json", exclude={"evidence"}),
        "evidence_refs": evidence_refs,
    }
    status = "available"
    reason = None
    try:
        encoded = _canonical_bytes(sealed_payload)
        if len(encoded) > _MAX_PAYLOAD_BYTES:
            status = "unavailable"
            reason = "result_payload_size_limit"
    except (TypeError, ValueError, UnicodeError):
        status = "unavailable"
        reason = "result_payload_not_canonical_json"

    data: dict[str, Any] = {
        "schema": _SCHEMA,
        "stage": "verification_result_checkpoint",
        "status": status,
        "task_id": task_id,
        "target_id": target_id,
        "run_id": run_id,
        "request_id": request_id,
        "input_candidate_sha256": input_candidate_sha256,
    }
    if status == "available":
        data["result_sha256"] = hashlib.sha256(encoded).hexdigest()
        data["result_payload"] = sealed_payload
    else:
        data["reason"] = reason
    return Evidence(
        evidence_id=new_evidence_id(),
        task_id=task_id,
        evidence_type=EvidenceType.TOOL_RESULT,
        source=VERIFICATION_RESULT_CHECKPOINT_SOURCE,
        description=(
            "Identity-bound receipt for a completed VerificationAgent result; "
            "it can continue report routing without rerunning the verifier."
        ),
        data=data,
        reliability=1.0,
        created_by="verification",
    )


def restore_verification_agent_result(
    checkpoint: Evidence,
    *,
    task_id: str,
    target_id: str,
    run_id: str,
    request_id: str,
    input_findings: list[VulnerabilityCandidate],
    evidence_by_id: dict[str, Evidence],
) -> AgentResult:
    """Validate and reconstruct a completed result without verifier execution."""

    def invalid(reason: str) -> ValueError:
        return ValueError(f"VerificationAgent result checkpoint rejected: {reason}")

    if checkpoint.task_id != task_id or checkpoint.source != VERIFICATION_RESULT_CHECKPOINT_SOURCE:
        raise invalid("checkpoint_task_or_source_mismatch")
    if checkpoint.evidence_type is not EvidenceType.TOOL_RESULT:
        raise invalid("checkpoint_type_invalid")
    data = checkpoint.data
    if (
        not isinstance(data, dict)
        or data.get("schema") != _SCHEMA
        or data.get("stage") != "verification_result_checkpoint"
        or data.get("status") != "available"
    ):
        raise invalid("checkpoint_schema_or_status_invalid")
    expected_input_hash = candidate_set_sha256(input_findings)
    if (
        data.get("task_id") != task_id
        or data.get("target_id") != target_id
        or data.get("run_id") != run_id
        or data.get("request_id") != request_id
        or data.get("input_candidate_sha256") != expected_input_hash
    ):
        raise invalid("checkpoint_identity_or_input_mismatch")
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
        or payload.get("input_candidate_sha256") != expected_input_hash
    ):
        raise invalid("payload_identity_or_input_mismatch")
    raw_result = payload.get("result")
    raw_refs = payload.get("evidence_refs")
    raw_input_refs = payload.get("input_evidence_refs")
    if (
        not isinstance(raw_result, dict)
        or not isinstance(raw_refs, list)
        or not isinstance(raw_input_refs, list)
    ):
        raise invalid("result_or_evidence_references_malformed")

    def resolve_refs(
        refs: list[Any],
        *,
        allow_seen: set[str] | None = None,
    ) -> tuple[list[Evidence], set[str]]:
        resolved_items: list[Evidence] = []
        seen_ids: set[str] = set()
        for ref in refs:
            if not isinstance(ref, dict) or set(ref) != {"evidence_id", "sha256"}:
                raise invalid("evidence_reference_malformed")
            evidence_id = ref.get("evidence_id")
            expected_hash = ref.get("sha256")
            if (
                not isinstance(evidence_id, str)
                or not evidence_id
                or evidence_id in seen_ids
                or (allow_seen is not None and evidence_id in allow_seen)
                or not isinstance(expected_hash, str)
                or re.fullmatch(r"[0-9a-f]{64}", expected_hash) is None
            ):
                raise invalid("evidence_reference_identity_invalid")
            seen_ids.add(evidence_id)
            item = evidence_by_id.get(evidence_id)
            if item is None or item.task_id != task_id:
                raise invalid("referenced_evidence_missing_or_cross_task")
            if _evidence_sha256(item) != expected_hash:
                raise invalid("referenced_evidence_digest_mismatch")
            resolved_items.append(item)
        return resolved_items, seen_ids

    _resolved_input, input_seen = resolve_refs(raw_input_refs)
    resolved, seen = resolve_refs(raw_refs, allow_seen=input_seen)

    try:
        result = AgentResult.model_validate({
            **raw_result,
            "evidence": resolved,
        })
    except Exception as exc:
        raise invalid("agent_result_contract_invalid") from exc
    if (
        result.agent_name != "verification"
        or not result.success
        or result.error is not None
        or len(result.messages) != 1
        or result.reports
        or result.artifacts
    ):
        raise invalid("agent_result_route_or_authority_invalid")
    message = result.messages[0]
    if (
        message.task_id != task_id
        or message.sender != "verification"
        or message.receiver != "reviewer"
        or message.message_type is not AgentMessageType.VERIFICATION_RESULT
        or not isinstance(message.payload, dict)
    ):
        raise invalid("agent_result_message_identity_invalid")

    input_ids = {item.vulnerability_id for item in input_findings}
    finding_ids = [item.vulnerability_id for item in result.findings]
    verdict_ids = [item.vulnerability_id for item in result.verifications]
    if (
        len(set(finding_ids)) != len(finding_ids)
        or set(finding_ids) != set(verdict_ids)
        or not set(finding_ids).issubset(input_ids)
    ):
        raise invalid("candidate_or_verdict_identity_invalid")
    verdict_by_id: dict[str, VerificationResult] = {
        item.vulnerability_id: item for item in result.verifications
    }
    available_evidence_ids = input_seen | seen
    for finding in result.findings:
        verdict = verdict_by_id[finding.vulnerability_id]
        if (
            finding.task_id != task_id
            or finding.target_id != target_id
            or finding.status not in _FINAL_STATUSES
            or verdict.task_id != task_id
            or verdict.status is not finding.status
            or not finding.evidence_ids
            or not set(finding.evidence_ids).issubset(available_evidence_ids)
            or not set(verdict.evidence_ids).issubset(available_evidence_ids)
        ):
            raise invalid("candidate_evidence_or_status_authority_invalid")
    expected_statuses = {
        item.vulnerability_id: item.status.value for item in result.findings
    }
    if message.payload.get("statuses") != expected_statuses:
        raise invalid("message_statuses_do_not_match_findings")
    if set(message.evidence_ids) != seen:
        raise invalid("message_evidence_references_do_not_match_result")
    return result


__all__ = [
    "VERIFICATION_RESULT_CHECKPOINT_SOURCE",
    "candidate_set_sha256",
    "create_verification_agent_result_checkpoint",
    "restore_verification_agent_result",
]
