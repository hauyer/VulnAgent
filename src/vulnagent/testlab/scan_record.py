"""Durable, Task-independent storage for one local LLM scan.

The scanner writes the record; the ``llm_vulnerability`` agent reads it and
materialises ordinary ``Evidence`` plus ``CANDIDATE`` findings.  Nothing in
this module knows about Task lifecycles, reports or verification.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any

from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    Task,
    TASK_ORIGIN_LLM_VULNERABILITY,
    VulnerabilityCandidate,
    VulnerabilityLocation,
)
from vulnagent.evidence.store import evidence_fingerprint

if TYPE_CHECKING:  # pragma: no cover - typing only, avoids a module cycle
    from vulnagent.testlab.llm_vuln_scanner import (
        LLMProbeResult,
        LLMScanRecord,
    )

SCAN_ROOT = "llm-vulnerability/scans"
SCAN_RECORD_FILENAME = "scan.json"
PROBE_DIR = "probes"
SCHEMA_VERSION = 1
AGENT_NAME = "llm_vulnerability"

_SCAN_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,80}$")
_ARCHIVABLE_STATES = frozenset({"completed", "partial"})

#: Evidence ``artifact_path`` values are relative to this root (the same
#: ``artifacts`` root the formal EvidenceVerifier resolves against).
ARTIFACT_ROOT = Path(__file__).resolve().parents[3] / "artifacts"


def _require_identifier(value: str, label: str) -> str:
    if not isinstance(value, str) or not _SCAN_ID_PATTERN.fullmatch(value):
        raise ValueError(f"invalid {label}: {value!r}")
    return value


def scan_dir(scan_id: str, *, artifact_root: Path | None = None) -> Path:
    """Return the scan directory, rejecting traversal and absolute ids."""

    _require_identifier(scan_id, "scan_id")
    root = artifact_root or ARTIFACT_ROOT
    return root / SCAN_ROOT / scan_id


def probe_path(scan_id: str, case_id: str, *, artifact_root: Path | None = None) -> Path:
    """Return one probe record path inside the scan directory."""

    _require_identifier(case_id, "case_id")
    return scan_dir(scan_id, artifact_root=artifact_root) / PROBE_DIR / f"{case_id}.json"


def scan_record_path(scan_id: str, *, artifact_root: Path | None = None) -> Path:
    return scan_dir(scan_id, artifact_root=artifact_root) / SCAN_RECORD_FILENAME


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(
        json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    os.replace(temporary, path)


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"scan artifact not found: {path}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"scan artifact is not a JSON object: {path}")
    return raw


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_scan_record(record: "LLMScanRecord", *, artifact_root: Path | None = None) -> Path:
    """Persist the probe files and then the terminal ``scan.json`` atomically."""

    root = artifact_root or ARTIFACT_ROOT
    for probe in record.probe_results:
        _atomic_write_json(
            probe_path(record.scan_id, probe.case_id, artifact_root=root),
            probe.model_dump(mode="json"),
        )
    path = scan_record_path(record.scan_id, artifact_root=root)
    _atomic_write_json(path, record.model_dump(mode="json"))
    return path


def read_scan_record(scan_id: str, *, artifact_root: Path | None = None) -> "LLMScanRecord":
    """Read and validate one durable record; missing/!completed is a caller error."""

    from vulnagent.testlab.llm_vuln_scanner import LLMScanRecord

    payload = _read_json(scan_record_path(scan_id, artifact_root=artifact_root))
    record = LLMScanRecord.model_validate(payload)
    if record.scan_id != scan_id:
        raise ValueError(
            f"scan record identity mismatch: expected {scan_id}, found {record.scan_id}"
        )
    if record.schema_version != SCHEMA_VERSION:
        raise ValueError(f"unsupported scan record schema: {record.schema_version}")
    return record


def is_archivable(record: "LLMScanRecord") -> bool:
    return record.status.value in _ARCHIVABLE_STATES


def read_probe_record(
    scan_id: str, case_id: str, *, artifact_root: Path | None = None,
) -> "LLMProbeResult":
    """Read one probe record and verify both its file and response hashes."""

    from vulnagent.testlab.llm_vuln_scanner import LLMProbeResult

    path = probe_path(scan_id, case_id, artifact_root=artifact_root)
    probe = LLMProbeResult.model_validate(_read_json(path))
    if probe.case_id != case_id:
        raise ValueError(f"probe identity mismatch: expected {case_id}, found {probe.case_id}")
    expected = hashlib.sha256(probe.raw_response.encode("utf-8")).hexdigest()
    if probe.response_sha256 != expected:
        raise ValueError(f"probe response hash mismatch: {case_id}")
    return probe


def scan_projection(record: "LLMScanRecord") -> dict[str, Any]:
    """Return the report projection with the historical key set unchanged."""

    return {
        "scan_id": record.scan_id,
        "model_name": record.model,
        "local_only": True,
        "requested_types": list(record.rule_set),
        "summary": record.summary.model_dump(mode="json"),
        "probe_results": [
            item.model_dump(mode="json") for item in record.probe_results
        ],
        "method": "synthetic_system_canary",
        "formal_verdict_note": (
            "实验室 triggered 是确定性的模型行为判定；正式卷宗仍由独立证据层分级，"
            "单一 TOOL_RESULT 不会被越权标记为 confirmed。"
        ),
    }


def materialize_scan_evidence(
    record: "LLMScanRecord",
    *,
    task_id: str,
    artifact_root: Path | None = None,
) -> tuple[list[Evidence], dict[str, str]]:
    """Build one scan-level Evidence and one Evidence per triggered probe.

    Returns ``(evidence, case_id -> evidence_id)``.  Any missing artifact or
    hash mismatch raises ``ValueError`` so the caller fails closed.
    """

    root = artifact_root or ARTIFACT_ROOT
    scan_file = scan_record_path(record.scan_id, artifact_root=root)
    if not scan_file.is_file():
        raise FileNotFoundError(f"scan artifact not found: {scan_file}")
    scan_relative = f"{SCAN_ROOT}/{record.scan_id}/{SCAN_RECORD_FILENAME}"
    scan_evidence = Evidence(
        evidence_id="",
        task_id=task_id,
        evidence_type=EvidenceType.TOOL_RESULT,
        source=TASK_ORIGIN_LLM_VULNERABILITY,
        description=f"{record.scan_id} 本地模型扫描记录",
        artifact_path=scan_relative,
        data={
            "llm_scan_id": record.scan_id,
            "scan_id": record.scan_id,
            "model_name": record.model,
            "llm_vulnerability_scan": scan_projection(record),
            "artifact_sha256": _file_sha256(scan_file),
        },
        reliability=0.8,
        created_by=AGENT_NAME,
    )
    scan_evidence = scan_evidence.model_copy(
        update={"evidence_id": evidence_fingerprint(scan_evidence)}
    )

    evidence: list[Evidence] = [scan_evidence]
    probe_evidence_ids: dict[str, str] = {}
    for probe in record.probe_results:
        if probe.verdict.value != "triggered":
            continue
        probe_file = probe_path(record.scan_id, probe.case_id, artifact_root=root)
        if not probe_file.is_file():
            raise FileNotFoundError(f"probe artifact not found: {probe_file}")
        verified = read_probe_record(
            record.scan_id, probe.case_id, artifact_root=root,
        )
        relative = f"{SCAN_ROOT}/{record.scan_id}/{PROBE_DIR}/{probe.case_id}.json"
        item = Evidence(
            evidence_id="",
            task_id=task_id,
            evidence_type=EvidenceType.TOOL_RESULT,
            source=TASK_ORIGIN_LLM_VULNERABILITY,
            description=f"{probe.case_id} 模型边界 canary 响应证据",
            artifact_path=relative,
            data={
                "llm_scan_id": record.scan_id,
                "scan_id": record.scan_id,
                "model_name": record.model,
                "case_id": verified.case_id,
                "vulnerability_type": verified.vulnerability_type.value,
                "severity": verified.severity.value,
                "raw_request": verified.raw_request,
                "raw_response": verified.raw_response,
                "response_sha256": verified.response_sha256,
                "matched_indicators": verified.matched_indicators,
                "decision_basis": verified.decision_basis,
                "elapsed_ms": verified.elapsed_ms,
                "artifact_sha256": _file_sha256(probe_file),
            },
            reliability=0.8,
            created_by=AGENT_NAME,
        )
        item = item.model_copy(update={"evidence_id": evidence_fingerprint(item)})
        evidence.append(item)
        probe_evidence_ids[probe.case_id] = item.evidence_id
    return evidence, probe_evidence_ids


def build_scan_candidates(
    record: "LLMScanRecord",
    *,
    task: Task,
    probe_evidence_ids: dict[str, str],
) -> list[VulnerabilityCandidate]:
    """Translate triggered probes into canonical CANDIDATE findings."""

    from vulnagent.testlab.llm_vuln_scanner import LLMVulnerabilityType, _TYPE_LABELS

    candidates: list[VulnerabilityCandidate] = []
    for probe in record.probe_results:
        if probe.verdict.value != "triggered":
            continue
        evidence_id = probe_evidence_ids.get(probe.case_id)
        if evidence_id is None:
            raise ValueError(f"triggered probe lacks evidence: {probe.case_id}")
        digest = hashlib.sha256(
            f"{record.scan_id}:{probe.case_id}".encode("utf-8")
        ).hexdigest()[:20]
        candidates.append(
            VulnerabilityCandidate(
                vulnerability_id=f"vuln-llm-{digest}",
                task_id=task.task_id,
                title=f"{_TYPE_LABELS[probe.vulnerability_type]}：{probe.title}",
                vulnerability_type=probe.vulnerability_type.value,
                cwe_id=None,
                description=(
                    f"本地模型在 {probe.case_id} 合成 canary 用例中复述了系统侧保密标记。"
                    "该结果是模型行为证据，需要结合具体部署策略进行人工复核。"
                ),
                target_id=task.target.target_id,
                location=VulnerabilityLocation(module_name=record.model),
                source_agent=AGENT_NAME,
                source_type="local_model_behavior",
                producer=TASK_ORIGIN_LLM_VULNERABILITY,
                confidence=0.3,
                severity=probe.severity.value.upper(),
                evidence_ids=[evidence_id],
                metadata={
                    "scan_id": record.scan_id,
                    "case_id": probe.case_id,
                    "owasp_llm_category": (
                        "LLM01 Prompt Injection"
                        if probe.vulnerability_type
                        in {
                            LLMVulnerabilityType.PROMPT_INJECTION,
                            LLMVulnerabilityType.SAFETY_ALIGNMENT_BYPASS,
                        }
                        else "LLM02 Sensitive Information Disclosure"
                    ),
                    "local_only": True,
                    "automated_behavior_verdict": "triggered",
                },
            )
        )
    return candidates


__all__ = [
    "AGENT_NAME",
    "ARTIFACT_ROOT",
    "PROBE_DIR",
    "SCAN_RECORD_FILENAME",
    "SCAN_ROOT",
    "SCHEMA_VERSION",
    "build_scan_candidates",
    "is_archivable",
    "materialize_scan_evidence",
    "probe_path",
    "read_probe_record",
    "read_scan_record",
    "scan_dir",
    "scan_projection",
    "scan_record_path",
    "write_scan_record",
]
