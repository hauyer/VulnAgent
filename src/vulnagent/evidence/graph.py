"""Build a small, serialisable evidence graph from public contracts only."""

from __future__ import annotations

from typing import Any

from vulnagent.contracts import Evidence, VerificationResult, VulnerabilityCandidate


def build_evidence_graph(
    findings: list[VulnerabilityCandidate],
    evidence: list[Evidence],
    verifications: list[VerificationResult],
) -> dict[str, list[dict[str, Any]]]:
    """Create display-ready nodes and edges without interpreting analyzer objects."""
    evidence_by_id = {item.evidence_id: item for item in evidence}
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, str]] = []

    for finding in findings:
        finding_node = f"finding:{finding.vulnerability_id}"
        nodes.append({"id": finding_node, "kind": "finding", "label": finding.title})
        for evidence_id in finding.evidence_ids:
            _append_evidence_edge(nodes, edges, evidence_by_id, finding_node, evidence_id, "supported_by")

    for verification in verifications:
        verification_node = f"verification:{verification.vulnerability_id}"
        nodes.append({"id": verification_node, "kind": "verification", "label": verification.status.value})
        edges.append({"from": f"finding:{verification.vulnerability_id}", "to": verification_node, "kind": "verified_by"})
        for evidence_id in verification.evidence_ids:
            _append_evidence_edge(nodes, edges, evidence_by_id, verification_node, evidence_id, "based_on")

    return {"nodes": nodes, "edges": edges}


def build_layered_evidence_view(
    findings: list[VulnerabilityCandidate],
    evidence: list[Evidence],
    verifications: list[VerificationResult],
) -> dict[str, Any]:
    """Build a three-layer (Title -> Summary -> Evidence) view from public contracts."""
    graph = build_evidence_graph(findings, evidence, verifications)
    evidence_by_id = {item.evidence_id: item for item in evidence}
    layer1_titles: list[dict[str, Any]] = []
    layer2_summaries: list[dict[str, Any]] = []
    layer3_evidence_index: dict[str, dict[str, Any]] = {}

    for finding in findings:
        fid = f"finding:{finding.vulnerability_id}"
        layer1_titles.append({
            "id": fid,
            "kind": "finding",
            "title": finding.title[:140],
            "status": finding.status.value,
            "severity": finding.severity,
        })
        layer2_summaries.append({
            "id": fid,
            "kind": "finding",
            "summary": (finding.description or finding.title)[:400],
            "cwe_id": finding.cwe_id,
            "evidence_ids": list(finding.evidence_ids),
        })

    for verification in verifications:
        vid = f"verification:{verification.vulnerability_id}"
        layer1_titles.append({
            "id": vid,
            "kind": "verification",
            "title": f"Verification {verification.status.value}",
            "status": verification.status.value,
        })
        layer2_summaries.append({
            "id": vid,
            "kind": "verification",
            "summary": (verification.rationale or "")[:400],
            "confidence": round(float(verification.confidence), 3),
            "evidence_ids": list(verification.evidence_ids),
        })

    for eid, item in evidence_by_id.items():
        layer3_evidence_index[eid] = {
            "evidence_id": eid,
            "evidence_type": item.evidence_type.value,
            "source": item.source,
            "description": (item.description or "")[:240],
            "artifact_path": item.artifact_path,
            "reliability": item.reliability,
        }

    return {
        "schema": "layered-evidence-view/1",
        "layer1_titles": layer1_titles,
        "layer2_summaries": layer2_summaries,
        "layer3_evidence_index": layer3_evidence_index,
        "edges": graph["edges"],
    }


def _append_evidence_edge(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, str]],
    evidence_by_id: dict[str, Evidence],
    parent: str,
    evidence_id: str,
    relation: str,
) -> None:
    evidence = evidence_by_id.get(evidence_id)
    if evidence is None:
        return
    node_id = f"evidence:{evidence_id}"
    if not any(node["id"] == node_id for node in nodes):
        nodes.append({"id": node_id, "kind": "evidence", "label": evidence.evidence_type.value, "source": evidence.source})
    edges.append({"from": parent, "to": node_id, "kind": relation})
