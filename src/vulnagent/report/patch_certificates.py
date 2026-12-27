"""Reconcile read-only patch records without inferring recency from filenames."""
from __future__ import annotations

from collections import defaultdict
from copy import deepcopy
import hashlib
import json
from typing import Any

from vulnagent.utils.patch_acceptance import (
    classify_stress_evidence,
    evaluate_unified_patch_acceptance,
    resolve_missing_originals,
)
from vulnagent.utils.patch_review import patch_review, sha256_identity
from vulnagent.utils.repair_quality import attach_repair_quality

_PROJECTION_POLICY = "patch-review/2"
_DEGRADED_BINDING_ERROR = "inconsistent_or_unbound_projection"
_ACCEPTANCE_PROJECTION = "acceptance-projection/1"


def _missing_originals(row: dict[str, Any]) -> list[str]:
    """List original artifacts a consumer cannot re-open from this record."""
    return list(resolve_missing_originals(row))


def _strict_verified(row: dict[str, Any]) -> bool:
    """Single canonical P3 strict acceptance verdict shared across entrypoints."""
    if row.get("verified") is not True:
        return False
    acceptance = evaluate_unified_patch_acceptance(row)
    if not acceptance.strict_verified:
        return False
    missing = set(acceptance.missing_originals)
    return not missing.intersection({
        "behavior_receipt",
        "observation_input",
        "observation_output",
        "observation_log",
        "receipt_build_match",
        "stress_test",
    })


def _acceptance_projection(row: dict[str, Any]) -> dict[str, Any]:
    """Separate what was claimed historically from what the current policy proves."""
    acceptance = evaluate_unified_patch_acceptance(row)
    missing = list(acceptance.missing_originals)
    verified = row.get("verified") is True
    strict_ok = _strict_verified(row)
    stress_ev = classify_stress_evidence(row)
    return {
        "schema": _ACCEPTANCE_PROJECTION,
        "historical_claim": {
            "recorded_verified": row.get("recorded_verified") is True,
            "recorded_fix_validated": row.get("recorded_fix_validated") is True,
        },
        "current_acceptance": {
            "review_status": row.get("review_status", "unverified"),
            "verified": verified,
            "fix_validated": row.get("fix_validated") is True,
            # Unified strict P3 gate: requires verified behavior receipt,
            # build/receipt identity match, clean LSan, semantic audit, and
            # clean patch-stress verdict.  Missing/unavailable stress stays
            # visible in ``missing_originals`` and never promotes to strict.
            "strict_verified": strict_ok,
            "stress_status": stress_ev.status,
            "stress_binding_strength": stress_ev.binding_strength,
            "behavior_validation_tier": acceptance.behavior_validation_tier,
            "reasons": list(row.get("review_reasons") or []),
        },
        "unified_acceptance": acceptance.as_dict(),
        "missing_originals": missing,
    }



def _consistent_counts(block: dict[str, Any]) -> bool:
    """Whether a stored projection's own counters agree with its rows.

    This only proves the projection is internally consistent.  Real provenance
    still has to be re-derived from the formal context/Evidence identity.
    """
    rows = block.get("certificates")
    if not isinstance(rows, list):
        return False
    if not all(isinstance(row, dict) for row in rows):
        return False

    seen: set[str] = set()
    winners: set[str] = set()
    for row in rows:
        record_id = sha256_identity(row.get("record_id"))
        if not record_id or record_id in seen:
            return False
        seen.add(record_id)

        verified = row.get("review_status") == "verified"
        if (row.get("verified") is not verified
                or row.get("fix_validated") is not verified):
            return False
        if verified:
            if row.get("recorded_verified") is not True:
                return False
            if row.get("binding_error") or row.get("conflicting_records"):
                return False
            status, _ = patch_review(row)
            if status != "verified":
                return False
            candidate = row.get("candidate_id")
            if not isinstance(candidate, str) or not candidate.strip():
                return False
            winners.add(candidate.strip())

    expected = {
        "count": len(rows),
        "verified_count": sum(1 for row in rows if row["verified"]),
        "fix_validated_count": sum(1 for row in rows if row["verified"]),
        "verified_candidate_count": len(winners),
        "partial_count": sum(
            1 for row in rows if row.get("review_status") == "partial"),
        "historical_verified_count": sum(
            1 for row in rows if row.get("recorded_verified") is True),
    }
    if not all(
        type(block.get(key)) is int and block[key] == value
        for key, value in expected.items()
    ):
        return False
    if block.get("strict_verified_count") is not None:
        strict = sum(1 for row in rows if _strict_verified(row))
        if (
            type(block.get("strict_verified_count")) is not int
            or block["strict_verified_count"] != strict
        ):
            return False
    return True


def read_patch_block(block: dict[str, Any]) -> dict[str, Any]:
    """Read a stored patch projection conservatively, on a copy.

    A projection whose counters contradict its own rows is not trusted: its
    records are re-projected as unbound evidence, so an inflated
    ``verified_count`` can never reach a report, API or CLI consumer.
    """
    if (block.get("policy") == _PROJECTION_POLICY
            and _consistent_counts(block)):
        result = deepcopy(block)
        for row in result["certificates"]:
            row["acceptance_projection"] = _acceptance_projection(row)
        attach_repair_quality(result["certificates"])
        result.setdefault("missing_original_count", sum(
            1 for row in result["certificates"]
            if row["acceptance_projection"]["missing_originals"]
        ))
        result.setdefault("strict_verified_count", sum(
            1 for row in result["certificates"]
            if row["acceptance_projection"]["current_acceptance"]["strict_verified"]
        ))
        return result

    records = block.get("certificates")
    rows: list[dict[str, Any]] = []
    if isinstance(records, list):
        for record in records:
            if not isinstance(record, dict):
                continue
            row = deepcopy(record)
            # Keep whatever the record historically declared; only the current
            # verdict is withheld until the projection is re-derived.
            row["binding_error"] = _DEGRADED_BINDING_ERROR
            rows.append(row)

    result = project_certificates(rows, source="historical_projection")
    result["reason"] = (
        f"{result['reason']}; stored projection counters were not reconcilable"
    ).lstrip("; ")
    result["projection_valid"] = False
    result["projection_policy"] = _PROJECTION_POLICY
    result["original_record_count"] = len(records) if isinstance(records, list) else 0
    result["original_source"] = block.get("source")
    return result


def project_certificates(records: list[dict[str, Any]], *, source: str) -> dict[str, Any]:
    """Count each patch/input/baseline once. Keep attempts and conflicting facts."""
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
    unique: dict[str, dict[str, Any]] = {}
    for raw in records:
        identity = raw.get("candidate_id")
        candidate = identity.strip() if isinstance(identity, str) else ""
        item = dict(raw)
        item.pop("repair_quality", None)
        item["target"] = candidate
        # Paths and previews are locations, not independent observations.
        basis = {k: v for k, v in item.items() if k not in {
            "round", "certificate_path", "logs", "diff_preview", "diff_source", "stress_source", "evidence_id",
        }}
        digest = hashlib.sha256(json.dumps(basis, sort_keys=True).encode()).hexdigest()
        if digest in unique:
            continue
        unique[digest] = item
        status, reasons = patch_review(item)
        # A re-read projection keeps the verification an earlier pass declared;
        # only the current verdict is recomputed below.
        declared_verified = item.get("recorded_verified")
        if type(declared_verified) is not bool:
            declared_verified = item.get("verified") is True
        declared_fix = item.get("fix_validated")
        if type(declared_fix) is not bool:
            declared_fix = declared_verified
        item.update(
            record_id=digest, recorded_verified=declared_verified,
            recorded_fix_validated=declared_fix,
            review_status=status, review_reasons=reasons,
            verified=False, fix_validated=False,
        )
        key = (candidate, *(sha256_identity(item.get(k)) for k in (
            "poc_sha256", "vuln_build_sha256", "patch_sha256",
        )))
        if not all(key) or item.get("binding_error") or item.get("simulated", False) is not False:
            item["review_status"] = "unverified"
            item["review_reasons"].append(item.get("binding_error") or "unbound_or_simulated")
            continue
        groups[key].append(item)

    for group in groups.values():
        builds = {sha256_identity(r.get("patched_build_sha256")) for r in group}
        builds.discard("")
        positives = [r for r in group if r["review_status"] in ("verified", "partial")]
        negative = [r for r in group if r["review_status"] == "rejected"]
        # Incomplete legacy approvals cannot override a disproof. Disagreeing
        # complete records need adjudication rather than a last-file-wins rule.
        if negative or len(builds) > 1 or any(
            r["recorded_verified"] is False for r in group
        ):
            for item in group:
                if item["recorded_verified"]:
                    item["review_status"] = "conflict"
                    item["review_reasons"].append("conflicting_recheck_or_build")
                    item["conflicting_records"] = [r["record_id"] for r in group if r is not item]
            continue
        if not positives:
            continue
        best = min(positives, key=lambda r: (r["review_status"] != "verified", r["record_id"]))
        for item in positives:
            if item is best:
                item["verified"] = item["fix_validated"] = item["review_status"] == "verified"
            else:
                item.update(review_status="duplicate", counted_with=best["record_id"])

    priority = {"conflict": 0, "verified": 1, "partial": 2, "rejected": 3}
    rows = sorted(unique.values(), key=lambda r: (
        priority.get(r["review_status"], 4), r["target"], r["record_id"],
    ))
    for row in rows:
        row["acceptance_projection"] = _acceptance_projection(row)
    attach_repair_quality(rows)
    targets = []
    for name in sorted({r["target"] for r in rows if r["target"]}):
        attempts = [r for r in rows if r["target"] == name]
        best = next((r for r in attempts if r["verified"]), {})
        targets.append({
            "target": name, "rounds": len(attempts), "verified": bool(best),
            "best_round": best.get("round", ""), "patch_sha256": best.get("patch_sha256", ""),
            **{k: best.get(k) for k in ("ft_baseline", "ft_fixed", "poc_exit_code_before", "poc_exit_code_after")},
        })
    verified = sum(r["verified"] for r in rows)
    return {
        "source": source, "policy": "patch-review/2",
        "status": "ok" if rows else "unavailable",
        "reason": "" if rows else "no matching patch evidence",
        "raw_count": len(records), "count": len(rows),
        "historical_verified_count": sum(r["recorded_verified"] for r in rows),
        "partial_count": sum(r["review_status"] == "partial" for r in rows),
        "conflict_count": sum(r["review_status"] == "conflict" for r in rows),
        "duplicate_count": sum(r["review_status"] == "duplicate" for r in rows),
        "unverified_count": sum(r["review_status"] == "unverified" for r in rows),
        "verified_count": verified, "fix_validated_count": verified,
        "candidate_count": len(targets),
        "verified_candidate_count": sum(t["verified"] for t in targets),
        "missing_original_count": sum(
            1 for row in rows if row["acceptance_projection"]["missing_originals"]
        ),
        "strict_verified_count": sum(
            1 for row in rows
            if row["acceptance_projection"]["current_acceptance"]["strict_verified"]
        ),
        "targets": targets, "certificates": rows,
    }
