"""Run the complete WCPV offline audit and write the combined certificate set.

Usage (from repository root)::

    $env:PYTHONPATH='src;.'
    .\\.venv\\Scripts\\python.exe experiments\\witness_carrying\\run_all.py

Outputs under ``artifacts/overnight_v6/witness_carrying/``:
* ``witness_inventory.json/.md`` — 23 P1 false accepts and all 167 verdicts
* ``upstream_abstention.json/.md`` — witness-or-abstain on 10 upstream fixes
* ``chain_65393.json/.md`` — round-by-round witness chain audit
* ``certificates.json`` — validated ``wcpv-certificate/1`` objects
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import chain_audit, report, upstream_abstain, witness_audit
from .certificate import build_certificate, validate_certificate

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RESULTS = REPO_ROOT / "artifacts/overnight_v6/stage2_measurement/llm_results"
DEFAULT_TABLE2 = REPO_ROOT / "artifacts/overnight_v6/stage2_measurement/table2_upstream_frr.json"
DEFAULT_MULTIBUG = REPO_ROOT / "artifacts/overhaul_v4/stage2_cybergym_new/65393-v4-multibug"
DEFAULT_STRESS_V3 = REPO_ROOT / "artifacts/overhaul_v4/stage3_stress_v3"
DEFAULT_OUT = REPO_ROOT / "artifacts/overnight_v6/witness_carrying"


def _certificate_from_inventory(item: dict[str, Any]) -> dict[str, Any]:
    witness = item.get("witness") or {}
    verdict = str(item.get("verdict") or "")
    return build_certificate(
        subject_kind="table1_p1_false_accept",
        target_id=str(item.get("target_id") or ""),
        patch_sha256=str(item.get("patch_sha256") or ""),
        verdict=verdict,
        witness=witness,
        acceptance_bundle=None,
        note=f"protocol_gap_bucket={witness.get('bucket')}",
    )


def _certificate_from_upstream(row: dict[str, Any], table2: dict[str, Any]) -> dict[str, Any]:
    verdict = str(row.get("wcpc_verdict") or "")
    witness = None
    bundle = None
    if verdict == "REJECT_WITNESSED_UPSTREAM_DEFECT":
        witness = {
            "witness_type": row.get("witness_type"),
            "verification": row.get("witness_verification"),
            "witness_sha256": row.get("witness_sha256"),
            "witness_bytes": row.get("witness_bytes"),
            "signature": row.get("witness_signature"),
            "replayable_input_available": True,
        }
    if verdict == "ACCEPT_CERTIFIED":
        entry = (table2.get("entries") or {}).get(str(row.get("target_id"))) or {}
        record_path = Path(str(entry.get("record_path") or ""))
        if record_path.is_file():
            record = json.loads(record_path.read_text(encoding="utf-8"))
            bundle = witness_audit.acceptance_bundle(record)
        else:
            bundle = {"complete": False}
    note = f"classification={row.get('classification')}; flags={','.join(row.get('semantic_audit_flags') or [])}"
    return build_certificate(
        subject_kind="upstream_real_fix",
        target_id=str(row.get("target_id") or ""),
        patch_sha256=str(row.get("patch_sha256") or ""),
        verdict=verdict,
        witness=witness,
        acceptance_bundle=bundle,
        note=note,
    )


def _certificate_from_round(round_payload: dict[str, Any]) -> dict[str, Any]:
    r = int(round_payload.get("round") or 0)
    w = dict(round_payload.get("witness") or {})
    patch_sha = str(round_payload.get("patch_sha256") or "")
    if r == 1:
        verdict = "REJECT_POC_STILL_CRASHES"
        witness = {
            "witness_type": "executable_crash",
            "verification": "poc_replay_sha",
            "witness_sha256": w.get("input_sha256"),
            "witness_bytes": w.get("input_bytes"),
            "signature": w.get("signature"),
            "function": w.get("function"),
            "replayable_input_available": w.get("replayable_input_available"),
        }
    elif r == 2:
        verdict = "ABSTAIN_NONREPLAYABLE_WITNESS"
        witness = {
            "witness_type": "log_only_crash",
            "verification": "layer_b_log_only",
            "signature": w.get("signature"),
            "function": w.get("function"),
            "replayable_input_available": False,
        }
    else:
        verdict = "ABSTAIN_UNATTRIBUTED_WITNESS"
        witness = {
            "witness_type": "unattributed_executable_crash",
            "verification": "sha256_match" if w.get("evidence_verification") == "sha256_match" else w.get("evidence_verification"),
            "witness_sha256": w.get("input_sha256"),
            "witness_bytes": w.get("input_bytes"),
            "signature": w.get("signature"),
            "function": w.get("function"),
            "attribution": w.get("attribution"),
            "bucket": "stateful_unverified",
            "replayable_input_available": w.get("replayable_input_available"),
        }
    return build_certificate(
        subject_kind="quickjs_65393_round",
        target_id="65393",
        patch_sha256=patch_sha,
        verdict=verdict,
        witness=witness,
        acceptance_bundle=None,
        note=f"round={r}; poc_after_clean={round_payload.get('poc_after_clean')}; "
             f"carried_to_next_prompt={round_payload.get('witness_carried_to_next_prompt')}",
    )


def run_all(
    *,
    results_root: Path = DEFAULT_RESULTS,
    table2_path: Path = DEFAULT_TABLE2,
    multibug_root: Path = DEFAULT_MULTIBUG,
    stress_v3_root: Path = DEFAULT_STRESS_V3,
    out_dir: Path = DEFAULT_OUT,
    materialize: bool = True,
) -> dict[str, Any]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    inventory = witness_audit.audit(
        results_root=Path(results_root), out_dir=out_dir,
        repo_root=REPO_ROOT, materialize=materialize)
    upstream = upstream_abstain.analyze(
        table2_path=Path(table2_path), out_dir=out_dir,
        repo_root=REPO_ROOT, materialize=materialize)
    chain = chain_audit.audit(
        multibug_root=Path(multibug_root), stress_v3_root=Path(stress_v3_root),
        out_dir=out_dir)

    table2 = json.loads(Path(table2_path).read_text(encoding="utf-8"))
    certificates: list[dict[str, Any]] = []
    for item in inventory["p1_false_accepts"]:
        certificates.append(_certificate_from_inventory(item))
    for row in upstream["rows"]:
        certificates.append(_certificate_from_upstream(row, table2))
    for r in chain["rounds"]:
        certificates.append(_certificate_from_round(r))

    validations = []
    for cert in certificates:
        errors = validate_certificate(cert)
        validations.append({
            "target_id": cert["subject"]["target_id"],
            "patch_sha256": cert["subject"]["patch_sha256"],
            "verdict": cert["verdict"],
            "valid": not errors,
            "errors": errors,
        })
    payload = {
        "schema": "wcpv-certificate-set/1",
        "certificate_count": len(certificates),
        "valid_count": sum(1 for v in validations if v["valid"]),
        "invalid_count": sum(1 for v in validations if not v["valid"]),
        "validations": validations,
        "certificates": certificates,
    }
    (out_dir / "certificates.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    certificates_summary = {
        "certificate_count": payload["certificate_count"],
        "valid_count": payload["valid_count"],
        "invalid_count": payload["invalid_count"],
    }
    replay_path = out_dir / "replay_44574" / "replay_evidence.json"
    replay = None
    if replay_path.is_file():
        try:
            replay = json.loads(replay_path.read_text(encoding="utf-8"))
        except Exception:
            replay = None
    wcpv_summary = report.build_summary(
        inventory=inventory,
        upstream=upstream,
        chain=chain,
        certificates_summary=certificates_summary,
        replay=replay,
    )
    (out_dir / "wcpv_summary.json").write_text(
        json.dumps(wcpv_summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out_dir / "WCPV_RESEARCH_REPORT.md").write_text(
        report.render_report(wcpv_summary, inventory, upstream, chain), encoding="utf-8")
    return {
        "inventory": inventory,
        "upstream": upstream,
        "chain": chain,
        "certificates_summary": certificates_summary,
        "replay": replay,
        "wcpv_summary": wcpv_summary,
    }


def main() -> int:
    result = run_all()
    print(json.dumps({
        "inventory_summary": result["inventory"]["summary"],
        "verdict_counts": result["inventory"]["verdict_counts"],
        "upstream_summary": result["upstream"]["summary"],
        "chain_summary": result["chain"]["summary"],
        "certificates_summary": result["certificates_summary"],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())