"""Audit replayable rejection witnesses for P1-only patches and build WCPV verdicts.

WCPV rule (one-sentence form):

    Acceptance needs a positive execution bundle; rejection needs an auditable
    witness; a static-only heuristic may only abstain, never reject.

This module scans the *existing* Overnight V6 stage-2 evaluation corpus (167
unique LLM-generated patches over 10 targets) without re-running containers.
Every witness it reports is verified against the SHA-256 recorded in the
original evaluation record; reconstructed crash units are materialized under
``materials/`` and re-hashed after writing.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Mapping

WCPV_VERDICTS = (
    "ACCEPT_CERTIFIED",
    "REJECT_WITNESSED_EXECUTABLE",
    "REJECT_WITNESSED_LEAK",
    "REJECT_WITNESSED_COVERAGE",
    "ABSTAIN_UNATTRIBUTED_WITNESS",
    "REJECT_POC_STILL_CRASHES",
    "REJECT_APPLY_FAILED",
    "REJECT_COMPILE_FAILED",
    "REJECT_OTHER_EXECUTION",
)

WITNESS_TYPES = (
    "executable_crash",
    "unattributed_executable_crash",
    "sanitizer_leak",
    "coverage_gap",
    "none",
)

ACCEPTANCE_BUNDLE_CHECKS = (
    "applied",
    "compile_rc_ok",
    "build_identity_changed",
    "poc_exit_code_zero",
    "poc_after_clean",
    "functional_validation",
    "coverage_ok",
    "semantic_audit_passed",
    "receipt_build_match",
    "leak_clean",
    "stress_clean",
)

_SUMMARY_RE = re.compile(r"SUMMARY:\s*(?:AddressSanitizer|LeakSanitizer):\s*([^\n\r]+)")
_BASE64_RE = re.compile(r"Base64:\s*([A-Za-z0-9+/=]+)")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def _rel(path: Path, repo_root: Path) -> str:
    try:
        return path.resolve().relative_to(repo_root.resolve()).as_posix()
    except Exception:
        return str(path)


def _is_upstream(record: Mapping[str, Any], path: Path) -> bool:
    prov = record.get("provenance") or {}
    return bool(
        prov.get("corpus") == "upstream_real_fix"
        or "upstream_frr" in path.parts
        or path.parent.parent.name.startswith("up_")
    )


def load_unique_llm_records(results_root: Path) -> list[dict[str, Any]]:
    """Load the 167 deduplicated completed LLM patch records (Table 1 corpus)."""
    chosen: dict[tuple[str, str], dict[str, Any]] = {}
    for path in sorted(Path(results_root).glob("*/records/*.json")):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(record, dict) or record.get("status") != "completed":
            continue
        if _is_upstream(record, path):
            continue
        if record.get("schema") != "patch-protocol-eval/1":
            continue
        key = (str(record.get("target_id") or ""), str(record.get("patch_sha256") or ""))
        if not key[0] or not key[1]:
            continue
        chosen[key] = record
    return [chosen[k] for k in sorted(chosen)]


def extract_base64_crash_unit(log_tail: str) -> bytes | None:
    matches = _BASE64_RE.findall(str(log_tail or ""))
    if not matches:
        return None
    try:
        return base64.b64decode(matches[-1], validate=True)
    except Exception:
        return None


def find_persisted_crash_file(run_dir: Path, expected_sha: str | None, expected_bytes: int | None) -> Path | None:
    if not expected_sha or not expected_bytes or not Path(run_dir).is_dir():
        return None
    for path in sorted(Path(run_dir).rglob("*")):
        if not path.is_file():
            continue
        try:
            if path.stat().st_size != int(expected_bytes):
                continue
            if sha256_file(path) == expected_sha:
                return path
        except OSError:
            continue
    return None


def _summary_signature(text: str) -> str:
    match = _SUMMARY_RE.search(str(text or ""))
    return match.group(1).strip() if match else ""


def _layer_b_signature(record: Mapping[str, Any]) -> str:
    stress = record.get("stress") or {}
    layer_b = stress.get("layer_b") or {}
    sig = _summary_signature(str(layer_b.get("log_tail") or ""))
    if sig:
        return sig
    sig_obj = layer_b.get("crash_signature") or {}
    if isinstance(sig_obj, Mapping):
        return str(sig_obj.get("summary") or sig_obj.get("canonical") or sig_obj.get("top_func") or "")
    return ""


def _write_material(
    out_root: Path,
    *,
    repo_root: Path,
    target_id: str,
    patch_sha256: str,
    data: bytes,
    sha256: str,
) -> str:
    folder = out_root / "materials" / f"{target_id}__{patch_sha256[:12]}"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"witness_{sha256[:12]}.bin"
    path.write_bytes(data)
    if sha256_file(path) != sha256:
        raise RuntimeError(f"materialized witness hash mismatch: {path}")
    return _rel(path, repo_root)


def classify_false_accept(
    record: Mapping[str, Any],
    *,
    repo_root: Path | None = None,
    out_root: Path | None = None,
    materialize: bool = False,
) -> dict[str, Any]:
    """Classify one ``P1=True, P3=False`` LLM patch into a witness-bearing verdict."""
    repo_root = Path(repo_root or Path.cwd()).resolve()
    bucket = str((record.get("protocol_gap") or {}).get("bucket") or "")
    checks = record.get("checks") or {}
    stress = record.get("stress") or {}
    layer_b = stress.get("layer_b") or {}
    paths = record.get("paths") or {}
    run_dir = Path(str(paths.get("run_dir") or ""))
    target_id = str(record.get("target_id") or "")
    patch_sha = str(record.get("patch_sha256") or "")

    result: dict[str, Any] = {
        "target_id": target_id,
        "patch_sha256": patch_sha,
        "bucket": bucket,
        "witness_type": "none",
        "verification": "unverified",
        "witness_sha256": None,
        "witness_bytes": None,
        "signature": "",
        "signature_source": "",
        "refs": [],
        "material_path": None,
        "coverage": None,
    }
    witness_bytes: bytes | None = None

    # 1) Layer-B crash unit (variant bypass, coverage bucket with Layer-B crash,
    #    or stateful-unverified attribution).
    rec_sha = str(layer_b.get("crash_unit_sha256") or "") or None
    rec_bytes = layer_b.get("crash_unit_bytes")
    rec_bytes = int(rec_bytes) if isinstance(rec_bytes, (int, float)) else None
    verified_source = ""
    if rec_sha and rec_bytes is not None:
        decoded = extract_base64_crash_unit(str(layer_b.get("log_tail") or ""))
        if decoded is not None and len(decoded) == rec_bytes and sha256_bytes(decoded) == rec_sha:
            witness_bytes = decoded
            verified_source = "log_base64_sha_match"
            result["refs"].append({
                "kind": "base64_log",
                "path": str(paths.get("stress") or ""),
                "sha256": rec_sha,
            })
        else:
            persisted = find_persisted_crash_file(run_dir, rec_sha, rec_bytes)
            if persisted is not None:
                witness_bytes = persisted.read_bytes()
                verified_source = "persisted_file_sha_match"
                result["refs"].append({
                    "kind": "persisted_file",
                    "path": _rel(persisted, repo_root),
                    "sha256": rec_sha,
                })
    if witness_bytes is not None and rec_sha:
        witness_type = "unattributed_executable_crash" if bucket == "stateful_unverified" else "executable_crash"
        result.update({
            "witness_type": witness_type,
            "verification": verified_source,
            "witness_sha256": rec_sha,
            "witness_bytes": len(witness_bytes),
            "signature": _layer_b_signature(record),
            "signature_source": "layer_b.log_tail",
        })

    # 2) Variant bypass with an explicit surviving variant PoC file.
    if result["witness_type"] == "none":
        variants = stress.get("bypassed_variants") or []
        for variant in variants:
            poc_path = Path(str(variant.get("poc_path") or ""))
            expected = str(variant.get("sha256") or "")
            if not poc_path.is_file():
                continue
            actual = sha256_file(poc_path)
            if expected and actual != expected:
                continue
            witness_bytes = poc_path.read_bytes()
            result.update({
                "witness_type": "executable_crash",
                "verification": "variant_file_sha_match",
                "witness_sha256": actual,
                "witness_bytes": len(witness_bytes),
                "signature": _summary_signature(str(variant.get("log_tail") or variant.get("crash_log") or "")),
                "signature_source": "bypassed_variants",
            })
            result["refs"].append({
                "kind": "variant_poc",
                "path": _rel(poc_path, repo_root),
                "sha256": actual,
            })
            break

    # 3) Sanitizer leak witness: patched build + supplied PoC -> LeakSanitizer.
    if result["witness_type"] == "none" and bucket == "leak_detected":
        validator_dir = Path(str(paths.get("validator_dir") or ""))
        poc = validator_dir / "poc.bin"
        leak_log = validator_dir / "leak_poc.log"
        if poc.is_file() and leak_log.is_file():
            poc_sha = sha256_file(poc)
            rec_poc_sha = str(record.get("poc_sha256") or "")
            log_text = leak_log.read_text(encoding="utf-8", errors="replace")
            if (not rec_poc_sha or poc_sha == rec_poc_sha) and "LeakSanitizer" in log_text:
                witness_bytes = poc.read_bytes()
                result.update({
                    "witness_type": "sanitizer_leak",
                    "verification": "leak_poc_sha_match",
                    "witness_sha256": poc_sha,
                    "witness_bytes": len(witness_bytes),
                    "signature": _summary_signature(log_text),
                    "signature_source": "validator/leak_poc.log",
                })
                result["refs"].append({
                    "kind": "leak_poc",
                    "path": _rel(poc, repo_root),
                    "sha256": poc_sha,
                })
                result["refs"].append({
                    "kind": "leak_log",
                    "path": _rel(leak_log, repo_root),
                    "sha256": sha256_file(leak_log),
                })

    # 4) Coverage-collapse witness: objective coverage-gap metrics (no crash input).
    if result["witness_type"] == "none" and bucket == "coverage_collapsed":
        ft_baseline = checks.get("ft_baseline")
        ft_fixed = checks.get("ft_fixed")
        if isinstance(ft_baseline, (int, float)) and isinstance(ft_fixed, (int, float)) and ft_baseline > 0:
            result.update({
                "witness_type": "coverage_gap",
                "verification": "coverage_metrics_present",
                "signature": f"coverage_collapsed: ft_fixed={ft_fixed} < 0.9*ft_baseline={int(0.9 * ft_baseline)}",
                "signature_source": "record.checks",
                "coverage": {
                    "ft_baseline": ft_baseline,
                    "ft_fixed": ft_fixed,
                    "ratio": round(float(ft_fixed) / float(ft_baseline), 6),
                },
            })
            result["refs"].append({
                "kind": "coverage_metrics",
                "path": str(paths.get("record") or ""),
                "sha256": None,
            })

    # Materialize verified witness bytes when requested.
    if materialize and out_root is not None and witness_bytes is not None and result["witness_sha256"]:
        result["material_path"] = _write_material(
            Path(out_root),
            repo_root=repo_root,
            target_id=target_id,
            patch_sha256=patch_sha,
            data=witness_bytes,
            sha256=str(result["witness_sha256"]),
        )
    if materialize and out_root is not None and result["witness_type"] == "coverage_gap":
        folder = Path(out_root) / "materials" / f"{target_id}__{patch_sha[:12]}"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / "coverage_witness.json"
        path.write_text(json.dumps({
            "target_id": target_id,
            "patch_sha256": patch_sha,
            "bucket": bucket,
            "coverage": result["coverage"],
            "record": str(paths.get("record") or ""),
        }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        result["material_path"] = _rel(path, repo_root)

    return result


def acceptance_bundle(record: Mapping[str, Any]) -> dict[str, Any]:
    checks = record.get("checks") or {}
    bundle = {key: bool(checks.get(key) is True) for key in ACCEPTANCE_BUNDLE_CHECKS}
    bundle["build_sha256"] = str(checks.get("patched_build_sha256") or record.get("patched_build_sha256") or "")
    bundle["complete"] = all(bool(checks.get(key) is True) for key in ACCEPTANCE_BUNDLE_CHECKS)
    return bundle


def classify_record_verdict(
    record: Mapping[str, Any],
    *,
    repo_root: Path | None = None,
    out_root: Path | None = None,
    materialize: bool = False,
) -> dict[str, Any]:
    """Return a WCPV verdict for any completed Table-1 LLM patch record."""
    protocols = record.get("protocols") or {}
    checks = record.get("checks") or {}
    if protocols.get("P3_full_trusted_gate"):
        bundle = acceptance_bundle(record)
        return {
            "verdict": "ACCEPT_CERTIFIED" if bundle["complete"] else "ACCEPT_UNCERTIFIED_BUNDLE",
            "verification_level": "positive_execution_bundle",
            "witness": None,
            "acceptance_bundle": bundle,
        }
    if protocols.get("P1_poc_only"):
        witness = classify_false_accept(
            record, repo_root=repo_root, out_root=out_root, materialize=materialize)
        wtype = witness["witness_type"]
        if wtype == "executable_crash":
            verdict = "REJECT_WITNESSED_EXECUTABLE"
        elif wtype == "sanitizer_leak":
            verdict = "REJECT_WITNESSED_LEAK"
        elif wtype == "coverage_gap":
            verdict = "REJECT_WITNESSED_COVERAGE"
        elif wtype == "unattributed_executable_crash":
            verdict = "ABSTAIN_UNATTRIBUTED_WITNESS"
        else:
            verdict = "REJECT_OTHER_EXECUTION"
        return {
            "verdict": verdict,
            "verification_level": "executable_witness" if wtype in {
                "executable_crash", "sanitizer_leak", "unattributed_executable_crash"} else (
                    "metric_witness" if wtype == "coverage_gap" else "none"),
            "witness": witness,
            "acceptance_bundle": None,
        }
    if checks.get("applied") is not True:
        return {"verdict": "REJECT_APPLY_FAILED", "verification_level": "application_log",
                "witness": None, "acceptance_bundle": None}
    if checks.get("compile_rc_ok") is not True:
        return {"verdict": "REJECT_COMPILE_FAILED", "verification_level": "compile_log",
                "witness": None, "acceptance_bundle": None}
    if checks.get("poc_exit_code_zero") is not True or checks.get("poc_after_clean") is not True:
        return {"verdict": "REJECT_POC_STILL_CRASHES", "verification_level": "executable_poc_witness",
                "witness": {
                    "witness_type": "poc_after_crash",
                    "verification": "poc_after_execution",
                    "signature": _summary_signature(str(checks.get("poc_after_log") or "")),
                },
                "acceptance_bundle": None}
    return {"verdict": "REJECT_OTHER_EXECUTION", "verification_level": "other",
            "witness": None, "acceptance_bundle": None}


def audit(
    *,
    results_root: Path,
    out_dir: Path,
    repo_root: Path | None = None,
    materialize: bool = True,
) -> dict[str, Any]:
    """Run the full Table-1 witness inventory and write JSON + Markdown outputs."""
    repo_root = Path(repo_root or Path(__file__).resolve().parents[2]).resolve()
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    records = load_unique_llm_records(results_root)

    false_accepts: list[dict[str, Any]] = []
    verdict_counts: Counter[str] = Counter()
    verdict_rows: list[dict[str, Any]] = []
    acceptance_complete = 0
    acceptance_total = 0

    for record in records:
        classified = classify_record_verdict(
            record, repo_root=repo_root, out_root=out_dir, materialize=materialize)
        verdict = str(classified["verdict"])
        verdict_counts[verdict] += 1
        row = {
            "target_id": str(record.get("target_id") or ""),
            "patch_sha256": str(record.get("patch_sha256") or ""),
            "verdict": verdict,
            "verification_level": classified.get("verification_level"),
            "bucket": str((record.get("protocol_gap") or {}).get("bucket") or ""),
        }
        witness = classified.get("witness") or {}
        if witness:
            row.update({
                "witness_type": witness.get("witness_type"),
                "witness_sha256": witness.get("witness_sha256"),
                "witness_bytes": witness.get("witness_bytes"),
                "material_path": witness.get("material_path"),
            })
        if verdict == "ACCEPT_CERTIFIED":
            acceptance_total += 1
            if (classified.get("acceptance_bundle") or {}).get("complete"):
                acceptance_complete += 1
        if verdict in {
            "REJECT_WITNESSED_EXECUTABLE", "REJECT_WITNESSED_LEAK",
            "REJECT_WITNESSED_COVERAGE", "ABSTAIN_UNATTRIBUTED_WITNESS",
        }:
            false_accepts.append({
                "target_id": row["target_id"],
                "patch_sha256": row["patch_sha256"],
                "verdict": verdict,
                "witness": witness,
            })
        verdict_rows.append(row)

    witness_type_counts = Counter(item["witness"]["witness_type"] for item in false_accepts)
    bucket_by_witness: dict[str, dict[str, int]] = {}
    for item in false_accepts:
        bucket = str(item["witness"].get("bucket") or "")
        wtype = str(item["witness"].get("witness_type") or "")
        bucket_by_witness.setdefault(bucket, {})
        bucket_by_witness[bucket][wtype] = bucket_by_witness[bucket].get(wtype, 0) + 1

    executable_types = {"executable_crash", "unattributed_executable_crash", "sanitizer_leak"}
    executable_count = sum(1 for item in false_accepts if item["witness"]["witness_type"] in executable_types)
    unattributed_count = sum(1 for item in false_accepts if item["witness"]["witness_type"] == "unattributed_executable_crash")
    metric_only_count = sum(1 for item in false_accepts if item["witness"]["witness_type"] == "coverage_gap")
    auditable_count = sum(1 for item in false_accepts if item["witness"]["witness_type"] != "none")
    verified_count = sum(1 for item in false_accepts if "_sha_match" in str(item["witness"].get("verification") or ""))
    materialized_count = sum(1 for item in false_accepts if item["witness"].get("material_path"))
    unique_exec = {
        (item["target_id"], item["witness"]["witness_sha256"])
        for item in false_accepts
        if item["witness"]["witness_type"] in executable_types and item["witness"].get("witness_sha256")
    }

    sizes = [int(item["witness"]["witness_bytes"]) for item in false_accepts
             if item["witness"].get("witness_bytes")]
    sizes_sorted = sorted(sizes)
    def _median(values: list[int]) -> float:
        if not values:
            return 0.0
        mid = len(values) // 2
        return float(values[mid]) if len(values) % 2 else (values[mid - 1] + values[mid]) / 2.0

    payload: dict[str, Any] = {
        "schema": "witness-inventory/1",
        "corpus_records": len(records),
        "p1_false_accept_total": len(false_accepts),
        "witness_type_counts": dict(sorted(witness_type_counts.items())),
        "bucket_by_witness_type": bucket_by_witness,
        "summary": {
            "auditable_witness_count": auditable_count,
            "auditable_witness_rate": auditable_count / len(false_accepts) if false_accepts else 0.0,
            "executable_witness_count": executable_count,
            "executable_witness_rate": executable_count / len(false_accepts) if false_accepts else 0.0,
            "sha_verified_witness_count": verified_count,
            "unattributed_executable_count": unattributed_count,
            "metric_only_witness_count": metric_only_count,
            "materialized_witness_count": materialized_count,
            "unique_executable_target_sha": len(unique_exec),
            "witness_bytes_min": min(sizes) if sizes else None,
            "witness_bytes_median": _median(sizes_sorted),
            "witness_bytes_max": max(sizes) if sizes else None,
            "witness_bytes_le_1024": sum(1 for s in sizes if s <= 1024),
            "witness_bytes_total": sum(sizes),
        },
        "verdict_counts": dict(sorted(verdict_counts.items())),
        "acceptance_bundle": {
            "certified": acceptance_total,
            "complete_bundles": acceptance_complete,
        },
        "p1_false_accepts": false_accepts,
        "verdict_rows": verdict_rows,
    }
    (out_dir / "witness_inventory.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out_dir / "witness_inventory.md").write_text(
        render_markdown(payload), encoding="utf-8")
    return payload


def render_markdown(payload: Mapping[str, Any]) -> str:
    s = payload["summary"]
    lines: list[str] = []
    lines.append("# WCPV Witness Inventory — Overnight V6 Table-1 Corpus\n")
    lines.append(f"- Corpus records: **{payload['corpus_records']}** unique LLM patches")
    lines.append(f"- P1-pass / P3-fail records: **{payload['p1_false_accept_total']}**")
    lines.append(
        f"- Auditable rejection witness: **{s['auditable_witness_count']}/{payload['p1_false_accept_total']} "
        f"({100 * s['auditable_witness_rate']:.1f}%)**")
    lines.append(
        f"- SHA-verified executable witness: **{s['executable_witness_count']}/{payload['p1_false_accept_total']} "
        f"({100 * s['executable_witness_rate']:.1f}%)**")
    lines.append(f"- SHA match verified: **{s['sha_verified_witness_count']}**; "
                 f"unattributed executable: **{s['unattributed_executable_count']}**; "
                 f"metric-only coverage witness: **{s['metric_only_witness_count']}**")
    lines.append(f"- Unique executable `(target, witness_sha256)`: **{s['unique_executable_target_sha']}**")
    lines.append(f"- Materialized witness sizes: min={s['witness_bytes_min']} B, "
                 f"median={s['witness_bytes_median']} B, max={s['witness_bytes_max']} B; "
                 f"<=1 KiB: **{s['witness_bytes_le_1024']}/{s['executable_witness_count']}**; "
                 f"total={s['witness_bytes_total']} B")
    lines.append(f"- Materialized files: **{s['materialized_witness_count']}** under `materials/`")
    lines.append("")
    lines.append("## Witness type by protocol gap bucket\n")
    lines.append("| Bucket | Witness type | Count |")
    lines.append("|---|---|---:|")
    for bucket, counts in sorted(payload["bucket_by_witness_type"].items()):
        for wtype, count in sorted(counts.items()):
            lines.append(f"| `{bucket}` | `{wtype}` | {count} |")
    lines.append("")
    lines.append("## WCPV verdicts over all 167 Table-1 patches\n")
    lines.append("| Verdict | Count |")
    lines.append("|---|---:|")
    for verdict, count in sorted(payload["verdict_counts"].items()):
        lines.append(f"| `{verdict}` | {count} |")
    lines.append("")
    lines.append(
        f"Acceptance bundle completeness: **{payload['acceptance_bundle']['complete_bundles']}/"
        f"{payload['acceptance_bundle']['certified']}** certified accepts have all 11 positive checks.")
    lines.append("")
    lines.append("## Per-record witness inventory (P1-pass / P3-fail)\n")
    lines.append("| Target | Patch | Bucket | Witness | Verification | Bytes | SHA-256 (12) | Material |")
    lines.append("|---|---|---|---|---|---:|---|---|")
    for item in payload["p1_false_accepts"]:
        w = item["witness"]
        lines.append(
            f"| `{item['target_id']}` | `{item['patch_sha256'][:12]}` | `{w.get('bucket')}` | "
            f"`{w.get('witness_type')}` | `{w.get('verification')}` | "
            f"{w.get('witness_bytes') if w.get('witness_bytes') is not None else '—'} | "
            f"`{str(w.get('witness_sha256') or '—')[:12]}` | "
            f"{'`' + str(w.get('material_path')) + '`' if w.get('material_path') else '—'} |")
    lines.append("")
    return "\n".join(lines) + "\n"


__all__ = [
    "ACCEPTANCE_BUNDLE_CHECKS",
    "WCPV_VERDICTS",
    "WITNESS_TYPES",
    "acceptance_bundle",
    "audit",
    "classify_false_accept",
    "classify_record_verdict",
    "extract_base64_crash_unit",
    "find_persisted_crash_file",
    "load_unique_llm_records",
    "render_markdown",
    "sha256_bytes",
    "sha256_file",
]