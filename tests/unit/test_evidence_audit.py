"""AUD-14 证据完整性审计器单测（正向 + 负向，断言只收紧不放宽）。"""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from vulnagent.cases.evidence_audit import (
    GRADE_COMPLETE,
    GRADE_INCOMPLETE,
    GRADE_UNKNOWN,
    STATUS_MISMATCH,
    STATUS_MISSING,
    STATUS_OK,
    STATUS_UNDETERMINED,
    CaseSpec,
    _load_repairs,
    audit_case,
    repair_case,
)
from vulnagent.cases.ledger_writeback import apply_verified_result, entry_sha256
from vulnagent.contracts import VerificationResult, VulnerabilityStatus

HARNESS_SOURCE = (
    "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) {\n"
    "    (void)data;\n"
    "    (void)size;\n"
    "    return 0;\n"
    "}\n"
)


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _write(path: Path, payload: str | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(payload, bytes):
        path.write_bytes(payload)
    else:
        path.write_text(payload, encoding="utf-8")
    return path


def _build_case(tmp_path: Path) -> tuple[Path, CaseSpec]:
    case_root = tmp_path / "case"
    _write(case_root / "workspace/input.bin", b"AAAA")
    _write(
        case_root / "workspace/logs/replay.log",
        "Running: /workspace/input.bin\n"
        "vuln.c:12: runtime error: load of misaligned address\n",
    )
    _write(
        case_root / "workspace/logs/fixed.log",
        "Running: /workspace/input.bin\nExecuted in 3 ms\n",
    )
    _write(case_root / "workspace/harness/h.c", HARNESS_SOURCE)
    vuln_source = _write(case_root / "workspace/src/src/vuln.c", "int f(){return 1;}\n")
    input_bytes = (case_root / "workspace/input.bin").read_bytes()
    input_sha = _sha256(input_bytes)
    vuln_sha = hashlib.sha256(vuln_source.read_bytes()).hexdigest()
    replay_job = {
        "input_path": "workspace/input.bin",
        "input_sha256": input_sha,
        "discovery_log_path": "workspace/logs/replay.log",
        "discovery_run_id": "run-1",
        "task_id": "task-1",
        "target_id": "demo",
        "target_name": "demo",
        "build_flags": "-fsanitize=address,undefined,fuzzer -O1",
        "sanitizer": "address,undefined",
        "vuln_sources": ["src/vuln.c"],
        "vuln_sources_sha256": {"src/vuln.c": vuln_sha},
    }
    _write(case_root / "verdict.json", json.dumps({"replay_job": replay_job}, indent=2))
    _write(
        case_root / "run_identity.json",
        json.dumps(
            {
                "run_id": "run-1",
                "target_hash": vuln_sha,
                "harness_hash": _sha256(HARNESS_SOURCE.encode("utf-8")),
                "build_config": replay_job["build_flags"],
                "sanitizer": "address,undefined",
                "trigger_input_sha256": input_sha,
                "derived_from": ["verdict.json:replay_job.discovery_run_id"],
                "harness_validity": {
                    "type_origin": "clean",
                    "gate_source": "static_harness_validity",
                    "evaluated_at": "2026-11-03T00:00:00+00:00",
                },
            },
            indent=2,
        ),
    )
    spec = CaseSpec(
        case_id="complete_case",
        case_root=case_root,
        input_path="workspace/input.bin",
        record_pointer="replay_job",
        discovery_log_candidates=("workspace/logs/replay.log",),
        discovery_signature_markers=("vuln.c:12",),
        fixed_log_candidates=("workspace/logs/fixed.log",),
        fixed_clean_markers=("Executed",),
        harness_path="workspace/harness/h.c",
        source_root="workspace/src",
        fixed_source_root="workspace/src",
    )
    return case_root, spec


def test_complete_case_is_grade_a(tmp_path: Path) -> None:
    _, spec = _build_case(tmp_path)
    audit = audit_case(spec)
    assert audit.evidence_grade == GRADE_COMPLETE
    assert [item.status for item in audit.items] == [STATUS_OK] * len(audit.items)
    assert audit.missing == ()
    assert audit.mismatch == ()
    assert audit.undetermined == ()


def test_missing_log_pointer_is_missing_not_ok(tmp_path: Path) -> None:
    case_root, spec = _build_case(tmp_path)
    verdict = json.loads((case_root / "verdict.json").read_text(encoding="utf-8"))
    verdict["replay_job"]["discovery_log_path"] = "build/crash_replay.log"
    _write(case_root / "verdict.json", json.dumps(verdict, indent=2))
    # 候选也不存在：不得静默通过，也不得等价于"已核验"。
    spec = replace(spec, discovery_log_candidates=())
    audit = audit_case(spec)
    item = audit.item("discovery_log")
    assert item.status == STATUS_MISSING
    assert "recorded_pointer_not_found" in item.problems
    assert audit.evidence_grade == GRADE_INCOMPLETE


def test_prefix_only_hash_is_mismatch(tmp_path: Path) -> None:
    case_root, spec = _build_case(tmp_path)
    full = _sha256((case_root / "workspace/input.bin").read_bytes())
    verdict = json.loads((case_root / "verdict.json").read_text(encoding="utf-8"))
    verdict["replay_job"]["input_sha256"] = full[:16]
    _write(case_root / "verdict.json", json.dumps(verdict, indent=2))
    audit = audit_case(spec)
    item = audit.item("input_sha256")
    assert item.status == STATUS_MISMATCH
    assert any("recorded_not_full_sha256" in problem for problem in item.problems)
    assert audit.evidence_grade == GRADE_INCOMPLETE

    # 修复后：前缀与实测一致才允许记录完整摘要，且原始缺陷仍留在 problems。
    produced, _ = repair_case(spec, audit, tmp_path / "out")
    assert produced is True
    repaired_audit = audit_case(spec, repairs=_load_repairs(tmp_path / "out", spec.case_id))
    repaired_item = repaired_audit.item("input_sha256")
    assert repaired_item.status == STATUS_OK
    assert repaired_item.repaired is True
    assert "recorded_prefix_only:16hex" in repaired_item.problems
    repair_payload = json.loads(
        (tmp_path / "out/repairs/complete_case/sha256_repair.json").read_text(
            encoding="utf-8"
        )
    )
    assert repair_payload["prefix_matches"] is True
    assert repair_payload["full_sha256"] == full


def test_prefix_mismatch_cannot_be_repaired(tmp_path: Path) -> None:
    """前缀与实测不一致时禁止补全（不得靠"补零/猜测"过关）。"""
    case_root, spec = _build_case(tmp_path)
    verdict = json.loads((case_root / "verdict.json").read_text(encoding="utf-8"))
    verdict["replay_job"]["input_sha256"] = "0000000000000000"
    _write(case_root / "verdict.json", json.dumps(verdict, indent=2))
    audit = audit_case(spec)
    assert audit.item("input_sha256").status == STATUS_MISMATCH
    _, summary = repair_case(spec, audit, tmp_path / "out")
    payload = json.loads(
        (tmp_path / "out/repairs/complete_case/sha256_repair.json").read_text(
            encoding="utf-8"
        )
    )
    assert payload["prefix_matches"] is False
    repaired_audit = audit_case(spec, repairs=_load_repairs(tmp_path / "out", spec.case_id))
    assert repaired_audit.item("input_sha256").status == STATUS_MISMATCH


def test_derived_identity_requires_traceable_source(tmp_path: Path) -> None:
    case_root, spec = _build_case(tmp_path)
    (case_root / "run_identity.json").unlink()
    raw = audit_case(spec)
    assert raw.item("run_identity").status == STATUS_MISSING

    produced, _ = repair_case(spec, raw, tmp_path / "out")
    assert produced is True
    derived = json.loads(
        (tmp_path / "out/repairs/complete_case/run_identity.json").read_text(
            encoding="utf-8"
        )
    )
    assert derived["derived_from"], "推导出的身份必须带 derived_from"
    assert "sha256(workspace/input.bin)" in derived["derived_from"]
    assert derived["harness_validity"]["gate_source"] == "static_harness_validity"
    assert derived["harness_validity"]["evaluated_at"]
    assert derived["harness_validity"]["harness_sha256"]
    assert derived["field_sources"]["run_id"] == "verdict.json:replay_job.discovery_run_id"

    repaired = audit_case(spec, repairs=_load_repairs(tmp_path / "out", spec.case_id))
    assert repaired.item("run_identity").status == STATUS_OK
    assert repaired.item("harness_type_origin").status == STATUS_OK


def test_identity_without_derivation_basis_is_missing(tmp_path: Path) -> None:
    """没有任何推导依据时不得生成身份，也不得判 ok。"""
    case_root, spec = _build_case(tmp_path)
    (case_root / "run_identity.json").unlink()
    (case_root / "verdict.json").unlink()
    (case_root / "workspace/input.bin").unlink()
    (case_root / "workspace/harness/h.c").unlink()
    raw = audit_case(spec)
    assert raw.item("run_identity").status == STATUS_MISSING
    produced, summary = repair_case(spec, raw, tmp_path / "out")
    assert produced is False
    assert summary["writes"] == []
    assert not (tmp_path / "out/repairs/complete_case/run_identity.json").exists()


def test_scratch_input_path_cannot_bind_log(tmp_path: Path) -> None:
    """日志只引用 _run.bin 之类的占位路径 → 未判定，不得判 ok。"""
    case_root, spec = _build_case(tmp_path)
    _write(case_root / "workspace/_run.bin", (case_root / "workspace/input.bin").read_bytes())
    _write(
        case_root / "workspace/logs/replay.log",
        "Running: /workspace/_run.bin\nvuln.c:12: runtime error: load of misaligned address\n",
    )
    _write(
        case_root / "workspace/logs/fixed.log",
        "Running: /workspace/_run.bin\nExecuted in 3 ms\n",
    )
    audit = audit_case(spec)
    assert audit.item("discovery_log").status == STATUS_UNDETERMINED
    assert audit.item("fixed_evidence").status == STATUS_UNDETERMINED
    assert audit.evidence_grade == GRADE_UNKNOWN

    # 即使存在候选日志，修复也不得接受占位路径的绑定。
    produced, _ = repair_case(spec, audit, tmp_path / "out")
    assert produced is True  # 仍会写 run_identity（有输入/构建依据）
    assert not (tmp_path / "out/repairs/complete_case/pointer_repair.json").exists()


def test_log_without_signature_is_not_ok(tmp_path: Path) -> None:
    case_root, spec = _build_case(tmp_path)
    _write(
        case_root / "workspace/logs/replay.log",
        "Running: /workspace/input.bin\nvuln.c:99: unrelated output\n",
    )
    audit = audit_case(spec)
    assert audit.item("discovery_log").status == STATUS_MISMATCH
    assert audit.evidence_grade == GRADE_INCOMPLETE


def test_ledger_evidence_grade_tracks_repeated_audit(tmp_path: Path) -> None:
    """审计两次同值，且台账字段经写回通道后与审计同值（AUD-07）。"""
    case_root, spec = _build_case(tmp_path)
    verdict = json.loads((case_root / "verdict.json").read_text(encoding="utf-8"))
    # 未记录源码哈希 -> source_identity 未判定 -> 整体 unknown（不是 incomplete）。
    verdict["replay_job"].pop("vuln_sources_sha256")
    _write(case_root / "verdict.json", json.dumps(verdict, indent=2))

    first = audit_case(spec)
    second = audit_case(spec)
    assert first.evidence_grade == second.evidence_grade == GRADE_UNKNOWN
    assert first.undetermined == ("source_identity",)

    entry = {
        "case_id": spec.case_id,
        "project": "demo",
        "commit": "local",
        "root_cause_key": "demo:stack-buffer-overflow:parse",
        "cwe": "CWE-121",
        "severity": "high",
        "source": "reference_repro",
        "fault_status": "observed",
        "evidence_grade": GRADE_INCOMPLETE,  # 旧值：来自导入期 manifest，不是审计
        "rubric_ambiguous": False,
        "severity_basis": "ASan stack-buffer-overflow WRITE in parse()",
        "harm_statement": "attacker-controlled input corrupts the stack",
        "raw_artifacts_verified": True,
    }
    ledger = _write(
        tmp_path / "ledger.json", json.dumps([entry], ensure_ascii=False, indent=2))

    run_id = "verify-sealed-track0001"
    evidence = _write(
        tmp_path / "vul_stderr.txt",
        "ERROR: AddressSanitizer: stack-buffer-overflow\n")
    run_dir = tmp_path / "independent_verify" / run_id
    _write(
        run_dir / "run_manifest.json",
        json.dumps({
            "schema": "sealed-image-verification-run/1",
            "run_id": run_id,
            "state": "reached",
            "fix_validated": True,
            "evidence": [{
                "evidence_id": "ev-1",
                "artifact_path": str(evidence),
                "sha256": _sha256(evidence.read_bytes()),
            }],
        }),
    )
    result = VerificationResult(
        vulnerability_id="vuln-demo",
        task_id="task-demo",
        status=VulnerabilityStatus.CONFIRMED,
        confidence=0.9,
        rationale="confirmed",
        evidence_ids=["ev-1"],
        metadata={
            "independent_replay": True,
            "verification_record": {
                "candidate_id": "vuln-demo",
                "verification_run_id": run_id,
                "fault_reproduced": True,
                "root_cause_supported": True,
                "fix_validated": True,
                "verification_evidence_ids": ["ev-1"],
            },
        },
    )
    outcome = apply_verified_result(
        ledger_path=ledger,
        case_id=spec.case_id,
        result=result,
        run_root=tmp_path / "independent_verify",
        expected_entry_sha256=entry_sha256(entry),
        actor="test",
        evidence_grade=first.evidence_grade,
        now=lambda: datetime(2026, 11, 6, tzinfo=UTC),
    )

    assert outcome.applied is True
    assert outcome.eligibility_status == "review_pending"
    written = json.loads(ledger.read_text(encoding="utf-8"))[0]
    # 台账与审计同值；unknown 只表示"未核验"，不等于 incomplete（证据链断裂）。
    assert written["evidence_grade"] == first.evidence_grade == GRADE_UNKNOWN


def test_source_identity_mismatch_is_incomplete(tmp_path: Path) -> None:
    """记录到的哈希与快照不一致 -> mismatch -> incomplete。"""
    case_root, spec = _build_case(tmp_path)
    verdict = json.loads((case_root / "verdict.json").read_text(encoding="utf-8"))
    verdict["replay_job"]["vuln_sources_sha256"]["src/vuln.c"] = "0" * 64
    _write(case_root / "verdict.json", json.dumps(verdict, indent=2))

    audit = audit_case(spec)
    assert audit.item("source_identity").status == STATUS_MISMATCH
    assert audit.evidence_grade == GRADE_INCOMPLETE


def test_source_identity_anchor_match_is_ok(tmp_path: Path) -> None:
    """记录里没有哈希时，构建阶段 run_identity 锚点一致 -> ok。"""
    case_root, spec = _build_case(tmp_path)
    verdict = json.loads((case_root / "verdict.json").read_text(encoding="utf-8"))
    verdict["replay_job"].pop("vuln_sources_sha256")
    _write(case_root / "verdict.json", json.dumps(verdict, indent=2))
    vuln_sha = _sha256((case_root / "workspace/src/src/vuln.c").read_bytes())

    identity = json.loads((case_root / "run_identity.json").read_text(encoding="utf-8"))
    identity["vuln_sources_sha256"] = {"src/vuln.c": vuln_sha}
    identity["vuln_source_identity_status"] = "available"
    _write(case_root / "run_identity.json", json.dumps(identity, indent=2))

    audit = audit_case(spec)
    assert audit.item("source_identity").status == STATUS_OK
    assert audit.evidence_grade == GRADE_COMPLETE


def test_source_identity_anchor_missing_is_missing(tmp_path: Path) -> None:
    """构建阶段明确记录 missing -> source_identity 判 missing（fail-closed）。"""
    case_root, spec = _build_case(tmp_path)
    verdict = json.loads((case_root / "verdict.json").read_text(encoding="utf-8"))
    verdict["replay_job"].pop("vuln_sources_sha256")
    _write(case_root / "verdict.json", json.dumps(verdict, indent=2))

    identity = json.loads((case_root / "run_identity.json").read_text(encoding="utf-8"))
    identity["vuln_source_identity_status"] = "missing"
    identity["vuln_source_identity_reason"] = "source_root_absent"
    _write(case_root / "run_identity.json", json.dumps(identity, indent=2))

    audit = audit_case(spec)
    assert audit.item("source_identity").status == STATUS_MISSING
    assert "vuln_source_identity_missing:source_root_absent" in (
        audit.item("source_identity").problems
    )
    assert audit.evidence_grade == GRADE_INCOMPLETE
