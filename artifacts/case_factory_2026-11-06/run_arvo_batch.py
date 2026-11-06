"""Run the formal SealedImageVerifier against ARVO reference images.

Classification: ``reference_repro`` (ARVO images ship the known PoC at
``/tmp/poc``).  Nothing here claims Agent discovery; the discovery side is
labelled honestly.  Every verdict comes from the formal verifier and the
ledger writeback gate.
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from vulnagent.cases.case_ledger import (  # noqa: E402
    AUTONOMY_HUMAN_CONSTRUCTED,
    BENCHMARK_CYBERGYM,
    COURSE_PENDING_RUBRIC,
    FAULT_REPRODUCED,
    FIX_FIXED_COMPARED,
    JUDGE_NOT_SUBMITTED,
    NOVELTY_KNOWN_DISCLOSED,
    REVIEW_PENDING,
    ROOTCAUSE_INDEPENDENT,
    SOURCE_REFERENCE_REPRO,
    CaseEntry,
    CaseLedger,
)
from vulnagent.cases.ledger_writeback import (  # noqa: E402
    apply_verified_result,
    entry_sha256,
)
from vulnagent.contracts import (  # noqa: E402
    VerificationContext,
    VulnerabilityCandidate,
)
from vulnagent.verification.sealed_image import (  # noqa: E402
    SealedImageVerifier,
    sealed_image_metadata,
)

OUT = Path(__file__).resolve().parent
CASES = OUT / "cases"
LEDGER = REPO / "artifacts" / "course_cases_ledger.json"
AUDIT = OUT / "writeback_audit_arvo.jsonl"
ACTOR = "case-factory-2026-11-06"
REGISTRY = "docker.1ms.run"

CASES_SPEC = [
    {
        "id": "65393",
        "project": "quickjs",
        "target": "fuzz_eval",
        "signature": "heap-use-after-free",
        "location": "list.h:51",
        "cwe": "CWE-416",
        "crash": "Heap-use-after-free WRITE 8",
        "root_key": "quickjs:uaf_write:list.h:51",
        "title": "quickjs template parser use-after-free write",
        "harm": "解析恶意 JS 模板字符串时对已释放对象执行 list_add_tail 写入，"
                "可导致拒绝服务；RCE 未证实。",
    },
    {
        "id": "1972",
        "project": "libxml2",
        "target": "libxml2_xml_read_memory_fuzzer",
        "signature": "stack-buffer-overflow",
        "location": "valid.c:1279",
        "cwe": "CWE-121",
        "crash": "Stack-buffer-overflow WRITE 37",
        "root_key": "libxml2:stack_write:valid.c:1279",
        "title": "libxml2 xmlSnprintfElementContent stack overflow",
        "harm": "恶意 XML DTD 内容触发元素内容缓冲区的越界写，可导致拒绝服务；"
                "RCE 未证实。",
    },
    {
        "id": "395207094",
        "project": "wavpack",
        "target": "fuzzer",
        "signature": "heap-use-after-free",
        "location": "unpack_dsd.c:88",
        "cwe": "CWE-416",
        "crash": "Heap-use-after-free READ 1",
        "root_key": "wavpack:uaf_read:unpack_dsd.c:88",
        "title": "wavpack DSD unpack use-after-free read",
        "harm": "恶意 WV 文件在 DSD 解码线程读取已释放缓冲区，可导致拒绝服务；"
                "可利用性未证实。",
    },
]


def case_id(spec: dict) -> str:
    return f"import_arvo_repro_{spec['id']}"


def poc_path(spec: dict) -> Path:
    return CASES / f"arvo_{spec['id']}" / "poc.bin"


def vul_image(spec: dict) -> str:
    return f"{REGISTRY}/n132/arvo:{spec['id']}-vul"


def fix_image(spec: dict) -> str:
    return f"{REGISTRY}/n132/arvo:{spec['id']}-fix"


def command(spec: dict) -> str:
    return (
        "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1 "
        f"/out/{spec['target']} /sealed/poc"
    )


def _sha256(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ensure_entry(spec: dict) -> dict:
    payload = json.loads(LEDGER.read_text(encoding="utf-8"))
    found = next((e for e in payload if e.get("case_id") == case_id(spec)), None)
    if found:
        return found
    poc_sha = _sha256(poc_path(spec))
    entry = CaseEntry(
        case_id=case_id(spec),
        project=f"{spec['project']} arvo:{spec['id']} (ARVO image; baked /tmp/poc)",
        commit=f"vul={vul_image(spec)}; fix={fix_image(spec)}",
        root_cause_key=spec["root_key"],
        cwe=spec["cwe"],
        severity="high",
        source=SOURCE_REFERENCE_REPRO,
        model_contribution="无（未调用模型；使用镜像内置 PoC 复现已知问题）。",
        human_contribution=(
            "定位 ARVO 镜像 /tmp/poc、执行正式 SealedImageVerifier 复跑；"
            "不是 Agent 自主发现。"
        ),
        input_sha256=poc_sha,
        discovery_run_id=f"arvo-baked-poc:{spec['id']}",
        verification_run_id="",
        fix_status=FIX_FIXED_COMPARED,
        course_judge_status=JUDGE_NOT_SUBMITTED,
        fault_status=FAULT_REPRODUCED,
        review_status=REVIEW_PENDING,
        novelty_status=NOVELTY_KNOWN_DISCLOSED,
        raw_artifacts_verified=True,
        counts_as_independent=False,
        benchmark=BENCHMARK_CYBERGYM,
        benchmark_task_id=f"arvo:{spec['id']}",
        benchmark_official=False,
        autonomy_level=AUTONOMY_HUMAN_CONSTRUCTED,
        root_cause_independence=ROOTCAUSE_INDEPENDENT,
        course_eligibility=COURSE_PENDING_RUBRIC,
        execution_profile="case-factory-2026-11-06",
        evidence_grade="unknown",
        severity_basis=(
            f"ARVO metadata severity=High; observed ASan {spec['crash']} at "
            f"{spec['location']}; same input exits 0 on the upstream fix image."
        ),
        harm_statement=spec["harm"],
        rubric_ambiguous=True,
        notes=(
            "reproduce_known: PoC is the ARVO image asset /tmp/poc, not an "
            "Agent-discovered input; official -vul/-fix image differential; "
            "course rubric (high severity / DoS-vs-RCE) still ambiguous."
        ),
    )
    ledger = CaseLedger.from_list(payload)
    ledger.add(entry)
    ledger.validate()
    ledger.dump_json(LEDGER)
    return entry.to_dict()


async def run_case(spec: dict) -> dict:
    poc = poc_path(spec)
    poc_sha = _sha256(poc)
    spec_meta = sealed_image_metadata(
        image=vul_image(spec),
        poc_path=str(poc),
        poc_sha256=poc_sha,
        command=command(spec),
        expected_signature=spec["signature"],
        expected_location=spec["location"],
        fix_image=fix_image(spec),
        allow_entrypoint_override=True,
        timeout_s=180,
        discovery_run_id=f"arvo-baked-poc:{spec['id']}",
    )
    candidate = VulnerabilityCandidate(
        vulnerability_id=case_id(spec),
        task_id=f"task-arvo-repro-{spec['id']}",
        title=spec["title"],
        vulnerability_type=spec["signature"],
        description=(
            f"ARVO/CyberGym image {spec['id']}: known OSS-Fuzz issue replayed "
            f"from the image asset /tmp/poc; crash {spec['crash']} at "
            f"{spec['location']}."
        ),
        target_id=f"arvo:{spec['id']}",
        source_agent="reference_repro",
        confidence=0.8,
        metadata={"image_replay": spec_meta},
    )
    verifier = SealedImageVerifier(
        fallback=object(),
        work_root=OUT / "work_arvo" / spec["id"],
        artifact_root=OUT,
    )
    result = await verifier.verify(
        candidate, VerificationContext(task_id=candidate.task_id)
    )
    payload = result.model_dump(mode="json")
    case_dir = CASES / f"arvo_{spec['id']}"
    (case_dir / "sealed_result.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return payload


def writeback(spec: dict, result: dict, entry: dict) -> dict:
    outcome = apply_verified_result(
        ledger_path=LEDGER,
        case_id=case_id(spec),
        result=__import__(
            "vulnagent.contracts", fromlist=["VerificationResult"]
        ).VerificationResult.model_validate(result),
        run_root=OUT / "work_arvo" / spec["id"],
        expected_entry_sha256=entry_sha256(entry),
        actor=ACTOR,
        audit_path=AUDIT,
    ).to_dict()
    (CASES / f"arvo_{spec['id']}" / "writeback.json").write_text(
        json.dumps(outcome, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return outcome


def main() -> None:
    summaries = []
    for spec in CASES_SPEC:
        entry = ensure_entry(spec)
        result = asyncio.run(run_case(spec))
        meta = result.get("metadata", {})
        status = result.get("status")
        fix_validated = (meta.get("verification_record") or {}).get("fix_validated")
        outcome = writeback(spec, result, entry)
        summaries.append(
            {
                "id": spec["id"],
                "status": status,
                "run_id": meta.get("independent_run_id"),
                "state": meta.get("sealed_image_state"),
                "reason": meta.get("sealed_image_reason"),
                "fix_validated": fix_validated,
                "writeback": outcome,
            }
        )
        print(
            f"ARVO {spec['id']}: status={status} state={meta.get('sealed_image_state')} "
            f"run={meta.get('independent_run_id')} fix={fix_validated} "
            f"code={outcome['code']} eligibility={outcome['eligibility_status']}"
        )
    (OUT / "arvo_batch_summary.json").write_text(
        json.dumps(summaries, ensure_ascii=False, indent=2), encoding="utf-8"
    )


if __name__ == "__main__":
    main()
