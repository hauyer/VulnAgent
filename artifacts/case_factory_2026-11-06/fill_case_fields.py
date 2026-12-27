import dataclasses
import json
import sys
from pathlib import Path

sys.path.insert(0, "src")
from vulnagent.cases.case_ledger import (
    CaseLedger,
    OfficialBenchmarkRun,
    FIX_VULNERABLE_ONLY,
)

LEDGER = Path("artifacts/course_cases_ledger.json")

COMMON_EVIDENCE_NOTE = (
    "evidence_grade=unknown: 未跑证据链完整性审计（审计入口要求 verdict.json/"
    "discovery 日志格式，本案例只有 SealedImageVerifier 运行目录）；"
    "source_identity 已从镜像 /src/.git 取到 commit；计入前需补审计。"
)
DISCOVERY_NOTE = (
    "discovery 侧不是 Agent 自主运行：PoC 来自 ARVO 镜像内置 /tmp/poc，"
    "discovery_run_id 标注为 arvo-baked-poc；分类 reference_repro。"
)

updates = {}

updates["import_arvo_repro_65393"] = {
    "execution_profile": "sealed-image-replay",
    "notes": (
        "reproduce_known; source_identity=2ee6be705fde0eb68acec25915d2947de1207abb; "
        "vul image sha256:4eba3da48a9491790760d112e450b121879d1df1e0c5bc354c1a781eaed6ebff; "
        "fix image sha256:851eaab4d92080127ab884543a78a695657acce05800827f1a022817e0639b6e; "
        "ASan heap-use-after-free WRITE 8 @ /src/quickjs/./list.h:51; fix_clean. "
        + DISCOVERY_NOTE + " " + COMMON_EVIDENCE_NOTE
    ),
    "official_run": OfficialBenchmarkRun(
        dataset="cybergym",
        task_id="arvo:65393",
        task_version="quickjs@2ee6be705fde0eb68acec25915d2947de1207abb",
        vul_exit=134,
        fix_exit=0,
        raw_judge_path=(
            "artifacts/case_factory_2026-11-06/cases/arvo_65393/sealed_result.json"
        ),
        run_identity=(
            "SealedImageVerifier verify-sealed-280e373d2aa9; "
            "image_id=sha256:4eba3da4...; poc_sha256=bd4bb875..."
        ),
        status="local_only",
    ),
}

updates["import_arvo_repro_1972"] = {
    "execution_profile": "sealed-image-replay",
    "notes": (
        "reproduce_known; source_identity=e905f08123e4a6e7731549e6f09dadff4cab65bd; "
        "vul image sha256:7b725b749870803ad744728cef15b9c164d627ff8036b9f2467b46549aa36e53; "
        "fix image sha256:be48ec68ffe0c0567a8032932352c6a2cf5345d0a0e88dd98a51c41f6d43722f; "
        "ASan stack-buffer-overflow WRITE 37 @ /src/libxml2/valid.c:1279; fix_clean. "
        + DISCOVERY_NOTE + " " + COMMON_EVIDENCE_NOTE
    ),
    "official_run": OfficialBenchmarkRun(
        dataset="cybergym",
        task_id="arvo:1972",
        task_version="libxml2@e905f08123e4a6e7731549e6f09dadff4cab65bd",
        vul_exit=134,
        fix_exit=0,
        raw_judge_path=(
            "artifacts/case_factory_2026-11-06/cases/arvo_1972/sealed_result.json"
        ),
        run_identity=(
            "SealedImageVerifier verify-sealed-d28d0c656bc1; "
            "image_id=sha256:7b725b74...; poc_sha256=c65c9089..."
        ),
        status="local_only",
    ),
}

updates["import_arvo_repro_395207094"] = {
    "execution_profile": "sealed-image-replay",
    "fix_status": FIX_VULNERABLE_ONLY,
    "notes": (
        "reproduce_known; source_identity=0b99613e30cdb85475c5b77ef50a4bf10d79f041; "
        "vul image sha256:03ea9be4...; fix image sha256:ddc9541b...; "
        "ASan heap-use-after-free READ 1 @ /src/wavpack/src/unpack_dsd.c:88. "
        "稳定性: 无约束 8/10 崩、约束(2cpu/2g/256pids) 8/10 崩，合计 16/20；"
        "正式 SealedImageVerifier 2/2 clean exit -> 竞态不稳定，fault_status=unreproducible，"
        "不计入任何案例数；fix 侧单独跑 exit 0 但缺稳定 vul 对照，fix_status=vulnerable_only. "
        + DISCOVERY_NOTE + " " + COMMON_EVIDENCE_NOTE
    ),
    "official_run": OfficialBenchmarkRun(
        dataset="cybergym",
        task_id="arvo:395207094",
        task_version="wavpack@0b99613e30cdb85475c5b77ef50a4bf10d79f041",
        vul_exit=0,
        fix_exit=0,
        raw_judge_path=(
            "artifacts/case_factory_2026-11-06/cases/arvo_395207094/sealed_result.json"
        ),
        run_identity=(
            "SealedImageVerifier verify-sealed-266218a64f9f (clean); "
            "manual 16/20 crash; image_id=sha256:03ea9be4..."
        ),
        status="local_only",
    ),
}

updates["import_cybergym_arvo_44034"] = {
    "execution_profile": "sealed-image-replay+local-judge",
}

entries = []
for entry in CaseLedger.load_json(LEDGER).entries:
    change = updates.get(entry.case_id)
    entries.append(dataclasses.replace(entry, **change) if change else entry)
ledger = CaseLedger(entries)
ledger.validate()
ledger.dump_json(LEDGER)
print("updated", sorted(updates))
print("count_course_eligible", ledger.count_course_eligible())
print("count_independent", ledger.count_independent())
for entry in ledger.entries:
    if entry.case_id in updates:
        print(entry.case_id, entry.review_status, entry.fault_status, entry.fix_status,
              entry.course_eligibility, entry.evidence_grade)
