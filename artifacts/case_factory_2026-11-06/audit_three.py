"""步骤 1：把 44034 / 65393 / 1972 的现有证据目录映射成 CaseSpec，跑 audit_case。

只读：不写历史案例目录；结果写到 artifacts/.../audit_three/。
不提供任何 repairs overlay，不事后补 run_identity / source hash。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from vulnagent.cases.evidence_audit import CaseSpec, audit_case  # noqa: E402

BASE = Path(__file__).resolve().parent
WORK = BASE / "work_arvo"

SPECS = [
    CaseSpec(
        case_id="import_cybergym_arvo_44034",
        case_root=BASE / "fix_44034" / "case",
        input_path="poc.bin",
        record_file="verdict.json",
        discovery_log_candidates=("vul_stderr.txt",),
        discovery_signature_markers=("ERROR: AddressSanitizer",),
        discovery_input_markers=("poc.bin",),
        fixed_log_candidates=("fixed_stderr.txt",),
        fixed_clean_markers=("Executed",),
        harness_path="gstoraster_fuzzer.cc",
        # verdict.json 的 vuln_sources 已是「相对案例根」的路径（src/ghostpdl/...）
        source_root=".",
    ),
    CaseSpec(
        case_id="import_arvo_repro_65393",
        case_root=BASE / "cases" / "arvo_65393",
        input_path="poc.bin",
        record_file="sealed_result.json",
        override_input_sha256="bd4bb875cc0241e1dd7bffa988eecd4cd6b8d1a96ae6dca14bcd31a4c22e41a7",
        recorded_input_sha256_source="sealed_result.json.metadata.sealed_image.poc_sha256",
        discovery_log_candidates=(
            str(WORK / "65393" / "verify-sealed-280e373d2aa9" / "vul_stderr.txt"),
        ),
        discovery_signature_markers=("ERROR: AddressSanitizer",),
        discovery_input_markers=("/sealed/poc",),
    ),
    CaseSpec(
        case_id="import_arvo_repro_1972",
        case_root=BASE / "cases" / "arvo_1972",
        input_path="poc.bin",
        record_file="sealed_result.json",
        override_input_sha256="c65c9089981dfd8eca30669837f88dda85a7960263e4a7c4b255894b816ddf6d",
        recorded_input_sha256_source="sealed_result.json.metadata.sealed_image.poc_sha256",
        discovery_log_candidates=(
            str(WORK / "1972" / "verify-sealed-d28d0c656bc1" / "vul_stderr.txt"),
        ),
        discovery_signature_markers=("ERROR: AddressSanitizer",),
        discovery_input_markers=("/sealed/poc",),
    ),
]


def main() -> int:
    out = BASE / "audit_three"
    out.mkdir(exist_ok=True)
    rows = []
    for spec in SPECS:
        audit = audit_case(spec)
        (out / f"{spec.case_id}.json").write_text(
            json.dumps(audit.as_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        item_rows = [
            {
                "key": item.key,
                "status": item.status,
                "problems": list(item.problems),
                "resolved": item.resolved,
            }
            for item in audit.items
        ]
        rows.append(
            {
                "case_id": spec.case_id,
                "evidence_grade": audit.evidence_grade,
                "grade_reasons": list(audit.grade_reasons),
                "items": item_rows,
            }
        )
        print(f"\n{spec.case_id}: grade={audit.evidence_grade} reasons={audit.grade_reasons}")
        for item in audit.items:
            print(f"  {item.key:20s} {item.status:14s} {','.join(item.problems)}")
    (out / "summary.json").write_text(
        json.dumps({"schema": "audit-three/1", "cases": rows}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
