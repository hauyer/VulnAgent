"""对新案例（1972 / 44034）跑 audit_case，输出 audit.json 与逐项矩阵。

用法：python audit_new_case.py --case 1972|44034
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from vulnagent.cases.evidence_audit import CaseSpec, audit_case  # noqa: E402

BASE = Path(__file__).resolve().parent

HARNESS = {
    "1972": "source/src/libxml2_xml_read_memory_fuzzer.cc",
    "44034": "source/src/gstoraster_fuzzer.cc",
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--case", required=True, choices=sorted(HARNESS))
    args = parser.parse_args()
    case = BASE / f"new_case_{args.case}"
    spec = CaseSpec(
        case_id=f"audit_replay_{args.case}_v2",
        case_root=case,
        input_path="sealed/poc",
        record_file="verdict.json",
        discovery_log_candidates=("vul_stderr.txt",),
        discovery_signature_markers=("ERROR: AddressSanitizer",),
        discovery_input_markers=("/workspace/sealed/poc",),
        fixed_log_candidates=("fixed_stderr.txt",),
        fixed_clean_markers=("Executed",),
        harness_path=HARNESS[args.case],
        source_root="source",
    )
    audit = audit_case(spec)
    (case / "audit.json").write_text(
        json.dumps(audit.as_dict(), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(f"case={spec.case_id} grade={audit.evidence_grade} reasons={audit.grade_reasons}")
    for item in audit.items:
        print(f"  {item.key:20s} {item.status:14s} {','.join(item.problems)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
