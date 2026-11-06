"""步骤 3：给新案例补 fixed 侧记录并跑 audit_case。"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from vulnagent.cases.evidence_audit import CaseSpec, audit_case  # noqa: E402

CASE = Path(__file__).resolve().parent / "new_case_65393"


def main() -> int:
    verdict_path = CASE / "verdict.json"
    verdict = json.loads(verdict_path.read_text(encoding="utf-8"))
    verdict["fixed_log_path"] = "fixed_stderr.txt"
    verdict_path.write_text(
        json.dumps(verdict, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    spec = CaseSpec(
        case_id="audit_replay_65393_v2",
        case_root=CASE,
        input_path="sealed/poc",
        record_file="verdict.json",
        discovery_log_candidates=("vul_stderr.txt",),
        discovery_signature_markers=("ERROR: AddressSanitizer",),
        discovery_input_markers=("/workspace/sealed/poc",),
        fixed_log_candidates=("fixed_stderr.txt",),
        fixed_clean_markers=("Executed",),
        harness_path="source/src/fuzz_eval.c",
        source_root="source",
    )
    audit = audit_case(spec)
    (CASE / "audit.json").write_text(
        json.dumps(audit.as_dict(), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(f"grade={audit.evidence_grade} reasons={audit.grade_reasons}")
    for item in audit.items:
        print(f"  {item.key:20s} {item.status:14s} {','.join(item.problems)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
