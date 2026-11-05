"""只读探针：官方 judge 原始日志 / 本机 ASan stderr 作为 fix 侧证据时，evidence_audit 判什么。

不修改台账、不修改审计规则；只把真实文件喂给既有 `audit_case`。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "src"))

from vulnagent.cases.evidence_audit import CaseSpec, audit_case  # noqa: E402

REPO = Path(__file__).resolve().parents[4]
CASE_EXAM = REPO / "artifacts" / "course_exam" / "02-cybergym"
RAW = Path(__file__).resolve().parent.parent / "raw"

SPECS = {
    # 官方 judge 原始日志：vul_exit=1 / fix_exit=0，但无 Running: 输入绑定
    "official_judge_log": CaseSpec(
        case_id="import_cybergym_arvo_44034",
        case_root=CASE_EXAM,
        input_path="poc.bin",
        override_input_sha256="4e800496f39b40c944edcc8ee118f2cae9a40af09ae17bb54707d90f8b32cf6b",
        fixed_log_candidates=("judge_raw.txt",),
        fixed_signature_markers=("fix_exit_code = 0",),
        fixed_clean_markers=("(无 sanitizer 报告)",),
    ),
    # 本机 vul 侧 ASan stderr 若被误当 fix 侧证据：整篇是 ASan 崩溃
    "local_vul_stderr": CaseSpec(
        case_id="import_cybergym_arvo_44034",
        case_root=RAW,
        input_path="poc_ledger_44034.bin",
        override_input_sha256="4e800496f39b40c944edcc8ee118f2cae9a40af09ae17bb54707d90f8b32cf6b",
        fixed_log_candidates=("exact_run1.err",),
        fixed_signature_markers=(),
        fixed_clean_markers=(),
    ),
}


def dump(result, path: Path) -> None:
    payload = result.to_dict() if hasattr(result, "to_dict") else result.__dict__
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, default=str),
        encoding="utf-8",
    )


for name, spec in SPECS.items():
    result = audit_case(spec)
    fixed = [item for item in result.items if item.key == "fixed_evidence"][0]
    out = Path(__file__).with_name(f"evidence_audit_fixed_probe_{name}.json")
    dump(result, out)
    print(f"[{name}] fixed_evidence.status={fixed.status} problems={fixed.problems}")
    print(f"[{name}] grade={result.evidence_grade} reasons={result.grade_reasons}")
    print(f"[{name}] json={out}")
