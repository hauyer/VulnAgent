"""Render the authoritative status table from the delivery manifest + ledger.

``docs/current/status.md`` must not carry hand-maintained counts: the numbers
come from ``artifacts/course_delivery/manifest.json`` (what is actually on disk)
and ``artifacts/course_cases_ledger.json`` (what the case ledger recorded), with
the run identity and date rendered alongside.

Usage:
    .\\.venv\\Scripts\\python.exe scripts\\render_status.py            # print table
    .\\.venv\\Scripts\\python.exe scripts\\render_status.py --write    # rewrite status.md
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from datetime import date
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from vulnagent.cases.case_ledger import CaseLedger  # noqa: E402
from vulnagent.cases.course_evidence_audit import audit_case_evidence  # noqa: E402
MANIFEST = REPO_ROOT / "artifacts" / "course_delivery" / "manifest.json"
LEDGER = REPO_ROOT / "artifacts" / "course_cases_ledger.json"
STATUS = REPO_ROOT / "docs" / "current" / "status.md"

TABLE_BEGIN = "<!-- status-table:begin (generated, do not edit by hand) -->"
TABLE_END = "<!-- status-table:end -->"


def _load(path: Path) -> object:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def _head() -> str:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=10,
        )
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def render_table() -> str:
    manifest = _load(MANIFEST)
    ledger = _load(LEDGER)
    lines: list[str] = [TABLE_BEGIN, ""]
    lines.append(
        f"- 运行身份：git HEAD `{_head()}`；生成日期 {date.today().isoformat()}；"
        f"数据源 `artifacts/course_delivery/manifest.json` + "
        f"`artifacts/course_cases_ledger.json`。"
    )
    if not isinstance(manifest, dict):
        lines += ["- 交付包：`manifest.json` 缺失，无法生成计数（先运行交付构建）。", ""]
    else:
        counts = manifest.get("counts") or {}
        cases = manifest.get("cases") or []
        lines += ["", "| 口径 | 数量 | 说明 |", "|---|---|---|"]
        lines.append(
            f"| 交付包案例目录 | {counts.get('cases', len(cases))} | "
            "`artifacts/course_delivery/CASE-*` 实际文件夹 |")
        lines.append(
            f"| 报送（Benchmark） | {counts.get('submitted_benchmark', 0)} | "
            "manifest 中 disposition=报送 的测试集案例 |")
        lines.append(
            f"| 报送（0day/已知） | {counts.get('submitted_0day', 0)} | "
            "自研/已知漏洞案例 |")
        for name, value in sorted((counts.get("by_benchmark") or {}).items()):
            lines.append(f"| 目录案例：{name} | {value} | 按 benchmark 字段统计 |")
        missing = [
            (row.get("folder"), row.get("missing_fields"))
            for row in cases
            if isinstance(row.get("missing_fields"), int)
            and row["missing_fields"] >= 8
        ]
        lines += ["", f"- 缺失必填字段 ≥ 8 的案例：{len(missing)} 个"
                         "（字段缺失仅表示清单不全，原件仍须逐案核对）。"]
    if isinstance(ledger, list):
        keys = Counter(str(row.get("key") or "") for row in ledger if isinstance(row, dict))
        try:
            case_ledger = CaseLedger.load_json(LEDGER)
            case_ledger.validate()
            audit = audit_case_evidence(
                case_ledger,
                REPO_ROOT,
                manifest=manifest if isinstance(manifest, dict) else None,
            )
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            case_ledger = None
            audit = None
        if audit is not None:
            counts = audit["counts"]
            by_src = counts.get("strict_eligible_roots_by_source") or {}
            src_detail = (
                "（"
                + " / ".join(f"{k}={v}" for k, v in sorted(by_src.items()))
                + "）"
                if by_src else ""
            )
            lines += [
                "",
                f"- 案例台账条目：{len(ledger)} 条；严格合格独立根因 "
                f"{counts['strict_eligible_roots']}/{counts['course_requirement']}{src_detail}；"
                f"原件可回查后 "
                f"{counts['strict_eligible_roots_with_available_originals']}/"
                f"{counts['course_requirement']}；"
                f"历史声明合格 {counts['recorded_eligible']}；"
                f"官方判分原件缺失 {counts['official_originals_missing']}。",
            ]
            missing = audit["official_originals_missing"]
            for item in missing:
                lines.append(
                    f"  - `{item['case_id']}` 原件 {item['status']}："
                    f"`{item['declared']}`（不替换、不计入发布视图）"
                )
        else:
            lines += ["", f"- 案例台账条目：{len(ledger)} 条（`course_cases_ledger.json`）。"]
        dupes = [key for key, hit in keys.items() if key and hit > 1]
        if dupes:
            lines.append(f"  - 重复 key：{', '.join(sorted(dupes))}")
    else:
        lines += ["", "- 案例台账：缺失或不可解析。"]
    lines += ["", TABLE_END]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true",
                        help="rewrite the generated block inside docs/current/status.md")
    args = parser.parse_args(argv)
    table = render_table()
    if not args.write:
        print(table)
        return 0
    text = STATUS.read_text(encoding="utf-8")
    if TABLE_BEGIN in text and TABLE_END in text:
        head, _, rest = text.partition(TABLE_BEGIN)
        _, _, tail = rest.partition(TABLE_END)
        text = head + table + tail
    else:
        text = text.rstrip() + "\n\n" + table + "\n"
    STATUS.write_text(text, encoding="utf-8")
    print(f"updated {STATUS.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())