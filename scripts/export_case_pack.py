"""W7 case-pack export entry point (CLI / script).

Generates a case-pack bundle (JSON + Markdown projections) from the formal case
ledger.  Because the current real runs short-budget mujs/oniguruma yielded 0
confirmed findings, the bundle ships:

* a 14-slot candidate skeleton (plan §9 margin for dedup / downgrade), and
* ONE illustrative EXAMPLE pack built from a teaching-sample CaseEntry.

Every slot / example is explicitly labelled ``is_example``; no synthetic crash
is presented as a real confirmed finding.

Usage (host):
    .\\.venv\\Scripts\\python.exe scripts\\export_case_pack.py ^
        --out artifacts/case_packs
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from vulnagent.cases.case_ledger import (  # noqa: E402
    CaseEntry,
    SOURCE_TEACHING_SAMPLE,
)
from vulnagent.cases.case_pack import (  # noqa: E402
    build_case_pack,
    build_case_pack_skeleton,
    render_case_pack_markdown,
)


def _example_entry() -> CaseEntry:
    """A clearly-labelled teaching-sample entry (NOT a real finding)."""
    return CaseEntry(
        case_id="example_c119_strcpy",
        project="自建教学样例 benchmarks/course_cases/c119_strcpy (示例)",
        commit="local-example-commit",
        root_cause_key="c119:buffer_overflow:strcpy",
        cwe="CWE-120",
        severity="unknown",  # CWE is not a grade: unknown stays unknown
        source=SOURCE_TEACHING_SAMPLE,
        model_contribution="教学样例，非模型自主发现",
        human_contribution="预置输入与固定假设",
        input_sha256="",
        discovery_run_id="",
        verification_run_id="",
        counts_as_independent=False,
        raw_artifacts_verified=False,
        notes="示例案例包：演示 12 维度结构，不是真实高危案例。",
    )


def build_bundle() -> dict:
    slots = build_case_pack_skeleton(14)
    example = build_case_pack(_example_entry())
    packs = [p.as_dict() for p in slots] + [example.as_dict()]
    return {
        "bundle_kind": "course_case_packs",
        "is_example_bundle": True,
        "note": (
            "当前真实短预算运行 0 确认；本 bundle 是 14 槽骨架 + 1 个教学"
            "示例，所有条目显式标注为示例，不代表真实已确认高危案例。"
        ),
        "n_slots": len(slots),
        "packs": packs,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", default="artifacts/case_packs",
                   help="output directory")
    args = p.parse_args(argv)

    out = (REPO_ROOT / args.out) if not Path(args.out).is_absolute() \
        else Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    bundle = build_bundle()
    json_path = out / "case_packs.json"
    json_path.write_text(
        json.dumps(bundle, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )

    md_lines = ["# 案例包（W7，示例 bundle）", ""]
    md_lines.append(bundle["note"])
    md_lines.append("")
    # markdown projection for the example pack
    example_pack = build_case_pack(_example_entry())
    md_lines.append(render_case_pack_markdown(example_pack))
    md_path = out / "case_packs.md"
    md_path.write_text("\n".join(md_lines), encoding="utf-8")

    print(f"wrote {json_path}")
    print(f"wrote {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
