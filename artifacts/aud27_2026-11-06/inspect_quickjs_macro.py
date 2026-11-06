"""AUD-27 T3 diagnosis: where the quickjs truth write actually lives."""

from __future__ import annotations

import asyncio
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vulnagent.research.program_model import ProgramModelProvider  # noqa: E402

SOURCE = ROOT / "artifacts" / "_blind_src_2026-11-06" / "quickjs"
TARGETS = {"__list_add", "list_add_tail", "list_add", "add_gc_object"}


def bare(value: object) -> str:
    text = str(value or "")
    return text.rsplit(".", 1)[-1].rsplit("::", 1)[-1]


def target_kinds(fact: dict) -> list[str]:
    kinds = []
    for item in fact.get("write_targets") or ():
        if isinstance(item, dict):
            kinds.append(str(item.get("kind") or ""))
        else:
            kinds.append(str(getattr(item, "kind", "")))
    return kinds


def main() -> None:
    pm = asyncio.run(ProgramModelProvider().build(SOURCE))
    symbols = [
        {"name": item.name, "qualified": item.qualified_name, "file": item.file, "kind": item.kind}
        for item in pm.symbols
        if Path(str(item.file)).name in {"list.h", "quickjs.c"}
        and item.name in TARGETS
    ]
    facts = [
        fact for fact in pm.call_facts
        if bare(fact.get("qualified_function") or fact.get("function")) in TARGETS
    ]
    counts = Counter(
        f"{fact.get('kind')}:{','.join(target_kinds(fact)) or '-'}" for fact in facts
    )
    assignments = [
        {
            "file": fact.get("file"),
            "line": fact.get("line"),
            "function": bare(fact.get("qualified_function") or fact.get("function")),
            "kind": fact.get("kind"),
            "write_targets": fact.get("write_targets"),
        }
        for fact in facts
        if fact.get("kind") == "assignment"
    ]
    result = {
        "symbols": symbols,
        "fact_count": len(facts),
        "counts_by_kind_and_target": dict(sorted(counts.items())),
        "assignment_facts": assignments[:40],
    }
    (HERE / "t3_quickjs_probe.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(json.dumps({"symbols": symbols, "fact_count": len(facts), "counts": dict(counts)}))


if __name__ == "__main__":
    main()
