"""AUD-26 post-run diagnostic (OPEN BOOK, never part of the recall number).

Answers only the four-way failure attribution for a target that produced zero
leads: is the sink registered, is the target reachable from the entry, is the
target inside the configured scope, or was the projection cut by a cap.

It reads the truth file only AFTER the blind runs. It does not change any
production rule and does not re-run the whole-project projection with other caps.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "experiments"))

from taint_recall_eval import bare_function, build_program_map, canonical  # noqa: E402
from vulnagent.research.program_index import ensure_taint, index_from_ingest_and_map  # noqa: E402
from vulnagent.research.taint import TaintCaps, _reachable_names  # noqa: E402


def symbol_files(program_map: object, function: str) -> list[str]:
    files = {
        canonical(getattr(item, "file", ""))
        for item in getattr(program_map, "symbols", ()) or ()
        if getattr(item, "kind", "") in {"function", "method"}
        and bare_function(getattr(item, "qualified_name", "") or getattr(item, "name", ""))
        == function
    }
    files.discard("")
    return sorted(files)


def diagnose(case_id: str, cfg: dict[str, Any], truth: dict[str, Any]) -> dict[str, Any]:
    source_dir = (ROOT / cfg["source_dir"]).resolve()
    snapshot_id = str(cfg["snapshot_id"])
    entries = [str(item) for item in cfg["entries"]]
    truth_file = canonical(truth["file"])
    truth_line = int(truth["line"])
    truth_function = bare_function(truth["function"])

    program_map = build_program_map(source_dir, snapshot_id)

    defining_files = symbol_files(program_map, truth_function)
    reachable = _reachable_names(program_map, entries)
    reachable_bases = {bare_function(item) for item in reachable}

    scoped: dict[str, Any] = {}
    if defining_files:
        scope_file = defining_files[0]
        index = index_from_ingest_and_map(
            None,
            program_map,
            source_snapshot_id=snapshot_id,
            taint_entry_names=[truth_function],
            taint_scope_files=[scope_file],
        )
        summary = ensure_taint(index, caps=TaintCaps(), program_map=program_map).taint
        function_summary = summary.summary_table.get(truth_function) or summary.summary_table.get(
            f"{Path(scope_file).stem}.{truth_function}"
        )
        direct_sinks = list(getattr(function_summary, "direct_sinks", ()) or ())
        sink_line_hit = sorted(
            item for item in direct_sinks if f"{truth_file}:{truth_line}:" in item.lower()
        )
        paths = list(summary.paths or ())
        paths_at_truth = [
            {
                "path_id": path.path_id,
                "subtype": getattr(path.sink, "subtype", ""),
                "sink_file": getattr(path.sink, "file", ""),
                "sink_line": int(getattr(path.sink, "line", 0) or 0),
            }
            for path in paths
            if canonical(getattr(path.sink, "file", "")) == truth_file
            and int(getattr(path.sink, "line", 0) or 0) == truth_line
        ]
        scoped = {
            "scope_file": scope_file,
            "status": summary.status,
            "reason": summary.reason,
            "path_count": len(paths),
            "direct_sink_count": len(direct_sinks),
            "direct_sinks_sample": direct_sinks[:10],
            "truth_line_in_direct_sinks": sink_line_hit,
            "paths_at_truth": paths_at_truth[:8],
            "function_summary_present": function_summary is not None,
        }
    else:
        scoped = {
            "scope_file": "",
            "status": "unscopable",
            "reason": "truth_file_defines_no_function_fact (macro/header line)",
        }

    return {
        "case_id": case_id,
        "truth": {"file": truth["file"], "line": truth_line, "function": truth_function},
        "config_entries": entries,
        "truth_function_defining_files": defining_files,
        "reachable_from_entry": truth_function in reachable_bases,
        "reachable_function_count": len(reachable),
        "scoped_sink_check": scoped,
    }


def main() -> None:
    config = json.loads((HERE / "blind_config.json").read_text(encoding="utf-8"))
    truth = json.loads((HERE / "truth.json").read_text(encoding="utf-8"))["cases"]
    wanted = sys.argv[1:]
    cases = [item for item in config["cases"] if not wanted or item["id"] in wanted]
    for case in cases:
        result = diagnose(case["id"], case, truth[case["id"]])
        out = HERE / f"diagnostics_{case['id']}.json"
        out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
