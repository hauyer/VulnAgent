"""AUD-27 T1: budget-consumption evidence, read-only.

Re-runs the SAME frozen blind config with the SAME default caps, and only adds
external observability (monkeypatched wrappers) around the existing tracer:

* every SAMPLE-th global-flow hit: elapsed, per-source path counts by tier,
  current function (growth curve before the cap);
* max call-chain edges / function span seen, and the actual chain at the depth
  where ``max_path_len`` blocks (function span per edge count).

No production rule is changed; ``taint.py`` is untouched.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BLIND = ROOT / "artifacts" / "blind_recall_2026-11-06"
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "experiments"))

from taint_recall_eval import build_program_map  # noqa: E402
from vulnagent.research import taint as taint_mod  # noqa: E402
from vulnagent.research.program_index import index_from_ingest_and_map  # noqa: E402

SAMPLE = 8192


def install_patches() -> dict[str, Any]:
    stats: dict[str, Any] = {
        "samples": [],
        "walk_calls": 0,
        "max_edges": 0,
        "max_span": 0,
        "deep_chains": [],
        "flow_events": 0,
    }
    started = time.monotonic()

    original_walk = taint_mod._Tracer._walk
    original_tainted = taint_mod._Tracer._tainted_arg

    def walk(self, function, tainted, *, steps, edges, visited, via_global):
        stats["walk_calls"] += 1
        span = len({step.function for step in steps}) + 1
        stats["max_edges"] = max(stats["max_edges"], edges)
        stats["max_span"] = max(stats["max_span"], span)
        if edges >= self.caps.max_path_len - 1 and len(stats["deep_chains"]) < 40:
            stats["deep_chains"].append(
                {
                    "edges": edges,
                    "span": span,
                    "visited": sorted(visited)[:40],
                    "step_functions": [step.function for step in steps][:40],
                    "step_kinds": [step.kind for step in steps][:40],
                    "current_function": function,
                }
            )
        return original_walk(
            self, function, tainted,
            steps=steps, edges=edges, visited=visited, via_global=via_global,
        )

    def tainted_arg(self, identifiers, tainted):
        result = original_tainted(self, identifiers, tainted)
        if self.global_flows:
            stats["flow_events"] = max(stats["flow_events"], self.global_flows)
            if self.global_flows % SAMPLE == 0:
                stats["samples"].append(
                    {
                        "flow": self.global_flows,
                        "t": round(time.monotonic() - started, 2),
                        "per_source": self.per_source,
                        "paths": {tier: len(items) for tier, items in self.paths.items()},
                        "walk_calls": stats["walk_calls"],
                    }
                )
        return result

    taint_mod._Tracer._walk = walk
    taint_mod._Tracer._tainted_arg = tainted_arg
    return stats


def main() -> None:
    config = json.loads((BLIND / "blind_config.json").read_text(encoding="utf-8"))
    frozen_sha = (BLIND / "frozen.sha256").read_text(encoding="utf-8").splitlines()[3].split()[0]
    out_dir = HERE
    out_dir.mkdir(parents=True, exist_ok=True)

    wanted = sys.argv[1:]
    for case in [c for c in config["cases"] if not wanted or c["id"] in wanted]:
        source_dir = (ROOT / case["source_dir"]).resolve()
        snapshot = str(case["snapshot_id"])
        started = time.monotonic()
        program_map = build_program_map(source_dir, snapshot)
        parse_sec = round(time.monotonic() - started, 2)
        stats = install_patches()
        index = index_from_ingest_and_map(
            None,
            program_map,
            source_snapshot_id=snapshot,
            taint_entry_names=[str(item) for item in case["entries"]],
            taint_scope_files=None,
        )
        summary = index.taint
        result = {
            "case_id": case["id"],
            "frozen_config_sha256": frozen_sha,
            "entry_basis": list(index.taint_entry_basis),
            "status": summary.status,
            "reason": summary.reason,
            "counters": dict(summary.counters),
            "caps": dict(summary.caps),
            "parse_sec": parse_sec,
            "total_sec": round(time.monotonic() - started, 2),
            "observability": {
                "flow_events_at_stop": stats["flow_events"],
                "walk_calls": stats["walk_calls"],
                "max_edges": stats["max_edges"],
                "max_span": stats["max_span"],
                "samples": stats["samples"],
                "deep_chains": stats["deep_chains"],
            },
        }
        (out_dir / f"budget_{case['id']}.json").write_text(
            json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(
            f"{case['id']}: status={summary.status} reason={summary.reason} "
            f"flows={stats['flow_events']} walks={stats['walk_calls']} "
            f"max_edges={stats['max_edges']} max_span={stats['max_span']} "
            f"total_sec={result['total_sec']}"
        )


if __name__ == "__main__":
    main()
