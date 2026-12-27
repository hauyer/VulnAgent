"""AUD-26/27 blind comparison: lead set vs frozen truth (open-book, post-run)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent


def bare(name: object) -> str:
    text = str(name or "")
    return text.rsplit("::", 1)[-1].rsplit(".", 1)[-1]


def verdict_for(run: dict[str, Any], truth: dict[str, Any]) -> dict[str, Any]:
    leads = (run.get("triage") or {}).get("leads") or []
    truth_file = str(truth["file"]).replace("\\", "/")
    truth_line = int(truth["line"])
    truth_fn = bare(truth["function"])
    exact = [item for item in leads if str(item["file"]).replace("\\", "/").endswith(truth_file) and int(item["line"]) == truth_line]
    function = [item for item in leads if bare(item["function"]) == truth_fn]
    same_file = [item for item in leads if str(item["file"]).replace("\\", "/").endswith(truth_file)]
    if exact:
        level = "exact"
        chosen = exact[0]
    elif function:
        level = "function"
        chosen = function[0]
    elif same_file:
        level = "file"
        chosen = same_file[0]
    else:
        level = "miss"
        chosen = None
    return {
        "verdict": level,
        "rank": (chosen or {}).get("rank"),
        "rank_total_leads": len(leads),
        "exact_line_present": bool(exact),
        "function_present": bool(function),
        "file_present": bool(same_file),
        "status": run.get("status"),
        "reason": run.get("reason"),
        "lead_count": len(leads),
        "path_count": run.get("path_count"),
    }


def main() -> None:
    truth = json.loads((HERE / "truth.json").read_text(encoding="utf-8"))["cases"]
    out: dict[str, Any] = {}
    for case_id in sorted(truth):
        out[case_id] = {}
        for tag in ("round1", "round2"):
            path = HERE / f"{tag}_{case_id}.json"
            if path.exists():
                out[case_id][tag] = verdict_for(json.loads(path.read_text(encoding="utf-8")), truth[case_id])
        run = HERE / f"run_round2_{case_id}.json"
        if run.exists():
            out[case_id]["round2"] = verdict_for(json.loads(run.read_text(encoding="utf-8")), truth[case_id])
    (HERE / "verdict.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
