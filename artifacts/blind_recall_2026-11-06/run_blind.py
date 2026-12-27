"""AUD-26 blind recall runner.

Reads ONLY ``blind_config.json`` (no ground truth), runs the existing static
taint projection and the existing read-only triage, and writes one result JSON
per case. Ground truth is not touched here.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vulnagent.research.program_index import ensure_taint, index_from_ingest_and_map  # noqa: E402
from vulnagent.research.program_model import ProgramModelProvider  # noqa: E402
from vulnagent.research.taint import TaintCaps  # noqa: E402
from vulnagent.research.taint_triage import triage_taint_paths  # noqa: E402


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_case(cfg: dict[str, Any]) -> dict[str, Any]:
    source_dir = (ROOT / cfg["source_dir"]).resolve()
    snapshot_id = str(cfg["snapshot_id"])

    started = time.monotonic()
    program_map = asyncio.run(
        ProgramModelProvider().build(
            source_dir,
            project_identity=source_dir.name,
            task_id="aud26-blind",
            target_id=snapshot_id,
            source_snapshot_id=snapshot_id,
        )
    )
    parse_elapsed = round(time.monotonic() - started, 2)

    entries = [str(item) for item in cfg["entries"]]
    scope = cfg.get("scope_files")
    macro_reads = cfg.get("macro_reads")
    index = index_from_ingest_and_map(
        None,
        program_map,
        source_snapshot_id=snapshot_id,
        taint_entry_names=entries,
        taint_scope_files=scope,
        taint_macro_reads=macro_reads,
    )
    summary = ensure_taint(index, caps=TaintCaps(), program_map=program_map).taint
    total_elapsed = round(time.monotonic() - started, 2)

    paths = list(getattr(summary, "paths", ()) or ())
    report = triage_taint_paths(summary)

    all_sink_locations: dict[str, dict[str, Any]] = {}
    for path in paths:
        sink = getattr(path, "sink", None)
        if sink is None:
            continue
        key = f"{getattr(sink, 'file', '')}:{getattr(sink, 'line', 0)}"
        entry = all_sink_locations.setdefault(
            key,
            {
                "file": str(getattr(sink, "file", "")),
                "line": int(getattr(sink, "line", 0) or 0),
                "function": str(getattr(sink, "function", "")),
                "subtype": str(getattr(sink, "subtype", "")),
                "tier": str(getattr(sink, "tier", "")),
                "path_count": 0,
            },
        )
        entry["path_count"] += 1

    return {
        "case_id": cfg["id"],
        "source_dir": str(source_dir),
        "snapshot_id": snapshot_id,
        "entries": entries,
        "scope_files": scope,
        "macro_reads": macro_reads,
        "caps": TaintCaps().to_dict(),
        "parser": getattr(index, "parser", ""),
        "entry_basis": list(getattr(index, "taint_entry_basis", ()) or ()),
        "scope_frozen": list(getattr(index, "taint_scope_files", ()) or ()),
        "status": summary.status,
        "reason": summary.reason,
        "truncated": bool(summary.truncated),
        "counters": dict(summary.counters),
        "path_count": len(paths),
        "path_tier_counts": {
            tier: sum(1 for item in paths if getattr(item.sink, "tier", "") == tier)
            for tier in ("write", "exec", "leak", "read")
        },
        "path_subtype_counts": {
            subtype: sum(1 for item in paths if getattr(item.sink, "subtype", "") == subtype)
            for subtype in sorted({str(getattr(item.sink, "subtype", "")) for item in paths})
        },
        "sink_location_count": len(all_sink_locations),
        "sink_locations": sorted(
            all_sink_locations.values(), key=lambda item: (-item["path_count"], item["file"], item["line"])
        )[:400],
        "triage": report.to_dict(),
        "elapsed": {
            "parse_sec": parse_elapsed,
            "total_sec": total_elapsed,
        },
    }


def main() -> None:
    config_path = HERE / "blind_config.json"
    config = json.loads(config_path.read_text(encoding="utf-8"))
    frozen = {
        "config_sha256": sha256_file(config_path),
        "runner_sha256": sha256_file(Path(__file__).resolve()),
    }
    wanted = sys.argv[1:]
    cases = [item for item in config["cases"] if not wanted or item["id"] in wanted]
    for case in cases:
        result = run_case(case)
        result["frozen"] = frozen
        tag = os.environ.get("AUD27_TAG", "")
        out = HERE / (f"run_{tag}_{case['id']}.json" if tag else f"run_{case['id']}.json")
        out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        print(
            f"{case['id']}: status={result['status']} reason={result['reason']} "
            f"paths={result['path_count']} locations={result['sink_location_count']} "
            f"leads={result['triage']['lead_location_count']} elapsed={result['elapsed']}"
        )


if __name__ == "__main__":
    main()
