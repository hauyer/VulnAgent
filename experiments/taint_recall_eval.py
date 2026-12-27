"""AUD-19 taint-recall evaluation (offline, read-only, repeatable).

Runs the EXISTING taint projection (``build_taint_summary`` with the default
``TaintCaps``) once per configured case, then compares the produced sink
locations with a frozen ground truth. It does not change any production
semantics and never calls a model, Docker, or the network.

Usage:
    python experiments/taint_recall_eval.py --cases experiments/taint_recall_cases.json
    python experiments/taint_recall_eval.py --only ghostscript-44034
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vulnagent.research.capacity_facts import build_capacity_facts  # noqa: E402
from vulnagent.research.program_index import ensure_taint, index_from_ingest_and_map  # noqa: E402
from vulnagent.research.program_model import ProgramModelProvider  # noqa: E402
from vulnagent.research.taint import TaintCaps  # noqa: E402
from vulnagent.research.taint_triage import RANKING_KEY_FIELDS, triage_taint_paths  # noqa: E402


def canonical(value: object) -> str:
    """Same spelling rule as ``taint._canonical_source_file``."""

    text = str(value or "").strip().replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text


def function_identity(fact: dict[str, Any]) -> str:
    """Same identity rule as ``taint._facts_by_function``."""

    return str(fact.get("qualified_function") or fact.get("function") or "")


def defined_functions(index: object, scope_file: str) -> list[str]:
    """Function identities defined in one canonical source file."""

    names: set[str] = set()
    for fact in getattr(index, "source_facts", ()) or ():
        if fact.get("kind") == "control_flow_summary":
            continue
        if canonical(fact.get("file")) == scope_file:
            name = function_identity(fact)
            if name:
                names.add(name)
    for item in getattr(index, "function_ranges", ()) or ():
        if canonical(getattr(item, "file", "")) == scope_file:
            qualified = getattr(item, "qualified_name", "") or getattr(item, "name", "")
            if qualified:
                names.add(str(qualified))
            if getattr(item, "name", ""):
                names.add(str(item.name))
    return sorted(names)


def defined_files(index: object) -> set[str]:
    files = {canonical(getattr(item, "file", "")) for item in getattr(index, "function_ranges", ()) or ()}
    files |= {canonical(fact.get("file")) for fact in getattr(index, "source_facts", ()) or ()}
    files.discard("")
    return files


def resolve_scope_file(index: object, requested: str) -> str:
    """Resolve a configured trailing path to the index's canonical file spelling."""

    wanted = canonical(requested)
    files = defined_files(index)
    exact = {item for item in files if item == wanted}
    if exact:
        return sorted(exact)[0]
    suffix = {item for item in files if item.endswith("/" + wanted) or item.endswith(wanted)}
    if len(suffix) == 1:
        return next(iter(suffix))
    raise SystemExit(
        f"scope file {requested!r} resolved to {sorted(suffix)} "
        f"(defined files: {len(files)}); refusing to guess"
    )


def build_program_map(source_dir: Path, snapshot_id: str):
    return asyncio.run(
        ProgramModelProvider().build(
            source_dir,
            project_identity=source_dir.name,
            task_id="taint-recall",
            target_id=snapshot_id or "target",
            source_snapshot_id=snapshot_id,
        )
    )


def bare_function(name: object) -> str:
    """Function identity: strip file/namespace qualifiers.

    Tree-sitter facts qualify names as ``file.function`` / ``ns::Class::method``;
    the comparison target is the bare C/C++ identifier.
    """

    text = str(name or "").strip()
    if "::" in text:
        text = text.rsplit("::", 1)[-1]
    if "." in text:
        text = text.rsplit(".", 1)[-1]
    return text


def classify(paths: list[Any], truth: dict[str, Any], truth_file: str) -> dict[str, Any]:
    """Four-level verdict, frozen by the spec. No ranking is invented."""

    counts = {"exact": 0, "function": 0, "file": 0, "miss": 0}
    examples: dict[str, str] = {}
    witnesses: dict[str, dict[str, Any]] = {}
    locations: dict[str, dict[str, Any]] = {}
    truth_line = int(truth["line"])
    truth_function = bare_function(truth["function"])
    for path in paths:
        sink = getattr(path, "sink", None)
        if sink is None:
            continue
        if canonical(getattr(sink, "file", "")) != truth_file:
            continue
        line = int(getattr(sink, "line", 0) or 0)
        function = bare_function(getattr(sink, "function", ""))
        key = f"{function}:{line}"
        entry = locations.setdefault(key, {"function": function, "line": line, "count": 0})
        entry["count"] += 1
        if line == truth_line:
            level = "exact"
        elif function == truth_function:
            level = "function"
        else:
            level = "file"
        counts[level] += 1
        examples.setdefault(level, str(getattr(path, "path_id", "")))
        if level not in witnesses:
            source = getattr(path, "source", None)
            witnesses[level] = {
                "path_id": str(getattr(path, "path_id", "")),
                "source": {
                    "function": bare_function(getattr(source, "function", "")),
                    "name": str(getattr(source, "name", "")),
                    "kind": str(getattr(source, "kind", "")),
                },
                "sink": {
                    "function": function,
                    "line": line,
                    "sink_name": str(getattr(sink, "sink_name", "")),
                    "tier": str(getattr(sink, "tier", "")),
                    "driven_by": str(getattr(sink, "driven_by", "")),
                },
                "path_len": int(getattr(path, "path_len", 0) or 0),
                "confidence": str(getattr(path, "confidence", "")),
            }
    verdict = (
        "exact" if counts["exact"] else
        "function" if counts["function"] else
        "file" if counts["file"] else
        "miss"
    )
    locations = dict(
        sorted(locations.items(), key=lambda item: (-item[1]["count"], item[0]))[:200]
    )
    return {
        "verdict": verdict,
        "counts": counts,
        "examples": examples,
        "witnesses": witnesses,
        "sink_locations": locations,
    }


def run_case(cfg: dict[str, Any]) -> dict[str, Any]:
    case_id = str(cfg["id"])
    source_dir = (ROOT / cfg["source_dir"]).resolve()
    snapshot_id = str(cfg.get("snapshot_id") or f"aud19-{case_id}")

    started = time.monotonic()
    program_map = build_program_map(source_dir, snapshot_id)

    frozen = cfg.get("frozen_index")
    macro_reads = cfg.get("taint_macro_reads")
    if frozen:
        frozen_path = (ROOT / frozen).resolve()
        frozen_index = json.loads(frozen_path.read_text(encoding="utf-8"))
        entries = [str(item) for item in frozen_index.get("taint_entry_basis") or []]
        scope = [str(item) for item in frozen_index.get("taint_scope_files") or []]
        entry_mode = "frozen_index"
        index = index_from_ingest_and_map(
            None,
            program_map,
            source_snapshot_id=snapshot_id,
            taint_entry_names=entries or None,
            taint_scope_files=scope or None,
            taint_macro_reads=macro_reads,
        )
    else:
        entry_mode = str(cfg.get("entry_mode") or "all_in_scope")
        # The first index is only used to resolve the canonical scope spelling.
        provisional_index = index_from_ingest_and_map(
            None, program_map, source_snapshot_id=snapshot_id
        )
        scope_file = resolve_scope_file(provisional_index, str(cfg["scope_file"]))
        if entry_mode == "explicit":
            entries = [str(item) for item in cfg.get("entries") or []]
        elif entry_mode == "all_in_scope":
            entries = defined_functions(provisional_index, scope_file)
        else:
            raise SystemExit(f"unknown entry_mode {entry_mode!r}")
        scope = [scope_file]
        index = index_from_ingest_and_map(
            None,
            program_map,
            source_snapshot_id=snapshot_id,
            taint_entry_names=entries,
            taint_scope_files=scope,
            taint_macro_reads=macro_reads,
        )

    # The index computes the taint projection at construction time and then
    # releases ``source_facts``; ``ensure_taint`` returns that frozen summary.
    summary = ensure_taint(index, caps=TaintCaps(), program_map=program_map).taint
    elapsed = round(time.monotonic() - started, 2)

    paths = list(getattr(summary, "paths", ()) or ())
    result: dict[str, Any] = {
        "case_id": case_id,
        "source_dir": str(source_dir),
        "snapshot_id": snapshot_id,
        "entry_mode": entry_mode,
        "entry_count": len(entries),
        "entries": entries,
        "scope_files": scope,
        "status": summary.status,
        "reason": summary.reason,
        "path_count": len(paths),
        "truncated": bool(summary.truncated),
        "counters": dict(summary.counters),
        "elapsed_sec": elapsed,
        "parser": getattr(index, "parser", ""),
        "taint_macro_reads": list(getattr(index, "taint_macro_reads", ()) or ()),
        "tier_counts": {
            tier: sum(1 for item in paths if getattr(item.sink, "tier", "") == tier)
            for tier in ("write", "exec", "leak", "read")
        },
        "subtype_counts": {
            subtype: sum(
                1 for item in paths
                if getattr(item.sink, "subtype", "") == subtype
            )
            for subtype in (
                "lib_read", "macro_read", "array_index_read", "array_index_write",
            )
        },
    }

    truth = cfg.get("ground_truth")
    capacity_started = time.monotonic()
    capacity_index = build_capacity_facts(
        source_dir, {item.sink.file for item in paths},
    )
    capacity_elapsed = round(time.monotonic() - capacity_started, 3)
    triage = triage_taint_paths(summary, capacity_index=capacity_index)
    result["triage"] = triage.to_dict()
    result["capacity"] = dict(triage.capacity or {})
    result["capacity_elapsed_sec"] = capacity_elapsed
    result["top_leads"] = [
        {
            "rank": lead.rank,
            "file": lead.file,
            "line": lead.line,
            "function": lead.function,
            "subtype": lead.subtype,
            "field": lead.field,
            "capacity_state": lead.capacity_state,
            "capacity_evidence": lead.capacity_evidence,
            "capacity_object": lead.capacity_object,
            "capacity_expr": lead.capacity_expr,
            "capacity_note": lead.capacity_note,
        }
        for lead in triage.leads[:12]
    ]
    if truth:
        truth_file = scope[0]
        result["ground_truth"] = {
            "file": truth_file,
            "line": int(truth["line"]),
            "function": str(truth["function"]),
        }
        result["verdict"] = classify(paths, truth, truth_file)
        # AUD-21: the same four-level rules, applied to the lead view only.
        lead_ids = {lead.representative_path_id for lead in triage.leads}
        lead_paths = [item for item in paths if item.path_id in lead_ids]
        result["verdict_lead"] = classify(lead_paths, truth, truth_file)
        result["exact_at_lead"] = bool(result["verdict_lead"]["counts"]["exact"])
        truth_rank = next(
            (
                lead.rank
                for lead in triage.leads
                if canonical(lead.file) == truth_file and lead.line == int(truth["line"])
            ),
            None,
        )
        result["ranking"] = {
            "key": list(RANKING_KEY_FIELDS),
            "truth_rank": truth_rank,
            "lead_location_count": triage.lead_location_count,
            "truth_in_top_12": bool(truth_rank is not None and truth_rank <= 12),
        }
    else:
        result["ground_truth"] = None
        result["verdict"] = None
        result["verdict_lead"] = None
        result["exact_at_lead"] = None
        result["ranking"] = {
            "key": list(RANKING_KEY_FIELDS),
            "truth_rank": None,
            "lead_location_count": triage.lead_location_count,
            "truth_in_top_12": None,
        }

    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", default=str(ROOT / "experiments" / "taint_recall_cases.json"))
    parser.add_argument("--only", default="")
    parser.add_argument("--out", default=str(ROOT / "artifacts" / "taint_recall_2026-11-05" / "results"))
    args = parser.parse_args()

    config = json.loads(Path(args.cases).read_text(encoding="utf-8"))
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    selected = [item for item in config["cases"] if not args.only or item["id"] == args.only]
    if not selected:
        raise SystemExit(f"no case matched --only {args.only!r}")

    for cfg in selected:
        print(f"[case] {cfg['id']} source_dir={cfg['source_dir']}", flush=True)
        result = run_case(cfg)
        target = out_dir / f"{cfg['id']}.json"
        target.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(
            f"[result] {cfg['id']} status={result['status']} paths={result['path_count']} "
            f"truncated={result['truncated']} elapsed={result['elapsed_sec']}s "
            f"verdict={(result['verdict'] or {}).get('verdict')} "
            f"leads={result['triage']['lead_location_count']} "
            f"exact_at_lead={result['exact_at_lead']}",
            flush=True,
        )
        print(json.dumps(result["verdict"] if result["verdict"] else {}, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
