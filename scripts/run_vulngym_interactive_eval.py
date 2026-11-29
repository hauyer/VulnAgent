"""Evaluate interactive code-browser VulnGym localization on offline snapshots.

Strictly blind during localization:
- Loads only redacted public fields via ``load_redacted_candidates``.
- Resolves source trees solely from local offline ``source_cache`` directories
  (zero network downloads).
- Runs ``interactive_localize_with_code_browser`` (WorkspaceCodeBrowser +
  sibling-route control diff + LayeredFactGraph + InteractiveAgentLoop).
- Evaluates emitted ``findings.jsonl`` using the official upstream
  ``vendor/VulnGym/examples/evaluate.py`` scoped per ``report_id``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from typing import Any

from vulnagent.benchmark.course_vulngym_batch import load_redacted_candidates
from vulnagent.benchmark.course_vulngym_localize import (
    find_source_root,
    interactive_localize_with_code_browser,
    scan_hints_for_public,
    scan_tree,
    select_category_knowledge,
)
from vulnagent.llm.router import LLMRouter
from vulnagent.settings import get_settings

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor" / "VulnGym"


def _unwrap_repo_root(path: Path) -> Path:
    """Descend through wrapper dirs like ``extracted/<repo>-<sha>/``."""
    cur = path
    for _ in range(4):
        if (cur / "extracted").is_dir():
            cur = cur / "extracted"
            continue
        subdirs = [p for p in cur.iterdir() if p.is_dir() and not p.name.startswith(".")]
        files = [p for p in cur.iterdir() if p.is_file() and not p.name.startswith(".")]
        if len(subdirs) == 1 and not files:
            cur = subdirs[0]
            continue
        break
    return find_source_root(cur) if cur.name == "extracted" else cur


def _has_any_files(path: Path) -> bool:
    if not path.is_dir():
        return False
    for child in path.rglob("*"):
        if child.is_file():
            return True
    return False


def _safe_extract_tarball(tarball: Path, dest: Path) -> Path | None:
    """Safely unpack a local cached ``snapshot.tar.gz`` without path escapes."""
    if not _has_any_files(dest):
        dest.mkdir(parents=True, exist_ok=True)
        resolved_dest = dest.resolve()
        with tarfile.open(tarball, "r:*") as tf:
            for member in tf.getmembers():
                if member.issym() or member.islnk():
                    continue
                target = (resolved_dest / member.name).resolve()
                if not target.is_relative_to(resolved_dest):
                    continue
                try:
                    tf.extract(member, path=resolved_dest, filter="data")
                except TypeError:
                    tf.extract(member, path=resolved_dest)
                except OSError:
                    continue
    return _unwrap_repo_root(dest)


def _index_cached_snapshots(cache_roots: list[Path]) -> dict[str, Path]:
    """Index local cached snapshot directories (extracted or local tarball)."""
    mapping: dict[str, Path] = {}
    tar_fallbacks: dict[str, Path] = {}
    for root in cache_roots:
        if not root.is_dir():
            continue
        for directory in sorted(root.iterdir()):
            if not directory.is_dir() or "__" not in directory.name:
                continue
            prefix = directory.name.rsplit("__", 1)[1][:12]
            extracted = directory / "extracted"
            if extracted.is_dir():
                src_root = _unwrap_repo_root(extracted)
                if _has_any_files(src_root):
                    mapping.setdefault(prefix, src_root)
                    continue
            tarball = directory / "snapshot.tar.gz"
            if tarball.is_file() and tarball.stat().st_size > 100:
                tar_fallbacks.setdefault(prefix, tarball)
    for prefix, tarball in tar_fallbacks.items():
        mapping.setdefault(prefix, tarball)
    return mapping


def _write_scoped_entries(report_id: str, dest: Path) -> int:
    source = VENDOR / "data" / "entries.jsonl"
    dest.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with source.open(encoding="utf-8") as fin, dest.open("w", encoding="utf-8") as fout:
        for line in fin:
            if not line.strip():
                continue
            if json.loads(line).get("report_id") == report_id:
                fout.write(line if line.endswith("\n") else line + "\n")
                count += 1
    return count


async def _run_one(
    report_id: str,
    public: dict[str, Any],
    src_root: Path,
    llm: Any,
    out_dir: Path,
    *,
    max_turns: int,
    fuse_deterministic: bool = False,
) -> dict[str, Any]:
    job_dir = out_dir / report_id
    job_dir.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()

    knowledge = select_category_knowledge(public)
    hints = scan_hints_for_public(public)
    seed_hits = scan_tree(src_root, knowledge, hints, max_files=6000)

    findings, trace = await interactive_localize_with_code_browser(
        public,
        src_root,
        llm,
        max_turns=max_turns,
        max_findings=12,
        seed_hits=seed_hits,
        fuse_deterministic=fuse_deterministic,
    )
    elapsed_loc = round(time.perf_counter() - started, 2)

    findings_path = job_dir / "findings.jsonl"
    with findings_path.open("w", encoding="utf-8") as handle:
        for idx, item in enumerate(findings):
            row = {
                "repo_url": item.get("repo_url") or public.get("repo_url", ""),
                "commit": item.get("commit") or public.get("commit", ""),
                "entry_point": item["entry_point"],
                "critical_operation": item["critical_operation"],
                "finding_id": f"{report_id}-ib-{idx}",
                "origin": item.get("origin", "interactive_code_browser"),
                "note": item.get("note", ""),
            }
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")

    (job_dir / "trace.json").write_text(
        json.dumps(trace, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    scoped = job_dir / f"entries.{report_id}.jsonl"
    entry_count = _write_scoped_entries(report_id, scoped)
    eval_json = job_dir / "evaluate_report.json"
    eval_proc = subprocess.run(
        [
            sys.executable,
            str(VENDOR / "examples" / "evaluate.py"),
            str(findings_path),
            "--entries",
            str(scoped),
            "--json-out",
            str(eval_json),
            "-v",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    (job_dir / "evaluate.stdout.txt").write_text(eval_proc.stdout or "", encoding="utf-8")
    (job_dir / "evaluate.stderr.txt").write_text(eval_proc.stderr or "", encoding="utf-8")

    adv_recall = 0.0
    ent_recall = 0.0
    if eval_json.is_file():
        report = json.loads(eval_json.read_text(encoding="utf-8"))
        recall = report.get("recall") or {}
        adv_recall = float((recall.get("advisory_level") or {}).get("value") or 0.0)
        ent_recall = float((recall.get("entry_level") or {}).get("value") or 0.0)

    row = {
        "report_id": report_id,
        "project": public.get("project", ""),
        "category_l2": public.get("vuln_category_l2", ""),
        "title": public.get("vuln_title", ""),
        "entry_count": entry_count,
        "findings_count": len(findings),
        "turns_executed": trace.get("turns_executed", 0),
        "tool_calls_executed": trace.get("tool_calls_executed", 0),
        "stop_reason": trace.get("stop_reason", ""),
        "sibling_anomalies": trace.get("sibling_route_anomalies_scanned", 0),
        "elapsed_s": elapsed_loc,
        "advisory_recall": adv_recall,
        "entry_recall": ent_recall,
        "advisory_hit": adv_recall > 0.0,
    }
    (job_dir / "summary.json").write_text(
        json.dumps(row, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return row


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", action="append", required=True, help="Report ID (repeatable)")
    parser.add_argument("--out", type=Path, required=True, help="Output directory under artifacts/")
    parser.add_argument("--provider", default="deepseek")
    parser.add_argument("--max-turns", type=int, default=8)
    parser.add_argument("--fuse-deterministic", action="store_true")
    args = parser.parse_args(argv)

    cache_roots = [
        p / "source_cache"
        for p in sorted((ROOT / "artifacts" / "course_exam").iterdir())
        if p.is_dir() and (p / "source_cache").is_dir()
    ]
    commit_map = _index_cached_snapshots(cache_roots)
    all_public = load_redacted_candidates(
        VENDOR / "data" / "entries.jsonl",
        selection_mode="blind_public",
        selection_seed="interactive-eval",
    )
    by_report: dict[str, dict[str, Any]] = {}
    for item in all_public:
        rid = str(item.get("report_id") or "")
        if rid and rid not in by_report:
            by_report[rid] = item

    settings = get_settings()
    llm = LLMRouter.from_settings(settings).get(args.provider)
    args.out.mkdir(parents=True, exist_ok=True)
    unpack_root = args.out / "_unpacked"

    async def _run_all() -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for rid in args.report:
            public = by_report.get(rid)
            if public is None:
                print(f"[skip] {rid}: not found in entries.jsonl", flush=True)
                continue
            commit_key = str(public.get("commit") or "")[:12]
            src_entry = commit_map.get(commit_key)
            if src_entry is None:
                print(f"[skip] {rid}: commit {commit_key} not in local cache", flush=True)
                continue
            if src_entry.is_file() and src_entry.name.endswith(".tar.gz"):
                src_root = _safe_extract_tarball(src_entry, unpack_root / src_entry.parent.name)
            else:
                src_root = src_entry
            if src_root is None or not src_root.is_dir():
                print(f"[skip] {rid}: failed to resolve local source root", flush=True)
                continue
            print(
                f"[run ] {rid} ({public.get('project')} | {public.get('vuln_category_l2')} | root={src_root.name})",
                flush=True,
            )
            row = await _run_one(
                rid,
                public,
                src_root,
                llm,
                args.out,
                max_turns=args.max_turns,
                fuse_deterministic=args.fuse_deterministic,
            )
            rows.append(row)
            print(
                f"       hit={row['advisory_hit']} adv={row['advisory_recall']*100:.0f}% "
                f"ent={row['entry_recall']*100:.0f}% findings={row['findings_count']} "
                f"turns={row['turns_executed']} tools={row['tool_calls_executed']} "
                f"anomalies={row['sibling_anomalies']} stop={row['stop_reason']} {row['elapsed_s']}s",
                flush=True,
            )
        return rows

    rows = asyncio.run(_run_all())
    hits = sum(1 for r in rows if r["advisory_hit"])
    summary = {
        "schema": "vulngym-interactive-eval/1",
        "provider": args.provider,
        "max_turns": args.max_turns,
        "total_reports": len(rows),
        "advisory_hits": hits,
        "advisory_hit_rate": round(hits / len(rows), 4) if rows else 0.0,
        "rows": rows,
    }
    (args.out / "results.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"\nSUMMARY: {hits}/{len(rows)} advisory hits ({summary['advisory_hit_rate']*100:.1f}%)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
