"""Autonomous VulnGym localization run (course test set #2).

The localizer receives ONLY public advisory fields (repo_url, commit, project,
vuln_title, vuln_category_l1/l2). Ground-truth entry_point /
critical_operation / trace are stripped before any localization happens and
are only read by the official evaluator afterwards.

All localization reasoning is done by the local model (Ollama 7b/3b via the
project BaseLLM adapter), supplemented by general static sink/source
analysis. The orchestration harness never hand-supplies a file:line answer.

Usage:
    python -m experiments.course.run_course_vulngym_localize \
        --model qwen2.5:7b-instruct-q4_K_M --out artifacts/vulngym
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

from vulnagent.benchmark.course_vulngym_localize import (
    build_localization_prompt,
    classify_category,
    find_source_root,
    parse_model_locations,
    scan_tree,
    synthesize_findings,
    title_file_hints,
)
from vulnagent.llm.ollama_local import OllamaLocalLLM

ROOT = Path(__file__).resolve().parents[2]
ENTRIES = ROOT / "vendor" / "VulnGym" / "data" / "entries.jsonl"
REPOS = ROOT / "artifacts" / "vulngym" / "repos"

# Public fields only (no entry_point/critical_operation/trace).
PUBLIC_FIELDS = (
    "entry_id", "report_id", "repo_url", "commit", "project", "vuln_title",
    "vuln_category_l1", "vuln_category_l2",
)

DEFAULT_IDS = [
    "entry-00462", "entry-00463",  # onnx path traversal / TOCTOU (single file)
    "entry-00391", "entry-00392", "entry-00394", "entry-00395",  # fastmcp SSRF
    "entry-00310", "entry-00311",  # fastmcp JWT audience
    "entry-00430", "entry-00431", "entry-00432", "entry-00433",
    "entry-00434", "entry-00435",  # google adk code injection
    "entry-00114", "entry-00115",  # mcp typescript-sdk race
    "entry-00080", "entry-00081",  # WeKnora command injection
    "entry-00271", "entry-00272", "entry-00273", "entry-00274",
    "entry-00275", "entry-00276",  # WeKnora authz / tenant / SSRF
    "entry-00074", "entry-00075", "entry-00076", "entry-00077",
    "entry-00078", "entry-00079",  # ollama authz missing
]


def load_public_entries() -> dict[str, dict]:
    """Load entries but strip every ground-truth field."""

    public: dict[str, dict] = {}
    for line in ENTRIES.open(encoding="utf-8"):
        row = json.loads(line)
        if row.get("entry_point") or row.get("critical_operation") or row.get("trace"):
            pass  # present in source; we simply never copy those keys
        public[row["entry_id"]] = {k: row.get(k) for k in PUBLIC_FIELDS}
    return public


def snapshot_dir_for(repo_url: str, commit: str) -> Path | None:
    slug = repo_url.replace("https://github.com/", "").replace("/", "__")
    prefix = f"{slug}@{commit[:10]}"
    for p in REPOS.iterdir():
        if p.is_dir() and p.name.startswith(prefix):
            return p
    return None


async def localize_entry(public: dict, llm: OllamaLocalLLM, model: str,
                         trace: list) -> list[dict]:
    repo_dir = snapshot_dir_for(public["repo_url"], public["commit"])
    if repo_dir is None:
        trace.append({"entry_id": public["entry_id"], "status": "snapshot_missing"})
        return []
    src = find_source_root(repo_dir)

    knowledge = classify_category(
        f"{public.get('vuln_category_l1','')} {public.get('vuln_category_l2','')}"
    )
    hints = title_file_hints(public.get("vuln_title", ""))
    ranked = scan_tree(src, knowledge, hints)
    trace.append({
        "entry_id": public["entry_id"],
        "status": "scanned",
        "source_root": src.name,
        "title_hints": hints,
        "top_files": [
            {"file": h.relpath, "score": h.score,
             "n_sink": len(h.sink_lines), "n_source": len(h.source_lines)}
            for h in ranked[:6]
        ],
    })
    if not ranked:
        return []

    system, user = build_localization_prompt(public, ranked, src)
    model_picks = {"entry_point": [], "critical_operation": []}
    try:
        raw = await llm.generate(
            user, system_prompt=system, max_tokens=700, temperature=0.0)
        model_picks = parse_model_locations(raw)
        trace[-1]["model_raw"] = raw[:1200]
    except Exception as exc:  # network/model failure -> deterministic fallback
        trace[-1]["model_error"] = f"{type(exc).__name__}: {exc}"

    findings = synthesize_findings(public, ranked, model_picks, src)
    trace[-1]["model_picks"] = model_picks
    trace[-1]["n_findings"] = len(findings)
    return findings


async def main_async(args) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    public = load_public_entries()
    (out / "public_prompts.json").write_text(
        json.dumps(public, ensure_ascii=False, indent=2), encoding="utf-8")

    ids = args.ids.split(",") if args.ids else DEFAULT_IDS
    llm = OllamaLocalLLM(model=args.model, timeout_seconds=300.0,
                         response_limit=4000)
    run_id = time.strftime("%Y%m%dT%H%M%S")
    all_findings: list[dict] = []
    trace: list[dict] = []
    for entry_id in ids:
        pub = public.get(entry_id)
        if pub is None:
            print(f"[skip] unknown entry {entry_id}")
            continue
        print(f"[localize] {entry_id} {pub['project']} | {pub['vuln_title'][:70]}",
              flush=True)
        t0 = time.time()
        findings = await localize_entry(pub, llm, args.model, trace)
        print(f"           {len(findings)} findings in {time.time()-t0:.1f}s",
              flush=True)
        all_findings.extend(findings)

    findings_path = out / "findings.jsonl"
    with findings_path.open("w", encoding="utf-8") as f:
        for fnd in all_findings:
            f.write(json.dumps(fnd, ensure_ascii=False) + "\n")

    manifest = {
        "run_id": run_id,
        "model": args.model,
        "llm_endpoint": "http://127.0.0.1:11434",
        "autonomy": "autonomous_localization",
        "n_entries": len(ids),
        "n_findings": len(all_findings),
        "ground_truth_used_in_localization": False,
        "per_entry": trace,
    }
    (out / "localize_manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nwrote {len(all_findings)} findings -> {findings_path}")
    print(f"manifest -> {out/'localize_manifest.json'}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--model", default="qwen2.5:7b-instruct-q4_K_M")
    p.add_argument("--out", default="artifacts/vulngym")
    p.add_argument("--ids", default="")
    args = p.parse_args(argv)
    return asyncio.run(main_async(args))


if __name__ == "__main__":
    sys.exit(main())
