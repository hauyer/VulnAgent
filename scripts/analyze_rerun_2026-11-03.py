"""Analyze artifacts/rerun_2026-11-03: verdicts, ASan heads, image digest, timing.

Strict rule: only directories created by scripts/manual_rerun_2026-11-03.ps1
(i.e. containing meta.json under the rerun root) count as "this round". Historical
logs are listed separately as references and NEVER feed the reproduced/clean verdict.

Usage:
  python scripts/analyze_rerun_2026-11-03.py
  python scripts/analyze_rerun_2026-11-03.py --root <dir> --out <prefix>
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

ASAN_MARKERS = ("ERROR: AddressSanitizer", "ERROR: LeakSanitizer")
KEYWORDS = ("heap-buffer-overflow", "AddressSanitizer", "SEGV",
            "stack-buffer-overflow", "use-after-free", "global-buffer-overflow")

HIST_REFS = [
    ("libmspack", "artifacts/libmspack_longhaul_2026-10-15/workspace/build/crash_replay.log"),
    ("libmspack", "artifacts/libmspack_longhaul_2026-10-15/workspace/build/fixed_replay.log"),
    ("uavs3d", "artifacts/uavs3d_longhaul_2026-10-15/workspace/pocs/poc1_demulate_bitstream264.bin.vuln.asan.txt"),
    ("uavs3d", "artifacts/uavs3d_longhaul_2026-10-15/workspace/pocs/poc1_demulate_bitstream264.bin.fixed.replay.txt"),
    ("uavs3d", "artifacts/uavs3d_longhaul_2026-10-15/workspace/pocs/poc2_short_nal_uavs3d887.bin.vuln.asan.txt"),
    ("uavs3d", "artifacts/uavs3d_longhaul_2026-10-15/workspace/pocs/poc2_short_nal_uavs3d887.bin.fixed.replay.txt"),
    ("vvdec", "artifacts/vvdec_longhaul_2026-10-15/workspace/pocs/A/replay_1428_vuln.log"),
    ("vvdec", "artifacts/vvdec_longhaul_2026-10-15/workspace/pocs/A/replay_1428_fixed.log"),
    ("vvdec", "artifacts/vvdec_longhaul_2026-10-15/workspace/replay/fixed_A.log"),
    ("vvdec", "artifacts/vvdec_longhaul_2026-10-15/workspace/replay/fixed_B.log"),
]


def read_text(path: Path) -> str:
    # utf-8-sig strips the BOM that PowerShell 5.1 Set-Content -Encoding utf8 adds
    try:
        return path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return ""


def asan_head(text: str, n: int = 15) -> list[str]:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if any(m in line for m in ASAN_MARKERS):
            return lines[i:i + n]
    return []


def classify(exit_code: int | None, combined: str) -> str:
    hit = any(k in combined for k in KEYWORDS)
    if exit_code is None:
        return "no-exit-code"
    if exit_code == 0:
        return "clean" if not hit else "suspect-clean-with-asan-text"
    if hit:
        return "reproduced"
    return "crash-without-asan"


def collect(root: Path) -> list[dict]:
    rows = []
    for meta_path in sorted(root.rglob("meta.json")):
        case_dir = meta_path.parent
        # backups created by the rerun script (idempotent rename) are NOT this round
        if ".bak-" in case_dir.name or ".bak-" in case_dir.parent.name:
            continue
        try:
            meta = json.loads(read_text(meta_path))
        except json.JSONDecodeError:
            meta = {}
        ec_path = case_dir / "exit_code.txt"
        exit_code = None
        if ec_path.exists():
            raw = read_text(ec_path).strip()
            exit_code = int(raw) if raw.lstrip("-").isdigit() else None
        stdout = read_text(case_dir / "stdout.txt")
        stderr = read_text(case_dir / "stderr.txt")
        combined = stdout + "\n" + stderr
        rows.append({
            "target": meta.get("target") or case_dir.parent.name,
            "case": meta.get("case") or case_dir.name,
            "dir": str(case_dir),
            "exit_code": exit_code,
            "verdict": classify(exit_code, combined),
            "asan_head": asan_head(combined),
            "keywords": [k for k in KEYWORDS if k in combined],
            "image": meta.get("image"),
            "image_id": meta.get("image_id"),
            "repo_digest": meta.get("repo_digest"),
            "start": meta.get("start"),
            "end": meta.get("end"),
            "elapsed_s": meta.get("elapsed_s"),
            "command": meta.get("command"),
            "mtime": datetime.fromtimestamp(case_dir.stat().st_mtime, timezone.utc).isoformat(),
        })
    return rows


def history_refs(repo_root: Path) -> list[dict]:
    rows = []
    for target, rel in HIST_REFS:
        p = repo_root / rel
        rows.append({
            "target": target,
            "path": rel,
            "exists": p.exists(),
            "mtime": (datetime.fromtimestamp(p.stat().st_mtime, timezone.utc).isoformat()
                      if p.exists() else None),
            "note": "reference only, excluded from this-round verdict",
        })
    return rows


def to_markdown(rows: list[dict], refs: list[dict], root: Path) -> str:
    out = [f"# Rerun analysis: {root}", "",
           f"Generated: {datetime.now(timezone.utc).isoformat()}", "",
           "## This round (from meta.json under the rerun root)", ""]
    if not rows:
        out.append("_No meta.json found: nothing has been run yet._")
    else:
        out.append("| target | case | exit | verdict | keyword hits | digest | elapsed(s) | dir |")
        out.append("|---|---|---|---|---|---|---|---|")
        for r in rows:
            out.append("| {} | {} | {} | {} | {} | {} | {} | `{}` |".format(
                r["target"], r["case"], r["exit_code"], r["verdict"],
                ", ".join(r["keywords"]) or "-",
                (r["repo_digest"] or "")[-19:] or "-",
                r["elapsed_s"], r["dir"]))
        out.append("")
        for r in rows:
            if r["asan_head"]:
                out += ["### ASan head: {}/{}".format(r["target"], r["case"]), "```text"]
                out += r["asan_head"] + ["```", ""]
    out += ["## Historical references (NOT counted as this-round evidence)", "",
            "| target | path | exists | mtime | note |", "|---|---|---|---|---|"]
    for h in refs:
        out.append("| {} | `{}` | {} | {} | {} |".format(
            h["target"], h["path"], h["exists"], h["mtime"], h["note"]))
    return "\n".join(out) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=None)
    ap.add_argument("--out", default=None, help="output prefix (default: <root>/analysis)")
    args = ap.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    root = Path(args.root) if args.root else repo_root / "artifacts" / "rerun_2026-11-03"
    out_prefix = Path(args.out) if args.out else root / "analysis"

    rows = collect(root)
    refs = history_refs(repo_root)
    md = to_markdown(rows, refs, root)
    out_prefix.parent.mkdir(parents=True, exist_ok=True)
    Path(str(out_prefix) + ".md").write_text(md, encoding="utf-8")
    Path(str(out_prefix) + ".json").write_text(
        json.dumps({"this_round": rows, "history_reference": refs},
                   ensure_ascii=False, indent=2), encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
