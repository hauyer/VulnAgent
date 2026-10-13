"""Answer-holder side for the holdout track (M3, plan sections 10.1/10.3).

Runs ONLY after the holdout set is UNFROZEN (protocol step 7). Reads the
no-answer run manifest (artifacts/holdout/work/<target>/manifest.json) and
compares each unique crash group against the sealed ground truth
(configs/research/holdout_gt.yaml) supplied by a non-developer.

Output per unique crash group:
  * known    — stack/function matches the sealed GT (a re-discovery, NOT a
               novelty; still a valid finding for capability L1 practice)
  * novel    — no match in GT (L2 candidate; human review + disclosure gate
               required before any "0day" wording)
  * unknown  — GT for this target is empty/unsealed; novelty NOT judged here

Also appends a row to experiments/research/zero_day_claim_ledger.md
(append-only, honest clock).

ISOLATION: this script is excluded from leak_audit.py scans
(ANSWER_HOLDER_MARKERS includes verify_holdout.py / holdout_gt.yaml).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_GT = REPO_ROOT / "configs" / "research" / "holdout_gt.yaml"
DEFAULT_LEDGER = REPO_ROOT / "experiments" / "research" / \
    "zero_day_claim_ledger.md"


class HoldoutGTError(RuntimeError):
    """GT file is missing or malformed."""


def load_gt(path: Path = DEFAULT_GT) -> dict:
    if not path.is_file():
        raise HoldoutGTError(f"ground truth missing: {path}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    return raw if isinstance(raw, dict) else {}


def read_manifest(path: Path) -> dict:
    if not path.is_file():
        raise HoldoutGTError(f"manifest missing: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _frame_mentions(frame: str, fn: str) -> bool:
    """True if a known function appears as a symbol token in a frame.

    Identifier-only word boundaries (so C++ ``::`` and a trailing ``:`` are
    allowed) prevent substring false positives — e.g. ``parse`` must not
    match ``yajl_tree_parse``.
    """
    pattern = r"(?<![A-Za-z0-9_])" + re.escape(fn) + r"(?![A-Za-z0-9_])"
    return re.search(pattern, frame) is not None


def classify_group(*, group: dict, target_gt: dict | None) -> str:
    """known / novel / unknown for one unique crash group.

    Match against the *crash-head frames* (the actual faulting location)
    rather than the whole JSON blob, which would otherwise match a known
    function name that only appears in a filename or an unrelated field.
    """
    if not target_gt:
        return "unknown"
    known_functions = [
        str(f).casefold() for f in target_gt.get("known_functions", [])
    ]
    if not known_functions:
        return "unknown"
    frames = [str(f).casefold() for f in (group.get("stack_head") or [])]
    haystack = "\n".join(frames)
    if not haystack:
        haystack = json.dumps(group, ensure_ascii=False).casefold()
    for fn in known_functions:
        if _frame_mentions(haystack, fn):
            return "known"
    return "novel"


def summarize(manifest: dict) -> list[dict]:
    """Flatten unique groups (manifest['unique_groups']) into gradeable rows.

    Keeps ``stack_head`` so the answer-holder can match the actual faulting
    frame precisely; dropping it previously forced a whole-blob substring
    match that systematically over-graded novel crashes.
    """
    rows = []
    for group in manifest.get("unique_groups", []):
        rows.append({
            "stack_hash": group.get("stack_hash", "?"),
            "files": group.get("files", []),
            "classes": [group.get("class", "?")],
            "stack_head": group.get("stack_head", []),
            "origin": group.get("origin", "unknown"),
        })
    return rows


def append_ledger(*, ledger_path: Path, target: str, rows: list[dict],
                  gt_state: str) -> None:
    line_parts = [
        f"- {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        f"target={target}",
        f"gt_state={gt_state}",
        f"unique={len(rows)}",
        f"grades={','.join(r['grade'] for r in rows)}",
        f"hashes={','.join(r['stack_hash'] for r in rows)}",
    ]
    line = " | ".join(line_parts) + "\n"
    if ledger_path.is_file():
        ledger_path.write_text(
            ledger_path.read_text(encoding="utf-8") + line, encoding="utf-8"
        )
    else:
        header = "# zero_day_claim_ledger\n\n"
        header += "Append-only honest clock (plan 8.5.7). One row per unfreeze.\n\n"
        ledger_path.write_text(header + line, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--manifest",
                        default=str(REPO_ROOT /
                                    "artifacts/holdout/work/{target}/manifest.json"))
    parser.add_argument("--gt-file", default=str(DEFAULT_GT))
    parser.add_argument("--ledger", default=str(DEFAULT_LEDGER))
    parser.add_argument("--no-ledger", action="store_true",
                        help="dry run: do not touch the ledger")
    args = parser.parse_args(argv)

    manifest = read_manifest(Path(args.manifest.format(target=args.target)))
    gt = load_gt(Path(args.gt_file))
    target_gt = gt.get(args.target)

    rows = summarize(manifest)
    for row in rows:
        row["grade"] = classify_group(group=row, target_gt=target_gt)
    gt_state = "sealed" if target_gt else "unsealed/empty"
    report = {
        "target": args.target,
        "gt_state": gt_state,
        "unique_crashes": len(rows),
        "groups": rows,
        "honest_note": (
            "novel = no match against sealed GT (L2 candidate, needs human "
            "review + disclosure gate); known = re-discovery (L1 practice "
            "valid); unknown = GT unsealed, novelty NOT judged"
        ),
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if not args.no_ledger:
        append_ledger(
            ledger_path=Path(args.ledger), target=args.target, rows=rows,
            gt_state=gt_state,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
