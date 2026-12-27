"""L1 acceptance harness (plan section 8.5): track-vs-baseline comparison.

Compares crash sets (by stack-hash) between the B0 baselines (libFuzzer
track manifest.json, AFL++ track aflpp_manifest.json) and — when present —
the full research-track manifest (full_track_manifest.json). Same stack
head semantics, same target, same workdir.

Honest contract: when the full track has not run (no T1 model key yet),
the report states so explicitly and emits only the B0-B0 baseline matrix.
It never fabricates a "research track beat baseline" claim.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _load_manifest(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def _crash_groups(manifest: dict | None) -> dict[str, dict]:
    """map stack-hash -> group payload from a track manifest."""
    groups: dict[str, dict] = {}
    if not manifest:
        return groups
    for g in manifest.get("unique_groups", []) or []:
        head = g.get("stack_head") or g.get("stack_head_hashes") or []
        key = ""
        if isinstance(head, list) and head:
            key = str(head[0])
        elif isinstance(head, str):
            key = head
        if key:
            groups.setdefault(key, g)
    return groups


def compare_tracks(*, workdir: Path, target: str) -> dict:
    work = workdir / target
    libf = _load_manifest(work / "manifest.json")
    aflpp = _load_manifest(work / "aflpp_manifest.json")
    full = _load_manifest(work / "full_track_manifest.json")

    libf_groups = _crash_groups(libf)
    aflpp_groups = _crash_groups(aflpp)
    full_groups = _crash_groups(full)

    def summarize(manifest: dict | None, groups: dict[str, dict]) -> dict:
        if manifest is None:
            return {"ran": False}
        return {
            "ran": True,
            "track": manifest.get("track", "?"),
            "execs": manifest.get("fuzz", {}).get("execs",
                   manifest.get("stats", {}).get("execs_done")),
            "crash_artifacts": manifest.get("crash_artifacts", 0),
            "unique_crashes": len(groups),
            "unique_stacks": sorted(groups),
        }

    result: dict = {
        "target": target,
        "baselines": {
            "libfuzzer_b0": summarize(libf, libf_groups),
            "aflpp_b0": summarize(aflpp, aflpp_groups),
        },
        "full_track": summarize(full, full_groups),
    }

    if full is not None:
        full_keys = set(full_groups)
        baseline_keys = set(libf_groups) | set(aflpp_groups)
        result["comparison"] = {
            "full_only_stacks": sorted(full_keys - baseline_keys),
            "baseline_only_stacks": sorted(baseline_keys - full_keys),
            "shared_stacks": sorted(full_keys & baseline_keys),
            "verdict": (
                "full track adds unique crashes"
                if full_keys - baseline_keys
                else "no unique crashes beyond baselines (honest: no claim)"
            ),
        }
    else:
        result["comparison"] = {
            "state": "full research track has not run (T1 model key pending); "
                    "B0-B0 matrix only. No 0day/novel claim is made.",
            "baseline_delta_stacks": sorted(
                set(aflpp_groups) - set(libf_groups)
            ),
            "libfuzzer_only_stacks": sorted(
                set(libf_groups) - set(aflpp_groups)
            ),
        }
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--workdir", default="artifacts/holdout/work")
    args = parser.parse_args(argv)

    report = compare_tracks(
        workdir=Path(args.workdir), target=args.target
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
