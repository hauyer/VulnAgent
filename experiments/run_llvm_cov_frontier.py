"""Rank real ``llvm-cov export`` JSON into coverage frontiers.

This driver consumes a report produced by
:meth:`~vulnagent.sandbox.warm_arvo_container.WarmArvoContainer.collect_llvm_coverage`.
It never invents a frontier: both branch arms and the body's line counts come
from the compiler's own coverage map.

Usage:
    python experiments/run_llvm_cov_frontier.py \
        --coverage artifacts/.../coverage.json \
        --source artifacts/.../source/tinygltf \
        --include tiny_gltf.h --top 5 \
        --out artifacts/.../frontier.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from vulnagent.research.coverage_frontier import (
    parse_llvm_cov_export,
    rank_frontier_from_llvm_cov,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--include", action="append", default=[])
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--top", type=int, default=5)
    parser.add_argument("--out", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    payload = json.loads(Path(args.coverage).read_text(encoding="utf-8"))
    root = Path(args.source).resolve()
    branches, lines = parse_llvm_cov_export(payload, root)
    frontiers = rank_frontier_from_llvm_cov(
        payload, root, top_n=args.top,
        include_files=tuple(args.include), exclude_files=tuple(args.exclude))
    output = {
        "schema": "llvm-cov-frontier/1",
        "coverage": str(Path(args.coverage).resolve()),
        "source": str(root),
        "include": list(args.include),
        "exclude": list(args.exclude),
        "branches": len(branches),
        "covered_lines": sum(1 for value in lines.values() if value > 0),
        "frontier_count": len(frontiers),
        "frontiers": [item.as_dict() for item in frontiers],
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(output, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    print(json.dumps({
        "status": "ok", "branches": len(branches),
        "frontiers": len(frontiers), "out": str(out)},
        ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
