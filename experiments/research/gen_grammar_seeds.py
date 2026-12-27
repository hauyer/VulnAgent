"""Stage A2: generate a grammar-based *valid* seed corpus (roadmap §2 A2).

Writes deterministically-generated, syntactically-valid JSON / YAML / XML
documents into ``experiments/research/seeds_grammar/<format>/``. These are
coverage warm-up seeds: they push libFuzzer into the parser's *deep* state
machine (nested records, anchors/aliases, flow style, CDATA, long strings) so
later mutations start from a deep coverage point rather than rediscovering the
shallow grammar.

Integration / rollback
----------------------
The generated directories are read-only corpus data. To feed them into a
holdout run, pass them as extra seeds (they are merged into the isolated
corpus dir inside the work dir; the checked-in seeds are never mutated)::

    from experiments.research.run_holdout_track import run_track
    run_track(target_key=..., cfg=..., work_dir=..., seconds=...,
              extra_seeds=[REPO/"experiments/research/seeds_grammar/json"])

To roll back, simply do not pass ``extra_seeds`` (or point the run at the base
seed_dir only). No contract, harness, or fuzz code is changed by this script.

ISOLATION: every document is a generic, format-level valid sample; it carries
no CVE id, target function, patch hash, or trigger shape.

Usage:
  python experiments/research/gen_grammar_seeds.py [--n 32] [--seed 1]
                                                  [--kind json|yaml|xml|all]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from vulnagent.research.grammar_seeds import (  # noqa: E402
    SUPPORTED_FORMATS,
    write_corpus,
)

DEFAULT_OUT = REPO / "experiments" / "research" / "seeds_grammar"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--n", type=int, default=32, help="samples per format")
    ap.add_argument("--seed", type=int, default=1, help="RNG seed (reproducible)")
    ap.add_argument("--kind", default="all",
                    choices=("all", *SUPPORTED_FORMATS))
    ap.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args()

    kinds = SUPPORTED_FORMATS if args.kind == "all" else (args.kind,)
    total_files = 0
    total_bytes = 0
    for kind in kinds:
        out = write_corpus(
            kind=kind, out_dir=args.out_dir / kind,
            n=args.n, seed=args.seed,
        )
        files = [p for p in out.iterdir() if p.is_file()]
        size = sum(p.stat().st_size for p in files)
        total_files += len(files)
        total_bytes += size
        print(f"{kind:5s}: {len(files):3d} files, {size:8d} bytes -> {out.relative_to(REPO)}")
    print(f"total: {total_files} files, {total_bytes} bytes (seed={args.seed}, n={args.n})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
