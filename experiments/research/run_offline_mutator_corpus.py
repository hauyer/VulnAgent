"""Offline structural-mutation corpus driver (high-score guide section 4.E).

HONEST SCOPE: this is an OFFLINE corpus transform. It reads an existing seed
corpus, applies a mutator (default: the structure-preserving JSON mutator from
:mod:`vulnagent.research.structure_mutator`, or a user-supplied
``mutate(data: bytes) -> bytes`` script), probes each candidate with a local
JSON structural probe, and keeps or drops it with the multi-criterion decision
in :mod:`vulnagent.research.mutator_corpus`. It is NOT the libFuzzer
``LLVMFuzzerCustomMutator`` online callback; no in-process fuzzer loop invokes
this per iteration.

What it does, per round:
  1. Baseline probe: record the existing corpus' structural coverage so the
     keep decision measures delta against the OLD extra_seeds, not against
     nothing.
  2. For every parent seed: bounded-repair mutate -> SHA-256 dedup -> probe ->
     multi-criterion keep. Old corpus seeds are never replaced.
  3. Append one JSONL event per decision (trace.jsonl) — real-time, not a
     backfill.
  4. Merge-write the accumulated corpus (baseline + survivors), and summary.json.

Usage (host, no Docker / no LLM needed for the self-authored demo):
    .\\.venv\\Scripts\\python.exe experiments\\research\\run_offline_mutator_corpus.py \\
        --out-dir artifacts/mutator_corpus_2026-10-15

    # with a user-supplied mutator script (AST-validated on the host first):
    .\\.venv\\Scripts\\python.exe experiments\\research\\run_offline_mutator_corpus.py \\
        --mutate-script path/to/mutate.py --rounds 4
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from vulnagent.llm.input_script_generator import host_mutator_check  # noqa: E402
from vulnagent.research.grammar_seeds import generate_corpus  # noqa: E402
from vulnagent.research.mutator_corpus import (  # noqa: E402
    CorpusStore,
    MutatorTraceWriter,
    ProbeCost,
    ProbeObservation,
    input_sha256,
    run_offline_mutator_pass,
)
from vulnagent.research.structure_mutator import mutate_json  # noqa: E402


def _json_features(data: bytes) -> frozenset[str] | None:
    """Structural feature set of a JSON blob; None when the target would
    format-reject it (undecodable / unparseable). Self-authored teaching
    proxy, not libFuzzer coverage."""
    try:
        text = data.decode("utf-8")
        obj = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None
    feats: set[str] = set()

    def walk(node: object, depth: int) -> None:
        feats.add(f"type:{type(node).__name__}")
        feats.add(f"depth:{min(depth, 6)}")
        if isinstance(node, dict):
            for key, value in node.items():
                feats.add(f"key:{key}")
                walk(value, depth + 1)
        elif isinstance(node, list):
            feats.add(f"len:{min(len(node), 8)}")
            for value in node[:8]:
                walk(value, depth + 1)

    walk(obj, 0)
    return frozenset(feats)


def make_json_probe():
    """Offline probe adapter: one parse per candidate, structural features as
    the coverage signal."""

    def probe(data: bytes, baseline: frozenset[str]) -> ProbeObservation:
        t0 = time.perf_counter()
        feats = _json_features(data)
        wall = time.perf_counter() - t0
        if feats is None:
            return ProbeObservation(
                accepted=False,
                format_rejected=True,
                coverage_after=frozenset(),
                cost=ProbeCost(1, wall, None),
            )
        return ProbeObservation(
            accepted=True,
            format_rejected=False,
            coverage_after=feats,
            path_hits=("json.entry",),
            cost=ProbeCost(1, wall, ft=len(feats)),
        )

    return probe


class DefaultJsonMutator:
    """Structure-preserving JSON mutator wrapped to bytes->bytes.

    Deterministic per (seed, parent) via an advancing RNG stream; it carries
    no target-specific or dangerous code."""

    def __init__(self, seed: int = 20261015) -> None:
        self.rng = random.Random(seed)

    def __call__(self, parent: bytes) -> bytes:
        text = parent.decode("utf-8", errors="replace")
        return mutate_json(text, rng=self.rng).encode("utf-8")


def load_mutate_script(path: Path):
    """Host AST-validate, then exec the script and return its mutate callable.

    Mirrors the trust model of run_mutator_script.py: static validation first,
    exec only inside this offline self-authored run; no network, no mounts."""
    code = path.read_text(encoding="utf-8")
    ok, reason = host_mutator_check(code)
    if not ok:
        raise SystemExit(f"mutator script rejected by host AST check: {reason}")
    namespace: dict = {}
    exec(compile(code, str(path), "exec"), namespace)  # noqa: S102 - offline, AST-gated
    return namespace["mutate"]


def _default_baseline_seeds(n: int = 6) -> list[bytes]:
    """Self-authored grammar-generated JSON seeds (teaching corpus, not a
    third-party target)."""
    return [blob for _name, blob in generate_corpus(kind="json", n=n, seed=7)]


def _write_corpus(out_dir: Path, seeds: list[bytes]) -> None:
    """Merge-write the on-disk corpus: baseline + survivors, deduplicated by
    SHA-256, never replacing."""
    corpus_dir = out_dir / "corpus"
    corpus_dir.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    for blob in seeds:
        h = input_sha256(blob)
        if h in seen:
            continue
        seen.add(h)
        (corpus_dir / f"{h[:12]}.bin").write_bytes(blob)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--in-dir", type=Path, default=None,
                   help="existing seed corpus dir; default = grammar-generated JSON")
    p.add_argument("--out-dir", type=Path,
                   default=REPO_ROOT / "artifacts" / "mutator_corpus_2026-10-15")
    p.add_argument("--mutate-script", type=Path, default=None,
                   help="host-AST-validated mutate(data:bytes)->bytes script")
    p.add_argument("--rounds", type=int, default=3)
    p.add_argument("--diversity-threshold", type=float, default=0.15)
    p.add_argument("--max-retries", type=int, default=2)
    args = p.parse_args(argv)

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.in_dir is not None:
        baseline = [f.read_bytes() for f in sorted(args.in_dir.iterdir()) if f.is_file()]
        if not baseline:
            raise SystemExit(f"no seeds in {args.in_dir}")
    else:
        baseline = _default_baseline_seeds()

    store = CorpusStore(diversity_threshold=args.diversity_threshold)
    n_loaded = store.load_existing(baseline)

    mutate = load_mutate_script(args.mutate_script) if args.mutate_script else DefaultJsonMutator()
    probe = make_json_probe()
    run_id = f"offline-mutator-{time.strftime('%Y%m%d-%H%M%S')}"

    writer = MutatorTraceWriter(
        out_dir / "trace.jsonl",
        run_id=run_id,
        meta={
            "scope": "offline structural corpus transform; NOT libFuzzer online "
                     "LLVMFuzzerCustomMutator callback",
            "in_dir": str(args.in_dir) if args.in_dir else "grammar-generated(default)",
            "mutate_script": str(args.mutate_script) if args.mutate_script else "DefaultJsonMutator",
            "baseline_seeds": n_loaded,
        },
    )

    round_summaries: list[dict] = []
    try:
        for r in range(1, args.rounds + 1):
            # Record baseline coverage before this round's probes so deltas are
            # measured against the accumulated old corpus.
            for entry in store.entries():
                obs = probe(entry.data, frozenset())
                if obs.coverage_after:
                    store.note_coverage(
                        input_sha256(entry.data), obs.coverage_after
                    )

            ancestors = store.effective_ancestors()
            report = run_offline_mutator_pass(
                store=store,
                parents=[e.data for e in ancestors],
                mutate=mutate,
                probe=probe,
                writer=writer,
                observation_prompt=(
                    f"round {r}: previous coverage baseline = "
                    f"{len(store.coverage_union())} features across "
                    f"{len(store)} seeds"
                ),
                round_no=r,
                max_retries=args.max_retries,
                run_id=run_id,
            )
            round_summaries.append({
                "round_no": report.round_no,
                "parents": report.parents,
                "candidates_probed": report.candidates_probed,
                "kept": report.kept,
                "rejected": report.rejected,
                "duplicates_rejected": report.duplicates_rejected,
                "failures": report.failures,
                "crashes": report.crashes,
                "total_probes": report.total_probes,
                "total_wall_seconds": report.total_wall_seconds,
            })
            print(json.dumps(round_summaries[-1], ensure_ascii=False))
    finally:
        writer.close(
            baseline_seeds=n_loaded,
            final_corpus_size=len(store),
            final_corpus_digest=store.digest(),
        )

    _write_corpus(out_dir, list(store.seed_bytes()))

    summary = {
        "run_id": run_id,
        "scope": "offline structural corpus transform only",
        "rounds": round_summaries,
        "baseline_seeds": n_loaded,
        "final_corpus_size": len(store),
        "final_corpus_digest": store.digest(),
        "trace": str(out_dir / "trace.jsonl"),
        "corpus_dir": str(out_dir / "corpus"),
    }
    (out_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(json.dumps({"done": True, "out_dir": str(out_dir)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
