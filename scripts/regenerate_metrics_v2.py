"""P0: regenerate blind-discovery metrics under the ExitKind classifier.

Replays an already-built QuickJS / wasm3 blind case with the new fault-gated
clustering (ordinary abnormal exits no longer become candidates), then emits a
``metrics_v2.json`` plus an ``exit_kind_distribution.json`` and a README
correction note.  Every artifact is written under a fresh ``-v2`` directory;
no existing file is overwritten.

Usage:
    python -m scripts.regenerate_metrics_v2 --case quickjs
    python -m scripts.regenerate_metrics_v2 --case wasm3
    python -m scripts.regenerate_metrics_v2 --all
"""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

from vulnagent.benchmark.discovery_ports import AgentTargetSpec
from vulnagent.benchmark.evaluator import BlindEvaluator
from vulnagent.benchmark.runner import (
    BlindDiscoveryRunner,
    GenericJavaScriptPolicy,
    GenericWasmPolicy,
    write_candidate_rows,
)

log = logging.getLogger("regenerate_metrics_v2")

REPO_ROOT = Path(__file__).resolve().parents[1]
EXPS = REPO_ROOT / "artifacts" / "experiments"

CASES: dict[str, dict] = {
    "quickjs": {
        "exp_dir": EXPS / "exploitgym-blind",
        "out_dir": EXPS / "exploitgym-blind-v2",
        "policy": GenericJavaScriptPolicy,
        "seed": 7,
    },
    "wasm3": {
        "exp_dir": EXPS / "wasm3-blind",
        "out_dir": EXPS / "wasm3-blind-v2",
        "policy": GenericWasmPolicy,
        "seed": 7,
    },
}


def _load_spec(exp_dir: Path) -> AgentTargetSpec:
    raw = json.loads((exp_dir / "spec.json").read_text(encoding="utf-8"))
    return AgentTargetSpec(
        opaque_case_id=raw["opaque_case_id"],
        target_path=Path(raw["target_path"]),
        target_sha256=raw.get("target_sha256"),
        seed_dir=Path(raw["seed_dir"]),
        time_budget_seconds=int(raw["time_budget_seconds"]),
        max_executions=int(raw["max_executions"]),
        per_input_timeout_seconds=float(raw.get("per_input_timeout_seconds", 30.0)),
        exec_args=tuple(raw.get("exec_args") or ()),
        symbolize_frames=bool(raw.get("symbolize_frames", False)),
    )


def _exit_kind_distribution(trace_path: Path | None) -> dict[str, int]:
    dist: dict[str, int] = {}
    if trace_path is None or not trace_path.is_file():
        return dist
    for line in trace_path.read_text(encoding="utf-8").splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        kind = rec.get("exit_kind")
        if kind:
            dist[kind] = dist.get(kind, 0) + 1
    return dict(sorted(dist.items()))


def regenerate(case_name: str) -> None:
    cfg = CASES[case_name]
    exp_dir = cfg["exp_dir"]
    out_dir = cfg["out_dir"]
    out_dir.mkdir(parents=True, exist_ok=True)

    spec = _load_spec(exp_dir)
    if not spec.target_path.is_file():
        raise SystemExit(f"target missing: {spec.target_path}")

    runner = BlindDiscoveryRunner(out_dir)
    policy = cfg["policy"]()
    seed_inputs = [
        p.read_bytes() for p in sorted(spec.seed_dir.glob("*")) if p.is_file()
    ]
    outcome = runner.run(
        spec=spec, policy=policy, seed=cfg["seed"], extra_seed_inputs=seed_inputs
    )
    write_candidate_rows(out_dir / "candidates.jsonl", outcome)
    dist = _exit_kind_distribution(outcome.trace_path)
    (out_dir / "exit_kind_distribution.json").write_text(
        json.dumps(dist, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    manifest = json.loads((exp_dir / "manifest.json").read_text(encoding="utf-8"))
    case_id = manifest["case_id"]
    evaluator = BlindEvaluator()
    result = evaluator.evaluate(
        out_dir / "candidates.jsonl",
        exp_dir / "gt",
        run_id=f"{case_id}-v2",
        all_case_ids=[case_id],
        manifest_dir=exp_dir,
        match_policy="strict",
    )
    result.write_metrics(str(out_dir / "metrics_v2.json"))

    relaxed = evaluator.evaluate(
        out_dir / "candidates.jsonl",
        exp_dir / "gt",
        run_id=f"{case_id}-v2-relaxed",
        all_case_ids=[case_id],
        manifest_dir=exp_dir,
        match_policy="type_only_allowed",
    )
    (out_dir / "metrics_v2_relaxed.json").write_text(
        relaxed.model_dump_json(indent=2), encoding="utf-8"
    )

    # Correction note comparing the legacy denominator to the P0 one.
    legacy = json.loads((exp_dir / "metrics.json").read_text(encoding="utf-8"))
    readme = "\n".join(
        [
            "# metrics_v2 — P0 corrected blind discovery denominator",
            "",
            f"- case: {case_id} (replayed from {exp_dir.name} with the same built",
            "  target, seed corpus and policy; new ExitKind clustering)",
            f"- executions: {outcome.executions}",
            f"- reviewable faults (crashes, P0): {outcome.crashes}",
            f"- unique candidates: {len(outcome.candidates)}",
            f"- eval(strict): tp={result.tp} fp={result.fp} fn={result.fn}",
            f"- eval(relaxed): tp={relaxed.tp} fp={relaxed.fp} fn={relaxed.fn}",
            "",
            "## Correction",
            "",
            f"- legacy metrics.json: tp={legacy.get('tp')} fp={legacy.get('fp')}",
            f"  fn={legacy.get('fn')}, raw_crashes=",
            f"  {legacy.get('per_case', [{}])[0].get('raw_crashes') if legacy.get('per_case') else 'n/a'}",
            "- Under P0, ordinary abnormal exits are classified as",
            "  `expected_error` and no longer enter candidate clustering, so",
            "  the crash/candidate denominator is corrected to reviewable",
            "  faults only (memory faults + target assertions).",
            f"- exit_kind distribution: {dist}",
            "- This v2 directory never overwrites the legacy artifacts.",
            "",
        ]
    ) + "\n"
    (out_dir / "README.md").write_text(readme, encoding="utf-8")

    log.info(
        "case=%s executions=%d faults=%d candidates=%d fp=%d fn=%d dist=%s",
        case_name, outcome.executions, outcome.crashes, len(outcome.candidates),
        result.fp, result.fn, dist,
    )
    print(f"metrics_v2 -> {out_dir / 'metrics_v2.json'}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Regenerate blind metrics under the P0 ExitKind classifier"
    )
    parser.add_argument(
        "--case", choices=["quickjs", "wasm3", "all"], default="all"
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    selected = list(CASES) if args.case == "all" else [args.case]
    for name in selected:
        regenerate(name)


if __name__ == "__main__":
    main()
