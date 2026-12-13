"""Real warm-container runtime-value probe (no gdb, no new packages).

This is an experiment driver over the production
:class:`~vulnagent.sandbox.warm_arvo_container.WarmArvoContainer` and
:class:`~vulnagent.verification.patch_investigator.PatchInvestigator` seams.
It starts one network-isolated container, mounts an already-exported vulnerable
source tree, compiles with the image's own entrypoint, inserts one temporary
``VA_PROBE`` print, runs the exact PoC, restores the source, and writes the
observed values to JSON.

Usage:
    python experiments/run_warm_probe.py --image n132/arvo:42123-vul \
        --project tinygltf --fuzzer fuzz_gltf \
        --source artifacts/.../source/tinygltf --poc artifacts/.../poc.bin \
        --corpus artifacts/.../suite --line 5767 \
        --expression "attribute.second" --expression "model->accessors.size()" \
        --out artifacts/experiments/warm_probe_42123_20261213
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from vulnagent.research.code_browser import WorkspaceCodeBrowser
from vulnagent.sandbox.warm_arvo_container import WarmArvoContainer
from vulnagent.verification.patch_investigator import PatchInvestigator


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--fuzzer", required=True)
    parser.add_argument("--source", required=True,
                        help="exported host copy of /src/<project>")
    parser.add_argument("--poc", required=True)
    parser.add_argument("--corpus", required=True)
    parser.add_argument("--line", type=int, required=True)
    parser.add_argument("--file", required=True,
                        help="source path relative to the exported tree, or /src/<project>/...")
    parser.add_argument("--expression", action="append", required=True)
    parser.add_argument("--out", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    source = Path(args.source).resolve()
    poc = Path(args.poc).resolve()
    corpus = Path(args.corpus).resolve()
    with WarmArvoContainer(
        image=args.image, project=args.project, fuzzer=args.fuzzer,
        source_root=source, work_dir=out_dir / "work", corpus_dir=corpus,
    ) as runtime:
        snapshot = runtime.snapshot_src()
        built = runtime.incremental_compile()
        if not built.ok:
            (out_dir / "result.json").write_text(json.dumps({
                "schema": "warm-probe/1",
                "status": "compile_failed",
                "compile_tail": built.output[-4000:],
            }, ensure_ascii=False, indent=2), encoding="utf-8")
            return 2
        investigator = PatchInvestigator(
            source, WorkspaceCodeBrowser(source),
            work_dir=out_dir / "investigator",
            runtime=runtime, runtime_poc=poc)
        result = investigator.probe_runtime_values(
            args.file, args.line, args.expression)
        payload = {
            "schema": "warm-probe/1",
            "image": args.image,
            "project": args.project,
            "fuzzer": args.fuzzer,
            "file": args.file,
            "line": args.line,
            "expressions": args.expression,
            "snapshot": str(snapshot),
            "result": result,
        }
        (out_dir / "result.json").write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return 0 if result.get("status") == "ok" else 3


if __name__ == "__main__":
    sys.exit(main())
