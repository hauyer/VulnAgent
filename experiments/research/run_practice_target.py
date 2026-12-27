"""M1 acceptance: end-to-end practice-target walk (section 8.3).

One command chains, against a container-mounted target:

    create CodeQL DB -> query -> SARIF as evidence
    -> compile libFuzzer harness (ASan/UBSan)
    -> fuzz for N seconds -> crashes auto-registered by EvidenceWatcher
    -> llvm-cov summary -> coverage as evidence

Run inside the research container (or on any host with the tools):

    python -m experiments.research.run_practice_target --target /workspace/targets/tinyxml2 \
        --db /workspace/db --corpus /workspace/corpus --fuzz-seconds 600 \
        --evidence-dir /workspace/artifacts --task-id demo-tinyxml2

Exit code: 0 = pipeline completed (crashes optional); prints a final
evidence manifest for the Watcher index.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from vulnagent.harness.watcher import EvidenceWatcher
from vulnagent.tools.codeql_adapter import CodeQLAdapter
from vulnagent.tools.coverage_adapter import CoverageAdapter
from vulnagent.tools.evidence_map import register_artifacts
from vulnagent.tools.fuzz_adapter import FuzzAdapter
from vulnagent.tools.mount import mount_for_profile
from vulnagent.tools.inventory import TargetProfile, ToolInventory

REPO_ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ToolInventory.load_yaml(
    (REPO_ROOT / "configs" / "tools" / "tool_inventory.yaml").read_text(encoding="utf-8")
)


class _Collector:
    def __init__(self) -> None:
        self.saved: list[object] = []

    def collect(self, evidence: list[object]) -> None:
        self.saved.extend(evidence)


async def _walk(args: argparse.Namespace, runner=None) -> int:
    target = Path(args.target)
    if not target.is_dir():
        print(f"target dir not found: {target}")
        return 2

    profile = TargetProfile(
        target_type="source",
        language=args.language,
        has_source=True,
        can_rebuild=True,
    )
    mounted, _ = mount_for_profile(INVENTORY, profile, runner=runner, workspace_root=str(target))
    collector = _Collector()

    # 1) CodeQL database create + query (SARIF -> data_flow evidence)
    db = Path(args.db)
    db.mkdir(parents=True, exist_ok=True)
    codeql = mounted["codeql"]
    sarif = str(Path(args.evidence_dir) / "codeql.sarif")
    Path(sarif).parent.mkdir(parents=True, exist_ok=True)
    r1 = await codeql.run(_req("create_database", {"database": str(db), "language": args.language, "source": str(target)}, 900))
    if r1.status != "ok":
        # Honest degrade: static leg is optional until CodeQL is installed
        # in the image (M1 env work item); the dynamic leg still runs.
        print(f"codeql create_database skipped (not installed?): {r1.summary}")
    else:
        r2 = await codeql.run(_req("query", {"database": str(db), "suite": "security-extended", "output_sarif": sarif}, 1800))
        if r2.status == "ok" and Path(sarif).is_file():
            register_artifacts(
                task_id=args.task_id,
                producer="codeql",
                producer_version=None,
                artifacts=[{"evidence_hint": "data_flow", "path": sarif, "description": f"{r2.fields.get('findings', 0)} CodeQL findings"}],
                collector=collector,
            )
            print("CodeQL:", r2.summary)

    # 2) Compile libFuzzer harness (ASan/UBSan)
    fuzz = mounted["libfuzzer"]
    harness_src = args.harness
    if not Path(harness_src).is_file():
        print(f"harness source not found: {harness_src}")
        return 2
    fuzz_bin = str(Path(args.evidence_dir) / "fuzz_bin")
    # Include roots: the target root plus any subdir containing headers.
    include_dirs = [str(target)]
    include_dirs += [
        str(d) for d in target.rglob("*") if d.is_dir() and list(d.glob("*.h"))
    ]
    # Compile the harness together with the target's own sources
    # (e.g. tinyxml2.cpp), so symbols link; exclude the harness itself.
    library_sources = [
        str(p)
        for p in sorted(target.rglob("*.cpp")) + sorted(target.rglob("*.c"))
        if p.resolve() != Path(harness_src).resolve()
    ]
    sources = [harness_src] + library_sources
    r3 = await fuzz.run(
        _req(
            "build_harness",
            {
                "sources": sources,
                "include_dirs": include_dirs,
                "output": fuzz_bin,
                "sanitizers": ["address", "undefined"],
            },
            600,
        )
    )
    if r3.status != "ok":
        print("harness build failed:", r3.summary)
        return 1
    print("harness:", r3.summary)

    # 3) Fuzz for N seconds; crashes auto-registered by the Watcher below
    corpus = Path(args.corpus)
    corpus.mkdir(parents=True, exist_ok=True)
    r4 = await fuzz.run(
        _req(
            "run",
            {"binary": fuzz_bin, "corpus": str(corpus), "runs": None, "artifact_prefix": str(Path(args.evidence_dir) / "crashes")},
            float(args.fuzz_seconds),
        )
    )
    print("fuzz:", r4.summary)
    # Every real run registers evidence: crash input (if any) + run stats.
    if r4.artifacts:
        register_artifacts(
            task_id=args.task_id,
            producer="libfuzzer",
            producer_version=None,
            artifacts=[a | {"description": r4.summary} for a in r4.artifacts],
            collector=collector,
        )
    register_artifacts(
        task_id=args.task_id,
        producer="libfuzzer",
        producer_version=None,
        artifacts=[
            {
                "evidence_hint": "tool_result",
                "path": str(Path(args.evidence_dir) / "fuzz_summary.json"),
                "description": r4.summary,
                "data": r4.fields,
            }
        ],
        collector=collector,
    )

    # 4) Coverage evidence (llvm-cov over the profile data, if produced)
    cov = mounted["llvm-cov"]
    profile_data = args.profile_data
    if profile_data and Path(profile_data).is_file():
        r5 = await cov.run(_req("summary", {"binary": fuzz_bin, "profile": profile_data, "output_json": str(Path(args.evidence_dir) / "cov_export.json")}, 300))
        if r5.status == "ok":
            register_artifacts(
                task_id=args.task_id,
                producer="llvm-cov",
                producer_version=None,
                artifacts=[{"evidence_hint": "coverage", "path": str(Path(args.evidence_dir) / "cov_export.json"), "description": r5.summary}],
                collector=collector,
            )
            print("coverage:", r5.summary)

    # 5) Watcher auto-registration (crash/sanitizer fingerprints)
    watcher = EvidenceWatcher(Path(args.evidence_dir))
    registered = watcher.scan()
    print(f"watcher: {len(registered)} crash/sanitizer artifacts registered")

    manifest = {
        "task_id": args.task_id,
        "evidence_ids": [e.evidence_id for e in collector.saved],  # type: ignore[attr-defined]
        "watcher_registrations": registered,
    }
    out = Path(args.manifest)
    out.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"manifest -> {out}  ({len(manifest['evidence_ids'])} evidence ids)")
    return 0


def _req(action: str, params: dict, timeout_s: float) -> object:
    from vulnagent.tools.base import ToolRequest

    return ToolRequest(action=action, params=params, timeout_s=timeout_s)


def main() -> int:
    parser = argparse.ArgumentParser(description="M1 practice-target end-to-end walk")
    parser.add_argument("--target", required=True)
    parser.add_argument("--harness", required=True)
    parser.add_argument("--db", default="/workspace/db")
    parser.add_argument("--corpus", default="/workspace/corpus")
    parser.add_argument("--evidence-dir", default="/workspace/artifacts")
    parser.add_argument("--manifest", default="/workspace/manifest.json")
    parser.add_argument("--profile-data", default="")
    parser.add_argument("--task-id", default="practice-walk")
    parser.add_argument("--language", default="cpp")
    parser.add_argument("--fuzz-seconds", type=float, default=600.0)
    args = parser.parse_args()
    return asyncio.run(_walk(args))


if __name__ == "__main__":
    sys.exit(main())
