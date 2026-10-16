"""One-click CLI: ``python -m vulnagent.automation --target <url|tarball|dir>
--out artifacts/auto_<name>_<date>/``.

Wires the four stages end to end:

    1. TargetIngestor   -> TargetSpec + CallSite registry
    2. HarnessGenerator -> harness C + build/build_cov/build_fixed templates
       (written into <out>/workspace/harness/)
    3. EpisodeRunner    -> episodes in research-base:m1 (only with --execute;
       otherwise recorded as deferred, never silently claimed)
    4. CrashVerifier    -> same-input vuln-vs-fixed verdicts (--execute)

Outputs always: ``conclusion.md``, ``verdict.json``. With --execute and a live
container, crash inputs are copied into ``pocs/``.

The CLI degrades loudly-but-softly: ollama down -> template harness + recorded
reason; docker/image unavailable -> stages 3/4 marked ``deferred`` in the
verdict. It never reads .env, never stamps a CVE id, and never launches the
course benchmark sets.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from dataclasses import asdict, is_dataclass
from datetime import date
from pathlib import Path

from vulnagent.automation.crash_verify import CrashVerifier
from vulnagent.automation.episode_runner import EpisodeRunner, SubprocessDockerRunner
from vulnagent.automation.harness_gen import HarnessGenerator, OllamaClient
from vulnagent.automation.target_ingest import TargetIngestor

logger = logging.getLogger(__name__)


def _json_default(obj: object) -> object:
    if is_dataclass(obj):
        return asdict(obj)
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, set):
        return sorted(obj)
    raise TypeError(f"not JSON-serializable: {type(obj).__name__}")


def _write_lf(path: Path, text: str) -> None:
    """Write text with LF endings on Windows (container dash rejects CRLF)."""
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m vulnagent.automation",
        description="Automated target-ingest -> harness -> fuzz episodes -> crash verification pipeline.",
    )
    p.add_argument("--target", required=True,
                   help="GitHub URL, local tarball (.tar.gz/.tgz/.tar), or source directory")
    p.add_argument("--out", required=True, help="output directory, e.g. artifacts/auto_libx_2026-10-16/")
    p.add_argument("--ollama-url", default="http://localhost:11434", help="local ollama base URL")
    p.add_argument("--model", default="", help="ollama model name; default = first installed")
    p.add_argument("--rounds", default="60,60,90,120", help="comma-separated per-round seconds")
    p.add_argument("--image", default="research-base:m1", help="fuzz docker image")
    p.add_argument("--execute", action="store_true",
                   help="actually run docker episodes + replay (default: only stage 1+2, rest deferred)")
    p.add_argument("-v", "--verbose", action="store_true")
    return p


def run_pipeline(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    ws = out / "workspace"
    harness_dir = ws / "harness"
    harness_dir.mkdir(parents=True, exist_ok=True)
    (out / "pocs").mkdir(exist_ok=True)

    verdict: dict[str, object] = {
        "target": args.target,
        "date": date.today().isoformat(),
        "stages": {},
    }

    # --- Stage 1: ingest -------------------------------------------------
    try:
        ingestor = TargetIngestor(workspace_root=ws)
        ingest_result = ingestor.ingest(args.target)
        spec = ingest_result.spec
        verdict["stages"]["ingest"] = {
            "ok": True,
            "name": spec.name,
            "language": spec.language,
            "build_system": spec.build_system,
            "headers": list(spec.header_files),
            "entry_functions": [asdict(e) for e in spec.entry_functions],
            "registry_entries": len(ingest_result.registry),
            "source_snapshot_id": spec.source_snapshot_id,
            "warnings": list(spec.warnings),
        }
    except Exception as exc:  # admission failure is a recorded verdict, not a stack dump
        logger.exception("stage 1 failed")
        verdict["stages"]["ingest"] = {"ok": False, "error": str(exc)}
        (out / "verdict.json").write_text(
            json.dumps(verdict, indent=2, default=_json_default), encoding="utf-8")
        _write_conclusion(out / "conclusion.md", verdict)
        return 2

    # --- Stage 2: harness generation -------------------------------------
    client = OllamaClient(args.ollama_url)
    ollama_ok, ollama_info = client.is_available()
    gen = HarnessGenerator(spec, client=client, model=args.model)
    art = gen.generate()
    # Shell scripts MUST be LF: dash in the container rejects CRLF with
    # `set: Illegal option -`. Write them with newline="\n" explicitly.
    _write_lf(harness_dir / f"{spec.name}_fuzzer.c", art.harness_c)
    _write_lf(harness_dir / "build.sh", art.build_sh)
    _write_lf(harness_dir / "build_cov.sh", art.build_cov_sh)
    _write_lf(harness_dir / "build_fixed.sh", art.build_fixed_sh)
    _write_lf(harness_dir / f"{spec.name}.dict", art.dict_text)
    # Deterministic bootstrap seed: 64 zero bytes; round 0 starts from the
    # format-aware dictionary rather than an empty corpus.
    corpus = ws / "corpus"
    corpus.mkdir(parents=True, exist_ok=True)
    (corpus / "bootstrap").write_bytes(bytes(64))
    _write_lf(harness_dir / "apply_fix.py",
               "# Placeholder: CrashVerifier writes the agreed patch snippet here.\n")
    verdict["stages"]["harness"] = {
        "ok": True,
        "generator": art.generator,
        "degraded": art.degraded,
        "degradation_reason": art.degradation_reason,
        "ollama_available": ollama_ok,
        "ollama_info": ollama_info,
        "files": [f"{spec.name}_fuzzer.c", "build.sh", "build_cov.sh", "build_fixed.sh"],
    }

    # --- Stages 3+4: optional docker execution ----------------------------
    exec_failed: str | None = None
    if not args.execute:
        verdict["stages"]["episodes"] = {"ok": True, "status": "deferred (pass --execute to run docker)"}
        verdict["stages"]["verify"] = {"ok": True, "status": "deferred"}
    else:
        try:
            runner = SubprocessDockerRunner(host_workspace=ws, image=args.image)
            budgets = [int(x) for x in args.rounds.split(",") if x.strip()]
            from vulnagent.automation.episode_runner import COV_SETS_INNER_CMD
            provider = lambda: runner.run_shell(COV_SETS_INNER_CMD, timeout_s=300).stdout
            ep = EpisodeRunner(
                runner, f"{spec.name}_fuzzer", cov_sets_provider=provider,
            ).run_episodes(budgets)
            verdict["stages"]["episodes"] = {
                "ok": True, "status": "executed",
                "rounds": [asdict(r) for r in ep.rounds],
                "plateau_stop": ep.plateau_stop, "plateau_reason": ep.plateau_reason,
                "gap_ratio": ep.gap_ratio, "blocker_class": ep.blocker_class,
                "crashes": [asdict(c) for c in ep.crashes],
            }
            # Crash inputs become pocs/: copy out of the container artifact dir
            # into the mounted pocs/ and list them in the verdict.
            pocs_res = runner.run_shell(
                "mkdir -p /workspace/pocs; cp /workspace/crashes/crash-* /workspace/pocs/ 2>/dev/null; "
                "ls -1 /workspace/pocs/ 2>/dev/null || true", timeout_s=60,
            )
            verdict["stages"]["pocs"] = {
                "ok": True, "files": [l for l in pocs_res.stdout.splitlines() if l.strip()],
            }
            if ep.crashes:
                verifier = CrashVerifier(runner, f"{spec.name}_fuzzer",
                                         client=client, model=args.model)
                rep = verifier.verify(ep.crashes)
                verdict["stages"]["verify"] = {
                    "ok": True, "status": "executed",
                    "confirmed": rep.confirmed, "rejected": rep.rejected,
                    "uncertain": rep.uncertain,
                    "results": [asdict(r.verification) for r in rep.results],
                }
        except Exception as exc:  # docker failure: report loudly, don't claim executed
            logger.exception("docker execution failed")
            exec_failed = str(exc)
            verdict["stages"]["episodes"] = {"ok": False, "status": "failed", "error": exec_failed}
            verdict["stages"]["verify"] = {"ok": False, "status": "failed", "error": exec_failed}

    (out / "verdict.json").write_text(
        json.dumps(verdict, indent=2, default=_json_default), encoding="utf-8")
    _write_conclusion(out / "conclusion.md", verdict)
    print(f"wrote {out/'conclusion.md'} and {out/'verdict.json'}")
    return 3 if exec_failed else 0


def _write_conclusion(path: Path, verdict: dict[str, object]) -> None:
    stages = verdict.get("stages", {})
    ing = stages.get("ingest", {})
    har = stages.get("harness", {})
    lines = [
        f"# Auto-pipeline conclusion: {verdict.get('target')}",
        "",
        f"- date: {verdict.get('date')}",
        f"- target: {ing.get('name', 'FAILED')} (lang={ing.get('language')}, build={ing.get('build_system')})",
        f"- public entry APIs registered: {ing.get('registry_entries', 0)}",
        f"- harness generator: {har.get('generator')}"
        + ("" if not har.get("degraded") else f" (DEGRADED: {har.get('degradation_reason')})"),
    ]
    for name in ("episodes", "verify"):
        st = stages.get(name, {})
        lines.append(f"- stage {name}: {st.get('status', st.get('ok'))}")
    if ing.get("warnings"):
        lines.append("")
        lines.append("## warnings")
        for w in ing["warnings"]:
            lines.append(f"- {w}")
    lines.append("")
    lines.append("No CVE id assigned; run-side artifacts are local evidence only.")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(run_pipeline())
