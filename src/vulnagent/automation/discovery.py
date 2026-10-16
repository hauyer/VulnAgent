"""Project preparation/execution adapter for the canonical FuzzEngine port.

This module owns no Task lifecycle, verification decision or report. Both the
CLI and API use the existing Orchestrator and receive the same public records.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Callable

from vulnagent.automation.episode_runner import (
    ContainerRunner, EpisodeExecutionError, EpisodeRunner, RunVerdict,
    SubprocessDockerRunner, build_cov_sets_cmd,
)
from vulnagent.automation.harness_gen import HarnessGenerator
from vulnagent.automation.target_ingest import TargetIngestor
from vulnagent.contracts import Evidence, EvidenceType, FuzzEngine, FuzzRequest, FuzzResult
from vulnagent.llm.base import BaseLLM
from vulnagent.verification.replay_job_builder import build_replay_job
from vulnagent.verification.replay_verifier import detect_signature, parse_access_class, parse_top_frame


class _HarnessModel:
    """Bridge the legacy synchronous generator to the configured BaseLLM."""

    def __init__(self, llm: BaseLLM | None, loop: asyncio.AbstractEventLoop) -> None:
        self.llm, self.loop = llm, loop

    def is_available(self) -> tuple[bool, str]:
        return self.llm is not None, "configured BaseLLM" if self.llm else "model generation disabled"

    def generate(self, prompt: str, model: str) -> str:
        if self.llm is None:
            raise ValueError("model generation disabled")
        future = asyncio.run_coroutine_threadsafe(self.llm.generate(prompt), self.loop)
        try:
            return future.result(timeout=120)
        except Exception as exc:
            future.cancel()
            raise ValueError(f"configured model failed: {type(exc).__name__}") from exc


def _source_files(root: Path) -> list[str]:
    """Bind source/build inputs, excluding compiler outputs and VCS internals."""
    extensions = {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".cmake", ".in", ".ac", ".am"}
    names = {"CMakeLists.txt", "Makefile", "configure", "meson.build"}
    return [str(p.resolve()) for p in sorted(root.rglob("*"))
            if p.is_file() and not any(part in {".git", "build", "buildtree-fixed"} for part in p.relative_to(root).parts)
            and (p.suffix.lower() in extensions or p.name in names)]


class AutomationDiscoveryEngine:
    """Use existing intake/harness/episode modules behind one discovery port."""

    def __init__(self, *, workspace_root: Path, fallback: FuzzEngine,
                 llm: BaseLLM | None = None,
                 runner_factory: Callable[[Path, str], ContainerRunner] | None = None) -> None:
        self.workspace_root = Path(workspace_root)
        self.fallback = fallback
        self.llm = llm
        self.runner_factory = runner_factory or (
            lambda workspace, image: SubprocessDockerRunner(workspace, image=image)
        )

    async def run(self, request: FuzzRequest) -> FuzzResult:
        """Discover only; confirmation remains in the existing verification stage."""
        if request.metadata.get("analysis_mode") != "research":
            return await self.fallback.run(request)
        loop = asyncio.get_running_loop()
        return await asyncio.to_thread(self._discover, request, loop)

    def _discover(self, request: FuzzRequest, loop: asyncio.AbstractEventLoop) -> FuzzResult:
        metadata = request.metadata
        run_id = uuid.uuid4().hex[:20]
        run_dir = self.workspace_root.resolve() / run_id
        workspace = run_dir / "workspace"
        stages: dict = {}
        evidence: list[Evidence] = []
        descriptors: list[dict] = []
        executed = False

        def record(stage: str, data: dict, path: Path | None = None,
                   kind: EvidenceType = EvidenceType.TOOL_RESULT) -> Evidence:
            eid = f"ev-{run_id}-{stage}"
            payload = {"run_id": run_id, "target_id": request.target_id,
                       "provenance": {"engine": "research.discovery", "run_id": run_id,
                                      "independence_group": f"discovery:{run_id}"}, **data}
            if path is not None:
                payload["artifact_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            item = Evidence(evidence_id=eid, task_id=request.task_id,
                            evidence_type=kind, source="research.discovery",
                            description=f"Research {stage}: {data.get('status', 'recorded')}",
                            artifact_path=str(path) if path else None, data=payload,
                            reliability=0.8, created_by="research.discovery")
            evidence.append(item)
            return item

        def finish(*, reason: str = "", failed: bool = False) -> FuzzResult:
            return FuzzResult(task_id=request.task_id, target_id=request.target_id,
                              executed=executed, crashes=len(descriptors), evidence=evidence,
                              metadata={"analysis_mode": "research", "run_id": run_id,
                                        "artifact_directory": str(run_dir), "stages": stages,
                                        "crash_candidates": descriptors, "reason": reason,
                                        "failed": failed, "mock": False})

        execute = metadata.get("execute") is True
        if execute and not (request.authorized and metadata.get("local_authorized") is True
                            and metadata.get("dynamic_validation") is True):
            record("admission", {"status": "blocked", "reason": "explicit local dynamic authorization required"})
            return finish(reason="explicit local dynamic authorization required", failed=True)
        try:
            budgets = metadata.get("rounds", [60, 60, 90, 120])
            if not isinstance(budgets, (list, tuple)) or not 1 <= len(budgets) <= 8:
                raise ValueError("rounds must contain 1 to 8 integer budgets")
            if any(type(n) is not int or not 1 <= n <= 3600 for n in budgets):
                raise ValueError("each round budget must be an integer in 1..3600")
            if execute and sum(budgets) > request.time_budget_seconds:
                raise ValueError("rounds exceed the admitted execution budget")
            source = Path(request.target_path)
            if source.is_dir() and run_dir.is_relative_to(source.resolve()):
                raise ValueError("research workspace must be outside the input source directory")
            ingest = TargetIngestor(workspace_root=workspace).ingest(request.target_path)
            spec = ingest.spec
            stages["ingest"] = {"ok": True, "status": "prepared", "name": spec.name,
                                "registry_entries": len(ingest.registry),
                                "source_snapshot_id": spec.source_snapshot_id}
            record("ingest", stages["ingest"])
            client = _HarnessModel(self.llm if metadata.get("generate_harness") is True else None, loop)
            artifact = HarnessGenerator(spec, client=client).generate()
            harness = workspace / "harness"
            harness.mkdir(parents=True, exist_ok=True)
            files = {f"{spec.name}_fuzzer.c": artifact.harness_c,
                     "build.sh": artifact.build_sh, "build_cov.sh": artifact.build_cov_sh,
                     "build_fixed.sh": artifact.build_fixed_sh, f"{spec.name}.dict": artifact.dict_text}
            for name, content in files.items():
                with (harness / name).open("w", encoding="utf-8", newline="\n") as stream:
                    stream.write(content)
            corpus = workspace / "corpus"
            corpus.mkdir(exist_ok=True)
            (corpus / "bootstrap").write_bytes(bytes(64))
            stages["harness"] = {"ok": True, "status": "prepared", "generator": artifact.generator,
                                 "degraded": artifact.degraded, "reason": artifact.degradation_reason,
                                 "files": list(files)}
            record("harness", stages["harness"], harness / f"{spec.name}_fuzzer.c")
            if not execute:
                stages["build"] = {"status": "deferred"}
                stages["episodes"] = {"status": "deferred (pass --execute to run docker)"}
                record("execution", {"status": "deferred", "executed": False})
                return finish(reason="target prepared; execution not requested")

            runner = self.runner_factory(workspace, str(metadata.get("image") or "research-base:m1"))
            binary_name = f"{spec.name}_fuzzer"
            # The coverage binary is a FIXED, separate identity from the fuzz
            # binary; llvm-cov always reads the cov binary's profile. The
            # placeholder build_fixed.sh / apply_fix.py are NOT executed here and
            # never recorded as a real patch or fix verification.
            cov_binary_name = f"{spec.name}_fuzzer_cov"
            # Coverage is optional and never fabricated when no profile exists.
            provider = lambda: runner.run_shell(
                build_cov_sets_cmd(cov_binary_name), timeout_s=300,
            ).stdout
            try:
                episode = EpisodeRunner(
                    runner, binary_name,
                    cov_sets_provider=provider, cov_binary_name=cov_binary_name,
                ).run_episodes(budgets, total_budget_s=float(request.time_budget_seconds))
            except EpisodeExecutionError as exc:
                # build_failed / target_missing / env_failure / timeout / oom are
                # recorded as their OWN verdict, never collapsed to a generic
                # failure and never treated as a 0-vuln success. Resource /
                # build / environment terminations MUST NOT confirm a bug.
                record("build", {"status": "failed", "verdict": exc.failure_kind,
                                 "binary": binary_name, "reason": str(exc)})
                return finish(reason=f"{exc.failure_kind}: {exc}", failed=True)
            executed = True
            stages["build"] = {"ok": True, "status": "built", "binary": binary_name,
                               "cov_binary": cov_binary_name}
            record("build", stages["build"])
            stages["episodes"] = {"ok": True, "status": "executed", **asdict(episode)}
            summary_path = run_dir / "episodes.json"
            summary_path.write_text(json.dumps(asdict(episode), ensure_ascii=False, indent=2), encoding="utf-8")
            record("episodes", {"status": "executed", "round_count": len(episode.rounds)}, summary_path)

            sources = _source_files(workspace / "src") + [str((harness / f"{spec.name}_fuzzer.c").resolve()),
                                                          str((harness / "build.sh").resolve())]
            fixed_root = Path(metadata["fixed_source_path"]).resolve() if metadata.get("fixed_source_path") else None
            fixed_sources = _source_files(fixed_root / "src" if (fixed_root / "src").is_dir() else fixed_root) if fixed_root else []
            for index, crash in enumerate(episode.crashes):
                input_path = workspace / "crashes" / crash.input_name
                log_path = workspace / "rounds" / f"round_{crash.round_index}.log"
                if not input_path.is_file() or not log_path.is_file():
                    record(f"incomplete-{index}", {"status": "insufficient_evidence", "input": crash.input_name})
                    continue
                log = log_path.read_text(encoding="utf-8", errors="replace")
                signature = detect_signature(log)
                input_ev = record(f"input-{index}", {"status": "observed"}, input_path, EvidenceType.FUZZ_INPUT)
                crash_ev = record(f"crash-{index}", {"status": "observed", "root_cause_key": crash.root_cause_key},
                                  log_path, EvidenceType.CRASH_LOG)
                vid = f"cand-{run_id}-{index}"
                candidate_metadata: dict = {"authorized": True, "run_id": run_id,
                                            "root_cause_key": crash.root_cause_key}
                fn, file, line = parse_top_frame(log)
                location = f"{file}:{line}" if file and line else (fn or "")
                if signature and crash.root_cause_key != "unattributed":
                    job = build_replay_job(discovery_run_id=run_id, task_id=request.task_id,
                                           vulnerability_id=vid, target_id=request.target_id,
                                           vuln_sources=sources, fixed_sources=fixed_sources,
                                           input_path=str(input_path), expected_signature=signature[0],
                                           expected_location=location, expected_access=parse_access_class(log) or "",
                                           discovery_log_path=str(log_path),
                                           build_flags="-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined,fuzzer")
                    candidate_metadata["replay_context"] = job.to_replay_context_dict()
                    candidate_metadata["project_replay"] = {"workspace": str(workspace),
                        "binary_name": binary_name, "image": str(metadata.get("image") or "research-base:m1"),
                        "authorized": True, **({"fixed_workspace": str(fixed_root)} if fixed_root else {})}
                descriptors.append({"vulnerability_id": vid, "cwe_id": signature[1] if signature else None,
                                    "title": f"Observed fault in {spec.name}",
                                    "evidence_ids": [input_ev.evidence_id, crash_ev.evidence_id],
                                    "location": {"file_path": file, "function_name": fn, "line_start": line},
                                    "metadata": candidate_metadata})
            return finish()
        except Exception as exc:
            record("failure", {"status": "failed", "reason": str(exc)})
            return finish(reason=str(exc), failed=True)
