"""Project preparation/execution adapter for the canonical FuzzEngine port.

This module owns no Task lifecycle, verification decision or report. Both the
CLI and API use the existing Orchestrator and receive the same public records.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import shutil
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Callable

logger = logging.getLogger(__name__)

#: Repository root (``.../VulnAgent``), used only for the read-only code-identity
#: probe (git HEAD / dirty tree hash) written into run_identity.json.
_REPO_ROOT = Path(__file__).resolve().parents[3]

from vulnagent.automation.episode_runner import (
    ContainerRunner, EpisodeExecutionError, EpisodeRunner, RunVerdict,
    SubprocessDockerRunner, build_cov_sets_cmd, parse_cov_sets_json,
)
from vulnagent.automation.harness_gen import HarnessGenerator, validate_harness
from vulnagent.automation.harness_validity import (
    SMOKE_OK,
    SMOKE_UNKNOWN,
    attribute_crash,
    blocking_harness_diagnostics,
    classify_smoke,
    static_harness_validity,
)
from vulnagent.verification import crash_signature
from vulnagent.automation.harness_repair import (
    MAX_REPAIR_ATTEMPTS, extract_harness_candidate, repair_harness_once,
)
from vulnagent.automation.target_ingest import TargetIngestor
from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    FuzzEngine,
    FuzzRequest,
    FuzzResult,
    VerificationContext,
    VulnerabilityCandidate,
    VulnerabilityLocation,
)
from vulnagent.llm.base import BaseLLM
from vulnagent.research import crash_cluster
from vulnagent.research.artifact_gate import gate_harness_build, gate_seed_value
from vulnagent.research.coverage_adapt import decide_strategy
from vulnagent.research.cve_lookup import audit_crash
from vulnagent.research.llm_rca import analyze_crash_root_cause
from vulnagent.research.run_identity import (
    build_research_run_record,
    collect_image_digest,
    collect_model_identity,
    collect_target_identity,
    write_run_identity_json,
)
from vulnagent.research.content_manifest import write_content_manifest
from vulnagent.research.variant_entry import analyze_fix_patch
from vulnagent.automation.crash_minimizer import minimize_crash
from vulnagent.research.run_campaign import CampaignSession, RunBudget
from vulnagent.research.program_facts import build_sync_program_index
from vulnagent.research.coverage_layers import recompute_layers
from vulnagent.research.turn_policy import EpisodeObservation, decide_next_turn
from vulnagent.research.turn_loop import TurnActionOutcome, run_research_turns
from vulnagent.research.decision_trace import DecisionTrace
from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.seed_synthesis import (
    detect_format,
    format_max_len,
    synthesize_grammar_seeds,
    llm_guided_seeds,
    sanitize_libfuzzer_dict,
)
from vulnagent.verification.replay_job_builder import build_replay_job
from vulnagent.verification.replay_verifier import detect_signature, parse_access_class, parse_top_frame


def _osv_http_post(url: str, body: str) -> str:
    """Real OSV ``http_post`` adapter using stdlib urllib.

    Injected into :func:`vulnagent.research.cve_lookup.audit_crash` so the
    upstream CVE audit actually queries https://api.osv.dev/v1/query instead of
    always recording ``unavailable``. OSV requires an ``ecosystem`` field on
    package queries; audit_crash sends only ``{"package": {"name": product}}``,
    so this adapter injects ``ecosystem: "OSS-Fuzz"`` (the appropriate ecosystem
    for a C/C++ fuzzing target) before POSTing. Any network/JSON failure
    propagates as an exception, which ``audit_crash`` downgrades to
    ``unavailable`` (unknown, never novel) -- we never fabricate a "novel"
    result on a failed lookup.
    """
    import json as _json
    import urllib.request as _urllib_request

    parsed = _json.loads(body)
    pkg = parsed.get("package")
    if isinstance(pkg, dict) and "ecosystem" not in pkg:
        pkg["ecosystem"] = "OSS-Fuzz"
    body = _json.dumps(parsed)

    req = _urllib_request.Request(
        url, data=body.encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with _urllib_request.urlopen(req, timeout=20) as resp:  # noqa: S310 - fixed OSV URL
        return resp.read().decode("utf-8", errors="replace")


class _HarnessModel:
    """Bridge the legacy synchronous generator to the configured BaseLLM."""

    def __init__(self, llm: BaseLLM | None, loop: asyncio.AbstractEventLoop) -> None:
        self.llm, self.loop = llm, loop

    def is_available(self) -> tuple[bool, str]:
        return self.llm is not None, "configured BaseLLM" if self.llm else "model generation disabled"

    def generate(self, prompt: str, model: str) -> str:
        if self.llm is None:
            raise ValueError("model generation disabled")
        # Harness generation needs a full C file (several entry calls); the
        # BaseLLM default of 192 tokens truncates it mid-function, which every
        # target then rejects as "unbalanced braces". 1024 tokens covers a
        # complete harness.
        future = asyncio.run_coroutine_threadsafe(
            self.llm.generate(prompt, max_tokens=1024, temperature=0.2), self.loop,
        )
        try:
            return future.result(timeout=180)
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


def _extract_stack_frames(log: str, limit: int = 12) -> list[str]:
    """Pull symbolicated ``#N 0x... in func ...`` lines out of an ASan log."""
    frames: list[str] = []
    for line in (log or "").splitlines():
        s = line.strip()
        if s.startswith("#") and "0x" in s:
            frames.append(s)
            if len(frames) >= limit:
                break
    return frames


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_harness_snapshot(workspace: Path, version: int, files: dict[str, str]) -> tuple[Path, dict[str, str]]:
    """Write an IMMUTABLE ``harness-v{N}/`` snapshot; never overwritten.

    Returns the snapshot dir and per-file sha256.  Evidence and ReplayJob bind
    these immutable paths, so a later repair/improvement produces a new version
    instead of mutating bytes an earlier Evidence already hashed (W2 / P0-2).
    """
    vdir = workspace / f"harness-v{version}"
    vdir.mkdir(parents=True, exist_ok=False)
    hashes: dict[str, str] = {}
    for name, content in files.items():
        p = vdir / name
        p.write_text(content, encoding="utf-8", newline="\n")
        hashes[name] = _sha256_file(p)
    return vdir, hashes


def _materialize_container_harness(workspace: Path, vdir: Path) -> Path:
    """Copy the ACTIVE immutable snapshot into the container-facing harness/.

    The container builds ``/workspace/harness/build.sh``; this staging dir is a
    promoted view.  No Evidence references it directly -- they reference the
    immutable ``harness-v{N}/`` snapshot, so re-materialization cannot drift a
    sealed evidence hash.
    """
    target = workspace / "harness"
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(vdir, target)
    return target


def _write_harness_manifest(workspace: Path, active_version: int,
                            versions: dict[int, dict]) -> Path:
    """Text pointer listing every immutable harness version + active one."""
    manifest = {
        "active_version": active_version,
        "versions": {str(k): {"dir": v["dir"], "harness_sha256": v["harness_sha256"]}
                     for k, v in sorted(versions.items())},
    }
    p = workspace / "harness_manifest.json"
    p.write_text(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True),
                 encoding="utf-8", newline="\n")
    return p


# Names (relative to the run workspace) whose on-disk artifacts MUST be sealed
# against the active harness version before a closed-loop improvement starts
# overwriting them.  R2 / P0-B.
_RUN_ARTIFACT_DIRS = ("rounds", "crashes", "build")


def _seal_run_artifacts(workspace: Path, version: int) -> None:
    """Seal ep1's rounds/crashes/build into immutable ``*-v{version}`` copies.

    Called IMMEDIATELY after ep1 ends and BEFORE any harness-improvement attempt
    builds/runs a candidate.  The sealed copies are never deleted by the
    improvement branch; a later re-run overwrites the live ``workspace/`` dirs
    but cannot touch these.  Idempotent (re-sealing overwrites the snapshot).
    """
    for name in _RUN_ARTIFACT_DIRS:
        src = workspace / name
        if not src.is_dir():
            continue
        dst = workspace / f"{name}-v{version}"
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(src, dst)


def _restore_run_artifacts(workspace: Path, version: int) -> None:
    """Restore the ACTIVE ``workspace/{rounds,crashes,build}`` view from the
    sealed ``*-v{version}`` snapshot.

    Used when an improvement is rejected / errored / cancelled: the active view
    must become exactly ep1 again -- never ep1's logs next to the new binary.
    The sealed snapshot is the single source of truth, so the live view cannot
    drift.  A missing sealed dir is treated as empty.
    """
    for name in _RUN_ARTIFACT_DIRS:
        active = workspace / name
        if active.exists():
            shutil.rmtree(active)
        sealed = workspace / f"{name}-v{version}"
        if sealed.is_dir():
            shutil.copytree(sealed, active)


def _parse_libfuzzer_units(smoke_log: str) -> int | None:
    """Parse libFuzzer's ``stat::number_of_executed_units: N`` line.

    Returns the real executed-unit count, or None if libFuzzer did not report
    one (e.g. aborted before the stats line).  R3 / P0-C: the executed-unit
    count must come from the actual run, never be hard-coded.
    """
    if not smoke_log:
        return None
    marker = "number_of_executed_units:"
    for line in smoke_log.splitlines():
        idx = line.find(marker)
        if idx != -1:
            tail = line[idx + len(marker):].strip().split()
            if tail:
                try:
                    return int(tail[0])
                except ValueError:
                    return None
    return None


class AutomationDiscoveryEngine:
    """Use existing intake/harness/episode modules behind one discovery port."""

    def __init__(self, *, workspace_root: Path, fallback: FuzzEngine,
                 llm: BaseLLM | None = None,
                 runner_factory: Callable[[Path, str], ContainerRunner] | None = None,
                 verifier=None) -> None:
        self.workspace_root = Path(workspace_root)
        self.fallback = fallback
        self.llm = llm
        self.runner_factory = runner_factory or (
            lambda workspace, image: SubprocessDockerRunner(workspace, image=image)
        )
        #: Optional verification-layer verifier. When injected AND a crash AND a
        #: fixed source tree are present, discovery hands the identity-bound
        #: candidate over for the independent vuln-vs-fixed replay immediately
        #: after the episodes. Status writes stay inside the verifier; discovery
        #: never promotes a candidate to CONFIRMED itself.
        self.verifier = verifier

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

            # --- W3: one ProgramIndex for the immutable source snapshot and one
            # production CampaignSession. ProgramIndex folds declared public
            # entries with concrete scanned call sites (NOT header-only). The
            # CampaignSession is the single per-Task object holding the shared
            # corpus, the whole-Task budget and the identity-scoped negative
            # memory. Neither is a second orchestrator; the episode loop below
            # still owns the run.
            src_dir = workspace / "src"
            program_index = build_sync_program_index(
                source_dir=src_dir, ingest_result=ingest,
                source_snapshot_id=str(spec.source_snapshot_id or "snap-unknown"),
            )
            index_payload = {
                "source_snapshot_id": program_index.source_snapshot_id,
                "declared_entries": len(program_index.declared_entries),
                "call_sites": len(program_index.call_sites),
                "entry_api_names": list(program_index.entry_api_names),
                "parser": "regex-static",
            }
            (workspace / "program_index.json").write_text(
                json.dumps(index_payload, ensure_ascii=False, indent=2, sort_keys=True),
                encoding="utf-8", newline="\n")
            # W5: the ONE shared Task budget. build/model/probe/run/minimize/verify
            # all book against this cap; a retry / improvement / second block never
            # resets the balance (reserve before, settle after).
            task_budget = RunBudget(wall_cap=float(request.time_budget_seconds))
            session = CampaignSession(run_id=run_id, budget=task_budget)
            turn_events: list[dict] = []
            stages["program_index"] = index_payload
            record("program_index", index_payload, workspace / "program_index.json")

            client = _HarnessModel(self.llm if metadata.get("generate_harness") is True else None, loop)

            # --- Closed loop (8): variant-analysis entry from an optional fix patch ---
            variant_patch_path = metadata.get("variant_patch_path")
            if variant_patch_path:
                vp = Path(variant_patch_path)
                if vp.is_file():
                    try:
                        diff_text = vp.read_text(encoding="utf-8", errors="replace")
                        head_entries = [e.name for e in spec.entry_functions]
                        llm_gen = (lambda p: client.generate(p, "")) if client.is_available()[0] else None
                        hint = analyze_fix_patch(llm_generate=llm_gen, diff_text=diff_text,
                                                 head_entry_functions=head_entries)
                        stages["variant"] = asdict(hint)
                        descriptors.append({
                            "vulnerability_id": f"cand-{run_id}-variant-hypothesis",
                            "cwe_id": hint.cwe_id,
                            "title": f"Variant hypothesis from fix patch in {hint.patched_file}",
                            "evidence_ids": [],
                            "location": {"file_path": hint.patched_file,
                                         "function_name": hint.patched_function,
                                         "line_start": None},
                            "metadata": {"variant_hypothesis": asdict(hint),
                                         "authorized": True, "run_id": run_id},
                        })
                        record("variant", {"status": "hypothesis_recorded",
                                          "patched_file": hint.patched_file,
                                          "source": hint.source})
                    except Exception as exc:  # never let variant analysis kill ingest
                        logger.warning("variant patch analysis failed: %s", exc)
                        stages["variant"] = {"error": str(exc)}
                else:
                    logger.warning("variant_patch_path %s is not a file; skipping", vp)

            artifact = HarnessGenerator(spec, client=client).generate()
            files = {f"{spec.name}_fuzzer.c": artifact.harness_c,
                     "build.sh": artifact.build_sh, "build_cov.sh": artifact.build_cov_sh,
                     "build_fixed.sh": artifact.build_fixed_sh, f"{spec.name}.dict": artifact.dict_text}
            # W2: the initial harness is an IMMUTABLE harness-v0 snapshot.  Repair
            # and coverage improvement later produce harness-v1/v2/... instead of
            # overwriting bytes an earlier Evidence already hashed.  The
            # container-facing workspace/harness/ is a promoted view of the active
            # version; no Evidence references it directly.
            harness_versions: dict[int, dict] = {}
            active_version = 0
            vdir, vhashes = _write_harness_snapshot(workspace, active_version, files)
            harness_versions[active_version] = {
                "dir": str(vdir), "harness_sha256": vhashes.get(f"{spec.name}_fuzzer.c", ""),
            }
            _materialize_container_harness(workspace, vdir)
            _write_harness_manifest(workspace, active_version, harness_versions)
            corpus = workspace / "corpus"
            corpus.mkdir(exist_ok=True)
            (corpus / "bootstrap").write_bytes(bytes(64))
            # --- Phase-3: format-aware seed corpus (not only the 64B zero blob).
            # Grammar seeds are deterministic happy-path samples; LLM-guided seeds
            # go through the injected BaseLLM and their token/calls are booked to
            # the shared Task budget. Both land in /workspace/corpus so the first
            # libFuzzer round mutates from a deep, valid region.
            fmt = detect_format(spec.name)
            max_len = format_max_len(fmt)
            grammar_seed_list = list(synthesize_grammar_seeds(fmt=fmt, n=24))
            seed_candidates: list[bytes] = list(grammar_seed_list)
            llm_seed_cost: dict = {"tokens": 0, "calls": 0}
            try:
                has_model, _ = client.is_available()
                seed_gen = (lambda p: client.generate(p, "")) if has_model else None
                llm_seeds, llm_cost = llm_guided_seeds(
                    seed_gen, fmt=fmt, entry_names=list(program_index.entry_api_names), n=4)
                seed_candidates.extend(llm_seeds)
                llm_seed_cost = {"tokens": int(llm_cost.get("tokens", 0)),
                                 "calls": int(llm_cost.get("calls", 0))}
                if llm_cost.get("calls"):
                    task_budget.book_stage("model", calls=llm_cost["calls"],
                                           tokens=llm_cost["tokens"],
                                           wall_seconds=float(llm_cost.get("wall_seconds", 0.0)))
            except Exception as exc:
                logger.warning("LLM guided seeds skipped: %s", exc)
            for i, data in enumerate(seed_candidates):
                (corpus / f"seed-{i:03d}").write_bytes(data)
            # The generated dictionary lives at /workspace/harness/<name>.dict
            # (materialized from the immutable harness snapshot). Pass it to
            # libFuzzer only when it exists; a missing dict is not fatal.
            dict_container_path = f"/workspace/harness/{spec.name}.dict"
            # W3-A: the harness generator may emit tokens libFuzzer's dict parser
            # rejects (e.g. "{\\n"); re-emit the promoted-view dict as valid
            # hex-escaped entries so -dict= actually parses. A dict that still
            # produces no entries is not passed (handled by the EpisodeRunner).
            promoted_dict = workspace / "harness" / f"{spec.name}.dict"
            try:
                if promoted_dict.is_file():
                    sanitized = sanitize_libfuzzer_dict(promoted_dict.read_text(encoding="utf-8", errors="replace"))
                    promoted_dict.write_text(sanitized, encoding="utf-8", newline="\n")
            except Exception as exc:
                logger.warning("dict sanitize failed: %s", exc)
            stages["seed_corpus"] = {
                "format": fmt, "max_len": max_len,
                "grammar_seeds": len(grammar_seed_list),
                "llm_seeds": llm_seed_cost["calls"], "llm_seed_tokens": llm_seed_cost["tokens"],
                "total_seed_files": 1 + len(seed_candidates),
                "dict_path": dict_container_path,
            }
            stages["harness"] = {"ok": True, "status": "prepared", "generator": artifact.generator,
                                 "degraded": artifact.degraded, "reason": artifact.degradation_reason,
                                 "files": list(files), "active_version": active_version,
                                 "snapshot_dir": str(vdir)}
            # Evidence binds the IMMUTABLE harness-v0 snapshot, not the promoted view.
            record("harness", stages["harness"], vdir / f"{spec.name}_fuzzer.c")
            # W0: even a prepare-only (deferred) run records its identity; the
            # executed path below overwrites this with the final active version.
            try:
                _id0 = build_research_run_record(
                    run_id=run_id, target_hash=str(spec.source_snapshot_id or ""),
                    harness_hash=vhashes.get(f"{spec.name}_fuzzer.c", ""),
                    build_config="harness-v0", sanitizer="address,undefined,fuzzer",
                    seed_corpus_hash="", target_name=spec.name,
                    image=str(metadata.get("image") or "research-base:m1"),
                    llm_provider=type(self.llm).__name__ if self.llm is not None else "unavailable",
                    analysis_mode=str(metadata.get("analysis_mode") or "research"),
                    profile="research", execute_enabled=False,
                    model_generation_enabled=bool(metadata.get("generate_harness") is True),
                    authorization_source="static_prepare_only", repo_root=_REPO_ROOT)
                write_run_identity_json(run_dir / "run_identity.json", _id0)
            except Exception as exc:
                logger.warning("initial run identity record failed: %s", exc)
            if not execute:
                stages["build"] = {"status": "deferred"}
                stages["episodes"] = {"status": "deferred (pass --execute to run docker)"}
                record("execution", {"status": "deferred", "executed": False})
                return finish(reason="target prepared; execution not requested")

            runner = self.runner_factory(workspace, str(metadata.get("image") or "research-base:m1"))
            binary_name = f"{spec.name}_fuzzer"
            harness = workspace / "harness"
            harness_path = harness / f"{spec.name}_fuzzer.c"
            # The coverage binary is a FIXED, separate identity from the fuzz
            # binary; llvm-cov always reads the cov binary's profile. The
            # placeholder build_fixed.sh / apply_fix.py are NOT executed here and
            # never recorded as a real patch or fix verification.
            cov_binary_name = f"{spec.name}_fuzzer_cov"
            # Coverage is optional and never fabricated when no profile exists.
            provider = lambda: runner.run_shell(
                build_cov_sets_cmd(cov_binary_name), timeout_s=300,
            ).stdout

            # --- Closed loop (1): caller-controlled build with LLM harness repair ---
            # When the harness model is available we own the build loop: run
            # build.sh, gate it, and feed the compiler log back to the LLM for up
            # to MAX_REPAIR_ATTEMPTS iterations. When the model is unavailable we
            # fall back to the historical path (run_episions runs run_build itself).
            already_built = False
            # W1 gate defaults: when the model is unavailable the build happens
            # inside run_episodes, so the post-build static/smoke gate cannot
            # run here. Defaults degrade honestly to "not evaluated" and must
            # never make a crash look harness-invalid (or valid) by accident.
            harness_validity = static_harness_validity(
                harness_path.read_text(encoding="utf-8"),
                known_entries=frozenset(e.name for e in spec.entry_functions),
                lifecycle_profile=(
                    artifact.generator[len("lifecycle:"):]
                    if artifact.generator.startswith("lifecycle:") else ""
                ),
            )
            bad_harness_diags: list[str] = []
            smoke_state = SMOKE_UNKNOWN
            build_log_text = ""
            if client.is_available()[0]:
                repair_attempts = 0
                repair_log_tail = ""
                build_ok = False
                for attempt in range(MAX_REPAIR_ATTEMPTS + 1):
                    res = runner.run_shell("sh /workspace/harness/build.sh", timeout_s=1800)
                    build_log_text = (res.stdout or "") + "\n" + (res.stderr or "")
                    # W2: every build attempt keeps its own immutable log, including
                    # the failed v0 build log (build-v{N}.log).
                    (workspace / f"build-v{active_version}.log").write_text(
                        build_log_text, encoding="utf-8", errors="replace")
                    gate = gate_harness_build(build_returncode=res.returncode, build_log=build_log_text)
                    if gate.accepted:
                        check = runner.run_shell(
                            f"test -x /workspace/build/{binary_name}", timeout_s=30)
                        if check.returncode == 0:
                            build_ok = True
                            break
                    # Build did not pass; attempt an LLM repair if budget remains.
                    if attempt < MAX_REPAIR_ATTEMPTS:
                        try:
                            current_harness = harness_path.read_text(encoding="utf-8")
                            new_harness = repair_harness_once(
                                llm_generate=lambda p: client.generate(p, ""),
                                spec=spec, current_harness=current_harness,
                                build_log=build_log_text,
                            )
                            # W2: the repaired harness becomes a NEW immutable
                            # harness-v{N+1} snapshot; v0 (and its failure log)
                            # are never overwritten.
                            active_version += 1
                            repaired_files = dict(files)
                            repaired_files[f"{spec.name}_fuzzer.c"] = new_harness
                            vdir, vhashes = _write_harness_snapshot(
                                workspace, active_version, repaired_files)
                            harness_versions[active_version] = {
                                "dir": str(vdir),
                                "harness_sha256": vhashes.get(f"{spec.name}_fuzzer.c", ""),
                            }
                            _materialize_container_harness(workspace, vdir)
                            _write_harness_manifest(workspace, active_version, harness_versions)
                            repair_attempts = attempt + 1
                            repair_log_tail = build_log_text[-400:]
                        except (ValueError, OSError) as exc:
                            logger.warning("harness repair attempt %d failed: %s", attempt + 1, exc)
                            repair_log_tail = str(exc)
                            break
                stages["harness_repair"] = {"attempts": repair_attempts, "log_tail": repair_log_tail,
                                            "active_version": active_version}
                if not build_ok:
                    record("build", {"status": "failed", "verdict": RunVerdict.BUILD_FAILED,
                                     "binary": binary_name, "reason": "build gate rejected after repair loop",
                                     "repair_attempts": repair_attempts,
                                     "failed_version": active_version})
                    return finish(reason="build_failed: harness build did not pass gate", failed=True)
                already_built = True

                # --- W1 harness-validity gates: static pre-flight + compile
                # diagnostics against the harness file + smoke on the bootstrap
                # seed. A harness that uses uninitialized handles, that never
                # passes fuzz bytes to a public entry, or that dies on the very
                # first seed is recorded as harness_invalid: its crashes stop
                # here and are never promoted to target candidates below.
                harness_validity = static_harness_validity(
                    harness_path.read_text(encoding="utf-8"),
                    known_entries=frozenset(e.name for e in spec.entry_functions),
                    lifecycle_profile=(
                        artifact.generator[len("lifecycle:"):]
                        if artifact.generator.startswith("lifecycle:") else ""
                    ),
                )
                bad_harness_diags = blocking_harness_diagnostics(
                    build_log_text, f"{spec.name}_fuzzer.c")
                # R3 / P0-C: the harness's OWN fatal build diagnostics
                # (incompatible-pointer-types / implicit-function-declaration /
                # pointer-integer mismatch) are a Harness defect that MUST block
                # dynamic execution rather than merely being logged. Third-party
                # library warnings are NOT in BLOCKING_DIAGNOSTICS and do not
                # fail the build.
                smoke_state = "smoke_unknown"
                smoke_rc: int | None = None
                smoke_units: int | None = None
                try:
                    # R3 / P0-C: do NOT pipe through `tail` -- that would hide
                    # the real exit code. Run the binary directly, capture its
                    # return code and full log; the tail is display-only.
                    smoke_res = runner.run_shell(
                        f'/workspace/build/{binary_name} /workspace/corpus/bootstrap '
                        f'-runs=1 -max_len=4096',
                        timeout_s=90,
                    )
                    smoke_log = (smoke_res.stdout or "") + (smoke_res.stderr or "")
                    smoke_rc = smoke_res.returncode
                    smoke_units = _parse_libfuzzer_units(smoke_log)
                    smoke_state = classify_smoke(
                        smoke_log,
                        executed_units=smoke_units if smoke_units is not None else 0,
                        exit_code=smoke_rc,
                    )
                except Exception as exc:
                    logger.warning("w1 smoke run failed: %s", exc)
                stages["harness_validity"] = {
                    "build_valid": harness_validity.build_valid,
                    "preconditions_ok": harness_validity.preconditions_ok,
                    "input_reached_entry": harness_validity.input_reached_entry,
                    "lifecycle_profile": harness_validity.lifecycle_profile,
                    "reasons": list(harness_validity.reasons),
                    "blocking_harness_diagnostics": bad_harness_diags,
                    "smoke": smoke_state,
                    "smoke_exit_code": smoke_rc,
                    "smoke_executed_units": smoke_units,
                    "smoke_tail_display": (smoke_log or "")[-2048:],
                }
                record("harness_validity", stages["harness_validity"])

                # --- Closed loop (2): build the coverage-instrumented binary and
                # prime a .profraw so the cov_sets provider can split reachable vs
                # observed function sets. Without this, coverage_status stays
                # "unavailable" and the LLM coverage-improvement branch never fires.
                try:
                    cov_build = runner.run_shell(
                        "sh /workspace/harness/build_cov.sh", timeout_s=600)
                    cov_built = cov_build.returncode == 0
                    stages["cov_build"] = {
                        "status": "ok" if cov_built else "failed",
                        "rc": cov_build.returncode,
                        "tail": (cov_build.stdout or cov_build.stderr or "")[-300:],
                    }
                    if cov_built:
                        # Prime a .profraw in FUZZING mode against an EMPTY prime
                        # subdir, not the bootstrap seed file (and not the corpus
                        # dir that contains it). Replaying the 64-byte zero
                        # bootstrap seed makes the cov binary SEGV on the null
                        # deref at parser.c:1416; with no ASan/UBSan the libFuzzer
                        # DEADLYSIGNAL handler ABORTs before atexit flushes the
                        # profile, leaving a 0-byte profraw. An empty dir lets
                        # libFuzzer generate its own inputs, tolerate crashers
                        # (-ignore_crashes=1), and exit normally after
                        # max_total_time so the profraw carries real coverage.
                        runner.run_shell(
                            "mkdir -p /workspace/corpus/prime && "
                            f"LLVM_PROFILE_FILE=/workspace/build/cov.profraw "
                            f"/workspace/build/{cov_binary_name} "
                            f"/workspace/corpus/prime -runs=3000 -max_total_time=20 "
                            f"-ignore_crashes=1 2>&1 | tail -5",
                            timeout_s=90,
                        )
                except Exception as exc:  # coverage is best-effort, never blocks fuzzing
                    logger.warning("cov build/prime failed: %s", exc)
                    stages["cov_build"] = {"status": "error", "error": str(exc)}

            try:
                episode = EpisodeRunner(
                    runner, binary_name,
                    cov_sets_provider=provider, cov_binary_name=cov_binary_name,
                    already_built=already_built,
                    dict_path=dict_container_path, max_len=max_len,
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
            # R2/P0-B: capture ep1 (the first, authoritative episode block) so a
            # later harness improvement can neither delete its findings nor replace
            # them with ep2.  ep1's artifacts are sealed before any improvement.
            ep1 = episode
            ep1_version = active_version
            # W5: book the first episode block against the shared Task ledger.
            task_budget.book_stage("run", wall_seconds=float(episode.spent_seconds))
            stages["build"] = {"ok": True, "status": "built", "binary": binary_name,
                               "cov_binary": cov_binary_name}
            record("build", stages["build"])

            # R3 / P0-C: the no-model / template-degraded path builds the harness
            # INSIDE run_episodes, so the pre-episodes W1 smoke + blocking-
            # diagnostics gate never ran.  Run the SAME legality checks here on
            # the built binary so EVERY generation path (lifecycle template / LLM
            # / no-model fallback / compile repair) is held to the same bar.  A
            # smoke that cannot run is recorded with a STRUCTURED reason, never
            # silently left SMOKE_UNKNOWN.
            if not client.is_available()[0]:
                smoke_rc: int | None = None
                smoke_units: int | None = None
                smoke_log = ""
                smoke_unavailable_reason = ""
                try:
                    smoke_res = runner.run_shell(
                        f'/workspace/build/{binary_name} /workspace/corpus/bootstrap '
                        f'-runs=1 -max_len=4096',
                        timeout_s=90,
                    )
                    smoke_log = (smoke_res.stdout or "") + (smoke_res.stderr or "")
                    smoke_rc = smoke_res.returncode
                    smoke_units = _parse_libfuzzer_units(smoke_log)
                    smoke_state = classify_smoke(
                        smoke_log,
                        executed_units=smoke_units if smoke_units is not None else 0,
                        exit_code=smoke_rc,
                    )
                except Exception as exc:
                    smoke_state = SMOKE_UNKNOWN
                    smoke_unavailable_reason = f"no-model smoke run failed: {exc}"
                    logger.warning("no-model smoke run failed: %s", exc)
                # Recompute blocking diagnostics from whatever build log we can
                # read back from disk (the no-model path built inside episodes).
                try:
                    build_log_disk = workspace / f"build-v{active_version}.log"
                    if build_log_disk.is_file():
                        build_log_text = build_log_disk.read_text(
                            encoding="utf-8", errors="replace")
                except OSError:
                    pass
                bad_harness_diags = blocking_harness_diagnostics(
                    build_log_text, f"{spec.name}_fuzzer.c")
                stages["harness_validity"] = {
                    "build_valid": harness_validity.build_valid,
                    "preconditions_ok": harness_validity.preconditions_ok,
                    "input_reached_entry": harness_validity.input_reached_entry,
                    "lifecycle_profile": harness_validity.lifecycle_profile,
                    "reasons": list(harness_validity.reasons),
                    "blocking_harness_diagnostics": bad_harness_diags,
                    "smoke": smoke_state,
                    "smoke_exit_code": smoke_rc,
                    "smoke_executed_units": smoke_units,
                    "smoke_tail_display": (smoke_log or "")[-2048:],
                    "gate_path": "no_model_post_episodes",
                    "smoke_unavailable_reason": smoke_unavailable_reason,
                }
                record("harness_validity", stages["harness_validity"])

            # --- Closed loop (4): seed-value gate on round-0 ft ---
            # W4.3: the gate compares the SAME build / existing corpus baseline
            # (round-0 ft) against the accumulated ft, not a fixed baseline=0.
            # baseline=0 could never measure a real seed gain.
            round0_ft = episode.rounds[0].ft if episode.rounds else None
            running_ft = episode.rounds[-1].ft if episode.rounds else None
            seed_gate = gate_seed_value(baseline_ft=round0_ft, probe_ft=running_ft)
            stages["seed_gate"] = {
                "status": seed_gate.reason, "detail": seed_gate.detail,
                "baseline_ft": round0_ft, "probe_ft": running_ft,
                "comparison": "same_build_same_budget_existing_corpus",
            }
            # E: a no-gain outcome is remembered against this target identity so a
            # later round / rerun does not repeat the dead-end. Budget / env
            # failures are inconclusive, NOT refuted hypotheses.
            # R6: use the REAL CampaignSession.remember_failure contract
            # (sink, cwe, reason, *, target/source_hash/harness_hash/config).
            # The old call used non-existent kind=/detail= kwargs and raised
            # TypeError, which was swallowed to a warning -- so the negative
            # memory was never actually written and no later turn read it.
            negative_memory_notes: list[str] = []
            if not getattr(seed_gate, "accepted", True):
                try:
                    session.remember_failure(
                        "seed_corpus", "",
                        f"seed gate {seed_gate.reason}: {seed_gate.detail}",
                        target=spec.name,
                        source_hash=str(spec.source_snapshot_id or ""),
                        harness_hash=harness_versions[active_version]["harness_sha256"],
                    )
                    negative_memory_notes.append("seed_no_coverage_gain")
                except Exception as exc:
                    logger.warning("negative memory write failed: %s", exc)

            # --- Closed loop (2a): coverage-adaptive strategy decision ---
            # Use coverage_adapt.decide_strategy (the deterministic policy) to
            # decide whether the campaign is stalled before asking the LLM to
            # rewrite the harness. Without this call the policy module was an
            # orphan never imported by production code.
            strat_decision = None
            if client.is_available()[0] and episode.rounds:
                fts = [r.ft for r in episode.rounds if r.ft is not None]
                if len(fts) >= 2:
                    strat_decision = decide_strategy(fts[0], fts[-1])
                    stages["coverage_adapt"] = {
                        "prev_ft": fts[0], "current_ft": fts[-1],
                        "should_switch_mutator": strat_decision.should_switch_mutator,
                        "reason": strat_decision.reason,
                    }

            # --- W4/W3: three-layer coverage + shared corpus bookkeeping ---
            # Computed BEFORE the turn loop so each observation can carry the
            # real target_effectively_tested flag.
            static_reachable_names = (
                {ref.enclosing_function for ref in program_index.call_sites if ref.enclosing_function}
                | set(program_index.entry_api_names)
            )
            harness_file_name = f"{spec.name}_fuzzer.c"
            try:
                cov_blob = json.loads(provider() or "{}")
            except Exception:
                cov_blob = {}
            layers = recompute_layers(
                cov_blob,
                static_reachable=static_reachable_names,
                harness_file_names=frozenset({harness_file_name}),
                target_file_roots=frozenset({"src/"}),
            )
            stages["coverage_layers"] = layers.to_dict()

            # Shared corpus: load the libFuzzer-produced units into the
            # accumulating CampaignSession store (dedup by sha256, parent =
            # bootstrap). Accepted units become the next round's mutation
            # parents, so a seed can be traced parent -> gate -> store -> next use.
            bootstrap_path = workspace / "corpus" / "bootstrap"
            parent_hash = ""
            if bootstrap_path.is_file():
                parent_hash = hashlib.sha256(bootstrap_path.read_bytes()).hexdigest()
            accepted_seeds = 0
            corpus_dir = workspace / "corpus"
            if corpus_dir.is_dir():
                for unit in sorted(corpus_dir.iterdir()):
                    if not unit.is_file() or unit.name == "bootstrap":
                        continue
                    try:
                        data = unit.read_bytes()
                    except OSError:
                        continue
                    if session.store.add_candidate(
                        data, parent_hash=parent_hash or None, round_no=1,
                        productive=True, coverage_after=frozenset(),
                    ):
                        accepted_seeds += 1
            stages["shared_corpus"] = {
                "inputs": len(session.store),
                "accepted_new_units": accepted_seeds,
                "digest": session.store.digest(),
            }

            # --- R4: bounded, observation-driven research turn loop ----------
            # The first episode block (ep1) already ran. From here the decision
            # is NO LONGER written after the fact: each research turn reads the
            # latest Observation, decides, gates on the shared budget, EXECUTES a
            # real action (improve harness / probe seed), and produces a NEW
            # Observation for the next turn. One turn may contain one episode
            # block; libFuzzer internal rounds stay separate from research turns.
            # The loop never writes CONFIRMED -- a CONTINUE only stops the loop
            # so the existing candidate hand-off runs.
            imp_accepted = False
            ep2 = None

            def _make_obs(ep) -> EpisodeObservation:
                prev = ep.rounds[0].ft if ep.rounds else None
                cur = ep.rounds[-1].ft if ep.rounds else None
                return EpisodeObservation(
                    round_no=0,  # stamped by the loop driver / caller
                    crashes=len(ep.crashes),
                    prev_ft=prev, current_ft=cur,
                    coverage_state=ep.coverage_status,
                    gap_ratio=ep.gap_ratio,
                    target_effectively_tested=layers.target_effectively_tested,
                    build_verdict="clean",
                    remaining_budget_s=task_budget.available,
                    harness_improvement_available=bool(client.is_available()[0]),
                )

            def _improve_harness(obs: EpisodeObservation) -> TurnActionOutcome:
                """IMPROVE_HARNESS: sealed, versioned harness rebuild (R2) + a
                follow-up episode block, gated on the shared Task budget (R6)."""
                nonlocal episode, active_version, ep2, imp_accepted
                # Preconditions: model available, coverage actually measurable,
                # there is a real uncovered set, and budget remains. If any is
                # missing the honest move is to NOT attempt a blind rewrite.
                if not client.is_available()[0]:
                    return TurnActionOutcome(
                        observation=_make_obs(episode), status="skipped_no_model",
                        note="harness improvement requested but no model is wired")
                if episode.coverage_status != "ok" or not episode.rounds:
                    return TurnActionOutcome(
                        observation=_make_obs(episode), status="skipped_no_coverage",
                        note="coverage not measurable; cannot target uncovered functions")
                reachable_set, observed_set = parse_cov_sets_json(provider())
                uncovered = reachable_set - observed_set
                if not uncovered:
                    return TurnActionOutcome(
                        observation=_make_obs(episode), status="skipped_no_uncovered",
                        note="no uncovered statically-reachable functions to target")
                before_ft = max((r.ft or 0) for r in episode.rounds)
                top_uncovered = sorted(uncovered)[:40]
                prompt = (
                    "The current libFuzzer harness reaches only part of the "
                    "statically reachable surface. The following public "
                    "functions are reachable but not triggered: "
                    f"{', '.join(top_uncovered)}. Adjust "
                    "LLVMFuzzerTestOneInput so the input bytes branch into "
                    "these entry points. Output the COMPLETE C harness, no "
                    "prose, no markdown fences."
                )
                new_text = extract_harness_candidate(client.generate(prompt, ""))
                ok, why = validate_harness(new_text, spec)
                if not ok:
                    stages["harness_coverage_improvement"] = {
                        "rounds_attempted": 1, "before_ft": before_ft,
                        "after_ft": None, "accepted": False,
                        "reason": "llm_harness_rejected", "detail": why,
                    }
                    return TurnActionOutcome(
                        observation=_make_obs(episode), status="harness_rejected",
                        note=f"LLM harness rejected: {why}")
                imp_version = active_version + 1
                improved_files = dict(files)
                improved_files[f"{spec.name}_fuzzer.c"] = new_text
                imp_dir, imp_hashes = _write_harness_snapshot(
                    workspace, imp_version, improved_files)
                imp_record = {
                    "dir": str(imp_dir),
                    "harness_sha256": imp_hashes.get(f"{spec.name}_fuzzer.c", ""),
                }
                improvements_dir = workspace / "improvements" / f"imp-{run_id}-v{imp_version}"
                improvements_dir.mkdir(parents=True, exist_ok=True)
                prev_active_dir = Path(harness_versions[active_version]["dir"])
                # R2: seal the CURRENT authoritative version NOW, before the
                # candidate is built/run.
                _seal_run_artifacts(workspace, ep1_version)
                imp_build_started = True
                reason = ""
                after_ft = None
                try:
                    _materialize_container_harness(workspace, imp_dir)
                    res2 = runner.run_shell("sh /workspace/harness/build.sh", timeout_s=1800)
                    log2 = (res2.stdout or "") + "\n" + (res2.stderr or "")
                    (workspace / f"build-v{imp_version}.log").write_text(
                        log2, encoding="utf-8", errors="replace")
                    gate2 = gate_harness_build(build_returncode=res2.returncode, build_log=log2)
                    if not gate2.accepted:
                        reason = "build_failed"
                    else:
                        # R6: the follow-up block may ONLY spend what the first
                        # block left on the SHARED Task budget; settle in finally
                        # so a failed/cancelled run still books its burn.
                        remain_s = task_budget.reserve(
                            "run_improve", float(request.time_budget_seconds))
                        try:
                            if remain_s > 0:
                                ep2 = EpisodeRunner(
                                    runner, binary_name,
                                    cov_sets_provider=provider,
                                    cov_binary_name=cov_binary_name,
                                    already_built=True,
                                    dict_path=dict_container_path, max_len=max_len,
                                ).run_episodes(budgets, total_budget_s=remain_s)
                        except Exception as exc:  # run error = rejected
                            logger.warning("improved-harness episode run failed: %s", exc)
                            ep2 = None
                            reason = "run_error"
                        finally:
                            task_budget.settle(
                                "run_improve",
                                wall_seconds=float(ep2.spent_seconds) if ep2 is not None else 0.0,
                            )
                        if ep2 is not None and reason == "":
                            after_ft = max((r.ft or 0) for r in ep2.rounds)
                            reason = "no_gain" if after_ft <= before_ft else "accepted"
                    imp_accepted = reason == "accepted"
                    if imp_accepted:
                        harness_versions[imp_version] = imp_record
                        active_version = imp_version
                        _write_harness_manifest(workspace, active_version, harness_versions)
                        episode = ep2
                    (improvements_dir / "decision.json").write_text(
                        json.dumps({"accepted": imp_accepted, "before_ft": before_ft,
                                    "after_ft": after_ft, "reason": reason,
                                    "candidate_version": imp_version},
                                   ensure_ascii=False, indent=2),
                        encoding="utf-8", newline="\n")
                    stages["harness_coverage_improvement"] = {
                        "rounds_attempted": 1, "before_ft": before_ft,
                        "after_ft": after_ft, "accepted": imp_accepted,
                        "reason": reason, "candidate_version": imp_version,
                    }
                except Exception as exc:  # cancelled / unexpected
                    logger.warning("harness coverage improvement failed: %s", exc)
                    reason = "cancelled"
                    stages["harness_coverage_improvement"] = {
                        "rounds_attempted": 1, "before_ft": before_ft,
                        "after_ft": None, "accepted": False,
                        "reason": "cancelled", "error": str(exc),
                        "candidate_version": imp_version,
                    }
                finally:
                    # R2: on reject/error/cancel rebuild the active view from
                    # the seal; never delete the sealed copies, never mix the new
                    # binary with old logs.
                    if imp_build_started and not imp_accepted:
                        _materialize_container_harness(workspace, prev_active_dir)
                        _restore_run_artifacts(workspace, ep1_version)
                return TurnActionOutcome(
                    observation=_make_obs(episode),
                    status=reason or ("accepted" if imp_accepted else "no_gain"),
                    note=f"harness improvement {reason}; before_ft={before_ft} after_ft={after_ft}",
                    facts={"before_ft": before_ft, "after_ft": after_ft,
                           "candidate_version": imp_version})

            def _probe_seed(obs: EpisodeObservation) -> TurnActionOutcome:
                """PROBE_SEED: same-build, same-conditions seed gate. The
                candidate seed is added to the corpus, a short bounded episode
                block runs, and coverage growth attributable ONLY to that seed is
                required before it is kept. Accepted seeds stay in the on-disk
                corpus for the NEXT block. Negative memory is read before spending.
                """
                nonlocal episode
                # R6: read the identity-scoped negative memory BEFORE spending.
                if session.should_skip_episode(
                        "seed_corpus", "", target=spec.name,
                        source_hash=str(spec.source_snapshot_id or ""),
                        harness_hash=harness_versions[active_version]["harness_sha256"]):
                    return TurnActionOutcome(
                        observation=_make_obs(episode), status="skipped_negative_memory",
                        note="seed probe skipped: same seed_corpus dead-end already remembered")
                # Pick a fresh grammar-format candidate seed (no extra LLM spend).
                candidate = bytes(next(iter(synthesize_grammar_seeds(fmt=fmt, n=1)), b"\x00"))
                probe_path = corpus_dir / "probe-seed.bin"
                probe_path.write_bytes(candidate)
                before_ft = episode.rounds[-1].ft if episode.rounds else None
                remain_s = task_budget.reserve("probe", float(request.time_budget_seconds))
                after_ep = None
                try:
                    if remain_s > 0:
                        after_ep = EpisodeRunner(
                            runner, binary_name,
                            cov_sets_provider=provider,
                            cov_binary_name=cov_binary_name,
                            already_built=True,
                            dict_path=dict_container_path, max_len=max_len,
                        ).run_episodes(budgets, total_budget_s=remain_s)
                except Exception as exc:
                    logger.warning("seed probe episode failed: %s", exc)
                    after_ep = None
                finally:
                    task_budget.settle(
                        "probe",
                        wall_seconds=float(after_ep.spent_seconds) if after_ep is not None else 0.0,
                    )
                after_ft = after_ep.rounds[-1].ft if after_ep and after_ep.rounds else None
                gate = gate_seed_value(baseline_ft=before_ft, probe_ft=after_ft)
                accepted = bool(gate.accepted)
                if not accepted:
                    # Rejected / flat: do NOT keep the probe seed.
                    try:
                        probe_path.unlink()
                    except OSError:
                        pass
                else:
                    # Accepted: trace it into the accumulating store so the next
                    # block mutates from it (parent -> gate -> store -> next use).
                    session.store.add_candidate(
                        candidate, parent_hash=parent_hash or None, round_no=2,
                        productive=True, coverage_after=frozenset())
                stages["seed_probe"] = {
                    "accepted": accepted, "reason": gate.reason,
                    "before_ft": before_ft, "after_ft": after_ft,
                    "comparison": "same_build_same_conditions",
                }
                if after_ep is not None and after_ep.crashes:
                    # The probe itself found a crash: keep that episode as the
                    # authoritative one so it flows to candidate hand-off.
                    episode = after_ep
                return TurnActionOutcome(
                    observation=_make_obs(episode),
                    status="probe_accepted" if accepted else "probe_rejected",
                    note=f"seed gate {gate.reason}; kept={accepted}",
                    facts={"before_ft": before_ft, "after_ft": after_ft,
                           "seed_accepted": accepted})

            obs1 = _make_obs(episode)
            # R2-compatible first improvement pass: when coverage is actually
            # measurable and there is a reachable-but-uncovered set, attempt the
            # sealed/versioned improvement EVEN IF ep1 already produced a crash --
            # a better harness may reach uncovered code and surface more faults.
            # The closure self-gates (no model / no coverage / no uncovered ->
            # no-op), so this is safe to call unconditionally; it reuses the R2
            # seal/restore and R3 legality gates verbatim.
            _first_outcome = _improve_harness(obs1)
            obs_after_first = _first_outcome.observation
            max_research_turns = int(metadata.get("research_turns", 3) or 3)
            loop_result = run_research_turns(
                obs_after_first, budget=task_budget,
                improve_harness=_improve_harness, probe_seed=_probe_seed,
                max_turns=max_research_turns,
            )
            session.note_research_turn(loop_result.turn_count)
            # R4: every research turn is auditable -- action, reason, the
            # observation it consumed, the gate result, the action result and
            # the budget balance before/after. A post-hoc narrative is NOT a
            # decision; this trace only records actions that actually executed.
            trace = DecisionTrace(task_id=request.task_id, run_id=run_id)
            for step in loop_result.steps:
                trace.record(
                    action=step.action,
                    rationale=f"{step.reason} | gate={step.gate} -> {step.action_status}",
                    budget_snapshot={"before": step.budget_before,
                                     "after": step.budget_after,
                                     "coverage_delta": step.coverage_delta},
                    gap_kind=step.gate,
                )
            # R4: the lead hypothesis is a structured, self-falsifying object
            # bound to a concrete program entry (callsite / input control /
            # preconditions / expected observation / counterexample), not a
            # free-text CWE label. It is a lead, never a verdict.
            lead_entry = (
                sorted(program_index.entry_api_names)[0]
                if program_index.entry_api_names else spec.name)
            lead_hypothesis = Hypothesis(
                hypothesis_id=f"hyp-{run_id}-1",
                cwe="",
                target_sink=lead_entry,
                reach_chain=tuple(program_index.entry_api_names),
                callsite=lead_entry,
                required_conditions="fuzz bytes reach the public entry through the lifecycle harness",
                expected_observation=(
                    f"a sanitizer fault while exercising {lead_entry}, or a "
                    "measurable target-coverage growth"),
                falsification=(
                    f"after a bounded fuzz of {spec.name}: no target fault AND no "
                    "new target coverage -- the entry is not currently reachable "
                    "to a fault with this corpus"),
                kept_unknown="coverage unavailable / build failure is under-observation, not a refutation",
            )
            stages["lead_hypothesis"] = lead_hypothesis.to_dict()
            (workspace / "decision_trace.json").write_text(
                json.dumps({"run_id": run_id,
                            "lead_hypothesis": lead_hypothesis.to_dict(),
                            "steps": trace.to_records()},
                           ensure_ascii=False, indent=2, sort_keys=True),
                encoding="utf-8", newline="\n")
            turn_events = []
            for step in loop_result.steps:
                turn_events.append({
                    "round": step.round_no, "action": step.action,
                    "reason": step.reason, "gate": step.gate,
                    "action_status": step.action_status,
                    "coverage_delta": step.coverage_delta,
                    "budget_before": step.budget_before,
                    "budget_after": step.budget_after,
                    "note": step.note, "facts": step.facts,
                    "target_effectively_tested": layers.target_effectively_tested,
                })
            stages["turn_decision"] = {
                # Back-compat projection: the final decision the loop converged
                # on. New multi-turn detail lives in steps/.
                "action": loop_result.steps[-1].action if loop_result.steps else "",
                "reason": loop_result.steps[-1].reason if loop_result.steps else "",
                "stopped_reason": loop_result.stopped_reason,
                "research_turns": loop_result.turn_count,
                "steps": [
                    {"round": s.round_no, "action": s.action, "gate": s.gate,
                     "status": s.action_status, "coverage_delta": s.coverage_delta}
                    for s in loop_result.steps
                ],
            }
            # W5.4: an exhausted / no-signal stop records an explicit
            # termination_reason. Discovery never writes CONFIRMED on exhaustion;
            # any candidate still goes to the independent VerificationAgent.
            if loop_result.stopped_reason in ("budget_exhausted", "no_signal"):
                stages["termination_reason"] = (
                    "budget_exhausted" if task_budget.exhausted else "no_productivity_signal"
                )
            # W5: persist the dimensional cost ledger + turn trace as evidence.
            campaign_summary = session.summary()
            ledger = task_budget.task_snapshot()
            campaign_payload = {
                "run_id": run_id,
                "summary": campaign_summary.to_dict(),
                "cost_ledger": ledger,
                "turn_events": turn_events,
                "stopped_reason": loop_result.stopped_reason,
            }
            (workspace / "campaign_summary.json").write_text(
                json.dumps(campaign_payload, ensure_ascii=False, indent=2, sort_keys=True),
                encoding="utf-8", newline="\n")
            stages["campaign"] = {
                "inputs": campaign_summary.input_count,
                "digest": session.store.digest(),
                "cost_ledger": ledger,
                "negative_memory_notes": negative_memory_notes,
                "skipped_by_negative_memory": campaign_summary.skipped_by_negative_memory,
            }
            record("coverage_layers", stages["coverage_layers"])
            record("turn_decision", stages["turn_decision"])
            record("campaign", ledger, workspace / "campaign_summary.json")

            stages["episodes"] = {"ok": True, "status": "executed", **asdict(episode)}
            summary_path = run_dir / "episodes.json"
            summary_path.write_text(json.dumps(asdict(episode), ensure_ascii=False, indent=2), encoding="utf-8")
            record("episodes", {"status": "executed", "round_count": len(episode.rounds)}, summary_path)

            # --- W2: snapshot the successful build dir under build-v{N}/ so the
            # exact artifacts that produced the crashes are preserved, not
            # overwritten by a later repair/improvement build.
            build_dir = workspace / "build"
            if build_dir.is_dir():
                build_snapshot = workspace / f"build-v{active_version}"
                if build_snapshot.exists():
                    shutil.rmtree(build_snapshot)
                shutil.copytree(build_dir, build_snapshot)
            # W2: preserve this run's round logs and crash inputs as immutable
            # snapshots (a later improvement re-run owns its own rounds-v{N}).
            for d in ("rounds", "crashes"):
                src = workspace / d
                if src.is_dir():
                    dst = workspace / f"{d}-v{active_version}"
                    if dst.exists():
                        shutil.rmtree(dst)
                    shutil.copytree(src, dst)

            # --- W0: write the per-run identity record (code commit + dirty
            # tree hash, target, image, LLM identity, mode/profile, auth switches).
            # Secrets/URLs are never written.  Missing fields degrade to unavailable.
            try:
                bootstrap_seed = workspace / "corpus" / "bootstrap"
                seed_hash = _sha256_file(bootstrap_seed) if bootstrap_seed.is_file() else ""
                llm_model = getattr(self.llm, "model", "") or getattr(self.llm, "model_name", "") or ""
                llm_provider = type(self.llm).__name__ if self.llm is not None else "unavailable"
                image_name = str(metadata.get("image") or "research-base:m1")
                # Best-effort environment probes: image digest from host docker,
                # toolchain version from inside the container.  Fail -> "unavailable:…".
                image_digest = collect_image_digest(image_name)
                toolchain: tuple[str, ...] = ("unknown",)
                try:
                    tv = runner.run_shell("clang --version 2>/dev/null | head -n1", timeout_s=30)
                    if tv.returncode == 0 and tv.stdout.strip():
                        toolchain = ("clang", tv.stdout.strip().splitlines()[0].strip())
                except Exception as exc:  # pragma: no cover - defensive
                    toolchain = ("unavailable", type(exc).__name__)
                # R9/P1-F: bind the COMPLETE target content manifest (incl.
                # untracked files) + target commit + model identity.  The
                # manifest is written into THIS run's artifact dir (never the
                # source tree).  Every probe is best-effort: no git / no ollama /
                # unreadable target degrades the field to unknown/unavailable and
                # NEVER aborts the campaign.
                code_manifest_path = ""
                code_manifest_tree_hash = ""
                target_archive_path = ""
                target_commit_known = True
                model_digest = ""
                model_params: dict = {}
                model_template = ""
                model_invocation = ""
                try:
                    target_src = Path(request.target_path).resolve()
                    if not target_src.is_dir():
                        target_src = target_src.parent
                    if target_src.is_dir():
                        manifest_out = run_dir / "artifacts" / "code_manifest.json"
                        manifest = write_content_manifest(target_src, manifest_out)
                        code_manifest_path = str(manifest_out)
                        code_manifest_tree_hash = str(manifest.get("tree_hash") or "")
                        tarchive = metadata.get("source_archive")
                        tgt_id = collect_target_identity(
                            target_src, source_archive=tarchive)
                        target_archive_path = str(tgt_id.get("archive_path") or "")
                        target_commit_known = bool(tgt_id.get("commit_known"))
                except Exception as exc:  # identity must never kill the run
                    logger.info("target content manifest unavailable: %s", exc)
                try:
                    model_template = ("harness_llm_generate"
                                      if client.is_available()[0] else "no_model_template")
                    m_id = collect_model_identity(
                        tag=str(llm_model or ""),
                        provider=str(llm_provider or ""),
                        params={"temperature": 0.2, "generation_budget": 1024},
                        template=model_template,
                        invocation="automation.discovery.AutomationDiscoveryEngine.run",
                    )
                    model_digest = str(m_id.get("digest") or "unknown")
                    model_params = dict(m_id.get("params") or {})
                    model_template = str(m_id.get("template") or model_template)
                    model_invocation = str(m_id.get("invocation") or "")
                except Exception as exc:  # identity must never kill the run
                    logger.info("model identity unavailable: %s", exc)
                run_record = build_research_run_record(
                    run_id=run_id,
                    target_hash=str(spec.source_snapshot_id or ""),
                    harness_hash=harness_versions[active_version]["harness_sha256"],
                    build_config=f"harness-v{active_version}",
                    sanitizer="address,undefined,fuzzer",
                    seed_corpus_hash=seed_hash,
                    target_name=spec.name,
                    target_version=str(getattr(spec, "version", "") or ""),
                    target_url=str(request.target_path),
                    toolchain=toolchain,
                    image=image_name,
                    image_digest=image_digest,
                    llm_model=str(llm_model),
                    llm_provider=str(llm_provider),
                    analysis_mode=str(metadata.get("analysis_mode") or "research"),
                    profile="research",
                    execute_enabled=execute,
                    model_generation_enabled=bool(metadata.get("generate_harness") is True),
                    network_enabled=False,
                    authorization_source=str(
                        metadata.get("authorization_source")
                        or ("explicit_local_dynamic_authorization" if execute else "static_prepare_only")),
                    repo_root=_REPO_ROOT,
                    code_manifest_path=code_manifest_path,
                    code_manifest_tree_hash=code_manifest_tree_hash,
                    target_archive_path=target_archive_path,
                    target_commit_known=target_commit_known,
                    model_digest=model_digest,
                    model_params=model_params,
                    model_template=model_template,
                    model_invocation=model_invocation,
                )
                identity_path = write_run_identity_json(run_dir / "run_identity.json", run_record)
                record("run_identity", {"status": "written", "active_harness_version": active_version,
                                       "code_commit": run_record.code_commit,
                                       "code_dirty": run_record.code_dirty,
                                       "harness_versions": sorted(harness_versions)},
                       identity_path)
            except Exception as exc:  # identity must never kill the run
                logger.warning("run identity record failed: %s", exc)

            # --- Closed loop (5): crash clustering by LCS fingerprint ---
            # Group crashes by crash_state_fingerprint so identical root causes
            # are reported once. Falls back to root_cause_key grouping if the
            # stack cannot be parsed. The existing ClusterFuzz root_cause_key is
            # PRESERVED on every record; this is an additional dedup layer.
            # R2/P0-B: every crash is bound to the version/dir that produced it.
            # ep1 crashes are always included (a later accepted improvement MERGES
            # them with ep2 instead of replacing the episode); rejected/errored/
            # cancelled improvements leave ep1 as the only source.
            crash_dir_map: dict[str, tuple[Path, Path]] = {}
            for c in ep1.crashes:
                crash_dir_map[c.input_name] = (
                    workspace / f"rounds-v{ep1_version}", workspace / f"crashes-v{ep1_version}")
            if imp_accepted and ep2 is not None:
                for c in ep2.crashes:
                    crash_dir_map[c.input_name] = (workspace / "rounds", workspace / "crashes")
            all_crashes = list(crash_dir_map.keys())
            crashes_by_name = {c.input_name: c for c in ep1.crashes}
            if imp_accepted and ep2 is not None:
                crashes_by_name.update({c.input_name: c for c in ep2.crashes})

            fp_by_name: dict[str, str] = {}
            for crash in crashes_by_name.values():
                rdir, _cdir = crash_dir_map[crash.input_name]
                lp = rdir / f"round_{crash.round_index}.log"
                log_text = lp.read_text(encoding="utf-8", errors="replace") if lp.is_file() else ""
                try:
                    frames = _extract_stack_frames(log_text)
                    state = crash_cluster.crash_state_fingerprint(
                        frames, crash_type=crash.fault_kind or "unknown")
                    fp_by_name[crash.input_name] = state.fingerprint
                except Exception:
                    fp_by_name[crash.input_name] = crash.root_cause_key
            groups: dict[str, list] = {}
            for name in all_crashes:
                crash = crashes_by_name[name]
                fp = fp_by_name.get(name, crash.root_cause_key)
                groups.setdefault(fp, []).append(crash)
            representatives: list = []
            related_map: dict[str, list] = {}
            for fp, c_list in groups.items():
                c_sorted = sorted(c_list, key=lambda c: c.round_index)
                representatives.append(c_sorted[0])
                related_map[c_sorted[0].input_name] = [
                    {"input_name": c.input_name, "root_cause_key": c.root_cause_key}
                    for c in c_sorted[1:]
                ]
            stages["crash_clustering"] = {
                "total": len(all_crashes), "clusters": len(groups),
                "representatives": [c.input_name for c in representatives],
            }

            # W2: ReplayJob binds the IMMUTABLE active harness-v{N} snapshot, not
            # the re-materialized container-facing harness/ view, so the source
            # identity the independent re-build checks never drifts.
            active_harness_dir = Path(harness_versions[active_version]["dir"])
            sources = _source_files(workspace / "src") + [str((active_harness_dir / f"{spec.name}_fuzzer.c").resolve()),
                                                          str((active_harness_dir / "build.sh").resolve())]
            # R1/P0-A: bind the immutable harness-v{N} snapshot identity.  The
            # independent replay selects the harness/build by version id +
            # per-file hash + a confined path, never by guessing the
            # re-materialized promoted workspace/harness/ view.
            harness_snapshot_files = [
                str(p.resolve()) for p in sorted(active_harness_dir.iterdir()) if p.is_file()
            ]
            fixed_root = Path(metadata["fixed_source_path"]).resolve() if metadata.get("fixed_source_path") else None
            fixed_sources = _source_files(fixed_root / "src" if (fixed_root / "src").is_dir() else fixed_root) if fixed_root else []
            hand_off: list[dict] = []
            for index, crash in enumerate(representatives):
                rdir, cdir = crash_dir_map[crash.input_name]
                input_path = cdir / crash.input_name
                log_path = rdir / f"round_{crash.round_index}.log"
                if not input_path.is_file() or not log_path.is_file():
                    record(f"incomplete-{index}", {"status": "insufficient_evidence", "input": crash.input_name})
                    continue
                log = log_path.read_text(encoding="utf-8", errors="replace")
                # --- W1 crash attribution: a crash the harness itself induced
                # (uninitialized handle / died on the bootstrap seed) stops here
                # as harness_invalid and is NEVER promoted to a target candidate.
                # This discovery side still only produces CANDIDATEs; the
                # independent VerificationAgent owns confirmation.
                attribution = attribute_crash(
                    crash_log=log, validity=harness_validity, smoke=smoke_state)
                # R3 / P0-C: harness-OWNED fatal build diagnostics (the harness's
                # own incompatible-pointer-types / implicit-function-declaration /
                # pointer-integer mismatch) block promotion outright -- they are a
                # harness defect, never a target fault, regardless of smoke.
                if bad_harness_diags:
                    attribution = "harness_invalid"
                if attribution == "harness_invalid":
                    record(f"harness-rejected-{index}", {
                        "status": "harness_invalid", "input": crash.input_name,
                        "root_cause_key": crash.root_cause_key,
                        "reasons": list(harness_validity.reasons),
                        "blocking_diagnostics": bad_harness_diags,
                    })
                    stages["harness_rejected_crashes"] = stages.get("harness_rejected_crashes", 0) + 1
                    logger.info(
                        "crash %s attributed to harness_invalid: not promoted to candidate",
                        crash.input_name)
                    continue
                candidate_metadata: dict = {"authorized": True, "run_id": run_id,
                                            "root_cause_key": crash.root_cause_key,
                                            "input_sha256": crash.input_sha256,
                                            "w1_attribution": attribution}
                signature = detect_signature(log)
                input_ev = record(f"input-{index}", {"status": "observed"}, input_path, EvidenceType.FUZZ_INPUT)
                crash_ev = record(f"crash-{index}", {"status": "observed", "root_cause_key": crash.root_cause_key},
                                  log_path, EvidenceType.CRASH_LOG)
                vid = f"cand-{run_id}-{index}"
                # Sibling crashes in the same cluster.
                if related_map.get(crash.input_name):
                    candidate_metadata["related_crashes"] = related_map[crash.input_name]
                # --- Closed loop (3): LLM root-cause hypothesis in metadata ---
                try:
                    top_frames = _extract_stack_frames(log)
                    llm_gen = (lambda p: client.generate(p, "")) if client.is_available()[0] else None
                    rca = analyze_crash_root_cause(llm_generate=llm_gen, crash_log=log,
                                                  top_frames=top_frames)
                    candidate_metadata["llm_root_cause"] = {
                        "cwe_id": rca.cwe_id, "location": rca.location,
                        "mechanism": rca.mechanism, "confidence": rca.confidence,
                        "source": rca.source,
                    }
                except Exception as exc:
                    logger.warning("llm root-cause failed for %s: %s", crash.input_name, exc)
                # --- Closed loop (6): minimized PoC (enhancement, not a gate) ---
                try:
                    ok_min, note_min = minimize_crash(
                        runner=runner, binary_name=binary_name,
                        crash_input_name=crash.input_name)
                    candidate_metadata["minimized_poc"] = {
                        "available": ok_min,
                        "path": "/workspace/pocs/minimized.bin" if ok_min else None,
                        "note": note_min,
                    }
                except Exception as exc:
                    candidate_metadata["minimized_poc"] = {"available": False, "note": f"error: {exc}"}
                # --- Closed loop (7): upstream CVE / issue audit via real OSV ---
                # W9 four-state: structural match uses version + crash location
                # (file/function) so a product with *any* advisory is NOT
                # automatically known, and an empty result is NOT a 0day.
                try:
                    fn0, file0, line0 = parse_top_frame(log)
                    _loc0 = f"{file0}:{line0}" if file0 and line0 else (fn0 or "")
                    audit = audit_crash(
                        product=spec.name, cwe_id=signature[1] if signature else None,
                        crash_signature=crash.root_cause_key, http_post=_osv_http_post,
                        version=getattr(spec, "version", None),
                        crash_location=_loc0 or None)
                    candidate_metadata["upstream_audit"] = {
                        "known": audit.known, "novel": audit.novel,
                        "cves": list(audit.cves), "source": audit.source,
                        "note": audit.note,
                        "match_state": audit.match_state,
                        "match_basis": audit.match_basis,
                        "candidates": [dict(c) for c in audit.candidates],
                        "zero_day_claim": audit.is_zero_day_claim(),
                    }
                except Exception as exc:
                    candidate_metadata["upstream_audit"] = {"known": False, "novel": False,
                                                          "cves": [], "source": "error", "note": str(exc),
                                                          "match_state": "lookup_unavailable",
                                                          "match_basis": str(exc),
                                                          "candidates": [], "zero_day_claim": False}
                fn, file, line = parse_top_frame(log)
                location = f"{file}:{line}" if file and line else (fn or "")
                if signature and crash.root_cause_key != "unattributed":
                    if fixed_root is not None:
                        job = build_replay_job(discovery_run_id=run_id, task_id=request.task_id,
                                               vulnerability_id=vid, target_id=request.target_id,
                                               vuln_sources=sources, fixed_sources=fixed_sources,
                                               input_path=str(input_path), expected_signature=signature[0],
                                               expected_location=location, expected_access=parse_access_class(log) or "",
                                               discovery_log_path=str(log_path),
                                               build_flags="-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined,fuzzer",
                                               harness_version=active_version,
                                               harness_dir=str(active_harness_dir.resolve()),
                                               harness_files=harness_snapshot_files)
                        candidate_metadata["replay_context"] = job.to_replay_context_dict()
                        # R3 / P0-C: hand the FORMAL verifier the harness
                        # validity, real smoke result and discovery-side
                        # attribution.  Unknown stays UNCERTAIN -- nothing here
                        # defaults preconditions to True.
                        candidate_metadata["replay_context"]["harness_validity"] = (
                            stages.get("harness_validity", {}))
                        candidate_metadata["replay_context"]["w1_attribution"] = attribution
                        candidate_metadata["project_replay"] = {"workspace": str(workspace),
                            "binary_name": binary_name, "image": str(metadata.get("image") or "research-base:m1"),
                            "authorized": True, "fixed_workspace": str(fixed_root)}
                        candidate_metadata["verification_handoff"] = "project_replay_vuln_vs_fixed"
                        logger.info(
                            "crash candidate %s: armed vuln-vs-fixed replay (%d fixed files, "
                            "input=%s sha256=%s)", vid, len(fixed_sources),
                            crash.input_name, crash.input_sha256 or "unknown",
                        )
                        hand_off.append({
                            "vulnerability_id": vid, "cwe_id": signature[1],
                            "title": f"Observed fault in {spec.name}",
                            "evidence_ids": [input_ev.evidence_id, crash_ev.evidence_id],
                            "location": {"file_path": file, "function_name": fn, "line_start": line},
                            "metadata": candidate_metadata,
                        })
                    else:
                        # No fixed tree: stay deferred. Attach NO replay hand-off
                        # so the independent vuln-vs-fixed comparison cannot run;
                        # no verdict is fabricated or upgraded here.
                        candidate_metadata["verification_handoff"] = "deferred_no_fixed_source"
                        logger.info(
                            "crash candidate %s deferred: --fixed-source not supplied; "
                            "vuln-vs-fixed comparison skipped, no verdict fabricated", vid,
                        )
                descriptors.append({"vulnerability_id": vid, "cwe_id": signature[1] if signature else None,
                                    "title": f"Observed fault in {spec.name}",
                                    "evidence_ids": [input_ev.evidence_id, crash_ev.evidence_id],
                                    "location": {"file_path": file, "function_name": fn, "line_start": line},
                                    "metadata": candidate_metadata})
            # Auto-trigger the independent replay when a verifier is wired and a
            # fixed tree was supplied. Without fixed source (or without crashes)
            # nothing is called -- the result stays deferred.
            if self.verifier is not None and fixed_root is not None and hand_off:
                verdicts = self._verify_hand_off(request, hand_off, loop)
                for v in verdicts:
                    evidence.append(Evidence(
                        evidence_id=f"ev-{run_id}-verification-{v.vulnerability_id}",
                        task_id=request.task_id, evidence_type=EvidenceType.VERIFICATION_RESULT,
                        source="research.discovery",
                        description=f"Independent replay verdict: {v.status.value}",
                        artifact_path=None,
                        data={"vulnerability_id": v.vulnerability_id, "status": v.status.value,
                              "rationale": v.rationale, "confidence": v.confidence},
                        reliability=0.7, created_by="research.discovery"))
                stages["verification"] = {"status": "executed", "count": len(verdicts)}
                logger.info("discovery auto-triggered %d independent replay verdict(s)", len(verdicts))
            return finish()
        except Exception as exc:
            record("failure", {"status": "failed", "reason": str(exc)})
            return finish(reason=str(exc), failed=True)

    def _verify_hand_off(self, request: FuzzRequest, hand_off: list[dict], loop) -> list:
        """Hand identity-bound crash candidates to the verification layer.

        Called only when crashes were observed, a fixed source tree was supplied
        and a verifier was injected. The verification layer owns the verdict;
        discovery never promotes a candidate to CONFIRMED itself.
        """
        verdicts = []
        vctx = VerificationContext(task_id=request.task_id, evidence=())
        for item in hand_off:
            location = VulnerabilityLocation(**(item["location"] or {"file_path": None}))
            candidate = VulnerabilityCandidate(
                vulnerability_id=item["vulnerability_id"],
                task_id=request.task_id, target_id=request.target_id,
                title=item["title"], vulnerability_type="fuzz_crash",
                cwe_id=item.get("cwe_id"),
                description="Observed fuzz crash; independent vuln-vs-fixed replay.",
                location=location, source_agent="research.discovery",
                source_type="dynamic", producer=type(self).__name__, confidence=0.5,
                evidence_ids=item["evidence_ids"], metadata=item["metadata"],
            )
            future = asyncio.run_coroutine_threadsafe(
                self.verifier.verify(candidate, vctx), loop,
            )
            verdicts.append(future.result(timeout=1800))
        return verdicts
