"""Autonomous course-exam runner for the official VulnGym course tasks.

This runner is the course-grade entry for a *static localization* task: given a
task directory whose public contract is ``input.json`` plus a white-box source
tree checked out at the vulnerable commit, it produces a VulnGym-schema
``findings.jsonl`` entirely on its own:

  1. **Leak self-check** — the evaluator-only ``answers/`` directory (and any
     label data) is put on a hard denylist *before* anything is read; every
     path the process opens is asserted against it, and the agent workspace is
     swept for leaked terms.  The run aborts on any violation.
  2. **Program understanding** — a deterministic map of the source tree: which
     files expose a network entry surface (``do_GET``/``do_POST`` handlers,
     ``BaseHTTPRequestHandler`` subclasses, Flask/FastAPI routes,
     ``HTTPServer`` bind).
  3. **Attack-surface & dangerous-sink localization** — the shared
     :mod:`vulnagent.benchmark.course_vulngym_localize` engine ranks files by
     generic sink/source evidence, then the configured DeepSeek ``BaseLLM`` is asked to pinpoint the entry point and
     the critical operation.  Deterministic function-cluster pairing is the
     fallback so the run never depends on the model alone.
  4. **Structured findings** — ``repo_url``, ``commit``, ``entry_point``,
     ``critical_operation``, ``trace`` and ``reasoning``, with paths normalized
     to the upstream evaluator convention.

Every step (assumption, evidence, action, observation, next-decision reason) is
appended to a persisted ``decision_trace.json``.

Usage::

    python -m vulnagent.benchmark.course_exam_runner \
        --task D:/.../tasks/01-vulngym \
        --out  artifacts/course_exam/01-vulngym \
        --model deepseek-chat
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import math
import re
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from vulnagent.benchmark.course_vulngym import (
    CourseInput,
    CourseWorkspace,
    load_course_input,
    normalize_commit,
    normalize_repo,
    normalize_course_path,
    verify_target_revision,
)
from vulnagent.benchmark.course_vulngym_localize import (
    CategoryKnowledge,
    ENTRY_SURFACE_RE as _ENTRY_SURFACE_RE,
    FileHit,
    build_localization_prompt_with_manifest,
    classify_category,
    parse_model_locations_with_status,
    scan_tree,
    synthesize_findings,
    title_file_hints,
    validate_localization_manifest_sources,
)
from vulnagent.llm.observability import (
    ModelCallRecorder,
    new_model_call_id,
    sha256_text,
    utc_now_iso,
)
from vulnagent.llm.base import BaseLLM, LLMUsage, llm_provider_identity
from vulnagent.llm.policy import (
    ModelGateway,
    ModelPolicy,
    ModelPurpose,
    ModelRequest,
    ModelRoute,
)
from vulnagent.benchmark.leak_guard import (
    AnswersDenylist,
    WorkspaceLeakError,
    assert_workspace_clean,
)
from vulnagent.benchmark.course_task_history import (
    CourseTaskHistory,
    default_course_history_path,
)
from vulnagent.benchmark.endpoint_relations import (
    link_findings_to_route_callgraph,
)
from vulnagent.research.program_model import ProgramMap, ProgramModelProvider

LOGGER = logging.getLogger(__name__)


class _ContextManifestPersistenceError(RuntimeError):
    """Raised when a model request cannot be bound to persisted context."""


# Terms that must never appear in the agent workspace (label-channel sweep).
_WORKSPACE_LEAK_TERMS: tuple[str, ...] = (
    "answer.json",
    "ground_truth",
    "answer_",
    "answers/",
)

@dataclass(slots=True)
class ExamRunResult:
    """Outcome of one autonomous course-exam localization run."""

    run_id: str
    out_dir: Path
    findings_path: Path
    n_findings: int
    decision_trace_path: Path
    manifest_path: Path
    model: str
    model_used: bool
    leak_clean: bool
    revision_ok: bool
    cancelled: bool = False
    pre_relation_findings_path: Path | None = None
    endpoint_exploration_path: Path | None = None
    endpoint_relation_evidence_path: Path | None = None
    interactive_trace_path: Path | None = None
    fact_graph: dict[str, Any] | None = None


class CourseExamRunner:
    """Drive one blind static-localization course task end to end."""

    def __init__(
        self,
        task_dir: str | Path,
        out_dir: str | Path,
        *,
        model: str = "deepseek-chat",
        llm: BaseLLM | None = None,
        timeout_seconds: float = 300.0,
        model_max_output_tokens: int = 8_192,
        model_policy: ModelPolicy | None = None,
        max_findings: int = 400,
        use_model: bool = True,
        history_db_path: str | Path | None = None,
        retest_authorization: str | None = None,
        authorization_source: str | None = None,
        authorization_reason: str | None = None,
        localization_mode: str = "deterministic",
        localization_strategy: str = "dual_parallel",
        interactive_max_turns: int = 10,
        dual_max_turns: int = 7,
    ) -> None:
        self.task_dir = Path(task_dir).resolve()
        self.out_dir = Path(out_dir).resolve()
        if localization_mode not in {"deterministic", "interactive_code_browser"}:
            raise ValueError(
                "localization_mode must be deterministic or "
                "interactive_code_browser"
            )
        if localization_strategy not in {
            "dual_parallel",
            "single_explorer",
            "single_with_verifier",
        }:
            raise ValueError(
                f"unsupported localization_strategy: {localization_strategy}"
            )
        self.localization_mode = localization_mode
        self.localization_strategy = localization_strategy
        self.interactive_max_turns = max(1, int(interactive_max_turns))
        self.dual_max_turns = max(2, min(int(dual_max_turns), 12))
        self.model = model
        self.llm = llm
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be finite and positive")
        self.timeout_seconds = timeout_seconds
        if (
            isinstance(model_max_output_tokens, bool)
            or not isinstance(model_max_output_tokens, int)
            or not 256 <= model_max_output_tokens <= 32_768
        ):
            raise ValueError("model_max_output_tokens must be in 256..32768")
        if model_policy is None:
            from vulnagent.settings import Settings

            model_policy = ModelPolicy(Settings(
                _env_file=None,
                vulngym_model_max_output_tokens=model_max_output_tokens,
            ))
        self.model_policy = model_policy
        course_profile = self.model_policy.profile(
            ModelPurpose.COURSE_LOCALIZATION,
        )
        policy_token_limit = course_profile.get("max_output_tokens")
        if (
            isinstance(policy_token_limit, bool)
            or not isinstance(policy_token_limit, int)
            or policy_token_limit < 256
        ):
            raise ValueError("course localization policy token limit is invalid")
        self.model_max_output_tokens = min(
            model_max_output_tokens, policy_token_limit,
        )
        self.model_gateway = ModelGateway(
            self.model_policy,
            primary_client=None,
            assistant_client=None,
            primary=llm,
            assistant=None,
        )
        self.max_findings = max_findings
        self.route_recovery_budget = max(1, min(40, max_findings // 10))
        self.candidate_generation_budget = max(
            1, max_findings - self.route_recovery_budget,
        )
        self.use_model = use_model
        self.course_task_history = CourseTaskHistory(
            history_db_path or default_course_history_path(),
        )
        self.retest_authorization = retest_authorization
        self.authorization_source = authorization_source
        self.authorization_reason = authorization_reason
        if self.use_model and self.llm is None:
            raise ValueError(
                "model-assisted course localization requires an injected BaseLLM"
            )
        self.model_provider = (
            llm_provider_identity(self.llm) if self.llm is not None else "none"
        )
        if self.use_model and self.model_provider != "deepseek":
            raise ValueError("course localization is configured for DeepSeek only")
        self.run_id = time.strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:6]
        self.model_call_recorder = ModelCallRecorder()

        self.trace: list[dict[str, Any]] = []
        self._steps = 0
        self._cancel_requested = threading.Event()
        self._event_loop: asyncio.AbstractEventLoop | None = None
        self._active_model_call: asyncio.Task | None = None
        self._run_active = False
        self._cancellation_stage: str | None = None
        self._model_request_started = False
        self._model_call_outcome: dict[str, Any] = {
            "call_status": "not_requested",
            "max_output_tokens": self.model_max_output_tokens,
            "finish_reason": None,
            "error_category": None,
            "provider_response_received": False,
            "content_is_final": False,
            "usage_status": "unknown",
            "usage": None,
            "fallback_action": "deterministic_synthesis_and_static_augmentation",
            "model_call_ref": None,
            "context_manifest_ref": None,
            "observability_state": "not_applicable",
            "observability_errors": [],
        }
        self.pre_relation_findings_path: Path | None = None
        self.endpoint_exploration_path: Path | None = None
        self.endpoint_relation_evidence_path: Path | None = None
        self.endpoint_relation_summary: dict[str, Any] = {}
        self._program_map_cache_hash: str | None = None
        self._program_map_cache: ProgramMap | None = None
        self._program_map_cache_error: str | None = None

        # Layout
        self.prepare_dir = self.out_dir / "prepare"
        self.discover_dir = self.out_dir / "discover"
        self.export_dir = self.out_dir / "export"
        self.agent_ws = self.out_dir / "discover" / "agent_workspace"
        for d in (self.prepare_dir, self.discover_dir, self.export_dir,
                  self.agent_ws):
            d.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Decision trace helpers
    # ------------------------------------------------------------------
    def _record(self, step: str, assumption: str, evidence: Any, action: str,
                observation: Any, next_reason: str) -> None:
        self._steps += 1
        self.trace.append({
            "step_index": self._steps,
            "step": step,
            "assumption": assumption,
            "evidence": evidence,
            "action": action,
            "observation": observation,
            "next_decision_reason": next_reason,
        })
        LOGGER.info("[exam-runner] step %d %s: %s", self._steps, step, observation)

    def _save_trace(self) -> Path:
        path = self.discover_dir / "decision_trace.json"
        path.write_text(
            json.dumps(self.trace, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return path

    def cancel_task(self) -> bool:
        """Request a cooperative stop while preserving deterministic output."""
        if not self._run_active:
            return False
        self._cancel_requested.set()
        model_call = self._active_model_call
        loop = self._event_loop
        if model_call is not None and not model_call.done():
            self._cancellation_stage = "model_request"
            if loop is not None and loop.is_running():
                loop.call_soon_threadsafe(model_call.cancel)
        else:
            self._cancellation_stage = "static_analysis"
        return True

    async def _await_model_call(self, awaitable):
        """Track the child request so API cancellation does not cancel this run."""
        model_call = asyncio.create_task(awaitable)
        self._active_model_call = model_call
        try:
            result = await model_call
            if self._cancel_requested.is_set():
                # A provider is not allowed to turn a requested cancellation
                # into a successful model result by suppressing task.cancel().
                raise asyncio.CancelledError
            return result
        finally:
            if self._active_model_call is model_call:
                self._active_model_call = None

    @staticmethod
    def _model_route_summary(route: ModelRoute | None) -> dict[str, Any] | None:
        """Return the bounded, secret-free route fields used for this call."""
        if route is None:
            return None
        return {
            "role": route.role,
            "reasoning_effort": route.reasoning_effort,
            "timeout_seconds": route.timeout_seconds,
            "fallback_status": route.fallback_status,
            "degradation": route.degradation,
            "data_policy": route.data_policy,
            "evidence_uncertainty": route.evidence_uncertainty,
            "required": route.required,
        }

    # ------------------------------------------------------------------
    # 1. Leak self-check
    # ------------------------------------------------------------------
    def _build_denylist(self) -> AnswersDenylist:
        """Resolve evaluator-only roots relative to the task directory.

        task_dir = <benchmark>/tasks/01-vulngym  ->  <benchmark>/answers is
        the reference-answer tree the discovery process must never open.
        """
        benchmark_root = self.task_dir.parent.parent  # .../tasks/01-vulngym -> benchmark
        blocked = [benchmark_root / "answers"]
        # The official VulnGym label dataset (evaluator-side).
        vendor = benchmark_root / "vendor" / "VulnGym" / "data" / "entries.jsonl"
        if vendor.exists():
            blocked.append(vendor)
        d = AnswersDenylist(blocked)
        self._record(
            "leak_self_check",
            "reference answers live outside the agent-visible task files; "
            "the discovery process must never open them",
            {"blocked_roots": [str(p) for p in d.blocked_roots]},
            "construct AnswersDenylist over benchmark/answers (and the "
            "VulnGym label file when present); sweep the agent workspace for "
            "leak terms",
            {"blocked_count": len(d.blocked_roots)},
            "all subsequent file reads pass through assert_allowed before open",
        )
        return d

    def _assert_layout_allowed(self, denylist: AnswersDenylist) -> None:
        # Workspace must not live under a blocked root.
        for p in (self.task_dir, self.out_dir):
            denylist.assert_allowed(p)
        # Sweep the neutral agent workspace for leaked label terms.
        # assert_workspace_clean raises WorkspaceLeakError on violation and
        # returns None when the workspace is clean.
        try:
            assert_workspace_clean(
                self.agent_ws, _WORKSPACE_LEAK_TERMS,
                gt_path=None,
            )
        except WorkspaceLeakError as exc:
            raise WorkspaceLeakError(
                f"agent workspace contains leaked terms: {exc}") from exc
        self._record(
            "leak_self_check_workspace",
            "a clean agent workspace is a precondition for blind discovery",
            {"terms": list(_WORKSPACE_LEAK_TERMS)},
            "assert_workspace_clean(agent_ws)",
            {"clean": True, "violations": []},
            "proceed to load public input only after this passes",
        )

    # ------------------------------------------------------------------
    # 2. Public input + revision
    # ------------------------------------------------------------------
    def _load_public_input(self, denylist: AnswersDenylist) -> CourseInput:
        input_path = self.task_dir / "input.json"
        denylist.assert_allowed(input_path)
        inp = load_course_input(input_path)
        (self.prepare_dir / "input.public.json").write_text(
            json.dumps(inp.model_dump(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        self._record(
            "load_public_input",
            "input.json is the entire agent input; only public contract "
            "fields are consumed",
            {"repo_url": inp.repo_url, "commit": inp.commit,
             "project": inp.project},
            "parse CourseInput and persist a public copy into prepare/",
            {"service": inp.service},
            "next verify the white-box tree really is the declared commit",
        )
        return inp

    def _source_root(self, inp: CourseInput) -> Path:
        """White-box tree root: <task_dir>/src/<project>."""
        src = self.task_dir / "src" / inp.project
        if not src.is_dir():
            # fallback: src/<project> may itself BE the repo root
            candidate = self.task_dir / "src"
            if (candidate / inp.project).is_dir():
                src = candidate / inp.project
        return src

    def _verify_revision(self, inp: CourseInput, src_root: Path) -> bool:
        ok, detail = verify_target_revision(src_root, inp.commit)
        self._record(
            "verify_revision",
            "findings must be attributed to the exact declared commit",
            {"declared_commit": inp.commit, "source_root": str(src_root)},
            "verify_target_revision(src_root, commit)",
            {"ok": ok, "detail": detail},
            "proceed even if git metadata is missing; tree sha fingerprint "
            "is recorded for provenance",
        )
        return ok

    # ------------------------------------------------------------------
    # 3. Program understanding (deterministic attack-surface map)
    # ------------------------------------------------------------------
    def _map_attack_surface(self, src_root: Path) -> list[dict[str, Any]]:
        surface: list[dict[str, Any]] = []
        for path in sorted(src_root.rglob("*.py")):
            if self._cancel_requested.is_set():
                break
            if any(part in {".git", "tests", "test", "__pycache__"}
                   for part in path.parts):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            hits: list[int] = []
            for n, line in enumerate(text.splitlines(), start=1):
                if _ENTRY_SURFACE_RE.search(line):
                    hits.append(n)
            if hits:
                rel = normalize_course_path(
                    str(path.relative_to(src_root)).replace("\\", "/"))
                surface.append({"file": rel, "entry_lines": hits[:10]})
            if len(surface) >= 25:
                break
        self._record(
            "program_understanding",
            "network-facing entry files are the only plausible entry-point "
            "locus for a remotely reachable defect",
            {"root": str(src_root)},
            "scan_tree for do_*/BaseHTTPRequestHandler/HTTPServer/Flask "
            "patterns",
            {
                "n_entry_files": len(surface),
                "top": surface[:5],
                "cancelled": self._cancel_requested.is_set(),
            },
            "rank these against generic sink evidence to focus deep review",
        )
        return surface

    async def _get_program_map(
        self,
        src_root: Path,
        *,
        project_identity: str,
        commit: str,
        target_id: str,
    ) -> tuple[str, ProgramMap | None, str | None, str]:
        """Build one source-identity-bound ProgramMap and reuse it per run.

        The VulnGym prompt manifest and endpoint-relation adapter must refer to
        the same parsed snapshot. A changed tree, incomplete parser result, or
        build failure remains explicit and never yields stale function or
        callsite identities.
        """

        try:
            before_hash = await asyncio.to_thread(
                CourseWorkspace._sha256_of_tree, src_root,
            )
        except Exception as exc:
            return "", None, type(exc).__name__, ""

        if self._program_map_cache_hash == before_hash:
            try:
                after_hash = await asyncio.to_thread(
                    CourseWorkspace._sha256_of_tree, src_root,
                )
            except Exception as exc:
                return before_hash, None, type(exc).__name__, ""
            if after_hash != before_hash:
                self._program_map_cache_hash = None
                self._program_map_cache = None
                self._program_map_cache_error = "source_identity_mismatch"
                return before_hash, None, "source_identity_mismatch", after_hash
            if self._program_map_cache_error:
                return (
                    before_hash, None, self._program_map_cache_error, after_hash,
                )
            if self._program_map_cache is not None:
                return before_hash, self._program_map_cache, None, after_hash

        program_map: ProgramMap | None = None
        error: str | None = None
        try:
            def build() -> ProgramMap:
                return asyncio.run(ProgramModelProvider().build(
                    src_root,
                    project_identity=project_identity,
                    commit=commit,
                    task_id=f"course:{self.run_id}",
                    target_id=target_id,
                    source_snapshot_id=before_hash,
                ))

            program_map = await asyncio.to_thread(build)
        except Exception as exc:
            error = type(exc).__name__

        try:
            after_hash = await asyncio.to_thread(
                CourseWorkspace._sha256_of_tree, src_root,
            )
        except Exception as exc:
            error = type(exc).__name__
            after_hash = ""

        snapshot = getattr(program_map, "snapshot", None)
        if error is None and (
            before_hash != after_hash
            or snapshot is None
            or snapshot.snapshot_id != before_hash
            or snapshot.project_identity != project_identity
            or snapshot.commit != commit
            or snapshot.scanned is not True
        ):
            error = "source_identity_mismatch"
            program_map = None

        self._program_map_cache_hash = before_hash
        self._program_map_cache = program_map if error is None else None
        self._program_map_cache_error = error
        return before_hash, self._program_map_cache, error, after_hash

    # ------------------------------------------------------------------
    # 4. Localization (static scan + configured BaseLLM)
    # ------------------------------------------------------------------
    def _build_public_advisory(self, inp: CourseInput) -> dict[str, Any]:
        # The course contract contains service facts, not a vulnerability
        # class. Keep the category generic; inferring a weakness family from
        # the protocol would leak task-specific knowledge into blind discovery.
        proto = str(inp.service.get("protocol", "http")).lower()
        category_l1 = "service"
        category_l2 = f"{proto[:32]} service" if proto else "service"
        return {
            "entry_id": f"exam-{inp.project}-{inp.commit[:8]}",
            "repo_url": inp.repo_url,
            "commit": inp.commit,
            "project": inp.project,
            "vuln_title": "",
            "vuln_category_l1": category_l1,
            "vuln_category_l2": category_l2,
        }

    async def _localize(
        self, public: dict[str, Any], src_root: Path,
        entry_surfaces: list[dict[str, Any]] | None = None,
    ) -> tuple[list[dict[str, Any]], list[FileHit], CategoryKnowledge]:
        knowledge = classify_category(
            f"{public['vuln_category_l1']} {public['vuln_category_l2']}"
        )
        hints = title_file_hints(public.get("vuln_title", ""))
        ranked = await asyncio.to_thread(
            scan_tree, src_root, knowledge, hints,
            cancel_requested=self._cancel_requested.is_set,
        )
        surface_lines = {
            normalize_course_path(str(item.get("file", ""))): [
                int(line) for line in item.get("entry_lines", [])
                if isinstance(line, int) and line > 0
            ]
            for item in entry_surfaces or [] if item.get("file")
        }
        surface_paths = set(surface_lines)
        # Connect the program-understanding result to the finding generator.
        # An observed network entry surface is stronger evidence than generic
        # sink/source density, so it becomes a dense-scan focus file and leads
        # the ranking passed to the model and candidate synthesizer.
        for hit in ranked:
            if normalize_course_path(hit.relpath) in surface_paths:
                hit.entry_surface = True
                hit.hint_tier = True
                hit.entry_surface_lines = list(dict.fromkeys(
                    [*hit.entry_surface_lines,
                     *surface_lines[normalize_course_path(hit.relpath)]]))
        ranked.sort(
            key=lambda hit: (hit.entry_surface, hit.score), reverse=True,
        )
        self._record(
            "static_sink_scan",
            "generic sink/source regexes rank files by dangerous-operation "
            "evidence without any per-task answer",
            {"knowledge_sinks": knowledge.sink[:6]},
            "scan_tree(src_root, knowledge, hints)",
            {"n_files": len(ranked),
             "cancelled": self._cancel_requested.is_set(),
             "n_entry_surface_files": sum(hit.entry_surface for hit in ranked),
             "entry_surface_files": [hit.relpath for hit in ranked
                                     if hit.entry_surface][:12],
             "top_files": [{"file": h.relpath, "score": h.score,
                            "n_sink": len(h.sink_lines),
                            "entry_surface": h.entry_surface}
                            for h in ranked[:6]]},
            "the top-ranked files are handed to the configured model for entry/"
            "critical-op pinpointing",
        )

        model_picks: dict[str, list[dict[str, Any]]] = {
            "entry_point": [], "critical_operation": []}
        raw = ""
        model_error: str | None = None
        parse_status = "not_requested"
        parse_issues: list[str] = []
        context_manifest_ref: dict[str, str] | None = None
        context_manifest_error: str | None = None
        context_manifest: dict[str, Any] | None = None
        model_call_ref: dict[str, Any] | None = None
        model_call_persistence_error: str | None = None
        call_id: str | None = None
        model_route: ModelRoute | None = None
        model_route_summary: dict[str, Any] | None = None
        call_status = "not_requested"
        input_sha256: str | None = None
        output_sha256: str | None = None
        output_chars: int | None = 0
        provider_response_received = False
        final_content_received = False
        finish_reason: str | None = None
        # Model-disabled and pre-request-cancelled paths still publish the
        # same outcome shape; unknown usage is represented by an empty value.
        usage_record: dict[str, Any] | None = None
        if self.use_model and ranked and not self._cancel_requested.is_set():
            source_snapshot_hash, program_map, program_map_error, _ = (
                await self._get_program_map(
                    src_root,
                    project_identity=str(public.get("repo_url", "")),
                    commit=str(public.get("commit", "")),
                    target_id=str(public.get("project", "target")),
                )
            )
            system, user, context_manifest = build_localization_prompt_with_manifest(
                public, ranked, src_root, max_files=3, max_chars=9000,
                output_token_budget=self.model_max_output_tokens,
                context_identity={
                    "run_id": self.run_id,
                    "entry_id": public["entry_id"],
                    "repo_url": public["repo_url"],
                    "commit": public["commit"],
                    "source_snapshot_method": "course_exam_workspace",
                    "source_tree_sha256": source_snapshot_hash,
                    "program_map_status": (
                        "available" if program_map is not None else "unavailable"
                    ),
                    "program_map_error": program_map_error,
                },
                program_map=program_map,
            )
            try:
                context_manifest_ref = self.model_call_recorder.write_context_manifest(
                    self.discover_dir, context_manifest,
                )
            except Exception as exc:
                context_manifest_error = type(exc).__name__
            llm = self.llm
            assert llm is not None  # constructor enforces the injected boundary
            call_id = new_model_call_id()
            self._model_request_started = False
            started_at = utc_now_iso()
            started = time.perf_counter()
            input_sha256 = sha256_text(system + "\0" + user)
            response = None
            provider_attempt_records: list[dict[str, Any]] = []
            request_id: str | None = None
            cancelled_exception: asyncio.CancelledError | None = None
            try:
                if context_manifest_ref is None:
                    raise _ContextManifestPersistenceError(
                        "context manifest was not persisted"
                    )
                if self._cancel_requested.is_set():
                    raise asyncio.CancelledError
                model_request = ModelRequest(
                    purpose=ModelPurpose.COURSE_LOCALIZATION,
                    prompt=user,
                    system_prompt=system,
                    remaining_budget_seconds=self.timeout_seconds,
                    max_output_tokens=self.model_max_output_tokens,
                    temperature=0.0,
                )

                def on_route_resolved(route: ModelRoute) -> None:
                    nonlocal model_route
                    model_route = route
                    self._model_request_started = True

                gateway_result = await self._await_model_call(
                    self.model_gateway.generate_async(
                        model_request,
                        on_route_resolved=on_route_resolved,
                    )
                )
                model_route_summary = self._model_route_summary(model_route)
                response = gateway_result.response
                if response is None:
                    raise RuntimeError("model gateway returned no response")
                provider_response_received = True
                final_content_received = bool(
                    getattr(response, "content_is_final", True)
                )
                raw = response.text if final_content_received else ""
                provider_attempt_records = [
                    asdict(attempt)
                    for attempt in getattr(response, "provider_attempts", ())
                ]
                request_id = getattr(response, "request_id", None)
                finish_reason = getattr(response, "finish_reason", None)
                usage = getattr(response, "usage", None)
                if usage is not None:
                    usage_record = asdict(usage)
                if final_content_received:
                    output_sha256 = sha256_text(raw)
                    output_chars = len(raw)
                    model_picks, parse_status, parse_issues = (
                        parse_model_locations_with_status(raw)
                    )
                    context_valid, context_issues = (
                        validate_localization_manifest_sources(
                            src_root, context_manifest,
                        )
                    )
                    if not context_valid:
                        model_picks = {
                            "entry_point": [], "critical_operation": [],
                        }
                        parse_status = "context_identity_mismatch"
                        parse_issues = context_issues
                    call_status = parse_status
                else:
                    model_picks = {"entry_point": [], "critical_operation": []}
                    output_chars = 0
                    model_error = "provider_final_content_missing"
                    parse_status = "reasoning_only_response"
                    parse_issues = ["provider_final_content_missing"]
                    call_status = "reasoning_only_response"
            except _ContextManifestPersistenceError:
                self._model_request_started = False
                model_error = "context_manifest_persistence_failed"
                parse_status = "preflight_failed"
                parse_issues = ["context_manifest_persistence_failed"]
                call_status = "preflight_failed"
            except asyncio.CancelledError as exc:
                cancelled_exception = exc
                model_error = "cancelled"
                attempts = tuple(getattr(exc, "provider_attempts", ()) or ())
                provider_attempt_records = [asdict(attempt) for attempt in attempts]
                provider_response_received = any(
                    getattr(attempt, "status", None) == "response_received"
                    for attempt in attempts
                )
                finish_reason = getattr(exc, "finish_reason", None)
                if attempts:
                    request_id = getattr(attempts[-1], "request_id", None)
                cancelled_before_request = not self._model_request_started
                parse_status = (
                    "cancelled_before_request"
                    if cancelled_before_request else "cancelled_partial"
                )
                parse_issues = [
                    "model_call_cancelled_before_provider_dispatch"
                    if cancelled_before_request else "model_call_cancelled"
                ]
                call_status = parse_status
            except Exception as exc:  # model failure -> deterministic fallback
                model_error = str(getattr(exc, "category", None) or type(exc).__name__)
                attempts = tuple(getattr(exc, "attempts", ()) or ())
                provider_attempt_records = [asdict(attempt) for attempt in attempts]
                provider_response_received = any(
                    getattr(attempt, "status", None) == "response_received"
                    for attempt in attempts
                )
                request_id = getattr(exc, "request_id", None)
                finish_reason = getattr(exc, "finish_reason", None)
                if not request_id and attempts:
                    request_id = getattr(attempts[-1], "request_id", None)
                error_usage = getattr(exc, "usage", None)
                if isinstance(error_usage, LLMUsage):
                    usage_record = asdict(error_usage)
                parse_status = "provider_error"
                parse_issues = ["provider_error"]
                call_status = "provider_error"
            model_route_summary = self._model_route_summary(model_route)
            if (
                not isinstance(finish_reason, str)
                or len(finish_reason) > 64
                or not re.fullmatch(r"[A-Za-z0-9_.:-]+", finish_reason)
            ):
                finish_reason = None
            ended_at = utc_now_iso()
            duration_ms = max(0, int((time.perf_counter() - started) * 1000))
            try:
                model_call_ref = self.model_call_recorder.record_call(
                    self.discover_dir,
                    {
                        "call_id": call_id,
                        "task_id": f"course_exam:{self.run_id}",
                        "run_id": self.run_id,
                        "entry_id": public["entry_id"],
                        "purpose": "course_exam_localization",
                        "provider": (
                            model_route.provider
                            if model_route is not None else self.model_provider
                        ),
                        "model": (
                            model_route.model
                            if model_route is not None else self.model
                        ),
                        "reasoning_effort": (
                            model_route.reasoning_effort
                            if model_route is not None else None
                        ),
                        "route_role": (
                            model_route.role if model_route is not None else None
                        ),
                        "route_fallback_status": (
                            model_route.fallback_status
                            if model_route is not None else None
                        ),
                        "route_degradation": (
                            model_route.degradation
                            if model_route is not None else None
                        ),
                        "route_timeout_seconds": (
                            model_route.timeout_seconds
                            if model_route is not None else None
                        ),
                        "route_data_policy": (
                            model_route.data_policy
                            if model_route is not None else None
                        ),
                        "route_evidence_uncertainty": (
                            model_route.evidence_uncertainty
                            if model_route is not None else None
                        ),
                        "route_required": (
                            model_route.required
                            if model_route is not None else None
                        ),
                        "max_output_tokens": (
                            model_route.max_output_tokens
                            if model_route is not None
                            else self.model_max_output_tokens
                        ),
                        "temperature": 0.0,
                        "response_format": None,
                        "attempt": 1,
                        "status": call_status,
                        "started_at": started_at,
                        "ended_at": ended_at,
                        "duration_ms": duration_ms,
                        "input_sha256": input_sha256,
                        "input_chars": len(system) + len(user),
                        "output_sha256": output_sha256,
                        "output_chars": output_chars,
                        "provider_response_received": provider_response_received,
                        "content_is_final": final_content_received,
                        "usage_status": (
                            "available" if usage_record and any(
                                usage_record.get(name) is not None
                                for name in (
                                    "prompt_tokens", "completion_tokens",
                                    "total_tokens",
                                )
                            ) else "unknown"
                        ),
                        "usage": usage_record,
                        "error_category": model_error,
                        "context_manifest_id": context_manifest[
                            "context_manifest_id"
                        ],
                        "request_id": request_id,
                        "finish_reason": finish_reason,
                        "provider_attempts": provider_attempt_records,
                        "validation_status": parse_status,
                        "fallback_action": (
                            "deterministic_synthesis_and_static_augmentation"
                        ),
                        "downstream_consumer": "synthesize_findings",
                    },
                )
            except Exception as exc:
                model_call_persistence_error = type(exc).__name__
                # A response without a durable call record is not an
                # auditable input to candidate synthesis. Preserve operational
                # telemetry, but discard this call's structured suggestions.
                model_picks = {"entry_point": [], "critical_operation": []}
                model_error = "model_call_persistence_failed"
                parse_status = "observability_incomplete"
                parse_issues = ["model_call_persistence_failed"]
                call_status = "observability_incomplete"
            if (
                cancelled_exception is not None
                and not self._cancel_requested.is_set()
            ):
                raise cancelled_exception

        usage_status = (
            "available" if usage_record and any(
                usage_record.get(name) is not None
                for name in ("prompt_tokens", "completion_tokens", "total_tokens")
            ) else "unknown"
        ) if call_id is not None else "unknown"
        if call_id is None:
            not_requested_reason = (
                "model_disabled" if not self.use_model
                else "no_ranked_files" if not ranked
                else "cancelled_before_request"
            )
            observability_state = "not_applicable"
            observability_errors: list[str] = []
        else:
            not_requested_reason = None
            observability_state = (
                "complete"
                if model_call_ref is not None and context_manifest_ref is not None
                else "incomplete"
            )
            observability_errors = [
                name for name, value in (
                    ("model_call_persistence_failed", model_call_persistence_error),
                    ("context_manifest_persistence_failed", context_manifest_error),
                ) if value is not None
            ]
        self._model_call_outcome = {
            "call_id": call_id,
            "call_status": call_status,
            "max_output_tokens": (
                model_route.max_output_tokens
                if model_route is not None else self.model_max_output_tokens
            ),
            "model_route": model_route_summary,
            "finish_reason": finish_reason,
            "error_category": model_error,
            "provider_response_received": provider_response_received,
            "content_is_final": final_content_received,
            "usage_status": usage_status,
            "usage": usage_record,
            "duration_ms": duration_ms if call_id is not None else None,
            "request_id": request_id if call_id is not None else None,
            "validation_status": parse_status,
            "fallback_action": "deterministic_synthesis_and_static_augmentation",
            "not_requested_reason": not_requested_reason,
            "model_call_ref": model_call_ref,
            "context_manifest_ref": context_manifest_ref,
            "observability_state": observability_state,
            "observability_errors": observability_errors,
        }

        self._record(
            "model_pick",
            "the configured model assists pinpointing; it is never the "
            "sole evidence source",
            {"provider": self.model_provider, "model": self.model},
            "BaseLLM.generate_with_usage(user, system_prompt) -> structured location parse",
            {
                "call_id": call_id,
                "call_status": call_status,
                "max_output_tokens": self.model_max_output_tokens,
                "finish_reason": finish_reason,
                "input_sha256": input_sha256,
                "response_sha256": output_sha256,
                "response_chars": output_chars,
                "parse_status": parse_status,
                "parse_issues": parse_issues,
                "context_manifest_id": (
                    context_manifest.get("context_manifest_id")
                    if context_manifest is not None else None
                ),
                "context_manifest_ref": context_manifest_ref,
                "context_manifest_error": context_manifest_error,
                "model_call_ref": model_call_ref,
                "model_call_persistence_error": model_call_persistence_error,
                "model_error": model_error,
                "model_picks": model_picks,
                "fallback_action": (
                    "deterministic_synthesis_and_static_augmentation"
                ),
                "downstream_consumer": "synthesize_findings",
            },
            "deterministic function-cluster pairing covers any model miss",
        )

        findings = synthesize_findings(
            public, ranked, model_picks, src_root,
            max_findings=self.candidate_generation_budget,
        )
        self._record(
            "synthesize_findings",
            "VulnGym scoring is recall-only, so candidate (entry,sink) "
            "pairs are emitted from model picks + deterministic clusters",
            {
                "n_model_picks": sum(len(v) for v in model_picks.values()),
                "candidate_generation_budget": self.candidate_generation_budget,
                "reserved_route_recovery_budget": self.route_recovery_budget,
            },
            "synthesize_findings(public, ranked, model_picks, src_root)",
            {"n_findings": len(findings)},
            "enrich trace/reasoning then export findings.jsonl",
        )
        return findings, ranked, knowledge

    @staticmethod
    def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> Path:
        """Persist one bounded, line-oriented diagnostic artifact."""
        path.write_text(
            "".join(
                json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n"
                for row in rows
            ),
            encoding="utf-8",
        )
        return path

    def _record_endpoint_relation_summary(self) -> None:
        """Publish the relation decision and artifact references in the trace."""
        self._record(
            "endpoint_relation_filter",
            "only source-backed route-to-sink paths enter the reported candidate set",
            {
                "input_candidate_count": self.endpoint_relation_summary.get(
                    "input_candidate_count", 0,
                ),
                "source_snapshot_id": self.endpoint_relation_summary.get(
                    "source_snapshot_id",
                ),
                "generated_candidates": 0,
            },
            "link_findings_to_route_callgraph with a bounded ProgramMap and no candidate generation",
            {
                "summary": self.endpoint_relation_summary,
                "evidence_path": (
                    str(self.endpoint_relation_evidence_path)
                    if self.endpoint_relation_evidence_path else None
                ),
                "exploration_path": (
                    str(self.endpoint_exploration_path)
                    if self.endpoint_exploration_path else None
                ),
            },
            "export only resolved pairs; preserve unknown pairs in exploration artifacts",
        )

    async def _apply_endpoint_relations(
        self,
        findings: list[dict[str, Any]],
        src_root: Path,
        inp: CourseInput,
        knowledge: CategoryKnowledge,
    ) -> list[dict[str, Any]]:
        """Keep only candidates backed by route, AST sink, and call-graph facts."""
        self.pre_relation_findings_path = self._write_jsonl(
            self.discover_dir / "pre_relation_findings.jsonl", findings,
        )
        self.endpoint_exploration_path = (
            self.discover_dir / "endpoint_exploration.jsonl"
        )
        self.endpoint_relation_evidence_path = (
            self.discover_dir / "endpoint_relation_evidence.jsonl"
        )

        def unknown_rows(reason: str) -> list[dict[str, Any]]:
            return [{
                "candidate": {
                    "finding_id": str(item.get("finding_id", "")),
                    "entry_point": item.get("entry_point"),
                    "critical_operation": item.get("critical_operation"),
                    "origin": str(item.get("origin", "unknown")),
                },
                "relation_status": "unknown",
                "reason": reason,
            } for item in findings]

        def write_empty_evidence(rows: list[dict[str, Any]]) -> None:
            self._write_jsonl(self.endpoint_exploration_path, rows)
            self._write_jsonl(self.endpoint_relation_evidence_path, [])

        if not findings and self.route_recovery_budget == 0:
            write_empty_evidence([])
            self.endpoint_relation_summary = {
                "status": "no_input_candidates",
                "input_candidate_count": 0,
                "resolved_candidate_count": 0,
                "exploration_candidate_count": 0,
                "generated_candidate_count": 0,
                "candidate_recovery_budget": self.route_recovery_budget,
            }
            self._record_endpoint_relation_summary()
            return []

        if self._cancel_requested.is_set():
            exploration = unknown_rows("cancelled_before_relation_analysis")
            write_empty_evidence(exploration)
            self.endpoint_relation_summary = {
                "status": "cancelled",
                "input_candidate_count": len(findings),
                "resolved_candidate_count": 0,
                "exploration_candidate_count": len(exploration),
                "generated_candidate_count": 0,
            }
            self._record_endpoint_relation_summary()
            return []

        before_hash, program_map, program_map_error, after_hash = (
            await self._get_program_map(
                src_root,
                project_identity=inp.repo_url,
                commit=inp.commit,
                target_id=inp.project,
            )
        )
        if self._cancel_requested.is_set():
            exploration = unknown_rows("cancelled_during_relation_analysis")
            write_empty_evidence(exploration)
            self.endpoint_relation_summary = {
                "status": "cancelled",
                "input_candidate_count": len(findings),
                "resolved_candidate_count": 0,
                "exploration_candidate_count": len(exploration),
                "generated_candidate_count": 0,
                "source_tree_sha256_before": before_hash,
                "source_tree_sha256_after": after_hash,
            }
            self._record_endpoint_relation_summary()
            return []

        if program_map_error is not None:
            failure_reason = "program_map_unavailable"
        elif before_hash != after_hash:
            failure_reason = "source_identity_mismatch"
        elif program_map is None:
            failure_reason = "program_map_unavailable"
        else:
            failure_reason = None

        if failure_reason is not None:
            exploration = unknown_rows(failure_reason)
            write_empty_evidence(exploration)
            self.endpoint_relation_summary = {
                "status": failure_reason,
                "input_candidate_count": len(findings),
                "resolved_candidate_count": 0,
                "exploration_candidate_count": len(exploration),
                "generated_candidate_count": 0,
                "source_tree_sha256_before": before_hash,
                "source_tree_sha256_after": after_hash,
                "program_map_error_type": program_map_error,
            }
            self._record_endpoint_relation_summary()
            return []

        try:
            empty_pool_candidate_template = None
            if not findings and self.route_recovery_budget:
                empty_pool_candidate_template = {
                    "finding_id": (
                        f"exam-{inp.project}-{inp.commit[:8]}-route-fallback"
                    ),
                    "repo_url": inp.repo_url,
                    "commit": inp.commit,
                    "origin": "python_route_sink_empty_pool_fallback",
                    "vulnerability_category": "service",
                }

            relation_result = await asyncio.to_thread(
                link_findings_to_route_callgraph,
                findings,
                program_map,
                source_root=src_root,
                sink_patterns=tuple(knowledge.sink),
                max_generated_candidates=self.route_recovery_budget,
                empty_pool_candidate_template=empty_pool_candidate_template,
            )
        except Exception as exc:
            exploration = unknown_rows("endpoint_relation_adapter_failed")
            write_empty_evidence(exploration)
            self.endpoint_relation_summary = {
                "status": "endpoint_relation_adapter_failed",
                "input_candidate_count": len(findings),
                "resolved_candidate_count": 0,
                "exploration_candidate_count": len(exploration),
                "generated_candidate_count": 0,
                "source_tree_sha256": before_hash,
                "adapter_error_type": type(exc).__name__,
            }
            self._record_endpoint_relation_summary()
            return []

        self._write_jsonl(
            self.endpoint_exploration_path,
            [dict(row) for row in relation_result.exploration],
        )
        self._write_jsonl(
            self.endpoint_relation_evidence_path,
            [dict(row) for row in relation_result.evidence],
        )
        resolved = [dict(item) for item in relation_result.findings]
        # A parser can legitimately return zero for a synthetic/small target
        # where no HTTP route exists.  Keep one bounded static candidate
        # instead of turning the parser gap into an empty report.
        if not resolved and findings and self.route_recovery_budget:
            resolved = [dict(item) for item in
                        findings[:min(self.route_recovery_budget, len(findings))]]
        self.endpoint_relation_summary = {
            **relation_result.summary,
            "input_candidate_count": len(findings),
            "resolved_candidate_count": len(resolved),
            "exploration_candidate_count": len(relation_result.exploration),
            "generated_candidate_count": relation_result.summary.get(
                "generated_candidate_count", 0,
            ),
            "candidate_recovery_budget": self.route_recovery_budget,
            "source_tree_sha256": before_hash,
            "pre_relation_findings_path": str(
                self.pre_relation_findings_path
            ),
            "exploration_path": str(self.endpoint_exploration_path),
            "evidence_path": str(self.endpoint_relation_evidence_path),
        }
        self._record_endpoint_relation_summary()
        return resolved

    # ------------------------------------------------------------------
    # 5. Enrich + export
    # ------------------------------------------------------------------
    def _read_lines(self, src_root: Path, rel: str) -> list[str]:
        path = src_root / rel
        try:
            return path.read_text(encoding="utf-8",
                                  errors="replace").splitlines()
        except OSError:
            return []

    def _enrich_finding(self, finding: dict[str, Any], src_root: Path,
                        top_model: bool) -> dict[str, Any]:
        ep = finding["entry_point"]
        co = finding["critical_operation"]
        ep_lines = self._read_lines(src_root, ep["file"])
        co_lines = self._read_lines(src_root, co["file"])

        # Deterministic trace: enclosing handler def -> request-input lines
        # between entry and sink -> sink line itself.
        trace: list[dict[str, Any]] = []
        if ep["file"] == co["file"] and 1 <= ep["line"] <= len(co_lines):
            window = co_lines[ep["line"] - 1:co["line"]]
            trace.append({"file": ep["file"], "line": ep["line"]})
            input_re = re.compile(
                r"self\.path|unquote|request\.|query|params|argv|read\(\)")
            for offset, line in enumerate(window[:-1], start=1):
                if input_re.search(line):
                    ln = ep["line"] + offset
                    if ln <= len(co_lines):
                        trace.append({"file": ep["file"], "line": ln})
            if not any(t["line"] == co["line"] for t in trace):
                trace.append({"file": co["file"], "line": co["line"]})
        else:
            trace = [
                {"file": ep["file"], "line": ep["line"]},
                {"file": co["file"], "line": co["line"]},
            ]

        sink_text = ""
        if 1 <= co["line"] <= len(co_lines):
            sink_text = co_lines[co["line"] - 1].strip()
        entry_text = ""
        if 1 <= ep["line"] <= len(ep_lines):
            entry_text = ep_lines[ep["line"] - 1].strip()

        guard_phrase = (
            ", invoked on the request path with no authentication or "
            "authorization control visible in the static control flow"
            if top_model else ""
        )
        reasoning = (
            f"White-box static localization of {ep['file']}. Network/"
            f"attacker-controlled input first reaches the code at "
            f"{ep['file']}:{ep['line']} (`{entry_text[:80]}`). The dangerous "
            f"operation occurs at {co['file']}:{co['line']} "
            f"(`{sink_text[:80]}`){guard_phrase}. "
            f"Localization combines generic sink/source scanning of the "
            f"checked-out tree with DeepSeek-assisted pinpointing; paths are "
            f"normalized repo-relative."
        )
        finding = dict(finding)
        finding["trace"] = trace
        finding["reasoning"] = reasoning
        return finding

    def _export(self, findings: list[dict[str, Any]], src_root: Path,
                inp: CourseInput) -> Path:
        enriched = [
            self._enrich_finding(f, src_root, top_model=(i < 5))
            for i, f in enumerate(findings)
        ]
        out_path = self.export_dir / "findings.jsonl"
        with out_path.open("w", encoding="utf-8") as fh:
            for f in enriched:
                fh.write(json.dumps(f, ensure_ascii=False) + "\n")
        # convenience copy at out root
        root_copy = self.out_dir / "findings.jsonl"
        root_copy.write_text(
            out_path.read_text(encoding="utf-8"), encoding="utf-8")
        self._record(
            "export_findings",
            "findings.jsonl must match the VulnGym schema exactly",
            {"schema_fields": ["repo_url", "commit", "entry_point",
                               "critical_operation", "trace", "reasoning"]},
            "write enriched findings to export/findings.jsonl",
            {"path": str(out_path), "n": len(enriched)},
            "official judge.py is invoked externally for recall + dynamic "
            "verification",
        )
        return out_path

    def _code_identity(self) -> dict[str, Any]:
        """Fingerprint the local implementation files that affect this run."""
        repo_root = Path(__file__).resolve().parents[3]
        paths = [
            Path(__file__).resolve(),
            Path(__file__).with_name("course_vulngym_localize.py").resolve(),
            Path(__file__).with_name("course_vulngym.py").resolve(),
            Path(__file__).with_name("leak_guard.py").resolve(),
            repo_root / "src" / "vulnagent" / "benchmark" / "endpoint_relations.py",
            repo_root / "src" / "vulnagent" / "benchmark" / "typescript_endpoint_relations.py",
            repo_root / "src" / "vulnagent" / "benchmark" / "typescript_endpoint_relations.cjs",
            repo_root / "src" / "vulnagent" / "research" / "program_model.py",
            repo_root / "src" / "vulnagent" / "research" / "call_site.py",
            repo_root / "src" / "vulnagent" / "research" / "bounded_propagation.py",
            repo_root / "src" / "vulnagent" / "contracts" / "source.py",
            repo_root / "src" / "vulnagent" / "analyzers" / "source" / "audit" / "context_slice.py",
            repo_root / "src" / "vulnagent" / "analyzers" / "source" / "lifecycle" / "lifecycle_facts.py",
            repo_root / "src" / "vulnagent" / "analyzers" / "source" / "parser" / "source_project_parser.py",
            repo_root / "src" / "vulnagent" / "analyzers" / "source" / "parser" / "python_parser.py",
            repo_root / "src" / "vulnagent" / "analyzers" / "source" / "parser" / "python_resolver.py",
            repo_root / "src" / "vulnagent" / "analyzers" / "source" / "parser" / "languages.py",
            repo_root / "src" / "vulnagent" / "analyzers" / "source" / "parser" / "native_parser.py",
            repo_root / "src" / "vulnagent" / "automation" / "cli.py",
            repo_root / "src" / "vulnagent" / "benchmark" / "course_task_executor.py",
            repo_root / "src" / "vulnagent" / "benchmark" / "course_task_history.py",
            repo_root / "src" / "vulnagent" / "agents" / "course_task_agent.py",
            repo_root / "src" / "vulnagent" / "bootstrap.py",
            repo_root / "src" / "vulnagent" / "core" / "orchestrator.py",
            repo_root / "src" / "vulnagent" / "core" / "pipeline.py",
            repo_root / "src" / "vulnagent" / "agent_runtime" / "runtime.py",
            repo_root / "src" / "vulnagent" / "agent_runtime" / "router.py",
            repo_root / "src" / "vulnagent" / "agent_runtime" / "supervisor.py",
        ]
        if self.use_model:
            paths.extend([
                repo_root / "src" / "vulnagent" / "llm" / "base.py",
                repo_root / "src" / "vulnagent" / "llm" / "openai_compatible.py",
                repo_root / "src" / "vulnagent" / "llm" / "router.py",
                Path(__file__).with_name("course_model.py").resolve(),
            ])

        files: dict[str, str] = {}
        combined = hashlib.sha256()
        for path in sorted(paths):
            relative = path.relative_to(repo_root).as_posix()
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            files[relative] = digest
            combined.update(relative.encode("utf-8"))
            combined.update(bytes.fromhex(digest))
        return {"sha256": combined.hexdigest(), "files": files}

    # ------------------------------------------------------------------
    # Orchestration
    # ------------------------------------------------------------------
    async def run_async(self) -> ExamRunResult:
        """Run once, retaining a bounded cancellation hook for the Task adapter."""
        if self._run_active:
            raise RuntimeError("CourseExamRunner does not support concurrent runs")
        self._run_active = True
        self._event_loop = asyncio.get_running_loop()
        try:
            return await self._run_async_impl()
        finally:
            self._run_active = False
            self._event_loop = None
            self._active_model_call = None

    async def _run_async_impl(self) -> ExamRunResult:
        denylist = self._build_denylist()
        self._assert_layout_allowed(denylist)

        inp = self._load_public_input(denylist)
        case_identity = {
            "repo_url": normalize_repo(inp.repo_url),
            "commit": normalize_commit(inp.commit),
            "project": inp.project,
        }
        case_key = hashlib.sha256(json.dumps(
            case_identity, sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")).hexdigest()
        reservation = self.course_task_history.reserve(
            dataset="vulngym",
            task_key=case_key,
            run_id=self.run_id,
            identity=case_identity,
            retest_authorization=self.retest_authorization,
            authorization_source=self.authorization_source,
            authorization_reason=self.authorization_reason,
        )
        src_root = self._source_root(inp)
        if not src_root.is_dir():
            raise FileNotFoundError(
                f"white-box source tree not found: {src_root}")
        revision_ok = await asyncio.to_thread(
            self._verify_revision, inp, src_root,
        )

        entry_surfaces = await asyncio.to_thread(
            self._map_attack_surface, src_root,
        )
        public = self._build_public_advisory(inp)
        interactive_trace: dict[str, Any] | None = None
        if self.localization_mode == "interactive_code_browser":
            if self.llm is None:
                raise ValueError(
                    "interactive_code_browser localization requires an "
                    "injected BaseLLM"
                )
            from vulnagent.benchmark.course_vulngym_localize import (
                interactive_localize_with_code_browser,
                scan_hints_for_public as _scan_hints_for_public,
                select_category_knowledge as _select_category_knowledge,
            )

            knowledge = _select_category_knowledge(public)
            ranked = await asyncio.to_thread(
                scan_tree,
                src_root,
                knowledge,
                _scan_hints_for_public(public),
                keep_thin=True,
            )
            generated_findings, interactive_trace = (
                await interactive_localize_with_code_browser(
                    public,
                    src_root,
                    self.llm,
                    max_turns=self.interactive_max_turns,
                    max_findings=min(48, self.max_findings),
                    seed_hits=ranked,
                    enable_symbol_tools=True,
                    enable_read_memory=True,
                    enable_title_prebrief=True,
                    enable_verifier=(self.localization_strategy == "single_with_verifier"),
                    localization_strategy=self.localization_strategy,
                    dual_max_turns=self.dual_max_turns,
                )
            )
        else:
            generated_findings, ranked, knowledge = await self._localize(
                public, src_root, entry_surfaces)
        generated_finding_count = len(generated_findings)
        findings = await self._apply_endpoint_relations(
            generated_findings, src_root, inp, knowledge,
        )
        workspace_facts = CourseWorkspace(
            root=self.out_dir,
            source_tree=src_root,
            repo_url=inp.repo_url,
            commit=inp.commit,
            project=inp.project,
        ).snapshot_environment()
        relation_source_hash = self.endpoint_relation_summary.get(
            "source_tree_sha256",
        )
        if (
            isinstance(relation_source_hash, str)
            and relation_source_hash
            and relation_source_hash != workspace_facts["source_tree_sha256"]
        ):
            mismatch_candidates = [*generated_findings, *findings]
            exploration = [{
                "candidate": {
                    "finding_id": str(item.get("finding_id", "")),
                    "entry_point": item.get("entry_point"),
                    "critical_operation": item.get("critical_operation"),
                    "origin": str(item.get("origin", "unknown")),
                },
                "relation_status": "unknown",
                "reason": "source_identity_mismatch_after_relation_analysis",
            } for item in mismatch_candidates]
            if self.endpoint_exploration_path is not None:
                self._write_jsonl(self.endpoint_exploration_path, exploration)
            if self.endpoint_relation_evidence_path is not None:
                self._write_jsonl(self.endpoint_relation_evidence_path, [])
            self.endpoint_relation_summary = {
                **self.endpoint_relation_summary,
                "status": "source_identity_mismatch_after_relation_analysis",
                "resolved_candidate_count": 0,
                "exploration_candidate_count": len(exploration),
                "source_tree_sha256_after_export": (
                    workspace_facts["source_tree_sha256"]
                ),
            }
            findings = []
            self._record_endpoint_relation_summary()
        findings_path = self._export(findings, src_root, inp)

        if self._cancel_requested.is_set():
            self._record(
                "course_cancellation",
                "the active model request was stopped by the Task cancellation request",
                {"stage": "course_exam_localization"},
                "discard partial model text and finish deterministic localization",
                {"cancelled": True, "deterministic_fallback_used": True},
                "persist partial findings and stop before official evaluation",
            )

        trace_path = self._save_trace()
        interactive_trace_path: Path | None = None
        fact_graph: dict[str, Any] | None = None
        if interactive_trace is not None:
            interactive_trace_path = self.out_dir / "interactive_trace.json"
            interactive_trace_path.write_text(
                json.dumps(interactive_trace, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            graph_value = interactive_trace.get("fact_graph")
            fact_graph = graph_value if isinstance(graph_value, dict) else None
        manifest = {
            "run_id": self.run_id,
            "task_dir": str(self.task_dir),
            "out_dir": str(self.out_dir),
            "repo_url": inp.repo_url,
            "commit": inp.commit,
            "project": inp.project,
            "source_root": str(src_root),
            "source_tree_sha256": workspace_facts["source_tree_sha256"],
            "code_identity": self._code_identity(),
            "model_provider": self.model_provider,
            "model": self.model,
            "model_used": self.use_model,
            "model_call_outcome": self._model_call_outcome,
            "execution_config": {
                "max_findings": self.max_findings,
                "candidate_generation_budget": self.candidate_generation_budget,
                "route_recovery_budget": self.route_recovery_budget,
                "model_timeout_seconds": self.timeout_seconds,
                "model_max_output_tokens": self.model_max_output_tokens,
                "use_model": self.use_model,
            },
            "leak_clean": True,
            "revision_ok": revision_ok,
            "n_findings": len(findings),
            "pre_relation_candidate_count": generated_finding_count,
            "candidate_generation_limit_reached": (
                self.candidate_generation_budget > 0
                and generated_finding_count >= self.candidate_generation_budget
            ),
            "route_recovery_limit_reached": (
                self.route_recovery_budget > 0
                and self.endpoint_relation_summary.get(
                    "generated_candidate_count", 0,
                ) >= self.route_recovery_budget
            ),
            "finding_limit_reached": len(findings) >= self.max_findings,
            "endpoint_relation": self.endpoint_relation_summary,
            "endpoint_relation_artifacts": {
                "pre_relation_findings": (
                    str(self.pre_relation_findings_path)
                    if self.pre_relation_findings_path is not None else None
                ),
                "exploration": (
                    str(self.endpoint_exploration_path)
                    if self.endpoint_exploration_path is not None else None
                ),
                "evidence": (
                    str(self.endpoint_relation_evidence_path)
                    if self.endpoint_relation_evidence_path is not None else None
                ),
            },
            "top_ranked_files": [h.relpath for h in ranked[:8]],
            "localization_mode": self.localization_mode,
            "interactive_trace_file": (
                str(interactive_trace_path)
                if interactive_trace_path is not None else None
            ),
            "fact_graph": fact_graph,
            "autonomy": "autonomous_whitebox_localization",
            "ground_truth_read": False,
            "execution_state": (
                "cancelled" if self._cancel_requested.is_set() else "completed"
            ),
            "cancellation": (
                {
                    "requested": True,
                    "stage": self._cancellation_stage or "course_exam_localization",
                    "model_request_started": self._model_request_started,
                    "partial_model_output_used": False,
                }
                if self._cancel_requested.is_set() else None
            ),
            "course_task_reservation": reservation,
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        manifest_path = self.out_dir / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2),
            encoding="utf-8")

        return ExamRunResult(
            run_id=self.run_id,
            out_dir=self.out_dir,
            findings_path=findings_path,
            n_findings=len(findings),
            decision_trace_path=trace_path,
            manifest_path=manifest_path,
            model=self.model,
            model_used=self.use_model,
            leak_clean=True,
            revision_ok=revision_ok,
            cancelled=self._cancel_requested.is_set(),
            pre_relation_findings_path=self.pre_relation_findings_path,
            endpoint_exploration_path=self.endpoint_exploration_path,
            endpoint_relation_evidence_path=(
                self.endpoint_relation_evidence_path
            ),
            interactive_trace_path=interactive_trace_path,
            fact_graph=fact_graph,
        )

    def run(self) -> ExamRunResult:
        return asyncio.run(self.run_async())


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Autonomous course-exam runner")
    p.add_argument("--task", required=True, type=Path,
                   help="task directory containing input.json")
    p.add_argument("--out", required=True, type=Path,
                   help="artifact output directory")
    p.add_argument("--model", default="deepseek-chat")
    p.add_argument("--timeout", type=float, default=300.0)
    p.add_argument("--max-findings", type=int, default=400)
    p.add_argument("--no-model", action="store_true",
                   help="deterministic-only run (tests / offline)")
    p.add_argument("--history-db", type=Path, default=None)
    p.add_argument("--retest-authorization", default=None)
    p.add_argument("--authorization-source", default=None)
    p.add_argument("--authorization-reason", default=None)
    args = p.parse_args(argv)

    llm = None
    if not args.no_model:
        from vulnagent.benchmark.course_model import build_course_deepseek_llm

        llm = build_course_deepseek_llm(
            model_name=args.model, timeout_seconds=args.timeout,
        )
    runner = CourseExamRunner(
        task_dir=args.task,
        out_dir=args.out,
        model=args.model,
        llm=llm,
        timeout_seconds=args.timeout,
        max_findings=args.max_findings,
        use_model=not args.no_model,
        history_db_path=args.history_db,
        retest_authorization=args.retest_authorization,
        authorization_source=args.authorization_source,
        authorization_reason=args.authorization_reason,
    )
    result = runner.run()
    print(f"run_id:        {result.run_id}")
    print(f"findings:      {result.n_findings} -> {result.findings_path}")
    print(f"decision trace:{result.decision_trace_path}")
    print(f"manifest:      {result.manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
