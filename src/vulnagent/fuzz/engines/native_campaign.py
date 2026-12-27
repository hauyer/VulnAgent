"""Native host ``FuzzEngine``: explicit, fail-closed, discovery-only.

This engine is selected only by the ``native_fuzz`` analysis mode. It never
falls back to the Docker backend: a missing toolchain, a bad specification or a
failed build is a refusal with a recorded reason, not a silent reroute.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import shutil
import threading
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from vulnagent.contracts import Evidence, EvidenceType, FuzzRequest, FuzzResult
from vulnagent.sandbox.native_toolchain import (
    CommandResult,
    CommandRunner,
    NativeToolchainStatus,
    NativeToolchainUnavailable,
    probe_native_toolchain,
    streaming_subprocess_runner,
    subprocess_runner,
)
from vulnagent.utils.ids import new_evidence_id, new_vulnerability_id

from ..corpus import (
    CorpusSelectionError,
    load_manifest_corpus,
    materialize_corpus,
)
from ..focus_plan import DEGRADED_NATIVE_AST_FACTS, FOCUS_READY, FocusPlan
from ..libfuzzer import LibFuzzerRunStats, parse_libfuzzer_output
from ..native_builder import NativeBuildError, NativeBuildResult, build_native_campaign
from ..native_gate import (
    SMOKE_CRASH_ON_SEED,
    SMOKE_OK,
    NativeGateDecision,
    evaluate_native_campaign,
)
from ..native_identity import (
    build_run_identity,
    checkpoint_identity,
    write_run_identity,
)
from ..native_spec import (
    NativeCampaignSpec,
    NativeSpecError,
    SourceSnapshot,
    load_native_campaign_spec,
    snapshot_sources,
)
from ..value_profile_gate import (
    VALUE_PROFILE_FLAG,
    ValueProfileGate,
    value_profile_gate,
)
from ..watchdog import (
    ProgressCommandRunner,
    ProgressWatchdog,
    run_with_watchdog,
    write_hang_evidence,
)

_RUN_ID_RE = re.compile(r"[0-9a-f]{20}")

#: libFuzzer prints these on a real (even trivial) execution.
_SMOKE_MARKER_RE = re.compile(r"\b(INITED|DONE)\b")

#: Windows process statuses that must never be read as "no crash".
_DLL_NOT_FOUND_STATUS = frozenset({-1073741515, 3221225781})  # 0xC0000135
_PATH_CRASH_STATUS = frozenset({-1073740791, 3221226505})  # 0xC0000409


class NativeFailureCode:
    """Stable fail-closed reason codes (spec section 5)."""

    AUTHORIZATION_MISSING = "native_authorization_missing"
    RUN_ID_MISSING = "native_run_id_missing"
    SOURCE_SNAPSHOT_FAILED = "source_snapshot_failed"
    BUILD_FAILED = "native_build_failed"
    BUILD_NO_BINARY = "native_build_no_binary"
    BUILD_NOT_INSTRUMENTED = "native_build_not_instrumented"
    BUILD_PATH_UNSUPPORTED = "native_build_path_unsupported"
    SMOKE_UNKNOWN = "native_smoke_unknown"
    METRICS_INCOMPLETE = "native_metrics_incomplete"
    TARGET_LAUNCH_FAILED = "target_launch_failed"
    BUDGET_EXHAUSTED = "native_budget_exhausted"
    CANCELLED = "native_cancelled"
    CRASH_NOT_REPRODUCED = "native_crash_not_reproduced"
    REPLAY_CONTEXT_INCOMPLETE = "native_replay_context_incomplete"
    HANG_DETECTED = "hang_detected"


class NativeCampaignEngine:
    """Build and drive a declared libarchive-style native libFuzzer campaign."""

    name = "native_campaign"

    def __init__(
        self,
        settings: object,
        *,
        toolchain_probe=None,
        command_runner: CommandRunner | None = None,
        progress_runner: ProgressCommandRunner | None = None,
        focus_plan: FocusPlan | None = None,
    ) -> None:
        self.settings = settings
        self._toolchain_probe = toolchain_probe or probe_native_toolchain
        self._runner = command_runner or subprocess_runner
        self._progress_runner = progress_runner or streaming_subprocess_runner
        # Declarative only: the plan is produced upstream from the stored
        # TaintSummary (F02.1). The engine never re-derives focus itself.
        self._focus_plan = focus_plan
        self._cancel_events: dict[str, threading.Event] = {}

    def cancel_task(self, task_id: str) -> bool:
        """Request cooperative cancellation; the campaign checks between units."""

        event = self._cancel_events.get(task_id)
        if event is None:
            return False
        event.set()
        return True

    async def run(self, request: FuzzRequest) -> FuzzResult:
        """Validate authority, prepare a snapshot, build, then run one campaign."""

        run_id = self._run_id(request)
        if run_id is None:
            return self._fail(
                request, None, NativeFailureCode.RUN_ID_MISSING
            )
        if not request.authorized:
            return self._fail(
                request, run_id, NativeFailureCode.AUTHORIZATION_MISSING
            )
        budget = request.time_budget_seconds
        if budget is not None and budget <= 0:
            return self._fail(
                request, run_id, NativeFailureCode.BUDGET_EXHAUSTED
            )

        run_root = self._run_root(request.task_id, run_id)
        cancel_event = threading.Event()
        self._cancel_events[request.task_id] = cancel_event

        try:
            spec = await asyncio.to_thread(load_native_campaign_spec, request)
            snapshot = await asyncio.to_thread(snapshot_sources, spec, run_root)
        except NativeSpecError as exc:
            return self._fail(
                request, run_id, exc.code, detail=exc.detail, run_root=run_root
            )
        except OSError as exc:
            return self._fail(
                request,
                run_id,
                NativeFailureCode.SOURCE_SNAPSHOT_FAILED,
                detail=str(exc),
                run_root=run_root,
            )

        try:
            toolchain = await asyncio.to_thread(self._probe, run_root)
        except NativeToolchainUnavailable as exc:
            return self._fail(
                request,
                run_id,
                exc.code,
                detail=f"{exc.detail} | repair: {exc.repair_hint}",
                run_root=run_root,
            )
        if not toolchain.probe_passed:
            return self._fail(
                request,
                run_id,
                "asan_not_effective",
                detail="toolchain probe did not pass",
                run_root=run_root,
            )

        try:
            build = await asyncio.to_thread(
                build_native_campaign, spec, snapshot, run_root, toolchain
            )
        except NativeBuildError as exc:
            return self._fail(
                request, run_id, exc.code, detail=exc.detail, run_root=run_root
            )

        try:
            return await self._execute_campaign(
                request,
                run_id,
                run_root,
                spec,
                snapshot,
                build,
                toolchain,
                cancel_event,
            )
        finally:
            self._cancel_events.pop(request.task_id, None)

    # ------------------------------------------------------------------ #
    # Preparation helpers
    # ------------------------------------------------------------------ #
    def _run_id(self, request: FuzzRequest) -> str | None:
        candidate = request.metadata.get("task_run_id")
        if isinstance(candidate, str) and _RUN_ID_RE.fullmatch(candidate):
            return candidate
        candidate = request.metadata.get("run_id")
        if isinstance(candidate, str) and _RUN_ID_RE.fullmatch(candidate):
            return candidate
        return None

    def _run_root(self, task_id: str, run_id: str) -> Path:
        base = Path(str(getattr(self.settings, "native_run_root", "artifacts/native_fuzz")))
        if not base.is_absolute():
            base = Path.cwd() / base
        # One immutable run directory per execution identity (spec 4.10).
        return base / run_id

    def _probe(self, run_root: Path) -> NativeToolchainStatus:
        base = run_root.parent
        return self._toolchain_probe(
            self.settings,
            probe_root=base / "_toolchain_probe",
            cache_root=base / "_toolchain",
        )

    async def _execute_campaign(
        self,
        request: FuzzRequest,
        run_id: str,
        run_root: Path,
        spec: NativeCampaignSpec,
        snapshot: SourceSnapshot,
        build: NativeBuildResult,
        toolchain: NativeToolchainStatus,
        cancel_event: threading.Event,
    ) -> FuzzResult:
        """Run bootstrap smoke, then one bounded libFuzzer campaign."""

        if cancel_event.is_set():
            return self._fail(
                request, run_id, NativeFailureCode.CANCELLED,
                run_root=run_root,
            )

        if not Path(build.binary_path).is_file():
            return self._fail(
                request, run_id, NativeFailureCode.BUILD_NO_BINARY,
                detail=str(build.binary_path), run_root=run_root,
            )

        corpus_dir = run_root / "corpus"
        corpus_dir.mkdir(parents=True, exist_ok=True)
        try:
            corpus_record = _populate_corpus(spec, corpus_dir)
        except CorpusSelectionError as exc:
            return self._fail(
                request, run_id, exc.code, detail=exc.detail, run_root=run_root
            )
        artifact_dir = run_root / "crashes"
        artifact_dir.mkdir(parents=True, exist_ok=True)
        # F01.2 / option (a): one independent libFuzzer process per worker,
        # each with its own writable corpus dir and its own crash dir.
        # workers == 1 keeps the legacy single corpus/ + crashes/ layout.
        worker_layout = plan_worker_layout(spec.workers, run_root)
        for worker in worker_layout:
            worker.crash_dir.mkdir(parents=True, exist_ok=True)
        _seed_worker_corpora(worker_layout, corpus_dir)
        logs_dir = run_root / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        smoke_log_path = logs_dir / "smoke.log"
        campaign_log_path = logs_dir / "campaign.log"
        binary = str(build.binary_path)

        smoke = await asyncio.to_thread(
            self._runner, _smoke_argv(binary, spec, corpus_dir), 120.0
        )
        smoke_log = _joined_log(smoke)
        smoke_log_path.write_text(smoke_log, encoding="utf-8")
        if cancel_event.is_set():
            return self._fail(
                request, run_id, NativeFailureCode.CANCELLED,
                run_root=run_root,
            )
        if smoke.returncode in _DLL_NOT_FOUND_STATUS:
            return self._fail(
                request,
                run_id,
                "asan_runtime_load_failed",
                detail=f"smoke status {smoke.returncode} (DLL not found)",
                run_root=run_root,
            )
        if smoke.returncode in _PATH_CRASH_STATUS:
            return self._fail(
                request,
                run_id,
                NativeFailureCode.BUILD_PATH_UNSUPPORTED,
                detail=f"smoke status {smoke.returncode} (fail-fast / unsupported path)",
                run_root=run_root,
            )
        # executed_units stays unproven unless libFuzzer actually reported a
        # run; an empty log must never be classified as "smoke_ok".
        smoke_units = 1 if _SMOKE_MARKER_RE.search(smoke_log) else None
        preliminary = evaluate_native_campaign(
            spec,
            snapshot,
            smoke_log=smoke_log,
            smoke_exit_code=smoke.returncode,
            executed_units=smoke_units,
        )
        if (
            smoke.returncode != 0
            and not _has_sanitizer_marker(smoke_log)
        ):
            return self._fail(
                request,
                run_id,
                NativeFailureCode.TARGET_LAUNCH_FAILED,
                detail=f"smoke exit {smoke.returncode} without sanitizer output",
                run_root=run_root,
            )
        if (
            preliminary.smoke != SMOKE_OK
            and preliminary.smoke != SMOKE_CRASH_ON_SEED
        ):
            return self._fail(
                request,
                run_id,
                NativeFailureCode.SMOKE_UNKNOWN,
                detail=f"smoke classification: {preliminary.smoke}",
                run_root=run_root,
            )

        value_profile = _value_profile_for_request(request, spec)
        commands = _worker_commands(
            binary, spec, self.settings, worker_layout,
            focus_flags=_focus_flags(request, self._focus_plan),
            value_profile_flags=value_profile.flags(),
        )
        stall_seconds = _watchdog_stall_seconds(self.settings)
        if stall_seconds > 0:
            outcomes = await asyncio.gather(
                *(
                    asyncio.to_thread(
                        run_with_watchdog,
                        self._progress_runner,
                        argv,
                        timeout_s,
                        watchdog=ProgressWatchdog(float(stall_seconds)),
                    )
                    for argv, timeout_s in commands
                )
            )
            campaigns = [result for result, _ in outcomes]
            hang_events = [
                (worker, event)
                for worker, (_, event) in zip(worker_layout, outcomes)
                if event is not None
            ]
            if hang_events:
                for worker, event in hang_events:
                    write_hang_evidence(
                        event,
                        logs_dir / f"hang_detected_w{worker.worker_id}.json",
                        worker_id=worker.worker_id,
                        argv=commands[worker.worker_id][0],
                    )
                return self._fail(
                    request,
                    run_id,
                    NativeFailureCode.HANG_DETECTED,
                    detail=(
                        f"workers {[worker.worker_id for worker, _ in hang_events]} "
                        f"stalled for {stall_seconds}s with unchanged runs/cov"
                    ),
                    run_root=run_root,
                )
        else:
            campaigns = await asyncio.gather(
                *(
                    asyncio.to_thread(self._runner, argv, timeout_s)
                    for argv, timeout_s in commands
                )
            )
        worker_logs = [_joined_log(result) for result in campaigns]
        if len(worker_logs) == 1:
            campaign_log = worker_logs[0]
        else:
            for worker, worker_log in zip(worker_layout, worker_logs):
                (logs_dir / f"campaign_w{worker.worker_id}.log").write_text(
                    worker_log, encoding="utf-8"
                )
            campaign_log = "\n".join(
                f"# worker {worker.worker_id}\n{worker_log}"
                for worker, worker_log in zip(worker_layout, worker_logs)
            )
        campaign_log_path.write_text(campaign_log, encoding="utf-8")

        parsed = [
            parse_libfuzzer_output(result.stdout, result.stderr)
            for result in campaigns
        ]
        # Combined executions add up; coverage stays the per-worker maximum
        # because a cross-process union was never observed (see metadata).
        stats = parsed[0] if len(parsed) == 1 else _aggregate_stats(parsed)
        # F01.2: only multi-worker runs add a crash manifest; workers == 1
        # leaves the artifact tree exactly as before.
        crash_manifest_path: Path | None = None
        if spec.workers > 1:
            build_crash_manifest(run_root, worker_layout)
            crash_manifest_path = artifact_dir / "crash_manifest.json"

        statuses = {result.returncode for result in campaigns}
        if statuses & _DLL_NOT_FOUND_STATUS:
            return self._fail(
                request,
                run_id,
                "asan_runtime_load_failed",
                detail=f"campaign status {sorted(statuses)} (DLL not found)",
                run_root=run_root,
            )
        if statuses & _PATH_CRASH_STATUS:
            return self._fail(
                request,
                run_id,
                NativeFailureCode.BUILD_PATH_UNSUPPORTED,
                detail=(
                    f"campaign status {sorted(statuses)} "
                    "(fail-fast / unsupported path)"
                ),
                run_root=run_root,
            )
        reported = stats.artifact_path if len(campaigns) == 1 else None
        artifact = _find_artifact(reported, artifact_dir)
        if (
            artifact is None
            and any(result.returncode != 0 for result in campaigns)
            and not _has_sanitizer_marker(campaign_log)
        ):
            return self._fail(
                request,
                run_id,
                NativeFailureCode.TARGET_LAUNCH_FAILED,
                detail=f"campaign status {sorted(statuses)} without sanitizer output",
                run_root=run_root,
            )
        if (
            artifact is None
            and not stats.stats_complete
            and not stats.timed_out
        ):
            return self._fail(
                request,
                run_id,
                NativeFailureCode.METRICS_INCOMPLETE,
                detail="campaign produced no libFuzzer statistics",
                run_root=run_root,
            )

        quarantined = False
        quarantine_log = ""
        if artifact is not None:
            replay = await asyncio.to_thread(
                self._runner, _replay_argv(binary, artifact), 60.0
            )
            replay_log = _joined_log(replay)
            replay_stats = parse_libfuzzer_output(replay.stdout, replay.stderr)
            if replay_stats.sanitizer_kind != stats.sanitizer_kind:
                if not value_profile.active:
                    return self._fail(
                        request,
                        run_id,
                        NativeFailureCode.CRASH_NOT_REPRODUCED,
                        detail=(
                            f"replay signature {replay_stats.sanitizer_kind!r} != "
                            f"{stats.sanitizer_kind!r}"
                        ),
                        run_root=run_root,
                        evidence=[
                            _reproduction_failure_evidence(
                                request, run_id, artifact, replay_log
                            )
                        ],
                    )
                # F03.3: it only reproduces with ``-use_value_profile``. That is
                # an instrumented-search artifact, not evidence about the plain
                # target: quarantine it and keep it out of the crash list.
                quarantined = True
                quarantine_log = replay_log

        artifact_sha = _file_sha256(artifact) if artifact is not None else None
        binary_sha = _file_sha256(Path(build.binary_path))
        identity = (
            {
                "input_sha256": artifact_sha,
                "run_id": run_id,
                "binary_sha256": binary_sha,
            }
            if artifact_sha
            else None
        )

        fixed_run = bool(spec.fixed_sources)
        decision = evaluate_native_campaign(
            spec,
            snapshot,
            smoke_log=smoke_log,
            smoke_exit_code=smoke.returncode,
            executed_units=smoke_units,
            crash_log=campaign_log if artifact is not None else "",
            fixed=fixed_run,
            replay_identity=identity,
        )

        metadata: dict[str, object] = {
            "run_id": run_id,
            "failed": False,
            "reason": "",
            "engine": self.name,
            "mode": spec.mode,
            "seed": spec.seed,
            "executions": stats.runs,
            "coverage": stats.coverage,
            "stats_complete": bool(stats.stats_complete),
            "execs_per_sec": stats.execs_per_sec,
            "features": stats.features,
            "initial_features": stats.initial_features,
            "corpus_entries": stats.corpus_entries,
            "corpus_bytes": stats.corpus_bytes,
            "sanitizer": stats.sanitizer_kind,
            "stack_hash": stats.stack_hash,
            "observed_crashes": 1 if artifact is not None else 0,
            "timed_out": bool(stats.timed_out),
            "smoke_exit_code": smoke.returncode,
            "execution_backend": "native_host",
            "workers": spec.workers,
            "coverage_aggregation": (
                "max_per_worker" if spec.workers > 1 else "single_process"
            ),
            "corpus": corpus_record,
            "crashes_dir": str(artifact_dir),
            "crash_manifest": (
                str(crash_manifest_path) if crash_manifest_path else None
            ),
            "campaign_log": str(campaign_log_path),
            "smoke_log": str(smoke_log_path),
            "build_binary_sha256": binary_sha,
            "build_command_sha256": build.build_command_sha256,
            "compiled_units": build.compiled_units,
            "reused_prebuilt": build.reused_prebuilt,
            "toolchain_fingerprint": toolchain.fingerprint,
            "gate": decision.to_metadata(),
            "focus": _focus_receipt(request, self._focus_plan),
            "value_profile": _value_profile_receipt(
                value_profile, quarantined=quarantined),
            "native": {"focus": _focus_receipt(request, self._focus_plan)},
        }

        identity_doc = build_run_identity(
            run_id=run_id,
            task_id=request.task_id,
            target_id=request.target_id,
            spec=spec,
            snapshot=snapshot,
            build=build,
            toolchain=toolchain,
            executions=stats.runs,
            coverage=stats.coverage,
            execs_per_sec=stats.execs_per_sec,
            crashes=1 if artifact is not None else 0,
            crash_input_sha256=artifact_sha,
            corpus_dir=corpus_dir,
            campaign_log_sha256=_file_sha256(campaign_log_path),
            smoke_log_sha256=_file_sha256(smoke_log_path),
            gate_verdict=decision.verdict,
            crash_input_path=str(artifact) if artifact is not None else None,
            features=stats.features,
            initial_features=stats.initial_features,
            metrics_complete=bool(stats.stats_complete),
            image_specified=bool(request.metadata.get("image")),
        )
        identity_path = write_run_identity(run_root, identity_doc)
        metadata["run_identity"] = identity_doc
        metadata["run_identity_path"] = str(identity_path)
        metadata["checkpoint_identity"] = checkpoint_identity(identity_doc)

        evidence: list[Evidence] = _stage_evidence(
            request,
            run_id,
            spec,
            build,
            toolchain,
            stats,
            identity_doc,
            smoke_exit_code=smoke.returncode,
            artifact=artifact,
            artifact_sha=artifact_sha,
        )

        if artifact is not None and quarantined:
            evidence.append(
                _value_profile_quarantine_evidence(
                    request, run_id, artifact, artifact_sha, quarantine_log
                )
            )
            metadata["crash_candidates"] = []
        elif artifact is not None and decision.candidates_allowed:
            vulnerability_id = new_vulnerability_id()
            try:
                replay_context = _replay_context(
                    request,
                    run_id,
                    vulnerability_id,
                    run_root,
                    spec,
                    snapshot,
                    build,
                    stats,
                    artifact,
                    binary_sha,
                    decision,
                )
            except (OSError, ValueError) as exc:
                return self._fail(
                    request,
                    run_id,
                    NativeFailureCode.REPLAY_CONTEXT_INCOMPLETE,
                    detail=str(exc),
                    run_root=run_root,
                    evidence=evidence,
                )
            crash_record = _crash_evidence(
                request,
                run_id,
                artifact,
                artifact_sha,
                campaign_log,
                stats,
                decision,
                binary_sha,
                replay_context,
                identity_doc,
            )
            evidence.append(crash_record)
            metadata["crash_candidates"] = [
                _crash_descriptor(
                    vulnerability_id,
                    spec,
                    snapshot,
                    build,
                    artifact,
                    crash_record,
                    stats,
                    decision,
                    replay_context,
                )
            ]
        elif artifact is not None:
            evidence.append(
                _blocked_evidence(
                    request, run_id, artifact, decision, identity_doc
                )
            )
            metadata["crash_candidates"] = []
        else:
            metadata["crash_candidates"] = []

        return FuzzResult(
            task_id=request.task_id,
            target_id=request.target_id,
            executed=True,
            crashes=1 if artifact is not None else 0,
            coverage=float(stats.coverage) if stats.stats_complete else None,
            evidence=evidence,
            metadata=metadata,
        )

    def _fail(
        self,
        request: FuzzRequest,
        run_id: str | None,
        reason: str,
        *,
        detail: str = "",
        run_root: Path | None = None,
        evidence: list[Evidence] | None = None,
    ) -> FuzzResult:
        """Return a failed result that ALWAYS carries >=1 failure Evidence."""

        records = list(evidence or ())
        failure_path: str | None = None
        record_write_error: str | None = None
        if run_root is not None:
            try:
                run_root.mkdir(parents=True, exist_ok=True)
                failure_file = run_root / "failure.json"
                failure_file.write_text(
                    json.dumps(
                        {"run_id": run_id, "reason_code": reason,
                         "detail": detail},
                        indent=2,
                        sort_keys=True,
                    )
                    + "\n",
                    encoding="utf-8",
                )
                failure_path = str(failure_file)
            except OSError as exc:
                # Never hide the original refusal; record why the failure
                # record itself could not be written.
                record_write_error = str(exc)
        records.append(
            Evidence(
                evidence_id=new_evidence_id(),
                task_id=request.task_id,
                evidence_type=EvidenceType.TOOL_RESULT,
                source="native.fuzz",
                description=f"Native campaign refused: {reason}",
                artifact_path=failure_path,
                data={
                    "run_id": run_id,
                    "reason_code": reason,
                    "detail": detail,
                    "failed": True,
                    "engine": self.name,
                    "execution_backend": "native_host",
                    "failure_record_error": record_write_error,
                },
                reliability=0.2,
                created_by="native_campaign",
            )
        )
        metadata: dict[str, object] = {
            "run_id": run_id,
            "failed": True,
            "reason": reason,
            "reason_code": reason,
            "detail": detail,
            "engine": self.name,
            "execution_backend": "native_host",
            "run_root": str(run_root) if run_root is not None else None,
            "crash_candidates": [],
            "focus": _focus_receipt(request, self._focus_plan),
            "native": {"focus": _focus_receipt(request, self._focus_plan)},
        }
        if record_write_error is not None:
            metadata["failure_record_error"] = record_write_error
        return FuzzResult(
            task_id=request.task_id,
            target_id=request.target_id,
            executed=False,
            metadata=metadata,
            evidence=records,
        )


def _populate_corpus(spec: NativeCampaignSpec, corpus_dir: Path) -> dict[str, object]:
    """Fill ``corpus_dir`` and return a JSON-serializable source record.

    With ``spec.corpus_manifest`` the units come from the F04.1 manifest under
    the F04.2 runtime caps; there is no 1-byte bootstrap fallback, so a
    manifest that selects nothing fails closed instead of fuzzing a placeholder.
    Without a manifest the declared seed files are copied, and the existing
    bootstrap placeholder is kept for the default ``corpus_mode=existing``.
    """

    if spec.corpus_manifest is not None:
        selection = load_manifest_corpus(
            spec.corpus_manifest, corpus_mode=spec.corpus_mode
        )
        written = materialize_corpus(selection, corpus_dir)
        record = selection.record()
        record["written"] = len(written)
        return record
    for index, seed in enumerate(spec.seed_corpus):
        shutil.copy2(seed, corpus_dir / f"seed_{index:03d}")
    if not any(corpus_dir.iterdir()):
        (corpus_dir / "bootstrap.bin").write_bytes(b"\x00")
        return {"source": "bootstrap_placeholder", "corpus_mode": spec.corpus_mode,
                "units_total": 1, "real_units": 0, "synthetic_units": 0}
    return {"source": "seed_corpus", "corpus_mode": spec.corpus_mode,
            "units_total": len(spec.seed_corpus), "real_units": 0,
            "synthetic_units": 0}


def _smoke_argv(binary: str, spec: NativeCampaignSpec, corpus_dir: Path) -> list[str]:
    argv = [binary, "-runs=1", "-seed=0"]
    if spec.max_len is not None:
        argv.append(f"-max_len={spec.max_len}")
    argv.append(str(corpus_dir))
    return argv


#: Only a literal ``True`` switches declarative focus on. A missing key keeps
#: the campaign argv byte-identical to the pre-F02 golden command.
FOCUS_SWITCH_KEY = "focus_enabled"


def _focus_enabled(request: FuzzRequest) -> bool:
    return request.metadata.get(FOCUS_SWITCH_KEY) is True


def _focus_flags(
    request: FuzzRequest, plan: FocusPlan | None,
) -> tuple[str, ...]:
    """One ``-focus_function=`` per planned function, in ``plan.functions`` order."""
    if not _focus_enabled(request) or plan is None:
        return ()
    if plan.status != FOCUS_READY or plan.applied <= 0:
        return ()
    return plan.focus_flags()


def _value_profile_for_request(
    request: FuzzRequest, spec: NativeCampaignSpec,
) -> ValueProfileGate:
    """F03.3: combine the spec opt-in with recorded probe/baseline facts.

    An absent probe result or baseline is *not* a pass: the gate stays closed
    and the campaign runs without ``-use_value_profile``.
    """
    metadata = request.metadata or {}
    probe_output = metadata.get("value_profile_probe_output")
    return value_profile_gate(
        enabled=spec.use_value_profile,
        probe_output=probe_output if isinstance(probe_output, str) else "",
        replay_baseline_ready=(
            metadata.get("value_profile_replay_baseline_ready") is True),
    )


def _value_profile_receipt(
    gate: ValueProfileGate, *, quarantined: bool,
) -> dict[str, object]:
    """JSON-safe gate/quarantine record persisted in result metadata."""
    return {
        "enabled": gate.enabled,
        "active": gate.active,
        "reason": gate.reason,
        "flag": VALUE_PROFILE_FLAG if gate.active else None,
        "value_profile_only_repro": quarantined,
        "quarantined_crashes": 1 if quarantined else 0,
    }


def _focus_receipt(
    request: FuzzRequest, plan: FocusPlan | None,
) -> dict[str, object]:
    """JSON-safe record persisted as ``FuzzResult.metadata['focus']``.

    ``budget_exhausted`` keeps its own ``reason`` (it is a budget refusal, not
    a measured "no sink") and never blocks the campaign: the round still runs
    with the plain argv and the degradation stays readable in the result.
    """
    unavailable = {
        "status": "focus_unavailable",
        "reason": "",
        "functions": [],
        "applied": 0,
        "rejected_function_name": [],
        "requested": 0,
        "degraded": True,
        "degraded_reason": DEGRADED_NATIVE_AST_FACTS,
        "taint_digest": "",
        "index_digest": "",
    }
    if not _focus_enabled(request):
        unavailable["reason"] = "focus_disabled"
        unavailable["status"] = "off"
        # Deliberately disabled is not a degradation.
        unavailable["degraded"] = False
        unavailable["degraded_reason"] = ""
        return unavailable
    if plan is None:
        unavailable["reason"] = "focus_plan_missing"
        return unavailable
    if plan.status != FOCUS_READY or plan.applied <= 0:
        # Includes taint_summary:no_path / taint_summary:budget_exhausted and
        # the empty-focus refusal; the reason is never blank.
        unavailable.update({
            "status": plan.status,
            "reason": plan.reason or "focus_reason_missing",
            "rejected_function_name": list(plan.rejected_function_name),
            "requested": plan.applied + len(plan.rejected_function_name),
            "degraded_reason": plan.degraded_reason,
            "taint_digest": plan.evidence.get("taint_digest", ""),
            "index_digest": plan.evidence.get("index_digest", ""),
        })
        return unavailable
    return {
        "status": plan.status,
        "reason": plan.reason,
        "functions": list(plan.functions),
        "applied": plan.applied,
        "rejected_function_name": list(plan.rejected_function_name),
        # Emitted + rejected; FocusPlan does not keep the pre-truncation count.
        "requested": plan.applied + len(plan.rejected_function_name),
        "degraded": False,
        "degraded_reason": "",
        "taint_digest": plan.evidence.get("taint_digest", ""),
        "index_digest": plan.evidence.get("index_digest", ""),
    }


#: libFuzzer ``-seed`` is a 32-bit value; derived seeds stay in
#: ``[0, 2**31 - 1)`` so every worker gets a legal, distinct seed.
_SEED_MODULUS: int = (1 << 31) - 1


def _worker_seed(base_seed: int, worker_id: int) -> int:
    """Distinct per-worker seed: ``(base_seed + worker_id) % (2**31 - 1)``.

    Why this exists (real 8-way hunt read-out): four 7z workers reported
    near-identical ``cov`` (6,128 / 6,130 / 6,131 / 6,129) while ``runs``
    ranged 647k..282k. That divergence came from libFuzzer's default
    time-based seed, which is not a correctness guarantee. A fixed
    ``-seed=7`` copied into every process would make all workers replay the
    same mutation sequence: 8x throughput and zero extra coverage.

    Sum + modulo keeps the value inside libFuzzer's 32-bit range and keeps
    seeds distinct for ``workers < 2**31``; overflow wraps deterministically
    instead of producing an illegal value. Negative inputs are rejected.
    """

    if isinstance(base_seed, bool) or not isinstance(base_seed, int) or base_seed < 0:
        raise ValueError("base_seed must be an integer >= 0")
    if isinstance(worker_id, bool) or not isinstance(worker_id, int) or worker_id < 0:
        raise ValueError("worker_id must be an integer >= 0")
    return (base_seed + worker_id) % _SEED_MODULUS


def _campaign_argv(
    binary: str,
    spec: NativeCampaignSpec,
    corpus_dir: Path,
    artifact_dir: Path,
    settings: object,
    *,
    worker_id: int = 0,
    focus_flags: tuple[str, ...] = (),
    value_profile_flags: tuple[str, ...] = (),
) -> tuple[list[str], float]:
    # workers == 1 keeps the declared seed verbatim (byte-identical argv);
    # parallel workers must never share one mutation sequence.
    seed = spec.seed if spec.workers == 1 else _worker_seed(spec.seed, worker_id)
    argv = [binary]
    if spec.mode == "fixed_runs":
        runs = int(spec.runs or 0)
        cap = int(getattr(settings, "native_max_execs", 0) or 0)
        if cap > 0:
            runs = min(runs, cap)
        argv.extend([f"-runs={runs}", f"-seed={seed}"])
        timeout_s = float(getattr(settings, "native_max_seconds", 600) or 600)
    else:
        seconds = int(spec.max_total_time_s or 0)
        argv.extend([f"-max_total_time={seconds}", f"-seed={seed}"])
        timeout_s = float(seconds + 120)
    if spec.max_len is not None:
        argv.append(f"-max_len={spec.max_len}")
    # F03.2: dictionary guided mutations, only when a verified path is declared.
    # ``dict_path=None`` leaves the golden argv byte-identical.
    if spec.dict_path is not None:
        argv.append(f"-dict={spec.dict_path.as_posix()}")
    # F03.3: only an active gate (user opt-in + flag probe + replay baseline)
    # may add the flag; empty flags keep the golden argv.
    argv.extend(value_profile_flags)
    # External watchdog owns stopping. libFuzzer's own timer is wall-clock based:
    # a WSL2 clock jump made it print "timeout after -2 seconds" and exit 70,
    # killing 7/8 workers. With the watchdog on we pass -timeout=0; off leaves
    # the argv byte-identical to the pre-F03 golden command.
    if _watchdog_stall_seconds(settings) > 0:
        argv.append("-timeout=0")
    argv.append(f"-artifact_prefix={artifact_dir.as_posix()}/")
    # F02.2: one flag per planned function, appended verbatim in plan order.
    # No comma joining, no dedupe, no second sort; empty flags change nothing.
    argv.extend(focus_flags)
    argv.append(str(corpus_dir))
    return argv, max(timeout_s, 60.0)


def _watchdog_stall_seconds(settings: object) -> int:
    """Configured stall limit; 0 keeps the watchdog (and argv) off."""

    value = getattr(settings, "native_watchdog_stall_seconds", 0) or 0
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("native_watchdog_stall_seconds must be an integer")
    return value


def _replay_argv(binary: str, artifact: Path) -> list[str]:
    """Feed exactly one crash input to the same binary for replay."""

    return [binary, "-runs=1", str(artifact)]


# ---------------------------------------------------------------------------
# F01.1 / F01.2: worker layout and crash isolation
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class WorkerLayout:
    """Per-worker dirs; ``workers == 1`` keeps the legacy top-level paths."""

    worker_id: int
    corpus_dir: Path
    crash_dir: Path


class WorkerPlanError(Exception):
    """Fail-closed refusal while planning parallel worker directories."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


def plan_worker_layout(workers: int, run_root: Path) -> tuple[WorkerLayout, ...]:
    """Deterministic per-worker corpus/crash dirs for ``-fork`` mode.

    ``workers == 1`` returns exactly the current single-process paths
    (``corpus/`` and ``crashes/``) so the default-off behaviour is unchanged.
    Above one worker, each gets ``corpus/w<id>/`` and ``crashes/w<id>/``;
    independent processes must never share a writable corpus dir.
    """

    if isinstance(workers, bool) or not isinstance(workers, int) or workers < 1:
        raise ValueError("workers must be an integer >= 1")
    if workers == 1:
        return (WorkerLayout(0, run_root / "corpus", run_root / "crashes"),)
    layout = tuple(
        WorkerLayout(
            worker_id=worker_id,
            corpus_dir=run_root / "corpus" / f"w{worker_id}",
            crash_dir=run_root / "crashes" / f"w{worker_id}",
        )
        for worker_id in range(workers)
    )
    assert_distinct_worker_dirs(layout)
    return layout


def assert_distinct_worker_dirs(layout: tuple[WorkerLayout, ...]) -> None:
    """Refuse duplicated corpus/crash dirs across workers."""

    corpora = [worker.corpus_dir.resolve() for worker in layout]
    if len(set(corpora)) != len(corpora):
        raise WorkerPlanError(
            "worker_corpus_dir_shared",
            "independent workers must not share one output corpus dir: "
            + ", ".join(str(path) for path in corpora),
        )
    crashes = [worker.crash_dir.resolve() for worker in layout]
    if len(set(crashes)) != len(crashes):
        raise WorkerPlanError(
            "worker_crash_dir_shared",
            "independent workers must not share one crash dir: "
            + ", ".join(str(path) for path in crashes),
        )


def _worker_commands(
    binary: str,
    spec: NativeCampaignSpec,
    settings: object,
    layout: tuple[WorkerLayout, ...],
    *,
    focus_flags: tuple[str, ...] = (),
    value_profile_flags: tuple[str, ...] = (),
) -> list[tuple[list[str], float]]:
    """One independent libFuzzer process per worker (option (a)).

    Each command receives its own writable corpus dir and its own
    ``-artifact_prefix``; no shared writable dirs and no ``-fork`` flag. This
    matches the 2026-11-04 scaling probe (independent processes, no ``-fork``).
    """

    return [
        _campaign_argv(
            binary,
            spec,
            worker.corpus_dir,
            worker.crash_dir,
            settings,
            worker_id=worker.worker_id,
            focus_flags=focus_flags,
            value_profile_flags=value_profile_flags,
        )
        for worker in layout
    ]


def _seed_worker_corpora(
    layout: tuple[WorkerLayout, ...], seed_dir: Path
) -> None:
    """Copy the populated seed units into every worker's own corpus dir.

    ``workers == 1`` writes straight into ``corpus/`` and needs no copy.
    """

    if len(layout) == 1:
        return
    seeds = [path for path in sorted(seed_dir.iterdir()) if path.is_file()]
    for worker in layout:
        worker.corpus_dir.mkdir(parents=True, exist_ok=True)
        for seed in seeds:
            shutil.copy2(seed, worker.corpus_dir / seed.name)


def _aggregate_stats(results: list[LibFuzzerRunStats]) -> LibFuzzerRunStats:
    """Combine independent-worker logs without inventing a coverage union.

    Executions and rates add up across processes. Coverage/features/corpus
    counters keep the per-worker maximum and are labelled as such by the
    metadata; a union was never observed, so it is not claimed.
    """

    combined = LibFuzzerRunStats()
    combined.runs = sum(stats.runs for stats in results)
    combined.execs_per_sec = sum(stats.execs_per_sec for stats in results)
    combined.coverage = max((stats.coverage for stats in results), default=0)
    combined.features = max((stats.features for stats in results), default=0)
    combined.initial_features = max(
        (stats.initial_features for stats in results), default=0
    )
    combined.corpus_entries = max(
        (stats.corpus_entries for stats in results), default=0
    )
    combined.corpus_bytes = max((stats.corpus_bytes for stats in results), default=0)
    combined.stats_complete = bool(results) and all(
        stats.stats_complete for stats in results
    )
    combined.done = any(stats.done for stats in results)
    combined.timed_out = any(stats.timed_out for stats in results)
    combined.oom = any(stats.oom for stats in results)
    combined.sanitizer_kind = next(
        (stats.sanitizer_kind for stats in results if stats.sanitizer_kind), None
    )
    combined.stack_hash = next(
        (stats.stack_hash for stats in results if stats.stack_hash), None
    )
    combined.artifact_path = next(
        (stats.artifact_path for stats in results if stats.artifact_path), None
    )
    combined.error = next((stats.error for stats in results if stats.error), None)
    return combined


def build_crash_manifest(run_root: Path, layout: tuple[WorkerLayout, ...]) -> dict:
    """Group crash artifacts by content sha256 across worker dirs.

    This only deduplicates byte-identical inputs; root-cause grouping remains
    ``verification.crash_signature.crash_root_cause_key`` and is not re-done
    here. ``first_seen_worker`` is ``-1`` when a file is not under
    ``crashes/w<id>/`` (attribution unavailable, not guessed).
    """

    entries: dict[str, dict] = {}
    crashes_root = run_root / "crashes"
    if crashes_root.is_dir():
        for path in sorted(crashes_root.rglob("*")):
            if not path.is_file() or path.name == "crash_manifest.json":
                continue
            relative = path.relative_to(crashes_root).as_posix()
            head = relative.split("/", 1)[0]
            worker_id = int(head[1:]) if head[:1] == "w" and head[1:].isdigit() else -1
            digest = _file_sha256(path)
            entry = entries.setdefault(
                digest,
                {
                    "sha256": digest,
                    "bytes": path.stat().st_size,
                    "first_seen_worker": worker_id,
                    "files": [],
                },
            )
            entry["files"].append(relative)
    document = {
        "schema": "vulnagent.fuzz.crash_manifest",
        "version": "1.0",
        "workers": len(layout),
        "unique_crashes": len(entries),
        "entries": [entries[digest] for digest in sorted(entries)],
    }
    destination = run_root / "crashes" / "crash_manifest.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return document


def _has_sanitizer_marker(log: str) -> bool:
    return "Sanitizer" in log or "runtime error:" in log


def _reproduction_failure_evidence(
    request: FuzzRequest,
    run_id: str,
    artifact: Path,
    replay_log: str,
) -> Evidence:
    return Evidence(
        evidence_id=new_evidence_id(),
        task_id=request.task_id,
        evidence_type=EvidenceType.CRASH_LOG,
        source="native.fuzz",
        description="Crash input did not reproduce on the same binary",
        artifact_path=str(artifact),
        data={
            "run_id": run_id,
            "reason_code": NativeFailureCode.CRASH_NOT_REPRODUCED,
            "replay_log": replay_log[-4000:],
            "execution_backend": "native_host",
        },
        reliability=0.2,
        created_by="native_campaign",
    )


def _value_profile_quarantine_evidence(
    request: FuzzRequest,
    run_id: str,
    artifact: Path,
    artifact_sha: str | None,
    replay_log: str,
) -> Evidence:
    """Audit record for a crash that only reproduces with ``-use_value_profile``."""
    return Evidence(
        evidence_id=new_evidence_id(),
        task_id=request.task_id,
        evidence_type=EvidenceType.CRASH_LOG,
        source="native.fuzz",
        description=(
            "Crash input did not reproduce without -use_value_profile; quarantined"
        ),
        artifact_path=str(artifact),
        data={
            "run_id": run_id,
            "reason_code": "value_profile_only_repro",
            "value_profile_only_repro": True,
            "input_sha256": artifact_sha or "",
            "replay_log": replay_log[-4000:],
            "execution_backend": "native_host",
        },
        # Audit-only: never a candidate, never handed to Verification.
        reliability=0.2,
        created_by="native_campaign",
    )


def _joined_log(result: CommandResult) -> str:
    return f"{result.stdout}\n{result.stderr}"


def _find_artifact(reported: str | None, artifact_dir: Path) -> Path | None:
    if reported:
        candidate = Path(reported)
        if candidate.is_file():
            return candidate
    if not artifact_dir.is_dir():
        return None
    # Recursive so ``crashes/w<id>/`` (F01.2) is visible; workers == 1 has no
    # subdirectories, so its behaviour is unchanged. The manifest is not a
    # crash input.
    files = sorted(
        path
        for path in artifact_dir.rglob("*")
        if path.is_file() and path.name != "crash_manifest.json"
    )
    return files[0] if files else None


#: sanitizer signature -> CWE for the native candidate descriptor. Kept local
#: so the fuzz package does not import the verification package.
_SANITIZER_TO_CWE: dict[str, str] = {
    "heap-buffer-overflow": "CWE-122",
    "stack-buffer-overflow": "CWE-121",
    "global-buffer-overflow": "CWE-126",
    "heap-use-after-free": "CWE-416",
    "use-after-free": "CWE-416",
    "double-free": "CWE-415",
    "stack-use-after-scope": "CWE-662",
    "null-dereference": "CWE-476",
    "SEGV on unknown address": "CWE-476",
    "stack-overflow": "CWE-674",
}


def _replay_context(
    request: FuzzRequest,
    run_id: str,
    vulnerability_id: str,
    run_root: Path,
    spec: NativeCampaignSpec,
    snapshot: SourceSnapshot,
    build: NativeBuildResult,
    stats: object,
    artifact: Path,
    binary_sha: str,
    decision: NativeGateDecision,
) -> dict[str, object]:
    """Build the hash-bound replay context consumed by the local ReplayVerifier.

    The sources are the SNAPSHOT (``run_root/src`` + ``run_root/harness``), not
    the user's live tree: the independent rebuild must use the exact bytes the
    discovery build used. Native candidates deliberately do not write
    ``project_replay``; they go through the ordinary local :class:`ReplayVerifier`.
    """

    harness_files = _harness_snapshot_files(spec, snapshot)
    library_sources = sorted(snapshot.source_dir.rglob("*.c"))
    vuln_sources = [str(path) for path in library_sources] + [
        str(path) for path in harness_files
    ]
    fixed_sources = [str(path) for path in spec.fixed_sources]
    expected_signature = str(getattr(stats, "sanitizer_kind", "") or "")
    if not expected_signature:
        raise ValueError("observed crash has no sanitizer signature")
    input_sha256 = _file_sha256(artifact)
    # The fuzz package may not import the verification DTO, so this mirrors the
    # documented ``ReplayVerifier`` replay-context contract exactly.
    return {
        "vuln_sources": vuln_sources,
        "fixed_sources": fixed_sources,
        "input_path": str(artifact),
        "expected_signature": expected_signature,
        "fixed_commit": spec.fixed_commit or "",
        "replay_job_id": f"replay-job-{uuid4().hex[:12]}",
        "discovery_run_id": run_id,
        "input_sha256": input_sha256,
        "vuln_sources_sha256": {
            path: _file_sha256(Path(path)) for path in vuln_sources
        },
        "build_flags": build.forced_flags,
        "expected_location": "",
        "discovery_log_path": str(run_root / "logs" / "campaign.log"),
        "fixed_sources_sha256": {
            path: _file_sha256(Path(path)) for path in fixed_sources
        },
        "expected_access": "",
        "build_id": _build_id(build, snapshot, binary_sha),
        "build_material": {
            "binary_sha256": binary_sha,
            "harness_sha256": _harness_aggregate_sha256(harness_files),
            "build_log_sha256": build.build_log_sha256,
            "command": build.build_command,
        },
        "source_snapshot_id": snapshot.snapshot_id,
        "from_crash_manifest": False,
        "harness_version": 1,
        "harness_dir": str(snapshot.harness_dir),
        "harness_files_sha256": {
            path.name: _file_sha256(path) for path in harness_files
        },
        "legal_inputs": [],
        "legal_inputs_identity": [],
        # The local ReplayVerifier reads harness validity and "target actually
        # exercised" from the SAME context; never default them to True.
        "harness_validity": decision.to_metadata(),
        "w1_attribution": decision.attribution,
        "target_effectively_tested": bool(
            decision.validity.build_valid
            and decision.validity.preconditions_ok
            and decision.validity.input_reached_entry
        ),
        "task_id": request.task_id,
        "target_id": request.target_id,
        "vulnerability_id": vulnerability_id,
    }


def _crash_descriptor(
    vulnerability_id: str,
    spec: NativeCampaignSpec,
    snapshot: SourceSnapshot,
    build: NativeBuildResult,
    artifact: Path,
    crash_record: Evidence,
    stats: object,
    decision: NativeGateDecision,
    replay_context: dict[str, object],
) -> dict[str, object]:
    """Return the FuzzAgent-compatible crash descriptor for one candidate."""

    sanitizer = getattr(stats, "sanitizer_kind", None)
    build_material = replay_context.get("build_material")
    binary_sha = (
        build_material.get("binary_sha256")
        if isinstance(build_material, dict)
        else None
    )
    return {
        "vulnerability_id": vulnerability_id,
        "title": (
            f"Native libFuzzer {sanitizer or 'sanitizer fault'} "
            f"in {spec.format}"
        ),
        "cwe_id": _SANITIZER_TO_CWE.get(str(sanitizer or "")),
        "location": {
            "module_name": build.binary_path,
            "source_snapshot_id": snapshot.snapshot_id,
            "provenance": "dynamic",
        },
        "evidence_ids": [crash_record.evidence_id],
        "metadata": {
            "engine": "native_campaign",
            "discovery_engine": "native_campaign",
            "native_run_id": replay_context.get("discovery_run_id"),
            "replay_context": replay_context,
            "harness_validity": decision.to_metadata(),
            "w1_attribution": decision.attribution,
            "target_effectively_tested": replay_context.get(
                "target_effectively_tested"
            ),
            "sanitizer": sanitizer,
            "stack_hash": getattr(stats, "stack_hash", None),
            "crash_input_sha256": replay_context.get("input_sha256"),
            "crash_artifact": str(artifact),
            "source_snapshot_id": snapshot.snapshot_id,
            "binary_sha256": binary_sha,
            "discovery_only": True,
        },
    }


def _stage_evidence(
    request: FuzzRequest,
    run_id: str,
    spec: NativeCampaignSpec,
    build: NativeBuildResult,
    toolchain: NativeToolchainStatus,
    stats: object,
    identity_doc: dict[str, object],
    *,
    smoke_exit_code: int,
    artifact: Path | None,
    artifact_sha: str | None,
) -> list[Evidence]:
    """Stage/build/smoke/input/coverage Evidence carrying the full identity."""

    common = {"run_id": run_id, "run_identity": identity_doc}
    records: list[Evidence] = [
        Evidence(
            evidence_id=new_evidence_id(),
            task_id=request.task_id,
            evidence_type=EvidenceType.TOOL_RESULT,
            source="native.fuzz",
            description="Pinned native toolchain preflight (real ASan probe)",
            data={
                **common,
                "toolchain": toolchain.identity(),
                "probe_passed": toolchain.probe_passed,
                "probe_log_sha256": toolchain.probe_log_sha256,
                "pass": True,
            },
            reliability=0.7,
            created_by="native_campaign",
        ),
        Evidence(
            evidence_id=new_evidence_id(),
            task_id=request.task_id,
            evidence_type=EvidenceType.TOOL_RESULT,
            source="native.fuzz",
            description="Native campaign build from the copied source snapshot",
            data={
                **common,
                "build_manifest": {
                    "binary_path": build.binary_path,
                    "compiled_units": build.compiled_units,
                    "reused_prebuilt": build.reused_prebuilt,
                },
                "commands_sha256": build.build_command_sha256,
                "binary_sha256": identity_doc["build"]["binary_sha256"],
                "stderr_sha256": build.build_log_sha256,
            },
            artifact_path=build.build_log_path or None,
            reliability=0.7,
            created_by="native_campaign",
        ),
        Evidence(
            evidence_id=new_evidence_id(),
            task_id=request.task_id,
            evidence_type=EvidenceType.RUNTIME_TRACE,
            source="native.fuzz",
            description="Native campaign bootstrap smoke run",
            data={
                **common,
                "smoke": {"argv_mode": spec.mode, "exit_code": smoke_exit_code},
                "executed_units": 1,
                "exit_code": smoke_exit_code,
            },
            reliability=0.7,
            created_by="native_campaign",
        ),
    ]
    if getattr(stats, "stats_complete", False):
        records.append(
            Evidence(
                evidence_id=new_evidence_id(),
                task_id=request.task_id,
                evidence_type=EvidenceType.COVERAGE,
                source="native.fuzz",
                description="Native campaign coverage and throughput",
                data={
                    **common,
                    "cov": stats.coverage,
                    "ft": getattr(stats, "features", None),
                    "initial_ft": getattr(stats, "initial_features", None),
                    "execs_per_sec": getattr(stats, "execs_per_sec", 0),
                    "stats_complete": True,
                },
                reliability=0.7,
                created_by="native_campaign",
            )
        )
    if artifact is not None:
        records.append(
            Evidence(
                evidence_id=new_evidence_id(),
                task_id=request.task_id,
                evidence_type=EvidenceType.FUZZ_INPUT,
                source="native.fuzz",
                description="Crash input produced by the native libFuzzer campaign",
                artifact_path=str(artifact),
                data={
                    **common,
                    "sha256": artifact_sha,
                    "size": artifact.stat().st_size,
                    "path": str(artifact),
                },
                reliability=0.8,
                created_by="native_campaign",
            )
        )
    return records


def _crash_evidence(
    request: FuzzRequest,
    run_id: str,
    artifact: Path,
    artifact_sha: str | None,
    campaign_log: str,
    stats: object,
    decision: NativeGateDecision,
    binary_sha: str,
    replay_context: dict[str, object],
    identity_doc: dict[str, object],
) -> Evidence:
    return Evidence(
        evidence_id=new_evidence_id(),
        task_id=request.task_id,
        evidence_type=EvidenceType.CRASH_LOG,
        source="native.fuzz",
        description=(
            f"AddressSanitizer {getattr(stats, 'sanitizer_kind', None) or 'crash'} "
            "from a native libFuzzer campaign"
        ),
        artifact_path=str(artifact),
        data={
            "run_id": run_id,
            "engine": "native_campaign",
            "input_sha256": artifact_sha,
            "binary_sha256": binary_sha,
            "sanitizer": getattr(stats, "sanitizer_kind", None),
            "stack_hash": getattr(stats, "stack_hash", None),
            "executions": getattr(stats, "runs", 0),
            "coverage": getattr(stats, "coverage", 0),
            "execs_per_sec": getattr(stats, "execs_per_sec", 0),
            "gate": decision.to_metadata(),
            "harness_validity": decision.to_metadata(),
            "type_origin": decision.validity.type_origin,
            "signature": getattr(stats, "sanitizer_kind", None),
            "replay_context": replay_context,
            "run_identity": identity_doc,
            "log": campaign_log[-4000:],
        },
        reliability=0.8,
        created_by="native_campaign",
    )


def _harness_snapshot_files(
    spec: NativeCampaignSpec, snapshot: SourceSnapshot
) -> list[Path]:
    return [
        Path(snapshot.harness_dir) / path.relative_to(spec.harness.directory)
        for path in spec.harness.files
    ]


def _harness_aggregate_sha256(files: list[Path]) -> str:
    """Deterministic aggregate digest of the bound harness snapshot files."""

    digest = hashlib.sha256()
    for path in sorted(files, key=lambda item: item.name):
        digest.update(path.name.encode("utf-8"))
        digest.update(b"\x00")
        digest.update(_file_sha256(path).encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


def _build_id(
    build: NativeBuildResult, snapshot: SourceSnapshot, binary_sha: str
) -> str:
    """Content-addressed build provenance identity (never a guessed hash)."""

    material = "|".join(
        (
            build.build_command_sha256,
            build.build_log_sha256,
            binary_sha,
            snapshot.snapshot_id,
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _blocked_evidence(
    request: FuzzRequest,
    run_id: str,
    artifact: Path,
    decision: NativeGateDecision,
    identity_doc: dict[str, object],
) -> Evidence:
    """Audit-only record for an observed crash the gate refused."""

    return Evidence(
        evidence_id=new_evidence_id(),
        task_id=request.task_id,
        evidence_type=EvidenceType.CRASH_LOG,
        source="native.fuzz",
        description="Native campaign observed output but the gate refused a candidate",
        artifact_path=str(artifact),
        data={
            "run_id": run_id,
            "engine": "native_campaign",
            "gate": decision.to_metadata(),
            "harness_validity": decision.to_metadata(),
            "type_origin": decision.validity.type_origin,
            "run_identity": identity_doc,
        },
        # Deliberately low: an invalid/unknown crash is audit material, never
        # candidate-grade evidence.
        reliability=0.3,
        created_by="native_campaign",
    )


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()
