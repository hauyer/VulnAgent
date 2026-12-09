"""Stage B: long-haul campaign chunks as ordinary Episode protocol results.

The planning half lives in :mod:`vulnagent.fuzz.longhaul` (it builds
``LonghaulPlan`` / ``Chunk`` / command strings and decides continue-vs-stop).
This module is the EXECUTION half: it runs each chunk through the injected
container runner, returns ONE structured :class:`ChunkResult` per chunk
(faults, exit code, log path/hash, coverage before/after, corpus hash, budget
accounting), checkpoints identity + progress after every chunk, and can RESUME
from a checkpoint only after verifying target / build / harness / corpus /
run-id identity plus mutable working-corpus and crash-artifact contents.

Design rules (AGENTS.md §10 / §16.1 / §7; guide 3.B):

* Every chunk gets its OWN unique ``episode_id`` (reusing
  :func:`vulnagent.research.crash_identity.new_episode_id` -- no fixed ``ep1``).
* Statuses are mutually exclusive and honest: ``clean`` / ``target_crash`` /
  ``timeout`` / ``no_log`` / ``signal_exit`` / ``failed`` /
  ``deferred_by_budget``.  A nonzero exit code is NEVER downgraded to clean
  just because the log text carried no crash signature; an environment / IO
  fault is NEVER folded into a "clean fuzz with no crash".
* Every externally-read artifact (chunk log, corpus probe, checkpoint, crash
  listing) is read through the injected runner port; a missing / corrupt /
  permission-denied read degrades to an explicit chunk state and keeps the
  campaign alive -- it never raises out of ``execute_chunk``.
* Resume is fail-closed: ``resume=True`` with a missing or corrupt checkpoint,
  or a checkpoint whose run-id / target / build / harness / corpus hashes do
  not match the current campaign, raises :class:`IdentityConflictError`
  instead of silently starting a fresh run.  A resume SKIPS every chunk
  already recorded in the checkpoint and continues the remaining budget from
  the next chunk -- it never re-runs chunk 0.
* Container interaction goes through the same duck-typed ``ContainerRunner``
  Protocol the EpisodeRunner uses, so fake runners drive it in unit tests.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import shlex
import stat
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path

from vulnagent.automation.episode_runner import (
    EpisodeExecutionError,
    ExecResult,
    RunVerdict,
    parse_round_log,
)
from vulnagent.fuzz.longhaul import (
    DECISION_MERGE,
    STOP_REASON_BUDGET_EXHAUSTED,
    STOP_REASON_CHUNK_FAILED,
    STOP_REASON_CHUNK_PLAN_EXHAUSTED,
    STOP_REASON_CRASH_LISTING_UNAVAILABLE,
    STOP_REASON_MERGE_INVARIANT,
    STOP_REASON_STALL,
    STOP_REASON_WALL_CAP_TRUNCATED,
    Chunk,
    ChunkOutcome,
    LonghaulPlan,
    MergeInvariantError,
    build_libfuzzer_cmd,
    build_merge_cmd,
    enforce_merge_invariant,
    plan_after_chunk,
    stop_reason_for_decision,
)
from vulnagent.research.crash_identity import new_episode_id
from vulnagent.utils.research_operation import (
    bind_research_operation,
)
from vulnagent.verification import crash_signature

logger = logging.getLogger(__name__)

__all__ = [
    "IdentityConflictError",
    "CampaignIdentity",
    "ChunkResult",
    "LonghaulCampaign",
    "directory_sha256",
    "identity_from_paths",
    "validate_checkpoint_receipt_chain",
    "CHUNK_CLEAN",
    "CHUNK_TARGET_CRASH",
    "CHUNK_TIMEOUT",
    "CHUNK_NO_LOG",
    "CHUNK_SIGNAL_EXIT",
    "CHUNK_FAILED",
    "CHUNK_DEFERRED_BUDGET",
]

#: Per-chunk mutually-exclusive terminal status labels (internal DTO only).
CHUNK_CLEAN = "clean"
CHUNK_TARGET_CRASH = "target_crash"
CHUNK_TIMEOUT = "timeout"
CHUNK_NO_LOG = "no_log"
CHUNK_SIGNAL_EXIT = "signal_exit"
CHUNK_FAILED = "failed"
CHUNK_DEFERRED_BUDGET = "deferred_by_budget"

#: Chunk statuses that TERMINATE the campaign after recording the chunk.
#: ``clean`` / ``target_crash`` continue (libFuzzer fork keeps mutating);
#: every abnormal chunk stops the run so its state is not folded into a clean
#: campaign.
_TERMINAL_STATUSES = frozenset({
    CHUNK_TIMEOUT, CHUNK_NO_LOG, CHUNK_SIGNAL_EXIT, CHUNK_FAILED,
})

#: Target exit codes that are fatal signals of the target itself (without a
#: sanitizer handler taking them first): 134=SIGABRT, 135=SIGBUS,
#: 136=SIGFPE, 139=SIGSEGV.  137 (SIGKILL/OOM) and 143 (SIGTERM/timeout) are
#: external kills and map to ``failed`` / ``timeout`` instead.
_SIGNAL_EXIT_CODES = frozenset({134, 135, 136, 139})

_CHECKPOINT_SCHEMA = "stage-b3/12"
_EXECUTION_CONFIG_MAX_BYTES = 64 * 1024
#: The only sanctioned command prefix: disable ASLR for the fuzz chunk. A
#: 2026-11-05 host-side WSL2 probe measured 4/20 startup rc=139 without it vs
#: 0/20 with it (that build's 43-byte log carried no libFuzzer init line). A
#: 2026-11-06 container replay of the current build measured 0/503, so rc=139
#: is never booked as a finding: it maps to ``env_failure`` unless a sanitizer
#: report or a replayed crash artifact proves a target fault.
_DISABLE_ASLR_PREFIX = "setarch x86_64 -R"
#: Docker's default seccomp profile blocks ``personality(ADDR_NO_RANDOMIZE)``.
#: A container chunk therefore cannot honour the prefix: observed verbatim
#: (2026-11-06) ``setarch: failed to set personality to x86_64: Operation not
#: permitted``, after which the fuzzer exits 1. Record the request instead of
#: emitting a command that is guaranteed to fail.
ASLR_UNSUPPORTED_IN_CONTAINER = "unsupported_in_container_seccomp"
ASLR_STATUS_DISABLED = "disabled"
ASLR_STATUS_APPLIED = "applied"
_CREDENTIAL_KEY_MARKERS = (
    "password", "secret", "credential", "apikey", "authorization",
    "bearer", "privatekey", "accesstoken", "refreshtoken",
)


def _contains_credential_key(value: object) -> bool:
    """Reject runner identities that would persist credential-like fields."""
    if isinstance(value, dict):
        for key, child in value.items():
            normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
            if (
                normalized == "token"
                or normalized.endswith("token")
                or any(marker in normalized for marker in _CREDENTIAL_KEY_MARKERS)
                or _contains_credential_key(child)
            ):
                return True
    elif isinstance(value, list):
        return any(_contains_credential_key(child) for child in value)
    return False

# Longhaul runner commands reserve ``chunk_seconds + 60`` at the external
# process boundary. Keep five minutes for log, crash, corpus, optional crash
# hash, and checkpoint readback so a final short chunk is recorded instead of
# being killed by the whole-Task deadline.
_CHUNK_TIMEOUT_OVERHEAD_S = 60
_CHUNK_RESULT_RESERVE_S = 300

# Sanitizer diagnostics may be written by short-lived libFuzzer fork workers.
# A missing capture marker must never turn a newly emitted crash input into a
# clean chunk.
_SANITIZER_LOG_CAPTURE_FAILED = "VULNAGENT_SANITIZER_LOG_CAPTURE_FAILED"


class IdentityConflictError(RuntimeError):
    """A checkpoint identity does not match the current campaign identity."""


def _validate_checkpoint_task_evidence(
    checkpoint: dict,
    evidence_items: object,
    *,
    expected_run_id: str,
    expected_task_id: str | None,
) -> list[str]:
    """Require each checkpoint chunk to have a matching Task Evidence chain."""
    try:
        items = list(evidence_items)  # type: ignore[arg-type]
    except TypeError:
        return ["longhaul_checkpoint_task_evidence_collection_invalid"]

    relevant_stages = {
        "longhaul_chunk", "longhaul_chunk_deferred",
        "research_turn_decision", "research_turn_action_started",
        "research_turn_observation",
    }
    stage_rows: dict[str, list[tuple[int, object, dict]]] = {}
    result_rows: dict[int, list[tuple[int, object, dict]]] = {}
    problems: list[str] = []
    for position, item in enumerate(items):
        data = getattr(item, "data", None)
        if not isinstance(data, dict):
            continue
        stage = data.get("stage")
        if stage not in relevant_stages or data.get("run_id") != expected_run_id:
            continue
        if expected_task_id is not None and getattr(item, "task_id", None) != expected_task_id:
            problems.append("longhaul_checkpoint_task_evidence_task_mismatch")
        stage_rows.setdefault(stage, []).append((position, item, data))
        if stage in {"longhaul_chunk", "longhaul_chunk_deferred"}:
            chunk_index = data.get("chunk_index")
            if type(chunk_index) is not int or chunk_index < 0:
                problems.append("longhaul_checkpoint_task_chunk_index_invalid")
                continue
            result_rows.setdefault(chunk_index, []).append((position, item, data))

    chunks = checkpoint.get("chunks")
    if not isinstance(chunks, list):
        return [*problems, "longhaul_checkpoint_task_chunk_list_invalid"]
    expected_indexes: set[int] = set()
    for index, saved in enumerate(chunks):
        label = f"longhaul_checkpoint_task_chunk_{index}"
        if not isinstance(saved, dict) or type(saved.get("index")) is not int or saved["index"] != index:
            problems.append(f"{label}_checkpoint_index_invalid")
            continue
        expected_indexes.add(index)
        rows = result_rows.get(index, [])
        if not rows:
            problems.append(f"{label}_evidence_missing")
            continue
        if len(rows) != 1:
            problems.append(f"{label}_evidence_duplicate")
            continue
        position, item, data = rows[0]
        expected_stage = (
            "longhaul_chunk_deferred"
            if saved.get("status") == CHUNK_DEFERRED_BUDGET
            else "longhaul_chunk"
        )
        if data.get("stage") != expected_stage:
            problems.append(f"{label}_evidence_stage_mismatch")
            continue
        field_pairs = (
            ("run_id", "run_id"),
            ("chunk_id", "chunk_id"),
            ("chunk_index", "index"),
            ("status", "status"),
            ("reason", "reason"),
            ("budget_consumed_seconds", "budget_consumed_seconds"),
            ("budget_remaining_seconds", "budget_remaining_seconds"),
            ("corpus_hash_before", "corpus_hash_before"),
        )
        if expected_stage == "longhaul_chunk_deferred":
            field_pairs += (("episode_id", "episode_id"),)
            if data.get("execution_state") != "deferred_before_action":
                problems.append(f"{label}_evidence_execution_state_mismatch")
        else:
            field_pairs += (
                ("operation_id", "operation_id"),
                ("decision_evidence_id", "decision_evidence_id"),
                ("episode_id", "episode_id"),
                ("spent_seconds", "spent_seconds"),
                ("ft_before", "ft_before"),
                ("ft_after", "ft_after"),
                ("cov_before", "cov_before"),
                ("cov_after", "cov_after"),
                ("execs_per_sec", "execs_per_sec"),
                ("corpus_hash_after", "corpus_hash_after"),
                ("crash_listing_status", "crash_listing_status"),
                ("crash_listing_error", "crash_listing_error"),
                ("log_sha256", "log_sha256"),
            )
        for evidence_key, checkpoint_key in field_pairs:
            expected_value = saved.get(checkpoint_key)
            if evidence_key in {"reason", "crash_listing_error"}:
                expected_value = str(expected_value or "")[:512]
            if data.get(evidence_key) != expected_value:
                problems.append(f"{label}_evidence_{evidence_key}_mismatch")
        if expected_stage == "longhaul_chunk":
            names = saved.get("new_crash_names")
            digests = saved.get("new_crash_sha256")
            crashes = data.get("new_crashes")
            if not isinstance(names, list) or not isinstance(digests, list) or not isinstance(crashes, list):
                problems.append(f"{label}_evidence_crashes_malformed")
            else:
                expected_crashes = [
                    {"name": name, "sha256": digest}
                    for name, digest in zip(names[:32], digests[:32])
                ]
                if (
                    data.get("new_crash_count") != len(names)
                    or data.get("new_crashes_truncated") is not (len(names) > 32)
                    or crashes != expected_crashes
                ):
                    problems.append(f"{label}_evidence_crashes_mismatch")
            artifact_digest = data.get("artifact_sha256")
            if artifact_digest is not None:
                artifact_path = getattr(item, "artifact_path", None)
                try:
                    actual_artifact_digest = hashlib.sha256(
                        Path(artifact_path).read_bytes(),
                    ).hexdigest() if isinstance(artifact_path, str) else ""
                except OSError:
                    actual_artifact_digest = ""
                if (
                    not isinstance(artifact_digest, str)
                    or re.fullmatch(r"[0-9a-f]{64}", artifact_digest) is None
                    or actual_artifact_digest != artifact_digest
                ):
                    problems.append(f"{label}_evidence_log_artifact_mismatch")

            operation_id = saved.get("operation_id")
            decision_id = saved.get("decision_evidence_id")
            result_id = getattr(item, "evidence_id", None)
            decisions = [
                row for row in stage_rows.get("research_turn_decision", [])
                if row[2].get("operation_id") == operation_id
            ]
            starts = [
                row for row in stage_rows.get("research_turn_action_started", [])
                if row[2].get("operation_id") == operation_id
            ]
            observations = [
                row for row in stage_rows.get("research_turn_observation", [])
                if row[2].get("operation_id") == operation_id
            ]
            if (
                not isinstance(operation_id, str)
                or not operation_id
                or not isinstance(decision_id, str)
                or len(decisions) != 1
                or getattr(decisions[0][1], "evidence_id", None) != decision_id
                or len(starts) != 1
                or starts[0][2].get("decision_evidence_id") != decision_id
                or len(observations) != 1
                or observations[0][2].get("result_evidence_id") != result_id
                or observations[0][2].get("decision_evidence_id") != decision_id
                or observations[0][2].get("actual_action") != saved.get("runner_invocations")
                or observations[0][2].get("result_status") != saved.get("status")
            ):
                problems.append(f"{label}_evidence_action_chain_mismatch")
            elif not (
                decisions[0][0] < starts[0][0] < position < observations[0][0]
            ):
                problems.append(f"{label}_evidence_action_order_mismatch")

    for chunk_index in result_rows.keys() - expected_indexes:
        problems.append(f"longhaul_checkpoint_task_chunk_{chunk_index}_evidence_unmatched")
    return list(dict.fromkeys(problems))


def validate_checkpoint_receipt_chain(
    receipts: object,
    checkpoint_path: str | Path,
    *,
    expected_run_id: str,
    initial_previous_sha256: str | None = None,
    task_evidence: object | None = None,
    expected_task_id: str | None = None,
) -> list[str]:
    """Validate Task receipts against one ordered Longhaul checkpoint history.

    Receipts are small Task Evidence projections, not copies of the checkpoint.
    This check proves the receipt chain is complete for the current invocation
    and that its final digest still identifies the durable checkpoint file.
    It does not by itself authorize a resume; ``load_and_verify`` remains the
    authority for checkpoint and mutable Runner state.
    """
    if not isinstance(receipts, (list, tuple)) or not receipts:
        return ["longhaul_checkpoint_receipts_missing"]

    def valid_digest(value: object, *, nullable: bool = False) -> bool:
        if nullable and value is None:
            return True
        return (
            isinstance(value, str)
            and re.fullmatch(r"[0-9a-f]{64}", value) is not None
        )

    problems: list[str] = []
    prior_digest = initial_previous_sha256
    pending_chunk: tuple[int, int] | None = None
    final: dict[str, object] | None = None
    final_checkpoint: dict | None = None
    for index, raw in enumerate(receipts):
        label = f"longhaul_checkpoint_receipt_{index}"
        if not isinstance(raw, dict):
            problems.append(f"{label}_malformed")
            continue
        receipt = raw
        if receipt.get("schema") != "longhaul-checkpoint-receipt/1":
            problems.append(f"{label}_schema_unsupported")
        if receipt.get("checkpoint_schema") != _CHECKPOINT_SCHEMA:
            problems.append(f"{label}_checkpoint_schema_unsupported")
        if (
            receipt.get("run_id") != expected_run_id
            or receipt.get("checkpoint_key") != "longhaul/longhaul_checkpoint.json"
        ):
            problems.append(f"{label}_identity_mismatch")
        digest = receipt.get("checkpoint_sha256")
        previous = receipt.get("previous_checkpoint_sha256")
        if not valid_digest(digest) or not valid_digest(previous, nullable=True):
            problems.append(f"{label}_digest_invalid")
        if previous != prior_digest:
            problems.append(f"{label}_chain_mismatch")

        state = receipt.get("state")
        count = receipt.get("completed_chunk_count")
        last_index = receipt.get("last_completed_chunk_index")
        in_progress_index = receipt.get("in_progress_chunk_index")
        operation_id = receipt.get("in_progress_operation_id")
        if (
            type(count) is not int or count < 0
            or (
                (count == 0 and last_index is not None)
                or (count > 0 and (type(last_index) is not int or last_index != count - 1))
            )
        ):
            problems.append(f"{label}_chunk_cursor_invalid")
        elif state == "action_in_progress":
            if (
                type(in_progress_index) is not int
                or in_progress_index != count
                or not isinstance(operation_id, str)
                or re.fullmatch(r"op-[0-9a-f]{32}", operation_id) is None
            ):
                problems.append(f"{label}_intent_invalid")
            elif pending_chunk is not None:
                problems.append(f"{label}_overlapping_intent")
            else:
                pending_chunk = (in_progress_index, count)
        elif state == "chunk_boundary":
            if in_progress_index is not None or operation_id is not None:
                problems.append(f"{label}_boundary_has_active_intent")
            if pending_chunk is not None:
                pending_index, before_count = pending_chunk
                if count != before_count + 1 or last_index != pending_index:
                    problems.append(f"{label}_completed_chunk_mismatch")
                pending_chunk = None
        else:
            problems.append(f"{label}_state_invalid")

        prior_digest = digest if valid_digest(digest) else prior_digest
        final = receipt

    if pending_chunk is not None:
        problems.append("longhaul_checkpoint_chain_ends_with_unknown_action")
    if final is None or final.get("state") != "chunk_boundary":
        problems.append("longhaul_checkpoint_final_boundary_missing")

    if final is not None and valid_digest(final.get("checkpoint_sha256")):
        try:
            raw_checkpoint = Path(checkpoint_path).read_bytes()
            actual_digest = hashlib.sha256(raw_checkpoint).hexdigest()
            checkpoint = json.loads(raw_checkpoint.decode("utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            problems.append("longhaul_checkpoint_final_unavailable")
        else:
            if actual_digest != final.get("checkpoint_sha256"):
                problems.append("longhaul_checkpoint_final_digest_mismatch")
            if not isinstance(checkpoint, dict):
                problems.append("longhaul_checkpoint_final_malformed")
            else:
                final_checkpoint = checkpoint
                saved_identity = checkpoint.get("identity")
                chunks = checkpoint.get("chunks")
                if (
                    checkpoint.get("schema") != _CHECKPOINT_SCHEMA
                    or not isinstance(saved_identity, dict)
                    or saved_identity.get("run_id") != expected_run_id
                    or checkpoint.get("in_progress_chunk") is not None
                    or not isinstance(chunks, list)
                    or len(chunks) != final.get("completed_chunk_count")
                    or (
                        chunks
                        and (
                            not isinstance(chunks[-1], dict)
                            or chunks[-1].get("index")
                            != final.get("last_completed_chunk_index")
                        )
                    )
                ):
                    problems.append("longhaul_checkpoint_final_state_mismatch")

    if task_evidence is not None:
        if final_checkpoint is None:
            problems.append("longhaul_checkpoint_task_evidence_checkpoint_unavailable")
        else:
            problems.extend(_validate_checkpoint_task_evidence(
                final_checkpoint,
                task_evidence,
                expected_run_id=expected_run_id,
                expected_task_id=expected_task_id,
            ))

    return list(dict.fromkeys(problems))


@dataclass(frozen=True, slots=True)
class CampaignIdentity:
    """Fingerprint bound to a checkpoint; resume refuses on any mismatch.

    All hashes are content hashes of the artifact they name. A resume that
    finds a different run / target / build tree / binary / harness / working
    corpus / read-only seed corpus / immutable execution image is a conflict,
    not a continuation.
    """

    run_id: str
    target_hash: str
    harness_hash: str
    build_binary_sha256: str
    corpus_hash: str
    build_tree_sha256: str = ""
    seed_corpus_hash: str = ""
    image_digest: str = ""
    task_id: str | None = None
    task_execution_started_at: str | None = None
    task_deadline_at: str | None = None
    requested_task_budget_seconds: int | None = None
    preparation_budget_seconds: int | None = None

    def to_dict(self) -> dict:
        return asdict(self)

    def matches(self, other: "CampaignIdentity") -> tuple[bool, str]:
        for field_name in (
            "run_id", "target_hash", "harness_hash", "build_binary_sha256",
            "build_tree_sha256", "corpus_hash", "seed_corpus_hash",
        ):
            a = getattr(self, field_name)
            b = getattr(other, field_name)
            if (not isinstance(a, str) or not a
                    or not isinstance(b, str) or not b):
                return False, f"{field_name} missing"
            if a != b:
                return False, f"{field_name} changed: {a[:16]} != {b[:16]}"
        for label, value in (("current", self.image_digest), ("saved", other.image_digest)):
            if not isinstance(value, str) or not value:
                return False, "image_digest missing"
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
                return False, f"image_digest {label} identity unavailable or invalid"
        if self.image_digest != other.image_digest:
            return False, "image_digest changed"
        for field_name in (
            "task_id", "task_execution_started_at", "task_deadline_at",
            "requested_task_budget_seconds", "preparation_budget_seconds",
        ):
            a = getattr(self, field_name)
            b = getattr(other, field_name)
            if a != b:
                if a is None or b is None:
                    return False, f"{field_name} missing"
                return False, f"{field_name} changed"
        return True, "ok"


@dataclass(frozen=True, slots=True)
class ChunkResult:
    """Structured, self-contained outcome of ONE executed chunk.

    Guide 3.B item 1: every field is filled even on the abnormal paths -- a
    runner failure, a missing log or a corrupt checkpoint must NEVER leave a
    required DTO field empty.  Empty-string / ``None`` values are an honest
    "not measured" (e.g. ``log_sha256=""`` when the log could not be read),
    never a fabricated digest.

    Attributes:
        run_id: unique run identity this chunk belongs to.
        chunk_id: stable chunk identity ``<run_id>/chunk-<index>``.
        index: chunk ordinal within the plan.
        episode_id: unique execution episode id for this chunk.
        log_path: container path of the real chunk log.
        log_sha256: content sha256 of the chunk log (``""`` if unreadable).
        exit_code: real target exit marker parsed from the wrapper output
            (``None`` when the marker was missing).
        status: one of the ``CHUNK_*`` labels above.
        reason: machine-readable detail (crash root cause key / exit code).
        spent_seconds: REAL wall seconds measured around the runner call.
        ft_before / ft_after: libFuzzer feature (edge) coverage before/after.
        cov_before / cov_after: libFuzzer edge count before/after.
        corpus_hash_before / corpus_hash_after: working-corpus content hash.
        budget_consumed_seconds: cumulative PLANNED budget consumed up to and
            including this chunk (prior chunks included).
        budget_remaining_seconds: planned budget left after this chunk.
    """

    run_id: str
    chunk_id: str
    index: int
    episode_id: str
    log_path: str
    log_sha256: str
    exit_code: int | None
    status: str
    reason: str = ""
    spent_seconds: int = 0
    ft_before: int | None = None
    ft_after: int | None = None
    cov_before: int | None = None
    cov_after: int | None = None
    corpus_hash_before: str = ""
    corpus_hash_after: str = ""
    budget_consumed_seconds: int = 0
    budget_remaining_seconds: int = 0
    executed_units: int | None = None
    executed_units_source: str | None = None
    executed_units_complete: bool = False
    #: libFuzzer-reported rate parsed from the same sealed chunk log.
    execs_per_sec: int | None = None
    new_crash_names: tuple = ()
    new_crash_sha256: tuple = ()
    command: str = ""
    #: Audit trail for the ASLR prefix actually applied to this chunk command.
    command_prefix: str = ""
    crash_listing_status: str = "complete"
    crash_listing_error: str = ""
    operation_id: str = ""
    decision_evidence_id: str | None = None
    runner_invocations: dict[str, object] | None = None


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _dir_hash(path: Path) -> str:
    """Hash a complete, stable directory snapshot or return unavailable.

    Relative paths are part of the identity, so equal filenames in different
    nested directories cannot alias. Entry symlinks, special files,
    traversal/read errors, and files/directories that change while being read
    make the identity unavailable; a partial digest must never authorize
    checkpoint resume.
    """
    try:
        root = path.expanduser().resolve(strict=True)
        root_stat = root.stat(follow_symlinks=False)
        if not stat.S_ISDIR(root_stat.st_mode):
            return ""
    except (OSError, RuntimeError, ValueError):
        return ""

    digest = hashlib.sha256()

    def path_stat_key(item: os.stat_result) -> tuple[int, int, int, int, int, int]:
        return (
            item.st_dev,
            item.st_ino,
            item.st_size,
            item.st_mtime_ns,
            item.st_ctime_ns,
            item.st_mode,
        )

    def opened_file_key(item: os.stat_result) -> tuple[int, int, int, int, int]:
        # Windows may report different ctime semantics for stat(path) and
        # fstat(fd) (creation time vs. change time). Compare stable object and
        # content metadata across APIs; compare ctime between path snapshots.
        return (
            item.st_dev,
            item.st_ino,
            item.st_size,
            item.st_mtime_ns,
            item.st_mode,
        )

    def open_handle_key(item: os.stat_result) -> tuple[int, int, int, int, int, int]:
        return (*opened_file_key(item), item.st_ctime_ns)

    def visit(directory: Path) -> bool:
        try:
            directory_before = directory.stat(follow_symlinks=False)
            if not stat.S_ISDIR(directory_before.st_mode):
                return False
            with os.scandir(directory) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name)

            for entry in entries:
                entry_path = Path(entry.path)
                # DirEntry may return zero inode/device fields on Windows;
                # Path.stat supplies a stable before/after path snapshot.
                before = entry_path.stat(follow_symlinks=False)
                if stat.S_ISLNK(before.st_mode):
                    return False
                if stat.S_ISDIR(before.st_mode):
                    if not visit(entry_path):
                        return False
                    continue
                if not stat.S_ISREG(before.st_mode):
                    return False

                relative = entry_path.relative_to(root).as_posix().encode(
                    "utf-8", "surrogateescape",
                )
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                descriptor = os.open(entry.path, flags)
                with os.fdopen(descriptor, "rb") as stream:
                    opened = os.fstat(stream.fileno())
                    if opened_file_key(before) != opened_file_key(opened):
                        return False
                    file_digest = hashlib.sha256()
                    size = 0
                    while block := stream.read(1024 * 1024):
                        size += len(block)
                        file_digest.update(block)
                    opened_after = os.fstat(stream.fileno())
                    if (
                        open_handle_key(opened) != open_handle_key(opened_after)
                        or size != opened.st_size
                    ):
                        return False

                after = entry_path.stat(follow_symlinks=False)
                if (
                    path_stat_key(before) != path_stat_key(after)
                    or size != before.st_size
                ):
                    return False
                digest.update(len(relative).to_bytes(8, "big"))
                digest.update(relative)
                digest.update(size.to_bytes(8, "big"))
                digest.update(file_digest.digest())

            directory_after = directory.stat(follow_symlinks=False)
            return path_stat_key(directory_before) == path_stat_key(directory_after)
        except (OSError, RuntimeError, ValueError):
            return False

    return digest.hexdigest() if visit(root) else ""


def directory_sha256(path: str | Path) -> str:
    """Return a stable content digest for a complete directory tree.

    This public helper shares the same symlink-rejecting, mutation-detecting
    implementation used by campaign identity checks. An empty result means
    the tree could not be proven stable and must not authorize recovery.
    """
    return _dir_hash(Path(path))


def identity_from_paths(
    *,
    run_id: str,
    target_hash: str,
    harness_dir: str | Path,
    build_dir: str | Path,
    build_binary_path: str | Path,
    working_corpus_dir: str | Path,
    seed_corpus_dir: str | Path,
    image_digest: str = "",
    task_id: str | None = None,
    task_execution_started_at: str | None = None,
    task_deadline_at: str | None = None,
    requested_task_budget_seconds: int | None = None,
    preparation_budget_seconds: int | None = None,
) -> CampaignIdentity:
    """Build a complete campaign identity from its execution inputs.

    Both the entire build tree and the exact seed corpus are hashed in addition
    to the existing target, harness, binary and mutable working corpus. The
    immutable local Docker image ID is captured separately. If an input
    directory cannot be read as a stable tree, or the image ID is unavailable,
    `CampaignIdentity.matches` refuses to authorize resume.
    """
    hdir = Path(harness_dir)
    harness_hash = _dir_hash(hdir)
    bb = Path(build_binary_path)
    try:
        build_sha = _sha256_bytes(bb.read_bytes()) if bb.is_file() else ""
    except OSError:
        build_sha = ""
    return CampaignIdentity(
        run_id=run_id,
        target_hash=target_hash,
        harness_hash=harness_hash,
        build_binary_sha256=build_sha,
        build_tree_sha256=_dir_hash(Path(build_dir)),
        corpus_hash=_dir_hash(Path(working_corpus_dir)),
        seed_corpus_hash=_dir_hash(Path(seed_corpus_dir)),
        image_digest=image_digest,
        task_id=task_id,
        task_execution_started_at=task_execution_started_at,
        task_deadline_at=task_deadline_at,
        requested_task_budget_seconds=requested_task_budget_seconds,
        preparation_budget_seconds=preparation_budget_seconds,
    )


def _result_from_saved(data: dict) -> ChunkResult:
    """Rebuild a :class:`ChunkResult` from a checkpoint dict tolerantly.

    A missing / stale field degrades to an honest default (``""`` / ``None``)
    instead of raising -- a corrupt checkpoint must never crash the resume
    bookkeeping.
    """
    ec = data.get("exit_code")
    raw_units = data.get("executed_units")
    executed_units = (
        raw_units if type(raw_units) is int and raw_units >= 0 else None
    )
    raw_execs_per_sec = data.get("execs_per_sec")
    execs_per_sec = (
        raw_execs_per_sec
        if type(raw_execs_per_sec) is int and raw_execs_per_sec >= 0
        else None
    )
    return ChunkResult(
        run_id=str(data.get("run_id", "")),
        chunk_id=str(data.get("chunk_id", "")),
        index=int(data.get("index", -1)),
        episode_id=str(data.get("episode_id", "")),
        log_path=str(data.get("log_path", "")),
        log_sha256=str(data.get("log_sha256", "")),
        exit_code=int(ec) if isinstance(ec, int) else None,
        status=str(data.get("status", "unknown")),
        reason=str(data.get("reason", "")),
        spent_seconds=int(data.get("spent_seconds", 0) or 0),
        ft_before=data.get("ft_before"),
        ft_after=data.get("ft_after"),
        cov_before=data.get("cov_before"),
        cov_after=data.get("cov_after"),
        corpus_hash_before=str(data.get("corpus_hash_before", "")),
        corpus_hash_after=str(data.get("corpus_hash_after", "")),
        budget_consumed_seconds=int(data.get("budget_consumed_seconds", 0) or 0),
        budget_remaining_seconds=int(data.get("budget_remaining_seconds", 0) or 0),
        executed_units=executed_units,
        executed_units_source=(
            str(data["executed_units_source"])
            if isinstance(data.get("executed_units_source"), str) else None
        ),
        executed_units_complete=(
            data.get("executed_units_complete") is True and executed_units is not None
        ),
        execs_per_sec=execs_per_sec,
        new_crash_names=tuple(data.get("new_crash_names") or ()),
        new_crash_sha256=tuple(data.get("new_crash_sha256") or ()),
        command=str(data.get("command", "")),
        command_prefix=str(data.get("command_prefix", "")),
        crash_listing_status=str(data.get("crash_listing_status", "complete")),
        crash_listing_error=str(data.get("crash_listing_error", "")),
        operation_id=(
            str(data["operation_id"])
            if isinstance(data.get("operation_id"), str) else ""
        ),
        decision_evidence_id=(
            str(data["decision_evidence_id"])
            if isinstance(data.get("decision_evidence_id"), str) else None
        ),
        runner_invocations=(
            dict(data["runner_invocations"])
            if isinstance(data.get("runner_invocations"), dict) else None
        ),
    )


def _atomic_write_checkpoint(path: Path, payload: bytes) -> None:
    """Durably replace a checkpoint without exposing a partial JSON file.

    The temporary file is created beside the destination so ``os.replace``
    remains a same-volume atomic rename. File contents are flushed before
    replacement; on POSIX, the containing directory is synced afterwards so
    the rename itself survives a host crash where directory fsync is
    supported. A failure before replacement leaves the previous checkpoint
    untouched. A post-replacement directory-sync failure is surfaced so the
    caller cannot emit a success receipt for an unconfirmed durability state.
    """
    path = Path(path)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent,
    )
    temporary_path = Path(temporary_name)
    replaced = False
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_path, path)
        replaced = True
        if os.name != "nt" and hasattr(os, "O_DIRECTORY"):
            directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    except BaseException:
        if not replaced:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                logger.warning(
                    "unable to remove incomplete checkpoint staging file %s",
                    temporary_path,
                )
        raise


class LonghaulCampaign:
    """Execute a :class:`~vulnagent.fuzz.longhaul.LonghaulPlan` as checkpoints."""

    def __init__(
        self,
        runner,
        binary_name: str,
        *,
        plan: LonghaulPlan,
        working_corpus_dir: str = "/workspace/corpus/",
        seed_corpus_dir: str = "/workspace/seed_corpus/",
        crash_dir: str = "/workspace/crashes/",
        max_len: int | None = None,
        dict_path: str | None = None,
        run_id: str = "",
        command_prefix: str = "",
        container_backed: bool = True,
    ) -> None:
        self.runner = runner
        if not re.fullmatch(r"[A-Za-z0-9_.+-]+", binary_name):
            raise ValueError("binary_name must be a simple executable filename")
        if command_prefix not in ("", _DISABLE_ASLR_PREFIX):
            raise ValueError(
                f"command_prefix must be empty or {_DISABLE_ASLR_PREFIX!r}")
        self.binary_name = binary_name
        #: The prefix the caller asked for, kept for the audit trail even when
        #: it cannot be applied.
        self.requested_command_prefix = command_prefix
        if not command_prefix:
            self.command_prefix_status = ASLR_STATUS_DISABLED
        elif container_backed:
            self.command_prefix_status = ASLR_UNSUPPORTED_IN_CONTAINER
        else:
            self.command_prefix_status = ASLR_STATUS_APPLIED
        #: Only the prefix that actually executes is part of the identity and
        #: of every emitted command; an unsupported request adds no prefix.
        self.command_prefix = (
            command_prefix
            if self.command_prefix_status == ASLR_STATUS_APPLIED else ""
        )
        self.plan = plan
        self.working_corpus_dir = working_corpus_dir
        self.seed_corpus_dir = seed_corpus_dir
        self.crash_dir = crash_dir
        self.max_len = max_len
        self.dict_path = dict_path
        self.run_id = run_id
        #: Why this campaign stopped (``stall`` / ``budget_exhausted`` /
        #: ``merge_invariant_violated``); ``""`` means no terminal decision was
        #: observed, never ``completed``.
        self.stop_reason: str = ""
        #: Last scheduled merge record (units before/after) for evidence.
        self.last_merge: dict[str, object] | None = None
        #: Every scheduled merge record this run observed, in order.
        self.merge_history: list[dict[str, object]] = []
        #: Chunks the wall clock shortened / never ran (terminal-stop evidence).
        self.truncated_chunks: list[int] = []
        self.deferred_chunks: list[int] = []

    def _execution_config_snapshot(self) -> dict[str, object]:
        """Return the bounded, JSON-safe command and runner configuration.

        The admitted ``total_seconds`` is retained for audit but excluded from
        the compatibility fingerprint so a resume can extend its budget. Every
        other plan setting, executable name, effective path, and runner
        identity is pinned. The adapter must expose a stable, JSON-safe
        identity; a runner type alone cannot prove image/resource settings.
        """
        plan_config = asdict(self.plan)
        # The campaign constructor supplies the effective paths used by the
        # command builder, so the declarative defaults are replaced here.
        for key in ("working_corpus_dir", "seed_corpus_dir", "crash_dir"):
            plan_config.pop(key, None)
        identity_provider = getattr(self.runner, "checkpoint_identity", None)
        if not callable(identity_provider):
            raise IdentityConflictError(
                "refusing Longhaul checkpoint: runner adapter does not expose "
                "checkpoint identity")
        try:
            runner_identity = identity_provider()
            if not isinstance(runner_identity, dict) or not runner_identity:
                raise ValueError("identity must be a non-empty JSON object")
            runner_identity = json.loads(json.dumps(
                runner_identity,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ))
            if _contains_credential_key(runner_identity):
                raise ValueError("identity contains a credential-like field")
        except Exception as exc:  # noqa: BLE001 - fail closed on opaque adapters
            raise IdentityConflictError(
                "refusing Longhaul checkpoint: runner checkpoint identity is "
                "unavailable, unsafe, or not JSON-safe") from exc
        payload: dict[str, object] = {
            "schema": "libfuzzer-longhaul-config/1",
            "binary_name": self.binary_name,
            "plan": plan_config,
            "effective_paths": {
                "working_corpus_dir": self.working_corpus_dir,
                "seed_corpus_dir": self.seed_corpus_dir,
                "crash_dir": self.crash_dir,
            },
            "runner_type": (
                f"{type(self.runner).__module__}.{type(self.runner).__qualname__}"
            ),
            "runner_identity": runner_identity,
            # Part of the execution identity: a resume that flips the ASLR
            # prefix is a different execution configuration and must be refused.
            "command_prefix": self.command_prefix,
            "command_prefix_status": self.command_prefix_status,
        }
        try:
            canonical = json.dumps(
                payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("ascii")
        except (TypeError, ValueError, UnicodeError) as exc:
            raise IdentityConflictError(
                "refusing Longhaul checkpoint: execution configuration is not "
                "canonical JSON") from exc
        if len(canonical) > _EXECUTION_CONFIG_MAX_BYTES:
            raise IdentityConflictError(
                "refusing Longhaul checkpoint: execution configuration exceeds "
                f"the {_EXECUTION_CONFIG_MAX_BYTES}-byte limit")
        # Round-trip so the persisted object is precisely the canonical JSON
        # representation that is fingerprinted and compared during recovery.
        return json.loads(canonical.decode("ascii"))

    @staticmethod
    def _fingerprint_execution_config(
        snapshot: dict[str, object],
    ) -> str:
        normalized_snapshot = LonghaulCampaign._execution_config_compatibility_snapshot(
            snapshot)
        canonical = json.dumps(
            normalized_snapshot,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
        return hashlib.sha256(canonical).hexdigest()

    @staticmethod
    def _execution_config_compatibility_snapshot(
        snapshot: dict[str, object],
    ) -> dict[str, object]:
        """Remove only the extendable campaign budget from config identity."""
        normalized = dict(snapshot)
        plan = snapshot.get("plan")
        if isinstance(plan, dict):
            normalized_plan = dict(plan)
            normalized_plan.pop("total_seconds", None)
            normalized["plan"] = normalized_plan
        return normalized

    def _execution_config_sha256(self) -> str:
        """Fingerprint the bounded command, chunk policy, and runner settings."""
        snapshot = self._execution_config_snapshot()
        return self._fingerprint_execution_config(snapshot)

    # ------------------------------------------------------------------
    # small robust probes (never raise; degrade to honest empty values)
    # ------------------------------------------------------------------

    def _chunk_log_path(self, index: int) -> str:
        return f"/workspace/rounds/chunk_{index}.log"

    def _read_log(self, index: int) -> tuple[str, str]:
        """Return ``(log_text, error)``.  A missing / corrupt / unreadable
        log is returned as ``("", "log_unreadable:...")`` -- the chunk then
        classifies as ``no_log`` instead of crashing the campaign."""
        try:
            return self.runner.read_file(self._chunk_log_path(index)), ""
        except Exception as exc:  # noqa: BLE001 - defensive; log IO must not kill
            logger.warning("chunk %d log unreadable: %s", index, exc)
            return "", f"log_unreadable:{type(exc).__name__}"

    def _list_crashes(self) -> tuple[list[str] | None, str]:
        try:
            return sorted(set(self.runner.list_crash_files())), ""
        except Exception as exc:  # noqa: BLE001
            logger.warning("crash listing failed: %s", exc)
            # None means the observation is unknown. Returning [] here would
            # make old crash files appear to be newly discovered next chunk.
            return None, f"{type(exc).__name__}:{exc}"

    def _hash_crash_files(
        self, names: list[str],
    ) -> tuple[dict[str, str], str]:
        """Hash listed crash inputs; incomplete hashes remain explicitly unknown."""
        hashes: dict[str, str] = {}
        try:
            for offset in range(0, len(names), 64):
                batch = names[offset:offset + 64]
                quoted = " ".join(shlex.quote(name) for name in batch)
                result = self.runner.run_shell(
                    f"cd /workspace/crashes && sha256sum {quoted} 2>/dev/null; true",
                    timeout_s=60,
                )
                for line in (result.stdout or "").splitlines():
                    parts = line.split(maxsplit=1)
                    if len(parts) != 2:
                        continue
                    digest, raw_name = parts
                    filename = Path(raw_name.lstrip("*\\")).name
                    if (re.fullmatch(r"[0-9a-f]{64}", digest)
                            and filename in batch):
                        hashes[filename] = digest
        except Exception as exc:  # noqa: BLE001 - unknown hash, never invent one
            logger.warning("crash input hash probe failed: %s", type(exc).__name__)
            return {name: hashes.get(name, "") for name in names}, type(exc).__name__
        return {name: hashes.get(name, "") for name in names}, ""

    def _probe_corpus_hash(self) -> str:
        """Content hash of the working corpus through the runner port.

        Never raises: a failed probe returns ``""`` (honest "not measured"),
        never a fabricated digest.
        """
        try:
            res = self.runner.run_shell(
                "find /workspace/corpus -type f -print0 2>/dev/null | sort -z | "
                "xargs -0 sha256sum 2>/dev/null | sha256sum 2>/dev/null | "
                "awk '{print $1}'; true",
                timeout_s=60,
            )
            out = (res.stdout or "").strip()
            return out.split()[0] if out.split() else ""
        except Exception as exc:  # noqa: BLE001
            logger.warning("corpus hash probe failed: %s", exc)
            return ""

    # ------------------------------------------------------------------

    def _corpus_unit_count(self) -> int | None:
        """Count working-corpus entries through the runner.

        ``None`` means unmeasured: an unreadable count is never reported as 0.
        """
        try:
            result = self.runner.run_shell(
                f"find {shlex.quote(self.working_corpus_dir)} -maxdepth 1 "
                "-type f 2>/dev/null | wc -l",
                timeout_s=60,
            )
        except Exception as exc:  # noqa: BLE001 - unknown count, never 0
            logger.warning("corpus unit count failed: %s", exc)
            return None
        tokens = (getattr(result, "stdout", "") or "").split()
        try:
            return int(tokens[-1]) if tokens else None
        except ValueError:
            return None

    def _unit_names(self, directory: str) -> set[str] | None:
        """Return the unit filenames directly under ``directory``.

        libFuzzer names each corpus unit by a hash of its bytes, so the
        filename set is a recomputable watermark: two snapshots can be diffed
        to attribute exactly which units a merge added. ``None`` means the
        listing could not be measured -- callers must fall back to counting
        and must not treat an unavailable listing as "nothing changed".
        """
        try:
            result = self.runner.run_shell(
                f"find {shlex.quote(directory)} -maxdepth 1 -type f "
                "-printf '%f\\n' 2>/dev/null | sort",
                timeout_s=60,
            )
        except Exception as exc:  # noqa: BLE001 - unknown listing, never empty
            logger.warning("unit listing failed for %s: %s", directory, exc)
            return None
        text = getattr(result, "stdout", "") or ""
        names = {line.strip() for line in text.splitlines() if line.strip()}
        return names or None

    def _corpus_unit_names(self) -> set[str] | None:
        """Filenames in the writable working corpus, or ``None`` if unknown."""
        return self._unit_names(self.working_corpus_dir)

    def _seed_unit_names(self) -> set[str] | None:
        """Filenames in the read-only seed corpus, or ``None`` if unknown."""
        return self._unit_names(self.seed_corpus_dir)

    def _seed_unit_digests(self) -> set[str] | None:
        """SHA1 digests of the read-only seed corpus, or ``None`` if unknown.

        libFuzzer names every corpus unit by the SHA1 of its bytes, so a merge
        that pulls a seed unit into the working corpus renames it to that digest
        and the filename alone can never match the seed listing. These digests
        are the recomputable proof that growth came from the read-only seed
        corpus rather than from an unexpected writer.
        """
        try:
            result = self.runner.run_shell(
                f"find {shlex.quote(self.seed_corpus_dir)} -maxdepth 1 -type f "
                "-exec sha1sum {} + 2>/dev/null",
                timeout_s=120,
            )
        except Exception as exc:  # noqa: BLE001 - unknown digests, never empty
            logger.warning(
                "seed digest listing failed for %s: %s",
                self.seed_corpus_dir, exc,
            )
            return None
        text = getattr(result, "stdout", "") or ""
        digests: set[str] = set()
        for line in text.splitlines():
            value = line.strip().split(" ")[0].lower()
            if re.fullmatch(r"[0-9a-f]{40}", value):
                digests.add(value)
        return digests or None

    def _run_scheduled_merge(self, index: int) -> str:
        """Run one scheduled ``-merge=1``; return ``""`` or the stop reason.

        A merge minimises the working corpus, so it must never ADD units. The
        only sanctioned growth is libFuzzer pulling coverage-increasing units
        out of the READ-ONLY seed corpus, and that is attributable: libFuzzer
        renames each relocated unit to its content SHA1, so a new filename is
        accepted only when it exists in the seed listing or matches a seed
        content digest. That case records ``merge_invariant_observed_writes``
        and continues. Any new unit that cannot be attributed stays a hard
        ``merge_invariant_violated`` stop -- the guard is narrowed, never
        removed.
        """
        before_names = self._corpus_unit_names()
        units_before = (
            len(before_names) if before_names is not None
            else self._corpus_unit_count()
        )

        def record(reason: str) -> str:
            """Append the measured merge record, then return the stop reason."""
            if self.last_merge is not None:
                self.merge_history.append(dict(self.last_merge))
            return reason

        binary = f"/workspace/build/{self.binary_name}"
        command = build_merge_cmd(
            binary, self.working_corpus_dir, self.seed_corpus_dir)
        try:
            self.runner.run_shell(command, timeout_s=600)
        except Exception as exc:  # noqa: BLE001 - a failed merge is recorded
            logger.warning("corpus merge after chunk %d failed: %s", index, exc)
            self.last_merge = {
                "index": index, "status": "runner_failed",
                "units_before": units_before, "units_after": None,
            }
            return record("")
        after_names = self._corpus_unit_names()
        units_after = (
            len(after_names) if after_names is not None
            else self._corpus_unit_count()
        )
        self.last_merge = {
            "index": index, "status": "complete",
            "units_before": units_before, "units_after": units_after,
        }
        if before_names is not None and after_names is not None:
            new_units = after_names - before_names
            seed_names = self._seed_unit_names() if new_units else None
            seed_digests = (
                self._seed_unit_digests() if new_units else None
            )
            attributed: set[str] = set()
            sources: list[str] = []
            if seed_names is not None:
                attributed |= new_units & seed_names
                sources.append("seed_name")
            if seed_digests is not None:
                attributed |= new_units & seed_digests
                sources.append("content_sha1")
            unattributed = new_units - attributed
            self.last_merge.update({
                "new_units": len(new_units),
                "attributed_units": len(attributed),
                "unattributed_units": len(unattributed),
                "attribution_source": "+".join(sources) or "unavailable",
            })
            if unattributed:
                self.last_merge["status"] = "merge_invariant_violated"
                logger.error(
                    "corpus merge invariant violated after chunk %d: %d "
                    "unattributed new unit(s) (before=%d after=%d)",
                    index, len(unattributed), units_before, units_after,
                )
                return record(MergeInvariantError.code)
            if new_units:
                # Sanctioned: the merge pulled coverage increases out of the
                # read-only seed corpus. Explicitly recorded, not waved through.
                self.last_merge["status"] = "merge_invariant_observed_writes"
                logger.info(
                    "corpus merge after chunk %d added %d seed-attributed unit(s)",
                    index, len(attributed),
                )
            return record("")
        # No recomputable watermark: the count-only guard decides, unchanged.
        self.last_merge["attribution_source"] = "count_fallback"
        if units_before is None or units_after is None:
            # An unmeasured count can neither prove growth nor stability.
            self.last_merge["status"] = "units_unavailable"
            return record("")
        try:
            enforce_merge_invariant(units_before, units_after)
        except MergeInvariantError as exc:
            logger.error(
                "corpus merge invariant violated after chunk %d: %s", index, exc)
            self.last_merge["status"] = "merge_invariant_violated"
            return record(exc.code)
        return record("")

    # ------------------------------------------------------------------

    def _chunk_cmd(self, chunk: Chunk, *, resume: bool) -> str:
        binary = f"/workspace/build/{self.binary_name}"
        chunk_seed = (
            (self.plan.random_seed + chunk.index) & 0x7FFFFFFF
            if self.plan.random_seed is not None else None
        )
        cmd = build_libfuzzer_cmd(
            self.plan,
            binary=binary,
            seed_corpus_dir=self.seed_corpus_dir,
            working_corpus_dir=self.working_corpus_dir,
            crash_dir=self.crash_dir,
            chunk_seconds=chunk.duration_seconds,
            resume=resume,
            seed=chunk_seed,
        )
        diagnostic_dir_prefix = (
            f"/workspace/rounds/chunk_{chunk.index}_sanitizer."
        )
        chunk_log = self._chunk_log_path(chunk.index)
        command_prefix = f"{self.command_prefix} " if self.command_prefix else ""
        return (
            "mkdir -p /workspace/rounds "
            f"{shlex.quote(self.working_corpus_dir)} "
            f"{shlex.quote(self.crash_dir)}; "
            f"diagnostic_dir=$(mktemp -d "
            f"{shlex.quote(diagnostic_dir_prefix)}XXXXXX) "
            "|| exit 73; "
            # libFuzzer removes its private fork-job directory at shutdown.
            # Send sanitizer reports to this chunk's persistent workspace so
            # the post-run readback does not race that cleanup.
            "asan_options=$(printf '%s' \"${ASAN_OPTIONS-}\" | "
            "sed -E 's/(^|:)log_path=[^:]*//g; s/::+/:/g; s/^:|:$//g'); "
            "ubsan_options=$(printf '%s' \"${UBSAN_OPTIONS-}\" | "
            "sed -E 's/(^|:)log_path=[^:]*//g; s/::+/:/g; s/^:|:$//g'); "
            "if [ -n \"$asan_options\" ]; then asan_options=\"$asan_options:\"; fi; "
            "if [ -n \"$ubsan_options\" ]; then ubsan_options=\"$ubsan_options:\"; fi; "
            "asan_options=\"${asan_options}log_path=$diagnostic_dir/asan\"; "
            "ubsan_options=\"${ubsan_options}log_path=$diagnostic_dir/ubsan\"; "
            f"ASAN_OPTIONS=\"$asan_options\" UBSAN_OPTIONS=\"$ubsan_options\" "
            f"{command_prefix}{cmd} "
            f"> {shlex.quote(chunk_log)} 2>&1; "
            f"rc=$?; echo chunk_{chunk.index}_exit=$rc; "
            f"find \"$diagnostic_dir\" -type f -print | sort | "
            "while IFS= read -r diagnostic_log; do "
            "printf '\\n--- sanitizer report: %s ---\\n' "
            "\"${diagnostic_log##*/}\" "
            f">> {shlex.quote(chunk_log)} "
            f"|| echo {_SANITIZER_LOG_CAPTURE_FAILED}:report_header_failed "
            f">> {shlex.quote(chunk_log)}; "
            f"cat \"$diagnostic_log\" >> {shlex.quote(chunk_log)} "
            f"|| echo {_SANITIZER_LOG_CAPTURE_FAILED}:report_read_failed "
            f">> {shlex.quote(chunk_log)}; "
            # Keep one durable copy in the sealed chunk log, not an unbounded
            # duplicate under the task workspace for every campaign chunk.
            ": > \"$diagnostic_log\" || echo "
            f"{_SANITIZER_LOG_CAPTURE_FAILED}:report_clear_failed "
            f">> {shlex.quote(chunk_log)}; done; "
            f"if [ $rc -eq 1 ] || [ $rc -eq 77 ]; then exit 0; fi; exit $rc"
        )

    @staticmethod
    def _classify(*, log_text: str, log_read_error: str, code: int | None,
                  run_error: str, failure_kind: str) -> tuple[str, str]:
        """Map one raw run to its mutually-exclusive terminal status.

        Order matters:
        1. a runner-layer failure (docker timeout / OOM / env) is NEVER clean;
        2. incomplete sanitizer-log capture is ``no_log`` even when one
           partial report contains a fault signature; unseen reports could
           change attribution, so the partial set cannot promote a candidate;
        3. a complete sanitizer fault is a real target crash -- even if the
           wrapper exit code looks mundane;
        4. a missing / unreadable log with NO other evidence is ``no_log`` --
           but a REAL nonzero exit code is never swallowed by a missing log;
        5. the exit code itself decides timeout / signal / env failure / clean.
        """
        if run_error:
            if failure_kind == RunVerdict.TIMEOUT:
                return CHUNK_TIMEOUT, run_error
            return CHUNK_FAILED, run_error
        if _SANITIZER_LOG_CAPTURE_FAILED in log_text:
            return CHUNK_NO_LOG, "sanitizer_log_capture_incomplete"
        if crash_signature.detect_sanitizer_fault(log_text) is not None:
            return CHUNK_TARGET_CRASH, crash_signature.crash_root_cause_key(log_text)
        if log_read_error or (not log_text and code in (None, 0, 77)):
            # missing evidence of a completed fuzz block. A nonzero exit code
            # falls through to the exit-code branch below (never here).
            return CHUNK_NO_LOG, log_read_error or "empty_chunk_log"
        if code is None:
            return CHUNK_FAILED, "no_exit_marker"
        if code in (0, 77):
            return CHUNK_CLEAN, "ok"
        if code in (124, 143):
            return CHUNK_TIMEOUT, f"target_exit_{code}"
        if code == 137:
            return CHUNK_FAILED, "oom_killed_137"
        if code in _SIGNAL_EXIT_CODES:
            return CHUNK_SIGNAL_EXIT, f"target_exit_{code}_signal"
        return CHUNK_FAILED, f"target_exit_{code}"

    def execute_chunk(self, chunk: Chunk, *, resume: bool,
                      known_crashes: set[str],
                      corpus_hash_before: str = "",
                      ft_before: int | None = None,
                      budget_consumed_before: int = 0,
                      episode_id: str | None = None) -> ChunkResult:
        """Run ONE chunk, parse its log, diff crashes, return the measured result.

        NEVER raises on runner / log / corpus / crash-listing IO problems:
        every degradation becomes an explicit chunk status.
        """
        episode_id = episode_id or new_episode_id()
        log_path = self._chunk_log_path(chunk.index)
        chunk_id = f"{self.run_id}/chunk-{chunk.index}"
        cmd = self._chunk_cmd(chunk, resume=resume)

        run_error = ""
        failure_kind = ""
        outcome: ExecResult | None = None
        t0 = time.monotonic()
        try:
            outcome = self.runner.run_shell(cmd, timeout_s=chunk.duration_seconds + 60)
        except EpisodeExecutionError as exc:
            if exc.failure_kind == RunVerdict.CANCELLED:
                # Cancellation is a Task-level stop signal, not a recoverable
                # chunk error. Do not issue log/crash/corpus readback Runner
                # calls after the caller has cancelled this operation.
                raise
            failure_kind = exc.failure_kind
            run_error = f"runner:{failure_kind}:{exc}"
            logger.warning("chunk %d runner failed: %s", chunk.index, exc)
        except Exception as exc:  # noqa: BLE001 - transport failure = failed chunk
            run_error = f"runner_error:{type(exc).__name__}"
            logger.warning("chunk %d runner failed: %s", chunk.index, exc)
        spent_seconds = int(round(time.monotonic() - t0))

        # Read the log even when the runner failed (a timeout often leaves a
        # partial log worth classifying). Missing log -> explicit NO_LOG.
        log_text, log_read_error = self._read_log(chunk.index)

        marker = re.search(rf"^chunk_{chunk.index}_exit=(\d+)\s*$",
                           (outcome.stdout if outcome is not None else "") or "",
                           flags=re.MULTILINE)
        code = int(marker.group(1)) if marker else None

        status, reason = self._classify(
            log_text=log_text, log_read_error=log_read_error, code=code,
            run_error=run_error, failure_kind=failure_kind)

        parsed = parse_round_log(log_text)
        crash_files, crash_listing_error = self._list_crashes()
        if crash_files is None:
            new_crashes: list[str] = []
            crash_listing_status = "unavailable"
        else:
            new_crashes = sorted(set(crash_files) - known_crashes)
            known_crashes.update(new_crashes)
            crash_listing_status = "complete"

        # A new libFuzzer artifact without a sanitizer trace is useful evidence
        # but cannot support a clean result. In particular, forked children may
        # emit the only fault trace; losing that log must stop the campaign as
        # incomplete instead of silently downgrading the crash to clean.
        if status == CHUNK_CLEAN and new_crashes:
            status = CHUNK_NO_LOG
            reason = "new_crash_inputs_without_sanitizer_trace"

        # Bind each new input to content identity. A failed read remains
        # unknown; the chunk may finish, but a later resume will refuse it.
        crash_hashes, _ = self._hash_crash_files(new_crashes)
        crash_sha = [crash_hashes.get(name, "") for name in new_crashes]

        corpus_hash_after = self._probe_corpus_hash()
        budget_consumed = budget_consumed_before + chunk.duration_seconds
        budget_remaining = max(0, self.plan.total_seconds - budget_consumed)

        return ChunkResult(
            run_id=self.run_id, chunk_id=chunk_id,
            index=chunk.index, episode_id=episode_id,
            log_path=log_path,
            log_sha256=_sha256_bytes(log_text.encode("utf-8", "surrogateescape"))
            if log_text else "",
            exit_code=code, status=status, reason=reason,
            spent_seconds=spent_seconds,
            executed_units=parsed.executed,
            executed_units_source=parsed.execution_count_source,
            executed_units_complete=parsed.execution_count_complete,
            execs_per_sec=parsed.execs_per_sec,
            ft_before=ft_before, ft_after=parsed.ft,
            cov_before=None, cov_after=parsed.cov,
            corpus_hash_before=corpus_hash_before,
            corpus_hash_after=corpus_hash_after,
            budget_consumed_seconds=budget_consumed,
            budget_remaining_seconds=budget_remaining,
            new_crash_names=tuple(new_crashes),
            new_crash_sha256=tuple(crash_sha),
            command=cmd,
            command_prefix=self.command_prefix,
            crash_listing_status=crash_listing_status,
            crash_listing_error=crash_listing_error,
        )

    def _deferred_result(self, chunk: Chunk, *, budget_consumed_before: int,
                         corpus_hash_before: str, ft_before: int | None) -> ChunkResult:
        """A chunk that could not run because the budget was already spent.

        Gives the campaign a DEFINITE terminal state (no uninitialized
        fall-through) while satisfying every required DTO field.
        """
        return ChunkResult(
            run_id=self.run_id, chunk_id=f"{self.run_id}/chunk-{chunk.index}",
            index=chunk.index, episode_id=new_episode_id(),
            log_path=self._chunk_log_path(chunk.index), log_sha256="",
            exit_code=None, status=CHUNK_DEFERRED_BUDGET,
            reason="budget_exhausted_before_chunk",
            spent_seconds=0, ft_before=ft_before, ft_after=None,
            executed_units=None, executed_units_source=None,
            executed_units_complete=False,
            execs_per_sec=None,
            cov_before=None, cov_after=None,
            corpus_hash_before=corpus_hash_before, corpus_hash_after="",
            # The deferred duration was never executed and must not be counted
            # as consumed time in the checkpoint.
            budget_consumed_seconds=budget_consumed_before,
            budget_remaining_seconds=max(
                0, self.plan.total_seconds - budget_consumed_before),
            command="",
            command_prefix=self.command_prefix,
            crash_listing_status="not_run",
        )

    def _runner_available_seconds(self) -> float | None:
        """Read an optional Task-scoped balance from a budget-aware runner."""
        value = getattr(self.runner, "available", None)
        if value is None or isinstance(value, bool):
            return None
        try:
            available = float(value)
        except (TypeError, ValueError):
            return None
        if not math.isfinite(available):
            return None
        return max(0.0, available)

    # ------------------------------------------------------------------
    # checkpoint persistence
    # ------------------------------------------------------------------

    @staticmethod
    def _read_checkpoint(cdir: Path) -> dict | None:
        """Raw checkpoint load.  A missing file returns ``None``; a CORRUPT
        file raises :class:`IdentityConflictError` (fail-closed, never a silent
        fresh start)."""
        p = cdir / "longhaul_checkpoint.json"
        if not p.is_file():
            return None
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError, UnicodeError) as exc:
            raise IdentityConflictError(
                f"checkpoint unreadable at {p}: {exc}") from exc
        if not isinstance(data, dict):
            raise IdentityConflictError(
                f"checkpoint at {p} must contain a JSON object")
        return data

    def _write_checkpoint(
        self, cdir: Path, identity: CampaignIdentity,
        results: list[ChunkResult], *, execution_config: dict[str, object],
        execution_config_sha256: str,
        crash_baseline: set[str], crash_baseline_hashes: dict[str, str],
        in_progress_chunk: dict[str, object] | None = None,
    ) -> None:
        # ``results`` here is the FULL recorded list (prior + current call).
        # The last chunk's cumulative budget_consumed_seconds is therefore the
        # campaign-wide planned consumption a resume must restore.
        total_planned = results[-1].budget_consumed_seconds if results else 0
        current_config = self._execution_config_snapshot()
        current_config_sha256 = self._fingerprint_execution_config(current_config)
        if (current_config != execution_config
                or current_config_sha256 != execution_config_sha256):
            raise IdentityConflictError(
                "runner or Longhaul execution configuration changed during campaign")
        data = {
            "schema": _CHECKPOINT_SCHEMA,
            "identity": identity.to_dict(),
            "execution_config": execution_config,
            "execution_config_sha256": execution_config_sha256,
            "crash_baseline": sorted(crash_baseline),
            "crash_baseline_hashes": {
                name: crash_baseline_hashes.get(name, "")
                for name in sorted(crash_baseline)
            },
            "chunks": [asdict(r) for r in results],
            "spent_seconds": sum(r.spent_seconds for r in results),
            "planned_seconds": total_planned,
            # Non-null means the next chunk may have produced external effects
            # without a durable result. Resume must refuse rather than replay it.
            "in_progress_chunk": in_progress_chunk,
        }
        p = cdir / "longhaul_checkpoint.json"
        payload = json.dumps(
            data, ensure_ascii=False, indent=2, sort_keys=True,
        ).encode("utf-8")
        _atomic_write_checkpoint(p, payload)

    def load_and_verify(
        self, checkpoint_dir: str | Path, expected: CampaignIdentity, *,
        execution_config_sha256: str | None = None,
    ) -> dict | None:
        """Load a checkpoint and verify identity.

        Returns the parsed checkpoint dict, or None when no checkpoint exists.
        Raises :class:`IdentityConflictError` when the checkpoint is corrupt
        or its run-id / target / build / harness / corpus / immutable image
        identities do not match the current campaign. Live corpus and crash
        artifact contents are checked by :meth:`run_campaign` before another
        chunk can execute.
        """
        p = Path(checkpoint_dir) / "longhaul_checkpoint.json"
        if not p.is_file():
            return None
        saved = self._read_checkpoint(Path(checkpoint_dir))
        if saved is None:
            return None
        if saved.get("schema") != _CHECKPOINT_SCHEMA:
            raise IdentityConflictError(
                "refusing to resume: checkpoint schema is missing or unsupported")
        raw_identity = saved.get("identity")
        if not isinstance(raw_identity, dict):
            raise IdentityConflictError(
                "refusing to resume: checkpoint identity is missing or malformed")
        raw_task_id = raw_identity.get("task_id")
        raw_task_started = raw_identity.get("task_execution_started_at")
        raw_task_deadline = raw_identity.get("task_deadline_at")
        raw_task_budget = raw_identity.get("requested_task_budget_seconds")
        raw_prep_budget = raw_identity.get("preparation_budget_seconds")
        if (
            (raw_task_id is not None
             and (not isinstance(raw_task_id, str) or not raw_task_id.strip()))
            or (raw_task_deadline is not None
                and not isinstance(raw_task_deadline, str))
            or (raw_task_started is not None
                and not isinstance(raw_task_started, str))
            or (raw_task_budget is not None
                and (type(raw_task_budget) is not int or raw_task_budget < 0))
            or (raw_prep_budget is not None
                and (type(raw_prep_budget) is not int or raw_prep_budget < 0 or raw_prep_budget > 1200))
            or (raw_task_id is None
                and (raw_task_started is not None or raw_task_deadline is not None
                     or raw_task_budget is not None or raw_prep_budget is not None))
        ):
            raise IdentityConflictError(
                "refusing to resume: Task budget identity is malformed")
        saved_id = CampaignIdentity(
            run_id=raw_identity.get("run_id"),
            target_hash=raw_identity.get("target_hash"),
            harness_hash=raw_identity.get("harness_hash"),
            build_binary_sha256=raw_identity.get("build_binary_sha256"),
            corpus_hash=raw_identity.get("corpus_hash"),
            build_tree_sha256=raw_identity.get("build_tree_sha256", ""),
            seed_corpus_hash=raw_identity.get("seed_corpus_hash", ""),
            image_digest=raw_identity.get("image_digest", ""),
            task_id=raw_identity.get("task_id"),
            task_execution_started_at=raw_task_started,
            task_deadline_at=raw_identity.get("task_deadline_at"),
            requested_task_budget_seconds=raw_task_budget,
            preparation_budget_seconds=raw_prep_budget,
        )
        ok, reason = expected.matches(saved_id)
        if not ok:
            raise IdentityConflictError(
                f"refusing to resume: identity conflict ({reason}). "
                "The run/target/build/harness/corpus/image changed since the checkpoint.")
        saved_config = saved.get("execution_config_sha256")
        if (not isinstance(saved_config, str)
                or re.fullmatch(r"[0-9a-f]{64}", saved_config) is None):
            raise IdentityConflictError(
                "refusing to resume: checkpoint execution configuration "
                "fingerprint is missing or malformed")
        saved_snapshot = saved.get("execution_config")
        if not isinstance(saved_snapshot, dict):
            raise IdentityConflictError(
                "refusing to resume: checkpoint execution configuration "
                "snapshot is missing or malformed")
        if (
            saved_snapshot.get("schema") != "libfuzzer-longhaul-config/1"
            or not isinstance(saved_snapshot.get("plan"), dict)
            or not isinstance(saved_snapshot.get("effective_paths"), dict)
            or not isinstance(saved_snapshot.get("runner_identity"), dict)
            or not isinstance(saved_snapshot.get("runner_type"), str)
            or not isinstance(saved_snapshot.get("binary_name"), str)
        ):
            raise IdentityConflictError(
                "refusing to resume: checkpoint execution configuration "
                "snapshot has an unsupported shape")
        saved_total_seconds = saved_snapshot["plan"].get("total_seconds")
        if type(saved_total_seconds) is not int or saved_total_seconds <= 0:
            raise IdentityConflictError(
                "refusing to resume: checkpoint execution configuration "
                "snapshot has an invalid admitted total budget")
        try:
            saved_canonical = json.dumps(
                saved_snapshot,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("ascii")
        except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
            raise IdentityConflictError(
                "refusing to resume: checkpoint execution configuration "
                "snapshot is not canonical JSON") from exc
        if len(saved_canonical) > _EXECUTION_CONFIG_MAX_BYTES:
            raise IdentityConflictError(
                "refusing to resume: checkpoint execution configuration "
                "snapshot exceeds the size limit")
        try:
            saved_snapshot_fingerprint = self._fingerprint_execution_config(
                saved_snapshot)
        except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
            raise IdentityConflictError(
                "refusing to resume: checkpoint execution configuration "
                "snapshot is not canonical JSON") from exc
        if saved_snapshot_fingerprint != saved_config:
            raise IdentityConflictError(
                "refusing to resume: checkpoint execution configuration "
                "snapshot does not match its fingerprint")

        current_snapshot = self._execution_config_snapshot()
        expected_config = execution_config_sha256 or (
            self._fingerprint_execution_config(current_snapshot))
        if (
            saved_config != expected_config
            or self._execution_config_compatibility_snapshot(saved_snapshot)
            != self._execution_config_compatibility_snapshot(current_snapshot)
        ):
            raise IdentityConflictError(
                "refusing to resume: execution configuration changed since "
                "the checkpoint (plan, command paths, binary, or runner settings).")
        if "in_progress_chunk" not in saved:
            raise IdentityConflictError(
                "refusing to resume: checkpoint has no action-state marker")
        in_progress_chunk = saved.get("in_progress_chunk")
        if in_progress_chunk is not None:
            if not isinstance(in_progress_chunk, dict):
                raise IdentityConflictError(
                    "refusing to resume: in-progress chunk marker is malformed")
            raise IdentityConflictError(
                "refusing to resume: prior Longhaul chunk outcome is unknown; "
                "automatic replay is unsafe")
        chunks = saved.get("chunks")
        if not isinstance(chunks, list) or not chunks:
            raise IdentityConflictError(
                "refusing to resume: checkpoint chunks are missing or malformed")
        crash_baseline = saved.get("crash_baseline")
        if (
            not isinstance(crash_baseline, list)
            or any(not isinstance(name, str) or not name for name in crash_baseline)
            or crash_baseline != sorted(set(crash_baseline))
        ):
            raise IdentityConflictError(
                "refusing to resume: checkpoint crash baseline is malformed")
        baseline_hashes = saved.get("crash_baseline_hashes")
        if (
            not isinstance(baseline_hashes, dict)
            or set(baseline_hashes) != set(crash_baseline)
            or any(
                not isinstance(name, str)
                or not isinstance(digest, str)
                or (digest and re.fullmatch(r"[0-9a-f]{64}", digest) is None)
                for name, digest in baseline_hashes.items()
            )
        ):
            raise IdentityConflictError(
                "refusing to resume: checkpoint crash baseline hashes are malformed")
        required_chunk_fields = {
            "run_id", "chunk_id", "index", "episode_id", "status", "reason",
            "spent_seconds", "budget_consumed_seconds",
            "budget_remaining_seconds", "new_crash_names", "new_crash_sha256",
            "executed_units", "executed_units_source",
            "executed_units_complete", "crash_listing_status",
            "crash_listing_error", "operation_id", "decision_evidence_id",
            "runner_invocations",
        }
        for expected_index, chunk in enumerate(chunks):
            if (not isinstance(chunk, dict)
                    or not required_chunk_fields.issubset(chunk)
                    or type(chunk.get("index")) is not int
                    or chunk["index"] != expected_index
                    or chunk.get("run_id") != expected.run_id
                    or chunk.get("chunk_id") != f"{expected.run_id}/chunk-{expected_index}"
                    or not isinstance(chunk.get("episode_id"), str)
                    or not chunk["episode_id"]
                    or not isinstance(chunk.get("status"), str)
                    or chunk["status"] not in {
                        CHUNK_CLEAN, CHUNK_TARGET_CRASH, CHUNK_TIMEOUT,
                        CHUNK_NO_LOG, CHUNK_SIGNAL_EXIT, CHUNK_FAILED,
                        CHUNK_DEFERRED_BUDGET,
                    }
                    or not isinstance(chunk.get("reason"), str)
                    or type(chunk.get("spent_seconds")) is not int
                    or chunk["spent_seconds"] < 0
                    or type(chunk.get("budget_consumed_seconds")) is not int
                    or chunk["budget_consumed_seconds"] < 0
                    or type(chunk.get("budget_remaining_seconds")) is not int
                    or chunk["budget_remaining_seconds"] < 0
                    or not isinstance(chunk.get("new_crash_names"), list)
                    or not isinstance(chunk.get("new_crash_sha256"), list)
                    or len(chunk["new_crash_names"]) != len(chunk["new_crash_sha256"])
                    or any(not isinstance(name, str) or not name
                           for name in chunk["new_crash_names"])
                    or any(not isinstance(digest, str)
                           for digest in chunk["new_crash_sha256"])
                    or any(digest and re.fullmatch(r"[0-9a-f]{64}", digest) is None
                           for digest in chunk["new_crash_sha256"])
                    or (chunk.get("executed_units") is not None
                        and (type(chunk.get("executed_units")) is not int
                             or chunk["executed_units"] < 0))
                    or (chunk.get("executed_units_source") is not None
                        and not isinstance(chunk.get("executed_units_source"), str))
                    or (chunk.get("execs_per_sec") is not None
                        and (type(chunk.get("execs_per_sec")) is not int
                             or chunk["execs_per_sec"] < 0))
                    or type(chunk.get("executed_units_complete")) is not bool
                     or chunk.get("crash_listing_status") not in {
                         "complete", "unavailable", "not_run",
                     }
                     or not isinstance(chunk.get("crash_listing_error"), str)
                    or (chunk.get("executed_units_complete")
                        and chunk.get("executed_units") is None)
                    or ((chunk.get("executed_units") is None)
                        != (chunk.get("executed_units_source") is None))):
                raise IdentityConflictError(
                    "refusing to resume: checkpoint chunk sequence is malformed")
            operation_id = chunk.get("operation_id")
            decision_evidence_id = chunk.get("decision_evidence_id")
            runner_invocations = chunk.get("runner_invocations")
            if chunk["status"] == CHUNK_DEFERRED_BUDGET:
                operation_identity_valid = (
                    operation_id == ""
                    and decision_evidence_id is None
                    and runner_invocations is None
                )
            else:
                operation_identity_valid = (
                    isinstance(operation_id, str)
                    and re.fullmatch(r"op-[0-9a-f]{32}", operation_id) is not None
                    and (
                        decision_evidence_id is None
                        or (
                            isinstance(decision_evidence_id, str)
                            and 1 <= len(decision_evidence_id) <= 256
                        )
                    )
                    and isinstance(runner_invocations, dict)
                    and runner_invocations.get("operation_id") == operation_id
                    and isinstance(runner_invocations.get("calls"), list)
                    and len(runner_invocations["calls"]) <= 32
                    and type(runner_invocations.get("call_count")) is int
                    and runner_invocations["call_count"] >= len(
                        runner_invocations["calls"],
                    )
                    and runner_invocations["call_count"] <= 100000
                    and type(runner_invocations.get("truncated")) is bool
                    and runner_invocations["truncated"] is (
                        runner_invocations["call_count"]
                        > len(runner_invocations["calls"])
                    )
                )
                if operation_identity_valid:
                    for call in runner_invocations["calls"]:
                        if (
                            not isinstance(call, dict)
                            or not isinstance(call.get("runner"), str)
                            or len(call["runner"]) > 120
                            or not isinstance(call.get("image"), str)
                            or len(call["image"]) > 200
                            or not isinstance(call.get("container_name"), str)
                            or len(call["container_name"]) > 120
                            or not isinstance(
                                call.get("inner_command_sha256"), str,
                            )
                            or re.fullmatch(
                                r"[0-9a-f]{64}",
                                call["inner_command_sha256"],
                            ) is None
                            or not isinstance(call.get("runner_argv_sha256"), str)
                            or re.fullmatch(
                                r"[0-9a-f]{64}", call["runner_argv_sha256"],
                            ) is None
                            or isinstance(call.get("timeout_seconds"), bool)
                            or not isinstance(
                                call.get("timeout_seconds"), (int, float),
                            )
                            or call["timeout_seconds"] < 0
                            or call["timeout_seconds"] > 86400
                            or not math.isfinite(float(call["timeout_seconds"]))
                        ):
                            operation_identity_valid = False
                            break
            if not operation_identity_valid:
                raise IdentityConflictError(
                    "refusing to resume: checkpoint chunk operation identity is malformed")
        if any(
            chunks[index]["budget_consumed_seconds"]
            > chunks[index + 1]["budget_consumed_seconds"]
            for index in range(len(chunks) - 1)
        ):
            raise IdentityConflictError(
                "refusing to resume: checkpoint budget sequence is malformed")
        planned_seconds = saved.get("planned_seconds")
        if (type(planned_seconds) is not int or planned_seconds < 0
                or planned_seconds != chunks[-1]["budget_consumed_seconds"]):
            raise IdentityConflictError(
                "refusing to resume: checkpoint planned_seconds is invalid")
        spent_seconds = saved.get("spent_seconds")
        if (type(spent_seconds) is not int or spent_seconds < 0
                or spent_seconds != sum(chunk["spent_seconds"] for chunk in chunks)):
            raise IdentityConflictError(
                "refusing to resume: checkpoint spent_seconds is invalid")
        return saved

    # ------------------------------------------------------------------
    # campaign loop
    # ------------------------------------------------------------------

    def run_campaign(
        self,
        *,
        identity: CampaignIdentity,
        checkpoint_dir: str | Path,
        chunks: list[Chunk],
        resume: bool = False,
        on_chunk=None,
        on_chunk_decision=None,
        on_chunk_start=None,
        on_chunk_failed=None,
        on_checkpoint=None,
    ) -> list[ChunkResult]:
        """Run every chunk, checkpointing identity after each one.

        Args:
            resume: ``True`` means an EXPLICIT resume request. A missing or
                corrupt checkpoint then raises :class:`IdentityConflictError`
                (never a silent fresh start).  Completed chunks recorded in
                the checkpoint are SKIPPED; the remaining budget is restored
                from the checkpoint's consumption.
            on_chunk: optional ``Callable[[ChunkResult], None]`` invoked
                immediately after each chunk is measured (before the next
                chunk overwrites the active dirs).  This is the hook through
                which Discovery seals a per-chunk EpisodeRecord on the fly.
            on_chunk_decision: optional durable Task Evidence hook called
                before the in-progress checkpoint is written. Its returned
                Evidence ID is bound to the chunk lifecycle.
            on_chunk_start: optional durable Task Evidence hook called after
                the in-progress checkpoint and before any Runner I/O. A write
                failure therefore prevents execution.
            on_chunk_failed: optional hook for an exception escaping the
                injected executor. The checkpoint remains in progress because
                the target may have changed state before the exception.
            on_checkpoint: optional durable hook called immediately after each
                atomic checkpoint write. It receives a bounded receipt with
                the checkpoint digest and action/boundary state. A failure
                stops the campaign before the next Runner action.

        Returns:
            The :class:`ChunkResult` list for chunks executed BY THIS CALL
            only (prior chunks are already sealed by the previous process).
        """
        if resume and identity.task_id is not None:
            if (
                not identity.task_id.strip()
                or not isinstance(identity.task_execution_started_at, str)
                or not identity.task_execution_started_at
                or not isinstance(identity.task_deadline_at, str)
                or not identity.task_deadline_at
                or type(identity.requested_task_budget_seconds) is not int
                or identity.requested_task_budget_seconds <= 0
            ):
                raise IdentityConflictError(
                    "refusing to resume a formal Task without its absolute "
                    "deadline and requested budget identity")
            try:
                task_started = datetime.fromisoformat(
                    identity.task_execution_started_at.replace("Z", "+00:00"),
                )
                task_deadline = datetime.fromisoformat(
                    identity.task_deadline_at.replace("Z", "+00:00"),
                )
            except ValueError as exc:
                raise IdentityConflictError(
                    "refusing to resume a formal Task with an invalid deadline") from exc
            if task_started.tzinfo is None or task_deadline.tzinfo is None:
                raise IdentityConflictError(
                    "refusing to resume a formal Task with a timezone-naive budget timestamp")
            elapsed_budget = (task_deadline - task_started).total_seconds()
            prep_budget = identity.preparation_budget_seconds
            if prep_budget is not None and (
                type(prep_budget) is not int or prep_budget < 0 or prep_budget > 1200
            ):
                raise IdentityConflictError(
                    "refusing to resume a formal Task with invalid preparation budget")
            expected_envelope = identity.requested_task_budget_seconds + (prep_budget or 0)
            if elapsed_budget != expected_envelope:
                raise IdentityConflictError(
                    "refusing to resume a formal Task with inconsistent budget envelope")
            if task_deadline <= datetime.now(timezone.utc):
                raise IdentityConflictError(
                    "refusing to resume a formal Task after its absolute deadline")
        # Validate a stable, serializable runner identity before creating a
        # checkpoint directory or performing any Runner I/O.
        execution_config = self._execution_config_snapshot()
        execution_config_sha256 = self._fingerprint_execution_config(
            execution_config)
        cdir = Path(checkpoint_dir)
        saved: dict | None = None
        if resume:
            saved = self.load_and_verify(
                cdir, identity,
                execution_config_sha256=execution_config_sha256)
            if saved is None:
                raise IdentityConflictError(
                    f"resume requested but no usable checkpoint found at {cdir}; "
                    "refusing to silently start a fresh run under a resume flag.")
        else:
            checkpoint_path = cdir / "longhaul_checkpoint.json"
            if os.path.lexists(checkpoint_path):
                raise IdentityConflictError(
                    "refusing to start a fresh Longhaul campaign over an existing "
                    "checkpoint; choose a new run directory or request resume")
            cdir.mkdir(parents=True, exist_ok=True)

        checkpoint_path = cdir / "longhaul_checkpoint.json"
        previous_checkpoint_sha256: str | None = None
        if resume and on_checkpoint is not None:
            try:
                previous_checkpoint_sha256 = hashlib.sha256(
                    checkpoint_path.read_bytes(),
                ).hexdigest()
            except OSError as exc:
                raise IdentityConflictError(
                    "refusing to resume: verified checkpoint could not be "
                    "hashed for the checkpoint evidence chain",
                ) from exc

        def persist_checkpoint(
            checkpoint_results: list[ChunkResult],
            *,
            in_progress_chunk: dict[str, object] | None = None,
        ) -> None:
            """Persist one checkpoint, then require its Task receipt if wired."""
            nonlocal previous_checkpoint_sha256
            self._write_checkpoint(
                cdir, identity, checkpoint_results,
                execution_config=execution_config,
                execution_config_sha256=execution_config_sha256,
                crash_baseline=crash_baseline,
                crash_baseline_hashes=crash_baseline_hashes,
                in_progress_chunk=in_progress_chunk,
            )
            if on_checkpoint is None:
                return
            try:
                raw = checkpoint_path.read_bytes()
                data = json.loads(raw.decode("utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                raise IdentityConflictError(
                    "written Longhaul checkpoint could not be read back for "
                    "its durable Task receipt",
                ) from exc
            if not isinstance(data, dict):
                raise IdentityConflictError(
                    "written Longhaul checkpoint is malformed before Task receipt",
                )
            marker = data.get("in_progress_chunk")
            active_marker = marker if isinstance(marker, dict) else None
            chunks_saved = data.get("chunks")
            if not isinstance(chunks_saved, list):
                raise IdentityConflictError(
                    "written Longhaul checkpoint has no chunk list for Task receipt",
                )
            digest = hashlib.sha256(raw).hexdigest()
            receipt: dict[str, object] = {
                "schema": "longhaul-checkpoint-receipt/1",
                "run_id": identity.run_id,
                "checkpoint_key": "longhaul/longhaul_checkpoint.json",
                "checkpoint_sha256": digest,
                "previous_checkpoint_sha256": previous_checkpoint_sha256,
                "checkpoint_schema": data.get("schema"),
                "state": "action_in_progress" if active_marker else "chunk_boundary",
                "completed_chunk_count": len(chunks_saved),
                "last_completed_chunk_index": (
                    chunks_saved[-1].get("index")
                    if chunks_saved and isinstance(chunks_saved[-1], dict)
                    else None
                ),
                "in_progress_chunk_index": (
                    active_marker.get("index") if active_marker else None
                ),
                "in_progress_operation_id": (
                    active_marker.get("operation_id") if active_marker else None
                ),
            }
            on_checkpoint(receipt)
            previous_checkpoint_sha256 = digest

        self.run_id = identity.run_id
        self.stop_reason = ""
        self.last_merge = None
        self.merge_history = []
        self.truncated_chunks = []
        self.deferred_chunks = []
        prior: list[ChunkResult] = []
        known_crashes: set[str] = set()
        crash_baseline: set[str] = set()
        crash_baseline_hashes: dict[str, str] = {}
        planned_spent = 0
        ft_running: int | None = None
        corpus_running = identity.corpus_hash

        if resume:
            assert saved is not None  # validated above; no fresh-start fallback
            prior = [_result_from_saved(c) for c in (saved.get("chunks") or [])]
            if any(result.crash_listing_status != "complete" for result in prior):
                raise IdentityConflictError(
                    "refusing to resume: a completed chunk has no complete crash "
                    "baseline; its crash attribution cannot be reconstructed")

            # The immutable CampaignIdentity binds the initial corpus. A live
            # resume must additionally prove that the on-disk working corpus
            # still equals the last completed chunk's recorded output. Runner
            # configuration identity alone cannot establish mutable data state.
            expected_working_corpus = identity.corpus_hash
            for result in reversed(prior):
                if result.status == CHUNK_DEFERRED_BUDGET:
                    continue
                expected_working_corpus = result.corpus_hash_after
                break
            if not expected_working_corpus:
                raise IdentityConflictError(
                    "refusing to resume: checkpoint has no verified working "
                    "corpus identity")
            actual_working_corpus = self._probe_corpus_hash()
            if not actual_working_corpus:
                raise IdentityConflictError(
                    "refusing to resume: current working corpus identity is "
                    "unavailable")
            if actual_working_corpus != expected_working_corpus:
                raise IdentityConflictError(
                    "refusing to resume: current working corpus changed since "
                    "the last completed chunk")

            listed_crashes, listing_error = self._list_crashes()
            if listed_crashes is None:
                raise EpisodeExecutionError(
                    RunVerdict.ENV_FAILURE,
                    "cannot resume Longhaul because the existing crash baseline "
                    f"is unavailable: {listing_error}",
                )
            crash_baseline = set(saved["crash_baseline"])
            expected_crashes = crash_baseline | {
                name for result in prior for name in result.new_crash_names
            }
            if set(listed_crashes) != expected_crashes:
                raise IdentityConflictError(
                    "refusing to resume: current crash listing changed since "
                    "the last checkpoint")
            expected_crash_hashes = dict(saved["crash_baseline_hashes"])
            if any(not digest for digest in expected_crash_hashes.values()):
                raise IdentityConflictError(
                    "refusing to resume: initial crash content identity is unavailable")
            for result in prior:
                for name, digest in zip(
                    result.new_crash_names, result.new_crash_sha256,
                ):
                    if (not digest
                            or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                            or name in expected_crash_hashes):
                        raise IdentityConflictError(
                            "refusing to resume: a recorded crash has no unique "
                            "verified content identity")
                    expected_crash_hashes[name] = digest
            current_crash_hashes, hash_error = self._hash_crash_files(
                listed_crashes,
            )
            if hash_error or current_crash_hashes != expected_crash_hashes:
                raise IdentityConflictError(
                    "refusing to resume: current crash content identity changed "
                    "or is unavailable")
            crash_baseline_hashes = dict(saved["crash_baseline_hashes"])
            known_crashes = expected_crashes
            planned_spent = saved["planned_seconds"]
            corpus_running = (prior[-1].corpus_hash_after
                              if prior and prior[-1].corpus_hash_after
                              else identity.corpus_hash)
            ft_running = prior[-1].ft_after if prior else None
            logger.info("resuming longhaul: skipping %d prior chunk(s), "
                        "%ds budget already spent", len(prior), planned_spent)
        else:
            listed_crashes, listing_error = self._list_crashes()
            if listed_crashes is None:
                raise EpisodeExecutionError(
                    RunVerdict.ENV_FAILURE,
                    "cannot start Longhaul because the existing crash baseline "
                    f"is unavailable: {listing_error}",
                )
            crash_baseline = set(listed_crashes)
            crash_baseline_hashes, _ = self._hash_crash_files(
                sorted(crash_baseline),
            )
            known_crashes = set(crash_baseline)

        results: list[ChunkResult] = []
        consecutive_flat = 0
        start_index = max((r.index for r in prior), default=-1) + 1
        #: Chunks the wall clock shortened, and chunks that never ran because
        #: the remaining budget did not fit. Both are terminal FACTS that decide
        #: the stop reason; neither may be reported as a completed plan.
        truncated_chunks: list[int] = []
        deferred_chunks: list[int] = []

        for chunk in chunks:
            if chunk.index < start_index:
                continue  # already completed in a previous process; never re-run
            remaining_budget = self.plan.total_seconds - planned_spent
            if remaining_budget <= 0:
                self.stop_reason = STOP_REASON_BUDGET_EXHAUSTED
                break
            if chunk.duration_seconds > remaining_budget:
                # definite terminal state for the chunk that cannot run.
                deferred = self._deferred_result(
                    chunk, budget_consumed_before=planned_spent,
                    corpus_hash_before=corpus_running, ft_before=ft_running)
                results.append(deferred)
                deferred_chunks.append(chunk.index)
                if on_chunk:
                    on_chunk(deferred)
                persist_checkpoint(prior + results)
                break

            available = self._runner_available_seconds()
            if available is not None:
                safe_duration = math.floor(
                    available - _CHUNK_TIMEOUT_OVERHEAD_S
                    - _CHUNK_RESULT_RESERVE_S
                )
                if safe_duration <= 0:
                    deferred = self._deferred_result(
                        chunk, budget_consumed_before=planned_spent,
                        corpus_hash_before=corpus_running, ft_before=ft_running)
                    deferred = replace(
                        deferred,
                        reason="task_budget_reserved_for_chunk_readback",
                    )
                    results.append(deferred)
                    deferred_chunks.append(chunk.index)
                    if on_chunk:
                        on_chunk(deferred)
                    persist_checkpoint(prior + results)
                    break
                if chunk.duration_seconds > safe_duration:
                    safe_duration = min(safe_duration, remaining_budget)
                    chunk = replace(
                        chunk,
                        duration_seconds=safe_duration,
                        end_seconds=chunk.start_seconds + safe_duration,
                    )
                    truncated_chunks.append(chunk.index)

            episode_id = new_episode_id()
            action_intent = {
                "schema": "longhaul-chunk-intent/2",
                "run_id": identity.run_id,
                "chunk_id": f"{identity.run_id}/chunk-{chunk.index}",
                "index": chunk.index,
                "episode_id": episode_id,
                "operation_id": f"op-{uuid.uuid4().hex}",
                "start_seconds": chunk.start_seconds,
                "end_seconds": chunk.end_seconds,
                "duration_seconds": chunk.duration_seconds,
                "prepared_at": datetime.now(timezone.utc).isoformat(),
            }
            if on_chunk_decision is not None:
                decision_evidence_id = on_chunk_decision(
                    dict(action_intent),
                )
                if (
                    not isinstance(decision_evidence_id, str)
                    or not 1 <= len(decision_evidence_id) <= 256
                ):
                    raise IdentityConflictError(
                        "chunk decision hook did not return a valid Evidence ID",
                    )
                action_intent["decision_evidence_id"] = decision_evidence_id
            # Persist the attempt boundary BEFORE Runner I/O. If the process
            # dies before a measured ChunkResult is committed, a later resume
            # sees the intent and refuses to replay an outcome that may have
            # partially mutated corpus/crash state.
            persist_checkpoint(
                prior + results, in_progress_chunk=action_intent,
            )
            if on_chunk_start is not None:
                on_chunk_start(dict(action_intent))
            capture = None
            try:
                with bind_research_operation(action_intent["operation_id"]) as capture:
                    res = self.execute_chunk(
                        chunk, resume=resume, known_crashes=known_crashes,
                        corpus_hash_before=corpus_running, ft_before=ft_running,
                        budget_consumed_before=planned_spent,
                        episode_id=episode_id)
                    invocation_summary = capture.snapshot()
            except BaseException as exc:
                if on_chunk_failed is not None:
                    try:
                        failure_kind = (
                            exc.failure_kind
                            if isinstance(exc, EpisodeExecutionError)
                            else type(exc).__name__[:64]
                        )
                        failed_capture = (
                            capture.snapshot() if capture is not None else None
                        )
                        failed_call_count = (
                            failed_capture.get("call_count", 0)
                            if isinstance(failed_capture, dict) else 0
                        )
                        on_chunk_failed({
                            **action_intent,
                            "failure_kind": failure_kind,
                            "actual_action_status": (
                                "possibly_partial"
                                if isinstance(failed_call_count, int)
                                and failed_call_count > 0 else "unknown"
                            ),
                            "actual_action": failed_capture,
                        })
                    except Exception:
                        logger.exception(
                            "failed to persist Longhaul chunk failure evidence",
                        )
                        # Failure Evidence is part of the stop contract. Let
                        # the caller's typed persistence error escape with the
                        # original execution fault as its exception context.
                        raise
                raise
            res = replace(
                res,
                operation_id=action_intent["operation_id"],
                decision_evidence_id=(
                    action_intent.get("decision_evidence_id")
                    if isinstance(action_intent.get("decision_evidence_id"), str)
                    else None
                ),
                runner_invocations=invocation_summary,
            )
            planned_spent = res.budget_consumed_seconds
            corpus_running = res.corpus_hash_after or corpus_running
            results.append(res)
            if on_chunk:
                on_chunk(res)
            # Checkpoint identity + progress after EVERY chunk (atomic write).
            persist_checkpoint(prior + results)
            if res.crash_listing_status != "complete":
                logger.warning(
                    "chunk %d crash listing unavailable; campaign stops to avoid "
                    "misattributing artifacts in a later chunk",
                    chunk.index,
                )
                self.stop_reason = STOP_REASON_CRASH_LISTING_UNAVAILABLE
                break
            if res.status in _TERMINAL_STATUSES:
                logger.warning("chunk %d terminal status %s (%s); campaign stops",
                               chunk.index, res.status, res.reason)
                self.stop_reason = STOP_REASON_CHUNK_FAILED
                break
            # Planner decision: budget exhausted / no-progress stall / continue.
            outcome = ChunkOutcome(
                index=chunk.index, spent_seconds=planned_spent,
                coverage_before=ft_running, coverage_after=res.ft_after,
                new_crashes=len(res.new_crash_names), new_corpus_units=0)
            decision = plan_after_chunk(
                outcome, self.plan, consecutive_flat=consecutive_flat)
            ft_running = res.ft_after if res.ft_after is not None else ft_running
            consecutive_flat = decision.consecutive_flat
            if decision.kind == DECISION_MERGE:
                merge_stop = self._run_scheduled_merge(chunk.index)
                if merge_stop:
                    self.stop_reason = merge_stop
                    logger.warning(
                        "longhaul stopping: %s (corpus merge after chunk %d)",
                        merge_stop, chunk.index)
                    break
                continue
            reason = stop_reason_for_decision(decision)
            if reason is not None:
                self.stop_reason = reason
                logger.info("longhaul stopping: %s (%s)", reason, decision.reason)
                break
        # A budget stop on the LAST planned chunk is not "budget exhausted
        # before the plan": the plan consumed its budget exactly. Only a plan
        # that actually ran out of chunks/seconds before the end, or that had a
        # chunk truncated/deferred, keeps the budget/wall-cap stop code.
        planned_indices = {chunk.index for chunk in chunks}
        executed_indices = {
            result.index for result in [*prior, *results]
            if result.status != CHUNK_DEFERRED_BUDGET
        }
        if self.stop_reason == STOP_REASON_BUDGET_EXHAUSTED:
            if not deferred_chunks and not truncated_chunks and planned_indices <= executed_indices:
                self.stop_reason = STOP_REASON_CHUNK_PLAN_EXHAUSTED
            logger.info(
                "longhaul ended: %s (truncated=%s deferred=%s)",
                self.stop_reason, truncated_chunks, deferred_chunks)
        elif self.stop_reason == "":
            # The loop ended without a planner stop. Decide from measured facts,
            # never from the absence of a reason: a truncated chunk means the
            # plan was cut short, deferred work means the budget ran out, and
            # only an untruncated, fully executed plan is a plan exhaustion.
            if deferred_chunks:
                self.stop_reason = STOP_REASON_BUDGET_EXHAUSTED
            elif truncated_chunks:
                self.stop_reason = STOP_REASON_WALL_CAP_TRUNCATED
            else:
                self.stop_reason = STOP_REASON_CHUNK_PLAN_EXHAUSTED
            logger.info(
                "longhaul ended: %s (truncated=%s deferred=%s)",
                self.stop_reason, truncated_chunks, deferred_chunks)
        self.truncated_chunks = truncated_chunks
        self.deferred_chunks = deferred_chunks
        return results
