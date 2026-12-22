"""Shared discovery helpers, constants, and artifact/episode utilities.

Extracted from ``discovery.py`` so stage modules can import shared helpers
without circular imports or ``exec()`` fragments.
"""

from __future__ import annotations

import asyncio
import difflib
import hashlib
import json
import logging
import math
import os
import re
import shlex
import shutil
import tempfile
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from vulnagent.automation.provider_telemetry import (
    WRAPPED_PROVIDER_CATEGORY_RE as _WRAPPED_PROVIDER_CATEGORY_RE,
    provider_attempt_trace as _provider_attempt_trace_impl,
    provider_backend_fingerprint as _provider_backend_fingerprint_impl,
    provider_request_id as _provider_request_id_impl,
    safe_call_error_category as _safe_call_error_category_impl,
    safe_provider_failure_category as _safe_provider_failure_category_impl,
)

logger = logging.getLogger(__name__)

_FOCUS_FUNCTION_REJECTION_RE = re.compile(
    r"(?:ERROR:\s*)?Failed to set focus function\b", re.IGNORECASE,
)
_ROOT_CAUSE_STACK_FRAME_EXTRACT_LIMIT = 12


class _NonFinalModelResponseError(ValueError):
    """Safe marker for an output channel that cannot be used as an answer."""

    category = "non_final_model_response"


class _RootCausePromptContextMismatch(ValueError):
    """Refuse a root-cause model call if its context ledger does not match."""

    category = "prompt_context_mismatch"


class _ModelCallObservabilityError(RuntimeError):
    """Stop a model request when its required start evidence cannot be stored."""

    category = "model_call_start_evidence_unavailable"


def _safe_provider_failure_category(exc: BaseException) -> str:
    """Keep a provider error class/status without storing its response body."""
    return _safe_provider_failure_category_impl(exc)


def _safe_call_error_category(exc: BaseException) -> str:
    """Unwrap an adapter's sanitized provider category without its raw body."""
    return _safe_call_error_category_impl(exc)


def _provider_attempt_trace(client: object) -> list[dict[str, object]]:
    """Convert adapter attempt telemetry to its bounded public record shape."""
    return _provider_attempt_trace_impl(client)


def _provider_request_id(client: object) -> str | None:
    """Return a safe response or last-attempt correlation ID, if available."""
    return _provider_request_id_impl(client)


def _provider_backend_fingerprint(client: object) -> str | None:
    """Return a safe backend-config fingerprint, never a model-weight digest."""
    return _provider_backend_fingerprint_impl(client)


def _validated_task_execution_envelope(
    value: object,
    *,
    task_id: str,
    run_id: str,
) -> tuple[dict[str, object], str | None]:
    """Validate the formal Task/run/deadline link before preparing a target.

    Legacy direct FuzzRequest callers without an envelope remain usable, but
    their checkpoint identity records the missing deadline as unavailable and
    cannot be mistaken for a fully resumable formal Task.
    """
    unavailable: dict[str, object] = {
        "schema": "task-execution/2-unavailable",
        "status": "unavailable",
        "task_id": task_id,
        "run_id": run_id,
        "budget_source": "unknown",
        "requested_budget_seconds": None,
        "preparation_budget_seconds": None,
        "started_at": None,
        "deadline_at": None,
    }
    if value is None:
        return unavailable, None
    if not isinstance(value, dict):
        return unavailable, "task_execution_identity_malformed"
    if value.get("schema") != "task-execution/2":
        return unavailable, "task_execution_identity_schema_unsupported"
    if value.get("task_id") != task_id or value.get("run_id") != run_id:
        return unavailable, "task_execution_identity_mismatch"

    budget_source = value.get("budget_source")
    requested_budget = value.get("requested_budget_seconds")
    preparation_budget = value.get("preparation_budget_seconds")
    started_at = value.get("started_at")
    deadline_at = value.get("deadline_at")
    if (
        not isinstance(budget_source, str)
        or not budget_source
        or (requested_budget is not None
            and (type(requested_budget) is not int or requested_budget < 0))
        or (
            preparation_budget is not None
            and (
                type(preparation_budget) is not int
                or preparation_budget < 0
                or preparation_budget > int(_PREPARATION_WALL_CAP_SECONDS)
                or requested_budget is None
            )
        )
        or not isinstance(started_at, str)
        or not started_at
        or (deadline_at is not None and not isinstance(deadline_at, str))
        or ((requested_budget is None) != (deadline_at is None))
    ):
        return unavailable, "task_execution_identity_malformed"
    try:
        started = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
        deadline = (
            datetime.fromisoformat(deadline_at.replace("Z", "+00:00"))
            if isinstance(deadline_at, str) else None
        )
    except ValueError:
        return unavailable, "task_execution_identity_timestamp_invalid"
    if (
        started.tzinfo is None
        or (deadline is not None and deadline.tzinfo is None)
        or (deadline is not None and deadline < started)
    ):
        return unavailable, "task_execution_identity_timestamp_invalid"
    if deadline is not None and requested_budget is not None:
        # AUD-18 D2: preparation has its own bound; the envelope reserves
        # that allowance, so the total delta is preparation + campaign budget.
        expected_delta = requested_budget + (preparation_budget or 0)
        if (deadline - started).total_seconds() != expected_delta:
            return unavailable, "task_execution_identity_budget_mismatch"
    return {
        "schema": "task-execution/2",
        "status": "verified",
        "task_id": task_id,
        "run_id": run_id,
        "budget_source": budget_source[:80],
        "requested_budget_seconds": requested_budget,
        "preparation_budget_seconds": preparation_budget,
        "started_at": started.astimezone(timezone.utc).isoformat(),
        "deadline_at": (
            deadline.astimezone(timezone.utc).isoformat()
            if deadline is not None else None
        ),
    }, None


def _same_aware_timestamp(left: object, right: object) -> bool:
    """Compare two ISO timestamps by instant, not their textual timezone form."""
    if left is None or right is None:
        return left is None and right is None
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    try:
        left_dt = datetime.fromisoformat(left.replace("Z", "+00:00"))
        right_dt = datetime.fromisoformat(right.replace("Z", "+00:00"))
    except ValueError:
        return False
    if left_dt.tzinfo is None or right_dt.tzinfo is None:
        return False
    return left_dt.astimezone(timezone.utc) == right_dt.astimezone(timezone.utc)


class _FocusDecisionOutputError(ValueError):
    """A model response that did not match the bounded decision schema."""

    def __init__(self, category: str) -> None:
        super().__init__(category)
        self.category = category


def _read_lead_source_context(
    source_root: Path, ref: object, *, context_lines: int = 8,
    max_line_chars: int = 320,
    function_ranges: tuple[object, ...] = (),
) -> dict[str, object]:
    """Read a small source excerpt only when its callsite identity is verified.

    The model may use this as evidence for a bounded research action. A stale,
    ambiguous, out-of-tree, or hash-mismatched locator yields metadata only;
    it never causes a guessed file or line to be shown as authoritative.
    """
    file_name = str(getattr(ref, "file", "") or "")
    line = getattr(ref, "line", None)
    snapshot_id = str(getattr(ref, "source_snapshot_id", "") or "")
    expected_hash = str(getattr(ref, "file_hash", "") or "").casefold()
    base: dict[str, object] = {
        "status": "unavailable",
        "source_snapshot_id": snapshot_id,
        "file": file_name[:240],
        "line": line if isinstance(line, int) and line > 0 else None,
    }
    if (str(getattr(ref, "resolution_status", "")) != "resolved"
            or not isinstance(line, int) or line < 1
            or not file_name or not snapshot_id):
        base["status"] = "unresolved_locator"
        return base

    relative = PurePosixPath(file_name.replace("\\", "/"))
    if (relative.is_absolute() or not relative.parts
            or any(part in {"", ".", ".."} for part in relative.parts)
            or ":" in relative.parts[0]):
        base["status"] = "invalid_relative_path"
        return base
    root = source_root.resolve()
    try:
        path = root.joinpath(*relative.parts).resolve(strict=True)
        if not path.is_relative_to(root) or not path.is_file():
            base["status"] = "outside_source_snapshot"
            return base
        if path.stat().st_size > 8 * 1024 * 1024:
            base["status"] = "source_file_too_large"
            return base
        raw = path.read_bytes()
    except OSError:
        base["status"] = "source_file_unavailable"
        return base

    actual_hash = hashlib.sha256(raw).hexdigest()
    if (len(expected_hash) < 8
            or not re.fullmatch(r"[0-9a-f]{8,64}", expected_hash)
            or not actual_hash.startswith(expected_hash)):
        base.update({"status": "source_identity_mismatch", "sha256": actual_hash})
        return base

    lines = raw.decode("utf-8", errors="replace").splitlines()
    start = max(1, line - max(0, context_lines))
    end = min(len(lines), line + max(0, context_lines))
    excerpt = "\n".join(
        f"{number}: {lines[number - 1][:max_line_chars]}"
        for number in range(start, end + 1)
    )
    base.update({
        "status": "verified",
        "sha256": actual_hash,
        "start_line": start,
        "end_line": end,
        "excerpt_truncated": (end - start + 1) < (context_lines * 2 + 1),
        "excerpt": excerpt,
    })
    base["function_context"] = _read_verified_function_context(
        lines, relative.as_posix(), actual_hash, ref, function_ranges,
    )
    return base


def _validate_research_context_sources(
    source_root: Path, sources: list[dict[str, object]],
) -> tuple[bool, list[str]]:
    """Recheck every hash-verified source excerpt before accepting a decision."""

    root = Path(source_root).resolve()
    issues: list[str] = []
    for source in sources:
        if source.get("status") != "verified":
            continue
        relative_text = source.get("file")
        expected_hash = source.get("sha256")
        if (not isinstance(relative_text, str) or not relative_text
                or not isinstance(expected_hash, str)
                or not re.fullmatch(r"[0-9a-f]{64}", expected_hash)):
            issues.append("source_identity_invalid")
            continue
        function_context = source.get("function_context")
        if (isinstance(function_context, dict)
                and function_context.get("status") in {"verified", "verified_truncated"}
                and function_context.get("file_sha256") != expected_hash):
            issues.append("function_source_identity_mismatch")
            continue
        relative = PurePosixPath(relative_text.replace("\\", "/"))
        if (relative.is_absolute() or not relative.parts
                or any(part in {"", ".", ".."} for part in relative.parts)
                or ":" in relative.parts[0]):
            issues.append("source_path_invalid")
            continue
        try:
            candidate = root
            for part in relative.parts:
                candidate = candidate / part
                if candidate.is_symlink():
                    raise ValueError("source path contains a symlink")
            path = candidate.resolve(strict=True)
            if not path.is_relative_to(root) or not path.is_file():
                issues.append("source_path_invalid")
                continue
            actual_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        except ValueError:
            issues.append("source_path_invalid")
            continue
        except OSError:
            issues.append("source_unavailable")
            continue
        if actual_hash != expected_hash:
            issues.append("source_hash_mismatch")
    return not issues, sorted(set(issues))


def _read_verified_function_context(
    lines: list[str], relative_file: str, actual_hash: str, ref: object,
    function_ranges: tuple[object, ...], *, max_lines: int = 64,
    max_line_chars: int = 240,
) -> dict[str, object]:
    """Return a bounded enclosing-function slice from the same source snapshot.

    Parser ranges are matched by exact file and symbol identity, then checked
    against the already-verified file hash and callsite line. Ambiguous,
    stale, partial, or out-of-range symbols produce no code slice.
    """
    call_line = getattr(ref, "line", None)
    enclosing = str(getattr(ref, "enclosing_function", "") or "")
    unavailable = {"status": "function_range_unavailable"}
    if not enclosing or not isinstance(call_line, int) or call_line < 1:
        return unavailable

    def _norm_file(value: object) -> str:
        return str(value or "").replace("\\", "/").lstrip("./")

    same_file = [
        item for item in function_ranges
        if _norm_file(getattr(item, "file", "")) == relative_file
        and str(getattr(item, "kind", "")) in {"function", "method"}
    ]
    exact = [
        item for item in same_file
        if str(getattr(item, "qualified_name", "") or "") == enclosing
    ]
    if len(exact) == 1:
        selected = exact[0]
    elif exact:
        return {"status": "ambiguous_function_identity"}
    else:
        short_name = enclosing.replace("::", ".").rsplit(".", 1)[-1]
        name_matches = [
            item for item in same_file
            if str(getattr(item, "name", "") or "") == short_name
        ]
        if len(name_matches) != 1:
            return {
                "status": (
                    "ambiguous_function_identity" if name_matches
                    else "function_range_unavailable"
                ),
            }
        selected = name_matches[0]

    symbol_hash = str(getattr(selected, "file_hash", "") or "").casefold()
    if (len(symbol_hash) < 8 or not re.fullmatch(r"[0-9a-f]{8,64}", symbol_hash)
            or not actual_hash.startswith(symbol_hash)):
        return {"status": "function_source_identity_mismatch"}
    if str(getattr(selected, "completeness", "unknown")) != "complete":
        return {"status": "function_range_partial"}

    line_start = getattr(selected, "line_start", None)
    line_end = getattr(selected, "line_end", None)
    if (not isinstance(line_start, int) or not isinstance(line_end, int)
            or line_start < 1 or line_end < line_start or line_end > len(lines)
            or not line_start <= call_line <= line_end):
        return {"status": "function_range_does_not_contain_callsite"}

    total_lines = line_end - line_start + 1
    truncated = total_lines > max_lines
    if truncated:
        center = call_line - line_start
        left = max(0, min(center - max_lines // 2, total_lines - max_lines))
        right = left + max_lines
    else:
        left, right = 0, total_lines
    excerpt = "\n".join(
        f"{index + line_start}: {lines[index + line_start - 1][:max_line_chars]}"
        for index in range(left, right)
    )
    return {
        "status": "verified_truncated" if truncated else "verified",
        "symbol": str(
            getattr(selected, "qualified_name", "")
            or getattr(selected, "name", "")
        )[:180],
        "file": relative_file,
        "file_sha256": actual_hash,
        "function_line_start": line_start,
        "function_line_end": line_end,
        "context_line_start": line_start + left,
        "context_line_end": line_start + right - 1,
        "truncated": truncated,
        "excerpt": excerpt,
    }


def _parse_focus_action_response(
    raw: object, *, allowed_choices: tuple[str, ...] | None = None,
) -> tuple[str, str]:
    """Validate a bounded lead-action decision without logging model output."""

    if not isinstance(raw, str) or not raw.strip():
        raise _FocusDecisionOutputError("empty_response")
    body = raw.strip()
    if body.startswith("```") and body.endswith("```"):
        lines = body.splitlines()
        if len(lines) >= 3 and lines[0].strip().startswith("```"):
            body = "\n".join(lines[1:-1]).strip()
    try:
        decoded = json.loads(body)
    except (TypeError, json.JSONDecodeError) as exc:
        raise _FocusDecisionOutputError("invalid_json") from exc
    if not isinstance(decoded, dict):
        raise _FocusDecisionOutputError("unexpected_shape")

    raw_choice = decoded.get("choice")
    choice_aliases = {
        "continue_one": "run_bounded_same_build_experiment",
        "run_bounded_same_build_experiment": "run_bounded_same_build_experiment",
        "probe_seeds": "probe_seed",
        "probe_seed": "probe_seed",
        "stop_unknown": "stop_unknown",
    }
    choice = choice_aliases.get(raw_choice) if isinstance(raw_choice, str) else None
    if (choice is None
            or allowed_choices is not None and choice not in allowed_choices):
        raise _FocusDecisionOutputError("invalid_choice")
    rationale = decoded.get("rationale")
    if not isinstance(rationale, str):
        raise _FocusDecisionOutputError("invalid_rationale")
    rationale = rationale.strip()
    if not rationale or len(rationale) > 300:
        raise _FocusDecisionOutputError("invalid_rationale")
    return choice, rationale


def _parse_focus_action_response_with_helper(
    raw: object, *, allowed_choices: tuple[str, ...],
    expected_helper_roles: tuple[str, ...] = ("helper_bundle",),
) -> tuple[str, str, tuple[tuple[str, str, str], ...]]:
    """Validate role-scoped use/rejection of local helper results.

    The legacy single disposition is accepted only when exactly one helper
    role is present. Multi-role contexts must disposition every role
    independently so rejection of one advisory cannot erase another role's
    measured delivery.
    """
    choice, rationale = _parse_focus_action_response(
        raw, allowed_choices=allowed_choices,
    )
    body = str(raw).strip()
    if body.startswith("```") and body.endswith("```"):
        lines = body.splitlines()
        if len(lines) >= 3:
            body = "\n".join(lines[1:-1]).strip()
    try:
        decoded = json.loads(body)
    except (TypeError, json.JSONDecodeError) as exc:
        raise _FocusDecisionOutputError("invalid_json") from exc
    allowed_roles = {"fact_extraction", "critic_review", "helper_bundle"}
    if (
        not expected_helper_roles
        or len(set(expected_helper_roles)) != len(expected_helper_roles)
        or not set(expected_helper_roles) <= allowed_roles
    ):
        raise _FocusDecisionOutputError("invalid_expected_helper_roles")

    role_data = decoded.get("helper_dispositions")
    if role_data is None:
        if len(expected_helper_roles) != 1:
            raise _FocusDecisionOutputError("missing_role_helper_dispositions")
        disposition = decoded.get("helper_disposition")
        reason = decoded.get("helper_disposition_reason")
        if not isinstance(disposition, str) or disposition not in {"used", "rejected"}:
            raise _FocusDecisionOutputError("invalid_helper_disposition")
        if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 200:
            raise _FocusDecisionOutputError("invalid_helper_disposition_reason")
        return choice, rationale, ((expected_helper_roles[0], disposition, reason.strip()),)

    if not isinstance(role_data, dict) or set(role_data) != set(expected_helper_roles):
        raise _FocusDecisionOutputError("invalid_role_helper_dispositions")
    parsed: list[tuple[str, str, str]] = []
    for role in expected_helper_roles:
        value = role_data.get(role)
        if not isinstance(value, dict) or set(value) != {"disposition", "reason"}:
            raise _FocusDecisionOutputError("invalid_role_helper_disposition_shape")
        disposition = value.get("disposition")
        reason = value.get("reason")
        if not isinstance(disposition, str) or disposition not in {"used", "rejected"}:
            raise _FocusDecisionOutputError("invalid_role_helper_disposition")
        if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 200:
            raise _FocusDecisionOutputError("invalid_role_helper_disposition_reason")
        parsed.append((role, disposition, reason.strip()))
    return choice, rationale, tuple(parsed)


def _request_focus_action_decision(
    generate: Callable[[str], str], prompt: str, *,
    allowed_choices: tuple[str, ...] = (
        "run_bounded_same_build_experiment", "stop_unknown",
    ),
    require_helper_disposition: bool = False,
    expected_helper_roles: tuple[str, ...] = (),
) -> tuple[str | None, str, int, str, str] | tuple[
    str | None, str, int, str, str, str, str,
    tuple[tuple[str, str, str], ...],
]:
    """Request once, retry a schema failure once, and return sanitized diagnostics."""

    retry_reason = ""
    last_error = ""
    last_attempt = 0
    for attempt in range(2):
        last_attempt = attempt
        attempt_prompt = prompt
        if attempt:
            choice_labels = {
                "run_bounded_same_build_experiment": "continue_one",
                "probe_seed": "probe_seeds",
                "stop_unknown": "stop_unknown",
            }
            expected = " or ".join(
                f'"{choice_labels[choice]}"' for choice in allowed_choices
            )
            attempt_prompt += (
                "\nThe prior response failed validation (" + retry_reason + "). "
                "Review the same evidence and return exactly one JSON object with "
                f'"choice" equal to {expected} and a '
                'brief "rationale" of 1 to 300 characters. Do not add other text.'
            )
            if require_helper_disposition or expected_helper_roles:
                role_spec = ", ".join(
                    expected_helper_roles or ("helper_bundle",)
                )
                attempt_prompt += (
                    ' Include "helper_dispositions" with exactly these role keys: '
                    f"{role_spec}. Each role maps to an object with "
                    '"disposition" equal to "used" or "rejected" and a '
                    '"reason" of 1 to 200 characters.'
                )
        try:
            raw_output = generate(attempt_prompt)
            if require_helper_disposition or expected_helper_roles:
                roles = expected_helper_roles or ("helper_bundle",)
                choice, rationale, dispositions = (
                    _parse_focus_action_response_with_helper(
                        raw_output, allowed_choices=allowed_choices,
                        expected_helper_roles=roles,
                    )
                )
                disposition_values = {item[1] for item in dispositions}
                aggregate = (
                    "used" if disposition_values == {"used"} else
                    "rejected" if disposition_values == {"rejected"} else
                    "mixed"
                )
                aggregate_reason = (
                    dispositions[0][2]
                    if len(dispositions) == 1 else
                    "Role-specific helper dispositions were recorded."
                )
                return (
                    choice, rationale, attempt, retry_reason, "",
                    aggregate, aggregate_reason, dispositions,
                )
            choice, rationale = _parse_focus_action_response(
                raw_output, allowed_choices=allowed_choices,
            )
            return choice, rationale, attempt, retry_reason, ""
        except _FocusDecisionOutputError as exc:
            last_error = exc.category
        except Exception as exc:
            # Persist only the exception class, never the provider body or prompt.
            category = getattr(exc, "category", None)
            wrapped = (
                _WRAPPED_PROVIDER_CATEGORY_RE.fullmatch(str(exc))
                if isinstance(exc, ValueError) else None
            )
            last_error = (
                category if isinstance(category, str)
                and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", category)
                else wrapped.group(1) if wrapped
                else f"provider_{type(exc).__name__}"
            )
            if last_error == "model_call_start_evidence_unavailable":
                break
        if attempt == 0:
            retry_reason = last_error
    if require_helper_disposition or expected_helper_roles:
        return (
            None, "", last_attempt, retry_reason, last_error,
            "not_used", last_error, (),
        )
    return None, "", last_attempt, retry_reason, last_error


def _is_libfuzzer_focus_function_rejection(log_text: str) -> bool:
    """Identify libFuzzer's exact rejection of a requested focus symbol."""

    return bool(_FOCUS_FUNCTION_REJECTION_RE.search(log_text or ""))

#: Repository root (``.../VulnAgent``), used only for the read-only code-identity
#: probe (git HEAD / dirty tree hash) written into run_identity.json.
_REPO_ROOT = Path(__file__).resolve().parents[3]

# The authorized libarchive cold build measured 1164.6s for the primary CMake
# configure alone. Allow 1800s for the coverage configure plus compilation;
# longhaul reserves the build, replay, and export/readback sequence or reports
# coverage as deferred before starting a partial measurement.
_COVERAGE_BUILD_TIMEOUT_S = 1800.0
_COVERAGE_REPLAY_TIMEOUT_S = 180.0
_COVERAGE_EXPORT_TIMEOUT_S = 300.0
# Timeouts are safety ceilings, not expected cost. A coverage configure plus
# compilation in the container-local /tmp tree measured 99s on
# research-base:libarchive-2026-10-23-deps; replay and export finish in
# seconds. Reserving the ceilings (2280s) made every short campaign defer the
# measurement, so reserve the measured cost with margin instead.
_COVERAGE_BUILD_RESERVE_S = 240.0
_COVERAGE_REPLAY_RESERVE_S = 60.0
_COVERAGE_EXPORT_RESERVE_S = 60.0
_COVERAGE_FRESH_RESERVE_S = (
    _COVERAGE_BUILD_RESERVE_S
    + _COVERAGE_REPLAY_RESERVE_S
    + _COVERAGE_EXPORT_RESERVE_S
)
_COVERAGE_REUSE_RESERVE_S = _COVERAGE_REPLAY_RESERVE_S + _COVERAGE_EXPORT_RESERVE_S
# EpisodeRunner refuses a round unless ``available - 30s overhead - 300s
# readback`` covers it. Protecting the coverage reserve below this floor would
# starve the short path's only round, so leave the balance with fuzz and report
# source coverage as deferred instead.
_COVERAGE_PROTECT_MIN_ROUND_S = 60.0 + 30.0 + 300.0
# Longhaul refuses a chunk unless ``available - 60s overhead - 300s readback``
# leaves at least 1s of fuzz budget. Do not protect the coverage reserve when
# doing so would starve chunk 0 of a short longhaul budget (e.g. 600s).
_COVERAGE_PROTECT_MIN_LONGHAUL_CHUNK_S = 60.0 + 300.0 + 1.0
_TURN_ACTION_READBACK_RESERVE_S = 420.0
_COVERAGE_RESERVE_NAME = "source_coverage"
_LONGHAUL_RESUME_MIN_BUDGET_S = 360.0
_SEED_PROBE_ROUND_SECONDS = 30
_SEED_PROBE_TASK_RESERVE_SECONDS = 2 * (
    _SEED_PROBE_ROUND_SECONDS + 30 + 300
)
_SEED_PROBE_MAX_CORPUS_FILES = 10_000
_SEED_PROBE_MAX_CORPUS_BYTES = 256 * 1024 * 1024
_HARNESS_PAIR_ROUND_SECONDS = 30
_HARNESS_PAIR_MIN_THROUGHPUT_RATIO = 0.8
_HARNESS_PAIR_MIN_RESERVE_SECONDS = (
    _HARNESS_PAIR_ROUND_SECONDS * 2
    + 2 * 90  # per-round timeout and evidence readback allowance
    + _COVERAGE_REUSE_RESERVE_S
    + _COVERAGE_FRESH_RESERVE_S
    + 90  # isolated candidate smoke gate
    + 180  # bounded candidate build allowance
)
#: Smoke output quota. A normal libFuzzer smoke run (``-runs=1``) prints a few
#: KB of status; 1 MiB (~200x that) accommodates verbose builds while catching
#: a harness or target that writes on every execution. Smoke runs at most a
#: couple of units, so exceeding this really does mean "writes output per call".
_SMOKE_OUTPUT_QUOTA_BYTES = 1024 * 1024
#: Only this much of the offending stream is copied into the stage record; the
#: full output stays in the runner manifest.
_SMOKE_OUTPUT_SAMPLE_BYTES = 16 * 1024
#: One sealed round log is capped at 8 MiB. Observed libbf rounds were 30-120 KB
#: (~70-250x below this), and eight capped logs still fit the 64 MiB episode
#: inventory budget. Exceeding it is recorded, never silently dropped.
_ROUND_LOG_TRUNCATE_BYTES = 8 * 1024 * 1024


def _harness_pair_execution_metrics(episode: EpisodeReport | None) -> dict[str, object]:
    """Summarize comparable throughput from one paired Harness trial.

    The acceptance rate comes only from libFuzzer's reported ``exec/s`` for
    every round. Exact execution counts and scheduled seconds are retained as
    corroborating facts, but a requested time budget is not treated as a wall
    clock throughput measurement. Missing rates stay unavailable, never zero.
    """

    rounds = tuple(getattr(episode, "rounds", ()) or ())
    records: list[dict[str, object]] = []
    scheduled_seconds = 0
    total_executions = 0
    exact_counts = bool(rounds)
    reported_rates_complete = bool(rounds)
    weighted_reported_rate = 0
    valid_seconds = True

    for item in rounds:
        seconds = getattr(item, "secs", None)
        valid_round_seconds = type(seconds) is int and seconds > 0
        if valid_round_seconds:
            scheduled_seconds += seconds
        else:
            valid_seconds = False

        executions = getattr(item, "executed", None)
        count_complete = (
            getattr(item, "execution_count_complete", False) is True
            and type(executions) is int and executions >= 0
        )
        if count_complete:
            total_executions += executions
        else:
            exact_counts = False

        reported_rate = getattr(item, "execs_per_sec", None)
        rate_complete = type(reported_rate) is int and reported_rate >= 0
        if rate_complete and valid_round_seconds:
            weighted_reported_rate += reported_rate * seconds
        else:
            reported_rates_complete = False

        records.append({
            "round_index": getattr(item, "round_index", None),
            "scheduled_seconds": seconds if valid_round_seconds else None,
            "executed_units": executions if count_complete else None,
            "execution_count_source": getattr(item, "execution_count_source", None)
            if count_complete else None,
            "execution_count_complete": count_complete,
            "libfuzzer_execs_per_sec": reported_rate if rate_complete else None,
        })

    rate: float | None = None
    rate_source: str | None = None
    if (valid_seconds and scheduled_seconds > 0
            and reported_rates_complete):
        rate = weighted_reported_rate / scheduled_seconds
        rate_source = "libfuzzer_reported_execs_per_sec"

    return {
        "status": "measured" if rate is not None else "unavailable",
        "rate_source": rate_source,
        "round_count": len(rounds),
        "scheduled_seconds": scheduled_seconds if valid_seconds else None,
        "executed_units": total_executions if exact_counts else None,
        "execution_count_complete": exact_counts,
        "executions_per_second": rate,
        "executions_per_scheduled_second": (
            total_executions / scheduled_seconds
            if valid_seconds and scheduled_seconds > 0 and exact_counts else None
        ),
        "libfuzzer_execs_per_sec_weighted": (
            weighted_reported_rate / scheduled_seconds
            if valid_seconds and scheduled_seconds > 0 and reported_rates_complete
            else None
        ),
        "rounds": records,
    }


def _compare_harness_pair_throughput(
    baseline: dict[str, object], candidate: dict[str, object],
) -> dict[str, object]:
    """Apply the pre-registered single-pair throughput guard."""

    baseline_rate = baseline.get("executions_per_second")
    candidate_rate = candidate.get("executions_per_second")
    baseline_seconds = baseline.get("scheduled_seconds")
    candidate_seconds = candidate.get("scheduled_seconds")
    source_matches = baseline.get("rate_source") == candidate.get("rate_source")
    valid = (
        baseline.get("status") == "measured"
        and candidate.get("status") == "measured"
        and source_matches
        and type(baseline_rate) in (int, float)
        and type(candidate_rate) in (int, float)
        and math.isfinite(float(baseline_rate))
        and math.isfinite(float(candidate_rate))
        and float(baseline_rate) > 0
        and type(baseline_seconds) is int and baseline_seconds > 0
        and type(candidate_seconds) is int and candidate_seconds > 0
    )
    if not valid:
        return {
            "status": "unavailable",
            "rate_source_matches": source_matches,
            "minimum_candidate_to_baseline_ratio": _HARNESS_PAIR_MIN_THROUGHPUT_RATIO,
            "candidate_to_baseline_ratio": None,
            "passes_gate": False,
        }

    ratio = float(candidate_rate) / float(baseline_rate)
    return {
        "status": "measured",
        "rate_source_matches": True,
        "minimum_candidate_to_baseline_ratio": _HARNESS_PAIR_MIN_THROUGHPUT_RATIO,
        "candidate_to_baseline_ratio": round(ratio, 8),
        "passes_gate": ratio + 1e-12 >= _HARNESS_PAIR_MIN_THROUGHPUT_RATIO,
    }


def _minimum_research_action_budget_s(
    action: str, *, coverage_built: bool,
) -> float:
    """Keep required measurement and readback funded without blocking useful fuzz.

    A fresh source-coverage build is expensive and may not fit the Task budget.
    In that case, a bounded same-build fuzz action can still produce honest
    inline feedback; its source attribution remains ``unavailable``. Harness
    improvement and paired seed probes retain their full measurement reserves.
    """

    if action in {"improve_harness", "fix_environment"}:
        coverage_reserve = _COVERAGE_FRESH_RESERVE_S
    elif action in {"fuzz", "collect_coverage", "targeted_probe"}:
        coverage_reserve = (
            _COVERAGE_REUSE_RESERVE_S if coverage_built else 0.0
        )
    elif action == "probe_seed":
        coverage_reserve = (
            _COVERAGE_REUSE_RESERVE_S
            if coverage_built else _COVERAGE_FRESH_RESERVE_S
        )
    else:
        coverage_reserve = 0.0
    return _TURN_ACTION_READBACK_RESERVE_S + coverage_reserve

from vulnagent.automation.episode_runner import (
    ActiveContainerRecoveryBusy, ContainerRunner, CrashRecord,
    EpisodeExecutionError, EpisodeReport,
    EpisodeRunner, RequiredEvidencePersistenceError, RoundResult, RunVerdict,
    MAX_RUNNER_EXPORT_BYTES_PER_ACTION, MAX_RUNNER_EXPORT_FILES_PER_ACTION,
    MAX_RUNNER_OUTPUT_BYTES_PER_STREAM,
    bound_episode_budgets,
    SeedDirMount, SeedFileEntry, SubprocessDockerRunner,
    describe_workspace_artifact, build_cov_sets_cmd,
    build_cov_replay_cmd,
)


from vulnagent.automation.budgeted_runner import TaskBudgetedContainerRunner
from vulnagent.automation.harness_gen import HarnessGenerator, validate_harness
from vulnagent.automation.harness_validity import (
    INPUT_PATH_ENV,
    INPUT_REACH_UNDETERMINED,
    SMOKE_CRASH_ON_SEED,
    SMOKE_OK,
    SMOKE_UNKNOWN,
    apply_runtime_input_reach,
    attribute_crash,
    blocking_harness_diagnostics,
    cap_taint_confidence,
    classify_smoke,
    gate_annotations,
    static_harness_validity,
)
from vulnagent.verification import crash_signature
from vulnagent.automation.harness_repair import (
    MAX_REPAIR_ATTEMPTS, extract_harness_candidate, repair_harness_once,
)
from vulnagent.automation.target_ingest import TargetIngestor
from vulnagent.automation.stages.ablation import normalize_ablated_stages
from vulnagent.automation.stages.context import DiscoveryContext
from vulnagent.automation.stages.coverage_handoff import (
    GATE_HARNESS_INVALID,
    GATE_INPUT_REACH_UNDETERMINED,
    HANDOFF_DEFERRED_INVALID_FIXED,
    build_crash_lifecycle,
    build_handoff_item,
    classify_raw_sample,
    crash_gate_status,
    record_final_coverage,
    verification_handoff_label,
)
from vulnagent.automation.stages.direction_triage import (
    DirectionTriagePorts,
    run_direction_triage,
)
from vulnagent.automation.stages.ingest import prepare_ingest
from vulnagent.automation.stages.static_prep import (
    apply_taint_projection,
    build_program_index_stage,
    establish_pre_execution_hypotheses,
    record_reachability_stage,
    record_taint_stage,
)
from vulnagent.automation.stages.snapshot import (
    _materialize_container_harness,
    _write_harness_manifest,
    _write_harness_snapshot,
)
from vulnagent.automation.stages.harness_and_build import (
    prepare_harness,
    record_harness_stage,
)
from vulnagent.automation.stages.seed_corpus import (
    ModelLedgerHooks,
    prepare_seed_corpus,
    record_seed_mount,
)
from vulnagent.fuzz.longhaul import (
    LonghaulPlan,
    build_libfuzzer_cmd,
)
from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    FuzzEngine,
    FuzzRequest,
    FuzzResult,
    SAFE_PRE_EXECUTION_REPLAY_CONTRACT,
    VerificationContext,
    VulnerabilityCandidate,
    VulnerabilityLocation,
)
from vulnagent.utils.task_progress import (
    persist_task_progress,
    task_progress_recorder_bound,
)
from vulnagent.utils.research_operation import (
    bind_research_operation,
    current_research_operation,
)
from vulnagent.llm.base import BaseLLM, llm_provider_identity
from vulnagent.llm.policy import (
    ModelDataPolicy,
    ModelGateway,
    ModelPolicy,
    ModelPurpose,
    ModelRequest,
    ModelRoute,
    ModelRouteError,
)
from vulnagent.llm.observability import (
    ModelCallRecorder,
    new_model_call_id,
    seal_context_manifest,
    sha256_text,
    utc_now_iso,
)
from vulnagent.llm.model_io_audit import audit_text, write_model_io
from vulnagent.research.artifact_gate import gate_harness_build, gate_seed_value
from vulnagent.research.coverage_adapt import decide_strategy
from vulnagent.research.cve_lookup import audit_crash
from vulnagent.research.llm_rca import (
    analyze_crash_root_cause,
    build_root_cause_prompt_with_context,
)
from vulnagent.research.run_identity import (
    build_research_run_record,
    collect_image_digest,
    collect_model_identity,
    collect_target_identity,
    collect_target_input_constraints_identity,
    collect_vuln_source_snapshot,
    write_run_identity_json,
)
from vulnagent.research.content_manifest import write_content_manifest
from vulnagent.research.crash_identity import (
    CrashIdentity,
    SealConflictError,
    new_episode_id,
    next_attempt_id,
    seal_directory,
    sha256_hex,
    write_crash_manifest,
)
from vulnagent.utils.build_identity import build_identity_id
from vulnagent.research.variant_entry import analyze_fix_patch
from vulnagent.automation.crash_minimizer import minimize_crash

from vulnagent.automation.longhaul_campaign import (
    CampaignIdentity,
    CHUNK_DEFERRED_BUDGET,
    CHUNK_FAILED,
    CHUNK_NO_LOG,
    CHUNK_SIGNAL_EXIT,
    CHUNK_TIMEOUT,
    CHUNK_TARGET_CRASH,
    ChunkResult,
    LonghaulCampaign,
    directory_sha256 as longhaul_directory_sha256,
    identity_from_paths,
    validate_checkpoint_receipt_chain,
)
from vulnagent.research.run_campaign import CampaignSession, RunBudget
from vulnagent.research.research_memory import ResearchMemoryRepository
from vulnagent.research.program_facts import mask_source_code
from vulnagent.research.reachability import ReachabilitySummary
from vulnagent.research.sink_catalog import SINK_TIER_ORDER
from vulnagent.research.taint import TaintSummary
from vulnagent.research.input_recipe import (
    materialize_experiment_inputs,
    resolve_binary_length_recipe,
    resolve_json_capacity_recipe,
)
from vulnagent.research.coverage_layers import (
    CoverageIdentity,
    identity_from_cov_blob,
    recompute_round_layers,
)
from vulnagent.research.turn_policy import (
    EpisodeObservation,
    TurnAction,
    TurnMemoryAdvice,
    decide_next_turn,
)
from vulnagent.research.direction_selection import (
    DIRECTIONS as AUTONOMOUS_DIRECTIONS,
    DirectionProbeObservation,
    build_direction_probe_command,
    parse_direction_probe,
    select_direction,
)
from vulnagent.research.turn_loop import (
    FocusActionReasoning,
    TurnActionOutcome,
    run_research_turns,
)
from vulnagent.research.decision_trace import DecisionTrace
from vulnagent.research.hypothesis import Hypothesis
from vulnagent.research.hypothesis_generator import (
    scope_hypotheses_to_instrumented_universe,
)
from vulnagent.research.hypothesis_state import HypothesisLedger
from vulnagent.research.model_helpers import (
    HelperOutputError,
    compact_facts_for_primary,
    critic_gate,
    critic_json_schema,
    critic_prompt,
    fact_extract_json_schema,
    fact_extract_prompt,
    helper_fact_candidates,
    parse_critic_advisory,
    parse_fact_selection,
)
from vulnagent.research.cmake_probe_cache import (
    cmake_probe_memo_key,
    find_legacy_cmake_probe_values,
    parse_cmake_probe_cache,
    read_completed_cmake_cache,
    render_cmake_probe_init,
)
from vulnagent.research.direction_probe_memory import (
    direction_probe_memo_key,
    directory_sha256,
    find_legacy_direction_probe,
    restore_direction_probe,
    store_direction_probe,
)
from vulnagent.research.memo_cache import ResearchMemoCache
from vulnagent.research.callsite_status import build_callsite_facts
from vulnagent.research.experiment_spec import (
    ExperimentObservation,
    build_experiment_spec,
    run_spec,
)
from vulnagent.research.seed_synthesis import (
    synthesize_grammar_seeds,
)
from vulnagent.verification.replay_job_builder import (
    build_replay_job,
    build_replay_job_from_crash_manifest,
)
from vulnagent.verification.behavior_regression import LegalSampleSpec
from vulnagent.verification.replay_verifier import detect_signature, parse_access_class, parse_top_frame


class _TaskEvidencePersistenceError(RequiredEvidencePersistenceError):
    """Stop research execution when required Task Evidence cannot be stored."""


def _legal_sample_specs_from_metadata(metadata: dict) -> list[LegalSampleSpec]:
    """Normalise the target-ingestion ``legal_samples`` config into specs.

    The target declares legal regression inputs on ingestion metadata as a list
    of dicts: ``{"path", "expected_behavior", "oracle", "required"}``.  A bad /
    missing entry is skipped (logged) rather than crashing the discovery loop;
    the builder itself fails closed if a declared sample file is absent.
    """
    raw = metadata.get("legal_samples")
    if not isinstance(raw, list):
        return []
    out: list[LegalSampleSpec] = []
    for item in raw:
        if not isinstance(item, dict):
            logger.warning("legal_samples entry is not a dict, skipped: %r", item)
            continue
        path = str(item.get("path") or "")
        if not path:
            logger.warning("legal_samples entry has no path, skipped: %r", item)
            continue
        oracle = item.get("oracle")
        out.append(LegalSampleSpec(
            path=path,
            sha256=str(item.get("sha256") or ""),
            expected_behavior=str(item.get("expected_behavior") or "clean_exit_with_output"),
            oracle=dict(oracle) if isinstance(oracle, dict) else None,
            required=bool(item.get("required", True)),
        ))
    return out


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

    def __init__(self, llm: BaseLLM | None, loop: asyncio.AbstractEventLoop,
                 budget=None) -> None:
        self.llm, self.loop, self.budget = llm, loop, budget
        self.calls = 0
        self.last_response = None
        self.last_error: BaseException | None = None
        self.last_provider_attempts: tuple[object, ...] = ()
        self.last_route: ModelRoute | None = None

    def is_available(self) -> tuple[bool, str]:
        enabled = self.llm is not None and not (
            self.budget is not None and self.budget.available is not None
            and self.budget.available <= 0.0
        )
        reason = "configured BaseLLM" if enabled else (
            "model budget exhausted" if self.llm is not None
            else "model generation disabled"
        )
        return enabled, reason

    def generate(
        self,
        prompt: str,
        model: str,
        *,
        max_tokens: int = 1024,
        temperature: float = 0.2,
        response_format: dict | None = None,
        reasoning_effort: str | None = None,
        request_timeout_seconds: float | None = None,
        system_prompt: str | None = None,
    ) -> str:
        if self.llm is None:
            raise ValueError("model generation disabled")
        # Harness generation needs a full C file (several entry calls); the
        # BaseLLM default of 192 tokens truncates it mid-function, which every
        # target then rejects as "unbalanced braces". 1024 tokens covers a
        # complete harness.
        reserved = None
        reserve_seconds = 300.0 if reasoning_effort == "max" else 180.0
        if request_timeout_seconds is not None:
            reserve_seconds = min(reserve_seconds, request_timeout_seconds)
        if self.budget is not None:
            reserved = self.budget.reserve("model", reserve_seconds)
            if reserved <= 0.0:
                raise ValueError("model budget exhausted before request")
        timeout_s = (
            min(reserve_seconds, reserved)
            if reserved is not None else reserve_seconds
        )
        if request_timeout_seconds is not None:
            timeout_s = min(timeout_s, request_timeout_seconds)
        started = time.monotonic()
        future = None
        tokens_used: int | None = None
        self.last_response = None
        self.last_error = None
        self.last_provider_attempts = ()
        try:
            options: dict[str, object] = {
                "max_tokens": max_tokens,
                "temperature": temperature,
            }
            if system_prompt:
                options["system_prompt"] = system_prompt
            if response_format is not None:
                options["response_format"] = response_format
            if reasoning_effort is not None:
                options["reasoning_effort"] = reasoning_effort
            self.calls += 1
            future = asyncio.run_coroutine_threadsafe(
                self.llm.generate_with_usage(prompt, **options), self.loop,
            )
            response = future.result(timeout=timeout_s)
            self.last_response = response
            self.last_provider_attempts = tuple(
                getattr(response, "provider_attempts", ()) or ()
            )
            tokens_used = response.usage.total_tokens
            if not response.content_is_final:
                raise _NonFinalModelResponseError("non-final model output rejected")
            return response.text
        except Exception as exc:
            self.last_error = exc
            error_usage = getattr(exc, "usage", None)
            if tokens_used is None and error_usage is not None:
                tokens_used = getattr(error_usage, "total_tokens", None)
            self.last_provider_attempts = tuple(
                getattr(exc, "attempts", ())
                or getattr(exc, "provider_attempts", ())
                or ()
            )
            if future is not None:
                future.cancel()
            category = _safe_provider_failure_category(exc)
            raise ValueError(f"configured model failed: {category}") from exc
        finally:
            if self.budget is not None:
                self.budget.settle(
                    "model", wall_seconds=time.monotonic() - started,
                    calls=1, tokens=tokens_used,
                )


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



def _normalized_source_path(value: str) -> str:
    text = str(value or "").replace("\\", "/").casefold()
    while text.startswith("./"):
        text = text[2:]
    return text



def _reachable_unobserved_sinks(
    summary: ReachabilitySummary | None,
    uncovered: set[str],
) -> list[str]:
    """Intersect reachable sinks with the uncovered function set (read-only)."""
    if summary is None:
        return []
    return sorted(set(summary.reachable_sinks) & set(uncovered))


def _runner_output_artifacts(
    workspace: Path,
    reference: str | Path | None,
) -> tuple[Path | None, list[dict[str, object]]]:
    """Validate bounded Runner output files and return recovery-checkable refs."""
    if not isinstance(reference, (str, Path)) or not str(reference):
        return None, []
    try:
        workspace_root = workspace.resolve(strict=True)
        raw_path = Path(reference)
        manifest_path = raw_path if raw_path.is_absolute() else workspace_root / raw_path
        if manifest_path.is_symlink():
            return None, []
        manifest_path = manifest_path.resolve(strict=True)
        manifest_path.relative_to(workspace_root)
        raw_manifest = manifest_path.read_bytes()
        if len(raw_manifest) > 64 * 1024:
            return None, []
        manifest = json.loads(raw_manifest)
        streams = manifest.get("streams") if isinstance(manifest, dict) else None
        if (not isinstance(manifest, dict)
                or manifest.get("schema") != "vulnagent-runner-output/1"
                or not isinstance(streams, dict)):
            return None, []
        refs: list[dict[str, object]] = []
        for stream_name, role in (
            ("stdout", "runner_stdout"),
            ("stderr", "runner_stderr"),
        ):
            stream = streams.get(stream_name)
            if not isinstance(stream, dict):
                return None, []
            relative = stream.get("path")
            digest = stream.get("stored_sha256")
            stored_bytes = stream.get("bytes_stored")
            if (not isinstance(relative, str) or not relative
                    or "\\" in relative):
                return None, []
            relative_path = PurePosixPath(relative)
            if (relative_path.is_absolute()
                    or any(part in {".", ".."} for part in relative_path.parts)
                    or type(stored_bytes) is not int
                    or stored_bytes < 0
                    or stored_bytes > MAX_RUNNER_OUTPUT_BYTES_PER_STREAM
                    or not isinstance(digest, str)
                    or re.fullmatch(r"[0-9a-f]{64}", digest) is None):
                return None, []
            artifact_path = manifest_path.parent.joinpath(*relative_path.parts)
            if artifact_path.is_symlink() or not artifact_path.is_file():
                return None, []
            artifact_path = artifact_path.resolve(strict=True)
            artifact_path.relative_to(workspace_root)
            if artifact_path.stat().st_size != stored_bytes:
                return None, []
            artifact_digest = _sha256_file(artifact_path)
            if artifact_digest != digest:
                return None, []
            refs.append({
                "role": role,
                "path": str(artifact_path),
                "sha256": artifact_digest,
            })
        refs.append({
            "role": "runner_output_manifest",
            "path": str(manifest_path),
            "sha256": hashlib.sha256(raw_manifest).hexdigest(),
            "validate_inventory": True,
        })
        return manifest_path, refs
    except (OSError, RuntimeError, ValueError, TypeError, json.JSONDecodeError):
        return None, []


# Names (relative to the run workspace) whose on-disk artifacts MUST be sealed
# against the active harness version before a closed-loop improvement starts
# overwriting them.  R2 / P0-B.
_RUN_ARTIFACT_DIRS = ("rounds", "crashes", "build")
_FUZZ_RESULT_CHECKPOINT_SCHEMA = "discovery-fuzz-result-checkpoint/1"
_FUZZ_RESULT_CHECKPOINT_MAX_BYTES = 1_000_000
#: AUD-18 D2 / LONGHAUL-ROBUST T4: preparation now covers admission + index
#: build + taint + harness build + seed harvest + direction triage, and is NOT
#: charged to the fuzz ``wall_cap``. Measured on the formal research path
#: (2026-11-05): 332.4 s + 309.9 s build + 72.0 s triage = 714.3 s; 1200 s keeps
#: a 1.68x margin above the measured worst case without hiding a real overrun.
_PREPARATION_WALL_CAP_SECONDS = 1200.0


def _preparation_overrun(elapsed_seconds: float) -> bool:
    """AUD-18 D2: True when preparation exceeded its own hard bound."""

    return elapsed_seconds > _PREPARATION_WALL_CAP_SECONDS


def _preparation_stage(elapsed_seconds: float) -> dict:
    """AUD-18 D2: the preparation record carrying the measured cost.

    ``budget_exhausted`` here is fail-closed evidence, not a degraded success:
    the caller returns before any fuzz campaign exists.
    """

    return {
        "status": (
            "budget_exhausted"
            if _preparation_overrun(elapsed_seconds)
            else "prepared"
        ),
        "elapsed_seconds": round(elapsed_seconds, 3),
        "wall_cap_seconds": _PREPARATION_WALL_CAP_SECONDS,
        "charged_to_fuzz_cap": False,
    }


def _restore_run_artifacts(workspace: Path, version: int) -> None:
    """Restore the ACTIVE ``workspace/{rounds,crashes,build}`` view from the
    sealed ``*-v{version}`` snapshot.

    Used when an improvement is rejected / errored / cancelled: the active view
    must become exactly that version again -- never ep1's logs next to the new
    binary.  The sealed snapshot is the single source of truth, so the live view
    cannot drift.  A missing sealed dir is treated as empty.
    """
    for name in _RUN_ARTIFACT_DIRS:
        active = workspace / name
        if active.exists():
            shutil.rmtree(active)
        sealed = workspace / f"{name}-v{version}"
        if sealed.is_dir():
            shutil.copytree(sealed, active)


def _seal_active_artifacts_once(workspace: Path, version: int) -> None:
    """Seal the live ``rounds/crashes/build`` into ``*-v{version}`` the FIRST
    time a new improvement is about to overwrite them -- and NEVER again.

    Stage A / guide 3.A item 4: a later probe/fuzz block legitimately
    overwrites the live dirs (its own evidence is already sealed as its own
    EpisodeRecord).  Re-sealing those live dirs into an existing version
    snapshot would either raise :class:`SealConflictError` or, worse, mix the
    later block's logs into that version's authoritative evidence.  An existing
    snapshot is the immutable truth; we only create it when it does not exist
    yet.
    """
    for name in _RUN_ARTIFACT_DIRS:
        dst = workspace / f"{name}-v{version}"
        if dst.is_dir():
            continue  # authoritative snapshot already sealed; never touch it
        src = workspace / name
        if not src.is_dir():
            continue
        try:
            seal_directory(src, dst)
        except SealConflictError as exc:  # pragma: no cover - defensive
            logger.error("seal conflict at version %s: %s", version, exc)
            raise


@dataclass(frozen=True, slots=True)
class EpisodeRecord:
    """One sealed, append-only record of one executed action block.

    Every action (initial run, accepted/rejected improvement, probe, fuzz,
    longhaul chunk) produces EXACTLY one of these immediately after the block
    finishes -- BEFORE the next action block overwrites the active
    ``workspace/rounds`` / ``workspace/crashes`` dirs.  Crash clustering later
    iterates the union of these records; it never re-reads the then-active dirs
    (which a later probe/fuzz block had already overwritten).

    Internal DTO only: nothing here touches ``vulnagent.contracts``.

    Attributes:
        episode_id: unique id of the block (never a fixed ``ep1`` alias).
        attempt_id: monotonic attempt counter persisted in the workspace.
        kind: initial | improve_accepted | improve_rejected | probe | fuzz |
            longhaul_chunk.
        action_seq: global execution order inside this run.
        harness_version: harness version that produced this block.
        build_id: content address of the build that produced it.
        rounds_dir: sealed host dir containing ``round_{i}.log`` /
            ``chunk_{i}.log``.
        crashes_dir: sealed host dir containing the crash inputs.
        log_name_pattern: ``"round"`` (short EpisodeRunner blocks) or
            ``"chunk"`` (longhaul chunks) -- the hand-off MUST look up the log
            under this exact name, not a hard-coded ``round_{i}.log``.
        crashes: the CrashRecords this block produced.
        verdict: RunVerdict label for the block.
        spent_seconds: real wall seconds the block burned.
        coverage_status: coverage layer status of the block.
    """

    episode_id: str
    attempt_id: int
    kind: str
    action_seq: int
    harness_version: int
    build_id: str
    rounds_dir: str
    crashes_dir: str
    log_name_pattern: str
    crashes: tuple = ()
    verdict: str = "clean"
    spent_seconds: float = 0.0
    coverage_status: str = "unavailable"
    #: Immutable harness snapshot that produced this block: host dir + the
    #: per-file sha256 manifest. A rejected improvement keeps both so a crash
    #: it produced can still be mapped back to the exact harness bytes.
    harness_dir: str = ""
    harness_files_sha256: dict = field(default_factory=dict)
    #: Actual measured sha256 of the generated fuzz binary (NOT the harness
    #: hash and NOT a tail of the compile log) -- together with the harness
    #: snapshot this is the build identity the block ran.
    binary_sha256: str = ""
    build_command: str = ""
    source_snapshot_id: str = ""


@dataclass(frozen=True, slots=True)
class BuildRecord:
    """Content-addressed identity of ONE successful build.

    Stage A / guide 3.A item 3: the old ``build_id`` was
    ``sha256(harness_sha | last-4KiB-of-compile-log)`` -- neither the produced
    binary nor the full build materials.  This record is measured ONCE after a
    build succeeds (binary sha256 + build-log sha256 + harness identity +
    source snapshot) and every EpisodeRecord of that build references THE SAME
    record (by :attr:`build_id`).

    Internal DTO only: nothing here touches ``vulnagent.contracts``.
    """

    version: int
    build_id: str
    binary_sha256: str
    build_command: str
    build_log_sha256: str
    harness_dir: str
    harness_sha256: str
    source_snapshot_id: str

    def to_dict(self) -> dict:
        return {
            "version": self.version, "build_id": self.build_id,
            "binary_sha256": self.binary_sha256, "build_command": self.build_command,
            "build_log_sha256": self.build_log_sha256, "harness_dir": self.harness_dir,
            "harness_sha256": self.harness_sha256,
            "source_snapshot_id": self.source_snapshot_id,
        }


def _seal_episode_record(workspace: Path, *, episode_id: str, attempt_id: int,
                         kind: str, action_seq: int, harness_version: int,
                         build_id: str, log_name_pattern: str,
                         crashes: tuple, verdict: str,
                         spent_seconds: float, coverage_status: str,
                         harness_dir: str = "",
                         harness_files_sha256: dict | None = None,
                         binary_sha256: str = "", build_command: str = "",
                         source_snapshot_id: str = "",
                         rounds_source: str | Path | None = None,
                         crashes_source: str | Path | None = None) -> EpisodeRecord:
    """Seal the active ``rounds``/``crashes`` dirs under
    ``workspace/episodes/<episode_id>/`` and return the immutable EpisodeRecord.

    MUST be called immediately after the action block finishes, before the
    next block overwrites the active dirs.  Because ``episode_id`` is unique per
    action, the seal target can never collide with a previous record -- and
    :func:`seal_directory` raises on content conflict instead of overwriting
    prior evidence.  A missing active dir degrades to an empty sealed dir
    rather than fabricating evidence.
    """
    episodes_root = workspace / "episodes"
    if episodes_root.is_symlink():
        raise ValueError("Episode root directory cannot be a symlink")
    episodes_root.mkdir(parents=True, exist_ok=True)
    ep_dir = episodes_root / episode_id
    ep_dir.mkdir(exist_ok=False)
    rounds_src = Path(rounds_source) if rounds_source is not None else workspace / "rounds"
    crashes_src = Path(crashes_source) if crashes_source is not None else workspace / "crashes"
    rounds_dst = ep_dir / "rounds"
    crashes_dst = ep_dir / "crashes"
    if rounds_src.is_symlink() or crashes_src.is_symlink():
        raise ValueError("active Episode artifact directory cannot be a symlink")
    if rounds_src.exists() and not rounds_src.is_dir():
        raise ValueError("active Episode rounds path is not a directory")
    if crashes_src.exists() and not crashes_src.is_dir():
        raise ValueError("active Episode crashes path is not a directory")
    if rounds_src.is_dir():
        seal_directory(rounds_src, rounds_dst)
    else:
        rounds_dst.mkdir()
    if crashes_src.is_dir():
        seal_directory(crashes_src, crashes_dst)
    else:
        crashes_dst.mkdir()
    return EpisodeRecord(
        episode_id=episode_id, attempt_id=attempt_id, kind=kind,
        action_seq=action_seq, harness_version=harness_version,
        build_id=build_id, rounds_dir=str(rounds_dst),
        crashes_dir=str(crashes_dst), log_name_pattern=log_name_pattern,
        crashes=tuple(crashes), verdict=verdict,
        spent_seconds=spent_seconds, coverage_status=coverage_status,
        harness_dir=harness_dir,
        harness_files_sha256=dict(harness_files_sha256 or {}),
        binary_sha256=binary_sha256, build_command=build_command,
        source_snapshot_id=source_snapshot_id,
    )


def _seal_chunk_episode(workspace: Path, *, result, attempt_id: int,
                        action_seq: int, version: int, brec,
                        crashes: tuple,
                        rounds_source: str | Path | None = None,
                        crashes_source: str | Path | None = None) -> EpisodeRecord:
    """Seal ONE longhaul chunk's OWN artifacts into ``episodes/<episode_id>/``.

    Guide 3.B: Discovery receives every :class:`ChunkResult` on the spot and
    seals it immediately -- BEFORE the next chunk overwrites the active
    ``rounds/`` / ``crashes/`` dirs.  Unlike :func:`_seal_episode_record` (which
    copies whole dirs), this copies ONLY this chunk's own log file
    (``chunk_{index}.log``) and ONLY the crash inputs this chunk produced, so a
    later chunk's artifacts never leak into an earlier chunk's record.

    Robustness (AGENTS.md §10): a missing log file or crash input, a corrupt
    copy or a permission error is logged and degrades to an empty sealed dir;
    it never raises out of this function into the campaign loop.  The chunk's
    own status (``no_log`` / ``failed`` / ...) already states what happened.
    """
    rounds_dst = workspace / "episodes" / result.episode_id / "rounds"
    crashes_dst = workspace / "episodes" / result.episode_id / "crashes"
    rounds_dst.mkdir(parents=True, exist_ok=True)
    crashes_dst.mkdir(parents=True, exist_ok=True)

    rounds_root = Path(rounds_source) if rounds_source is not None else workspace / "rounds"
    crashes_root = Path(crashes_source) if crashes_source is not None else workspace / "crashes"
    log_src = rounds_root / f"chunk_{result.index}.log"
    try:
        if log_src.is_file():
            shutil.copyfile(log_src, rounds_dst / f"chunk_{result.index}.log")
        else:
            logger.warning(
                "chunk %d log missing on host at %s; sealed episode %s carries "
                "no log (its status already says so)",
                result.index, log_src, result.episode_id)
    except OSError as exc:
        logger.error("failed to seal chunk %d log: %s", result.index, exc)

    for name in result.new_crash_names:
        crash_src = crashes_root / name
        try:
            if crash_src.is_file():
                shutil.copyfile(crash_src, crashes_dst / name)
            else:
                logger.warning("chunk %d crash input %s missing on host",
                               result.index, name)
        except OSError as exc:
            logger.error("failed to seal chunk crash %s: %s", name, exc)

    hfiles: dict = {}
    hdir_str = ""
    if brec is not None:
        hdir_str = str(getattr(brec, "harness_dir", "") or "")
        try:
            hdir = Path(hdir_str)
            if hdir.is_dir():
                hfiles = {p.name: sha256_hex(p)
                           for p in sorted(hdir.iterdir()) if p.is_file()}
        except OSError as exc:
            logger.warning("harness snapshot manifest read failed: %s", exc)

    return EpisodeRecord(
        episode_id=result.episode_id, attempt_id=attempt_id,
        kind="longhaul_chunk", action_seq=action_seq,
        harness_version=version,
        build_id=getattr(brec, "build_id", "") or "",
        rounds_dir=str(rounds_dst), crashes_dir=str(crashes_dst),
        log_name_pattern="chunk", crashes=crashes, verdict=result.status,
        spent_seconds=float(result.spent_seconds),
        coverage_status=("ok" if result.ft_after is not None else "unavailable"),
        harness_dir=hdir_str, harness_files_sha256=hfiles,
        binary_sha256=getattr(brec, "binary_sha256", "") or "",
        build_command=getattr(brec, "build_command", "") or "",
        source_snapshot_id=getattr(brec, "source_snapshot_id", "") or "",
    )


_HARNESS_STDOUT_WRITE_RE = re.compile(
    r"\b(?:printf|puts|putchar|putc)\s*\(|"
    r"\b(?:fprintf|fputs|fputc|fwrite)\s*\([^;]*?\bstdout\b"
)


def _smoke_output_assessment(
    smoke_log: str, harness_text: str,
) -> dict[str, object]:
    """Attribute smoke output volume, without trusting the harness name.

    A smoke run executes at most a couple of units, so output beyond the quota
    means "this writes on every execution". Static stdout call sites in the
    harness source separate a harness defect from a chatty target; the two get
    different diagnostics but both stop the campaign (fail-closed).
    """
    raw = smoke_log.encode("utf-8", "replace")
    assessment: dict[str, object] = {
        "schema": "smoke-output-quota/1",
        "bytes": len(raw),
        "quota_bytes": _SMOKE_OUTPUT_QUOTA_BYTES,
        "status": "within_quota",
    }
    if len(raw) <= _SMOKE_OUTPUT_QUOTA_BYTES:
        return assessment
    stripped = re.sub(r"/\*.*?\*/|//[^\n]*", " ", harness_text, flags=re.S)
    sites = len(_HARNESS_STDOUT_WRITE_RE.findall(stripped))
    assessment.update({
        "status": "quota_exceeded",
        "attribution": "harness" if sites else "target",
        "attribution_basis": (
            f"{sites} stdout write site(s) in the harness source"
            if sites else
            "no stdout write site in the harness source; the target itself writes"
        ),
        "sample": smoke_log[:_SMOKE_OUTPUT_SAMPLE_BYTES],
    })
    return assessment


def _smoke_output_diagnostic(assessment: dict[str, object]) -> str:
    """Human- and machine-readable reason for a quota-exceeded smoke run."""
    attribution = str(assessment.get("attribution") or "unknown")
    if attribution == "harness":
        hint = (
            "the harness writes output on every execution; remove its print "
            "calls -- a fuzz harness must stay silent"
        )
    else:
        hint = (
            "the target writes output on every execution; quiet or redirect its "
            "logging before fuzzing, otherwise the round log is pure noise"
        )
    return (
        f"smoke output quota exceeded ({attribution}): "
        f"{assessment.get('bytes')} bytes > {assessment.get('quota_bytes')}; {hint}"
    )


def _truncate_round_logs(episode_dir: Path) -> list[dict[str, object]]:
    """Cap sealed round logs and leave an explicit truncation record.

    The file keeps its first ``_ROUND_LOG_TRUNCATE_BYTES``; the original size
    and the kept size are written next to it as ``<log>.truncation.json`` and
    into the episode manifest, so downstream consumers know the evidence is
    incomplete instead of assuming the log is whole.
    """
    rounds_dir = episode_dir / "rounds"
    truncated: list[dict[str, object]] = []
    if rounds_dir.is_symlink() or not rounds_dir.is_dir():
        return truncated
    for path in sorted(rounds_dir.glob("*.log")):
        if path.is_symlink() or not path.is_file():
            continue
        original_bytes = path.stat().st_size
        if original_bytes <= _ROUND_LOG_TRUNCATE_BYTES:
            continue
        with path.open("rb") as stream:
            head = stream.read(_ROUND_LOG_TRUNCATE_BYTES)
        temporary = path.with_name(f".{path.name}.truncate.tmp")
        with temporary.open("wb") as stream:
            stream.write(head)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        row: dict[str, object] = {
            "schema": "round-log-truncation/1",
            "path": f"rounds/{path.name}",
            "truncated": True,
            "original_bytes": original_bytes,
            "kept_bytes": len(head),
            "reason": "round log exceeded the per-log cap; later bytes were dropped",
        }
        sidecar = path.with_name(f"{path.name}.truncation.json")
        sidecar.write_text(
            json.dumps(row, ensure_ascii=False, sort_keys=True, indent=1) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        truncated.append(row)
    return truncated


def _episode_file_inventory(episode_dir: Path) -> list[dict[str, object]]:
    """Return a bounded content inventory for one sealed episode directory."""
    inventory: list[dict[str, object]] = []
    inventory_bytes = 0
    for root_name in ("rounds", "crashes"):
        root = episode_dir / root_name
        if not root.exists():
            continue
        if root.is_symlink() or not root.is_dir():
            raise ValueError(f"Episode {root_name} directory is invalid")
        for path in sorted(root.rglob("*")):
            if path.is_symlink():
                raise ValueError("Episode contains a symlink")
            if path.is_dir():
                continue
            if not path.is_file():
                raise ValueError("Episode contains a non-regular file")
            relative = path.relative_to(episode_dir).as_posix()
            digest = hashlib.sha256()
            size = 0
            with path.open("rb") as stream:
                for block in iter(lambda: stream.read(65536), b""):
                    size += len(block)
                    if inventory_bytes + size > 64 * 1024 * 1024:
                        raise ValueError("Episode artifact inventory exceeds limits")
                    digest.update(block)
            inventory_bytes += size
            inventory.append({
                "path": relative,
                "size_bytes": size,
                "sha256": digest.hexdigest(),
            })
            if len(inventory) > 4096 or inventory_bytes > 64 * 1024 * 1024:
                raise ValueError("Episode artifact inventory exceeds limits")
    return inventory

def _episode_record_payload(
    record: EpisodeRecord, *, workspace_root: Path,
) -> dict[str, object]:
    """Serialize an EpisodeRecord with workspace-relative artifact paths."""
    payload = asdict(record)
    for key in ("rounds_dir", "crashes_dir", "harness_dir"):
        raw = payload.get(key)
        if not raw:
            payload[key] = ""
            continue
        path = Path(str(raw)).resolve(strict=False)
        try:
            payload[key] = path.relative_to(workspace_root).as_posix()
        except ValueError as exc:
            raise ValueError(f"Episode {key} escaped the run workspace") from exc
    return payload


def _persist_episode_manifest(
    episode_dir: Path, payload: dict[str, object],
) -> tuple[Path, str]:
    """Atomically persist a bounded episode manifest and return its digest."""
    manifest_path = episode_dir / "episode_record.json"
    encoded = json.dumps(
        payload, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")
    if len(encoded) > 1024 * 1024:
        raise ValueError("Episode manifest exceeds 1 MiB")

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{manifest_path.name}.", suffix=".tmp", dir=episode_dir,
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_path, manifest_path)
        if os.name == "posix":
            directory_fd = os.open(episode_dir, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        try:
            temporary_path.unlink(missing_ok=True)
        except OSError:
            logger.warning("failed to remove temporary episode manifest %s", temporary_path)
    return manifest_path, hashlib.sha256(encoded).hexdigest()


def _write_episode_record_manifest(
    workspace: Path,
    *,
    record: EpisodeRecord,
    task_id: str,
    run_id: str,
    target_id: str,
    observation: dict[str, object],
) -> tuple[Path, str]:
    """Persist an identity-bound manifest for a completed short Episode action."""
    workspace_root = workspace.resolve(strict=True)
    episodes_root = workspace_root / "episodes"
    if episodes_root.is_symlink() or not episodes_root.is_dir():
        raise ValueError("Episode root directory is unavailable or symlinked")
    if (
        not isinstance(record.episode_id, str)
        or re.fullmatch(r"ep-[0-9a-f]{12}", record.episode_id) is None
    ):
        raise ValueError("Episode identifier is invalid")
    episode_dir = episodes_root / record.episode_id
    if episode_dir.is_symlink() or not episode_dir.is_dir():
        raise ValueError("Episode directory is unavailable or symlinked")
    episode_dir = episode_dir.resolve(strict=True)
    if episode_dir.parent != episodes_root.resolve(strict=True):
        raise ValueError("Episode directory escaped the run workspace")
    for root_name in ("rounds", "crashes"):
        root = episode_dir / root_name
        if root.is_symlink():
            raise ValueError(f"Episode {root_name} directory is symlinked")
        root.mkdir(exist_ok=True)

    expected_dirs = {
        "rounds_dir": episode_dir / "rounds",
        "crashes_dir": episode_dir / "crashes",
    }
    for field_name, expected_path in expected_dirs.items():
        raw = getattr(record, field_name)
        if Path(raw).resolve(strict=False) != expected_path.resolve(strict=True):
            raise ValueError(f"Episode {field_name} does not match its manifest directory")

    # Cap oversized round logs BEFORE the content inventory and seal, and put
    # the truncation fact into the signed manifest. The 64 MiB inventory cap
    # alone would abort the whole episode (as it did for a 426 MB libbf log);
    # this keeps the head of the log and records what was dropped.
    truncations = _truncate_round_logs(episode_dir)
    if truncations:
        observation["round_log_truncation"] = truncations

    inventory = _episode_file_inventory(episode_dir)
    by_path = {str(item["path"]): item for item in inventory}
    round_rows = observation.get("rounds")
    if not isinstance(round_rows, list) or len(round_rows) > 64:
        raise ValueError("Episode round observation is invalid or exceeds limits")
    for row in round_rows:
        if not isinstance(row, dict) or type(row.get("round_index")) is not int:
            raise ValueError("Episode round observation identity is invalid")
        if f"rounds/round_{row['round_index']}.log" not in by_path:
            raise ValueError("Episode round log is missing from its sealed inventory")
    for crash in record.crashes:
        if (
            not crash.input_name
            or Path(crash.input_name).name != crash.input_name
            or crash.input_name in {".", ".."}
            or not re.fullmatch(r"[A-Za-z0-9_.-]{1,240}", crash.input_name)
        ):
            raise ValueError("Episode crash filename is invalid")
        item = by_path.get(f"crashes/{crash.input_name}")
        if item is None:
            raise ValueError("Episode crash input is missing from its sealed inventory")
        if (
            crash.input_sha256
            and crash.input_sha256 != item.get("sha256")
        ):
            raise ValueError("Episode crash input digest differs from its record")
    if len(record.crashes) > 10_000:
        raise ValueError("Episode crash inventory exceeds manifest limits")
    return _persist_episode_manifest(episode_dir, {
        "schema": "discovery-episode-record/1",
        "file_inventory_schema": "content-file-inventory/2",
        "inventory_roots": ["rounds", "crashes"],
        "task_id": task_id,
        "run_id": run_id,
        "target_id": target_id,
        "episode_record": _episode_record_payload(
            record, workspace_root=workspace_root,
        ),
        "episode_observation": observation,
        "files": inventory,
    })


def _write_longhaul_episode_manifest(
    workspace: Path,
    *,
    record: EpisodeRecord,
    result: ChunkResult,
    task_id: str,
    target_id: str,
) -> tuple[Path, str]:
    """Atomically persist a bounded, content-addressed Longhaul EpisodeRecord.

    The in-memory record is needed by the current crash-to-candidate handoff.
    This manifest preserves the same identity and sealed-file links across a
    process restart, without copying logs or crash inputs into Task Evidence.
    It is an evidence artifact, not by itself authorization to resume a run.
    """
    workspace_root = workspace.resolve(strict=True)
    episode_dir = Path(record.rounds_dir).parent
    if episode_dir.is_symlink() or not episode_dir.is_dir():
        raise ValueError("Longhaul episode directory is unavailable or symlinked")
    episode_dir = episode_dir.resolve(strict=True)
    expected_episode_parent = (workspace_root / "episodes").resolve(strict=True)
    if episode_dir.parent != expected_episode_parent:
        raise ValueError("Longhaul episode directory escaped the run workspace")

    inventory = _episode_file_inventory(episode_dir)

    by_path = {str(item["path"]): item for item in inventory}
    if result.log_sha256:
        log_relative = f"rounds/chunk_{result.index}.log"
        log_item = by_path.get(log_relative)
        log_path = episode_dir / log_relative
        normalized_log_sha256 = ""
        if log_item is not None:
            normalized_log_sha256 = hashlib.sha256(
                log_path.read_text(
                    encoding="utf-8", errors="surrogateescape",
                ).encode("utf-8", errors="surrogateescape")
            ).hexdigest()
        if log_item is None or normalized_log_sha256 != result.log_sha256:
            raise ValueError("sealed Longhaul log is missing or changed")
    for name, expected_sha256 in zip(
        result.new_crash_names, result.new_crash_sha256,
    ):
        crash_item = by_path.get(f"crashes/{name}")
        if (
            crash_item is None
            or not expected_sha256
            or crash_item["sha256"] != expected_sha256
        ):
            raise ValueError("sealed Longhaul crash input is missing or changed")
    if len(result.new_crash_names) != len(result.new_crash_sha256):
        raise ValueError("Longhaul crash names and hashes have different lengths")

    payload = {
        "schema": "discovery-episode-record/1",
        "file_inventory_schema": "content-file-inventory/2",
        "inventory_roots": ["rounds", "crashes"],
        "task_id": task_id,
        "run_id": result.run_id,
        "target_id": target_id,
        "episode_record": _episode_record_payload(
            record, workspace_root=workspace_root,
        ),
        "chunk_observation": {
            "chunk_id": result.chunk_id,
            "index": result.index,
            "status": result.status,
            "reason": result.reason[:512],
            "exit_code": result.exit_code,
            "spent_seconds": result.spent_seconds,
            "executed_units": result.executed_units,
            "executed_units_source": result.executed_units_source,
            "executed_units_complete": result.executed_units_complete,
            "execs_per_sec": result.execs_per_sec,
            "ft_before": result.ft_before,
            "ft_after": result.ft_after,
            "cov_before": result.cov_before,
            "cov_after": result.cov_after,
            "corpus_hash_before": result.corpus_hash_before,
            "corpus_hash_after": result.corpus_hash_after,
            "budget_consumed_seconds": result.budget_consumed_seconds,
            "budget_remaining_seconds": result.budget_remaining_seconds,
            "log_sha256": result.log_sha256,
            "new_crashes": [
                {"name": name, "sha256": digest}
                for name, digest in zip(
                    result.new_crash_names, result.new_crash_sha256,
                )
            ],
        },
        "files": inventory,
    }
    return _persist_episode_manifest(episode_dir, payload)


def _restore_longhaul_episode_record(workspace: Path, evidence: Evidence) -> EpisodeRecord:
    """Rebuild a sealed episode from its Task Evidence and checked manifest.

    This reconstructs one completed observation; it does not authorize a
    campaign resume or replay any action.
    """
    from vulnagent.core.checkpoint import validate_evidence_artifact_identities

    artifact_problems = validate_evidence_artifact_identities([evidence])
    if artifact_problems:
        raise ValueError(
            "Longhaul episode evidence failed artifact validation: "
            + ",".join(artifact_problems[:8])
        )
    refs = evidence.data.get("artifact_file_refs")
    if not isinstance(refs, list) or len(refs) != 1:
        raise ValueError("Longhaul episode manifest reference is invalid")
    ref = refs[0]
    if (not isinstance(ref, dict) or ref.get("role") != "episode_record"
            or ref.get("validate_inventory") is not True):
        raise ValueError("Longhaul episode manifest reference is invalid")
    raw = Path(ref["path"]).read_bytes()
    if len(raw) > 1024 * 1024 or hashlib.sha256(raw).hexdigest() != ref.get("sha256"):
        raise ValueError("Longhaul episode manifest changed during restoration")
    payload = json.loads(raw)
    if (not isinstance(payload, dict)
            or payload.get("schema") != "discovery-episode-record/1"
            or payload.get("file_inventory_schema") != "content-file-inventory/2"
            or not isinstance(payload.get("episode_record"), dict)
            or payload.get("task_id") != evidence.task_id
            or payload.get("run_id") != evidence.data.get("run_id")
            or payload.get("target_id") != evidence.data.get("target_id")):
        raise ValueError("Longhaul episode manifest schema is invalid")
    observation = payload.get("chunk_observation")
    expected_observation = {
        "chunk_id": evidence.data.get("chunk_id"),
        "index": evidence.data.get("chunk_index"),
        "status": evidence.data.get("status"),
        "reason": evidence.data.get("reason"),
        "exit_code": evidence.data.get("exit_code"),
        "spent_seconds": evidence.data.get("spent_seconds"),
        "executed_units": evidence.data.get("executed_units"),
        "executed_units_source": evidence.data.get("executed_units_source"),
        "executed_units_complete": evidence.data.get("executed_units_complete"),
        "execs_per_sec": evidence.data.get("execs_per_sec"),
        "ft_before": evidence.data.get("ft_before"),
        "ft_after": evidence.data.get("ft_after"),
        "cov_before": evidence.data.get("cov_before"),
        "cov_after": evidence.data.get("cov_after"),
        "corpus_hash_before": evidence.data.get("corpus_hash_before"),
        "corpus_hash_after": evidence.data.get("corpus_hash_after"),
        "budget_consumed_seconds": evidence.data.get("budget_consumed_seconds"),
        "budget_remaining_seconds": evidence.data.get("budget_remaining_seconds"),
        "log_sha256": evidence.data.get("log_sha256"),
    }
    if not isinstance(observation, dict) or any(
        observation.get(key) != value
        for key, value in expected_observation.items()
    ):
        raise ValueError("Longhaul chunk Evidence and episode manifest differ")
    saved_crashes = observation.get("new_crashes")
    evidence_crashes = evidence.data.get("new_crashes")
    if (
        not isinstance(saved_crashes, list)
        or not isinstance(evidence_crashes, list)
        or evidence.data.get("new_crash_count") != len(saved_crashes)
        or saved_crashes[:32] != evidence_crashes
        or evidence.data.get("new_crashes_truncated") is not (len(saved_crashes) > 32)
    ):
        raise ValueError("Longhaul crash inventory differs from chunk Evidence")
    fields = dict(payload["episode_record"])
    crashes = fields.get("crashes")
    if not isinstance(crashes, list):
        raise ValueError("Longhaul episode crashes are invalid")
    fields["crashes"] = tuple(CrashRecord(**crash) for crash in crashes)
    root = workspace.resolve(strict=True)
    for key in ("rounds_dir", "crashes_dir", "harness_dir"):
        value = fields.get(key)
        if not isinstance(value, str):
            raise ValueError("Longhaul episode path is invalid")
        if value:
            relative = PurePosixPath(value)
            if (relative.is_absolute() or "\\" in value
                    or any(part in {".", ".."} for part in relative.parts)):
                raise ValueError("Longhaul episode path escaped workspace")
            resolved = root.joinpath(*relative.parts).resolve(strict=False)
            if not resolved.is_relative_to(root):
                raise ValueError("Longhaul episode path escaped workspace")
            fields[key] = str(resolved)
    restored = EpisodeRecord(**fields)
    if (restored.kind != "longhaul_chunk"
            or restored.episode_id != evidence.data.get("episode_id")):
        raise ValueError("Longhaul episode identity mismatch")
    episodes_root = (root / "episodes").resolve(strict=True)
    episode_dir = episodes_root / restored.episode_id
    if (episode_dir.is_symlink() or episode_dir.resolve(strict=True).parent != episodes_root
            or Path(ref["path"]).resolve(strict=True).parent != episode_dir.resolve(strict=True)
            or Path(restored.rounds_dir) != episode_dir / "rounds"
            or Path(restored.crashes_dir) != episode_dir / "crashes"):
        raise ValueError("Longhaul episode artifact location mismatch")
    return restored


def _parse_libfuzzer_units(smoke_log: str) -> int | None:
    """Parse libFuzzer's explicit executed-unit count from its output.

    Prefer the final-stats counter. Some libFuzzer builds omit that counter
    even after a clean run, so accept the explicit ``Done N runs`` completion
    footer as a fallback. Return None when neither marker exists; never infer
    execution from exit status, coverage, or a hard-coded value.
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
    for line in reversed(smoke_log.splitlines()):
        match = re.match(r"\s*Done\s+(\d+)\s+runs\b", line)
        if match:
            try:
                return int(match.group(1))
            except ValueError:
                return None
    return None


def _portable_runner_identity(runner: object) -> dict[str, Any] | None:
    """Read stable executor settings while dropping per-run host paths/state."""
    provider = getattr(runner, "checkpoint_identity", None)
    if not callable(provider):
        return None
    try:
        raw = provider()
    except Exception:
        return None
    if not isinstance(raw, dict):
        return None
    base = raw.get("runner", raw)
    if not isinstance(base, dict):
        return None
    allowed = (
        "adapter", "image", "docker_bin", "cpus", "memory", "pids_limit",
        "network", "network_mode", "cpu_quota", "security_profile",
    )
    stable = {key: base[key] for key in allowed if key in base}
    mounts = base.get("read_only_mounts")
    if isinstance(mounts, list):
        stable["read_only_mounts"] = [
            {"container": item.get("container")}
            for item in mounts if isinstance(item, dict) and item.get("container")
        ]
    if not stable:
        return None
    identity = {
        "adapter": str(raw.get("adapter") or stable.get("adapter") or "unknown"),
        "runner": stable,
    }
    try:
        # Enforce JSON portability and reject NaN / process objects.
        return json.loads(json.dumps(
            identity, sort_keys=True, separators=(",", ":"), allow_nan=False,
        ))
    except (TypeError, ValueError):
        return None


def _workspace_host_path(workspace: Path, container_path: str) -> Path:
    """Map an absolute ``/workspace`` path to an existing in-workspace path.

    Longhaul identity hashes the actual host-side seed directory used by the
    container. Reject traversal, paths outside ``/workspace``, missing paths,
    and a symlinked root so a changed or redirected seed set cannot be
    mistaken for the original checkpoint input.
    """
    container = PurePosixPath(container_path)
    try:
        relative = container.relative_to(PurePosixPath("/workspace"))
    except ValueError as exc:
        raise ValueError("Longhaul path must be inside /workspace") from exc
    if not relative.parts or any(part in {".", ".."} for part in relative.parts):
        raise ValueError("Longhaul path must name a child of /workspace")

    root = workspace.resolve(strict=True)
    candidate = workspace.joinpath(*relative.parts)
    if candidate.is_symlink():
        raise ValueError("Longhaul input directory cannot be a symlink")
    resolved = candidate.resolve(strict=True)
    if root not in resolved.parents:
        raise ValueError("Longhaul path resolves outside the task workspace")
    return candidate


def _semantic_memory_callsite_ids(
    program_index: object,
    selected_callsite_ids: set[str],
    source_tree_sha256: str,
) -> list[str]:
    """Derive cross-Task callsite IDs from source-scoped semantic facts."""
    result: set[str] = set()
    for ref in getattr(program_index, "call_sites", ()):
        if getattr(ref, "stable_callsite_id", "") not in selected_callsite_ids:
            continue
        facts = {
            "source_tree_sha256": source_tree_sha256,
            "file": getattr(ref, "file", ""),
            "line": getattr(ref, "line", None),
            "enclosing_function": getattr(ref, "enclosing_function", ""),
            "callee_name": getattr(ref, "callee_name", ""),
            "entry_api": getattr(ref, "entry_api", ""),
        }
        encoded = json.dumps(facts, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True)
        result.add("semantic-" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:24])
    return sorted(result)



_FUZZ_TARGET_ACTIONS = frozenset({"bounded_fuzz", "change_input_strategy"})
