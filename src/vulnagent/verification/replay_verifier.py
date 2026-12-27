"""P0-3 / §4-D: independent second-execution verifier.

The research loop's positive evidence is only the FIRST execution. This
verifier re-runs the crash independently in a CLEAN run directory with the
same input / target source / harness / build configuration, cross-checks the
sanitizer signature against the expected root cause, and compares a fixed
build under the identical input and environment.

Section 4-D semantics (course_high_score_guide §4.D):
  * The four-tuple (``fault_reproduced`` / ``root_cause_supported`` /
    ``fix_validated`` / ``course_judge_status``) is recorded on a
    :class:`~vulnagent.verification.verification_record.VerificationRecord`
    and surfaced on ``metadata["verification_record"]``.  The frozen public
    ``VulnerabilityStatus`` enum is unchanged.
  * ``CONFIRMED`` requires ALL of: fault reproduced on the independent run,
    root cause actually matches (exact CWE + top frame / call site; same CWE
    *family* is NOT enough), AND the fixed build exits normally on the SAME
    input.
  * Fault reproduced but the fixed build is missing / failed / timed out /
    still crashes -> ``UNCERTAIN`` with
    ``verdict_label="fault_reproduced_fix_unvalidated"``.  This is the fix
    for the old bug where the verifier returned ``CONFIRMED`` while its own
    metadata said ``fix_confirmed=False``.
  * Course judge status is NEVER auto-set to ``"passed"``; it defaults to
    ``None`` on the internal record.
  * Environment failures (build or run) are ``UNCERTAIN`` -- never a verdict.
  * Every result carries its own independent verification run id AND fresh
    evidence ids (discovery-side evidence ids are NOT reused), plus the
    second-execution raw output path so a report can walk from the verdict
    back to input, stack/sanitizer, source location and the fixed commit.
"""

from __future__ import annotations

import hashlib
import contextvars
import inspect
import logging
import math
import time
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    VerificationContext,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.sandbox import SandboxManager, SandboxPolicy, compile_fuzz_target
from vulnagent.sandbox.compiler import CompileResult
from vulnagent.verification.crash_signature import _UBSAN_LOG_MARKERS
from vulnagent.verification.replay_job import sha256_hex_prefix
from vulnagent.verification.verification_record import (
    VERDICT_ROOT_CAUSE_UNCONFIRMED,
    VERDICT_NOT_REPRODUCED,
    VERDICT_REPRODUCED_AND_FIXED,
    VERDICT_FAULT_REPRODUCED_FIX_UNVALIDATED,
    VerificationRecord,
)
from vulnagent.verification.adversarial import run_adversarial_review
from vulnagent.verification.crash_feasibility import classify_crash_feasibility
from vulnagent.verification.pseudo_fix import evaluate_fix_legitimacy
from vulnagent.verification import behavior_oracle
from vulnagent.verification import behavior_regression
from vulnagent.utils.build_identity import validate_build_identity

_REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
# Independent replay scratch lives in the project's runtime directory, NEVER
# in the repository root: root-level run output is part of the working tree
# that `code_tree_hash` hashes and would break checkpoint resume.
_DEFAULT_WORK_ROOT = _REPOSITORY_ROOT / "artifacts" / "independent_verify"

# NOTE: harness-validity normalization lives in automation/harness_validity.py;
# importing it eagerly pulls automation/__init__ -> project_replay ->
# replay_backed_verifier -> replay_verifier (cycle).  Import lazily at call time.

__all__ = ["ReplayVerifier", "RunOutcome", "SIGNATURE_TO_CWE", "detect_signature"]

#: sanitizer signature -> CWE (root-cause cross-check source).
SIGNATURE_TO_CWE: dict[str, str] = {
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
    "signed-integer-overflow": "CWE-190",
    "integer-overflow": "CWE-190",
    "division-by-zero": "CWE-369",
    "buffer-overflow": "CWE-119",
}

#: UBSan report markers.  libFuzzer+UBSan does NOT raise a signal: with
#: ``halt_on_error=1`` it prints ``file:line:col: runtime error: <check>``
#: plus a symbolized stack and ``SUMMARY: UndefinedBehaviorSanitizer:
#: undefined-behavior <loc>``, then libFuzzer exits with code 1 (never 139).
#: A nonzero exit together with either marker IS a reproduced fault even
#: though no ASan-style signature string is present.
#:
#: The markers themselves live in ``verification.crash_signature`` -- the single
#: truth source shared with the discovery side (episode_runner) -- so the two
#: layers can never drift apart again.
_UBSAN_MARKERS = _UBSAN_LOG_MARKERS

#: Specific UBSan check phrases (matched case-insensitively) mapped to a CWE.
#: Order matters: more specific phrases first.  Phrases not listed here still
#: count as a reproduced fault (generic ``ubsan-undefined-behavior`` signature
#: with ``cwe=None``) but are NOT force-mapped to a CWE -- root-cause
#: corroboration then falls through to the existing rules (uncorroborated ->
#: UNCERTAIN, never a fabricated CWE contradiction).
_UBSAN_CHECK_TO_CWE: tuple[tuple[str, str, str], ...] = (
    # -fsanitize=null family -> CWE-476 (null pointer dereference).
    ("ubsan-null-pointer", "applying zero offset to null pointer", "CWE-476"),
    ("ubsan-null-pointer", "null pointer dereference", "CWE-476"),
    ("ubsan-null-pointer", "dereference of null pointer", "CWE-476"),
    ("ubsan-null-pointer", "load of null pointer", "CWE-476"),
    ("ubsan-null-pointer", "store to null pointer", "CWE-476"),
    ("ubsan-null-pointer", "reference binding to null pointer", "CWE-476"),
    ("ubsan-null-pointer", "null pointer argument", "CWE-476"),
    ("ubsan-null-pointer", "member access within null pointer", "CWE-476"),
    ("ubsan-null-pointer", "member call on null pointer", "CWE-476"),
    # -fsanitize=integer family.
    ("ubsan-signed-integer-overflow", "signed integer overflow", "CWE-190"),
    ("ubsan-unsigned-integer-overflow", "unsigned integer overflow", "CWE-190"),
    ("ubsan-shift-out-of-bounds", "shift exponent", "CWE-190"),
    ("ubsan-shift-out-of-bounds", "shift of", "CWE-190"),
    ("ubsan-divison-by-zero", "division by zero", "CWE-369"),
    ("ubsan-divison-by-zero", "division of", "CWE-369"),
    ("ubsan-divison-by-zero", "integer division by zero", "CWE-369"),
)

#: Buffer-overflow family: signatures in this family are consistent with any
#: candidate CWE in the same family (119/120/121/122/123/125/126/787/788).
_BUFFER_FAMILY = {
    "CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-123",
    "CWE-124", "CWE-125", "CWE-126", "CWE-787", "CWE-788",
}

_DEFAULT_FLAGS = ("-fsanitize=fuzzer,address", "-O0")

#: Default per-run wall-clock budget (seconds) for one independent replay or
#: legal-sample execution.  When the caller reserves a verification budget via
#: ``context.metadata["verification_reserve_ms"]``, each run's timeout is clamped
#: to the remaining reserve (never larger than the reserve) and the reserve is
#: drawn down; once spent, further legal samples are recorded ``unknown`` rather
#: than launched.
PER_RUN_TIMEOUT_S = 30.0

logger = logging.getLogger(__name__)


def detect_signature(stderr: str) -> tuple[str, str | None] | None:
    """Return ``(signature, cwe)`` of the first known sanitizer signature
    found in stderr, or None.

    ASan-style signatures are matched first (they are richer and, when both
    sanitizers run, ASan's fatal report wins).  UBSan reports are matched
    next: a specific ``runtime error: <check>`` phrase maps to a CWE, while
    the generic ``UndefinedBehaviorSanitizer`` / ``runtime error:`` marker
    alone returns ``("ubsan-undefined-behavior", None)`` -- enough to count
    the run as a reproduced fault, but without inventing a CWE that could
    contradict the candidate.
    """
    low = stderr.lower()
    for signature, cwe in SIGNATURE_TO_CWE.items():
        if signature.lower() in low:
            return signature, cwe
    return _detect_ubsan(low)


def _detect_ubsan(low_stderr: str) -> tuple[str, str | None] | None:
    """Classify a UBSan report from an already-lowercased stderr.

    Returns ``(signature, cwe)``.  ``cwe`` is None when only the generic
    UBSan marker is present without a recognized check phrase.  Returns None
    when no UBSan marker appears at all.
    """
    has_marker = any(marker in low_stderr for marker in _UBSAN_MARKERS)
    if not has_marker:
        return None
    for signature, needle, cwe in _UBSAN_CHECK_TO_CWE:
        if needle in low_stderr:
            return signature, cwe
    return "ubsan-undefined-behavior", None


def _root_cause_matches(sig_cwe: str | None, candidate_cwe: str | None) -> bool:
    """Legacy compatibility check: same CWE *family* is compatible but NOT
    sufficient for root_cause_supported under section 4-D.
    """
    if sig_cwe is None:
        return True  # unknown signature cannot contradict; caller decides
    if not candidate_cwe:
        return True  # candidate without a CWE cannot be cross-checked
    if sig_cwe == candidate_cwe:
        return True
    if sig_cwe in _BUFFER_FAMILY and candidate_cwe in _BUFFER_FAMILY:
        return True
    return False


def _parse_expected_location(text: str) -> tuple[str | None, int | None, str | None]:
    """Split a discovery-side ``expected_location`` into ``(file, line, fn)``.

    Accepts ``"vuln.c:12"``, ``"vuln.c:12:strcpy"``, a bare ``"vuln.c"`` or a
    bare function name ``"LLVMFuzzerTestOneInput"``.
    """
    text = (text or "").strip()
    if not text:
        return None, None, None
    parts = text.split(":")
    if len(parts) == 3 and parts[1].isdigit():
        return Path(parts[0]).name, int(parts[1]), parts[2] or None
    if len(parts) == 2 and parts[1].isdigit():
        return Path(parts[0]).name, int(parts[1]), None
    if "/" in text or "\\" in text:
        return Path(text).name, None, None
    if text.endswith((".c", ".h", ".cpp", ".cc")):
        return Path(text).name, None, None
    return None, None, text


def _location_frame_matches(
    exp_file, exp_line, exp_func, obs_fn, obs_file, obs_line
) -> bool:
    """True when an observed ASAN stack frame matches the expected callsite."""
    if exp_func and obs_fn and exp_func == obs_fn:
        return True
    if exp_file and obs_file and Path(obs_file).name == exp_file:
        if exp_line is None or obs_line == exp_line:
            return True
    return False


def _evaluate_root_cause(
    sig_cwe: str | None,
    candidate_cwe: str | None,
    stderr: str,
    expected_access: str,
    expected_location: str,
) -> tuple[bool, str | None, str]:
    """Section 4-D root-cause corroboration.

    Returns ``(supported, contradiction, notes)``:

      * ``supported=True`` -- the observed signature's CWE is compatible with
        the candidate CWE (exact, or same buffer family) AND at least one
        discovery-bound location/mechanism signal (read/write class or
        callsite/top frame) is actually corroborated by the observed
        sanitizer output.  Same CWE *family* alone never suffices.
      * ``contradiction`` non-None -- the observed fault ACTIVELY contradicts
        the claimed root cause (incompatible CWE family, mismatched read/
        write class, or a stack frame that cannot match the expected
        callsite).  The caller maps this to ``REJECTED``.
      * otherwise ``supported=False`` with no contradiction -- the fault is
        compatible but UNCORROBORATED (the discovery job never bound a
        location/access expectation, or the observed stderr was not
        parseable).  The caller maps this to ``UNCERTAIN``, never CONFIRMED.
    """
    if not sig_cwe or not candidate_cwe:
        return False, None, "no signature/candidate CWE to cross-check"
    if not _root_cause_matches(sig_cwe, candidate_cwe):
        return (
            False,
            f"observed signature CWE {sig_cwe} is incompatible with candidate "
            f"CWE {candidate_cwe} (not the same fault family)",
            "CWE-level contradiction",
        )

    obs_access = parse_access_class(stderr)
    obs_fn, obs_file, obs_line = parse_top_frame(stderr)
    exp_access = expected_access.strip().lower()
    exp_file, exp_line, exp_func = _parse_expected_location(expected_location)

    if not exp_access and not (exp_file or exp_func):
        return (
            False,
            None,
            "the replay job bound no read/write class or callsite/frame "
            "expectation; a same-CWE-family signature alone is not root-cause "
            "corroboration",
        )

    corroborated: list[str] = []
    contradictions: list[str] = []

    if exp_access:
        if obs_access is None:
            pass  # observed access class not parseable -> cannot corroborate
        elif obs_access != exp_access:
            contradictions.append(
                f"observed fault access '{obs_access}' contradicts expected "
                f"'{exp_access}'"
            )
        else:
            corroborated.append("read/write class")

    if exp_file or exp_func:
        if obs_fn or obs_file:
            # A symbolicated stack was produced; the expected callsite must
            # actually appear in it.  (An unsymbolized stack, e.g. on a
            # toolchain without a symbolizer, simply cannot be checked --
            # it is neither corroboration nor contradiction.)
            if _location_frame_matches(exp_file, exp_line, exp_func,
                                      obs_fn, obs_file, obs_line):
                corroborated.append("callsite/top frame")
            else:
                contradictions.append(
                    f"no observed stack frame matches expected callsite "
                    f"'{expected_location}' (top frame fn={obs_fn}, "
                    f"file={obs_file}, line={obs_line})"
                )

    if contradictions:
        return False, "; ".join(contradictions), "location-level contradiction"
    if not corroborated:
        return (
            False,
            None,
            "discovery-bound location signals could not be corroborated by the "
            "observed sanitizer output (read/write class and stack frame not "
            "parseable from stderr)",
        )
    return True, None, "root cause corroborated by: " + ", ".join(corroborated)


_FRAME_TOKEN_RE = re.compile(r"^(.*?):(\d+)(?::\d+)?$")


def parse_top_frame(stderr):
    """Return (function, file, line) of the #0 ASAN stack frame.

    Handles the standard ``#0 0x... in func /path/file.c:12:5`` form and the
    bracketed ``#0 0x... in func [file.c:12]`` form.  Returns
    ``(None, None, None)`` when the top frame is not symbolicated (e.g. a
    toolchain without a symbolizer prints only module+offset).
    """
    if not stderr:
        return None, None, None
    for line in stderr.splitlines():
        t = line.strip()
        if not t.startswith("#0 "):
            continue
        if " in " not in t:
            return None, None, None
        rest = t.split(" in ", 1)[1].strip()
        parts = rest.split()
        fn = parts[0] if parts else None
        token = parts[1] if len(parts) > 1 else None
        f = None
        lineno = None
        if token:
            m = _FRAME_TOKEN_RE.match(token)
            if m:
                f = m.group(1)
                lineno = int(m.group(2))
        elif "[" in rest and "]" in rest:
            inner = rest[rest.index("[") + 1 : rest.index("]")]
            if ":" in inner:
                bits = inner.rsplit(":", 1)
                f = bits[0]
                try:
                    lineno = int(bits[1])
                except ValueError:
                    lineno = None
        return fn, f, lineno
    return None, None, None


def parse_access_class(stderr):
    """Return 'read' / 'write' from ASAN 'READ/WRITE of size N' line."""
    if not stderr:
        return None
    low = stderr.upper()
    if "READ OF SIZE" in low:
        return "read"
    if "WRITE OF SIZE" in low:
        return "write"
    return None


@dataclass(frozen=True, slots=True)
class RunOutcome:
    executed: bool
    timed_out: bool
    return_code: int
    stderr: str
    stdout: str = ""
    #: Hash manifest of files produced in this isolated run directory.
    produced_files: dict[str, str | None] = field(default_factory=dict)



@dataclass(frozen=True, slots=True)
class ReplayComparison:
    """What the independent second run + fixed comparison established."""

    second_execution: bool
    replayed_crash: bool
    signature: str | None
    signature_cwe: str | None
    root_cause_matches: bool
    fixed_compared: bool
    fix_confirmed: bool | None
    fixed_crashed: bool | None
    fixed_timed_out: bool | None
    vuln_terminal_state: str | None = None
    fixed_terminal_state: str | None = None
    vuln_build_hash: str | None = None
    fixed_build_hash: str | None = None
    #: Full digests for the independently built vulnerable/fixed binaries.
    vuln_binary_sha256: str | None = None
    fixed_binary_sha256: str | None = None
    #: Descriptive only: exact binary reproducibility never changes the verdict.
    binary_reproducibility_status: str = "unavailable"
    discovery_binary_sha256: str | None = None
    replay_output_path: str = ""
    notes: tuple[str, ...] = ()
    # -- section 4-D four-tuple (also surfaced on VerificationRecord) -----
    fault_reproduced: bool | None = None
    root_cause_supported: bool | None = None
    #: True only when a fixed comparison was attempted AND passed; None when
    #: no fixed_sources were ever supplied.
    fix_validated: bool | None = None
    course_judge_status: str = "not_judged"
    observed_access: str | None = None


# Terminal states (WP0 §4.1): a run ends in exactly one of these.
TERMINAL_FAULT_REPRODUCED = "target_fault_reproduced"
TERMINAL_NORMAL = "normal_exit"
TERMINAL_ASSERT = "assert_or_abnormal_exit"
TERMINAL_LOAD_ERROR = "load_error"
TERMINAL_TIMEOUT = "timeout"
TERMINAL_ENV_FAILURE = "environment_failure"
TERMINAL_UNKNOWN = "unknown_signature"

_ASSERT_RE = (
    "assertion failed", "assert failed", "fatal error", "abort() has been called"
)


def classify_terminal(*, executed: bool, timed_out: bool, rc: int,
                      stderr: str, signature: tuple[str, str] | None) -> str:
    """Classify one run's terminal state.

    A nonzero exit without a recognized fault signature is NOT a normal
    exit: it is an assert/abnormal exit when an assertion marker is
    present, otherwise an unknown-signature abnormal exit. Neither can
    support "fix verified".
    """
    if not executed:
        return TERMINAL_ENV_FAILURE
    if timed_out:
        return TERMINAL_TIMEOUT
    if signature is not None:
        return TERMINAL_FAULT_REPRODUCED
    if rc == 0:
        return TERMINAL_NORMAL
    low = stderr.lower()
    if any(marker in low for marker in _ASSERT_RE):
        return TERMINAL_ASSERT
    if "could not load" in low or "failed to load" in low:
        return TERMINAL_LOAD_ERROR
    return TERMINAL_UNKNOWN


def _build_crash_lifecycle(
    candidate: VulnerabilityCandidate,
    record: VerificationRecord,
    replay: ReplayComparison | None,
    *,
    independent_run_id: str,
) -> dict:
    """Join discovery and verification facts without upgrading their meaning.

    The lifecycle is internal metadata, versioned independently from the
    frozen public verification contract.  A lifecycle is only ``closed`` when
    a sealed raw sample was deduplicated, a sealed minimized PoC was actually
    replayed independently, and the fixed comparison used that same input.
    In particular, replaying the raw sample does not imply the minimization
    stage was exercised.
    """
    candidate_metadata = (
        candidate.metadata if isinstance(candidate.metadata, dict) else {}
    )
    discovery = candidate_metadata.get("crash_lifecycle")
    discovery = discovery if isinstance(discovery, dict) else {}
    raw_stages = discovery.get("stages")
    raw_stages = raw_stages if isinstance(raw_stages, dict) else {}
    stages = {
        str(name): dict(value)
        for name, value in raw_stages.items()
        if isinstance(value, dict)
    }
    replay_context = candidate_metadata.get("replay_context")
    replay_context = replay_context if isinstance(replay_context, dict) else {}
    replay_input_path = replay_context.get("replay_input_path")
    replay_input_role = "minimized_poc" if replay_input_path else "raw_sample"
    replay_input_sha256 = (
        replay_context.get("replay_input_sha256")
        if replay_input_path else replay_context.get("input_sha256")
    )

    minimized = candidate_metadata.get("minimized_poc")
    minimized = minimized if isinstance(minimized, dict) else {}
    if "minimization" not in stages:
        minimized_state = minimized.get("identity_status")
        stages["minimization"] = {
            "status": (
                "verified" if minimized_state == "verified"
                else "unavailable" if minimized_state == "unavailable"
                else "identity_incomplete" if minimized_state
                else "unknown"
            ),
            "source_input_sha256": minimized.get("source_input_sha256"),
            "minimized_input_sha256": minimized.get("artifact_sha256"),
            "evidence_id": minimized.get("evidence_id"),
        }

    reproduced = record.fault_reproduced
    replay_status = (
        "reproduced" if reproduced is True
        else "not_reproduced" if reproduced is False
        else "unavailable"
    )
    stages["independent_replay"] = {
        "status": replay_status,
        "input_role": replay_input_role,
        "input_sha256": replay_input_sha256,
        "input_evidence_id": replay_context.get("replay_input_evidence_id"),
        "replay_job_id": replay_context.get("replay_job_id"),
        "run_id": record.verification_run_id or independent_run_id,
        "fault_reproduced": record.fault_reproduced,
        "root_cause_supported": record.root_cause_supported,
        "input_sha256_match": record.input_sha256_match,
        "source_build_match": record.source_build_match,
        "evidence_ids": list(record.verification_evidence_ids),
    }

    if replay is not None and replay.fixed_compared:
        fixed_status = (
            "validated" if record.fix_validated is True
            else "failed" if record.fix_validated is False
            else "inconclusive"
        )
    elif not replay_context.get("fixed_sources"):
        fixed_status = "not_provided"
    else:
        fixed_status = "not_completed"
    stages["fixed_comparison"] = {
        "status": fixed_status,
        "same_input": bool(replay is not None and replay.fixed_compared),
        "input_role": replay_input_role,
        "input_sha256": replay_input_sha256,
        "fixed_commit": replay_context.get("fixed_commit") or None,
        "fixed_build_hash": replay.fixed_build_hash if replay is not None else None,
        "course_judge_status": record.course_judge_status,
    }
    if record.fault_reproduced is False:
        handoff_status = "completed_not_reproduced"
        next_action = None
        reason = "independent_replay_did_not_reproduce_fault"
    elif record.fault_reproduced is not True:
        handoff_status = "verification_inconclusive"
        next_action = "resolve_replay_identity_or_environment"
        reason = "independent_fault_observation_is_unknown"
    elif record.root_cause_supported is not True:
        handoff_status = "root_cause_inconclusive"
        next_action = "review_root_cause_evidence"
        reason = "independent_root_cause_was_not_supported"
    elif fixed_status == "not_provided":
        handoff_status = "awaiting_fixed_sources"
        next_action = "provide_identity_bound_fixed_sources"
        reason = "fault_and_root_cause_reproduced_without_fixed_baseline"
    elif record.fix_validated is True:
        handoff_status = "completed"
        next_action = None
        reason = "fixed_comparison_and_required_regressions_passed"
    elif record.fix_validated is False:
        handoff_status = "fixed_comparison_failed"
        next_action = "inspect_fixed_build_or_replay_failure"
        reason = "fixed_comparison_did_not_validate"
    else:
        handoff_status = "fixed_comparison_inconclusive"
        next_action = "resolve_fixed_comparison_or_required_regressions"
        reason = "fixed_comparison_did_not_reach_a_conclusive_result"
    stages["handoff"] = {
        "status": handoff_status,
        "candidate_status": record.verdict_label(),
        "next_action": next_action,
        "reason": reason,
        "terminal_for_verification_attempt": True,
    }
    stages["build_reproducibility"] = {
        "status": (
            replay.binary_reproducibility_status
            if replay is not None else "unavailable"
        ),
        "comparison_basis": "full_sha256",
        "discovery_binary_sha256": (
            replay.discovery_binary_sha256 if replay is not None else None
        ),
        "independent_binary_sha256": (
            replay.vuln_binary_sha256 if replay is not None else None
        ),
        "changes_verdict": False,
    }

    missing_stages: list[str] = []
    if stages.get("raw_sample", {}).get("status") != "sealed":
        missing_stages.append("raw_sample_identity")
    if stages.get("dedup", {}).get("status") not in {
        "cluster_representative", "isolated",
    }:
        missing_stages.append("dedup")
    if stages.get("minimization", {}).get("status") != "verified":
        missing_stages.append("minimization")
    if replay_status != "reproduced" or stages["independent_replay"]["input_role"] != "minimized_poc":
        missing_stages.append("independent_minimized_replay")
    if fixed_status not in {"validated", "failed", "inconclusive"}:
        missing_stages.append("fixed_comparison")
    elif stages["fixed_comparison"]["input_role"] != "minimized_poc":
        missing_stages.append("fixed_comparison_on_minimized_poc")

    return {
        "schema": "crash-lifecycle/1",
        "candidate_id": candidate.vulnerability_id,
        "completion_status": "closed" if not missing_stages else "incomplete",
        "missing_stages": missing_stages,
        "stages": stages,
    }


CompileFn = Callable[..., CompileResult]
RunFn = Callable[[Path, Path, Path], RunOutcome]
_BUDGET_REMAINING_KEY = "verification_budget_remaining_ms"
_COMPILE_TIMEOUT_S = 180.0


def _sandbox_compile(
    sources: list[Path], output_path: Path, *, timeout_s: float | None = None,
) -> CompileResult:
    return compile_fuzz_target(
        sources, output_path, flags=_DEFAULT_FLAGS,
        timeout=_COMPILE_TIMEOUT_S if timeout_s is None else max(0.001, timeout_s),
    )


def _sandbox_run(binary: Path, input_path: Path, work_dir: Path,
                 timeout_s: float | None = None) -> RunOutcome:
    # Stage C: the per-run timeout is clamped to the caller's reserved
    # verification budget.  ``None`` keeps the legacy 30s default.
    timeout_ms = int((timeout_s if timeout_s is not None else 30.0) * 1000)
    sandbox = SandboxManager(
        policy=SandboxPolicy(
            timeout_ms=timeout_ms, collect_runtime_trace=True,
            writable_dirs=[work_dir],
        )
    )
    res = sandbox.execute(
        command=[str(binary), str(input_path)],
        work_dir=work_dir,
    )
    return RunOutcome(
        executed=res.executed,
        timed_out=res.timed_out,
        return_code=res.return_code,
        stderr=res.stderr or "",
        stdout=res.stdout or "",
    )


def _sha256_16(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def _sha256_full(path: Path) -> str:
    """Return the complete SHA-256 digest of a built binary."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _compare_discovery_binary(cfg: dict, independent_sha256: str) -> dict:
    """Describe byte reproducibility without changing the vulnerability verdict."""
    material = cfg.get("build_material")
    material = material if isinstance(material, dict) else {}
    discovery_sha256 = material.get("binary_sha256")
    if (
        not isinstance(discovery_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", discovery_sha256) is None
        or re.fullmatch(r"[0-9a-f]{64}", independent_sha256) is None
    ):
        status = "unavailable"
        discovery_sha256 = None
    else:
        status = "matched" if discovery_sha256 == independent_sha256 else "different"
    return {
        "status": status,
        "comparison_basis": "full_sha256",
        "discovery_binary_sha256": discovery_sha256,
        "independent_binary_sha256": independent_sha256,
        "changes_verdict": False,
    }


def _hash_matches(on_disk_hexdigest: str, recorded: str) -> bool:
    """Tolerate both a full 64-char SHA-256 digest and a shorter prefix.

    Discovery-side evidence (automation/discovery.py) seals the full digest;
    replay-generated log evidence (``_log_evidence``) seals the 16-char prefix
    used by :func:`sha256_hex_prefix`.  A recorded value that is a strict
    prefix of the on-disk digest still matches; any other divergence is a
    tamper.
    """
    recorded = str(recorded).strip()
    if not recorded:
        return True
    if len(recorded) >= len(on_disk_hexdigest):
        return on_disk_hexdigest == recorded
    return on_disk_hexdigest.startswith(recorded)


class ReplayVerifier:
    """Independent verifier: clean-directory second execution + root-cause
    cross-check + fixed-build comparison. Implements ``VulnerabilityVerifier``
    so it plugs directly into :class:`VerificationAgent`."""

    def __init__(
        self,
        *,
        compile_fn: CompileFn | None = None,
        run_fn: RunFn | None = None,
        work_root: Path | None = None,
    ) -> None:
        self._compile = compile_fn or _sandbox_compile
        self._run = run_fn or _sandbox_run
        self._work_root = work_root
        # The active settlement is task-local. Concurrent verification calls
        # on one adapter cannot overwrite each other's budget state.
        self._budget_settlement: contextvars.ContextVar[int | None] = (
            contextvars.ContextVar(f"replay_budget_{id(self)}", default=None)
        )

    def checkpoint_identity(self) -> dict[str, object]:
        """Return stable replay configuration, excluding task-local budget state."""
        return {
            "compile_adapter": self._compile,
            "run_adapter": self._run,
            "work_root": str(self._work_root) if self._work_root is not None else None,
            "budget_contract": "verification-reserve-ms/1",
        }

    # -- config resolution -------------------------------------------------
    def _resolve_config(
        self, candidate: VulnerabilityCandidate, context: VerificationContext
    ) -> dict | None:
        cfg = candidate.metadata.get("replay_context")
        if not isinstance(cfg, dict):
            cfg = context.metadata.get("replay_config")
        if not isinstance(cfg, dict):
            return None
        return cfg

    def _new_workdir(self, task_id: str, vulnerability_id: str) -> Path:
        base = self._work_root or _DEFAULT_WORK_ROOT
        tag = hashlib.sha256(
            f"{task_id}|{vulnerability_id}|{uuid.uuid4().hex}".encode()
        ).hexdigest()[:12]
        return base / f"verify-{tag}"

    # -- Stage C: verification budget / reserve ----------------------------
    @staticmethod
    def _resolve_reserve_ms(context: VerificationContext) -> int | None:
        """Read the optional verification budget reserve (milliseconds).

        Returns ``None`` when no reserve was declared (legacy callers keep the
        old unlimited behaviour).  An explicit ``<= 0`` reserve means "no budget
        reserved": the independent replay is not launched and the candidate is
        kept pending (deferred).
        """
        raw = context.metadata.get("verification_reserve_ms")
        if raw is None:
            return None
        if isinstance(raw, bool):
            logger.warning("invalid boolean verification_reserve_ms; refusing replay")
            return 0
        try:
            return max(0, int(raw))
        except (TypeError, ValueError):
            logger.warning(
                "invalid verification_reserve_ms=%r; refusing unbounded replay", raw)
            return 0

    @staticmethod
    def _take_run_budget(
        budget_remaining_ms: int | None, per_run_s: float = PER_RUN_TIMEOUT_S,
    ) -> tuple[float | None, int | None]:
        """Draw one run's TIMEOUT CEILING out of the shared reserve pool.

        This does NOT deduct the ceiling from the pool -- the caller settles
        the ACTUAL monotonic elapsed time after the run via
        :meth:`_settle_run_budget`.  Returns ``(timeout_s, remaining_ms)``
        where ``timeout_s`` is clamped to ``min(per_run_s, remaining/1000)``.
        A positive sub-second balance is passed through as a fractional timeout.
        Only an exhausted finite pool returns ``(None, remaining)``. A ``None``
        pool (unlimited legacy) returns the default per-run timeout.
        """
        if budget_remaining_ms is None:
            return per_run_s, None
        if budget_remaining_ms <= 0:
            return None, budget_remaining_ms
        timeout_s = min(per_run_s, budget_remaining_ms / 1000.0)
        return timeout_s, budget_remaining_ms

    @staticmethod
    def _settle_run_budget(
        budget_remaining_ms: int | None, elapsed_ms: float,
    ) -> int | None:
        """Reduce the shared pool by the ACTUAL elapsed wall time (ms)."""
        if budget_remaining_ms is None:
            return None
        charged_ms = max(0, math.ceil(float(elapsed_ms)))
        return max(0, budget_remaining_ms - charged_ms)

    def _invoke_run(
        self, binary: Path, input_path: Path, work_dir: Path,
        *, timeout_s: float | None = None,
    ) -> RunOutcome:
        """Invoke the injected run_fn, passing ``timeout_s`` when it opts in.

        Legacy callables remain usable when no finite reserve is configured.
        A finite reserve requires a timeout-aware adapter; otherwise the
        action is refused instead of silently running without a bound.
        """
        try:
            params = inspect.signature(self._run).parameters
        except (TypeError, ValueError):
            params = {}
        accepts = any(
            p.kind == p.VAR_KEYWORD or name == "timeout_s"
            for name, p in params.items()
        )
        if accepts:
            return self._run(binary, input_path, work_dir, timeout_s=timeout_s)
        if timeout_s is not None:
            return RunOutcome(
                False, False, -1,
                "finite verification budget requires a timeout-aware run adapter",
            )
        return self._run(binary, input_path, work_dir)

    def _verdict_deferred(
        self, candidate: VulnerabilityCandidate, context: VerificationContext,
        reason: str,
    ) -> VerificationResult:
        """Budget / identity precondition not met: keep the candidate pending.

        The independent replay was NOT executed, so the candidate stays at
        ``CANDIDATE`` (discovered, awaiting verification) rather than being
        promoted or rejected.  The deferred reason is recorded on the structured
        result and the four-tuple record.
        """
        record = VerificationRecord(
            candidate_id=candidate.vulnerability_id,
            discovery_run_id="",
            verification_run_id="",
            fault_reproduced=None,
            root_cause_supported=None,
            fix_validated=None,
            notes=reason,
        )
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=context.task_id,
            status=VulnerabilityStatus.CANDIDATE,
            confidence=0.0,
            rationale=reason,
            evidence_ids=[],
            metadata={
                "independent_replay": True,
                "verification_deferred": True,
                "deferred_reason": reason,
                "failure_classification": "budget_exhausted",
                "verification_record": record.to_metadata_dict(),
            },
        )

    @staticmethod
    def _log_evidence(
        candidate: VulnerabilityCandidate,
        *,
        evidence_id: str,
        path: Path,
        run_id: str,
        discovery_run_id: str,
        build_variant: str,
        outcome: RunOutcome,
        built_binary_sha256: str | None = None,
        binary_reproducibility: dict | None = None,
    ) -> Evidence:
        """Bind a completed replay log to its task, candidate and fresh run."""
        replay_context = candidate.metadata.get("replay_context")
        replay_context = replay_context if isinstance(replay_context, dict) else {}
        minimized = candidate.metadata.get("minimized_poc")
        minimized = minimized if isinstance(minimized, dict) else {}
        return Evidence(
            evidence_id=evidence_id,
            task_id=candidate.task_id,
            evidence_type=EvidenceType.RUNTIME_TRACE,
            source="independent_replay",
            description=f"Independent {build_variant} replay output.",
            artifact_path=str(path),
            data={
                "vulnerability_id": candidate.vulnerability_id,
                "target_id": candidate.target_id,
                # CasePack and evidence-integrity consumers use data.run_id as
                # the sealed producer identity. Keep the explicit alias for
                # older callers, but write the canonical field at production.
                "run_id": run_id,
                "independent_run_id": run_id,
                "discovery_run_id": discovery_run_id,
                "build_variant": build_variant,
                "independent_binary_sha256": built_binary_sha256,
                "binary_reproducibility": (
                    dict(binary_reproducibility)
                    if binary_reproducibility is not None else None
                ),
                "artifact_sha256": sha256_hex_prefix(path),
                # Carry the discovery-side identity through independent
                # vulnerable/fixed observations so the evidence chain can be
                # audited without inferring which sample or harness was used.
                "replay_job_id": replay_context.get("replay_job_id"),
                "discovery_input_sha256": replay_context.get("input_sha256"),
                "discovery_build_id": replay_context.get("build_id"),
                "discovery_source_snapshot_id": replay_context.get("source_snapshot_id"),
                "discovery_harness_version": replay_context.get("harness_version"),
                "root_cause_key": candidate.metadata.get("root_cause_key"),
                "crash_fingerprint": candidate.metadata.get("crash_fingerprint"),
                "fingerprint_kind": candidate.metadata.get("fingerprint_kind"),
                "source_evidence_ids": list(candidate.evidence_ids),
                "minimized_input_sha256": minimized.get("artifact_sha256"),
                "minimized_evidence_id": minimized.get("evidence_id"),
                "replay_input_role": (
                    "minimized_poc" if replay_context.get("replay_input_path")
                    else "raw_sample"
                ),
                "replay_input_sha256": (
                    replay_context.get("replay_input_sha256")
                    or replay_context.get("input_sha256")
                ),
                "replay_input_evidence_id": replay_context.get(
                    "replay_input_evidence_id"
                ),
                "executed": outcome.executed,
                "timed_out": outcome.timed_out,
                "return_code": outcome.return_code,
                # Stage D: seal the captured stream identities so the fixed-vs
                # vulnerable comparison can be re-audited byte-for-byte.
                "stdout_sha256": behavior_oracle.sha256_text(outcome.stdout),
                "stderr_sha256": behavior_oracle.sha256_text(outcome.stderr),
                "provenance": {
                    "engine": "independent_replay",
                    "independence_group": f"independent_replay:{run_id}",
                    "run_id": run_id,
                },
            },
            reliability=0.9,
            created_by="independent_replay",
        )

    @staticmethod
    def _seal_produced_files(work_dir: Path) -> dict[str, str | None]:
        """Map produced artifacts in a run dir to their content sha256.

        The BehaviorOracle output-file checks judge this sealed identity rather
        than re-running the build.  Missing files are represented by their
        absence (the oracle treats declared-must-exist files as failures).
        """
        sealed: dict[str, str | None] = {}
        if not work_dir.is_dir():
            return sealed
        for path in work_dir.rglob("*"):
            if not path.is_file():
                continue
            rel = path.relative_to(work_dir).as_posix()
            if rel.endswith(".log"):
                continue
            sealed[rel] = sha256_hex_prefix(path)
        return sealed

    # -- pipeline ----------------------------------------------------------
    async def verify(
        self, candidate: VulnerabilityCandidate, context: VerificationContext
    ) -> VerificationResult:
        """Return a verdict with this call's own settled budget balance."""
        result = await self._verify_with_budget(candidate, context)
        metadata = dict(result.metadata)
        metadata[_BUDGET_REMAINING_KEY] = self._budget_settlement.get()
        return result.model_copy(update={"metadata": metadata})

    def _invoke_compile(
        self, sources: list[Path], output_path: Path, *, timeout_s: float | None,
    ) -> CompileResult:
        """Call a compile adapter with a hard timeout when a finite budget exists."""
        try:
            params = inspect.signature(self._compile).parameters
        except (TypeError, ValueError):
            params = {}
        accepts_timeout = any(
            p.kind == p.VAR_KEYWORD or name == "timeout_s"
            for name, p in params.items()
        )
        if accepts_timeout:
            return self._compile(sources, output_path, timeout_s=timeout_s)
        if timeout_s is not None:
            return CompileResult(
                compiled=False,
                reason="finite verification budget requires a timeout-aware compile adapter",
            )
        return self._compile(sources, output_path)

    async def _verify_with_budget(
        self, candidate: VulnerabilityCandidate, context: VerificationContext
    ) -> VerificationResult:
        # Stage C: verification budget.  An explicit reserve of 0 (or less)
        # means no independent replay may run: the candidate is kept pending
        # (CANDIDATE) with a deferred reason instead of crashing or being
        # promoted.  No reserve declared -> unlimited (legacy callers).
        reserve_ms = self._resolve_reserve_ms(context)
        if reserve_ms is not None and reserve_ms <= 0:
            self._budget_settlement.set(0)
            return self._verdict_deferred(
                candidate, context,
                "verification budget reserved is 0; independent replay not "
                "executed, candidate kept as CANDIDATE pending (deferred)",
            )
        budget_remaining_ms: int | None = reserve_ms
        self._budget_settlement.set(budget_remaining_ms)

        cfg = self._resolve_config(candidate, context)
        if cfg is None:
            return self._verdict(
                candidate, context, VulnerabilityStatus.UNCERTAIN,
                "no replay_config on candidate.metadata or context.metadata; "
                "cannot re-run the second execution",
                replay=None,
            )

        vuln_sources = self._paths(cfg.get("vuln_sources"))
        fixed_sources = self._paths(cfg.get("fixed_sources"))
        input_path = self._path(cfg.get("input_path"))
        expected_signature = str(cfg.get("expected_signature") or "")
        fixed_commit = cfg.get("fixed_commit")
        if not vuln_sources or input_path is None or not input_path.is_file():
            return self._verdict(
                candidate, context, VulnerabilityStatus.UNCERTAIN,
                "replay_config incomplete: need vuln_sources and an existing input_path",
                replay=None,
            )
        if not expected_signature:
            return self._verdict(
                candidate, context, VulnerabilityStatus.UNCERTAIN,
                "replay_config missing expected_signature; cannot cross-check root cause",
                replay=None,
            )

        # W6 / M3+M10 / Stage D: sourced harness-validity entry gate.  The
        # discovery side's HarnessValidity snapshot is normalized into an
        # explicit valid/invalid/unknown classification:
        #   * invalid  -> the crash was proven harness MISUSE; the candidate is
        #     REJECTED as a target finding, while the target's own clues stay in
        #     metadata (we never declare the target itself bug-free);
        #   * unknown  -> NOT rejected here; a well-formed harness that died on
        #     the bootstrap seed may still be a real target fault.  It flows to
        #     root-cause/feasibility and CANNOT promote to CONFIRMED.
        #   * valid    -> the replay may proceed to a confirmation.
        harness_validity = cfg.get("harness_validity")
        target_effectively_tested = cfg.get("target_effectively_tested")
        from vulnagent.automation.harness_validity import (
            HARNESS_INVALID,
            HARNESS_VALID,
            normalize_harness_validity,
        )
        norm = normalize_harness_validity(harness_validity)
        if norm is not None and norm.state == HARNESS_INVALID:
            return self._verdict(
                candidate, context, VulnerabilityStatus.REJECTED,
                "W6/Stage-D harness-validity gate: the crash was proven harness "
                f"misuse ({'; '.join(norm.reasons)}); this candidate is not a "
                "target finding. Target-side clues are preserved in metadata "
                "rather than declaring the target bug-free.",
                replay=None,
                failure_classification="harness_invalid",
                extra_metadata={
                    "harness_validity_assessment": norm.to_metadata(),
                },
            )

        # Section 4-A: fail-closed identity binding BEFORE any rebuild.  The
        # independent re-run must use the EXACT input bytes and vulnerable
        # sources recorded at discovery time -- a swapped input or a drifted
        # source tree makes the replay meaningless, so we refuse rather than
        # rebuild against the wrong artifacts.  Section 4-D extends the same
        # binding to the fixed-version sources and to the referenced
        # discovery evidence artifacts.
        identity_error = self._check_identity_binding(
            cfg, input_path, vuln_sources, fixed_sources,
        )
        if identity_error is not None:
            failure_classification, reason = identity_error
            return self._verdict(
                candidate, context, VulnerabilityStatus.UNCERTAIN,
                reason, replay=None,
                failure_classification=failure_classification,
            )
        evidence_error = self._check_referenced_evidence(candidate, context)
        if evidence_error is not None:
            failure_classification, reason = evidence_error
            return self._verdict(
                candidate, context, VulnerabilityStatus.UNCERTAIN,
                reason, replay=None,
                failure_classification=failure_classification,
            )
        minimized_input_error = self._check_minimized_replay_binding(
            candidate, context, cfg,
        )
        if minimized_input_error is not None:
            failure_classification, reason = minimized_input_error
            return self._verdict(
                candidate, context, VulnerabilityStatus.UNCERTAIN,
                reason, replay=None,
                failure_classification=failure_classification,
            )
        if cfg.get("replay_input_path"):
            input_path = Path(str(cfg["replay_input_path"])).resolve()
        input_sha_match = bool(cfg.get("input_sha256")) or None
        source_build_match = bool(cfg.get("vuln_sources_sha256")) or None

        work = self._new_workdir(context.task_id, candidate.vulnerability_id)
        work.mkdir(parents=True, exist_ok=True)
        independent_run_id = work.name

        vuln_log_ev_id = f"verify-{independent_run_id}-vuln-replay-log"
        fixed_log_ev_id = f"verify-{independent_run_id}-fixed-replay-log"

        # 1) Build the vulnerable target within the same per-candidate reserve
        # used by every subsequent replay and legal regression run.
        vuln_bin = work / "vuln" / "target.exe"
        build_timeout_s, budget_remaining_ms = self._take_run_budget(
            budget_remaining_ms, per_run_s=_COMPILE_TIMEOUT_S,
        )
        self._budget_settlement.set(budget_remaining_ms)
        if build_timeout_s is None:
            return self._verdict_deferred(
                candidate, context,
                "verification budget exhausted before vulnerable build; "
                "independent replay not executed",
            )
        t_build = time.monotonic()
        try:
            vres = self._invoke_compile(
                vuln_sources, vuln_bin,
                timeout_s=(build_timeout_s if budget_remaining_ms is not None else None),
            )
        except Exception as exc:
            vres = CompileResult(
                compiled=False, reason=f"compile adapter failed: {exc}",
            )
        finally:
            budget_remaining_ms = self._settle_run_budget(
                budget_remaining_ms, (time.monotonic() - t_build) * 1000,
            )
            self._budget_settlement.set(budget_remaining_ms)
        if not vres.compiled or vuln_bin is None or not vuln_bin.is_file():
            return self._verdict(
                candidate, context, VulnerabilityStatus.UNCERTAIN,
                f"vulnerable build failed in clean run dir: "
                f"{vres.reason} {vres.stderr[:300]}; environment failure, "
                "not a verdict",
                replay=None,
                failure_classification="vulnerable_build_failure",
                independent_run_id=independent_run_id,
            )

        vuln_binary_sha256 = _sha256_full(vuln_bin)
        binary_reproducibility = _compare_discovery_binary(
            cfg, vuln_binary_sha256,
        )

        # 2) Second execution with the SAME input.
        vuln_timeout_s, budget_remaining_ms = self._take_run_budget(budget_remaining_ms)
        self._budget_settlement.set(budget_remaining_ms)
        if vuln_timeout_s is None:
            return self._verdict_deferred(
                candidate, context,
                "verification budget exhausted before vulnerable replay; "
                "independent execution not launched",
            )
        t_vuln = time.monotonic()
        try:
            vrun = self._invoke_run(
                vuln_bin, input_path, work / "vuln",
                timeout_s=(vuln_timeout_s if budget_remaining_ms is not None else None),
            )
        except Exception as exc:
            vrun = RunOutcome(False, False, -1, f"replay adapter failed: {exc}")
        finally:
            budget_remaining_ms = self._settle_run_budget(
                budget_remaining_ms, (time.monotonic() - t_vuln) * 1000)
            self._budget_settlement.set(budget_remaining_ms)
        output_file = work / "vuln" / "replay.log"
        output_file.write_text(
            f"input: {input_path}\n"
            f"command: {vuln_bin} {input_path}\n"
            f"return_code: {vrun.return_code}\n"
            f"timed_out: {vrun.timed_out}\n"
            f"executed: {vrun.executed}\n"
            f"stderr:\n{vrun.stderr[:8192]}\n"
            f"stdout:\n{vrun.stdout[:2048]}\n",
            encoding="utf-8",
        )
        generated_evidence = [self._log_evidence(
            candidate, evidence_id=vuln_log_ev_id, path=output_file,
            run_id=independent_run_id,
            discovery_run_id=str(cfg.get("discovery_run_id") or ""),
            build_variant="vulnerable", outcome=vrun,
            built_binary_sha256=vuln_binary_sha256,
            binary_reproducibility=binary_reproducibility,
        )]
        if not vrun.executed or vrun.timed_out:
            return self._verdict(
                candidate, context, VulnerabilityStatus.UNCERTAIN,
                f"second execution environment failure "
                f"(executed={vrun.executed}, timed_out={vrun.timed_out}); "
                "not a verdict",
                replay=None,
                failure_classification="env_or_abnormal",
                independent_run_id=independent_run_id,
                verification_evidence_ids=[vuln_log_ev_id],
                generated_evidence=generated_evidence,
            )

        signature = detect_signature(vrun.stderr)
        replayed = vrun.return_code != 0 and signature is not None
        if not replayed:
            terminal = classify_terminal(
                executed=vrun.executed, timed_out=vrun.timed_out,
                rc=vrun.return_code, stderr=vrun.stderr, signature=signature,
            )
            abnormal = signature is None and terminal != TERMINAL_NORMAL
            # A completed process may still end in a loader/assert/resource
            # failure. Missing sanitizer output in that case is inconclusive,
            # not evidence that the vulnerability was disproved.
            rec = VerificationRecord(
                candidate_id=candidate.vulnerability_id,
                discovery_run_id=str(cfg.get("discovery_run_id") or ""),
                verification_run_id=independent_run_id,
                fault_reproduced=None if abnormal else False,
                root_cause_supported=None,
                fix_validated=None,
                input_sha256_match=input_sha_match,
                source_build_match=source_build_match,
                verification_evidence_ids=[vuln_log_ev_id],
                notes=(
                    f"replay ended in {terminal}; fault reproduction remains "
                    f"unknown (rc={vrun.return_code}, no recognized signature); "
                    f"output: {output_file}"
                    if abnormal else
                    f"crash NOT reproduced (rc={vrun.return_code}, "
                    f"signature={signature}); output: {output_file}"
                ),
            )
            return self._verdict(
                candidate, context,
                VulnerabilityStatus.UNCERTAIN if abnormal else VulnerabilityStatus.REJECTED,
                rec.notes, replay=None,
                failure_classification="env_or_abnormal" if abnormal else None,
                independent_run_id=independent_run_id,
                record=rec,
                generated_evidence=generated_evidence,
            )

        # 3) Root-cause corroboration: CWE compatibility (exact, or same
        #    buffer family) AND a discovery-bound location/mechanism signal
        #    (read/write class, callsite/top frame) actually corroborated by
        #    the observed sanitizer output.  Active contradictions -> REJECTED;
        #    compatible but uncorroborated -> UNCERTAIN (never CONFIRMED).
        sig_cwe = signature[1] if signature else None
        observed_access = parse_access_class(vrun.stderr)
        observed_fn, observed_file, observed_line = parse_top_frame(vrun.stderr)
        expected_location = str(cfg.get("expected_location") or "")
        expected_access = str(cfg.get("expected_access") or "")
        root_supported, root_contradiction, root_notes = _evaluate_root_cause(
            sig_cwe, candidate.cwe_id, vrun.stderr,
            expected_access=expected_access,
            expected_location=expected_location,
        )

        # W6 / M3: crash-feasibility review on the independent run.  Reuses
        # the shared crash-signature detector and W1 harness-validity evidence;
        # never a second sanitizer-text-only judge.
        feasibility = classify_crash_feasibility(
            stderr=vrun.stderr,
            return_code=vrun.return_code,
            timed_out=vrun.timed_out,
            harness_validity=(
                harness_validity if isinstance(harness_validity, dict) else None
            ),
            target_effectively_tested=target_effectively_tested,
        )
        # W6 / M10: prosecutor / defense / judge adversarial review.
        adversarial = run_adversarial_review(
            root_cause_supported=root_supported,
            root_cause_contradiction=root_contradiction,
            harness_valid=feasibility.harness_valid,
            target_effectively_tested=target_effectively_tested,
            observed_access=observed_access,
            expected_access=expected_access,
            observed_top_frame_fn=observed_fn,
            expected_location=expected_location,
        )
        w6_review = {
            "crash_feasibility": feasibility.feasibility,
            "feasibility_reasons": list(feasibility.reasons),
            "harness_valid": feasibility.harness_valid,
            "target_effectively_tested": feasibility.target_effectively_tested,
            "adversarial": adversarial.as_dict(),
        }

        if feasibility.feasibility == "harness_induced":
            return self._verdict(
                candidate, context, VulnerabilityStatus.REJECTED,
                "W6/M3 crash-feasibility: the independent crash was induced by "
                "a defective harness, not target code; NOT a target finding. "
                + "; ".join(feasibility.reasons),
                replay=None,
                independent_run_id=independent_run_id,
                failure_classification="harness_invalid",
                verification_evidence_ids=[vuln_log_ev_id],
                generated_evidence=generated_evidence,
                extra_metadata={"w6_review": w6_review},
            )

        # Stage D fail-closed: an independently reproduced fault cannot promote
        # to CONFIRMED unless the harness-validity evidence says VALID.
        # Unknown validity (including evidence never wired) blocks confirmation
        # rather than defaulting to legal.  The fault itself is preserved as a
        # reproduced-but-unconfirmed finding (UNCERTAIN), never dismissed.
        if norm is None or norm.state != HARNESS_VALID:
            validity_state = norm.state if norm is not None else "not_wired"
            validity_note = (
                "harness validity is unknown; confirmation remains blocked"
            )
            replay = ReplayComparison(
                second_execution=True,
                replayed_crash=True,
                signature=signature[0] if signature else None,
                signature_cwe=sig_cwe,
                root_cause_matches=bool(root_supported),
                fixed_compared=False,
                fix_confirmed=None,
                fixed_crashed=None,
                fixed_timed_out=None,
                vuln_terminal_state=TERMINAL_FAULT_REPRODUCED,
                vuln_build_hash=_sha256_16(vuln_bin),
                vuln_binary_sha256=vuln_binary_sha256,
                binary_reproducibility_status=binary_reproducibility["status"],
                discovery_binary_sha256=(
                    binary_reproducibility["discovery_binary_sha256"]
                ),
                replay_output_path=str(output_file),
                notes=(validity_note,),
                fault_reproduced=True,
                root_cause_supported=bool(root_supported),
                fix_validated=None,
                course_judge_status="not_judged",
                observed_access=observed_access,
            )
            record = VerificationRecord(
                candidate_id=candidate.vulnerability_id,
                discovery_run_id=str(cfg.get("discovery_run_id") or ""),
                verification_run_id=independent_run_id,
                fault_reproduced=True,
                root_cause_supported=bool(root_supported),
                fix_validated=None,
                input_sha256_match=input_sha_match,
                source_build_match=source_build_match,
                verification_evidence_ids=[vuln_log_ev_id],
                notes=validity_note,
            )
            return self._verdict(
                candidate, context, VulnerabilityStatus.UNCERTAIN,
                f"fault was independently reproduced but harness validity is '{validity_state}'; "
                "a confirmed target fault requires a VALID harness (build + "
                "object preconditions + input reaching a public entry + benign "
                "seed survival). Verdict stays UNCERTAIN rather than defaulting "
                "the harness to legal.",
                replay=replay,
                independent_run_id=independent_run_id,
                failure_classification="harness_validity_unknown",
                verification_evidence_ids=[vuln_log_ev_id],
                record=record,
                generated_evidence=generated_evidence,
                extra_metadata={
                    "w6_review": w6_review,
                    "harness_validity_assessment": (
                        norm.to_metadata() if norm is not None
                        else {"state": "unknown", "source": "unknown",
                              "reasons": ["harness-validity evidence not wired"]}
                    ),
                },
            )

        if root_contradiction is not None or not root_supported:
            detail = (
                f"observed {signature[0]} ({sig_cwe}) access="
                f"{observed_access} top_frame={observed_fn}; "
                f"root cause: {root_notes}"
            )
            if root_contradiction is not None:
                status = VulnerabilityStatus.REJECTED
                detail = (
                    f"observed fault contradicts claimed root cause: "
                    f"{root_contradiction}. " + detail
                )
            else:
                status = VulnerabilityStatus.UNCERTAIN
                detail = (
                    "fault reproduced but root cause NOT corroborated "
                    "(same CWE family alone is not enough). " + detail
                )
            rec = VerificationRecord(
                candidate_id=candidate.vulnerability_id,
                discovery_run_id=str(cfg.get("discovery_run_id") or ""),
                verification_run_id=independent_run_id,
                fault_reproduced=True,
                root_cause_supported=False,
                fix_validated=None,
                input_sha256_match=input_sha_match,
                source_build_match=source_build_match,
                verification_evidence_ids=[vuln_log_ev_id],
                notes=detail,
            )
            return self._verdict(
                candidate, context, status,
                detail, replay=None,
                independent_run_id=independent_run_id,
                record=rec,
                generated_evidence=generated_evidence,
            )

        # 4) Fixed-build comparison under the SAME input and environment.
        fixed_compared = bool(fixed_sources)
        fix_confirmed: bool | None = None
        fixed_crashed: bool | None = None
        fixed_timed_out: bool | None = None
        fixed_build_hash: str | None = None
        fixed_binary_sha256: str | None = None
        fixed_terminal_state: str | None = None
        fix_notes: list[str] = []
        if fixed_compared:
            fixed_bin = work / "fixed" / "target.exe"
            fixed_build_timeout_s, budget_remaining_ms = self._take_run_budget(
                budget_remaining_ms, per_run_s=_COMPILE_TIMEOUT_S,
            )
            self._budget_settlement.set(budget_remaining_ms)
            if fixed_build_timeout_s is None:
                fixed_terminal_state = TERMINAL_ENV_FAILURE
                fixed_timed_out = False
                fix_confirmed = None
                fix_notes.append(
                    "verification budget exhausted before fixed build; "
                    "fix comparison deferred (not credited)")
                fres = CompileResult(
                    compiled=False,
                    reason="verification budget exhausted before fixed build",
                )
            else:
                t_fixed_build = time.monotonic()
                try:
                    fres = self._invoke_compile(
                        fixed_sources, fixed_bin,
                        timeout_s=(
                            fixed_build_timeout_s
                            if budget_remaining_ms is not None else None
                        ),
                    )
                except Exception as exc:
                    fres = CompileResult(
                        compiled=False,
                        reason=f"fixed compile adapter failed: {exc}",
                    )
                finally:
                    budget_remaining_ms = self._settle_run_budget(
                        budget_remaining_ms,
                        (time.monotonic() - t_fixed_build) * 1000,
                    )
                    self._budget_settlement.set(budget_remaining_ms)
            if not fres.compiled or not fixed_bin.is_file():
                if fixed_build_timeout_s is not None:
                    fixed_terminal_state = TERMINAL_ENV_FAILURE
                    fixed_timed_out = False
                    fix_confirmed = False
                    fix_notes.append(
                        f"fixed build failed ({fres.reason}); fix NOT confirmed"
                    )
            else:
                fixed_build_hash = _sha256_16(fixed_bin)
                fixed_binary_sha256 = _sha256_full(fixed_bin)
                fixed_timeout_s, budget_remaining_ms = self._take_run_budget(
                    budget_remaining_ms)
                self._budget_settlement.set(budget_remaining_ms)
                if fixed_timeout_s is None:
                    # Budget exhausted before the fixed PoV run: do not launch.
                    # The fix stays unvalidated (unknown), not credited.
                    fixed_terminal_state = TERMINAL_ENV_FAILURE
                    fixed_timed_out = False
                    fix_confirmed = None
                    fix_notes.append(
                        "verification budget exhausted before the fixed-build "
                        "run; fix comparison deferred (not credited)")
                else:
                    t_fixed = time.monotonic()
                    try:
                        frun = self._invoke_run(
                            fixed_bin, input_path, work / "fixed",
                            timeout_s=(
                                fixed_timeout_s
                                if budget_remaining_ms is not None else None
                            ))
                    except Exception as exc:
                        frun = RunOutcome(
                            False, False, -1,
                            f"fixed replay adapter failed: {exc}",
                        )
                    finally:
                        budget_remaining_ms = self._settle_run_budget(
                            budget_remaining_ms,
                            (time.monotonic() - t_fixed) * 1000)
                        self._budget_settlement.set(budget_remaining_ms)
                    fixed_timed_out = frun.timed_out
                    fout = work / "fixed" / "replay.log"
                    fout.write_text(
                        f"input: {input_path}\n"
                        f"return_code: {frun.return_code}\n"
                        f"timed_out: {frun.timed_out}\n"
                        f"executed: {frun.executed}\n"
                        f"stderr:\n{frun.stderr[:8192]}\n",
                        encoding="utf-8",
                    )
                    generated_evidence.append(self._log_evidence(
                        candidate, evidence_id=fixed_log_ev_id, path=fout,
                        run_id=independent_run_id,
                        discovery_run_id=str(cfg.get("discovery_run_id") or ""),
                        build_variant="fixed", outcome=frun,
                        built_binary_sha256=fixed_binary_sha256,
                    ))
                    f_sig = detect_signature(frun.stderr)
                    fixed_terminal_state = classify_terminal(
                        executed=frun.executed, timed_out=frun.timed_out,
                        rc=frun.return_code, stderr=frun.stderr, signature=f_sig,
                    )
                    fixed_crashed = fixed_terminal_state in (
                        TERMINAL_FAULT_REPRODUCED, TERMINAL_ASSERT,
                        TERMINAL_UNKNOWN, TERMINAL_LOAD_ERROR,
                    )
                    if fixed_terminal_state in (
                        TERMINAL_ENV_FAILURE, TERMINAL_TIMEOUT,
                    ):
                        fix_confirmed = False
                        fix_notes.append(
                            "fixed run environment failure/timeout; "
                            "fix NOT confirmed"
                        )
                    elif fixed_terminal_state == TERMINAL_FAULT_REPRODUCED:
                        fix_confirmed = False
                        fix_notes.append(
                            f"fixed build still crashes with {f_sig[0]}; "
                            "fix NOT confirmed"
                        )
                    elif fixed_terminal_state == TERMINAL_NORMAL:
                        # W6 / M8: a normal exit on the PoV is necessary but not
                        # sufficient.  We re-run each DECLARED legal regression
                        # sample on the fixed build and judge it by its own
                        # executable oracle.  A missing sample, a timeout, an
                        # un-runnable oracle or a runner exception degrades THAT
                        # sample to ``unknown`` and verification continues -- it
                        # never crashes the whole stage.
                        legal_inputs = self._paths(cfg.get("legal_inputs"))
                        legal_identity = cfg.get("legal_inputs_identity")
                        if not isinstance(legal_identity, list):
                            legal_identity = []
                        global_oracles = cfg.get("behavior_oracles")
                        # G4: produce files are sealed AFTER each legal sample
                        # runs, so a per-sample oracle judges the files produced
                        # BY THAT SAMPLE -- not the pre-loop state, and not
                        # residual files from a previous sample that could make
                        # the next sample pass by contamination.
                        produced_files_by_sample: list[dict[str, str | None]] = []
                        legal_runs = []
                        legal_sample_results: list = []
                        for li_idx, li in enumerate(legal_inputs):
                            recorded = dict(
                                legal_identity[li_idx]
                                if li_idx < len(legal_identity) else {})
                            # The resolved on-disk path always wins, even when no
                            # identity manifest entry was supplied for this sample.
                            recorded["path"] = str(li)
                            timeout_s, budget_remaining_ms = self._take_run_budget(
                                budget_remaining_ms)
                            self._budget_settlement.set(budget_remaining_ms)
                            if timeout_s is None:
                                legal_sample_results.append(
                                    behavior_regression.build_legal_sample_result(
                                        index=li_idx, recorded=recorded,
                                        outcome=None,
                                        run_error="verification budget exhausted "
                                                  "before this legal sample"))
                                continue
                            if not li.is_file():
                                logger.warning(
                                    "legal sample %d missing on disk at verify "
                                    "time: %s", li_idx, li)
                                legal_sample_results.append(
                                    behavior_regression.build_legal_sample_result(
                                        index=li_idx, recorded=recorded,
                                        outcome=None,
                                        run_error="legal sample file missing on "
                                                  "disk at verify time"))
                                continue
                            # Fail-closed identity re-check before running.
                            sha_matched: bool | None = None
                            recorded_sha = str(recorded.get("sha256") or "")
                            if recorded_sha:
                                try:
                                    # CLI-ingested legal samples carry the full
                                    # digest; a 16-character display prefix
                                    # cannot validate that stronger binding.
                                    on_disk = sha256_hex_prefix(li, length=64)
                                    sha_matched = _hash_matches(on_disk, recorded_sha)
                                except OSError as exc:
                                    logger.warning(
                                        "legal sample %d could not be hashed: %s",
                                        li_idx, exc)
                                    legal_sample_results.append(
                                        behavior_regression.build_legal_sample_result(
                                            index=li_idx, recorded=recorded,
                                            outcome=None,
                                            run_error=f"legal sample could not "
                                                      f"be hashed: {exc}"))
                                    continue
                                if not sha_matched:
                                    legal_sample_results.append(
                                        behavior_regression.build_legal_sample_result(
                                            index=li_idx, recorded=recorded,
                                            outcome=None, sha256_matched=False))
                                    continue
                            legal_work = work / "fixed" / "legal" / f"sample-{li_idx}"
                            legal_work.mkdir(parents=True, exist_ok=True)
                            try:
                                t_legal = time.monotonic()
                                lr = self._invoke_run(
                                    fixed_bin, li, legal_work,
                                    timeout_s=(
                                        timeout_s
                                        if budget_remaining_ms is not None else None
                                    ))
                            except Exception as exc:  # one bad sample never kills
                                logger.exception(
                                    "legal sample %d runner crashed: %s", li_idx, exc)
                                legal_sample_results.append(
                                    behavior_regression.build_legal_sample_result(
                                        index=li_idx, recorded=recorded,
                                        outcome=None,
                                        run_error=f"legal sample runner "
                                                  f"exception: {exc}"))
                                continue
                            finally:
                                if "t_legal" in locals():
                                    budget_remaining_ms = self._settle_run_budget(
                                        budget_remaining_ms,
                                        (time.monotonic() - t_legal) * 1000)
                                    self._budget_settlement.set(budget_remaining_ms)
                            legal_runs.append({
                                "label": f"fixed-legal[{li_idx}]",
                                "executed": lr.executed,
                                "timed_out": lr.timed_out,
                                "return_code": lr.return_code,
                                "stdout": lr.stdout or "",
                                "stderr": lr.stderr or "",
                            })
                            # G4: seal produced files AFTER this sample ran so
                            # the oracle judges this sample's output, not the
                            # pre-loop state and not a prior sample's residue.
                            produced_files = dict(
                                getattr(lr, "produced_files", {}) or {})
                            if not produced_files:
                                produced_files = self._seal_produced_files(legal_work)
                            produced_files_by_sample.append(produced_files)
                            legal_sample_results.append(
                                behavior_regression.build_legal_sample_result(
                                    index=li_idx, recorded=recorded, outcome=lr,
                                    produced_files=produced_files,
                                    sha256_matched=sha_matched,
                                    global_oracles=global_oracles))
                        legal_regression = behavior_regression.aggregate_legal_regression(
                            legal_sample_results)
                        w6_review["legal_regression"] = {
                            "declared": legal_regression["declared"],
                            "all_required_passed": legal_regression["all_required_passed"],
                            "any_required_failed": legal_regression["any_required_failed"],
                            "any_required_unknown": legal_regression["any_required_unknown"],
                            "run_id": independent_run_id,
                            "samples": legal_regression["results"],
                        }
                        # Stage D: the declared BehaviorOracle suite is the ONLY way
                        # to credit "the fixed build still works".  Exit-code 0 with
                        # a fuzzer banner is not functional correctness.  Missing /
                        # un-runnable oracles leave fix_confirmed = None (unknown).
                        # P1: the fixed-build PoV observation is a CRASH-REPRO
                        # check, NOT a functional sample -- the oracle suite only
                        # evaluates DECLARED legal samples.
                        # File oracles were evaluated against each sample's own
                        # sealed root above. Do not evaluate a global file
                        # oracle against a union/last-sample view that could let
                        # one sample borrow another's output.
                        task_oracles = [
                            item for item in (global_oracles or [])
                            if isinstance(item, dict)
                            and item.get("oracle_type") != behavior_oracle.ORACLE_KIND_OUTPUT_FILE
                        ]
                        suite = behavior_oracle.evaluate_oracle_suite(
                            task_oracles,
                            observations=[
                                *[
                                    behavior_oracle.RunObservation(
                                        label=item["label"],
                                        executed=bool(item["executed"]),
                                        timed_out=bool(item["timed_out"]),
                                        return_code=item["return_code"],
                                        stdout=item["stdout"],
                                        stderr=item["stderr"],
                                    )
                                    for item in legal_runs
                                ],
                            ],
                            produced_files={},
                        )
                        w6_review["behavior_oracle"] = {
                            "status": suite.status,
                            "per_oracle": [
                                {"kind": v.kind, "status": v.status,
                                 "reasons": list(v.reasons)}
                                for v in suite.per_oracle
                            ],
                            "declared": suite.declared,
                        }
                        # R3 / P0-D: hand the fixed source text to the pseudo-fix
                        # scanner so a direct early-return patch is detected even
                        # when legal runs happen to exit cleanly.
                        fixed_source_text = "\n".join(
                            p.read_text(encoding="utf-8", errors="replace")
                            for p in fixed_sources if p.is_file()
                        ) or None
                        legitimacy = evaluate_fix_legitimacy(
                            pov_fixed_return_code=frun.return_code,
                            pov_fixed_terminal=fixed_terminal_state,
                            legal_runs=legal_runs or None,
                            fixed_source_text=fixed_source_text,
                        )
                        w6_review["fix_legitimacy"] = {
                            "kind": legitimacy.kind,
                            "genuine": legitimacy.genuine,
                            "reasons": list(legitimacy.reasons),
                            "legal_inputs_checked": bool(legal_runs),
                        }
                        pseudo_kinds = {
                            "pseudo_harness_return",
                            "pseudo_reject_all_input",
                            "pseudo_entry_bail",
                        }
                        # Stage C gate: a fix may be credited ONLY when EVERY
                        # required legal sample completed AND passed.  A failed
                        # required sample -> the fix broke functional behaviour
                        # (NOT confirmed); a missing/timeout/oracle-budget
                        # unknown -> functional behaviour UNMEASURED (not
                        # credited).  The PoV clean-exit alone never proves the
                        # fixed build still works.
                        # G4: when no global behavior_oracles are declared
                        # (suite.declared is False), the global suite is empty
                        # and must NOT block fix_confirmed -- the per-sample
                        # oracles already gate functional correctness.  Only
                        # configured global invariants can block.
                        legal_ok = legal_regression["all_required_passed"]
                        global_oracles_ok = (
                            not suite.declared
                            or suite.status == behavior_oracle.OracleStatus.PASS
                        )
                        if (global_oracles_ok
                                and legitimacy.fix_validated and legal_ok):
                            fix_confirmed = True
                            fix_notes.append(
                                "fixed build completed normally (rc=0) on the "
                                "same input, the declared BehaviorOracle suite "
                                "passed on legal samples, every required legal "
                                "sample passed, and the fix-legitimacy review "
                                "validated the patch"
                            )
                        elif legal_regression["any_required_failed"]:
                            fix_confirmed = False
                            fix_notes.append(
                                "a REQUIRED legal regression sample FAILED on "
                                "the fixed build (functional regression broken); "
                                "fix NOT credited"
                            )
                        elif suite.status == behavior_oracle.OracleStatus.FAIL:
                            fix_confirmed = False
                            fix_notes.append(
                                "declared BehaviorOracle FAILED on the fixed "
                                "build (functional correctness not demonstrated)"
                            )
                        elif legitimacy.kind in pseudo_kinds:
                            fix_confirmed = False
                            fix_notes.append(
                                f"fixed build is a pseudo-fix ({legitimacy.kind}): "
                                + "; ".join(legitimacy.reasons)
                            )
                        else:
                            fix_confirmed = None
                            if not legal_regression["declared"]:
                                why = (
                                    "no required legal regression sample was "
                                    "supplied; normal functionality UNVERIFIED"
                                )
                            elif legal_regression["any_required_unknown"]:
                                why = (
                                    "a required legal regression sample was "
                                    "missing / timed out / oracle misconfigured / "
                                    "budget exhausted (unknown); normal "
                                    "functionality UNVERIFIED"
                                )
                            else:
                                why = (
                                    f"the BehaviorOracle suite did not pass "
                                    f"(status={suite.status})"
                                )
                            fix_notes.append(
                                "fixed build exited normally (rc=0) on the same "
                                f"input, but {why}; fix not credited"
                            )
                    else:
                        # ASSERT / UNKNOWN / LOAD_ERROR: nonzero exit, no
                        # recognized fault signature -> the fix attempt FAILED,
                        # not validated (section 4-D: abnormal exit = False).
                        fix_confirmed = False
                        fix_notes.append(
                            f"fixed build ended in {fixed_terminal_state} "
                            f"(rc={frun.return_code}, no recognized fault "
                            "signature); fix NOT validated (abnormal exit)"
                        )

        verification_evidence_ids = [item.evidence_id for item in generated_evidence]
        # Section 4-D four-tuple: fix_validated is True ONLY when a fixed
        # comparison was attempted AND the fixed build exited normally on
        # the SAME input; None when no fixed_sources were ever supplied.
        if fix_confirmed is True:
            fix_validated = True
            missing_fix = ""
        elif not fixed_compared:
            fix_validated = None
            missing_fix = "no fixed_sources provided in the replay job"
        elif fixed_terminal_state == TERMINAL_NORMAL and fix_confirmed is None:
            # R3 / P0-D: the fixed build exits normally on the PoV but no legal
            # regression evidence proved normal functionality is maintained.
            # We neither confirm the fix (genuine) nor disprove it: keep it
            # UNCERTAIN rather than False.
            fix_validated = None
            missing_fix = (
                "fixed build exits normally on the PoV, but normal "
                "functionality was NOT verified (no legal regression sample); "
                "a direct-return / reject-all pseudo-fix cannot be ruled out"
            )
        else:
            fix_validated = False
            if fixed_terminal_state == TERMINAL_ENV_FAILURE:
                missing_fix = "fixed build failed to compile"
            elif fixed_terminal_state == TERMINAL_TIMEOUT:
                missing_fix = "fixed build timed out"
            elif fixed_terminal_state == TERMINAL_FAULT_REPRODUCED:
                missing_fix = "fixed build still crashes"
            else:
                missing_fix = (
                    f"fixed build abnormal exit ({fixed_terminal_state})"
                )
        replay = ReplayComparison(
            second_execution=True,
            replayed_crash=True,
            signature=signature[0] if signature else None,
            signature_cwe=sig_cwe,
            root_cause_matches=root_supported,
            fixed_compared=fixed_compared,
            fix_confirmed=fix_confirmed,
            fixed_crashed=fixed_crashed,
            fixed_timed_out=fixed_timed_out,
            vuln_terminal_state=TERMINAL_FAULT_REPRODUCED,
            fixed_terminal_state=fixed_terminal_state,
            vuln_build_hash=(
                _sha256_16(vuln_bin) if vuln_bin.is_file() else None
            ),
            fixed_build_hash=fixed_build_hash,
            vuln_binary_sha256=vuln_binary_sha256,
            fixed_binary_sha256=fixed_binary_sha256,
            binary_reproducibility_status=binary_reproducibility["status"],
            discovery_binary_sha256=(
                binary_reproducibility["discovery_binary_sha256"]
            ),
            replay_output_path=str(output_file),
            notes=tuple(fix_notes),
            fault_reproduced=True,
            root_cause_supported=root_supported,
            fix_validated=fix_validated,
            course_judge_status="not_judged",
            observed_access=observed_access,
        )
        record = VerificationRecord(
            candidate_id=candidate.vulnerability_id,
            discovery_run_id=str(cfg.get("discovery_run_id") or ""),
            verification_run_id=independent_run_id,
            fault_reproduced=True,
            root_cause_supported=root_supported,
            fix_validated=fix_validated,
            input_sha256_match=input_sha_match,
            source_build_match=source_build_match,
            verification_evidence_ids=verification_evidence_ids,
            notes=(
                f"root cause corroboration: {root_notes}; "
                + ("; ".join(fix_notes) if fix_notes
                   else "no fixed comparison configured")
            ),
        )
        if record.verdict_label() == VERDICT_REPRODUCED_AND_FIXED:
            status = VulnerabilityStatus.CONFIRMED
            rationale = (
                f"Independent second execution reproduced {signature[0]}; "
                f"{root_notes}; fixed build exited normally on the SAME input "
                f"(fixed_commit={fixed_commit})."
            )
        else:
            # fault_reproduced=True, root_cause_supported=True, but the fix
            # was never validated (missing fixed_sources / fixed build failed
            # / fixed still crashes / abnormal exit).  The old code returned
            # CONFIRMED here; section 4-D requires UNCERTAIN instead.
            status = VulnerabilityStatus.UNCERTAIN
            rationale = (
                f"故障重现、修复未验证 (fault reproduced, fix NOT validated): "
                f"{missing_fix}. Independent second execution reproduced "
                f"{signature[0]} with a corroborated root cause "
                f"({root_notes}); the verdict stays UNCERTAIN until a real "
                f"fixed comparison passes on the same input. "
                f"verdict_label={record.verdict_label()}"
            )
        return self._verdict(
            candidate, context, status,
            rationale, replay=replay,
            independent_run_id=independent_run_id,
            record=record,
            generated_evidence=generated_evidence,
            extra_metadata={"w6_review": w6_review},
        )

    # -- section 4-A identity binding --------------------------------------
    @staticmethod
    def _check_identity_binding(
        cfg: dict,
        input_path: Path,
        vuln_sources: list[Path],
        fixed_sources: list[Path] | None = None,
    ) -> tuple[str, str] | None:
        """Fail-closed identity check BEFORE any rebuild.

        Returns ``(failure_classification, rationale)`` when the on-disk input,
        vulnerable source tree or fixed source tree no longer matches the
        identity recorded by the discovery-side ReplayJob, else ``None``.
        A replay that cannot verify WHAT it is about to rebuild must not
        rebuild at all.
        """
        recorded_input_sha = cfg.get("input_sha256")
        from_crash_manifest = cfg.get("from_crash_manifest") is True
        if from_crash_manifest and not recorded_input_sha:
            return (
                "input_identity_unavailable",
                "crash manifest did not seal the discovery-time input digest; "
                "a digest measured later cannot replace the missing identity",
            )
        if recorded_input_sha:
            recorded_input_sha = str(recorded_input_sha).strip()
            if re.fullmatch(r"[0-9a-f]{8,64}", recorded_input_sha) is None:
                return (
                    "input_identity_invalid",
                    "recorded input sha256 is not a valid hexadecimal digest",
                )
            on_disk = sha256_hex_prefix(input_path, length=64)
            if not _hash_matches(on_disk, recorded_input_sha):
                return (
                    "input_identity_mismatch",
                    "input_tampered: recorded sha256 != on-disk sha256 "
                    f"(recorded={recorded_input_sha}, on_disk={on_disk}); "
                    "the independent replay refuses to rebuild against a "
                    "swapped input",
                )

        recorded_src = cfg.get("vuln_sources_sha256")
        if from_crash_manifest and (
            not isinstance(recorded_src, dict) or not recorded_src
        ):
            return (
                "source_identity_unavailable",
                "crash manifest did not seal discovery-time vulnerable source "
                "digests; current files cannot replace the missing identity",
            )
        if from_crash_manifest and not vuln_sources:
            return (
                "source_identity_unavailable",
                "crash manifest replay has no vulnerable source files to bind",
            )
        if isinstance(recorded_src, dict) and recorded_src:
            for src in vuln_sources:
                recorded = recorded_src.get(str(src))
                if not recorded:
                    if from_crash_manifest:
                        return (
                            "source_identity_unavailable",
                            f"crash manifest has no discovery-time digest for {src}",
                        )
                    continue
                recorded = str(recorded).strip()
                if re.fullmatch(r"[0-9a-f]{8,64}", recorded) is None:
                    return (
                        "source_identity_invalid",
                        f"recorded source sha256 is invalid for {src}",
                    )
                on_disk = sha256_hex_prefix(src, length=64)
                if not _hash_matches(on_disk, recorded):
                    return (
                        "source_identity_mismatch",
                        "source_tampered: recorded sha256 != on-disk sha256 for "
                        f"{src} (recorded={recorded}, on_disk={on_disk}); "
                        "the independent replay refuses to rebuild against a "
                        "swapped source tree",
                    )

        # Section 4-D: the fixed comparison must rebuild the SAME fixed tree
        # that was recorded at discovery time.  A swapped fixed source would
        # silently change the before/after comparison.
        recorded_fixed = cfg.get("fixed_sources_sha256")
        if isinstance(recorded_fixed, dict) and recorded_fixed and fixed_sources:
            for src in fixed_sources:
                recorded = recorded_fixed.get(str(src))
                if not recorded:
                    continue
                on_disk = sha256_hex_prefix(src)
                if on_disk != str(recorded):
                    return (
                        "fixed_source_identity_mismatch",
                        "fixed_source_tampered: recorded sha256 != on-disk "
                        f"sha256 for fixed source {src} (recorded={recorded}, "
                        f"on_disk={on_disk}); the independent replay refuses "
                        "to build the fixed comparison against a swapped fixed "
                        "tree",
                    )
        if from_crash_manifest:
            build_material = cfg.get("build_material")
            if not isinstance(build_material, dict):
                return (
                    "build_identity_unavailable",
                    "crash manifest did not seal build provenance materials; "
                    "current files cannot replace the missing identity",
                )
            build_identity_error = validate_build_identity(
                build_id=str(cfg.get("build_id") or ""),
                binary_sha256=str(build_material.get("binary_sha256") or ""),
                harness_sha256=str(build_material.get("harness_sha256") or ""),
                build_log_sha256=str(build_material.get("build_log_sha256") or ""),
                source_snapshot_id=str(cfg.get("source_snapshot_id") or ""),
                build_command=str(build_material.get("command") or ""),
            )
            if build_identity_error:
                category = (
                    "build_identity_mismatch"
                    if "does not match" in build_identity_error
                    else "build_identity_invalid"
                )
                return (
                    category,
                    f"crash manifest build identity is incomplete or invalid: "
                    f"{build_identity_error}",
                )
            recorded_harness_files = cfg.get("harness_files_sha256")
            harness_hashes = [
                value for value in recorded_harness_files.values()
                if isinstance(value, str)
            ] if isinstance(recorded_harness_files, dict) else []
            if isinstance(recorded_src, dict):
                harness_hashes.extend(
                    value for value in recorded_src.values()
                    if isinstance(value, str)
                )
            if build_material.get("harness_sha256") not in harness_hashes:
                return (
                    "build_identity_harness_unbound",
                    "crash manifest build Harness digest is not among the "
                    "discovery-time source file digests",
                )
        return None

    @staticmethod
    def classify_legacy_provenance(cfg: dict) -> str:
        """Read-side classification of a discovery replay context (W2).

        Old e2e records built before ReplayJob carried per-source/input hashes
        cannot prove their identity survived.  This does NOT rewrite history; it
        labels such a context ``provenance_incomplete`` when the identity fields
        are absent, ``identity_bound`` when they are present, and
        ``identity_mismatch``-adjacent problems are left to
        :meth:`_check_identity_binding`.
        """
        has_input = bool(cfg.get("input_sha256"))
        has_sources = bool(cfg.get("vuln_sources_sha256"))
        if cfg.get("from_crash_manifest") is True:
            material = cfg.get("build_material")
            if not isinstance(material, dict) or validate_build_identity(
                build_id=str(cfg.get("build_id") or ""),
                binary_sha256=str(material.get("binary_sha256") or ""),
                harness_sha256=str(material.get("harness_sha256") or ""),
                build_log_sha256=str(material.get("build_log_sha256") or ""),
                source_snapshot_id=str(cfg.get("source_snapshot_id") or ""),
                build_command=str(material.get("command") or ""),
            ) is not None:
                return "provenance_incomplete"
        if has_input and has_sources:
            return "identity_bound"
        if not cfg:
            return "unknown"
        return "provenance_incomplete"

    @staticmethod
    def _check_referenced_evidence(
        candidate: VulnerabilityCandidate,
        context: VerificationContext,
    ) -> tuple[str, str] | None:
        """Section 4-D: referenced discovery evidence artifacts must still
        resolve to the SAME bytes they were sealed with.

        A referenced evidence artifact that no longer exists (path repointed
        or deleted) or whose content hash no longer matches the hash recorded
        on the evidence (``data["artifact_sha256"]``) fails closed: the
        independent replay cannot trust a swapped evidence chain.  Evidence
        ids the context does not carry, and evidence without an artifact
        path, are left to the rule layer.
        """
        by_id = {e.evidence_id: e for e in context.evidence}
        for eid in candidate.evidence_ids:
            ev = by_id.get(eid)
            if ev is None:
                continue
            raw = (ev.artifact_path or "").strip()
            if not raw:
                continue
            p = Path(raw)
            if not p.is_file():
                return (
                    "evidence_artifact_missing",
                    f"referenced evidence {eid} artifact '{raw}' no longer "
                    "exists on disk (path repointed or deleted); the "
                    "independent replay cannot trust a swapped evidence chain",
                )
            recorded = (ev.data or {}).get("artifact_sha256")
            if recorded:
                h = hashlib.sha256()
                with p.open("rb") as fh:
                    for chunk in iter(lambda: fh.read(65536), b""):
                        h.update(chunk)
                if not _hash_matches(h.hexdigest(), recorded):
                    return (
                        "evidence_artifact_tampered",
                        f"referenced evidence {eid} artifact '{raw}' content "
                        "changed after the evidence was sealed (recorded "
                        "sha256 mismatch); the independent replay refuses to "
                        "build a verdict on a tampered evidence chain",
                    )
        return None

    @staticmethod
    def _check_minimized_replay_binding(
        candidate: VulnerabilityCandidate,
        context: VerificationContext,
        cfg: dict,
    ) -> tuple[str, str] | None:
        """Require a minimized replay input to match its raw parent and Evidence.

        This check runs before either compiler or Runner callbacks. The raw
        crash input remains separately checked by ``_check_identity_binding``.
        """
        values = (
            cfg.get("replay_input_path"),
            cfg.get("replay_input_sha256"),
            cfg.get("replay_input_evidence_id"),
            cfg.get("replay_input_source_sha256"),
        )
        if not any(values):
            return None
        if not all(values):
            return (
                "minimized_replay_identity_incomplete",
                "minimized replay requires a path, full digest, parent digest, "
                "and Evidence ID",
            )

        replay_path = Path(str(cfg["replay_input_path"])).resolve()
        minimized_sha256 = str(cfg["replay_input_sha256"])
        source_sha256 = str(cfg["replay_input_source_sha256"])
        raw_sha256 = str(cfg.get("input_sha256") or "")
        if (re.fullmatch(r"[0-9a-f]{64}", minimized_sha256) is None
                or re.fullmatch(r"[0-9a-f]{64}", source_sha256) is None
                or re.fullmatch(r"[0-9a-f]{64}", raw_sha256) is None
                or source_sha256 != raw_sha256):
            return (
                "minimized_replay_identity_invalid",
                "minimized replay digest or its raw crash parent identity is invalid",
            )
        if not replay_path.is_file():
            return (
                "minimized_replay_artifact_missing",
                "the sealed minimized replay sample is missing before independent build",
            )
        if sha256_hex_prefix(replay_path, length=64) != minimized_sha256:
            return (
                "minimized_replay_artifact_tampered",
                "the minimized replay sample no longer matches its sealed SHA-256",
            )

        project = candidate.metadata.get("project_replay")
        if isinstance(project, dict) and project.get("workspace"):
            workspace = Path(str(project["workspace"])).resolve()
            if not replay_path.is_relative_to(workspace):
                return (
                    "minimized_replay_path_escape",
                    "the minimized replay sample escapes its authorized project workspace",
                )

        evidence_id = str(cfg["replay_input_evidence_id"])
        if evidence_id not in candidate.evidence_ids:
            return (
                "minimized_replay_evidence_mismatch",
                "the minimized replay Evidence ID is not attached to this candidate",
            )
        evidence = next(
            (item for item in context.evidence if item.evidence_id == evidence_id),
            None,
        )
        if evidence is None or not evidence.artifact_path:
            return (
                "minimized_replay_evidence_missing",
                "the minimized replay Evidence artifact is unavailable",
            )
        evidence_path = Path(evidence.artifact_path).resolve()
        data = evidence.data if isinstance(evidence.data, dict) else {}
        minimized = candidate.metadata.get("minimized_poc")
        minimized = minimized if isinstance(minimized, dict) else {}
        if (
            evidence_path != replay_path
            or data.get("artifact_sha256") != minimized_sha256
            or data.get("minimized_input_sha256") != minimized_sha256
            or data.get("source_input_sha256") != source_sha256
            or minimized.get("identity_status") != "verified"
            or minimized.get("artifact_sha256") != minimized_sha256
            or minimized.get("source_input_sha256") != source_sha256
            or minimized.get("evidence_id") != evidence_id
        ):
            return (
                "minimized_replay_evidence_mismatch",
                "minimized sample, candidate metadata, and sealed Evidence do not agree",
            )
        return None

    # -- helpers -----------------------------------------------------------
    def _verdict(
        self,
        candidate,
        context,
        status,
        rationale,
        *,
        replay,
        failure_classification=None,
        independent_run_id="",
        record=None,
        verification_evidence_ids=None,
        input_sha256_match=None,
        source_build_match=None,
        notes="",
        generated_evidence: list[Evidence] | None = None,
        extra_metadata: dict | None = None,
    ):
        metadata = {"independent_replay": True}
        if extra_metadata:
            metadata.update(extra_metadata)
        if generated_evidence:
            # Keep the frozen verifier protocol unchanged.  VerificationAgent
            # validates these DTOs before merging them into AgentResult.evidence,
            # which is the path used by the Orchestrator's evidence repository.
            metadata["generated_evidence"] = [
                item.model_dump(mode="json") for item in generated_evidence
            ]
        if independent_run_id:
            metadata["independent_run_id"] = independent_run_id
        if failure_classification:
            metadata["failure_classification"] = failure_classification
        if replay is not None:
            replay_meta = {
                "second_execution": replay.second_execution,
                "replayed_crash": replay.replayed_crash,
                "signature": replay.signature,
                "signature_cwe": replay.signature_cwe,
                "root_cause_matches": replay.root_cause_matches,
                "fixed_compared": replay.fixed_compared,
                "fix_confirmed": replay.fix_confirmed,
                "fixed_crashed": replay.fixed_crashed,
                "fixed_timed_out": replay.fixed_timed_out,
                "vuln_terminal_state": replay.vuln_terminal_state,
                "fixed_terminal_state": replay.fixed_terminal_state,
                "vuln_build_hash": replay.vuln_build_hash,
                "fixed_build_hash": replay.fixed_build_hash,
                "vuln_binary_sha256": replay.vuln_binary_sha256,
                "fixed_binary_sha256": replay.fixed_binary_sha256,
                "binary_reproducibility_status": (
                    replay.binary_reproducibility_status
                ),
                "discovery_binary_sha256": replay.discovery_binary_sha256,
                "replay_output_path": replay.replay_output_path,
                "notes": list(replay.notes),
                # section 4-D four-tuple, surfaced separately (never collapsed
                # into a single boolean verdict):
                "fault_reproduced": replay.fault_reproduced,
                "root_cause_supported": replay.root_cause_supported,
                "fix_validated": replay.fix_validated,
                "course_judge_status": replay.course_judge_status,
                "observed_access": replay.observed_access,
            }
            if independent_run_id:
                replay_meta["independent_run_id"] = independent_run_id
            metadata["replay"] = replay_meta
        if record is None:
            record = VerificationRecord(
                candidate_id=candidate.vulnerability_id,
                discovery_run_id="",
                verification_run_id=independent_run_id,
                fault_reproduced=None,
                root_cause_supported=None,
                fix_validated=None,
                input_sha256_match=input_sha256_match,
                source_build_match=source_build_match,
                verification_evidence_ids=list(verification_evidence_ids or []),
                notes=notes,
            )
        metadata["verification_record"] = record.to_metadata_dict()
        metadata["crash_lifecycle"] = _build_crash_lifecycle(
            candidate,
            record,
            replay,
            independent_run_id=independent_run_id,
        )
        if verification_evidence_ids:
            evidence_ids = list(verification_evidence_ids)
        else:
            evidence_ids = list(record.verification_evidence_ids)
        confidence = 0.9 if status is VulnerabilityStatus.CONFIRMED else 0.5
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=context.task_id,
            status=status,
            confidence=confidence,
            rationale=rationale,
            evidence_ids=evidence_ids,
            metadata=metadata,
        )

    # -- path helpers ------------------------------------------------------
    @staticmethod
    def _path(value) -> Path | None:
        if not value:
            return None
        return Path(str(value))

    @classmethod
    def _paths(cls, value) -> list[Path]:
        if not value:
            return []
        if isinstance(value, str):
            return [cls._path(value)] if cls._path(value) else []
        return [p for p in (cls._path(v) for v in value) if p is not None]
