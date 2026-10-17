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
import re
import uuid
from dataclasses import dataclass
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


CompileFn = Callable[[list[Path], Path], CompileResult]
RunFn = Callable[[Path, Path, Path], RunOutcome]


def _sandbox_compile(sources: list[Path], output_path: Path) -> CompileResult:
    return compile_fuzz_target(
        sources, output_path, flags=_DEFAULT_FLAGS, timeout=180,
    )


def _sandbox_run(binary: Path, input_path: Path, work_dir: Path) -> RunOutcome:
    sandbox = SandboxManager(
        policy=SandboxPolicy(
            timeout_ms=30_000, collect_runtime_trace=True,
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
        base = self._work_root or Path("artifacts") / "independent_verify"
        tag = hashlib.sha256(
            f"{task_id}|{vulnerability_id}|{uuid.uuid4().hex}".encode()
        ).hexdigest()[:12]
        return base / f"verify-{tag}"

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
    ) -> Evidence:
        """Bind a completed replay log to its task, candidate and fresh run."""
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
                "independent_run_id": run_id,
                "discovery_run_id": discovery_run_id,
                "build_variant": build_variant,
                "artifact_sha256": sha256_hex_prefix(path),
                "executed": outcome.executed,
                "timed_out": outcome.timed_out,
                "return_code": outcome.return_code,
                "provenance": {
                    "engine": "independent_replay",
                    "independence_group": f"independent_replay:{run_id}",
                    "run_id": run_id,
                },
            },
            reliability=0.9,
            created_by="independent_replay",
        )

    # -- pipeline ----------------------------------------------------------
    async def verify(
        self, candidate: VulnerabilityCandidate, context: VerificationContext
    ) -> VerificationResult:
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

        # W6 / M3+M10: harness-validity entry gate.  Reuse the W1 harness
        # validity evidence (HarnessValidity) rather than re-judging the
        # sanitizer text.  A harness that violates object preconditions, never
        # routes input to a public entry, or crashed on the bootstrap seed is a
        # harness defect -- its crash is REJECTED, never confirmed.  When the
        # evidence was not wired into this replay job we stay open (we neither
        # confirm nor dismiss) rather than fabricating a verdict.
        harness_validity = cfg.get("harness_validity")
        target_effectively_tested = cfg.get("target_effectively_tested")
        if isinstance(harness_validity, dict):
            _pre = bool(harness_validity.get("preconditions_ok", True))
            _reached = bool(harness_validity.get("input_reached_entry", True))
            _build = bool(harness_validity.get("build_valid", True))
            _smoke = str(harness_validity.get("smoke", "") or "")
            if (not _pre) or (not _reached) or (not _build) \
                    or _smoke == "harness_crash_on_seed":
                return self._verdict(
                    candidate, context, VulnerabilityStatus.REJECTED,
                    "W6 harness-validity gate: the crash was induced by a "
                    "defective harness (NULL handle / input never reaches a "
                    "public entry / harness build invalid / crash on seed); "
                    "this is NOT a target vulnerability",
                    replay=None,
                    failure_classification="harness_invalid",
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
        input_sha_match = bool(cfg.get("input_sha256")) or None
        source_build_match = bool(cfg.get("vuln_sources_sha256")) or None

        work = self._new_workdir(context.task_id, candidate.vulnerability_id)
        work.mkdir(parents=True, exist_ok=True)
        independent_run_id = work.name

        vuln_log_ev_id = f"verify-{independent_run_id}-vuln-replay-log"
        fixed_log_ev_id = f"verify-{independent_run_id}-fixed-replay-log"

        # 1) Build the vulnerable target.
        vuln_bin = work / "vuln" / "target.exe"
        vres = self._compile(vuln_sources, vuln_bin)
        if not vres.compiled or vuln_bin is None or not vuln_bin.is_file():
            return self._verdict(
                candidate, context, VulnerabilityStatus.UNCERTAIN,
                f"vulnerable build failed in clean run dir: "
                f"{vres.reason} {vres.stderr[:300]}; environment failure, "
                "not a verdict",
                replay=None,
                independent_run_id=independent_run_id,
            )

        # 2) Second execution with the SAME input.
        vrun = self._run(vuln_bin, input_path, work / "vuln")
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
        )]
        if not vrun.executed or vrun.timed_out:
            return self._verdict(
                candidate, context, VulnerabilityStatus.UNCERTAIN,
                f"second execution environment failure "
                f"(executed={vrun.executed}, timed_out={vrun.timed_out}); "
                "not a verdict",
                replay=None,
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
        fixed_terminal_state: str | None = None
        fix_notes: list[str] = []
        if fixed_compared:
            fixed_bin = work / "fixed" / "target.exe"
            fres = self._compile(fixed_sources, fixed_bin)
            if not fres.compiled or not fixed_bin.is_file():
                fixed_terminal_state = TERMINAL_ENV_FAILURE
                fixed_timed_out = False
                fix_confirmed = False
                fix_notes.append(
                    f"fixed build failed ({fres.reason}); fix NOT confirmed"
                )
            else:
                fixed_build_hash = _sha256_16(fixed_bin)
                frun = self._run(fixed_bin, input_path, work / "fixed")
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
                    # sufficient.  When legal regression inputs are supplied we
                    # re-run them on the fixed build: a genuine fix still parses
                    # legal input; a pseudo-fix (harness return / reject-all /
                    # entry bail) does NOT.  Without legal inputs we cannot
                    # rule out a pseudo-fix, so the fix stays unvalidated.
                    legal_inputs = self._paths(cfg.get("legal_inputs"))
                    legal_runs = []
                    if legal_inputs:
                        for li_idx, li in enumerate(legal_inputs):
                            if not li.is_file():
                                continue
                            # R3 / P0-D: each legal sample gets its OWN work
                            # dir so its log never overwrites the PoV replay.log.
                            legal_work = work / "fixed" / "legal" / f"sample-{li_idx}"
                            legal_work.mkdir(parents=True, exist_ok=True)
                            lr = self._run(fixed_bin, li, legal_work)
                            legal_runs.append({
                                "return_code": lr.return_code,
                                "stdout": lr.stdout or "",
                                "stderr": lr.stderr or "",
                            })
                    # R3 / P0-D: hand the fixed source text to the pseudo-fix
                    # scanner so a direct early-return patch is detected even
                    # when legal runs happen to exit cleanly.
                    fixed_source_text = "\n".join(
                        p.read_text(encoding="utf-8", errors="replace")
                        for p in fixed_sources if p.is_file()
                    ) or None
                    if legal_runs:
                        legitimacy = evaluate_fix_legitimacy(
                            pov_fixed_return_code=frun.return_code,
                            pov_fixed_terminal=fixed_terminal_state,
                            legal_runs=legal_runs,
                            fixed_source_text=fixed_source_text,
                        )
                        w6_review["fix_legitimacy"] = {
                            "kind": legitimacy.kind,
                            "genuine": legitimacy.genuine,
                            "reasons": list(legitimacy.reasons),
                            "legal_inputs_checked": True,
                        }
                        if legitimacy.fix_validated:
                            fix_confirmed = True
                            fix_notes.append(
                                "fixed build completed normally (rc=0) on the "
                                "same input and legal regression inputs still parse"
                            )
                        else:
                            fix_confirmed = False
                            fix_notes.append(
                                "fixed build exited normally on the PoV but is "
                                f"NOT a genuine fix ({legitimacy.kind}): "
                                + "; ".join(legitimacy.reasons)
                            )
                    else:
                        # R3 / P0-D: NO legal regression samples were supplied.
                        # "fixed exits normally on the PoV" only proves the same
                        # input no longer crashes; it does NOT prove the patch
                        # preserved normal functionality (a direct early return or
                        # a reject-all guard exits 0 on the PoV too).  We MUST NOT
                        # fabricate genuine=True / fix_confirmed=True here -- the
                        # four-tuple keeps "normal functionality maintained" as
                        # unknown and the verdict stays UNCERTAIN (故障重现、修复
                        # 未验证) until a real legal regression run is supplied.
                        fix_confirmed = None
                        w6_review.setdefault("fix_legitimacy", {})
                        w6_review["fix_legitimacy"] = {
                            "kind": "genuine_not_assumed_legal_regression_missing",
                            "genuine": False,
                            "reasons": [
                                "fixed build normal on the PoV, but NO legal "
                                "regression sample was supplied; a direct return "
                                "or reject-all pseudo-fix cannot be ruled out, so "
                                "the fix is NOT credited as genuine"
                            ],
                            "legal_inputs_checked": False,
                        }
                        fix_notes.append(
                            "fixed build exited normally (rc=0) on the same "
                            "input, but no legal regression evidence was provided; "
                            "normal functionality UNVERIFIED, fix not credited"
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
        if recorded_input_sha:
            on_disk = sha256_hex_prefix(input_path)
            if on_disk != str(recorded_input_sha):
                return (
                    "input_identity_mismatch",
                    "input_tampered: recorded sha256 != on-disk sha256 "
                    f"(recorded={recorded_input_sha}, on_disk={on_disk}); "
                    "the independent replay refuses to rebuild against a "
                    "swapped input",
                )

        recorded_src = cfg.get("vuln_sources_sha256")
        if isinstance(recorded_src, dict) and recorded_src:
            for src in vuln_sources:
                recorded = recorded_src.get(str(src))
                if not recorded:
                    continue
                on_disk = sha256_hex_prefix(src)
                if on_disk != str(recorded):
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
