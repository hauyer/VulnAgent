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
    VerificationContext,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.sandbox import SandboxManager, SandboxPolicy, compile_fuzz_target
from vulnagent.sandbox.compiler import CompileResult
from vulnagent.verification.replay_job import sha256_hex_prefix
from vulnagent.verification.verification_record import (
    VERDICT_ROOT_CAUSE_UNCONFIRMED,
    VERDICT_NOT_REPRODUCED,
    VERDICT_REPRODUCED_AND_FIXED,
    VERDICT_FAULT_REPRODUCED_FIX_UNVALIDATED,
    VerificationRecord,
)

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

#: Buffer-overflow family: signatures in this family are consistent with any
#: candidate CWE in the same family (119/120/121/122/123/125/126/787/788).
_BUFFER_FAMILY = {
    "CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-123",
    "CWE-124", "CWE-125", "CWE-126", "CWE-787", "CWE-788",
}

_DEFAULT_FLAGS = ("-fsanitize=fuzzer,address", "-O0")


def detect_signature(stderr: str) -> tuple[str, str] | None:
    """Return ``(signature, cwe)`` of the first known sanitizer signature
    found in stderr, or None."""
    low = stderr.lower()
    for signature, cwe in SIGNATURE_TO_CWE.items():
        if signature.lower() in low:
            return signature, cwe
    return None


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


def _root_cause_exact_match(
    sig_cwe,
    candidate_cwe,
    expected_access=None,
    observed_access=None,
    expected_function=None,
    observed_function=None,
):
    if sig_cwe is None or not candidate_cwe:
        return False
    if sig_cwe != candidate_cwe:
        return False
    if expected_access and observed_access:
        if expected_access.lower() != observed_access.lower():
            return False
    if expected_function and observed_function:
        if expected_function.split()[-1] != observed_function.split()[-1]:
            return False
    return True


def parse_top_frame(stderr):
    """Return (function, file, line) of the #0 ASAN stack frame."""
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
        f = None
        lineno = None
        if "[" in rest and "]" in rest:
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

        # Section 4-A: fail-closed identity binding BEFORE any rebuild.  The
        # independent re-run must use the EXACT input bytes and vulnerable
        # sources recorded at discovery time -- a swapped input or a drifted
        # source tree makes the replay meaningless, so we refuse rather than
        # rebuild against the wrong artifacts.
        identity_error = self._check_identity_binding(cfg, input_path, vuln_sources)
        if identity_error is not None:
            failure_classification, reason = identity_error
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
        if not vrun.executed or vrun.timed_out:
            return self._verdict(
                candidate, context, VulnerabilityStatus.UNCERTAIN,
                f"second execution environment failure "
                f"(executed={vrun.executed}, timed_out={vrun.timed_out}); "
                "not a verdict",
                replay=None,
                independent_run_id=independent_run_id,
            )

        signature = detect_signature(vrun.stderr)
        replayed = vrun.return_code != 0 and signature is not None
        if not replayed:
            rec = VerificationRecord(
                candidate_id=candidate.vulnerability_id,
                discovery_run_id=str(cfg.get("discovery_run_id") or ""),
                verification_run_id=independent_run_id,
                fault_reproduced=False,
                root_cause_supported=None,
                fix_validated=None,
                course_judge_status=None,
                input_sha256_match=input_sha_match,
                source_build_match=source_build_match,
                verification_evidence_ids=[vuln_log_ev_id],
                notes=f"crash NOT reproduced (rc={vrun.return_code}, "
                      f"signature={signature}); output: {output_file}",
            )
            return self._verdict(
                candidate, context, VulnerabilityStatus.REJECTED,
                rec.notes, replay=None,
                independent_run_id=independent_run_id,
                record=rec,
            )

        # 3) Root-cause cross-check: EXACT CWE match (not same family).
        sig_cwe = signature[1] if signature else None
        observed_fn, observed_file, observed_line = parse_top_frame(vrun.stderr)
        observed_access = parse_access_class(vrun.stderr)
        expected_location = str(cfg.get("expected_location") or "")
        expected_access = cfg.get("expected_access")
        expected_fn = None
        if expected_location:
            # Accept "file:line:function", "file:line", or bare "function".
            parts = expected_location.split(":")
            if len(parts) >= 3:
                expected_fn = parts[-1] or None
            elif len(parts) == 1:
                expected_fn = parts[0] or None
        root_ok = _root_cause_exact_match(
            sig_cwe, candidate.cwe_id,
            expected_access=expected_access,
            observed_access=observed_access,
            expected_function=expected_fn,
            observed_function=observed_fn,
        )
        if not root_ok:
            rec = VerificationRecord(
                candidate_id=candidate.vulnerability_id,
                discovery_run_id=str(cfg.get("discovery_run_id") or ""),
                verification_run_id=independent_run_id,
                fault_reproduced=True,
                root_cause_supported=False,
                fix_validated=None,
                course_judge_status=None,
                input_sha256_match=input_sha_match,
                source_build_match=source_build_match,
                verification_evidence_ids=[vuln_log_ev_id],
                notes=(
                    f"observed signature {signature[0]} ({sig_cwe}) does NOT "
                    f"exactly match candidate CWE {candidate.cwe_id} "
                    f"(observed_access={observed_access}, "
                    f"observed_function={observed_fn}); "
                    f"same CWE family is not enough under section 4-D"
                ),
            )
            return self._verdict(
                candidate, context, VulnerabilityStatus.REJECTED,
                rec.notes, replay=None,
                independent_run_id=independent_run_id,
                record=rec,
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
                    fix_confirmed = True
                    fix_notes.append(
                        "fixed build completed normally (rc=0) on the same input"
                    )
                else:
                    # ASSERT / UNKNOWN / LOAD_ERROR: nonzero exit, no
                    # recognized fault signature -> NOT a successful fix.
                    fix_confirmed = None
                    fix_notes.append(
                        f"fixed build ended in {fixed_terminal_state} "
                        f"(rc={frun.return_code}, no recognized fault "
                        "signature); fix NOT confirmed -- needs_review"
                    )

        verification_evidence_ids = [vuln_log_ev_id]
        if fixed_compared:
            verification_evidence_ids.append(fixed_log_ev_id)
        replay = ReplayComparison(
            second_execution=True,
            replayed_crash=True,
            signature=signature[0] if signature else None,
            signature_cwe=sig_cwe,
            root_cause_matches=True,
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
        )
        if fix_confirmed is True:
            tail = "fixed build confirmed on the same input."
            fix_validated = True
        elif fixed_compared:
            tail = "fixed build NOT confirmed on the same input."
            fix_validated = False
        else:
            tail = "no fixed comparison was configured; fix NOT validated."
            fix_validated = False
        record = VerificationRecord(
            candidate_id=candidate.vulnerability_id,
            discovery_run_id=str(cfg.get("discovery_run_id") or ""),
            verification_run_id=independent_run_id,
            fault_reproduced=True,
            root_cause_supported=True,
            fix_validated=fix_validated,
            course_judge_status=None,
            input_sha256_match=input_sha_match,
            source_build_match=source_build_match,
            verification_evidence_ids=verification_evidence_ids,
            notes="; ".join(fix_notes) if fix_notes else tail,
        )
        if record.verdict_label() == VERDICT_REPRODUCED_AND_FIXED:
            status = VulnerabilityStatus.CONFIRMED
        else:
            status = VulnerabilityStatus.UNCERTAIN
        rationale = (
            f"Independent second execution reproduced {signature[0]} "
            f"(root cause exact-matches {candidate.cwe_id}, "
            f"access={observed_access}, top_frame={observed_fn}); "
            f"{tail} verdict_label={record.verdict_label()}"
        )
        return self._verdict(
            candidate, context, status,
            rationale, replay=replay,
            independent_run_id=independent_run_id,
            record=record,
        )

    # -- section 4-A identity binding --------------------------------------
    @staticmethod
    def _check_identity_binding(
        cfg: dict,
        input_path: Path,
        vuln_sources: list[Path],
    ) -> tuple[str, str] | None:
        """Fail-closed identity check BEFORE any rebuild.

        Returns ``(failure_classification, rationale)`` when the on-disk input
        or vulnerable source tree no longer matches the identity recorded by
        the discovery-side ReplayJob, else ``None``.  A replay that cannot
        verify WHAT it is about to rebuild must not rebuild at all.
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
    ):
        metadata = {"independent_replay": True}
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
                course_judge_status=None,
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
