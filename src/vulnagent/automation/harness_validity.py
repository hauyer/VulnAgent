"""W1: harness validity gates -- static, build-log and smoke classification.

The discovery side used to accept a harness that merely *compiled*. Compilable
but illegal harnesses then crashed on the first seed, and the crash was
recorded as a target vulnerability candidate:

* ``(js_State *)0`` handed to ``js_newevalerror`` (mujs v6) -- NULL handle to
  an internal API requiring ``js_newstate`` first;
* ``onig_match(0, data, ...)`` (oniguruma) -- NULL regex handle;
* duktape harness casting the fuzz scratch to ``duk_hthread *`` and calling
  internal allocators with it;
* libdeflate v3: every real target call commented out, the harness only copies
  bytes and runs 230M empty iterations.

This module is the deterministic, I/O-free gate layer that sits between the
build/episodes and candidate creation. It classifies the four W1 dimensions
separately (build validity / API preconditions / input acceptance / runtime
fault) and attributes a crash either to a real target fault or to a harness
defect -- so a harness-induced SEGV stops at ``harness_invalid`` and is never
promoted to a CANDIDATE by the discovery side. Confirmation authority stays
with VerificationAgent.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field

from vulnagent.verification import crash_signature

logger = logging.getLogger(__name__)

__all__ = [
    "HarnessValidity",
    "SMOKE_OK",
    "SMOKE_CRASH_ON_SEED",
    "SMOKE_UNKNOWN",
    "static_harness_validity",
    "blocking_harness_diagnostics",
    "classify_smoke",
    "attribute_crash",
]

#: Smoke outcomes.
SMOKE_OK = "smoke_ok"
SMOKE_CRASH_ON_SEED = "harness_crash_on_seed"
SMOKE_UNKNOWN = "smoke_unknown"

#: A handle-typed first argument cast from integer 0 -- the signature of a
#: harness that calls an object API with an uninitialized handle. The old
#: template path emitted exactly ``OnigRegex *x = (OnigRegex *)0;`` for
#: out-parameters.
_NULL_HANDLE_RE = re.compile(
    r"\(\s*(js_State|duk_context|duk_hthread|duk_heaphdr|duk_hstring|duk_tval|"
    r"duk_activation|duk_catcher|OnigRegex|OnigRegion)\s*\*?\s*\)\s*0"
)

#: Clang diagnostic kinds that are BLOCKING when emitted against the harness
#: file itself. Third-party (target) warnings stay non-blocking: the gate must
#: not nuke a build because the target code warns, but it must reject a harness
#: that links by accident through wrong-pointer casts.
BLOCKING_DIAGNOSTICS = (
    "incompatible-pointer-types",
    "incompatible pointer type",
    "implicit-function-declaration",
    "implicit declaration of function",
    "pointer/integer type mismatch",
    "passing argument",
)

#: Clang diagnostic location line: ``path:line:col: warning|error: text``.
_DIAG_LINE_RE = re.compile(r"^(\S+):(\d+):(\d+):\s*(warning|error):\s*(.*)$", re.M)

#: A libFuzzer seed that crashed after executing only a handful of units is
#: harness-broken (it died on the bootstrap seed itself), not a target bug.
_SMOKE_UNITS_LIMIT = 3


@dataclass(frozen=True, slots=True)
class HarnessValidity:
    """The four W1 validity dimensions plus attribution.

    ``build_valid``: the harness built and the gate-stamped log.
    ``preconditions_ok``: no NULL-handle casts into object APIs; an official
        lifecycle was applied (when a profile exists for the family).
    ``input_reached_entry``: the fuzz bytes (directly or via a memcpy buffer)
        reach a function ingest discovered -- an empty harness fails this.
    ``lifecycle_profile``: which mined lifecycle was applied, "" otherwise.
    ``reasons``: machine-readable findings, kept on the stage record.
    """

    build_valid: bool
    preconditions_ok: bool
    input_reached_entry: bool
    lifecycle_profile: str = ""
    reasons: tuple[str, ...] = field(default_factory=tuple)

    @property
    def harness_invalid(self) -> bool:
        """The harness itself is defective: it cannot create a valid target
        state. A crash recorded under this condition is NEVER a target finding."""
        return not self.preconditions_ok or not self.input_reached_entry


#: Type words dropped while extracting the parameter names of the
#: LLVMFuzzerTestOneInput signature.
_FUZZ_PARAM_TYPE_WORDS = frozenset({
    "const", "restrict", "volatile", "static", "extern", "unsigned",
    "signed", "void", "char", "short", "int", "long", "float", "double",
    "size_t", "ssize_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "int8_t", "int16_t", "int32_t", "int64_t",
})


def _fuzz_param_names(text: str) -> set[str]:
    """Names declared for the LLVMFuzzerTestOneInput arguments. Models rename
    them freely (``d``/``s``, ``buf``/``len``); the data-flow check follows
    whatever the harness actually used."""
    m = re.search(r"LLVMFuzzerTestOneInput\s*\(([^()]*)\)", text)
    if not m:
        return set()
    names: set[str] = set()
    for decl in m.group(1).split(","):
        toks = re.findall(r"[A-Za-z_]\w*", decl)
        for tok in reversed(toks):
            if tok not in _FUZZ_PARAM_TYPE_WORDS:
                names.add(tok)
                break
    return names


def _split_top_level_args(argstr: str) -> list[str]:
    """Split a call's argument list on depth-0 commas, honoring nested parens:
    ``(buf, (const char *)data, size)`` -> ``["buf", "(const char *)data", "size"]``."""
    parts: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in argstr:
        if ch in "([":
            depth += 1
            cur.append(ch)
        elif ch in ")]":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def _memcpy_buffers_from_input(text: str, fuzz_params: set[str]) -> set[str]:
    """Buffer names that receive the fuzz input through a copy hop:
    ``memcpy(scratch, data, n);`` / ``memmove`` / ``strncpy(buf, data, len)``
    -> ``{scratch, buf}``. Lifecycle harnesses NUL-terminate the bytes into a
    bounded buffer (js_dostring needs that), so the data-flow check must
    follow the hop rather than demanding the raw ``data`` symbol."""
    buffers: set[str] = set()
    for m in re.finditer(r"\b(?:mem(?:cpy|move)|strncpy)\s*\((.*?)\)\s*;", text, flags=re.S):
        args = _split_top_level_args(m.group(1))
        if len(args) < 2:
            continue
        dst = args[0].strip()
        dm = re.match(r"[A-Za-z_]\w*", dst)
        if not dm:
            continue
        src_arg = args[1]
        # The source may carry a C-style cast: ``strncpy(buf, (const char *)data, n)``.
        # Match any fuzz parameter (or previously derived buffer) as an identifier
        # anywhere inside the source argument instead of demanding a bare symbol.
        feeds = [p for p in fuzz_params
                 if re.search(rf"\b{re.escape(p)}\b", src_arg)]
        feeds += [b for b in buffers if re.search(rf"\b{re.escape(b)}\b", src_arg)]
        if feeds:
            buffers.add(dm.group(0))
    return buffers


def _input_reaches_known_entry(
    text: str,
    known_entries: frozenset[str],
    non_void_entries: frozenset[str] = frozenset(),
) -> bool:
    """True when a call to an ingested entry actually CONSUMES the fuzz input --
    either the raw ``data``/``size`` args, or a buffer copied/NUL-terminated
    from ``data``.

    Data-flow, not naming: the entry may be named eval/compile/match/search
    (JS/regex engines) just as well as *parse*. When ``non_void_entries`` is
    given (the ingested entries whose return type is not void), only calls to
    those count -- a teardown call such as ``js_freestate(J)`` never touches
    the input and must not satisfy the gate by itself.
    """
    if not known_entries:
        return False
    stripped = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    stripped = re.sub(r"//[^\n]*", " ", stripped)
    fuzz_params = _fuzz_param_names(stripped) or {"data", "size"}
    buffers = _memcpy_buffers_from_input(stripped, fuzz_params)
    callable_entries = non_void_entries & known_entries if non_void_entries else known_entries
    if not callable_entries:
        return False
    alt = "|".join(sorted(re.escape(n) for n in callable_entries))
    for m in re.finditer(rf"\b(?:{alt})\s*\(", stripped):
        depth = 1
        i = m.end()
        while i < len(stripped) and depth > 0:
            if stripped[i] == "(":
                depth += 1
            elif stripped[i] == ")":
                depth -= 1
            i += 1
        args = stripped[m.end(): i - 1]
        for p in fuzz_params:
            if re.search(rf"\b{re.escape(p)}\b", args):
                return True
        for buf in buffers:
            if re.search(rf"\b{re.escape(buf)}\b", args):
                return True
    return False


def static_harness_validity(
    harness_c: str,
    *,
    known_entries: frozenset[str],
    lifecycle_profile: str = "",
    build_valid: bool = True,
    non_void_entries: frozenset[str] = frozenset(),
) -> HarnessValidity:
    """Static pre-flight check: parameter types / object lifecycle / input
    actually arriving at a public entry (the fuzzing pre-static-3-check from
    the W1 research notes). Runs before any docker build."""
    reasons: list[str] = []

    if "LLVMFuzzerTestOneInput" not in harness_c:
        reasons.append("missing_llvmfuzzer_entry")
        preconditions_ok = False
    else:
        null_handles = _NULL_HANDLE_RE.findall(harness_c)
        if null_handles:
            preconditions_ok = False
            reasons.append(f"null_handle_to_object_api:{','.join(sorted(set(null_handles)))}")
        else:
            preconditions_ok = True

    input_reached = _input_reaches_known_entry(
        harness_c, known_entries, non_void_entries=non_void_entries,
    )
    if not input_reached:
        reasons.append("input_never_reaches_public_entry")

    if lifecycle_profile:
        reasons.append(f"lifecycle_applied:{lifecycle_profile}")

    return HarnessValidity(
        build_valid=build_valid,
        preconditions_ok=preconditions_ok,
        input_reached_entry=input_reached,
        lifecycle_profile=lifecycle_profile,
        reasons=tuple(reasons),
    )


def blocking_harness_diagnostics(build_log: str, harness_filename: str) -> list[str]:
    """Return blocking compiler diagnostics emitted against the HARNESS file.

    Only diagnostics whose location basename is the harness file itself AND
    whose kind is in :data:`BLOCKING_DIAGNOSTICS` count. Warnings emitted
    inside the target's own translation units are deliberately ignored: a
    target warning must never block the build, but a harness that compiles
    through an incompatible-pointer cast is defective.
    """
    from pathlib import Path as _P
    bad: list[str] = []
    for m in _DIAG_LINE_RE.finditer(build_log or ""):
        location = m.group(1)
        if not location or _P(location).name != harness_filename:
            continue
        message = m.group(5)  # "warning|error:" itself is never the blocking phrase
        if any(d in message for d in BLOCKING_DIAGNOSTICS):
            bad.append(f"{location}:{m.group(2)}:{m.group(3)}: {message.strip()}")
    return bad


def classify_smoke(
    smoke_log: str,
    *,
    executed_units: int | None = None,
    exit_code: int | None = None,
) -> str:
    """Classify the post-build smoke run (built binary on the bootstrap seed).

    Semantics:

    * an ASan HARD fault in the smoke log -> the harness died on the very first
      benign seed (NULL-handle deref etc.): ``harness_crash_on_seed``;
    * a UBSan-only report -> with the pipeline's ``halt_on_error=0`` the run
      COMPLETES and the input was really executed. That is target UB on benign
      input, not a harness lifecycle defect: ``smoke_ok`` when the input ran;
    * no sanitizer fault and the input ran -> ``smoke_ok`` (a benign input
      really entered the public functionality, not just ``main`` returning 0);
    * anything unmeasurable -> ``smoke_unknown`` (never fabricated as ok).
    """
    if not smoke_log and exit_code is None:
        return SMOKE_UNKNOWN
    fault = crash_signature.detect_sanitizer_fault(smoke_log or "")
    if fault == crash_signature.SANITIZER_ASAN:
        # ASan aborts the process: the harness could not survive a benign seed.
        return SMOKE_CRASH_ON_SEED
    if fault == crash_signature.SANITIZER_UBSAN:
        # UBSan (halt_on_error=0) prints but does not abort: the seed ran.
        return SMOKE_OK if (executed_units or 0) >= 1 else SMOKE_UNKNOWN
    return SMOKE_OK if (executed_units or 0) >= 1 else SMOKE_UNKNOWN


def attribute_crash(
    *,
    crash_log: str,
    validity: HarnessValidity,
    smoke: str,
) -> str:
    """Attribute one discovery crash to a side.

    Returns one of:

    * ``"harness_invalid"`` -- the static check already proved the harness uses
      uninitialized handles, or the smoke died on the bootstrap seed. The crash
      is a harness defect: discovery records it but MUST NOT create a target
      candidate.
    * ``"precondition_unknown"`` -- the harness calls an internal object API
      whose precondition we cannot prove; the crash cannot be trusted as a
      target fault and cannot be dismissed either.
    * ``"target_fault"`` -- the harness is valid (lifecycle applied or no
      precondition defect detected) and the crash comes from the target run.
      This still only yields a CANDIDATE; VerificationAgent owns confirmation.
    """
    if not validity.preconditions_ok:
        return "harness_invalid"
    if smoke == SMOKE_CRASH_ON_SEED:
        # R3 / P0-C: the harness itself is well-formed (preconditions_ok -- it
        # correctly obtained handles and reached a public entry) but the
        # benign seed still crashed.  On a legal public API this can be a REAL
        # target fault on normal input, not a harness lifecycle defect.  Do NOT
        # drop the crash as harness_invalid; keep it as a pending candidate for
        # independent review.  Only a provably ill-formed harness (preconditions
        # not ok) is dismissed above.
        return "precondition_unknown"
    if crash_signature.detect_sanitizer_fault(crash_log) is not None:
        return "target_fault"
    return "precondition_unknown"
