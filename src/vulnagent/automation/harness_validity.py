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
    # Stage D: mandatory sourced validity classification.
    "HARNESS_VALID",
    "HARNESS_INVALID",
    "HARNESS_VALIDITY_UNKNOWN",
    "VALIDITY_SOURCES",
    "NormalizedValidity",
    "normalize_harness_validity",
    # Type-origin tri-state (AUD-01).
    "TYPE_ORIGIN_CLEAN",
    "TYPE_ORIGIN_CONFUSED",
    "TYPE_ORIGIN_UNDETERMINED",
]

#: Smoke outcomes.
SMOKE_OK = "smoke_ok"
SMOKE_CRASH_ON_SEED = "harness_crash_on_seed"
SMOKE_UNKNOWN = "smoke_unknown"

# --------------------------------------------------------------------------- #
# Stage D: mandatory, sourced harness-validity classification.
#
# The discovery side hands verification a plain dict (it flows through
# replay_context -> JSON), so the classification lives here as a normalizer:
#
#   * ``valid``   -- the harness builds, satisfies object preconditions, routes
#                    input to a public entry, AND a benign seed survived.
#   * ``invalid`` -- PROVEN harness misuse (NULL handle into an object API,
#                    input never reaching a public entry, harness build invalid).
#                    Its crash is rejected as a target candidate; the target's
#                    own clues are preserved in metadata but the target itself is
#                    never declared bug-free.
#   * ``unknown`` -- anything else, INCLUDING a well-formed harness that crashed
#                    on the bootstrap seed (which may be a real target fault on
#                    benign input) and any incomplete/legacy evidence.  Missing
#                    fields must NOT be defaulted to valid: unknown can never be
#                    promoted to CONFIRMED.
#
# Backward compatibility: old dicts produced before this stage keep all their
# keys; the normalizer derives the classification from them without crashing.
# --------------------------------------------------------------------------- #
HARNESS_VALID = "valid"
HARNESS_INVALID = "invalid"
HARNESS_VALIDITY_UNKNOWN = "unknown"

#: Type-origin tri-state. ``confused`` is PROVEN misuse (fuzz bytes treated as
#: a non-byte container object); ``undetermined`` means a suspicious cast whose
#: source cannot be resolved (e.g. an opaque constructor call), so it must
#: neither reject the crash nor be counted as legal.
TYPE_ORIGIN_CLEAN = "clean"
TYPE_ORIGIN_CONFUSED = "confused"
TYPE_ORIGIN_UNDETERMINED = "undetermined"

#: Which evidence produced the classification.
VALIDITY_SOURCES = frozenset({
    "smoke", "static_gate", "bootstrap_seed", "runtime", "unknown",
})


@dataclass(frozen=True, slots=True)
class NormalizedValidity:
    """Mandatory sourced validity read by the independent verifier."""

    state: str  # HARNESS_VALID / HARNESS_INVALID / HARNESS_VALIDITY_UNKNOWN
    source: str  # one of VALIDITY_SOURCES
    reasons: tuple[str, ...] = ()

    def to_metadata(self) -> dict:
        return {
            "state": self.state,
            "source": self.source,
            "reasons": list(self.reasons),
        }


def normalize_harness_validity(raw) -> "NormalizedValidity | None":
    """Normalize a discovery-side harness-validity dict (or legacy record).

    Returns ``None`` when no evidence was wired at all (the caller decides the
    legacy fall-through), otherwise a :class:`NormalizedValidity`.  Missing or
    ambiguous fields ALWAYS derive to ``unknown`` -- never to ``valid``.
    """
    if not isinstance(raw, dict):
        return None

    # Explicit stage-D field wins when present.
    explicit = str(raw.get("validity") or "").strip().lower()
    if explicit in (HARNESS_VALID, HARNESS_INVALID, HARNESS_VALIDITY_UNKNOWN):
        source = str(raw.get("validity_source") or "unknown").strip().lower()
        if source not in VALIDITY_SOURCES:
            source = "unknown"
        return NormalizedValidity(
            explicit, source, tuple(str(r) for r in (raw.get("reasons") or ())))

    # Type-origin (AUD-01) is produced by the static gate before the legacy
    # boolean dimensions: a proven type confusion is INVALID, while an
    # unresolved one stays UNKNOWN (it must never promote to VALID).
    type_origin = str(raw.get("type_origin") or "").strip().lower()
    raw_reasons = tuple(str(r) for r in (raw.get("reasons") or ()))
    if type_origin == TYPE_ORIGIN_CONFUSED:
        return NormalizedValidity(
            HARNESS_INVALID, "static_gate",
            raw_reasons or ("type_confusion",),
        )
    if type_origin == TYPE_ORIGIN_UNDETERMINED:
        return NormalizedValidity(
            HARNESS_VALIDITY_UNKNOWN, "static_gate",
            raw_reasons or ("type_origin_undetermined",),
        )

    # Legacy boolean dimensions.  Key presence matters: an absent key is NOT
    # evidence of validity.
    pre = raw.get("preconditions_ok")
    reached = raw.get("input_reached_entry")
    build = raw.get("build_valid")
    smoke = str(raw.get("smoke") or "")

    if pre is False or reached is False or build is False:
        why: list[str] = []
        if pre is False:
            why.append("harness_violates_object_preconditions")
        if reached is False:
            why.append("input_never_reaches_public_entry")
        if build is False:
            why.append("harness_build_invalid")
        return NormalizedValidity(HARNESS_INVALID, "static_gate", tuple(why))

    if smoke == SMOKE_CRASH_ON_SEED:
        # The harness is structurally well-formed (it obtained handles and
        # reached a public entry) yet died on the benign bootstrap seed.  Per
        # :func:`attribute_crash` that is NOT proven harness misuse -- it may
        # be a real target fault on normal input.  It stays unknown: the
        # independent verifier neither confirms nor dismisses it.
        return NormalizedValidity(
            HARNESS_VALIDITY_UNKNOWN, "bootstrap_seed",
            ("harness_crashed_on_bootstrap_seed",),
        )

    if (pre is True and reached is True and build is True
            and smoke == SMOKE_OK):
        return NormalizedValidity(HARNESS_VALID, "smoke", ())

    return NormalizedValidity(
        HARNESS_VALIDITY_UNKNOWN, "unknown",
        ("incomplete harness-validity evidence",),
    )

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
    ``type_origin``: AUD-01 tri-state on whether fuzz bytes are treated as a
        non-byte container object (clean / confused / undetermined).
    ``reasons``: machine-readable findings, kept on the stage record.
    """

    build_valid: bool
    preconditions_ok: bool
    input_reached_entry: bool
    lifecycle_profile: str = ""
    type_origin: str = TYPE_ORIGIN_CLEAN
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


def _strip_comments(text: str) -> str:
    """Remove C/C++ comments so a commented-out cast is never inspected."""
    stripped = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", stripped)


#: Qualifiers dropped when reducing a cast/parameter type to its base name.
_TYPE_QUALIFIERS = frozenset({
    "const", "volatile", "restrict", "static", "extern", "register",
    "struct", "union", "enum", "signed", "unsigned", "_Atomic",
})

#: Base type names that denote raw bytes.
_BYTE_BASE_TYPES = frozenset({"void", "char", "uint8_t", "int8_t", "u8", "s8", "byte"})

#: A byte-container type name may be spelled with these fragments
#: (``xmlChar``/``UChar``/``byte_t``) and still mean "raw bytes".
_BYTE_CONTAINER_MARKERS = ("char", "byte", "octet")

#: A parenthesised pointer-cast type, e.g. ``(SomeInternal *)``.
_CAST_TYPE_RE = re.compile(
    r"(?:(?:const|volatile|restrict)\s+)*(?:struct\s+|union\s+|enum\s+)?"
    r"[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*\s*\*+\s*"
)

_CAST_VALUE_RE = re.compile(
    r"\(\s*(?:(?:const|volatile|restrict)\s+)*(?:struct\s+|union\s+|enum\s+)?"
    r"[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*\s*\*+\s*\)"
)

#: ``p = data;`` / ``p = (char *)data + n;`` -- a one-hop byte alias.
_ALIAS_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*(?:\(\s*[A-Za-z_][\w\s*]*\s*\)\s*)?"
    r"(?:&\s*)?([A-Za-z_]\w*)"
)

_ALIAS_RESERVED = frozenset({"return", "if", "while", "for", "switch", "sizeof"})


def _type_tokens(type_text: str) -> list[str]:
    return [
        token for token in re.findall(r"[A-Za-z_]\w*", type_text)
        if token not in _TYPE_QUALIFIERS
    ]


def _type_is_byte_container(type_text: str) -> bool:
    """True when the type denotes raw bytes rather than a target object.

    Byte containers are ``void``/``char``/``uint8_t``/``int8_t`` and typedefs
    whose name says bytes (``xmlChar``/``byte_t``). Unknown/structured types
    are NOT byte containers: treating fuzz bytes as one is type confusion.
    """
    tokens = _type_tokens(type_text)
    if not tokens:
        return True
    # Parameter text carries the declarator name (``const uint8_t *data``), so
    # match per token instead of on the joined string.
    lowered = [token.lower() for token in tokens]
    if any(token in _BYTE_BASE_TYPES for token in lowered):
        return True
    return any(marker in token for token in lowered for marker in _BYTE_CONTAINER_MARKERS)


def _type_label(type_text: str) -> str:
    tokens = _type_tokens(type_text)
    return tokens[0] if tokens else type_text.strip()


def _is_nonbyte_pointer(type_text: str) -> bool:
    return "*" in type_text and not _type_is_byte_container(type_text)


def _fuzz_byte_params(text: str) -> set[str]:
    """Fuzz parameters that carry bytes (pointer or byte-typed), excluding the
    scalar size/count parameter. Used so a scalar alias is never mistaken for a
    byte buffer when following assignments."""
    m = re.search(r"LLVMFuzzerTestOneInput\s*\(([^()]*)\)", text)
    if not m:
        return set()
    names: set[str] = set()
    for decl in m.group(1).split(","):
        tokens = re.findall(r"[A-Za-z_]\w*", decl)
        name = ""
        for token in reversed(tokens):
            if token not in _FUZZ_PARAM_TYPE_WORDS:
                name = token
                break
        if not name:
            continue
        if "*" in decl or _type_is_byte_container(decl):
            names.add(name)
    return names


def _fuzz_aliases(text: str, sources: set[str]) -> set[str]:
    """Identifiers assigned (directly or through a cast) from a byte source."""
    aliases: set[str] = set()
    changed = True
    while changed:
        changed = False
        for m in _ALIAS_ASSIGN_RE.finditer(text):
            lhs, rhs = m.group(1), m.group(2)
            if lhs in sources or lhs in aliases or lhs in _ALIAS_RESERVED:
                continue
            if rhs in sources or rhs in aliases:
                aliases.add(lhs)
                changed = True
    return aliases


def _pointer_casts(text: str):
    """Yield ``(type_text, operand, looks_like_call)`` for every explicit
    pointer cast such as ``(SomeInternal *)data``."""
    i = 0
    length = len(text)
    while i < length:
        if text[i] != "(":
            i += 1
            continue
        depth = 1
        j = i + 1
        while j < length and depth:
            if text[j] == "(":
                depth += 1
            elif text[j] == ")":
                depth -= 1
            j += 1
        if depth:
            return
        inner = text[i + 1: j - 1]
        if "*" not in inner or not _CAST_TYPE_RE.fullmatch(inner):
            # Not a cast type: step INTO the group so a cast nested inside a
            # call argument (``parse((char *)data)``) is still inspected.
            i += 1
            continue
        k = j
        while k < length and text[k].isspace():
            k += 1
        if k < length and text[k] == "&":
            k += 1
            while k < length and text[k].isspace():
                k += 1
        if k < length and text[k] == "(":
            depth = 1
            m = k + 1
            while m < length and depth:
                if text[m] == "(":
                    depth += 1
                elif text[m] == ")":
                    depth -= 1
                m += 1
            operand = text[k + 1: m - 1]
            is_call = False
            end = m
        else:
            m = re.match(r"[A-Za-z_]\w*", text[k:])
            if not m:
                i = j
                continue
            operand = m.group(0)
            end = k + m.end()
            p = end
            while p < length and text[p].isspace():
                p += 1
            is_call = p < length and text[p] == "("
            if is_call:
                # Follow the call's own arguments: ``load_context(data)`` may
                # wrap the fuzz bytes, and the operand must keep that evidence.
                depth = 1
                q = p + 1
                while q < length and depth:
                    if text[q] == "(":
                        depth += 1
                    elif text[q] == ")":
                        depth -= 1
                    q += 1
                operand = text[k: q]
                end = q
        yield inner.strip(), operand, is_call
        i = max(end, j)


def _entry_param_types(signature: str) -> list[str]:
    if "(" not in signature:
        return []
    inner = signature.split("(", 1)[1].rsplit(")", 1)[0]
    return [part.strip() for part in _split_top_level_args(inner) if part.strip()]


def _fuzzer_body(text: str) -> str:
    """Inside ``LLVMFuzzerTestOneInput`` only: an ``extern`` prototype such as
    ``void x_parse(SomeCtx *data);`` must not be mistaken for a call."""
    m = re.search(r"LLVMFuzzerTestOneInput\s*\(", text)
    if not m:
        return text
    brace = text.find("{", m.end())
    return text[brace + 1:] if brace != -1 else text


def _iter_entry_calls(text: str, entries: frozenset[str]):
    """Yield ``(entry_name, raw_argument_list)`` for calls to known entries."""
    if not entries:
        return
    alt = "|".join(sorted(re.escape(name) for name in entries))
    for m in re.finditer(rf"\b({alt})\s*\(", text):
        depth = 1
        i = m.end()
        while i < len(text) and depth:
            if text[i] == "(":
                depth += 1
            elif text[i] == ")":
                depth -= 1
            i += 1
        if depth:
            continue
        yield m.group(1), text[m.end(): i - 1]


def _mentions_source(expression: str, sources: set[str]) -> bool:
    return any(re.search(rf"\b{re.escape(s)}\b", expression) for s in sources)


def _arg_is_opaque_call(argument: str) -> bool:
    """True when the argument is a call (e.g. ``init_context(data)``): its
    return value may be a legitimately constructed object, not the raw bytes."""
    without_casts = _CAST_VALUE_RE.sub(" ", argument)
    return re.search(r"\b[A-Za-z_]\w*\s*\(", without_casts) is not None


def _type_origin_confusions(
    text: str,
    fuzz_sources: set[str],
    known_entries: frozenset[str],
    entry_signatures: dict[str, str],
) -> tuple[str, tuple[str, ...]]:
    """AUD-01: does the harness treat fuzz bytes as a non-byte container?

    Returns ``(state, reasons)`` where state is one of
    :data:`TYPE_ORIGIN_CLEAN` / :data:`TYPE_ORIGIN_CONFUSED` /
    :data:`TYPE_ORIGIN_UNDETERMINED`.

    * an explicit cast of a fuzz-derived expression to a non-byte type is
      PROVEN confusion;
    * a fuzz-derived argument passed to an entry parameter declared as a
      non-byte pointer (the real uavs3d v6 shape) is PROVEN confusion;
    * a non-byte cast of an opaque call result may be a legitimate constructor,
      so it stays UNDETERMINED rather than being rejected outright.
    """
    if not fuzz_sources:
        return TYPE_ORIGIN_CLEAN, ()
    confused: set[str] = set()
    undetermined: set[str] = set()

    for type_text, operand, is_call in _pointer_casts(text):
        if _type_is_byte_container(type_text):
            continue
        if not _mentions_source(operand, fuzz_sources):
            continue
        (undetermined if is_call else confused).add(_type_label(type_text))

    for entry_name, arguments in _iter_entry_calls(_fuzzer_body(text), known_entries):
        signature = entry_signatures.get(entry_name)
        if not signature:
            continue
        parameters = _entry_param_types(signature)
        for index, argument in enumerate(_split_top_level_args(arguments)):
            if index >= len(parameters):
                break
            parameter = parameters[index]
            if not _is_nonbyte_pointer(parameter):
                continue
            if _arg_is_opaque_call(argument):
                continue
            if _mentions_source(argument, fuzz_sources):
                confused.add(_type_label(parameter))

    reasons = tuple(f"type_confusion:{name}" for name in sorted(confused))
    reasons += tuple(
        f"type_origin_undetermined:{name}"
        for name in sorted(undetermined - confused)
    )
    if confused:
        return TYPE_ORIGIN_CONFUSED, reasons
    if undetermined:
        return TYPE_ORIGIN_UNDETERMINED, reasons
    return TYPE_ORIGIN_CLEAN, ()


def static_harness_validity(
    harness_c: str,
    *,
    known_entries: frozenset[str],
    lifecycle_profile: str = "",
    build_valid: bool = True,
    non_void_entries: frozenset[str] = frozenset(),
    entry_signatures: dict[str, str] | None = None,
) -> HarnessValidity:
    """Static pre-flight check: parameter types / object lifecycle / input
    actually arriving at a public entry (the fuzzing pre-static-3-check from
    the W1 research notes). Runs before any docker build."""
    reasons: list[str] = []
    type_origin = TYPE_ORIGIN_CLEAN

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

        # AUD-01: follow the fuzz bytes to their first use and reject a harness
        # that hands them to a non-byte container object. Only the harness text
        # is available here (discovery passes entry names); the entry signatures
        # -- when supplied -- let an uncast call be checked against the declared
        # parameter type (the real uavs3d v6 shape).
        stripped = _strip_comments(harness_c)
        fuzz_params = _fuzz_param_names(stripped) or {"data", "size"}
        byte_params = _fuzz_byte_params(stripped)
        if not byte_params:
            byte_params = fuzz_params - {"size", "len", "length", "n", "s"}
        if not byte_params:
            byte_params = fuzz_params
        derived_buffers = _memcpy_buffers_from_input(stripped, fuzz_params)
        fuzz_sources = byte_params | derived_buffers
        fuzz_sources |= _fuzz_aliases(stripped, fuzz_sources)
        type_origin, type_reasons = _type_origin_confusions(
            stripped, fuzz_sources, known_entries, entry_signatures or {},
        )
        reasons.extend(type_reasons)
        if type_origin == TYPE_ORIGIN_CONFUSED:
            preconditions_ok = False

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
        type_origin=type_origin,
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
    if validity.type_origin == TYPE_ORIGIN_UNDETERMINED:
        # AUD-01: a suspicious non-byte cast whose source could not be resolved
        # is neither proven harness misuse nor a trusted target fault.
        return "precondition_unknown"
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
