"""ClusterFuzz-style normalized crash root-cause signature.

Pure-logic, dependency-free helper that turns a sanitizer crash log (or a raw
stack trace) into a stable *root-cause dedup key*::

    root_cause_key = fault_kind | frame1 ; frame2 ; frame3

Only the top-N *business* (target) frames enter the key; concrete addresses,
module offsets, source line numbers, argument lists, harness glue and system
library frames are stripped or dropped. Two crashes of the same root cause --
different concrete addresses, slightly different line numbers, identical top
business frames -- collapse onto one key; two crashes that land in different
functions do not.

Untrusted stacks (OOM / timeout, or a stack with no business frame at all) fall
back to ``fault_kind | <target>`` so they never masquerade as a target root
cause.

This is an internal utility for the evidence ledger / root-cause bookkeeping.
It never promotes candidates, writes verdict states, or touches the frozen
public contracts.
"""

from __future__ import annotations

import logging
import re

__all__ = [
    "MAX_CRASH_STATE_FRAMES",
    "IGNORED_FUNCTIONS",
    "SYSTEM_LIBRARY_HINTS",
    "normalize_frame",
    "crash_root_cause_key",
]

logger = logging.getLogger(__name__)

#: How many top business frames form the crash state (ClusterFuzz default: 3).
MAX_CRASH_STATE_FRAMES = 3

#: Frames that never count as the crash state: runtime entry points, the
#: fuzzing harness itself and sanitizer glue. Matched exactly against the
#: normalized frame token.
IGNORED_FUNCTIONS = frozenset({
    "abort",
    "exit",
    "_exit",
    "quick_exit",
    "raise",
    "pthread_create",
    "start_thread",
    "__start_thread",
    "__libc_start_main",
    "__libc_start_call_main",
    "__libc_csu_init",
    "main",
    "LLVMFuzzerTestOneInput",
    "LLVMFuzzerInitialize",
    "__asan_memcpy",
    "__asan_memset",
    "__asan_memmove",
    "__sanitizer_cov_trace_pc_guard",
})

#: Substrings identifying symbolized system-library frames.
SYSTEM_LIBRARY_HINTS = (
    "libc.so",
    "libc++.so",
    "libstdc++.so",
    "libpthread.so",
    "libdl.so",
    "librt.so",
    "libm.so",
    "libasan.so",
    "libubsan.so",
    "libtsan.so",
    "libmsan.so",
    "libclang_rt",
)

#: Normalized tokens that carry no usable identity (unsymbolized frames).
_EMPTY_TOKENS = frozenset({"", "??", "?", "<unknown>", "(unknown)", "ADDRESS"})

_THUNK_RE = re.compile(r"^non-virtual\s+thunk\s+to\s*", re.IGNORECASE)
_ANON_NS_RE = re.compile(r"\(anonymous namespace\)::")
_IN_RE = re.compile(r"\bin\s+(\S+)")
_ADDR_RE = re.compile(r"0x[0-9a-fA-F]{4,}")
# Trailing module offsets such as "+0x41b2c0" (possibly repeated).
_OFFSET_TAIL_RE = re.compile(r"(?:\+0x[0-9a-fA-F]+)+\s*$")
# Source line suffix, e.g. "cjson.c:120:3" -> "cjson.c".
_LINE_SUFFIX_RE = re.compile(r":\d+(?::\d+)?\s*$")
# >=4 consecutive digits, but NOT the line number right after a ':'
# (file.cc:1234 keeps its digits; the suffix is stripped separately above).
_NUMBER_RE = re.compile(r"(?<![:\w])\d{4,}(?!\d)")
# gdb/ASan symbolized frame: "#0 0x41b2c0 in func ..."
_FRAME_LINE_RE = re.compile(
    r"^\s*#\d+\s+0x[0-9a-fA-F]+(?:\s+in\s+(\S+))?", re.IGNORECASE
)
# Untrusted stacks: OOM / timeout carry no meaningful business frame.
_UNTRUSTED_RE = re.compile(
    r"out[- ]of[- ]memory|libfuzzer:\s*timeout|timeout\s+in\s+thread"
    r"|time limit exceeded",
    re.IGNORECASE,
)
# Binary module referenced in a frame, e.g. "( /work/cjson_fuzz+0x24082 )".
_TARGET_HINT_RE = re.compile(r"\(([^()\s]+)\+0x[0-9a-fA-F]+\)")
# Sanitizer header, e.g. "AddressSanitizer: heap-buffer-overflow on address ..."
_SAN_HEADER_RE = re.compile(
    r"(?:AddressSanitizer|UndefinedBehaviorSanitizer|ThreadSanitizer"
    r"|MemorySanitizer)\s*:\s*([^\n(]+?)(?:\s+on\s+|\s+thread\b|$)",
    re.IGNORECASE,
)


def normalize_frame(frame: str) -> str:
    """Normalize one stack frame down to its stable identity token.

    The token keeps the function/symbol identity and drops everything that
    varies between two runs of the same root cause: ``non-virtual thunk to``
    prefixes, ``(anonymous namespace)::``, the module part before ``!``,
    argument lists ``(...)``, inlined-clone markers ``[...]``, concrete
    addresses (``0x....``), ``+0x...`` offsets and source line suffixes.
    """
    f = (frame or "").strip()
    if not f:
        return ""
    f = _THUNK_RE.sub("", f)
    f = _ANON_NS_RE.sub("", f)
    if "!" in f:
        f = f.split("!")[-1]
    # Drop argument lists / clone markers: "cJSON_Parse(...)" -> "cJSON_Parse".
    f = re.split(r"[\(\[]", f, maxsplit=1)[0]
    # gdb-style "0x... in func": keep the function part only.
    m = _IN_RE.search(f)
    if m:
        f = m.group(1)
    words = f.split()
    if not words:
        return ""
    f = words[0]
    # Strip trailing module offset (+0x41b2c0) before address substitution so
    # both orders of operations strip it.
    f = _OFFSET_TAIL_RE.sub("", f)
    f = _LINE_SUFFIX_RE.sub("", f)
    f = _ADDR_RE.sub("ADDRESS", f)
    f = _NUMBER_RE.sub("NUMBER", f)
    return f[:80]


def _extract_function(raw_line: str) -> str | None:
    """Pull the function token out of one raw frame line, or None if not a frame."""
    m = _FRAME_LINE_RE.match(raw_line)
    if not m:
        return None
    return m.group(1) or ""


def _infer_fault_kind(text: str) -> str:
    """Best-effort fault kind from the sanitizer header when the caller omits it."""
    m = _SAN_HEADER_RE.search(text)
    return m.group(1).strip() if m else ""


def _extract_target_name(text: str) -> str:
    """Target binary basename from a frame module path, e.g. .../cjson_fuzz."""
    m = _TARGET_HINT_RE.search(text)
    if not m:
        return "unknown-target"
    name = re.split(r"[\\/]", m.group(1))[-1]
    return name or "unknown-target"


def _assemble(fault: str, frames: tuple[str, ...]) -> str:
    body = " ; ".join(frames)
    return f"{fault} | {body}" if fault else body


def crash_root_cause_key(stderr_or_stack: str, *, fault_kind: str = "") -> str:
    """Compute the ClusterFuzz-style root-cause dedup key for a crash log.

    Args:
        stderr_or_stack: sanitizer stderr / symbolized stack trace.
        fault_kind: the sanitizer bucket, e.g. ``heap-buffer-overflow`` or
            ``READ of size 8``. Inferred from the sanitizer header when empty.

    Returns:
        ``fault_kind | frame1 ; frame2 ; frame3`` with at most
        :data:`MAX_CRASH_STATE_FRAMES` normalized business frames. When the
        stack is untrusted (OOM / timeout) or carries no business frame, the
        key falls back to ``fault_kind | <target>``.
    """
    text = stderr_or_stack or ""
    fault = (fault_kind or "").strip() or _infer_fault_kind(text)

    if _UNTRUSTED_RE.search(text):
        target = _extract_target_name(text)
        logger.debug("untrusted stack (OOM/timeout); falling back to target %r", target)
        return _assemble(fault, (target,))

    frames: list[str] = []
    for raw_line in text.splitlines():
        func = _extract_function(raw_line)
        if func is None:
            continue
        token = normalize_frame(func)
        if token in _EMPTY_TOKENS or token in IGNORED_FUNCTIONS:
            continue
        if any(hint in raw_line for hint in SYSTEM_LIBRARY_HINTS):
            continue
        frames.append(token)
        if len(frames) >= MAX_CRASH_STATE_FRAMES:
            break

    if not frames:
        target = _extract_target_name(text)
        logger.debug("no business frame found; falling back to target %r", target)
        frames = [target]

    return _assemble(fault, tuple(frames))
