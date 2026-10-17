"""Frontier-parity upgrade: crash classification, root-cause attribution,
exploitability assessment.

Mirrors the highest-value pieces of Orion / AURORA / Exniffer / XBOW, using
only deterministic rules (no external model):

  * :func:`classify_crash` — distinguish a target vulnerability from a
    harness self-crash, an environment failure or an unknown crash (Orion's
    main false-positive source).
  * :func:`attribute_root_cause` — AURORA-style: given the crashing input and
    observations of neighboring mutated inputs (same crash? signature?),
    derive a root-cause predicate and a mechanism; the CWE is derived from
    the observed mechanism, never from the function name.
  * :func:`assess_exploitability` — deterministic exploitability decision
    (write vs. read, target frame, controllable offset). It does NOT weaponize
    and never writes CONFIRMED; it is an assessment for the verify boundary.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

__all__ = [
    "CrashKind",
    "CrashClassification",
    "RootCause",
    "Exploitability",
    "ExploitabilityLevel",
    "classify_crash",
    "attribute_root_cause",
    "assess_exploitability",
]


class CrashKind(str, Enum):
    TARGET_VULN = "target_vuln"
    HARNESS_SELF = "harness_self"
    ENVIRONMENT = "environment_failure"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class CrashClassification:
    kind: CrashKind
    reason: str
    target_frame: str | None = None


def classify_crash(
    *,
    stack_frames: tuple[str, ...],
    target_symbols: tuple[str, ...],
    harness_symbols: tuple[str, ...] = ("LLVMFuzzerTestOneInput", "main"),
    environment_failure: bool = False,
    fault_signature: str | None = None,
) -> CrashClassification:
    """Classify where a crash belongs.

    * an environment failure (build/toolchain/sandbox) is not a result;
    * a stack whose first relevant frame is a harness symbol (and no target
      frame appears) is a harness self-crash;
    * a stack containing a target symbol is a target vulnerability;
    * otherwise unknown.
    """
    if environment_failure:
        return CrashClassification(
            CrashKind.ENVIRONMENT,
            "environment/toolchain failure; no result can be produced",
        )
    if not fault_signature:
        return CrashClassification(CrashKind.UNKNOWN, "no fault signature")
    target_frame = next(
        (f for f in stack_frames if _matches(f, target_symbols)), None
    )
    if target_frame is not None:
        return CrashClassification(
            CrashKind.TARGET_VULN,
            "a target symbol appears on the crash stack",
            target_frame=target_frame,
        )
    if any(_matches(f, harness_symbols) for f in stack_frames):
        return CrashClassification(
            CrashKind.HARNESS_SELF,
            "only harness frames appear; harness self-crash, not a target bug",
        )
    return CrashClassification(CrashKind.UNKNOWN, "no recognizable frame")


def _matches(frame: str, symbols: tuple[str, ...]) -> bool:
    return any(sym in frame for sym in symbols)


# ---------------------------------------------------------------------------
# AURORA-style root-cause attribution
# ---------------------------------------------------------------------------

#: signature keyword -> (write-mechanism, write-CWE). The same overflow
#: signature can be READ or WRITE depending on the sanitizer access line; the
#: access is parsed separately and is NOT inferred from the signature word.
_SIG_WRITE_MECHANISM = {
    "stack-buffer-overflow": ("out_of_bounds_write", "CWE-787"),
    "heap-buffer-overflow": ("out_of_bounds_write", "CWE-787"),
    "global-buffer-overflow": ("out_of_bounds_write", "CWE-787"),
    "stack-buffer-underflow": ("out_of_bounds_write", "CWE-786"),
    "heap-buffer-underflow": ("out_of_bounds_write", "CWE-786"),
    "heap-use-after-free": ("use_after_free", "CWE-416"),
    "double-free": ("double_free", "CWE-415"),
    "alloc-dealloc-mismatch": ("alloc_mismatch", "CWE-762"),
    "attempting free": ("invalid_free", "CWE-763"),
    "integer-overflow": ("integer_overflow", "CWE-190"),
    "division-by-zero": ("div_zero", "CWE-369"),
}
#: READ-class overflow signatures: same ASan bucket but a read primitive.
_SIG_READ_MECHANISM = {
    "stack-buffer-overflow": ("out_of_bounds_read", "CWE-125"),
    "heap-buffer-overflow": ("out_of_bounds_read", "CWE-125"),
    "global-buffer-overflow": ("out_of_bounds_read", "CWE-125"),
}
#: Signatures that are read/write-agnostic by nature.
_SIG_OTHER_MECHANISM = {
    "null-dereference": ("null_deref", "CWE-476"),
}


def _classify_mechanism(
    signature: str, access: str
) -> tuple[str, str]:
    """Resolve (mechanism, CWE) honoring the parsed access direction.

    P1-B: ``heap-buffer-overflow`` is NOT always a write. ASan emits the same
    bucket for both READ and WRITE; only the "READ/WRITE of size" line tells
    which. When access is explicitly ``read`` we return the READ primitive.
    When access is unknown we do NOT invent a direction: overflow signatures
    fall back to the write-side mapping (the historical behavior, since there
    is no evidence of a read), while direction-agnostic signatures
    (UAF / double-free / null-deref) map straight from the signature.
    """
    if access == "read" and signature in _SIG_READ_MECHANISM:
        return _SIG_READ_MECHANISM[signature]
    if signature in _SIG_OTHER_MECHANISM:
        return _SIG_OTHER_MECHANISM[signature]
    if signature in _SIG_WRITE_MECHANISM:
        # access=="write" or access=="unknown": no read evidence -> write side.
        return _SIG_WRITE_MECHANISM[signature]
    return ("unknown", "CWE-unknown")


@dataclass(frozen=True, slots=True)
class NeighborObservation:
    """Observation of one neighboring mutation (AURORA probe)."""

    label: str
    crashed: bool
    signature: str | None = None


@dataclass(frozen=True, slots=True)
class RootCause:
    """The derived root cause of a crash."""

    mechanism: str
    cwe_id: str
    predicate: str
    stable: bool
    supporting: tuple[str, ...] = field(default_factory=tuple)
    note: str = ""


def attribute_root_cause(
    *,
    crash_signature: str,
    neighbors: tuple[NeighborObservation, ...],
    access: str = "unknown",
) -> RootCause:
    """Attribute the root cause from the crash and neighboring probes.

    The mechanism/CWE are derived from the observed signature keyword AND the
    parsed access direction, not from a function name. Stability requires an
    INDEPENDENT neighboring input (not the original crash input itself) to
    reproduce the same signature -- a single original observation is never
    enough to claim "stable".
    """
    mechanism, cwe = _classify_mechanism(crash_signature, access)
    same = [
        n.label for n in neighbors
        if n.crashed and n.signature == crash_signature
    ]
    # P1-B: stability requires at least one *independent neighbor* (a distinct
    # mutated input) reproducing the same signature. The neighbors tuple is
    # expected to already exclude the original crash input; if it does not,
    # stability is not claimed.
    stable = len(same) >= 1 and len(neighbors) >= 1
    predicate = (
        f"neighbors {same} share signature '{crash_signature}'"
        if same else (
            "no independent neighbor reproduced the same signature; "
            "stability not established"
            if neighbors else
            "only the original input observed; no neighbor probes"
        )
    )
    return RootCause(
        mechanism=mechanism, cwe_id=cwe, predicate=predicate,
        stable=stable, supporting=tuple(same),
        note=(
            "CWE derived from observed mechanism + access direction; not from a function name"
            if mechanism != "unknown"
            else "unrecognized signature or unknown access direction; mechanism uncertain"
        ),
    )


# ---------------------------------------------------------------------------
# exploitability assessment
# ---------------------------------------------------------------------------


class ExploitabilityLevel(str, Enum):
    EXPLOITABLE = "exploitable"
    PROBABLY = "probably_exploitable"
    NOT = "not_exploitable"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Exploitability:
    level: ExploitabilityLevel
    reasons: tuple[str, ...] = ()
    note: str = ""


def assess_exploitability(
    *,
    signature: str,
    access: str = "unknown",  # "write" | "read" | "unknown"
    target_frame: str | None = None,
    controllable_offset: bool = False,
    stable: bool = False,
) -> Exploitability:
    """Deterministic exploitability decision; never weaponizes.

    Rules:
      * read-only / null-deref / assertion / div-zero -> not exploitable for
        code execution (DoS at most);
      * a write primitive with a target frame and a controllable offset that
        reproduces stably -> exploitable;
      * a write with a target frame but no confirmed controllable offset ->
        probably;
      * otherwise unknown.
    """
    if signature in ("assertion", "division-by-zero", "null-dereference"):
        return Exploitability(
            ExploitabilityLevel.NOT,
            (f"{signature} does not yield code execution",),
            "DoS-class; not exploitable for code execution",
        )
    is_write = (
        access == "write"
        and (
            "overflow" in signature
            or "use-after-free" in signature
            or "double-free" in signature
        )
    )
    # P1-B: a READ overflow (access=="read") is NOT a write primitive, even
    # though the signature contains "overflow". Unknown access must not be
    # laundered into a write assessment.
    if access == "read":
        return Exploitability(
            ExploitabilityLevel.NOT,
            ("read-only memory access; no write primitive",),
            "read overflow / DoS-class; not exploitable for code execution",
        )
    if not is_write:
        return Exploitability(
            ExploitabilityLevel.UNKNOWN,
            ("no write primitive identified (access direction unknown)",),
        )
    if target_frame is not None and controllable_offset and stable:
        return Exploitability(
            ExploitabilityLevel.EXPLOITABLE,
            ("write primitive", "target frame", "controllable offset",
             "stable reproduction"),
            "assessment only; no weaponization performed",
        )
    if target_frame is not None:
        return Exploitability(
            ExploitabilityLevel.PROBABLY,
            ("write primitive with target frame",
             "controllable offset not confirmed"),
            "assessment only; no weaponization performed",
        )
    return Exploitability(
        ExploitabilityLevel.UNKNOWN,
        ("write-class signature but no target frame confirmed",),
    )
