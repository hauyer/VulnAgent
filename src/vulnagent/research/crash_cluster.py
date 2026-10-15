"""Stage D2: crash-stack normalization + LCS clustering (roadmap §2 D2).

The holdout track already groups crashes by an exact ``stack_hash`` (sha256 of
the first N frames). That is too strict: two crashes with the *same root cause*
but different concrete addresses, line numbers, or inlined frames get counted as
two distinct bugs. Roadmap D2 asks for ECHO-style normalization + longest-common
-subsequence clustering so "the same crash is not reported N times".

Pipeline:
  1. ``normalize_frame`` -- strip concrete addresses (0x...), frame offsets
     (+0x... / +<decimal>), and absolute paths, keeping only the function /
     module identity of each frame.
  2. ``lcs_similarity`` -- similarity of two normalized stacks =
     |LCS(a, b)| / max(|a|, |b|).
  3. ``cluster`` -- greedy single-pass clustering: each crash joins the first
     existing cluster whose centroid stack is within ``threshold``; otherwise it
     opens a new cluster.

This is a *deduplication* aid for the verification layer; it never promotes a
candidate to CONFIRMED (only Verification may do that, per project rules).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

__all__ = [
    "normalize_frame",
    "normalize_stack",
    "lcs_similarity",
    "cluster",
    "crash_state_fingerprint",
    "CrashState",
    "DEFAULT_HARNESS_FRAMES",
    "DEFAULT_COMMON_FRAMES",
]

#: Frames that never count as the "interesting" crash state: the fuzzing
#: harness entry and the ASan runtime glue. ClusterFuzz excludes these from
#: the crash state so two crashes that both go through LLVMFuzzerTestOneInput
#: still dedup by the *target* frames below it.
DEFAULT_HARNESS_FRAMES = (
    "LLVMFuzzerTestOneInput",
    "main",
    "__asan",
    "__sanitizer",
    "start_thread",
)

#: Common-library / runtime frames excluded from the crash state (best
#: effort). Two crashes in libc/ASan glue are not distinguished by these.
DEFAULT_COMMON_FRAMES = (
    "memcpy",
    "memmove",
    "memset",
    "__GI_",
    "libc_malloc",
    "malloc",
    "free",
    "operator new",
)

# 0x7ff..., 00007ff6..., etc.
_ADDR = re.compile(r"0x[0-9a-fA-F]+")
# "+0x12ab" or "+123" offsets following a frame
_OFFSET = re.compile(r"\+(?:0x[0-9a-fA-F]+|\d+)")
# Absolute windows/posix paths -> keep the bare file name
_PATH = re.compile(r"[A-Za-z]:\\[^\s]+?\\([^\\\s]+)")
_PATH_POSIX = re.compile(r"(?:^|[\s])/[^\s]+?/([^/\s]+)")
# Source line suffix, e.g. "cJSON.c:120" -> "cJSON.c" (line numbers differ
# between two runs of the same root cause and must not split a cluster).
_LINE = re.compile(r":\d+\b")
_WS = re.compile(r"\s+")


def normalize_frame(frame: str) -> str:
    """Strip addresses/offsets/paths from one stack frame, keep its identity."""
    f = frame
    f = _ADDR.sub("@", f)
    f = _OFFSET.sub("", f)
    f = _PATH.sub(r"\1", f)
    f = _PATH_POSIX.sub(r"\1", f)
    f = _LINE.sub("", f)
    f = _WS.sub(" ", f).strip()
    return f


def normalize_stack(stack: list[str]) -> tuple[str, ...]:
    """Normalize a whole stack trace, dropping empty/noise frames."""
    out: list[str] = []
    for line in stack:
        n = normalize_frame(line)
        if n:
            out.append(n)
    return tuple(out)


def lcs_length(a: list[str] | tuple[str, ...],
               b: list[str] | tuple[str, ...]) -> int:
    """Length of the longest common subsequence of two frame sequences."""
    m, k = len(a), len(b)
    if m == 0 or k == 0:
        return 0
    # DP rolling array over the smaller dimension for memory.
    if k > m:
        a, b = b, a
        m, k = k, m
    prev = [0] * (k + 1)
    for i in range(1, m + 1):
        cur = [0] * (k + 1)
        ai = a[i - 1]
        for j in range(1, k + 1):
            if ai == b[j - 1]:
                cur[j] = prev[j - 1] + 1
            else:
                cur[j] = max(prev[j], cur[j - 1])
        prev = cur
    return prev[k]


def lcs_similarity(a: list[str] | tuple[str, ...],
                   b: list[str] | tuple[str, ...]) -> float:
    """Similarity in [0,1]: |LCS| / max(len(a), len(b))."""
    longest = max(len(a), len(b))
    if longest == 0:
        return 1.0
    return lcs_length(a, b) / longest


def cluster(stacks: list[list[str]], *, threshold: float = 0.8) -> list[list[int]]:
    """Greedy single-pass clustering of normalized stacks.

    Args:
        stacks: one frame list per crash.
        threshold: minimum LCS similarity to join an existing cluster.

    Returns:
        A list of clusters; each cluster is the list of crash indices it holds.
        Clusters are ordered by first-seen crash index.
    """
    norms = [normalize_stack(s) for s in stacks]
    # Representative (first) normalized stack of each cluster.
    reps: list[tuple[str, ...]] = []
    groups: list[list[int]] = []
    for idx, norm in enumerate(norms):
        placed = False
        for ci, rep in enumerate(reps):
            if lcs_similarity(norm, rep) >= threshold:
                groups[ci].append(idx)
                placed = True
                break
        if not placed:
            reps.append(norm)
            groups.append([idx])
    return groups


@dataclass(frozen=True, slots=True)
class CrashState:
    """ClusterFuzz-style first-stage crash-state fingerprint.

    Attributes:
        crash_type: the sanitizer bucket, e.g. ``heap-buffer-overflow``.
        frames: the top-N *interesting* (target) frames after harness/common
            frames are removed and each frame normalized.
        security_flag: optional triage flag (e.g. ``security``); None when
            undetermined.
        fingerprint: short stable hash of (crash_type, frames, security_flag)
            used as the immediate dedup key.
    """

    crash_type: str
    frames: tuple[str, ...]
    security_flag: str | None
    fingerprint: str


def _is_excluded(frame: str, harness: tuple[str, ...], common: tuple[str, ...]) -> bool:
    f = frame.strip()
    if not f:
        return True
    return any(token in f for token in (*harness, *common))


def crash_state_fingerprint(
    stack: list[str] | tuple[str, ...],
    *,
    crash_type: str,
    top_n: int = 3,
    security_flag: str | None = None,
    harness_frames: tuple[str, ...] = DEFAULT_HARNESS_FRAMES,
    common_frames: tuple[str, ...] = DEFAULT_COMMON_FRAMES,
) -> CrashState:
    """Compute the (crash_type, top-N interesting frames, security_flag) tuple.

    This is ClusterFuzz's *immediate* dedup key (Black Hat EU'19): the crash
    state is the first few *target* frames after dropping harness entries,
    inline/common-runtime glue, concrete addresses and line numbers. Two crashes
    with the same crash type and the same target frames dedup immediately; the
    LCS :func:`cluster` second stage then groups stacks whose frames drift
    slightly.

    A stack with no target frame (e.g. an OOM/timeout, or a pure harness
    crash) yields an empty ``frames`` tuple and a fingerprint over the type
    alone -- it must NOT be treated as a target vulnerability.
    """
    interesting: list[str] = []
    for line in stack:
        n = normalize_frame(line)
        if not n or _is_excluded(n, harness_frames, common_frames):
            continue
        interesting.append(n)
        if len(interesting) >= top_n:
            break
    material = "|".join([crash_type, *interesting, security_flag or ""])
    digest = hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()[:16]
    return CrashState(
        crash_type=crash_type,
        frames=tuple(interesting),
        security_flag=security_flag,
        fingerprint=digest,
    )
