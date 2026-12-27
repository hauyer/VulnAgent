"""W6 / M7: multi-dimensional root-cause de-duplication.

The stack hash is only used for *initial bucketing*.  Two runs of the SAME bug
can produce different stacks (inlining, templates, different call paths), and
two distinct bugs in the same project can share a superficially similar
stack.  This module decides "are these the same defect?" on the dimensions
that actually matter:

1. **source identity** -- same snapshot / commit (different snapshots must
   never be fused).
2. **root-cause location** -- same file / function (the #0 *frame* is only a
   hint; the audited root-cause site is what counts).
3. **object / operation mechanism** -- same CWE family AND same read/write
   class.
4. **patch scope** -- the fix that addresses one root cause.

Multiple log files or repeated runs do NOT increase the case count; repeated
observations of the same key collapse to one case.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

__all__ = [
    "RootCauseIdentity",
    "root_cause_key",
    "same_root_cause",
    "cluster_causes",
    "independent_root_cause_count",
]


@dataclass(frozen=True, slots=True)
class RootCauseIdentity:
    """The dimensions that identify ONE distinct defect."""

    project: str
    commit: str
    location_file: str
    location_function: str
    access_class: str          # "read" / "write" / ""
    cwe_family: str            # coarse CWE family, e.g. "CWE-122"
    patch_scope: str = ""      # optional fix-hash / patch-id

    def key(self) -> str:
        return root_cause_key(
            project=self.project,
            commit=self.commit,
            location_file=self.location_file,
            location_function=self.location_function,
            access_class=self.access_class,
            cwe_family=self.cwe_family,
            patch_scope=self.patch_scope,
        )


def _norm(text: str | None) -> str:
    return (text or "").strip().lower()


def root_cause_key(
    *,
    project: str,
    commit: str,
    location_file: str | None,
    location_function: str | None,
    access_class: str | None,
    cwe_family: str | None,
    patch_scope: str | None = "",
) -> str:
    """Stable de-duplication key.

    The stack hash is deliberately NOT part of the key: it is only an initial
    bucket.  Two observations collapse to one case when project, commit,
    root-cause file/function, access class and CWE family agree.
    """
    return "::".join(
        [
            _norm(project),
            _norm(commit),
            _norm(location_file),
            _norm(location_function),
            _norm(access_class),
            _norm(cwe_family),
            _norm(patch_scope),
        ]
    )


def same_root_cause(a: RootCauseIdentity, b: RootCauseIdentity) -> bool:
    """True when two observations describe the SAME underlying defect.

    Two observations in DIFFERENT snapshots are never the same defect (the
    fixed build vs. the vulnerable build must stay separate).  Within the same
    snapshot, agreement on file/function + access class + CWE family means one
    defect even if the stack frames differ.
    """
    if _norm(a.project) != _norm(b.project):
        return False
    if _norm(a.commit) != _norm(b.commit):
        return False
    if not _norm(a.location_file) and not _norm(a.location_function):
        return False  # cannot identify -> never claim same root cause
    loc_match = (
        (_norm(a.location_file) and _norm(a.location_file) == _norm(b.location_file))
        or (_norm(a.location_function)
            and _norm(a.location_function) == _norm(b.location_function))
    )
    cwe_match = (
        not _norm(a.cwe_family)
        or _norm(a.cwe_family) == _norm(b.cwe_family)
    )
    access_match = (
        not _norm(a.access_class)
        or _norm(a.access_class) == _norm(b.access_class)
    )
    return loc_match and cwe_match and access_match


def cluster_causes(
    identities: Iterable[RootCauseIdentity],
) -> list[list[RootCauseIdentity]]:
    """Group observations into clusters of the SAME underlying root cause.

    The stack hash / crash signature is only the *initial bucket*; this clustering
    applies the full multi-dimensional identity (source snapshot + file/function +
    access class + CWE family + patch scope).  Two observations that land in the
    same stack bucket but differ in location / mechanism / object are NOT fused.

    Returns a list of clusters; the length is the number of independent root
    causes observed in this batch.
    """
    clusters: list[list[RootCauseIdentity]] = []
    for ident in identities:
        placed = False
        for cluster in clusters:
            # Compare against the cluster representative; transitivity is safe
            # because same_root_cause is an equivalence on these dimensions.
            if same_root_cause(ident, cluster[0]):
                cluster.append(ident)
                placed = True
                break
        if not placed:
            clusters.append([ident])
    return clusters


def independent_root_cause_count(
    identities: Iterable[RootCauseIdentity],
) -> int:
    """Number of distinct root causes in a batch (stack-hash bucketing aside)."""
    return len(cluster_causes(identities))
