"""Stage V-3: crash evidence-pack builder (roadmap §6 V-3).

Ties together the already-built research parts into one artifact per unique
crash cluster:

    crash artifacts
      -> crash_cluster  : normalize stacks + LCS-cluster same root cause
      -> triage         : fault class (already in the run record)
      -> root_cause     : rule-based root cause (dangerous call -> CWE)
      -> variant_query  : sibling-query sweep (ripgrep + Semgrep)
      -> report_pack    : evidence bundle

The output is a *deduplicated, attributed crash digest*: one record per root
cause, never N for the same bug. It is a read-only research artifact; it does
not write CONFIRMED (only Verification may). It carries no CVE id / answer.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vulnagent.research.crash_cluster import cluster
from vulnagent.research.root_cause import analyze_root_cause
from vulnagent.research.variant_query import build_variant_query

__all__ = ["CrashInput", "CrashClusterReport", "build_crash_reports"]


@dataclass(frozen=True, slots=True)
class CrashInput:
    """One raw crash observation to be attributed and clustered."""

    stack: list[str]
    fault_class: str = "unknown"
    reproducible_input: str = ""  # decoded input bytes, for the evidence pack


@dataclass(frozen=True, slots=True)
class CrashClusterReport:
    """One attributed, deduplicated crash cluster."""

    cluster_id: str
    member_count: int
    fault_class: str
    fault_api: str
    suspected_cwe: str
    location: str
    candidate_patch_hint: str
    variant_ripgrep: str
    variant_semgrep_id: str
    sample_stack: tuple[str, ...] = ()
    reproducible_input: str = ""


def build_crash_reports(crashes: list[CrashInput]) -> list[CrashClusterReport]:
    """Cluster crashes by normalized stack, then attribute each cluster."""
    stacks = [c.stack for c in crashes]
    groups = cluster(stacks, threshold=0.8)

    reports: list[CrashClusterReport] = []
    for ci, members in enumerate(groups):
        # Representative stack = first member's stack.
        rep = crashes[members[0]]
        rc = analyze_root_cause(rep.stack, nearby_source="")
        # Find a variant family for the fault api (fall back to strcpy-family).
        family = _family_for(rc.fault_api)
        vq = build_variant_query(family) if family else None
        reports.append(
            CrashClusterReport(
                cluster_id=f"cluster-{ci}",
                member_count=len(members),
                fault_class=rep.fault_class,
                fault_api=rc.fault_api,
                suspected_cwe=rc.suspected_cwe,
                location=rc.location,
                candidate_patch_hint=rc.candidate_patch_hint,
                variant_ripgrep=vq.ripgrep if vq else "",
                variant_semgrep_id=vq.semgrep_rule.get("id", "") if vq else "",
                sample_stack=tuple(rep.stack[:3]),
                reproducible_input=rep.reproducible_input,
            )
        )
    return reports


def _family_for(fault_api: str) -> str | None:
    """Map a detected dangerous call to a variant-analysis family."""
    table = {
        "strcpy": "strcpy-family",
        "strcat": "strcpy-family",
        "sprintf": "strcpy-family",
        "vsprintf": "strcpy-family",
        "gets": "strcpy-family",
        "scanf": "strcpy-family",
        "sscanf": "strcpy-family",
        "memcpy": "memcpy-family",
        "memmove": "memcpy-family",
        "bcopy": "memcpy-family",
        "printf": "format-string",
        "fprintf": "format-string",
        "malloc": "alloc-overflow",
        "calloc": "alloc-overflow",
        "realloc": "alloc-overflow",
    }
    return table.get(fault_api)
