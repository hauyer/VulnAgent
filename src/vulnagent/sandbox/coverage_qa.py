"""Coverage QA helpers around ``CoverageDiagnosticTracer``.

The tracer observes a single coverage run.  Patch experiments additionally
need a *repeatable* baseline before/after comparison, so this module performs
two real diagnostic runs on the same target and reports whether the measured
coverage signal is deterministic.  Missing coverage is always reported as
unavailable, never coerced into a zero delta.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

__all__ = ["CoverageQASample", "sample_ft_baseline", "compare_coverage_qa"]


@dataclass(frozen=True, slots=True)
class CoverageQASample:
    status: str  # deterministic | noisy | unavailable
    samples: tuple[dict[str, Any], ...] = ()
    covered_lines: int | None = None
    branch_records: int | None = None
    reached_branch_sites: int | None = None
    reasons: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "samples": list(self.samples),
            "covered_lines": self.covered_lines,
            "branch_records": self.branch_records,
            "reached_branch_sites": self.reached_branch_sites,
            "reasons": list(self.reasons),
        }


def _extract(value: Any) -> dict[str, Any]:
    if hasattr(value, "as_dict") and callable(value.as_dict):
        payload = value.as_dict()
    elif isinstance(value, Mapping):
        payload = dict(value)
    else:
        payload = {
            "status": str(getattr(value, "status", "unknown") or "unknown"),
            "covered_lines": getattr(value, "covered_lines", 0),
            "branch_records": getattr(value, "branch_records", 0),
            "reached_branch_sites": getattr(value, "reached_branch_sites", 0),
            "pure_coverage": bool(getattr(value, "pure_coverage", False)),
            "available": bool(getattr(value, "available", False)),
        }
    available = payload.get("available")
    if available is None:
        available = (
            payload.get("status") in {"ok", "partial"}
            and payload.get("report", object()) is not None
            and bool(payload.get("pure_coverage", True))
        )
    return {
        "status": str(payload.get("status") or "unknown"),
        "available": bool(available),
        "pure_coverage": bool(payload.get("pure_coverage", False)),
        "covered_lines": int(payload.get("covered_lines") or 0),
        "branch_records": int(payload.get("branch_records") or 0),
        "reached_branch_sites": int(payload.get("reached_branch_sites") or 0),
        "error": str(payload.get("error") or ""),
    }


def sample_ft_baseline(
    run_once: Callable[[], Any],
    *,
    runs: int = 2,
) -> CoverageQASample:
    """Run the same coverage diagnostic twice and verify stable counts."""
    count = max(2, int(runs))
    samples: list[dict[str, Any]] = []
    for _ in range(count):
        try:
            samples.append(_extract(run_once()))
        except Exception as exc:  # noqa: BLE001 - report unavailable, never fake 0
            samples.append({
                "status": "error",
                "available": False,
                "pure_coverage": False,
                "covered_lines": 0,
                "branch_records": 0,
                "reached_branch_sites": 0,
                "error": f"{type(exc).__name__}: {exc}",
            })
    if not samples or not all(item["available"] for item in samples):
        return CoverageQASample(
            status="unavailable",
            samples=tuple(samples),
            reasons=("coverage_unavailable",),
        )
    keys = {
        (item["covered_lines"], item["branch_records"], item["reached_branch_sites"])
        for item in samples
    }
    if len(keys) != 1:
        return CoverageQASample(
            status="noisy",
            samples=tuple(samples),
            reasons=("coverage_counts_differ_between_runs",),
        )
    first = samples[0]
    return CoverageQASample(
        status="deterministic",
        samples=tuple(samples),
        covered_lines=first["covered_lines"],
        branch_records=first["branch_records"],
        reached_branch_sites=first["reached_branch_sites"],
    )


def compare_coverage_qa(
    baseline: CoverageQASample | Mapping[str, Any],
    patched: CoverageQASample | Mapping[str, Any],
) -> dict[str, Any]:
    """Compute a conservative coverage QA comparison from verified samples."""
    base = baseline.as_dict() if isinstance(baseline, CoverageQASample) else dict(baseline)
    patched_payload = patched.as_dict() if isinstance(patched, CoverageQASample) else dict(patched)
    if base.get("status") != "deterministic" or patched_payload.get("status") != "deterministic":
        return {
            "available": False,
            "status": "unavailable",
            "ft_collapsed": False,
            "reason": "baseline_or_patched_coverage_not_deterministic",
        }
    base_sites = int(base.get("reached_branch_sites") or 0)
    patched_sites = int(patched_payload.get("reached_branch_sites") or 0)
    base_lines = int(base.get("covered_lines") or 0)
    patched_lines = int(patched_payload.get("covered_lines") or 0)
    delta_sites = patched_sites - base_sites
    delta_lines = patched_lines - base_lines
    collapsed = bool(
        base_sites > 0 and patched_sites < base_sites
    ) or bool(base_lines > 0 and patched_lines < base_lines)
    return {
        "available": True,
        "status": "ok",
        "ft_baseline": base_lines,
        "ft_fixed": patched_lines,
        "branch_sites_baseline": base_sites,
        "branch_sites_fixed": patched_sites,
        "delta_lines": delta_lines,
        "delta_branch_sites": delta_sites,
        "ft_collapsed": collapsed,
    }