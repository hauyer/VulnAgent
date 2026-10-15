"""Coverage metric reporting: ft / cov / llvm-cov as THREE separate columns.

LLVM defines ``ft`` ("features") as a composite coverage signal synthesized
from observed edge/feature hits. It is NOT the number of source edges, NOT
the number of functions reached, and certainly NOT a vulnerability count.
Conflating them (e.g. reading "ft=7000" as "7000 edges/functions/bugs") is
a category error. Per LLVM libFuzzer output guidance we keep three columns
strictly apart:

* ``ft_features``        -- LLVM features signal (libFuzzer self-report);
* ``cov_self_reported`` -- libFuzzer's own ``cov`` percentage (self-report);
* ``llvm_cov_measured`` -- independent llvm-cov coverage measurement.

The three live in different units and must never be merged into one number,
nor substituted for each other in a paired comparison.
"""
from __future__ import annotations

COVERAGE_METRIC_NOTE = (
    "ft is LLVM's composite features signal, not source edges/functions/"
    "vulns; ft, libFuzzer self-reported cov and independently measured "
    "llvm-cov are reported as separate columns."
)


def coverage_columns(*, ft: float | None = None,
                    cov_libfuzzer: float | None = None,
                    llvm_cov: float | None = None) -> dict:
    """Return the three coverage metrics as separate, never-mixed columns.

    A missing measurement stays ``None`` -- it is never back-filled from
    another column (ft is not cov, cov is not llvm-cov).
    """
    return {
        "ft_features": ft,
        "cov_self_reported": cov_libfuzzer,
        "llvm_cov_measured": llvm_cov,
        "metric_note": COVERAGE_METRIC_NOTE,
    }
