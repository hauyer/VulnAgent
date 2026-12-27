"""Fuzzing effectiveness statistics (FuzzBench-style) -- THIN FORWARDER.

The authoritative, cross-checked statistics implementation lives in
``src/vulnagent/fuzz/stats_report.py``. This module keeps the historical
research-CLI / experiment API (``vargha_delaney_a12``, ``mann_whitney_u``,
``median``, ``compare``, ``load_samples``) for backward compatibility, but all
numbers are now produced by that single implementation -- there is no second
hand-rolled z / p algorithm here.

What the authoritative implementation does (see stats_report.py for the full
contract):

* Independent arms: two-sided :func:`scipy.stats.mannwhitneyu` (scipy chooses
  exact vs. asymptotic and applies tie / continuity corrections) plus the
  exact Vargha-Delaney A12 = P(B>A) + 0.5 P(B==A).
* Below n=10 per arm the comparison is exploratory: effect size / p are
  ``None`` and ``low_power_warning`` is set, never a fake 0.0 effect size.
* ``compare`` only claims "B better" when the two-sided test is significant
  AND A12 > 0.5. Direction is never flipped post-hoc: an A12 below 0.5 (e.g.
  the cJSON v2 paired run at A12=0.20) means the treatment arm is WORSE and is
  reported as such, not rotated into a win.

Independence: one sample == one independently-seeded campaign's final metric.
A campaign's per-episode rows are NOT independent repeats; callers must
collapse a campaign to one number before comparing arms.

Metric caveat (Batch F): the ``ft`` column consumed here is LLVM's *features*
signal -- a composite coverage measure synthesized from observed edge/feature
hits. It is NOT equal to source edges, functions reached, or vulnerabilities.
Per LLVM libFuzzer output guidance, ft (self-reported), libFuzzer ``cov`` and
an independent ``llvm-cov`` measurement must be reported as three separate
columns; see ``experiment_report.py``. Never treat an ft delta as "edges" or
as a vulnerability count.

Usage (host):
  python experiments/research/fuzz_stats.py \\
      --a artifacts/holdout/work/arm_a --b artifacts/holdout/work/arm_b --metric ft
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Iterable

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from vulnagent.fuzz import stats_report as _sr  # noqa: E402

__all__ = [
    "vargha_delaney_a12",
    "mann_whitney_u",
    "median_sorted",
    "median",
    "compare",
    "load_samples",
    "main",
]


# ---------------------------------------------------------------- statistics
def vargha_delaney_a12(a: list[float], b: list[float]) -> float:
    """Exact Vargha-Delaney A12: P(B > A) + 0.5 P(B == A).

    Ranges from 0 (B always worse) to 1 (B always better), 0.5 no effect.
    Delegates to the authoritative implementation.

    Direction discipline (Batch F): ``a12_b_gt_a`` is ALWAYS "probability that
    a random B sample exceeds a random A sample", with A = baseline and
    B = treatment. A value BELOW 0.5 (e.g. 0.20 in the cjson v2 paired run)
    means the treatment arm is significantly WORSE than baseline -- not
    better. Do not flip the test direction after seeing the result.
    """
    return _sr.a12_effect_size(control=list(a), treatment=list(b))


def mann_whitney_u(a: list[float], b: list[float]) -> tuple[float, float, float]:
    """Return (U_B, descriptive_z, two_sided_p) for the independent groups A, B.

    ``U_B`` is scipy's Mann-Whitney U for group B (ties counted half). The p
    value is the AUTHORITATIVE two-sided scipy p (scipy applies tie /
    continuity corrections and picks exact vs. asymptotic). ``z`` is the
    tie-corrected normal-approximation statistic reported for display only --
    significance decisions must use the returned p, not a re-normalisation.
    """
    if not a or not b:
        raise ValueError("both groups must contain at least one sample")
    u_b, p = _sr._twosided_mwu(control=list(a), treatment=list(b))

    # Descriptive tie-corrected z (not a second significance test).
    n1, n2 = len(a), len(b)
    pooled = sorted([(float(x), 0) for x in a] + [(float(y), 1) for y in b])
    ranks: list[float] = [0.0] * len(pooled)
    i = 0
    while i < len(pooled):
        j = i
        while j + 1 < len(pooled) and pooled[j + 1][0] == pooled[i][0]:
            j += 1
        avg_rank = (i + 1 + j + 1) / 2.0
        for k in range(i, j + 1):
            ranks[k] = avg_rank
        i = j + 1
    n = n1 + n2
    tie_counts: dict[float, int] = {}
    for x, _ in pooled:
        tie_counts[x] = tie_counts.get(x, 0) + 1
    tie_term = sum(t**3 - t for t in tie_counts.values() if t > 1)
    var = n1 * n2 / 12.0 * ((n + 1) - tie_term / (n * (n - 1))) if n > 1 else 0.0
    mean_u = n1 * n2 / 2.0
    z = (u_b - mean_u) / math.sqrt(var) if var > 0 else 0.0
    return u_b, z, p


def median_sorted(s: list[float]) -> float:
    """Standard median of an ALREADY-SORTED sample.

    Odd n: the middle value. Even n: the mean of the two middle values,
    ``(s[n//2 - 1] + s[n//2]) / 2`` (population-median convention).

    Batch F bug fix: the pre-fix code used ``s[n//2]`` for even n, which is
    the *upper* middle value, not the median. For the n=10 cjson v2 arms this
    biased both medians upward: baseline 6796 instead of 6769.0 and evolved
    6603 instead of 6591.5.
    """
    n = len(s)
    if n == 0:
        raise ValueError("cannot compute median of an empty sample")
    mid = n // 2
    if n % 2 == 1:
        return float(s[mid])
    return (s[mid - 1] + s[mid]) / 2.0


def median(xs: list[float]) -> float:
    """Standard median of an unsorted sample (sorts, then median_sorted)."""
    return median_sorted(sorted(xs))


def compare(a: list[float], b: list[float], *, alpha: float = 0.05) -> dict:
    """Build the full comparison report for two independent sample groups.

    A = baseline/control, B = treatment. The returned dict keeps the legacy
    key names for experiment scripts; the numbers are produced by the
    authoritative scipy-backed implementation.
    """
    n_a, n_b = len(a), len(b)
    med_a = median(a) if a else None
    med_b = median(b) if b else None
    report = _sr.compare_arms(control=list(a), treatment=list(b))

    a12 = report.a12
    u = report.mann_whitney_u
    p = report.p_value_approx
    _, z, _ = mann_whitney_u(a, b) if (a and b) else (0.0, 0.0, 1.0)

    effect = "negligible"
    if a12 is not None:
        if a12 >= 0.71 or a12 <= 0.29:
            effect = "large"
        elif a12 >= 0.64 or a12 <= 0.36:
            effect = "medium"
        elif a12 != 0.5:
            effect = "small"

    # Pre-registered claim "B is better": two-sided p below alpha AND the
    # observed effect in the B>A direction. A12<0.5 can never be spun into a
    # B-better claim.
    significant = bool(p is not None and p < alpha and a12 is not None and a12 > 0.5)
    low_power = min(n_a, n_b) < _sr.MIN_PER_ARM or not report.computable

    direction_warning = None
    if a12 is not None and a12 < 0.5:
        direction_warning = (
            f"a12_b_gt_a={a12:.4f} < 0.5: treatment arm B is WORSE than "
            f"baseline A (median_b={med_b} vs median_a={med_a}). "
            "The two-sided test must not be re-directed after seeing this to "
            "claim a treatment gain."
        )

    return {
        "n_a": n_a,
        "n_b": n_b,
        "median_a": med_a,
        "median_b": med_b,
        "a12_b_gt_a": (round(a12, 4) if a12 is not None else None),
        "mann_whitney_u": (round(u, 3) if u is not None else None),
        "z": round(z, 4),
        # R9.4 migration semantics (DO NOT reinterpret this key):
        # The historical key name "one_sided_p" is kept only because
        # seed_loop_evolve.py and archived paired_comparison.json consume it.
        # Its CURRENT value is the authoritative scipy TWO-SIDED
        # mannwhitneyu/wilcoxon p -- never a one-sided upper-tail value.
        # Older artifacts that carried a true one-sided tail (e.g. the
        # 2026-10-15 v2_routesAB value 0.989433) must be read as history under
        # the OLD formula; any new run writing this key emits the two-sided p.
        # A12<0.5 with p<alpha must NOT be rotated into a "B better" claim.
        "one_sided_p": (round(p, 6) if p is not None else None),
        "effect_size": effect,
        "significant_b_better_at_alpha": significant,
        "low_power_warning": low_power,
        "a12_direction_warning": direction_warning,
        "verdict": (
            "B significantly better"
            if significant
            else "no significant evidence B > A"
        ),
    }


# ---------------------------------------------------------------- extraction
def _series_from_manifest(data: object) -> list[float]:
    """Extract coverage samples from one manifest dict."""
    if isinstance(data, list):
        return [float(x) for x in data if isinstance(x, (int, float))]
    if not isinstance(data, dict):
        return []
    if isinstance(data.get("coverage_ft_series"), list) and data["coverage_ft_series"]:
        return [float(x) for x in data["coverage_ft_series"]]
    if isinstance(data.get("episodes"), list):
        out = []
        for ep in data["episodes"]:
            if isinstance(ep, dict) and isinstance(ep.get("fuzz_ft"), (int, float)):
                out.append(float(ep["fuzz_ft"]))
        if out:
            return out
    fuzz = data.get("fuzz")
    if isinstance(fuzz, dict) and isinstance(fuzz.get("ft"), (int, float)):
        return [float(fuzz["ft"])]
    if isinstance(data.get("ft"), (int, float)):
        return [float(data["ft"])]
    return []


def load_samples(path: Path) -> list[float]:
    """Load samples from a file or a directory of manifests."""
    if path.is_dir():
        samples: list[float] = []
        for manifest in sorted(path.rglob("manifest.json")):
            try:
                data = json.loads(manifest.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                continue
            samples.extend(_series_from_manifest(data))
        return samples
    data = json.loads(path.read_text(encoding="utf-8"))
    return _series_from_manifest(data)


def main(argv: Iterable[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--a", required=True, type=Path, help="baseline manifest/dir")
    p.add_argument("--b", required=True, type=Path, help="treatment manifest/dir")
    p.add_argument("--alpha", type=float, default=0.05)
    args = p.parse_args(list(argv) if argv is not None else None)

    samples_a = load_samples(args.a)
    samples_b = load_samples(args.b)
    if not samples_a or not samples_b:
        print("ERROR: could not extract coverage samples from one/both inputs",
              file=sys.stderr)
        return 2
    report = compare(samples_a, samples_b, alpha=args.alpha)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
