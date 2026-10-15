"""Fuzzing effectiveness statistics (FuzzBench-style, standard-library only).

Compares two sets of repeated fuzzing campaigns (baseline A vs treatment B)
on the same target/budget using:

* Vargha-Delaney A12 -- the probability that a random B sample exceeds a
  random A sample (0.5 == no difference, 1.0 == B always beats A).
* One-sided Mann-Whitney U p-value (B > A), with tie and continuity
  corrections, via a normal approximation.

FuzzBench uses exactly this pair (>=10 independent repetitions per arm) to
decide whether a fuzzer change gives a *significant* coverage gain rather
than run-to-run noise. With only a handful of repetitions the test has low
power; the tool reports the sample counts and warns when they are small.

Sample extraction accepts:
  * a longhaul manifest with ``coverage_ft_series`` (per-episode ft);
  * a single holdout track manifest with ``fuzz.ft`` / ``fuzz.runs``;
  * a directory, scanned recursively for manifest.json files;
  * a plain JSON file containing a list of numbers.

No third-party dependencies (no scipy) so the research container can run it.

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


# ---------------------------------------------------------------- statistics
def vargha_delaney_a12(a: list[float], b: list[float]) -> float:
    """Exact Vargha-Delaney A12: P(B > A) + 0.5 P(B == A).

    Ranges from 0 (B always worse) to 1 (B always better), 0.5 no effect.

    Direction discipline (Batch F): ``a12_b_gt_a`` is ALWAYS "probability that
    a random B sample exceeds a random A sample", with A = baseline and
    B = treatment. A value BELOW 0.5 (e.g. 0.20 in the cjson v2 paired run)
    means the treatment arm is significantly WORSE than baseline -- not
    better. The paired run's one_sided_p=0.989 corresponds to the
    pre-registered B>A direction; the old ~0.011 was the opposite tail. Do
    not flip the test direction after seeing the result.
    """
    if not a or not b:
        raise ValueError("both groups must contain at least one sample")
    greater = 0
    equal = 0
    for x in a:
        for y in b:
            if y > x:
                greater += 1
            elif y == x:
                equal += 1
    return (greater + 0.5 * equal) / (len(a) * len(b))


def mann_whitney_u(a: list[float], b: list[float]) -> tuple[float, float, float]:
    """Return (U, z, one-sided p for B > A), tie + continuity corrected.

    Uses the normal approximation (adequate for n >= ~8 per arm). Exact rank
    sums are computed for the pooled sample.
    """
    n1, n2 = len(a), len(b)
    if n1 == 0 or n2 == 0:
        raise ValueError("both groups must contain at least one sample")
    pooled = sorted([(x, 0) for x in a] + [(y, 1) for y in b])
    # Average ranks with midranks for ties; ranks are 1-based.
    ranks: list[float] = [0.0] * len(pooled)
    i = 0
    while i < len(pooled):
        j = i
        while j + 1 < len(pooled) and pooled[j + 1][0] == pooled[i][0]:
            j += 1
        avg_rank = (i + 1 + j + 1) / 2.0  # mean of ranks i+1..j+1
        for k in range(i, j + 1):
            ranks[k] = avg_rank
        i = j + 1
    rank_sum_b = sum(r for r, (_, g) in zip(ranks, pooled) if g == 1)
    n = n1 + n2
    u_b = rank_sum_b - n2 * (n2 + 1) / 2.0
    # Variance with tie correction.
    tie_counts: dict[float, int] = {}
    for x, _ in pooled:
        tie_counts[x] = tie_counts.get(x, 0) + 1
    tie_term = sum(t**3 - t for t in tie_counts.values() if t > 1)
    var = n1 * n2 / 12.0 * ((n + 1) - tie_term / (n * (n - 1)))
    mean_u = n1 * n2 / 2.0
    # Continuity correction for the upper-tail (B > A).
    z = (u_b - mean_u - 0.5) / math.sqrt(var) if var > 0 else 0.0
    p = 1.0 - 0.5 * (1.0 + math.erf(z / math.sqrt(2.0)))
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
    """Build the full comparison report for two sample groups."""
    a12 = vargha_delaney_a12(a, b)
    u, z, p = mann_whitney_u(a, b)
    effect = "negligible"
    if a12 >= 0.71 or a12 <= 0.29:
        effect = "large"
    elif a12 >= 0.64 or a12 <= 0.36:
        effect = "medium"
    elif a12 != 0.5:
        effect = "small"
    significant = (p < alpha) and (a12 > 0.5)
    low_power = min(len(a), len(b)) < 10
    # Direction warning (Batch F): when a12 < 0.5 the treatment arm is on the
    # losing side. The one-sided p is computed for the pre-registered B>A
    # direction, so a large p (e.g. 0.989433) with a12=0.20 is consistent
    # with "B is worse" -- it must NEVER be re-interpreted as "B is better"
    # after looking at the medians.
    if a12 < 0.5:
        direction_warning = (
            f"a12_b_gt_a={a12:.4f} < 0.5: treatment arm B is WORSE than "
            f"baseline A (median_b={median(b)} vs median_a={median(a)}). "
            "The one-sided p was pre-registered for B>A; do not flip the "
            "direction post-hoc to claim a treatment gain."
        )
    else:
        direction_warning = None
    return {
        "n_a": len(a),
        "n_b": len(b),
        "median_a": median(a),
        "median_b": median(b),
        "a12_b_gt_a": round(a12, 4),
        "mann_whitney_u": round(u, 3),
        "z": round(z, 4),
        "one_sided_p": round(p, 6),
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
