"""Clang source-based coverage adapter: turn a fuzz run into a covered-function
set for :mod:`vulnagent.research.reachable_gap`.

The previous longhaul rounds approximated ``reachable`` with
``nm --defined-only`` symbols and ``observed`` with crash-stack regex hits.
This module replaces both with one llvm-cov measurement:

  * compile the target with ``-fprofile-instr-generate -fcoverage-mapping``
    (the harness's ``compile_build(coverage=True)`` already does this);
  * run it with ``LLVM_PROFILE_FILE=<work>/fuzz.profraw``;
  * merge the raw profile with ``llvm-profdata merge``;
  * read ``llvm-cov export --format=json`` and split the function list into
    ``reachable`` (every instrumented function in the binary, hit or not) and
    ``observed`` (functions with a nonzero execution count).

The two sets are then handed straight to
:func:`vulnagent.research.reachable_gap.analyze_gap(reachable, observed)`.

Tool discovery notes (research-base:m1, Ubuntu clang 18.1.3):

  * ``llvm-cov-18`` and ``llvm-profdata-18`` ship in ``/usr/bin`` (on PATH).
  * Unprefixed ``llvm-cov`` / ``llvm-profdata`` are NOT on PATH, but the
    real binaries exist at ``/usr/lib/llvm-18/bin/``.
  * No separate ``sancov`` binary is needed: source-based coverage uses the
    ``.profraw`` runtime profile, not SanitizerCoverage's ``.sancov`` dump.

This is an Adapter around the LLVM tools (project rule 21.6): it owns no
vulnerability conclusion, only the measurement pipeline. Any failure
(missing profraw, tool not found, non-zero exit, unparseable JSON) degrades
to an explicit error string plus empty sets -- never fabricated names.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

__all__ = ["CoverageSets", "find_llvm_tools", "collect_gap_sets"]

log = logging.getLogger(__name__)

# Version-suffixed names Ubuntu ships in /usr/bin, then the unprefixed names,
# then the raw install dir that the Ubuntu package leaves off PATH.
_TOOL_CANDIDATES = {
    "cov": (
        "llvm-cov",
        "llvm-cov-18",
        "llvm-cov-17",
        "/usr/lib/llvm-18/bin/llvm-cov",
        "/usr/lib/llvm-17/bin/llvm-cov",
    ),
    "profdata": (
        "llvm-profdata",
        "llvm-profdata-18",
        "llvm-profdata-17",
        "/usr/lib/llvm-18/bin/llvm-profdata",
        "/usr/lib/llvm-17/bin/llvm-profdata",
    ),
}


@dataclass(frozen=True, slots=True)
class CoverageSets:
    """Result of measuring one instrumented binary's run.

    ``reachable`` is every function the compiler emitted coverage mapping for
    (hit or not); ``observed`` is the subset with a nonzero execution count.
    These are the two sets :func:`reachable_gap.analyze_gap` wants -- same
    naming, same denominator, no nm approximation.
    """

    reachable: set[str]
    observed: set[str]
    llvm_cov: str
    llvm_profdata: str
    total_functions: int
    covered_functions: int
    errors: list[str] = field(default_factory=list)

    @property
    def coverage_ratio(self) -> float:
        """covered / reachable; 0.0 when reachable is empty (unknown, not full)."""
        if not self.reachable:
            return 0.0
        return len(self.observed) / len(self.reachable)


def _resolve(candidates: tuple[str, ...]) -> str | None:
    """Return the first tool candidate that is on PATH or an executable path."""
    for cand in candidates:
        resolved = shutil.which(cand)
        if resolved:
            return resolved
        p = Path(cand)
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    return None


def find_llvm_tools() -> tuple[str, str]:
    """Locate ``llvm-cov`` and ``llvm-profdata`` inside the clang-18 image.

    Raises:
        RuntimeError: if either tool cannot be found (so callers can degrade
            explicitly rather than silently producing empty coverage).
    """
    cov = _resolve(_TOOL_CANDIDATES["cov"])
    profdata = _resolve(_TOOL_CANDIDATES["profdata"])
    if cov is None or profdata is None:
        raise RuntimeError(
            f"llvm coverage tools not found (cov={cov}, profdata={profdata}); "
            "expected llvm-cov-18 / llvm-profdata-18 on PATH or under /usr/lib/llvm-18/bin"
        )
    return cov, profdata


def _parse_export(data: dict, allowed_basenames: set[str] | None) -> tuple[set[str], set[str]]:
    """Split ``llvm-cov export`` JSON into (reachable, observed) name sets.

    A function is kept only when one of its source filenames' basenames is in
    ``allowed_basenames``; when that set is empty/None every instrumented
    function is kept (harness + runtime noise included -- only for
    diagnostics, not for gap analysis on a real target).
    """
    reachable: set[str] = set()
    observed: set[str] = set()
    blocks = data.get("data") if isinstance(data, dict) else None
    if not isinstance(blocks, list):
        return reachable, observed
    for block in blocks:
        if not isinstance(block, dict):
            continue
        for fn in block.get("functions") or []:
            if not isinstance(fn, dict):
                continue
            name = fn.get("name")
            if not isinstance(name, str) or not name:
                continue
            filenames = fn.get("filenames") or []
            if allowed_basenames:
                basenames = {
                    Path(f).name for f in filenames if isinstance(f, str)
                }
                if not (basenames & allowed_basenames):
                    continue
            try:
                count = int(fn.get("count", 0))
            except (TypeError, ValueError):
                count = 0
            reachable.add(name)
            if count > 0:
                observed.add(name)
    return reachable, observed


def collect_gap_sets(
    *,
    binary: Path,
    profraw: Path,
    allowed_basenames: set[str] | None = None,
    timeout_s: int = 120,
) -> CoverageSets:
    """Run the full profraw -> profdata -> llvm-cov -> (reachable, observed)
    pipeline for one fuzz binary.

    Args:
        binary: coverage-instrumented fuzz binary (built with
            ``-fprofile-instr-generate -fcoverage-mapping``).
        profraw: ``.profraw`` written at runtime (``LLVM_PROFILE_FILE``).
        allowed_basenames: restrict the sets to functions whose source file
            basename is in this set (the target library's sources); pass
            None to keep everything.
        timeout_s: per-subprocess timeout.

    Returns:
        :class:`CoverageSets` ready for ``analyze_gap(cs.reachable, cs.observed)``.
        On any failure the sets are empty and ``errors`` carries the reason.
    """
    errors: list[str] = []
    try:
        llvm_cov, llvm_profdata = find_llvm_tools()
    except RuntimeError as exc:
        return CoverageSets(
            reachable=set(), observed=set(),
            llvm_cov="", llvm_profdata="",
            total_functions=0, covered_functions=0, errors=[str(exc)],
        )

    if not Path(profraw).is_file():
        return CoverageSets(
            reachable=set(), observed=set(),
            llvm_cov=llvm_cov, llvm_profdata=llvm_profdata,
            total_functions=0, covered_functions=0,
            errors=[f"profraw missing: {profraw}"],
        )

    profdata = Path(profraw).with_suffix(".profdata")
    merge = subprocess.run(
        [llvm_profdata, "merge", str(profraw), "-o", str(profdata)],
        capture_output=True, text=True, timeout=timeout_s,
    )
    if merge.returncode != 0 or not profdata.is_file():
        errors.append(
            f"profdata merge exit {merge.returncode}: {merge.stderr[-300:]}"
        )
        return CoverageSets(
            reachable=set(), observed=set(),
            llvm_cov=llvm_cov, llvm_profdata=llvm_profdata,
            total_functions=0, covered_functions=0, errors=errors,
        )

    proc = subprocess.run(
        [llvm_cov, "export", f"-instr-profile={profdata}", str(binary)],
        capture_output=True, text=True, timeout=timeout_s,
    )
    if proc.returncode != 0:
        errors.append(f"llvm-cov export exit {proc.returncode}: {proc.stderr[-300:]}")
        return CoverageSets(
            reachable=set(), observed=set(),
            llvm_cov=llvm_cov, llvm_profdata=llvm_profdata,
            total_functions=0, covered_functions=0, errors=errors,
        )

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        errors.append(f"llvm-cov output not JSON: {exc}")
        return CoverageSets(
            reachable=set(), observed=set(),
            llvm_cov=llvm_cov, llvm_profdata=llvm_profdata,
            total_functions=0, covered_functions=0, errors=errors,
        )

    reachable, observed = _parse_export(data, allowed_basenames)
    return CoverageSets(
        reachable=reachable,
        observed=observed,
        llvm_cov=llvm_cov,
        llvm_profdata=llvm_profdata,
        total_functions=len(reachable),
        covered_functions=len(observed),
        errors=errors,
    )


def _main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description=(
        "Collect clang source-based coverage sets from an instrumented fuzz "
        "binary + its .profraw, and print JSON ready for reachable_gap."
    ))
    parser.add_argument("--binary", type=Path, required=True,
                        help="coverage-instrumented fuzz binary")
    parser.add_argument("--profraw", type=Path, required=True,
                        help=".profraw written at runtime (LLVM_PROFILE_FILE)")
    parser.add_argument("--allow", default="",
                        help="comma-separated source basenames to scope to "
                             "(e.g. chmd.c,lzx.c); empty = keep all")
    args = parser.parse_args(argv)

    allowed = {b for b in (s.strip() for s in args.allow.split(",")) if b}
    cs = collect_gap_sets(
        binary=args.binary, profraw=args.profraw,
        allowed_basenames=allowed or None,
    )
    out = {
        "llvm_cov": cs.llvm_cov,
        "llvm_profdata": cs.llvm_profdata,
        "total_functions": cs.total_functions,
        "covered_functions": cs.covered_functions,
        "coverage_ratio": round(cs.coverage_ratio, 4),
        "reachable": sorted(cs.reachable),
        "observed": sorted(cs.observed),
        "errors": cs.errors,
    }
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if not cs.errors else 1


if __name__ == "__main__":
    raise SystemExit(_main())
