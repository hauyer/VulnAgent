"""W4: three-layer coverage separation + target-vs-harness split + honest states.

The historical ``episode_runner`` dump labelled EVERY instrumented function from
``llvm-cov export`` as ``reachable``. That is wrong (P0-3 / W4.1): those are the
*instrumented universe* (everything the coverage binary compiled in), NOT the
functions statically reachable from the harness entry. This module separates the
three layers that Fuzz Introspector keeps distinct:

* ``instrumented_universe`` -- every function present in the coverage binary
  (header-only libs, runtime, harness wrapper, dead code, ...).
* ``static_reachable`` -- functions reachable from the declared harness entry(s)
  per the ProgramIndex static call facts. This may be a subset of the universe.
* ``dynamic_observed`` -- functions actually executed by this run's profiles.

It also splits ``dynamic_observed`` by provenance:

* ``target_observed``  -- observed functions living in the target source tree.
* ``harness_observed``  -- observed functions living ONLY in the generated
  harness file. When observed coverage is entirely the harness wrapper, the
  target was NOT effectively tested, and a seed gate must not claim target gain.

Coverage STATES are honest (W4.5): a measured 0, a tool failure (``error``) and
a missing measurement (``unavailable``/``missing``) are three different things;
unknown is never filled in as 0, and a count of 0 never proves the target was hit.

Pure, no I/O. The recompute entry :func:`recompute_layers` takes the saved
cov_sets blob + the saved static-reachable set and re-derives the same layers,
so coverage numbers are always reproducible from persisted artifacts.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = [
    "CoverageLayers",
    "classify_layers",
    "recompute_layers",
    "observed_provenance",
]


class CoverageState:
    """The three honest coverage measurement states (W4.5)."""

    OK = "ok"                    # llvm-cov ran and produced real numbers (could legitimately be 0)
    ERROR = "error"              # tool ran but output was malformed / failed
    UNAVAILABLE = "unavailable"  # no coverage binary / no profile -> unknown, NOT zero
    MISSING = "missing"          # caller never asked for coverage at all

    ALL = frozenset({OK, ERROR, UNAVAILABLE, MISSING})


@dataclass(frozen=True, slots=True)
class CoverageLayers:
    """Three coverage layers split by provenance, with an honest state."""

    status: str
    instrumented_universe: frozenset[str]
    static_reachable: frozenset[str]
    dynamic_observed: frozenset[str]
    #: observed functions proven to live in the target source tree.
    target_observed: frozenset[str] = frozenset()
    #: observed functions living only in the generated harness wrapper.
    harness_observed: frozenset[str] = frozenset()

    @property
    def target_effectively_tested(self) -> bool:
        """True only when at least one TARGET function was dynamically hit.

        Observed coverage that is purely the harness wrapper means the target
        was never exercised -- a seed gate must not use it as target gain.
        """
        return bool(self.target_observed)

    @property
    def reachable_but_not_observed(self) -> frozenset[str]:
        """Static-reachable functions this run never triggered (the gap)."""
        return self.static_reachable - self.dynamic_observed

    @property
    def is_known_zero(self) -> bool:
        """A genuinely measured, legitimately-empty observation (NOT unknown)."""
        return self.status == CoverageState.OK and not self.dynamic_observed

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "instrumented_universe": sorted(self.instrumented_universe),
            "static_reachable": sorted(self.static_reachable),
            "dynamic_observed": sorted(self.dynamic_observed),
            "target_observed": sorted(self.target_observed),
            "harness_observed": sorted(self.harness_observed),
            "counts": {
                "instrumented_universe": len(self.instrumented_universe),
                "static_reachable": len(self.static_reachable),
                "dynamic_observed": len(self.dynamic_observed),
                "target_observed": len(self.target_observed),
                "harness_observed": len(self.harness_observed),
            },
            "target_effectively_tested": self.target_effectively_tested,
            "reachable_not_observed": sorted(self.reachable_but_not_observed),
        }


def observed_provenance(
    observed_by_file: dict[str, str],
    *,
    harness_file_names: frozenset[str],
    target_file_roots: frozenset[str],
) -> tuple[frozenset[str], frozenset[str]]:
    """Split observed function names into (target_observed, harness_observed).

    ``observed_by_file`` maps function name -> its source file basename / path as
    recorded by llvm-cov. A function whose file matches a generated harness file
    name is harness-only; a function whose file is under a target source root
    (or does not match the harness) counts as target. Anything we cannot place
    defaults to target (conservative: we would rather flag "tested" than silently
    drop a real hit), EXCEPT a bare harness entry symbol such as
    ``LLVMFuzzerTestOneInput`` which is always harness.
    """
    target: set[str] = set()
    harness: set[str] = set()
    harness_symbols = {"LLVMFuzzerTestOneInput", "LLVMFuzzerInitialize"}
    for fn, src in observed_by_file.items():
        base = src.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        if fn in harness_symbols:
            harness.add(fn)
            continue
        if base in harness_file_names:
            harness.add(fn)
            continue
        if target_file_roots and not any(
            root and root in src for root in target_file_roots
        ):
            # File not under any known target root and not the harness: treat as
            # harness/runtime wrapper (do NOT credit it to the target).
            harness.add(fn)
            continue
        target.add(fn)
    return frozenset(target), frozenset(harness)


def classify_layers(
    *,
    status: str,
    instrumented: set[str] | frozenset[str],
    observed_by_file: dict[str, str],
    static_reachable: set[str] | frozenset[str] | None,
    harness_file_names: frozenset[str] = frozenset(),
    target_file_roots: frozenset[str] = frozenset(),
) -> CoverageLayers:
    """Assemble the three-layer report from raw llvm-cov + static facts.

    Args:
        status: one of :class:`CoverageState`.
        instrumented: every function in the coverage binary (the universe).
        observed_by_file: observed (count>0) function name -> source file.
        static_reachable: function names reachable from entries per ProgramIndex.
        harness_file_names: basenames of the generated harness C file(s).
        target_file_roots: path fragments that mark a file as target source.
    """
    dyn = frozenset(observed_by_file.keys())
    if status != CoverageState.OK:
        # Honest non-OK states carry empty observed sets and unknown layers;
        # they are NEVER silently treated as "0 coverage of everything".
        return CoverageLayers(
            status=status,
            instrumented_universe=frozenset(instrumented),
            static_reachable=frozenset(static_reachable or ()),
            dynamic_observed=frozenset(),
        )
    target_obs, harness_obs = observed_provenance(
        observed_by_file,
        harness_file_names=harness_file_names,
        target_file_roots=target_file_roots,
    )
    return CoverageLayers(
        status=status,
        instrumented_universe=frozenset(instrumented),
        static_reachable=frozenset(static_reachable or ()),
        dynamic_observed=dyn,
        target_observed=target_obs,
        harness_observed=harness_obs,
    )


def recompute_layers(
    cov_sets: dict,
    *,
    static_reachable: set[str] | frozenset[str] | None,
    harness_file_names: frozenset[str] = frozenset(),
    target_file_roots: frozenset[str] = frozenset(),
) -> CoverageLayers:
    """W4.6: recompute the layers from a SAVED cov_sets blob (reproducibility).

    The saved blob is the ``cov_sets.json`` produced by ``build_cov_sets_cmd``
    (instrumented / observed_detail / metrics). This is the recompute entry:
    coverage numbers always come back the same from the persisted profile +
    static reach set.
    """
    if not isinstance(cov_sets, dict):
        return CoverageLayers(CoverageState.ERROR, frozenset(), frozenset(static_reachable or ()), frozenset())
    if cov_sets.get("status") == "unavailable":
        return CoverageLayers(
            CoverageState.UNAVAILABLE, frozenset(), frozenset(static_reachable or ()), frozenset()
        )
    instrumented = {n for n in cov_sets.get("instrumented", []) if isinstance(n, str)}
    detail = cov_sets.get("observed_detail") or []
    observed_by_file: dict[str, str] = {}
    for item in detail:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            observed_by_file[item["name"]] = str(item.get("filename", ""))
    return classify_layers(
        status=CoverageState.OK,
        instrumented=instrumented,
        observed_by_file=observed_by_file,
        static_reachable=static_reachable,
        harness_file_names=harness_file_names,
        target_file_roots=target_file_roots,
    )
