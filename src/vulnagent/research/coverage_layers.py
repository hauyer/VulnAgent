"""W4 / R5: three-layer coverage separation + target-vs-harness split + honest
states + build-identity gating.

The historical ``episode_runner`` dump labelled EVERY instrumented function from
``llvm-cov export`` as ``reachable``. That is wrong: those are the *instrumented
universe* (everything the coverage binary compiled in), NOT the functions
statically reachable from the harness entry. This module separates the three
layers that Fuzz Introspector keeps distinct:

* ``instrumented_universe`` -- every function present in the coverage binary
  (header-only libs, runtime, harness wrapper, dead code, ...).
* ``static_reachable`` -- functions reachable from the declared harness entry(s)
  per the ProgramIndex static call facts. This may be a subset of the universe.
* ``dynamic_observed`` -- functions actually executed by this run's profiles.

It also splits ``dynamic_observed`` by provenance:

* ``target_observed``  -- observed functions living in the target source tree.
* ``harness_observed``  -- observed functions living ONLY in the generated
  harness file or in the sanitizer/libFuzzer runtime. When observed coverage is
  entirely the harness wrapper, the target was NOT effectively tested.

R5 additions:

* A :class:`CoverageIdentity` (build/source/binary/harness/corpus hashes). Two
  rounds may be diffed only when their identities agree; a cross-build diff is
  refused loudly instead of subtracting ft/edge sets from different binaries.
* An empty / missing / corrupt coverage blob lands in ``unavailable``/``error``
  -- never in ``ok`` with zero coverage. A genuinely measured 0 stays ``ok``.
* ``target_coverage_rate`` uses ONLY the statically-reachable target functions as
  its denominator; harness/runtime functions are excluded by construction.
* :func:`target_coverage_gain` counts new target edges between two rounds and
  never credits harness/runtime growth.

Pure, no I/O.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

__all__ = [
    "CoverageLayers",
    "CoverageIdentity",
    "classify_layers",
    "recompute_layers",
    "recompute_round_layers",
    "observed_provenance",
    "identity_from_cov_blob",
    "target_coverage_gain",
]


class CoverageState:
    """The three honest coverage measurement states (W4.5 / R5.4)."""

    OK = "ok"                    # llvm-cov ran and produced real numbers (could legitimately be 0)
    ERROR = "error"              # tool ran but output was malformed / failed / identity mismatch
    UNAVAILABLE = "unavailable"  # no coverage binary / no profile / empty blob -> unknown, NOT zero
    MISSING = "missing"          # caller never asked for coverage at all

    ALL = frozenset({OK, ERROR, UNAVAILABLE, MISSING})


@dataclass(frozen=True, slots=True)
class CoverageIdentity:
    """Build/source/binary identity of one coverage measurement.

    Build-family fields determine whether measurements can be compared. Profile
    and corpus fields identify one measurement, so they are expected to change
    when the same build is replayed against a new corpus snapshot.

    F2: ``profile_hash`` (merged .profdata) and ``corpus_id``/``corpus_hash``
    bind the exact profile bytes and corpus snapshot the numbers came from.
    """

    build_hash: str = ""
    source_hash: str = ""
    binary_hash: str = ""
    harness_hash: str = ""
    profile_hash: str = ""
    corpus_id: str = ""
    corpus_hash: str = ""

    def is_identified(self) -> bool:
        return bool(
            self.build_hash or self.source_hash or self.binary_hash
            or self.profile_hash
        )

    def comparable_with(self, other: "CoverageIdentity") -> bool:
        for a, b in (
            (self.build_hash, other.build_hash),
            (self.source_hash, other.source_hash),
            (self.binary_hash, other.binary_hash),
            (self.harness_hash, other.harness_hash),
        ):
            if a and b and a != b:
                return False
        return True

    def same_measurement(self, other: "CoverageIdentity") -> bool:
        """Return whether profile/corpus identities also match exactly."""
        return self.comparable_with(other) and all(
            not a or not b or a == b
            for a, b in (
                (self.profile_hash, other.profile_hash),
                (self.corpus_id, other.corpus_id),
                (self.corpus_hash, other.corpus_hash),
            )
        )

    def to_dict(self) -> dict[str, str]:
        """Project identity; missing fields are the literal string ``unknown``
        so the report can never render them as an empty 0%.
        """
        return {
            "build_hash": self.build_hash or "unknown",
            "source_hash": self.source_hash or "unknown",
            "binary_hash": self.binary_hash or "unknown",
            "harness_hash": self.harness_hash or "unknown",
            "profile_hash": self.profile_hash or "unknown",
            "corpus_id": self.corpus_id or "unknown",
            "corpus_hash": self.corpus_hash or "unknown",
        }


def identity_from_cov_blob(cov_sets: object) -> CoverageIdentity:
    """Extract the coverage measurement identity from a saved cov_sets blob."""
    if not isinstance(cov_sets, dict):
        return CoverageIdentity()
    ident = cov_sets.get("identity")
    if not isinstance(ident, dict):
        ident = cov_sets
    return CoverageIdentity(
        build_hash=str(ident.get("build_hash") or ident.get("build_id") or ""),
        source_hash=str(ident.get("source_hash") or ""),
        binary_hash=str(ident.get("binary_hash") or ident.get("binary_id") or ""),
        harness_hash=str(ident.get("harness_hash") or ""),
        profile_hash=str(
            ident.get("profile_hash")
            or ident.get("profdata_hash")
            or ident.get("profraw_hash")
            or ""
        ),
        corpus_id=str(ident.get("corpus_id") or ""),
        corpus_hash=str(ident.get("corpus_hash") or ""),
    )


@dataclass(frozen=True, slots=True)
class CoverageLayers:
    """Three coverage layers split by provenance, with an honest state.

    F2: a third bucket ``dep_observed`` separates third-party / vendored
    dependency functions from the generated harness wrapper and the target
    source tree. Anything explicitly under a known dependency root lands there,
    so it can never inflate target coverage.
    """

    status: str
    instrumented_universe: frozenset[str]
    static_reachable: frozenset[str]
    dynamic_observed: frozenset[str]
    #: observed functions proven to live in the target source tree.
    target_observed: frozenset[str] = frozenset()
    #: observed functions living only in the generated harness wrapper/runtime.
    harness_observed: frozenset[str] = frozenset()
    #: observed functions living in third-party / vendored dependencies.
    dep_observed: frozenset[str] = frozenset()
    #: human-readable reason for an error/unavailable state ("" on ok).
    reason: str = ""
    #: build/source/binary identity this measurement was taken under.
    identity: dict = field(default_factory=dict)

    @property
    def target_effectively_tested(self) -> bool | None:
        """Whether measured coverage proves that target code was exercised.

        ``False`` is reserved for a valid coverage measurement with no observed
        target functions. If the coverage layer is unavailable or invalid,
        target execution is unknown; treating that state as ``False`` can
        incorrectly trigger harness rewrites or stop a productive fuzz run.
        """
        if self.status != CoverageState.OK:
            return None
        return bool(self.target_observed)

    @property
    def reachable_but_not_observed(self) -> frozenset[str] | None:
        """Static-reachable functions not hit by a valid coverage run.

        ``None`` means the dynamic observation is unavailable or static facts
        cannot be joined to the current instrumented binary; an empty set is
        reserved for a valid measurement with no uncovered reachable functions.
        """
        if self.status != CoverageState.OK:
            return None
        if not self.static_reachable:
            return frozenset()
        measured_reachable = self.static_reachable & self.instrumented_universe
        if not measured_reachable:
            return None
        return measured_reachable - self.dynamic_observed

    @property
    def target_reachable_hit(self) -> frozenset[str]:
        """Target functions that are BOTH statically reachable AND observed."""
        return self.target_observed & self.static_reachable

    @property
    def target_coverage_rate(self) -> float | None:
        """Fraction of the statically-reachable target functions that were hit.

        The denominator is ONLY the statically-reachable target set -- harness
        wrapper and runtime functions are never counted. ``None`` when the
        static set is empty, cannot be joined to the current instrumented
        binary, or cannot be attributed to observed target code. Unknown,
        unavailable, and error states are never reported as 0.0.
        """
        if self.status != CoverageState.OK:
            return None
        if not self.static_reachable:
            return None
        measured_reachable = self.static_reachable & self.instrumented_universe
        if not measured_reachable:
            return None
        target_reachable_hit = self.target_reachable_hit & measured_reachable
        if self.target_observed and not target_reachable_hit:
            return None
        return len(target_reachable_hit) / len(measured_reachable)

    @property
    def is_known_zero(self) -> bool:
        """A genuinely measured, legitimately-empty observation (NOT unknown)."""
        return self.status == CoverageState.OK and not self.dynamic_observed

    def to_dict(self) -> dict[str, object]:
        rate = self.target_coverage_rate
        measured = self.status == CoverageState.OK
        reachable_gap = self.reachable_but_not_observed
        return {
            "status": self.status,
            "reason": self.reason,
            "identity": dict(self.identity),
            "instrumented_universe": sorted(self.instrumented_universe),
            "static_reachable": sorted(self.static_reachable),
            "dynamic_observed": sorted(self.dynamic_observed),
            "target_observed": sorted(self.target_observed),
            "harness_observed": sorted(self.harness_observed),
            "dep_observed": sorted(self.dep_observed),
            "target_reachable_hit": sorted(self.target_reachable_hit),
            "target_coverage_rate": rate,
            "counts": {
                "instrumented_universe": len(self.instrumented_universe) if measured else None,
                "static_reachable": len(self.static_reachable) if measured else None,
                "dynamic_observed": len(self.dynamic_observed) if measured else None,
                "target_observed": len(self.target_observed) if measured else None,
                "harness_observed": len(self.harness_observed) if measured else None,
                "dep_observed": len(self.dep_observed) if measured else None,
                "target_reachable_hit": len(self.target_reachable_hit) if measured else None,
            },
            "target_effectively_tested": self.target_effectively_tested,
            "reachable_not_observed": (
                sorted(reachable_gap) if reachable_gap is not None else None
            ),
        }


def observed_provenance(
    observed_by_file: dict[str, str],
    *,
    harness_file_names: frozenset[str],
    target_file_roots: frozenset[str],
    dep_file_roots: frozenset[str] = frozenset(),
) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """Split observed function names into (target, harness, dep).

    ``observed_by_file`` maps function name -> its source file basename / path as
    recorded by llvm-cov. A function whose file matches a generated harness file
    name is harness-only; a function whose file is under a target source root
    counts as target; a function under an explicit dependency root (vendored
    third-party / system include) lands in the dep bucket. Anything we cannot
    place defaults to target (conservative), EXCEPT a bare harness entry symbol
    such as ``LLVMFuzzerTestOneInput`` which is always harness, and anything
    outside a known target root that is ALSO not under a dep root (sanitizer /
    libFuzzer runtime) which is routed to the harness bucket.
    """
    target: set[str] = set()
    harness: set[str] = set()
    dep: set[str] = set()
    harness_symbols = {"LLVMFuzzerTestOneInput", "LLVMFuzzerInitialize"}
    for fn, src in observed_by_file.items():
        base = src.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        if fn in harness_symbols:
            harness.add(fn)
            continue
        if base in harness_file_names:
            harness.add(fn)
            continue
        # F2: dep roots are checked BEFORE target roots because vendored
        # third-party code typically lives as a subdirectory of the source
        # tree (e.g. src/third_party/zlib). A path that matches a dep root
        # must never be credited to the target even if it also contains a
        # generic target root substring.
        if dep_file_roots and any(
            root and root in src for root in dep_file_roots
        ):
            dep.add(fn)
            continue
        if target_file_roots and any(
            root and root in src for root in target_file_roots
        ):
            target.add(fn)
            continue
        # Not under target roots, not the harness, not a known dep root:
        # treat as harness/runtime wrapper (do NOT credit it to the target).
        harness.add(fn)
    return frozenset(target), frozenset(harness), frozenset(dep)


def classify_layers(
    *,
    status: str,
    instrumented: set[str] | frozenset[str],
    observed_by_file: dict[str, str],
    static_reachable: set[str] | frozenset[str] | None,
    harness_file_names: frozenset[str] = frozenset(),
    target_file_roots: frozenset[str] = frozenset(),
    dep_file_roots: frozenset[str] = frozenset(),
    reason: str = "",
    identity: dict | None = None,
) -> CoverageLayers:
    """Assemble the three-layer report from raw llvm-cov + static facts."""
    dyn = frozenset(observed_by_file.keys())
    ident = dict(identity or {})
    if status != CoverageState.OK:
        # Honest non-OK states carry empty observed sets and unknown layers;
        # they are NEVER silently treated as "0 coverage of everything".
        return CoverageLayers(
            status=status,
            instrumented_universe=frozenset(instrumented),
            static_reachable=frozenset(static_reachable or ()),
            dynamic_observed=frozenset(),
            reason=reason,
            identity=ident,
        )
    target_obs, harness_obs, dep_obs = observed_provenance(
        observed_by_file,
        harness_file_names=harness_file_names,
        target_file_roots=target_file_roots,
        dep_file_roots=dep_file_roots,
    )
    return CoverageLayers(
        status=status,
        instrumented_universe=frozenset(instrumented),
        static_reachable=frozenset(static_reachable or ()),
        dynamic_observed=dyn,
        target_observed=target_obs,
        harness_observed=harness_obs,
        dep_observed=dep_obs,
        reason=reason,
        identity=ident,
    )


def recompute_layers(
    cov_sets: dict,
    *,
    static_reachable: set[str] | frozenset[str] | None,
    harness_file_names: frozenset[str] = frozenset(),
    target_file_roots: frozenset[str] = frozenset(),
    dep_file_roots: frozenset[str] = frozenset(),
) -> CoverageLayers:
    """Recompute the layers from a SAVED cov_sets blob (reproducibility).

    R5.4: an empty blob (``{}``), a missing ``status``, or a corrupt blob lands
    in ``unavailable``/``error`` -- never ``ok`` with fabricated zero coverage.
    A genuinely measured run carries ``status="ok"``.
    """
    if not isinstance(cov_sets, dict):
        return CoverageLayers(
            CoverageState.ERROR, frozenset(),
            frozenset(static_reachable or ()), frozenset(),
            reason="cov_sets blob is not a dict",
        )
    status = cov_sets.get("status")
    if status is None:
        # No measurement marker at all: empty/blank blob -> unknown, not OK.
        return CoverageLayers(
            CoverageState.UNAVAILABLE, frozenset(),
            frozenset(static_reachable or ()), frozenset(),
            reason="no coverage status in blob (empty/missing measurement)",
        )
    if status == "unavailable":
        return CoverageLayers(
            CoverageState.UNAVAILABLE, frozenset(),
            frozenset(static_reachable or ()), frozenset(),
            reason=str(cov_sets.get("reason") or "coverage unavailable"),
        )
    if status == "error":
        return CoverageLayers(
            CoverageState.ERROR, frozenset(),
            frozenset(static_reachable or ()), frozenset(),
            reason=str(cov_sets.get("reason") or "coverage tool error"),
        )

    instrumented_raw = cov_sets.get("instrumented")
    if not isinstance(instrumented_raw, list):
        # Explicit OK but malformed: do NOT fabricate an empty universe.
        return CoverageLayers(
            CoverageState.ERROR, frozenset(),
            frozenset(static_reachable or ()), frozenset(),
            reason="ok status but 'instrumented' is not a list",
        )
    instrumented = {n for n in instrumented_raw if isinstance(n, str)}
    detail = cov_sets.get("observed_detail") or []
    observed_by_file: dict[str, str] = {}
    for item in detail:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            observed_by_file[item["name"]] = str(item.get("filename", ""))
    ident = identity_from_cov_blob(cov_sets)
    return classify_layers(
        status=CoverageState.OK,
        instrumented=instrumented,
        observed_by_file=observed_by_file,
        static_reachable=static_reachable,
        harness_file_names=harness_file_names,
        target_file_roots=target_file_roots,
        dep_file_roots=dep_file_roots,
        identity=ident.to_dict(),
    )


def recompute_round_layers(
    cov_sets: dict,
    *,
    static_reachable: set[str] | frozenset[str] | None,
    harness_file_names: frozenset[str] = frozenset(),
    target_file_roots: frozenset[str] = frozenset(),
    dep_file_roots: frozenset[str] = frozenset(),
    expected_identity: CoverageIdentity | None = None,
) -> CoverageLayers:
    """R5.3: recompute layers for ONE round's corpus snapshot, gated by identity.

    The blob must carry the build/source/binary identity of the coverage binary
    that measured THIS round. When ``expected_identity`` is supplied:

    * a blob with NO identity at all -> ERROR (we cannot confirm it is the same
      build, so we refuse to compare);
    * a blob whose identity disagrees on build/source/binary/harness -> ERROR
      (cross-build comparison rejected, even if the ft/edge numbers look comparable).

    Otherwise the result is the same as :func:`recompute_layers`, with the
    measured identity attached.
    """
    base = recompute_layers(
        cov_sets,
        static_reachable=static_reachable,
        harness_file_names=harness_file_names,
        target_file_roots=target_file_roots,
        dep_file_roots=dep_file_roots,
    )
    if expected_identity is None:
        return base
    if base.status != CoverageState.OK:
        return base
    ident = identity_from_cov_blob(cov_sets)
    if not ident.is_identified():
        return replace(
            base,
            status=CoverageState.ERROR,
            reason="coverage identity missing; refusing to compare across unknown builds",
        )
    if not ident.comparable_with(expected_identity):
        return replace(
            base,
            status=CoverageState.ERROR,
            reason=(
                "coverage identity mismatch: build/source/binary/harness changed; "
                "cross-build comparison rejected"
            ),
        )
    return base


def target_coverage_gain(
    before: CoverageLayers,
    after: CoverageLayers,
) -> frozenset[str]:
    """R5.5: new TARGET edges between two rounds, harness/runtime excluded.

    Only functions in the statically-reachable target denominator count, and
    only those observed in ``after`` but not in ``before``. Harness-wrapper and
    sanitizer/libFuzzer-runtime growth never enters ``target_observed``, so it
    can never inflate the gain. Returns empty frozenset when either side is not
    a real OK measurement.
    """
    if before.status != CoverageState.OK or after.status != CoverageState.OK:
        return frozenset()
    reachable = after.static_reachable
    before_target = before.target_observed & reachable
    after_target = after.target_observed & reachable
    return frozenset(after_target - before_target)
