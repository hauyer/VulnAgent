"""Stage P0-4: structured ExperimentSpec (roadmap 2026-10-14 P0-4).

A hypothesis used to end at "run fuzzing, see what crashes". P0-4 requires
every hypothesis to produce a concrete, checkable experiment: which callsite,
what input strategy, whether the harness actually invokes the target API, what
observation to expect, which sanitizer, and what would refute it.

Crucially: if the harness does NOT call the target API, the spec is marked
``untestable`` — the run must not be logged as "tested", and long fuzzing
must not be laundered as evidence.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Protocol

from vulnagent.research.hypothesis import Hypothesis

__all__ = [
    "ExperimentSpec",
    "build_experiment_spec",
    "ExperimentObservation",
    "locate_target",
    "run_spec",
]

#: Deterministic readiness states (WP3). Only READY permits a run.
STATUS_READY = "ready"
STATUS_UNTESTABLE = "untestable"
STATUS_UNKNOWN = "unknown"
STATUS_ENV_BLOCKED = "environment_blocked"


class CallsiteLookup(Protocol):
    """Read-only lookup port for the task's authoritative callsite registry."""

    def lookup_by_id(self, callsite_id: str) -> object | None: ...


@dataclass(frozen=True, slots=True)
class ExperimentSpec:
    """One checkable experiment derived from a hypothesis."""

    hypothesis_id: str
    target_callsite_id: str
    input_strategy: str  # grammar_valid | api_sequence | size_partition | arbitrary_bytes
    harness_calls_target: bool
    expected_observation: str
    expected_sanitizer: str
    falsification_condition: str
    evidence_refs: tuple[str, ...]
    budget_estimate: dict
    status: str  # ready | untestable | unknown | environment_blocked
    #: WP3 fields: source snapshot identity, entry reachability evidence,
    #: input recipe reference and constraints, the predicate under test,
    #: and how to classify a failure.
    source_snapshot_id: str = ""
    entry_reach_evidence: tuple[str, ...] = ()
    input_recipe: dict = field(default_factory=dict)
    input_constraints: tuple[str, ...] = ()
    predicate: str = ""
    failure_classification: str = ""

    @property
    def is_testable(self) -> bool:
        """Only a READY spec may reach a runner."""
        return self.status == STATUS_READY


def build_experiment_spec(
    hypothesis: Hypothesis,
    *,
    target_callsite_id: str,
    harness_calls_target: bool,
    input_strategy: str = "grammar_valid",
    expected_sanitizer: str = "address-sanitizer",
    evidence_refs: tuple[str, ...] = (),
    budget_estimate: dict | None = None,
    source_snapshot_id: str = "",
    entry_reach_evidence: tuple[str, ...] = (),
    input_recipe: dict | None = None,
    input_constraints: tuple[str, ...] = (),
    predicate: str = "",
    environment_ready: bool = True,
    target_located: bool = True,
) -> ExperimentSpec:
    """Derive an ExperimentSpec from a hypothesis.

    Deterministic readiness gate (WP3):
      * environment not ready (toolchain / sandbox missing) ->
        ``environment_blocked``;
      * harness does not call the target API -> ``untestable``;
      * target call site not located -> ``unknown``;
      * otherwise -> ``ready``.
    Only a READY spec may be executed; the rest are never logged as "tested".
    """
    recipe = input_recipe or {}
    common = dict(
        hypothesis_id=hypothesis.hypothesis_id,
        target_callsite_id=target_callsite_id,
        input_strategy=input_strategy,
        harness_calls_target=harness_calls_target,
        expected_sanitizer=expected_sanitizer,
        falsification_condition=hypothesis.falsification,
        evidence_refs=evidence_refs,
        budget_estimate=budget_estimate or {},
        source_snapshot_id=source_snapshot_id,
        entry_reach_evidence=entry_reach_evidence,
        input_recipe=recipe,
        input_constraints=input_constraints,
        predicate=predicate or f"mechanism at {hypothesis.target_sink} is triggered",
    )
    if not environment_ready:
        return ExperimentSpec(
            **common, expected_observation="",
            failure_classification="environment_failure",
            status=STATUS_ENV_BLOCKED,
        )
    if not harness_calls_target:
        return ExperimentSpec(
            **common, expected_observation="",
            failure_classification="harness_does_not_call_target",
            status=STATUS_UNTESTABLE,
        )
    if not target_located or not target_callsite_id:
        return ExperimentSpec(
            **common, expected_observation="",
            failure_classification="target_callsite_unlocated",
            status=STATUS_UNKNOWN,
        )
    return ExperimentSpec(
        **common,
        expected_observation=(
            f"expect to reach {hypothesis.target_sink} and observe a fault"
        ),
        failure_classification="",
        status=STATUS_READY,
    )


def locate_target(
    program_map,
    *,
    symbol: str = "",
    file: str = "",
    line: int = 0,
    callsite_id: str = "",
    registry=None,
) -> dict:
    """Resolve a symbol name / file:line / CallSite ID to a unified target
    reference (WP3 positioning adapter).

    Returns ``{status, callsite_id, symbol, file, line}`` where status is
    ``resolved`` for a unique match, ``ambiguous`` for several, or
    ``unresolved`` when nothing matches -- never a guessed identity.

    Batch B (course guide §4.B): file:line resolves through the
    :class:`CallSiteRegistry` so a model-emitted locator lands on the SAME
    stable call-site id the discovery layer registered. The old path rebuilt
    the call-site list per single symbol, which (with ordinal ids) changed
    the id; ids are now a pure function of the source facts, and the registry
    is reused instead of recomputed. ``registry`` may be passed in; when
    omitted one is built from the program map.
    """
    from vulnagent.research.call_site import (
        build_call_site_registry,
        extract_call_sites,
    )
    from vulnagent.research.hypothesis_generator import DANGEROUS

    if registry is None:
        registry = build_call_site_registry(program_map, DANGEROUS)

    # Explicit CallSite ID match first (authoritative).
    if callsite_id:
        ref = registry.lookup_by_id(callsite_id)
        if ref is not None:
            return {
                "status": "resolved", "callsite_id": ref.stable_callsite_id,
                "symbol": ref.enclosing_function or symbol,
                "file": ref.file, "line": ref.line or 0,
            }
        # A callsite_id was given but not found -> it is not located.
        return {
            "status": "unresolved", "callsite_id": callsite_id,
            "symbol": symbol, "file": file, "line": line,
        }

    # file:line resolution via the registry (Batch B). An indirect entry
    # that reaches this site through a wrapper leaves the path unresolved;
    # the registry reports ambiguous rather than guessing when a line holds
    # more than one site.
    if file and line:
        reg_status = registry.resolve_status(file, line)
        if reg_status == "resolved":
            ref = registry.resolve(file, line)
            return {
                "status": "resolved", "callsite_id": ref.stable_callsite_id,
                "symbol": ref.enclosing_function or symbol,
                "file": ref.file, "line": ref.line or 0,
            }
        if reg_status == "ambiguous":
            return {
                "status": "ambiguous", "callsite_id": "",
                "symbol": symbol, "file": file, "line": line,
            }
        # reg_status == "unresolved": fall through to symbol matching.

    # Symbol fallback: match precise AST call facts for the requested symbol.
    # Ids are stable, so filtering by one symbol no longer relocates sites.
    danger = {symbol} if symbol else set()
    sites = extract_call_sites(program_map, danger) if danger else ()

    located = [
        cs for cs in sites
        if cs.resolution_status == "resolved"
        and (not file or cs.file == file)
        and (not line or cs.line == line)
    ]
    if len(located) == 1:
        cs = located[0]
        return {
            "status": "resolved", "callsite_id": cs.site_id,
            "symbol": cs.enclosing_symbol or symbol, "file": cs.file,
            "line": cs.line or 0,
        }
    if len(located) > 1:
        return {
            "status": "ambiguous", "callsite_id": "",
            "symbol": symbol, "file": file, "line": line,
        }

    sym_matches = [
        s for s in program_map.symbols
        if (symbol and (s.qualified_name == symbol or s.name == symbol))
        and (not file or s.file == file)
    ]
    if line and len(sym_matches) > 1:
        at_line = [s for s in sym_matches if s.line_start <= line <= s.line_end]
        sym_matches = at_line or sym_matches
    if len(sym_matches) == 1:
        s = sym_matches[0]
        return {
            "status": "resolved", "callsite_id": "",
            "symbol": s.qualified_name or s.name, "file": s.file,
            "line": line or s.line_start,
        }
    if len(sym_matches) > 1:
        return {
            "status": "ambiguous", "callsite_id": "",
            "symbol": symbol, "file": file, "line": line,
        }
    return {
        "status": "unresolved", "callsite_id": "",
        "symbol": symbol, "file": file, "line": line,
    }


@dataclass(frozen=True, slots=True)
class ExperimentObservation:
    """What actually happened, separated from "the engine ran" (WP3).

    Each causal layer is observed independently: the harness entry was
    reached, the target call site was reached, the vulnerable condition was
    met, and the observed mechanism matched the hypothesis. A run that
    executes but never reaches the call site is NOT a tested hypothesis.
    """

    executed: bool
    entry_reached: bool | None = None
    callsite_reached: bool | None = None
    condition_met: bool | None = None
    mechanism_matched: bool | None = None
    exit_code: int = 0
    signature: str | None = None
    environment_failure: bool = False
    #: The shared Task budget could not safely start this local experiment.
    budget_deferred: bool = False
    # Labels the episode: "hypothesis_test" (enters the evidence chain) or
    # "exploratory" (no anchored entry, never promoted to a confirmed finding).
    run_class: str = "hypothesis_test"

    @property
    def hypothesis_tested(self) -> bool:
        """True only when the call site was actually reached and the
        mechanism was observed (matched or clearly contradicted)."""
        return bool(
            self.executed and self.callsite_reached
            and self.mechanism_matched is not None
        )


def run_spec(
    spec: ExperimentSpec,
    runner,
    *,
    callsite_registry: Mapping[str, str] | CallsiteLookup | None = None,
    run_class: str = "hypothesis_test",
):
    """Execution gate (WP3): a non-READY spec is never sent to a runner.

    Returns the runner's observation for a READY spec, or a skipped marker
    for every other state -- the run is never laundered as "tested".

    Every executable READY spec must carry a non-empty stable call-site ID.
    ``callsite_registry`` may be a legacy ``callsite_id -> status`` mapping or
    the task's read-only registry (an object with ``lookup_by_id``). A mapping
    must mark the ID ``resolved``. A registry object must return the same stable
    ID from the same non-empty source snapshot as the spec. Every other result
    is skipped rather than executed.

    ``run_class`` labels the episode: ``hypothesis_test`` (default, enters the
    evidence chain) or ``exploratory`` (no hypothesis/entry anchor, never
    promoted to a confirmed finding).
    """
    if not spec.is_testable:
        return ExperimentObservation(
            executed=False,
            environment_failure=spec.status == STATUS_ENV_BLOCKED,
            run_class=run_class,
        )
    # Second gate: even a READY spec must carry a stable callsite ID; otherwise
    # it cannot be anchored to a target location or treated as a hypothesis test.
    if not spec.target_callsite_id:
        return ExperimentObservation(
            executed=False, environment_failure=False, run_class=run_class,
        )
    if callsite_registry is not None:
        if isinstance(callsite_registry, Mapping):
            resolved = (
                callsite_registry.get(spec.target_callsite_id, "unknown")
                == "resolved"
            )
        else:
            lookup = getattr(callsite_registry, "lookup_by_id", None)
            try:
                ref = lookup(spec.target_callsite_id) if callable(lookup) else None
            except Exception:
                ref = None
            resolved = bool(
                ref is not None
                and getattr(ref, "stable_callsite_id", None)
                    == spec.target_callsite_id
                and spec.source_snapshot_id
                and getattr(ref, "source_snapshot_id", None)
                    == spec.source_snapshot_id
            )
        if not resolved:
            return ExperimentObservation(
                executed=False,
                environment_failure=False,
                run_class=run_class,
            )
    observation = runner(spec)
    # Tag the observation with its run class so exploratory runs can never be
    # reported as hypothesis-tested.
    return replace(observation, run_class=run_class)
