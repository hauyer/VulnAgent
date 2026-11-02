"""Stage F / guide 3.F.1: layered program facts per stable call site.

Fuzz Introspector keeps three populations separate: what is *declared* in the
headers, what is *statically reachable* from the harness entry, and what was
*dynamically hit* by a run's profiles. The old research code could collapse
them: a function present in the coverage binary was labelled "reachable", and a
hypothesis treated every declared entry as if it shared one resolved
``reach_chain``.

This module binds one :class:`CallsiteFact` per stable callsite id with the
three layers as DELIBERATELY SEPARATE fields:

* ``declared`` -- whether the enclosing function is itself a declared public
  entry API (shortest conceivable control path); ``None`` means basename
  collisions prevent a reliable match;
* ``static_reachable`` -- the enclosing function is in the static-reachable set
  derived from the ProgramIndex / ProgramMap call graph. ``None`` means the
  static facts could not decide it -- never a guessed ``False``;
* ``dynamic_hit`` -- the enclosing function was observed by this run's
  coverage profiles. ``None`` means no coverage measurement exists for this
  build (missing/unavailable/error) -- never "covered nothing";
* ``path_resolved`` -- an explicit entry -> callsite path is known. When it is
  ``False`` the control path stays ``unknown``; hypotheses must not pretend it
  resolved.

Pure, no I/O. Research-internal only; the frozen public contracts are untouched.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Iterable

__all__ = ["CallsiteFact", "build_callsite_facts", "short_fn_name"]


def short_fn_name(name: str) -> str:
    """Normalize a coverage / call-graph function name to its short identifier.

    Matches the convention used by ``run_observation`` and the coverage layers:
    take the last ``::`` component, strip an argument list. A name we cannot
    normalize yields ``""`` (matched against nothing, never guessed).
    """
    if not isinstance(name, str):
        return ""
    n = name.strip()
    n = n.split("(", 1)[0]
    n = n.split("::")[-1].rsplit(".", 1)[-1].strip()
    return n


def _canonical_function_name(name: str) -> str:
    """Remove a parameter list while preserving module/class qualification."""
    if not isinstance(name, str):
        return ""
    return name.strip().split("(", 1)[0].strip()


def _normalized_source_path(path: str) -> str:
    """Normalize separators and redundant components without losing identity."""
    value = str(path or "").strip().replace("\\", "/")
    if len(value) >= 2 and value[1] == ":":
        value = value[2:]
    return str(PurePosixPath(value)) if value else ""


def _observed_file_identity(filename: str, source_files: set[str]) -> str | None:
    """Resolve an LLVM filename to one ProgramIndex source file, if possible."""
    observed = _normalized_source_path(filename).lstrip("/")
    if not observed:
        return None
    matches = {
        source_file for source_file in source_files
        if observed == source_file.lstrip("/")
        or observed.endswith("/" + source_file.lstrip("/"))
        or source_file.lstrip("/").endswith("/" + observed)
    }
    return next(iter(matches)) if len(matches) == 1 else None


@dataclass(frozen=True, slots=True)
class CallsiteFact:
    """One stable call site with its three separate reachability layers."""

    callsite_id: str
    file: str
    line: int | None
    callee: str
    enclosing_function: str
    #: Layer 1: enclosing function is a declared public entry API.
    declared: bool | None
    #: Layer 2: in the statically-reachable set. None = static facts unknown.
    static_reachable: bool | None
    #: Layer 3: dynamically observed this run. None = no measurement.
    dynamic_hit: bool | None
    #: An explicit entry -> callsite control path is known.
    path_resolved: bool
    #: Honest explanation when a layer is unknown rather than decided.
    unknown_reason: str = ""
    #: Precision of dynamic evidence. Current LLVM export supports function
    #: hits only; region and mechanism observations remain explicitly unknown.
    dynamic_precision: str = "unknown"
    region_hit: bool | None = None
    mechanism_observed: bool | None = None

    @property
    def is_danger_site(self) -> bool:
        """True when this fact names a concrete dangerous callee."""
        return bool(self.callee)

    def to_dict(self) -> dict:
        return {
            "callsite_id": self.callsite_id,
            "file": self.file,
            "line": self.line,
            "callee": self.callee,
            "enclosing_function": self.enclosing_function,
            "declared": self.declared,
            "static_reachable": self.static_reachable,
            "dynamic_hit": self.dynamic_hit,
            "dynamic_precision": self.dynamic_precision,
            "region_hit": self.region_hit,
            "mechanism_observed": self.mechanism_observed,
            "path_resolved": self.path_resolved,
            "unknown_reason": self.unknown_reason,
        }


def _name_match(
    name: str,
    names,
    *,
    ambiguous_short_names: set[str],
    ambiguous_function_names: set[str],
) -> bool | None:
    """Match a program function without guessing across basename collisions.

    Exact / qualification-preserving matches remain usable only when that
    symbol identifies one ProgramIndex function. A short-name fallback is only
    valid when the basename identifies one function; otherwise return
    ``None`` so callers preserve unknown.
    """
    canonical = _canonical_function_name(name)
    if not canonical:
        return False
    canonical_names = {
        _canonical_function_name(candidate) for candidate in names
        if isinstance(candidate, str)
    }
    if canonical in canonical_names:
        return None if canonical in ambiguous_function_names else True
    short = short_fn_name(canonical)
    if not short:
        return False
    candidate_shorts = {
        short_fn_name(candidate) for candidate in canonical_names
    }
    if short not in candidate_shorts:
        return False
    # A positive exact identity remains trustworthy above, but a missing
    # peer is not a measured negative when names in the input may mix short
    # and qualified forms. Keep that case unknown until file identity or
    # another explicit relation resolves it.
    if short in ambiguous_short_names:
        return None
    return True


def _observed_match(
    ref,
    observed_names: set[str],
    observed_detail: Iterable[dict] | None,
    *,
    source_files: set[str],
    identities_by_file_short: dict[tuple[str, str], set[str]],
    ambiguous_short_names: set[str],
    ambiguous_function_names: set[str],
) -> tuple[bool | None, bool]:
    """Attribute a function hit using LLVM file details when they disambiguate.

    The returned bool marks a filename-based attribution. Bare or unresolved
    symbols fall back to the conservative name matcher.
    """
    if observed_detail is None:
        return (
            _name_match(
                ref.enclosing_function,
                observed_names,
                ambiguous_short_names=ambiguous_short_names,
                ambiguous_function_names=ambiguous_function_names,
            ),
            False,
        )

    target_function = _canonical_function_name(ref.enclosing_function)
    target_short = short_fn_name(target_function)
    target_file = _normalized_source_path(ref.file).lstrip("/")
    relevant: list[tuple[str, str | None, bool | None]] = []
    for item in observed_detail:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            continue
        observed_name = _canonical_function_name(item["name"])
        if short_fn_name(observed_name) != target_short:
            continue
        resolved_file = _observed_file_identity(
            str(item.get("filename") or ""), source_files,
        )
        name_match = _name_match(
            target_function,
            {observed_name},
            ambiguous_short_names=ambiguous_short_names,
            ambiguous_function_names=ambiguous_function_names,
        )
        relevant.append((observed_name, resolved_file, name_match))

    if not relevant:
        return (
            _name_match(
                target_function,
                observed_names,
                ambiguous_short_names=ambiguous_short_names,
                ambiguous_function_names=ambiguous_function_names,
            ),
            False,
        )

    file_hits = [filename for _, filename, _ in relevant if filename == target_file]
    if file_hits:
        # Filename attribution is sufficient only if it identifies one
        # ProgramIndex function in that file. It resolves same-short functions
        # across files while preserving namespace/overload ambiguity inside a
        # single file.
        file_identities = identities_by_file_short.get(
            (target_file, target_short), set(),
        )
        if len(file_identities) == 1:
            return True, True
        exact_matches = [name_match for _, _, name_match in relevant if name_match is True]
        if exact_matches:
            return True, True
        return None, True

    resolved_other_files = [
        filename for _, filename, _ in relevant
        if filename is not None and filename != target_file
    ]
    unresolved_file = any(filename is None for _, filename, _ in relevant)
    if resolved_other_files and not unresolved_file:
        return False, True

    # A qualified LLVM symbol can still be exact even when its filename is an
    # absolute path that ProgramIndex cannot map back to the snapshot.
    matched = _name_match(
        target_function,
        {name for name, _, _ in relevant},
        ambiguous_short_names=ambiguous_short_names,
        ambiguous_function_names=ambiguous_function_names,
    )
    return matched, False


def build_callsite_facts(
    program_index,
    *,
    static_reachable,
    observed,
    observed_detail: Iterable[dict] | None = None,
    coverage_state: str = "missing",
) -> tuple[CallsiteFact, ...]:
    """Assemble layered facts for every concrete call site in the ProgramIndex.

    Args:
        program_index: a
            :class:`~vulnagent.research.program_index.ProgramIndex`.
        static_reachable: iterable of function names the static call graph
            says is reachable from the declared harness entry(s). ``None`` /
            empty + an explicit flag below means the static set itself is
            unknown.
        observed: iterable of function names the run's coverage profiles hit.
        coverage_state: the coverage measurement state
            (``coverage_layers.CoverageState``). Anything other than ``ok``
            keeps ``dynamic_hit=None`` -- a missing/error/unavailable profile
            is unknown, NEVER a measured 0.
    """
    declared_names = set(program_index.entry_api_names or ())
    static_set = set(static_reachable or ())
    observed_set = set(observed or ())
    source_files = {
        _normalized_source_path(ref.file).lstrip("/")
        for ref in program_index.call_sites
        if _normalized_source_path(ref.file)
    }
    static_known = bool(static_set)
    declared_names_by_short: dict[str, set[str]] = defaultdict(set)
    identities_by_short: dict[str, set[tuple[str, str]]] = defaultdict(set)
    identities_by_file_short: dict[tuple[str, str], set[str]] = defaultdict(set)
    files_by_function: dict[str, set[str]] = defaultdict(set)
    for ref in program_index.call_sites:
        function_name = _canonical_function_name(ref.enclosing_function)
        short = short_fn_name(function_name)
        if short:
            # The same unqualified symbol in separate files can still name
            # unrelated functions. Repeated callsites within one function are
            # one identity, so they do not create a false collision.
            identities_by_short[short].add((str(ref.file), function_name))
            normalized_file = _normalized_source_path(ref.file).lstrip("/")
            identities_by_file_short[(normalized_file, short)].add(function_name)
            files_by_function[function_name].add(str(ref.file))
    for name in declared_names:
        function_name = _canonical_function_name(name)
        short = short_fn_name(function_name)
        if short:
            # A public header declaration commonly has the short C symbol
            # (``parse``) while the source map carries a qualified name
            # (``src.archive.parse``). Those are two spellings of one symbol,
            # not two possible implementations. Keep declaration aliases
            # separate from implementation identities when testing ambiguity.
            declared_names_by_short[short].add(function_name)
    ambiguous_short_names = {
        short for short in identities_by_short.keys() | declared_names_by_short.keys()
        if (
            len(identities_by_short.get(short, ())) > 1
            or len(declared_names_by_short.get(short, ())) > 1
        )
    }
    ambiguous_function_names = {
        name for name, files in files_by_function.items() if len(files) > 1
    }

    facts: list[CallsiteFact] = []
    for ref in program_index.call_sites:
        enc = ref.enclosing_function or ""
        declared = _name_match(
            enc, declared_names,
            ambiguous_short_names=ambiguous_short_names,
            ambiguous_function_names=ambiguous_function_names,
        )

        if static_known:
            static_reach = _name_match(
                enc, static_set,
                ambiguous_short_names=ambiguous_short_names,
                ambiguous_function_names=ambiguous_function_names,
            )
            static_reason = (
                f"static function-name attribution ambiguous for {short_fn_name(enc)!r}"
                if static_reach is None else ""
            )
        else:
            static_reach = None
            static_reason = "static call graph decided nothing for this function"

        dyn_ambiguous = False
        if coverage_state == "ok":
            dyn, dyn_by_file = _observed_match(
                ref,
                observed_set,
                observed_detail,
                source_files=source_files,
                identities_by_file_short=identities_by_file_short,
                ambiguous_short_names=ambiguous_short_names,
                ambiguous_function_names=ambiguous_function_names,
            )
            dyn_ambiguous = dyn is None
            dyn_reason = (
                f"dynamic function-name attribution ambiguous for {short_fn_name(enc)!r}"
                if dyn is None else ""
            )
        else:
            dyn = None
            dyn_reason = (
                f"coverage measurement state={coverage_state}: dynamic hit unknown, "
                "not a measured zero"
            )

        path_resolved = getattr(ref, "path_resolved", None)
        if path_resolved is None:
            # Fallback for refs that only carry the raw path tuple (TargetRef
            # exposes it as a property; simple fakes expose the attribute).
            path_resolved = bool(getattr(ref, "entry_to_callsite_path", ()))
        unknown_parts = [r for r in (static_reason, dyn_reason) if r]
        if declared is None:
            unknown_parts.append(
                f"declared-entry attribution ambiguous for {short_fn_name(enc)!r}"
            )
        if not path_resolved:
            unknown_parts.append(
                "entry->callsite control path unresolved (indirect/wrapper); "
                "kept unknown, not assumed"
            )

        facts.append(CallsiteFact(
            callsite_id=ref.stable_callsite_id,
            file=ref.file,
            line=ref.line,
            callee=ref.callee_name,
            enclosing_function=enc,
            declared=declared,
            static_reachable=static_reach,
            dynamic_hit=dyn,
            path_resolved=path_resolved,
            unknown_reason="; ".join(unknown_parts),
            dynamic_precision=(
                "file_attributed_function_hit" if dyn is True and dyn_by_file else
                "ambiguous_symbol" if dyn_ambiguous else
                "function_hit" if dyn is True else
                "unreached" if dyn is False else "unknown"
            ),
            region_hit=None,
            mechanism_observed=None,
        ))
    return tuple(facts)
