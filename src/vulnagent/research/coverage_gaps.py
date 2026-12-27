"""Coverage-gap feedback and multi-generation evolution for the LLM seed loop.

Honest data-source reality (documented 2026-10-15):

The container fuzz pipeline (libFuzzer + sanitizer build) currently surfaces
*aggregate* coverage numbers only: the ``cov: N ft: M`` pulses and the
``stat::`` summary lines parsed by ``vulnagent.harness.libfuzzer_cov``. There
is NO function-level coverage map wired into the loop — no llvm-cov JSON, no
sancov symbol report. We therefore DO NOT fabricate per-function uncovered
lists. Two honest proxies are used instead:

1. **FT-based saturation signal**: current feature count vs. the running
   maximum and the recent growth rate. "Coverage is flat at ft=X with growth
   below threshold" is itself the gap fed back to the LLM.
2. **Corpus lineage**: which seed directories have already been fed back, so
   the generator is told what input classes already exist instead of blindly
   re-producing valid documents.

If a real per-function coverage report IS later attached to the fuzz manifest
under ``function_coverage`` (a list of ``{"name": str, "covered": bool}``) or
an ``llvm_cov``-style block, :func:`extract_uncovered_functions` uses it
directly. Until that block exists, ``uncovered_functions`` stays ``[]`` and no
placeholder names are invented.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

__all__ = [
    "CoverageGapSummary",
    "GenerationRecord",
    "EvolutionContext",
    "demangle",
    "extract_uncovered_functions",
    "filter_uncovered_for_llm",
    "summarize_gap",
]


#: Substrings that mark a symbol as a harness-only accessor / mutator /
#: serializer. The fuzz harness drives the parser via a small entry surface
#: (Parse/Load/Feed) — it does NOT call getters, setters, printers, destructors,
#: or tree walkers directly. Those uncovered symbols can never be reached by
#: newly synthesized inputs, so naming them in the LLM prompt just wastes
#: context and misdirects generation. This is a NAME-BASED HEURISTIC, not a
#: precise call graph; if call-graph reachability data is later wired in, it
#: should replace this list.
_HARNESS_ONLY_SUBSTR = (
    "Get", "Set", "Print", "Duplicate", "Init", "Destroy", "Delete",
    "Create", "as_", "Writer", "Walker",
    "xml_writer", "xml_tree_walker",
    "getAttribute", "setAttribute", "findChild", "appendChild",
)

#: Maximum number of uncovered symbols we dump into a single LLM feedback
#: block. A 7B model truncates (unterminated string literal, 0/N pass AST
#- parsing) when handed hundreds of mangled names; 15 readable targets is
#: enough to steer generation without blowing the context window.
MAX_UNCOVERED_IN_FEEDBACK = 15


def demangle(name: str) -> str:
    """Best-effort Itanium C++ mangled-name demangler.

    ``llvm-cov export`` against a Clang build surfaces mangled symbols
    (e.g. ``_ZNK4pugi13xml_attribute6as_intEi``) when the object files were
    built without ``-g``/codeview and no external demangler is wired into the
    container. Feeding those raw to the LLM is useless (the model has no idea
    what ``_ZNK4pugi...`` means) and the accessor filter below cannot match
    ``as_int`` inside the mangled blob.

    We prefer a pure-Python approach so the loop has no new system
    dependency. ``cxxfilt`` would be the obvious choice but it is NOT in the
    venv and the task forbids ``pip install`` for this fix; instead we ship a
    small Itanium-ABI heuristic that covers the common nested-function form:

      * strip the leading ``_Z``;
      * if the next char is ``N`` (nested name), consume it and any leading
        ``K``/``R``/``V`` qualifiers (const/&/volatile on ``this``);
      * repeatedly read ``<decimal-length><identifier>`` chunks;
      * stop at the terminating ``E`` (end of nested name) or when the byte
        no longer starts a length-prefixed chunk;
      * join the collected identifiers with ``::``.

    Limitations (honest): this does NOT demangle template arguments, return
    types, exception specifications, vendored ``_ZNSt...`` STL internals, or
    call the system ``c++filt``. It is deliberately narrow — enough to turn
    ``_ZNK4pugi13xml_attribute6as_intEi`` into
    ``pugi::xml_attribute::as_int`` so the accessor filter can fire and the LLM
    sees a readable name. Anything we cannot parse is returned unchanged, so
    non-mangled / already-demangled names pass through untouched.
    """
    if not isinstance(name, str) or not name.startswith("_Z"):
        return name
    s = name[2:]
    parts: list[str] = []

    if s.startswith("N"):
        s = s[1:]
        # this-qualifiers: K=const, R=&, V=volatile, O=&& (rvalue ref)
        while s and s[0] in ("K", "R", "V", "O"):
            s = s[1:]

    i = 0
    while i < len(s):
        # Read the length prefix: a run of decimal digits.
        j = i
        while j < len(s) and s[j].isdigit():
            j += 1
        if j == i:
            break  # no length prefix -> not a nested/flat identifier we know
        try:
            length = int(s[i:j])
        except ValueError:
            break
        ident = s[j:j + length]
        if len(ident) != length or not ident:
            break
        parts.append(ident)
        s = s[j + length:]
        # After one identifier in a nested context, 'E' closes the nested
        # name; everything after is the argument-type encoding we ignore.
        if s.startswith("E"):
            break
        # If the next byte is not a digit, we've fallen into the argument
        # encoding (e.g. 'i' for int, 'P' for pointer) — stop.
        if s and not s[0].isdigit():
            break

    if not parts:
        return name
    return "::".join(parts)


def filter_uncovered_for_llm(names: list[str] | tuple[str, ...]) -> list[str]:
    """Drop harness-only accessors / printers / serializers from an uncovered list.

    This is a COARSE name-based filter, not a precise call-graph reachability
    analysis. The fuzz harness drives the parser through a tiny entry surface
    (Parse / Load / Feed); it never calls getters, setters, printers,
    destructors, or tree walkers directly. Naming those uncovered symbols in
    the LLM prompt misdirects generation toward inputs that cannot reach them.

    Mangled Itanium C++ symbols (``_Z...``) are demangled first via
    :func:`demangle`, so ``_ZNK4pugi13xml_attribute6as_intEi`` becomes
    ``pugi::xml_attribute::as_int`` and the ``as_`` / ``Get`` / ``Set`` rules
    fire on the readable spelling. The list RETURNED to the caller is the
    demangled spelling, not the mangled blob — the LLM should never see
    ``_ZNK4pugi...``.

    Rules:
      * Demangle every input; filter on the demangled spelling.
      * Keep names that look like parser / lexer / state-machine / error paths
        (i.e. do NOT contain any of :data:`_HARNESS_ONLY_SUBSTR`).
      * Keep the parser entry itself (``*Parse*`` / ``*Load*`` / ``*Feed*``) —
        the heuristic above never strips those because none of the dropped
        substrings match them.
      * If the filter would empty the list, DEGRADE to returning the demangled
        original list verbatim — never hand the LLM an empty target set when
        we started with a non-empty one.

    The function is order-preserving and de-duplicated.
    """
    if not names:
        return []
    # Demangle once up-front so both the accessor rules and the LLM-facing
    # list see readable names.
    demangled: list[str] = []
    for n in names:
        if not isinstance(n, str):
            continue
        demangled.append(demangle(n))

    kept: list[str] = []
    seen: set[str] = set()
    for n in demangled:
        if any(bad in n for bad in _HARNESS_ONLY_SUBSTR):
            continue
        if n not in seen:
            seen.add(n)
            kept.append(n)
    if not kept:
        # Degrade: do not feed an empty target set back to the LLM.
        return list(demangled)
    return kept


# ---------------------------------------------------------------------------
# coverage-gap extraction (pure; no container, no fuzz)
# ---------------------------------------------------------------------------


def _ft_from_report(report: dict) -> int | None:
    """Pull the libFuzzer feature/edge count out of a fuzz manifest dict.

    Mirrors the tolerant extraction in run_llm_seed_loop so the gap summary
    works on whatever shape the track actually emits. Never raises on a
    missing or malformed report.
    """
    fuzz = report.get("fuzz", {}) if isinstance(report, dict) else {}
    if isinstance(fuzz, dict):
        for key in ("ft", "edge_coverage", "features", "cov"):
            v = fuzz.get(key)
            if isinstance(v, (int, float)):
                return int(v)
    if isinstance(report, dict):
        for key in ("ft", "cov"):
            v = report.get(key)
            if isinstance(v, (int, float)):
                return int(v)
    return None


def extract_uncovered_functions(report: dict) -> list[str]:
    """Return uncovered function names from a manifest, if such data exists.

    Supported (optional) manifest shapes — anything else yields ``[]``:

    * ``{"function_coverage": [{"name": "...", "covered": bool}, ...]}``
    * ``{"functions": [{"name": "...", "covered": bool}]}``
    * ``{"llvm_cov": {"uncovered": ["...", ...]}}`` (already-resolved list)

    This is intentionally strict: if the fuzz run did not emit function-level
    coverage, we say so by returning an empty list rather than guessing.
    """
    if not isinstance(report, dict):
        return []
    names: list[str] = []

    block = report.get("function_coverage") or report.get("functions")
    if isinstance(block, list):
        for entry in block:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            covered = entry.get("covered")
            if isinstance(name, str) and isinstance(covered, bool) and not covered:
                names.append(name)

    llvm = report.get("llvm_cov")
    if isinstance(llvm, dict):
        raw = llvm.get("uncovered")
        if isinstance(raw, list):
            names.extend(str(n) for n in raw if isinstance(n, str))

    # De-duplicate while preserving order.
    seen: set[str] = set()
    out: list[str] = []
    for n in names:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


@dataclass(frozen=True, slots=True)
class CoverageGapSummary:
    """What the LLM should know about where coverage is stuck.

    ``uncovered_functions`` is empty unless a real function-level report was
    present in the manifest (see module docstring for the honest proxy note).
    """

    current_ft: int | None
    running_max_ft: int | None
    recent_growth_pct: float | None
    saturated: bool
    uncovered_functions: tuple[str, ...]
    corpus_dirs: tuple[str, ...]

    def as_feedback_note(self) -> str:
        """One-line human/machine note describing the saturation state."""
        if self.current_ft is None:
            return "feature count unavailable this episode; treat coverage as unknown."
        if self.running_max_ft and self.running_max_ft > 0:
            growth = (
                f"{self.recent_growth_pct * 100:.2f}%"
                if self.recent_growth_pct is not None
                else "n/a"
            )
            state = "saturated" if self.saturated else "still growing"
            return (
                f"edge features = {self.current_ft} (running max "
                f"{self.running_max_ft}), recent growth {growth} — {state}."
            )
        return f"edge features = {self.current_ft}."


def summarize_gap(
    report: dict,
    ft_series: list[int | None],
    corpus_dirs: list[Path | str] | None = None,
) -> CoverageGapSummary:
    """Build the coverage-gap proxy from a fuzz report and the ft history.

    Parameters
    ----------
    report:
        The manifest dict returned by one container fuzz episode.
    ft_series:
        Feature counts from prior episodes in this run (oldest first); the
        caller's current episode ft is read from ``report``.
    corpus_dirs:
        Seed directories already fed into the fuzz corpus, used to tell the
        generator what input classes already exist.
    """
    current_ft = _ft_from_report(report)
    prior = [v for v in ft_series if isinstance(v, int)]
    running_max = max(prior) if prior else None
    growth: float | None = None
    if current_ft is not None and running_max and running_max > 0:
        growth = (current_ft - running_max) / running_max
    # "Saturated" here means the current count is at (or barely above) the
    # running max — i.e. no new edge territory this episode.
    saturated = (
        current_ft is not None
        and running_max is not None
        and growth is not None
        and growth <= 0.02
    )
    uncovered = tuple(extract_uncovered_functions(report))
    corpus = tuple(str(Path(d)) for d in (corpus_dirs or []))
    return CoverageGapSummary(
        current_ft=current_ft,
        running_max_ft=running_max,
        recent_growth_pct=growth,
        saturated=saturated,
        uncovered_functions=uncovered,
        corpus_dirs=corpus,
    )


# ---------------------------------------------------------------------------
# multi-generation evolution memory
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class GenerationRecord:
    """Outcome of one LLM-seed generation round."""

    generation: int
    generator_label: str
    n_seeds: int
    survived: bool
    baseline_ft: int | None
    probe_ft: int | None
    uncovered_functions: tuple[str, ...] = field(default_factory=tuple)
    note: str = ""

    @property
    def ft_delta(self) -> int | None:
        if self.baseline_ft is None or self.probe_ft is None:
            return None
        return self.probe_ft - self.baseline_ft

    def to_dict(self) -> dict:
        return {
            "generation": self.generation,
            "generator_label": self.generator_label,
            "n_seeds": self.n_seeds,
            "survived": self.survived,
            "baseline_ft": self.baseline_ft,
            "probe_ft": self.probe_ft,
            "ft_delta": self.ft_delta,
            "uncovered_functions": list(self.uncovered_functions),
            "note": self.note,
        }


class EvolutionContext:
    """Accumulates generation history and renders it as LLM feedback.

    The rendered context tells the next generator:

    * how coverage is currently moving (saturation state);
    * which uncovered function areas exist, when real data is available;
    * what every prior generation tried, whether its seeds survived, and how
      much edge movement that produced — so the model iterates instead of
      cold-starting.
    """

    def __init__(self) -> None:
        self._records: list[GenerationRecord] = []

    def add(self, record: GenerationRecord) -> None:
        self._records.append(record)

    @property
    def records(self) -> list[GenerationRecord]:
        return list(self._records)

    def uncovered_functions(self) -> list[str]:
        """Union of areas reported uncovered across all prior generations."""
        seen: set[str] = set()
        out: list[str] = []
        for rec in self._records:
            for name in rec.uncovered_functions:
                if name not in seen:
                    seen.add(name)
                    out.append(name)
        return out

    def render_feedback(self, gap: CoverageGapSummary | None = None) -> str:
        """Render the feedback block injected into the next LLM prompt.

        Returns an empty string when there is nothing to say (no records and
        no gap), which keeps existing prompt behavior unchanged for runs that
        never stall twice.
        """
        lines: list[str] = []

        if gap is not None:
            lines.append(f"COVERAGE STATUS: {gap.as_feedback_note()}")
            targets = list(gap.uncovered_functions) or self.uncovered_functions()
            if targets:
                # Demangle accessor filtering already handles mangled names;
                # then sort alphabetically and truncate to a small top-N so a
                # 7B model does not get fed hundreds of symbols and truncate
                # its own output (unterminated string literal, 0/N AST pass).
                filtered = filter_uncovered_for_llm(targets)
                if not filtered:
                    # filter already degrades internally, but guard anyway:
                    # fall back to demangling the raw list before truncation.
                    filtered = [demangle(t) for t in targets if isinstance(t, str)]
                top = sorted(set(filtered))[:MAX_UNCOVERED_IN_FEEDBACK]
                lines.append(
                    "UNCOVERED/UNDER-EXPLORED AREAS (aim new inputs at these "
                    "rather than re-emitting already-valid documents; "
                    f"top {len(top)} of {len(filtered)} kept after "
                    "accessor filtering):"
                )
                for name in top:
                    lines.append(f"  - {name}")
            else:
                lines.append(
                    "No per-function coverage map is available yet; aim for "
                    "edge combinations the current corpus has not reached "
                    "(rare branches, malformed tails, deep/long alternations)."
                )

        if self._records:
            lines.append(
                "GENERATION HISTORY (survived batches already cover their input "
                "class — vary away from them; rejected batches produced no new "
                "edge and are known dead ends):"
            )
            for rec in self._records:
                delta = rec.ft_delta
                delta_s = (
                    f"ft {rec.baseline_ft} -> {rec.probe_ft} "
                    f"(delta {delta:+d})"
                    if delta is not None
                    else f"ft {rec.baseline_ft} -> {rec.probe_ft}"
                )
                verdict = "SURVIVED" if rec.survived else "REJECTED"
                lines.append(
                    f"  gen{rec.generation} [{rec.generator_label}]: "
                    f"{rec.n_seeds} seeds, {delta_s} — {verdict}."
                )
            lines.append(
                "GUIDANCE: iterate on the feedback above; do not re-emit a "
                "batch identical to a prior survived one."
            )

        return "\n".join(lines)
