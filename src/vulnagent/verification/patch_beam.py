"""Top-2 beam incremental patch search with root-cause scope classification.

This module is the reusable policy layer for Stage-2 patch repair.  It does not
execute containers or call models itself: callers inject a generator callback
and an evaluator callback, so the same engine drives ARVO containers and local
C-source targets.  Every branch is a full cumulative unified diff against the
pristine source; the engine only chooses what to evaluate and how to rank the
results.

Safety / evidence boundaries:
* ranking never upgrades a verdict: it only orders evaluator-reported fields;
* duplicate patches and duplicate build identities are collapsed explicitly;
* a failed branch never overwrites a strictly better beam state.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from vulnagent.research.program_graph import build_program_graph

__all__ = [
    "RootCauseScope",
    "StrategyBranch",
    "orthogonal_strategies",
    "classify_root_cause_scope",
    "PatchBeamCandidate",
    "PatchBeamEvaluation",
    "PatchBeamResult",
    "PatchBeamEngine",
]

_ASAN_FRAME_RE = re.compile(r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+([A-Za-z_][A-Za-z0-9_$.]*)\s+([^\s:]+):")
_HARNESS_HINTS = ("fuzzer", "fuzz", "harness", "test_", "test-", "driver")


@dataclass(frozen=True, slots=True)
class RootCauseScope:
    """Deterministic boundary decision: library fault vs harness fault."""

    scope: str  # "library" | "harness" | "unknown"
    fault_symbol: str = ""
    fault_file: str = ""
    harness_files: tuple[str, ...] = ()
    build_files: tuple[str, ...] = ()
    evidence: tuple[str, ...] = ()

    @property
    def fault_in_harness(self) -> bool:
        return self.scope == "harness"

    @property
    def fault_in_library(self) -> bool:
        return self.scope == "library"

    def as_dict(self) -> dict[str, Any]:
        return {
            "scope": self.scope,
            "fault_symbol": self.fault_symbol,
            "fault_file": self.fault_file,
            "harness_files": list(self.harness_files),
            "build_files": list(self.build_files),
            "evidence": list(self.evidence),
        }


@dataclass(frozen=True, slots=True)
class StrategyBranch:
    """One bounded repair strategy branch for Top-2 beam expansion."""

    name: str
    prompt: str
    target_signals: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "prompt": self.prompt,
            "target_signals": list(self.target_signals),
        }


def _norm(path: str) -> str:
    value = str(path or "").replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    return value


def _is_harness_path(path: str) -> bool:
    low = _norm(path).lower()
    if not low:
        return False
    parts = low.split("/")
    name = parts[-1]
    if any(part in {"tests", "test", "fuzz", "fuzzing", "fuzzer", "harness"} for part in parts[:-1]):
        return True
    return any(hint in name for hint in _HARNESS_HINTS)


def classify_root_cause_scope(
    source_root: str | Path,
    *,
    crash_log: str = "",
    fault_location: str = "",
    harness_files: Sequence[str] = (),
    build_files: Sequence[str] = (),
) -> RootCauseScope:
    """Classify whether the crash's first user frame is library or harness.

    ``fault_location`` is an already-observed upstream classification (for
    example from a crash-scope audit) and takes precedence; otherwise the ASan
    stack is mapped onto ``MultiLangProgramGraph`` symbols and harness path
    conventions.  When neither yields a confident answer the scope is
    ``"unknown"`` instead of guessing.
    """
    harness = tuple(_norm(item) for item in harness_files if _norm(item))
    build = tuple(_norm(item) for item in build_files if _norm(item))
    if fault_location in {"library", "harness"}:
        return RootCauseScope(
            scope=fault_location,
            harness_files=harness,
            build_files=build,
            evidence=(f"upstream fault_location={fault_location}",),
        )
    stack_frames: list[tuple[str, str]] = []
    for match in _ASAN_FRAME_RE.finditer(str(crash_log or "")):
        symbol = match.group(1).strip("$")
        path = _norm(match.group(2))
        if symbol and path:
            stack_frames.append((symbol, path))
    evidence: list[str] = []
    for symbol, path in stack_frames[:12]:
        if path in harness or _is_harness_path(path):
            evidence.append(f"asan_frame={symbol}@{path} harness_path=true")
            return RootCauseScope(
                scope="harness",
                fault_symbol=symbol,
                fault_file=path,
                harness_files=harness,
                build_files=build,
                evidence=tuple(evidence),
            )
        evidence.append(f"asan_frame={symbol}@{path}")
    # Fall back to matching stack symbols in the program graph; if the first
    # matched symbol is not in a harness path it is library code.
    matched_file = ""
    matched_symbol = ""
    try:
        root = Path(source_root)
        if root.is_dir() and stack_frames:
            graph = build_program_graph(root, max_files=900, include_tests=True)
            by_name: dict[str, list[str]] = {}
            for node_id, data in graph.graph.nodes(data=True):
                by_name.setdefault(str(data.get("name") or ""), []).append(
                    str(data.get("file") or "")
                )
            for symbol, path in stack_frames[:12]:
                for candidate_file in by_name.get(symbol, []):
                    if candidate_file == path or _norm(candidate_file).endswith(path.split("/")[-1]):
                        matched_file = _norm(candidate_file)
                        matched_symbol = symbol
                        break
                if matched_file:
                    break
    except Exception as exc:  # noqa: BLE001 - classification is advisory
        evidence.append(f"graph_error={type(exc).__name__}: {exc}")
    if matched_file:
        scope = "harness" if (
            matched_file in harness or _is_harness_path(matched_file)
        ) else "library"
        evidence.append(f"graph_match={matched_symbol}@{matched_file}")
        return RootCauseScope(
            scope=scope,
            fault_symbol=matched_symbol,
            fault_file=matched_file,
            harness_files=harness,
            build_files=build,
            evidence=tuple(evidence),
        )
    if stack_frames:
        symbol, path = stack_frames[0]
        scope = "harness" if (path in harness or _is_harness_path(path)) else "library"
        evidence.append("fallback=first_asan_frame")
        return RootCauseScope(
            scope=scope,
            fault_symbol=symbol,
            fault_file=path,
            harness_files=harness,
            build_files=build,
            evidence=tuple(evidence),
        )
    # No stack: harness-only build context can still identify a harness fault,
    # but without evidence we keep unknown rather than guessing.
    if harness and not any(not _is_harness_path(item) for item in harness):
        return RootCauseScope(
            scope="unknown",
            harness_files=harness,
            build_files=build,
            evidence=("no_asan_frame", "harness_files_only"),
        )
    return RootCauseScope(
        scope="unknown",
        harness_files=harness,
        build_files=build,
        evidence=("no_asan_frame",),
    )


def orthogonal_strategies(
    *,
    failure_kind: str,
    has_incremental_base: bool = False,
) -> tuple[StrategyBranch, ...]:
    """Return the two orthogonal strategies for leak/coverage-collapse repair."""
    kind = str(failure_kind or "").lower()
    if kind in {"leak", "leak_detected", "memory_leak", "lsan_leak"}:
        return (
            StrategyBranch(
                name="lsan_ownership_lifetime",
                prompt=(
                    "Fix the reported LSan Direct/Indirect leak by repairing the "
                    "allocation ownership or lock lifetime along the allocation "
                    "stack; preserve every allocation that callers still use and "
                    "do not delete existing free() calls."
                ),
                target_signals=("LeakSanitizer", "Direct leak", "Indirect leak"),
            ),
            StrategyBranch(
                name="entry_boundary_validation",
                prompt=(
                    "Fix the leak by adding a minimal input/format boundary check "
                    "at the parser entry before allocating; reject malformed or "
                    "oversized inputs early without disabling normal paths."
                ),
                target_signals=("parse", "entry", "boundary", "validate"),
            ),
        )
    if kind in {"coverage_collapsed", "ft_collapsed", "coverage_drop", "regression_gate_failed"}:
        return (
            StrategyBranch(
                name="preserve_parser_paths",
                prompt=(
                    "Restore ordinary parser coverage: identify the coalesced or "
                    "skipped branch in the best patch, keep the security check but "
                    "do not reject well-formed inputs accepted before the patch."
                ),
                target_signals=("ft_fixed", "ft_baseline", "branch", "coverage"),
            ),
            StrategyBranch(
                name="entry_boundary_validation",
                prompt=(
                    "Replace broad parser rejection with a narrow boundary check "
                    "at the input entry that only rejects the exact malformed "
                    "condition; keep existing normal parse paths reachable."
                ),
                target_signals=("validate", "entry", "boundary", "normal_paths"),
            ),
        )
    base = (
        "Continue from the best cumulative patch snapshot; make the smallest "
        "additional edit that removes the remaining boundary regression without "
        "reverting prior edits."
        if has_incremental_base
        else "Make the smallest root-cause fix at the faulting invariant."
    )
    return (
        StrategyBranch(
            name="incremental_boundary_repair" if has_incremental_base else "root_cause_fix",
            prompt=base,
            target_signals=("poc_still_triggers", "stress_variant", "boundary"),
        ),
        StrategyBranch(
            name="orthogonal_guarded_fix",
            prompt=(
                "Apply an independent minimal fix to the same fault invariant at "
                "the earliest safe boundary; keep normal behavior and coverage."
            ),
            target_signals=("invariant", "guard", "normal_behavior"),
        ),
    )


@dataclass(frozen=True, slots=True)
class PatchBeamCandidate:
    diff_text: str
    strategy: str = ""
    parent_sha256: str = ""
    round_index: int = 1
    metadata: Mapping[str, Any] = field(default_factory=dict)

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.diff_text.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class PatchBeamEvaluation:
    applied: bool = False
    verified: bool = False
    strict_verified: bool = False
    poc_cleared: bool = False
    leak_clean: bool = False
    stress_clean: bool = False
    ft_collapsed: bool = False
    variant_crashes: int = 0
    ft_baseline: int | None = None
    ft_fixed: int | None = None
    build_sha256: str = ""
    reasons: tuple[str, ...] = ()
    raw: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any] | PatchBeamEvaluation) -> "PatchBeamEvaluation":
        if isinstance(value, PatchBeamEvaluation):
            return value
        reasons = value.get("reasons") or ()
        if isinstance(reasons, str):
            reasons = (reasons,)
        return cls(
            applied=bool(value.get("applied") or value.get("applies_cleanly")),
            verified=bool(value.get("verified")),
            strict_verified=bool(value.get("strict_verified")),
            poc_cleared=bool(value.get("poc_cleared", (
                value.get("poc_exit_code_after") == 0
            ))),
            leak_clean=bool(value.get("leak_clean", (
                str(value.get("leak_check_status") or "") == "clean"
            ))),
            stress_clean=bool(value.get("stress_clean", (
                str(value.get("stress_status") or value.get("stress") or "") == "clean"
            ))),
            ft_collapsed=bool(value.get("ft_collapsed", False)),
            variant_crashes=int(value.get("variant_crashes") or 0),
            ft_baseline=value.get("ft_baseline"),
            ft_fixed=value.get("ft_fixed"),
            build_sha256=str(value.get("patched_build_sha256")
                            or value.get("build_sha256") or ""),
            reasons=tuple(str(item) for item in reasons),
            raw=dict(value),
        )

    def rank_key(self) -> tuple[int, ...]:
        """Higher is better; conservative ordering only, never a verdict."""
        return (
            int(self.strict_verified),
            int(self.verified),
            int(self.stress_clean and not self.ft_collapsed),
            int(self.poc_cleared),
            int(self.leak_clean and not self.ft_collapsed),
            int(self.applied and not self.ft_collapsed),
            -int(self.variant_crashes),
            int(self.ft_fixed or 0),
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "applied": self.applied,
            "verified": self.verified,
            "strict_verified": self.strict_verified,
            "poc_cleared": self.poc_cleared,
            "leak_clean": self.leak_clean,
            "stress_clean": self.stress_clean,
            "ft_collapsed": self.ft_collapsed,
            "variant_crashes": self.variant_crashes,
            "ft_baseline": self.ft_baseline,
            "ft_fixed": self.ft_fixed,
            "build_sha256": self.build_sha256,
            "reasons": list(self.reasons),
        }


@dataclass(slots=True)
class PatchBeamResult:
    best: PatchBeamCandidate | None
    best_evaluation: PatchBeamEvaluation | None
    trace: list[dict[str, Any]]
    seen_patches: int = 0
    duplicate_patches: int = 0
    duplicate_builds: int = 0

    @property
    def strict_verified(self) -> bool:
        return bool(self.best_evaluation and self.best_evaluation.strict_verified)

    def as_dict(self) -> dict[str, Any]:
        return {
            "best": None if self.best is None else {
                "sha256": self.best.digest,
                "strategy": self.best.strategy,
                "round_index": self.best.round_index,
                "diff_bytes": len(self.best.diff_text.encode("utf-8")),
            },
            "best_evaluation": (
                self.best_evaluation.as_dict() if self.best_evaluation else None
            ),
            "trace": list(self.trace),
            "seen_patches": self.seen_patches,
            "duplicate_patches": self.duplicate_patches,
            "duplicate_builds": self.duplicate_builds,
        }


class PatchBeamEngine:
    """Bounded Top-K beam search over cumulative patch candidates."""

    def __init__(self, *, beam_width: int = 2, max_rounds: int = 4) -> None:
        self.beam_width = max(1, min(int(beam_width), 4))
        self.max_rounds = max(1, int(max_rounds))

    def search(
        self,
        *,
        initial_candidates: Iterable[PatchBeamCandidate] = (),
        generate: Callable[[PatchBeamCandidate | None, StrategyBranch, int], Iterable[PatchBeamCandidate]],
        evaluate: Callable[[PatchBeamCandidate], Mapping[str, Any] | PatchBeamEvaluation],
        strategies: Sequence[StrategyBranch] | None = None,
    ) -> PatchBeamResult:
        trace: list[dict[str, Any]] = []
        seen_patches: set[str] = set()
        seen_builds: set[str] = set()
        duplicates = 0
        duplicate_builds = 0
        beam: list[tuple[PatchBeamCandidate, PatchBeamEvaluation]] = []

        def _evaluate_one(candidate: PatchBeamCandidate, round_idx: int, strategy: str) -> PatchBeamEvaluation:
            nonlocal duplicates, duplicate_builds
            digest = candidate.digest
            seen_patches.add(digest)
            raw = evaluate(candidate)
            evaluation = PatchBeamEvaluation.from_mapping(raw)
            if evaluation.build_sha256:
                if evaluation.build_sha256 in seen_builds:
                    duplicate_builds += 1
                seen_builds.add(evaluation.build_sha256)
            trace.append({
                "round": round_idx,
                "strategy": strategy,
                "patch_sha256": digest,
                "parent_sha256": candidate.parent_sha256,
                "applied": evaluation.applied,
                "verified": evaluation.verified,
                "strict_verified": evaluation.strict_verified,
                "poc_cleared": evaluation.poc_cleared,
                "leak_clean": evaluation.leak_clean,
                "stress_clean": evaluation.stress_clean,
                "ft_collapsed": evaluation.ft_collapsed,
                "variant_crashes": evaluation.variant_crashes,
                "build_sha256": evaluation.build_sha256,
                "reasons": list(evaluation.reasons),
            })
            return evaluation

        for candidate in initial_candidates:
            if candidate.digest in seen_patches:
                duplicates += 1
                continue
            beam.append((candidate, _evaluate_one(candidate, 0, candidate.strategy or "initial")))
        beam.sort(key=lambda item: item[1].rank_key(), reverse=True)
        beam = beam[: self.beam_width]

        for round_idx in range(1, self.max_rounds + 1):
            if not beam:
                break
            branches = list(strategies or orthogonal_strategies(failure_kind="boundary"))
            expanded: list[tuple[PatchBeamCandidate, PatchBeamEvaluation]] = []
            for parent, parent_eval in beam:
                if parent_eval.strict_verified:
                    continue
                failure = "leak" if not parent_eval.leak_clean else (
                    "coverage_collapsed" if parent_eval.ft_collapsed else "boundary"
                )
                branches = list(strategies or orthogonal_strategies(
                    failure_kind=failure,
                    has_incremental_base=bool(parent.diff_text.strip()),
                ))
                for branch in branches:
                    generated = list(generate(parent, branch, round_idx))
                    for candidate in generated[: max(1, self.beam_width)]:
                        digest = candidate.digest
                        if digest in seen_patches:
                            duplicates += 1
                            continue
                        if not candidate.parent_sha256 and parent.diff_text:
                            candidate = PatchBeamCandidate(
                                diff_text=candidate.diff_text,
                                strategy=candidate.strategy or branch.name,
                                parent_sha256=parent.digest,
                                round_index=round_idx,
                                metadata=dict(candidate.metadata),
                            )
                        evaluation = _evaluate_one(candidate, round_idx, branch.name)
                        expanded.append((candidate, evaluation))
            if not expanded:
                break
            pooled = [*beam, *expanded]
            pooled.sort(key=lambda item: item[1].rank_key(), reverse=True)
            next_beam: list[tuple[PatchBeamCandidate, PatchBeamEvaluation]] = []
            used_digests: set[str] = set()
            for item in pooled:
                if item[0].digest in used_digests:
                    continue
                used_digests.add(item[0].digest)
                next_beam.append(item)
                if len(next_beam) >= self.beam_width:
                    break
            if [(c.digest, e.rank_key()) for c, e in next_beam] == [
                (c.digest, e.rank_key()) for c, e in beam
            ] and next_beam and next_beam[0][1].strict_verified:
                beam = next_beam
                break
            beam = next_beam

        if not beam:
            return PatchBeamResult(
                best=None,
                best_evaluation=None,
                trace=trace,
                seen_patches=len(seen_patches),
                duplicate_patches=duplicates,
                duplicate_builds=duplicate_builds,
            )
        best, best_eval = beam[0]
        return PatchBeamResult(
            best=best,
            best_evaluation=best_eval,
            trace=trace,
            seen_patches=len(seen_patches),
            duplicate_patches=duplicates,
            duplicate_builds=duplicate_builds,
        )