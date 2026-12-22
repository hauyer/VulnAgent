"""Deterministic coverage-frontier extraction and ranking (Wave L2).

The engine does not claim symbolic execution.  It consumes the real output of
``-print_coverage=1`` (or an equivalent covered-line map), maps PCs/functions to
``file:line`` through an injected symbolizer, and ranks branch conditions whose
guard line was reached while the guarded body was not.  A model or Z3 remains an
optional seed rewriter, never the source of a coverage claim.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

__all__ = [
    "CoverageFrontier",
    "LlvmCovBranch",
    "ContainerSymbolizer",
    "parse_print_coverage",
    "parse_llvm_cov_export",
    "extract_covered_lines",
    "extract_llvm_cov_lines",
    "rank_frontier_branches",
    "rank_frontier_from_llvm_cov",
    "find_shortest_reaching_seed",
    "build_print_coverage_cmd",
    "verify_frontier_delta",
    "llvm_cov_coverage_delta",
    "FrontierBudgetGovernor",
]

from vulnagent.research.sink_catalog import DANGEROUS_SINKS

_COVERED_RE = re.compile(r"^\s*(COVERED_FUNC|COVERED_PC)\s*:\s*(?P<value>\S+)")
_LOCATION_RE = re.compile(r"(?P<file>/\S+):(?P<line>\d+)\s*$")
_BRANCH_RE = re.compile(r"^\s*(?:else\s+)?(?:if|switch)\s*\((?P<cond>.*)\)")
_SINK_CATALOG = tuple(sink.name for sink in DANGEROUS_SINKS)


def _key(value: str | tuple[str, int]) -> str:
    if isinstance(value, tuple):
        return f"{value[0]}:{value[1]}"
    return str(value)


@dataclass(frozen=True, slots=True)
class CoverageFrontier:
    file: str
    line: int
    condition: str
    target_line: int
    uncovered_lines: int
    sink_hits: tuple[str, ...] = ()
    score: float = 0.0
    reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "condition": self.condition,
            "target_line": self.target_line,
            "uncovered_lines": self.uncovered_lines,
            "sink_hits": list(self.sink_hits),
            "score": round(self.score, 3),
            "reason": self.reason,
        }


def _normalize_cov_filename(filename: str, source_root: str | Path) -> str:
    text = str(filename or "").replace("\\", "/")
    text = posixpath.normpath(text)
    root = Path(source_root).resolve().as_posix().rstrip("/")
    if text.startswith(root + "/"):
        return text[len(root) + 1:]
    marker = "/src/"
    if marker in text:
        tail = text.split(marker, 1)[1]
        parts = tail.split("/", 1)
        if len(parts) == 2:
            return parts[1]
    return text.lstrip("/")


@dataclass(frozen=True, slots=True)
class LlvmCovBranch:
    file: str
    line: int
    column: int
    end_line: int
    end_column: int
    true_count: int
    false_count: int
    region_count: int = 0

    @property
    def reached(self) -> bool:
        return max(self.true_count, self.false_count) > 0

    @property
    def one_side_missing(self) -> bool:
        return (self.true_count == 0) != (self.false_count == 0)


def parse_llvm_cov_export(
    payload: Mapping[str, Any],
    source_root: str | Path,
) -> tuple[list[LlvmCovBranch], dict[str, int]]:
    """Parse ``llvm-cov export -format=text`` into branches and line hits.

    The JSON format is versioned by LLVM; only the stable arrays used by
    ``branches`` and ``segments`` are read.  Unknown entries are skipped rather
    than guessed.
    """
    branches: list[LlvmCovBranch] = []
    line_hits: dict[str, int] = {}
    data = payload.get("data") if isinstance(payload, Mapping) else None
    if not isinstance(data, list):
        return branches, line_hits
    for item in data:
        if not isinstance(item, Mapping):
            continue
        files = item.get("files")
        if not isinstance(files, list):
            continue
        for entry in files:
            if not isinstance(entry, Mapping):
                continue
            filename = _normalize_cov_filename(
                str(entry.get("filename") or ""), source_root)
            if not filename:
                continue
            for raw_branch in entry.get("branches") or ():
                if not isinstance(raw_branch, (list, tuple)) or len(raw_branch) < 6:
                    continue
                try:
                    line = int(raw_branch[0])
                    column = int(raw_branch[1])
                    end_line = int(raw_branch[2])
                    end_column = int(raw_branch[3])
                    true_count = int(raw_branch[4])
                    false_count = int(raw_branch[5])
                except (TypeError, ValueError):
                    continue
                branches.append(LlvmCovBranch(
                    file=filename,
                    line=max(1, line),
                    column=max(0, column),
                    end_line=max(1, end_line),
                    end_column=max(0, end_column),
                    true_count=max(0, true_count),
                    false_count=max(0, false_count),
                ))
            for raw_segment in entry.get("segments") or ():
                if not isinstance(raw_segment, (list, tuple)) or len(raw_segment) < 4:
                    continue
                try:
                    line = int(raw_segment[0])
                    count = int(raw_segment[2])
                    has_count = bool(raw_segment[3])
                except (TypeError, ValueError):
                    continue
                if has_count and count > 0:
                    key = f"{filename}:{max(1, line)}"
                    line_hits[key] = max(line_hits.get(key, 0), count)
    return branches, line_hits


def extract_llvm_cov_lines(
    payload: Mapping[str, Any],
    source_root: str | Path,
) -> dict[str, int]:
    """Public line-hit view; branches are ignored."""
    return parse_llvm_cov_export(payload, source_root)[1]


def rank_frontier_from_llvm_cov(
    payload: Mapping[str, Any],
    source_root: str | Path,
    sink_catalog: Iterable[str] = _SINK_CATALOG,
    *,
    top_n: int = 5,
    include_files: Sequence[str] = (),
    exclude_files: Sequence[str] = (),
) -> list[CoverageFrontier]:
    """Rank real branch records whose guard was reached but one arm was not.

    This uses the compiler's own branch counts, not a guessed PC-to-line
    mapping.  A branch with both arms zero was never reached and is not a
    frontier.  Body coverage is derived from ``segments``.
    """
    root = Path(source_root).resolve()
    branches, line_hits = parse_llvm_cov_export(payload, root)
    sinks = tuple(str(item) for item in sink_catalog)
    include = {str(item).replace("\\", "/") for item in include_files}
    exclude = {str(item).replace("\\", "/") for item in exclude_files}
    candidates: list[CoverageFrontier] = []
    seen: set[tuple[str, int, str, int]] = set()
    frontier_seen: set[tuple[str, int, str, int]] = set()
    for branch in branches:
        if not branch.reached or not branch.one_side_missing:
            continue
        if include and branch.file not in include:
            continue
        if branch.file in exclude:
            continue
        key = (branch.file, branch.line, branch.column, branch.end_line)
        if key in seen:
            continue
        seen.add(key)
        path = root / branch.file
        if not path.is_file():
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        index = branch.line - 1
        if index < 0 or index >= len(lines):
            continue
        body = _branch_body(lines, index)
        if body is None:
            # A one-line branch (e.g. ``x ? a : b``) has no braced body; still
            # report the branch itself with its real counts.
            target_index, end_index = index + 1, min(len(lines), index + 2)
        else:
            target_index, end_index = body
        target_key = f"{branch.file}:{target_index + 1}"
        if line_hits.get(target_key, 0) > 0:
            continue
        body_lines = lines[index:end_index]
        nearby = "\n".join(body_lines) + "\n" + "\n".join(
            lines[end_index:end_index + 30])
        sink_hits = tuple(sorted({sink for sink in sinks if sink in nearby}))
        uncovered = sum(
            1 for line_no in range(index + 1, max(index + 2, end_index + 1))
            if line_hits.get(f"{branch.file}:{line_no}", 0) == 0
        )
        condition = lines[index].strip()[:240]
        complexity = sum(condition.count(op) for op in (
            "&&", "||", "==", "!=", ">", "<"))
        score = uncovered * 0.2 + len(sink_hits) * 4.0 + complexity * 0.5
        reason = (
            f"llvm-cov guard true={branch.true_count} false={branch.false_count}, "
            f"target hit=0, uncovered_body_lines={uncovered}"
        )
        if sink_hits:
            reason += f", nearby_sinks={','.join(sink_hits)}"
        frontier_key = (branch.file, branch.line, condition, target_index + 1)
        if frontier_key in frontier_seen:
            continue
        frontier_seen.add(frontier_key)
        candidates.append(CoverageFrontier(
            file=branch.file,
            line=branch.line,
            condition=condition,
            target_line=target_index + 1,
            uncovered_lines=uncovered,
            sink_hits=sink_hits,
            score=score,
            reason=reason,
        ))
    candidates.sort(key=lambda item: (-item.score, item.file, item.line))
    return candidates[:max(1, int(top_n))]


class ContainerSymbolizer:
    """Run the image's own ``llvm-cov`` and rank real branch frontiers.

    ``runtime`` is a :class:`~vulnagent.sandbox.warm_arvo_container.WarmArvoContainer`
    with a read-only corpus mount.  A failed build/export is returned as a
    status, never as ``frontier=0``.
    """

    def __init__(self, runtime: Any, source_root: str | Path) -> None:
        self.runtime = runtime
        self.source_root = Path(source_root).resolve()

    def collect(self, *, timeout: float = 900.0) -> dict[str, Any]:
        result = self.runtime.collect_llvm_coverage(timeout=timeout)
        if not result.available:
            return {
                "schema": "llvm-cov-frontier/1",
                "status": result.status,
                "error": result.error,
                "report_path": result.report_path,
                "restored_normal_build": result.restored_normal_build,
            }
        branches, lines = parse_llvm_cov_export(result.report, self.source_root)
        return {
            "schema": "llvm-cov-frontier/1",
            "status": "ok",
            "report_path": result.report_path,
            "profraw_bytes": result.profraw_bytes,
            "restored_normal_build": result.restored_normal_build,
            "branches": len(branches),
            "covered_lines": sum(1 for value in lines.values() if value > 0),
        }

    def rank(self, *, top_n: int = 5, timeout: float = 900.0,
             include_files: Sequence[str] = (),
             exclude_files: Sequence[str] = ()) -> dict[str, Any]:
        result = self.runtime.collect_llvm_coverage(timeout=timeout)
        if not result.available:
            return {
                "schema": "llvm-cov-frontier/1",
                "status": result.status,
                "error": result.error,
                "frontiers": [],
            }
        frontiers = rank_frontier_from_llvm_cov(
            result.report, self.source_root, top_n=top_n,
            include_files=include_files, exclude_files=exclude_files)
        return {
            "schema": "llvm-cov-frontier/1",
            "status": "ok",
            "report_path": result.report_path,
            "profraw_bytes": result.profraw_bytes,
            "restored_normal_build": result.restored_normal_build,
            "frontiers": [item.as_dict() for item in frontiers],
        }

def llvm_cov_coverage_delta(
    baseline: Mapping[str, Any],
    probe: Mapping[str, Any],
    source_root: str | Path,
) -> dict[str, Any]:
    """Return the honest line/branch/frontier delta of ``probe`` vs ``baseline``.

    Both inputs are raw ``llvm-cov export`` payloads.  Counts are computed from
    compiler records only; no PC-to-line guessing is involved.
    """

    base_branches, base_lines = parse_llvm_cov_export(baseline, source_root)
    probe_branches, probe_lines = parse_llvm_cov_export(probe, source_root)

    def _branch_key(branch: LlvmCovBranch) -> tuple[str, int, int, int, int]:
        return (
            branch.file, branch.line, branch.column,
            branch.end_line, branch.end_column,
        )

    base_reached = {_branch_key(b) for b in base_branches if b.reached}
    probe_reached = {_branch_key(b) for b in probe_branches if b.reached}
    base_frontier_keys = {
        (b.file, b.line, b.end_line)
        for b in base_branches if b.one_side_missing
    }
    probe_frontier_keys = {
        (b.file, b.line, b.end_line)
        for b in probe_branches if b.one_side_missing
    }
    extra_lines = sorted(set(probe_lines) - set(base_lines))
    extra_branches = sorted(probe_reached - base_reached)
    extra_frontiers = sorted(probe_frontier_keys - base_frontier_keys)

    def _frontier_sample(items: Sequence[Any]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for item in items[:50]:
            if isinstance(item, tuple):
                out.append({
                    "file": item[0], "line": item[1], "end_line": item[2],
                })
            elif isinstance(item, CoverageFrontier):
                out.append(item.as_dict())
        return out

    try:
        ranked_probe = rank_frontier_from_llvm_cov(
            probe, source_root, top_n=20)
        ranked_base = rank_frontier_from_llvm_cov(
            baseline, source_root, top_n=20)
        base_rank_keys = {(f.file, f.line, f.target_line) for f in ranked_base}
        new_ranked = [
            f.as_dict() for f in ranked_probe
            if (f.file, f.line, f.target_line) not in base_rank_keys
        ]
    except OSError:
        new_ranked = []
    return {
        "baseline_covered_lines": len(base_lines),
        "probe_covered_lines": len(probe_lines),
        "lines_only_in_probe_count": len(extra_lines),
        "lines_only_in_probe_sample": extra_lines[:100],
        "baseline_reached_branch_sites": len(base_reached),
        "probe_reached_branch_sites": len(probe_reached),
        "branches_reached_only_in_probe_count": len(extra_branches),
        "branches_reached_only_in_probe_sample": [
            {
                "file": key[0], "line": key[1], "column": key[2],
                "end_line": key[3], "end_column": key[4],
            }
            for key in extra_branches[:100]
        ],
        "baseline_one_side_missing_frontiers": len(base_frontier_keys),
        "probe_one_side_missing_frontiers": len(probe_frontier_keys),
        "frontiers_only_in_probe_count": len(extra_frontiers),
        "frontiers_only_in_probe_sample": _frontier_sample(extra_frontiers),
        "ranked_frontiers_only_in_probe": new_ranked,
    }


def parse_print_coverage(text: str) -> list[tuple[str, str]]:
    """Return ``(kind, value)`` pairs from libFuzzer ``-print_coverage=1``."""
    result: list[tuple[str, str]] = []
    for line in str(text or "").splitlines():
        match = _COVERED_RE.match(line)
        if match:
            value = match.group("value")
            # Real libFuzzer lines carry "hits: N edges: a/b func /src/x.c:12";
            # keep the trailing source location so a no-op adapter can map it
            # without inventing a PC-to-line conversion.
            location = _LOCATION_RE.search(line)
            if location:
                value = f"{location.group('file')}:{location.group('line')}"
            result.append((match.group(1), value))
    return result


def extract_covered_lines(
    coverage_text: str,
    symbolizer: Callable[[str, str], Sequence[tuple[str, int]] | None],
) -> dict[str, int]:
    """Map covered PCs/functions to counted ``file:line`` keys.

    ``symbolizer(kind, value)`` is injected (llvm-symbolizer/addr2line adapter).
    Unmapped entries are skipped, not invented.
    """
    covered: dict[str, int] = {}
    for kind, value in parse_print_coverage(coverage_text):
        try:
            locations = symbolizer(kind, value) or ()
        except Exception:  # noqa: BLE001 - an unavailable symbolizer is a gap
            continue
        for file, line in locations:
            key = f"{file}:{int(line)}"
            covered[key] = covered.get(key, 0) + 1
    return covered


def _branch_body(lines: list[str], index: int) -> tuple[int, int] | None:
    """Return 0-based ``(target_index, block_end_exclusive)`` for a guard."""
    depth = 0
    opened = False
    body_start = -1
    limit = min(len(lines), index + 120)
    for pos in range(index, limit):
        line = lines[pos]
        for char in line:
            if char == "{":
                depth += 1
                opened = True
            elif char == "}" and opened:
                depth -= 1
        if body_start < 0 and pos > index:
            stripped = line.strip()
            if stripped and not stripped.startswith(("//", "/*", "*")) and stripped != "{":
                body_start = pos
        if opened and depth == 0 and pos > index:
            return (body_start if body_start >= 0 else index + 1, pos)
    if body_start >= 0:
        return (body_start, limit)
    return None


def rank_frontier_branches(
    covered_lines: Mapping[str, int] | Mapping[tuple[str, int], int],
    source_root: str | Path,
    sink_catalog: Iterable[str] = _SINK_CATALOG,
    *,
    top_n: int = 5,
    max_files: int = 400,
) -> list[CoverageFrontier]:
    """Rank reached guards whose body never executed.

    Score favors large uncovered bodies and nearby dangerous sinks.  This is a
    deterministic heuristic over real coverage; it is not presented as proof
    that a branch is exploitable.
    """
    root = Path(source_root).resolve()
    covered = {_key(key): int(value) for key, value in covered_lines.items()}
    sinks = tuple(str(item) for item in sink_catalog)
    candidates: list[CoverageFrontier] = []
    scanned = 0
    for path in sorted(root.rglob("*")):
        if scanned >= max_files:
            break
        if not path.is_file() or path.suffix.lower() not in {
            ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
        }:
            continue
        scanned += 1
        rel = path.relative_to(root).as_posix()
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for index, line in enumerate(lines):
            match = _BRANCH_RE.match(line)
            if not match:
                continue
            guard_hits = covered.get(f"{rel}:{index + 1}", 0)
            if guard_hits <= 0:
                continue
            body = _branch_body(lines, index)
            if body is None:
                continue
            target_index, end_index = body
            if target_index >= len(lines):
                continue
            target_key = f"{rel}:{target_index + 1}"
            if covered.get(target_key, 0) > 0:
                continue
            body_lines = lines[target_index:end_index]
            uncovered = sum(
                1 for offset in range(target_index, end_index)
                if covered.get(f"{rel}:{offset + 1}", 0) == 0
            )
            nearby = "\n".join(body_lines) + "\n" + "\n".join(
                lines[end_index:end_index + 30])
            sink_hits = tuple(sorted({sink for sink in sinks if sink in nearby}))
            complexity = sum(match.group("cond").count(op) for op in ("&&", "||", "==", "!=", ">", "<"))
            score = uncovered * 0.2 + len(sink_hits) * 4.0 + complexity * 0.5
            reason = (
                f"guard hit={guard_hits}, target hit=0, "
                f"uncovered_body_lines={uncovered}"
            )
            if sink_hits:
                reason += f", nearby_sinks={','.join(sink_hits)}"
            candidates.append(CoverageFrontier(
                file=rel,
                line=index + 1,
                condition=match.group("cond").strip()[:240],
                target_line=target_index + 1,
                uncovered_lines=uncovered,
                sink_hits=sink_hits,
                score=score,
                reason=reason,
            ))
    candidates.sort(key=lambda item: (-item.score, item.file, item.line))
    return candidates[:max(1, int(top_n))]


def find_shortest_reaching_seed(
    seed_to_covered: Mapping[str, Iterable[str | tuple[str, int]]],
    frontier_line: str,
) -> tuple[str, int] | None:
    """Return the smallest seed whose hit set contains ``frontier_line``."""
    best: tuple[str, int] | None = None
    for seed, hits in seed_to_covered.items():
        normalized = {_key(item) for item in hits}
        if frontier_line not in normalized:
            continue
        size = len(str(seed))
        if best is None or size < best[1]:
            best = (str(seed), size)
    return best


def build_print_coverage_cmd(
    image: str,
    fuzzer: str,
    host_corpus: str | Path,
) -> list[str]:
    """Run the already-built fuzzer read-only and print real coverage.

    The command never pulls an image and never enables the network.  The corpus
    is mounted read-only; output remains on stdout for the parser above.
    """
    import shlex

    mount = str(host_corpus).replace("\\", "/")
    return [
        "docker", "run", "--pull=never", "--rm", "--network", "none",
        "-v", f"{mount}:/corpus:ro",
        image, "/bin/bash", "-lc",
        f"{shlex.quote(fuzzer)} -runs=0 -print_coverage=1 /corpus",
    ]


def verify_frontier_delta(
    before: Mapping[str, int],
    after: Mapping[str, int],
    target_line: str,
) -> dict[str, object]:
    """Compare two real coverage maps; never infer a flip without hits."""
    before_norm = {_key(key): int(value) for key, value in before.items()}
    after_norm = {_key(key): int(value) for key, value in after.items()}
    before_hits = before_norm.get(target_line, 0)
    after_hits = after_norm.get(target_line, 0)
    new_edges = sum(
        1 for key, value in after_norm.items()
        if value > 0 and before_norm.get(key, 0) == 0
    )
    lost_edges = sum(
        1 for key, value in before_norm.items()
        if value > 0 and after_norm.get(key, 0) == 0
    )
    return {
        "schema": "frontier-delta/1",
        "target_line": target_line,
        "before_hits": before_hits,
        "after_hits": after_hits,
        "frontier_flipped": before_hits == 0 and after_hits > 0,
        "new_edges": new_edges,
        "lost_edges": lost_edges,
        "coverage_collapsed": lost_edges > new_edges,
    }


@dataclass(slots=True)
class FrontierBudgetGovernor:
    """Switch between libFuzzer and frontier flips from measured edge growth."""

    plateau_seconds: float = 50.0
    min_gain_per_interval: int = 1
    mode: str = "libfuzzer"
    plateau_elapsed_s: float = 0.0
    last_edges: int = 0
    last_time_s: float = 0.0
    decisions: list[dict[str, object]] = field(default_factory=list)

    def observe(self, new_edges_total: int, now_s: float) -> dict[str, object]:
        edges = max(0, int(new_edges_total))
        now = max(0.0, float(now_s))
        delta_edges = edges - self.last_edges
        delta_time = max(0.0, now - self.last_time_s)
        gained = delta_edges >= max(1, int(self.min_gain_per_interval))
        if gained:
            self.plateau_elapsed_s = 0.0
        elif self.last_time_s > 0:
            self.plateau_elapsed_s += delta_time
        self.mode = (
            "frontier_branch_flip"
            if self.plateau_elapsed_s >= float(self.plateau_seconds)
            else "libfuzzer")
        decision = {
            "mode": self.mode,
            "new_edges": max(0, delta_edges),
            "edges_per_s": round(delta_edges / delta_time, 3) if delta_time > 0 else None,
            "plateau_elapsed_s": round(self.plateau_elapsed_s, 3),
            "reason": "plateau" if self.mode != "libfuzzer" else "growing",
        }
        self.last_edges = edges
        self.last_time_s = now
        self.decisions.append(decision)
        return decision

