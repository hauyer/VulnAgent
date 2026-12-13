"""Deterministic coverage-frontier extraction and ranking (Wave L2).

The engine does not claim symbolic execution.  It consumes the real output of
``-print_coverage=1`` (or an equivalent covered-line map), maps PCs/functions to
``file:line`` through an injected symbolizer, and ranks branch conditions whose
guard line was reached while the guarded body was not.  A model or Z3 remains an
optional seed rewriter, never the source of a coverage claim.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

__all__ = [
    "CoverageFrontier",
    "parse_print_coverage",
    "extract_covered_lines",
    "rank_frontier_branches",
    "find_shortest_reaching_seed",
    "build_print_coverage_cmd",
    "verify_frontier_delta",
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

