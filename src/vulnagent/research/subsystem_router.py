"""Deterministic subsystem routing for large, multi-package repositories.

The router consumes an already-built :class:`MultiLangProgramGraph`; it never
constructs an LLM, performs network I/O, or treats a heuristic sink match as a
confirmed vulnerability.  Its only product is a bounded Turn-0 exploration
hint plus auditable counters for paired counterfactual experiments.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path, PurePosixPath
import re
from typing import Any

SUBSYSTEM_ROUTER_SCHEMA = "monorepo-subsystem-router/1"

_WORKSPACE_ROOTS = frozenset({
    "apps", "packages", "services", "modules", "plugins", "extensions", "libs",
    # Generic single-root code containers (src/lib/...); without these a repo
    # whose whole tree lives under src/ collapses to one bucket.
    "src", "lib", "internal", "pkg", "cmd", "server", "backend", "core",
})
# Adaptive descent: when one initial bucket holds most indexed files (or the
# repo yields fewer than three buckets), expand that bucket one meaningful
# level so dual-branch routing still has orthogonal subsystem slices.
_DOMINANT_BUCKET_RATIO = 0.60
_MIN_DISTINCT_BUCKETS = 3
_MAX_ADAPTIVE_DESCENT_STEPS = 4
_AUTH_GUARD_RE = re.compile(
    r"auth|permission|role|acl|session|login|jwt|oauth|guard|policy|ownership|"
    r"authenticate|authorize",
    re.IGNORECASE,
)
_SINK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("execution", re.compile(
        r"\b(?:eval|exec|execFile|spawn|system|popen|Function)\s*\(|"
        r"child_process|subprocess|pickle\.loads|yaml\.load",
        re.IGNORECASE,
    )),
    ("file", re.compile(
        r"\b(?:readFile|writeFile|appendFile|createReadStream|createWriteStream|"
        r"sendFile|unlink|rmSync|open)\s*\(|dangerouslySetInnerHTML|innerHTML",
        re.IGNORECASE,
    )),
    ("network", re.compile(
        r"\bfetch\s*\(|axios\.|requests\.(?:get|post|put|delete|patch)|"
        r"\b(?:http|https)\.request\s*\(",
        re.IGNORECASE,
    )),
    ("database", re.compile(
        r"\.(?:query|execute|raw)\s*\(|SELECT\s+.+\s+FROM|INSERT\s+INTO|"
        r"UPDATE\s+.+\s+SET|DELETE\s+FROM",
        re.IGNORECASE,
    )),
)


def _subsystem_name(relpath: str) -> str:
    parts = PurePosixPath(str(relpath).replace("\\", "/")).parts
    if not parts:
        return "(root)"
    if len(parts) >= 3 and parts[0].lower() in _WORKSPACE_ROOTS:
        return f"{parts[0]}/{parts[1]}"
    return parts[0] if len(parts) > 1 else "(root)"


def _normalize_relpath(path: Any) -> str:
    return str(path).replace("\\", "/").lstrip("/")


def _count_repository_source_files(graph: Any) -> int | None:
    """Count production source files in ``graph.root`` under the same filter.

    ``MultiLangProgramGraph`` caps indexed files alphabetically (``max_files``),
    so a large repository can be silently truncated to its first ``src/a*``
    directories.  Routing from that partial view would bias Turn-0 hints away
    from unindexed subsystems; comparing against the real inventory lets the
    router fail closed instead.  Returns ``None`` when the graph has no
    inspectable filesystem root so callers can stay backwards compatible.
    """
    raw_root = getattr(graph, "root", None)
    if raw_root is None:
        return None
    root = Path(raw_root)
    if not root.is_dir():
        return None
    try:
        from vulnagent.research.program_graph import (
            _SOURCE_SUFFIX_LANG,
            iter_production_files,
        )

        found = iter_production_files(
            root,
            suffixes=_SOURCE_SUFFIX_LANG.keys(),
            max_files=10_000_000,
            max_file_bytes=max(
                1, int(getattr(graph, "max_file_bytes", 2 * 1024 * 1024))),
            include_tests=bool(getattr(graph, "include_tests", False)),
            prioritize_core=bool(getattr(graph, "prioritize_core", False)),
        )
    except Exception:  # noqa: BLE001 - inventory check is best-effort
        return None
    return len(found)


def _child_bucket_map(prefix: str, members: list[str]) -> dict[str, str] | None:
    """Expand ``prefix`` one meaningful directory level.

    ``None`` means the bucket has fewer than two child directories (or all of
    them share a single chain such as ``src/``), so descending cannot add a
    routing dimension.  Container levels that hold only one distinct child
    (e.g. ``packages/app/src/<submod>``) are skipped until two child
    directories actually appear.  Files sitting directly under the bucket stay
    attached to the parent bucket.
    """
    dir_parts: dict[str, tuple[str, ...]] = {}
    for rel in members:
        if not rel.startswith(prefix + "/"):
            continue
        tail = rel[len(prefix) + 1:]
        parts = PurePosixPath(tail).parts
        if len(parts) < 2:  # file directly inside the bucket, not a child dir
            continue
        dir_parts[rel] = tuple(parts[:-1])
    if not dir_parts:
        return None
    max_len = max(len(parts) for parts in dir_parts.values())
    depth = 1
    while depth <= max_len:
        distinct = {parts[:depth] for parts in dir_parts.values() if len(parts) >= depth}
        if len(distinct) >= 2:
            break
        depth += 1
    else:
        return None
    mapping: dict[str, str] = {}
    for rel in members:
        parts = dir_parts.get(rel)
        if parts and len(parts) >= depth:
            mapping[rel] = prefix + "/" + "/".join(parts[:depth])
        else:
            mapping[rel] = prefix
    return mapping if len(set(mapping.values())) >= 2 else None


def _assign_subsystems(files: list[str]) -> tuple[dict[str, str], bool]:
    """Assign every indexed file a subsystem bucket, descending monolithic roots."""
    names = {rel: _subsystem_name(rel) for rel in files}
    descended = False
    for _ in range(_MAX_ADAPTIVE_DESCENT_STEPS):
        if not names:
            break
        groups: dict[str, list[str]] = defaultdict(list)
        for rel, name in names.items():
            groups[name].append(rel)
        dominant_name, members = max(
            groups.items(), key=lambda item: (len(item[1]), item[0]),
        )
        dominant_share = len(members) / len(names)
        if len(groups) >= _MIN_DISTINCT_BUCKETS and dominant_share <= _DOMINANT_BUCKET_RATIO:
            break
        expanded = _child_bucket_map(dominant_name, members)
        if not expanded:
            break
        for rel, child in expanded.items():
            names[rel] = child
        descended = True
    return names, descended


def _route_is_guarded(route: Any) -> bool:
    evidence = [
        *list(getattr(route, "middlewares", ()) or ()),
        *list(getattr(route, "decorators", ()) or ()),
    ]
    # Decorator arguments often contain route paths such as '/login'; only the
    # callable/middleware name is evidence of an authentication guard.
    return any(
        _AUTH_GUARD_RE.search(str(item).split("(", 1)[0]) for item in evidence
    )


class MonorepoSubsystemRouter:
    """Aggregate graph facts into Top-5 subsystem summaries and dual hints."""

    def __init__(
        self,
        graph: Any,
        *,
        large_repo_threshold: int = 400,
        top_n: int = 5,
    ) -> None:
        self.graph = graph
        self.large_repo_threshold = max(0, int(large_repo_threshold))
        self.top_n = max(1, min(int(top_n), 5))

    def summarize(self) -> dict[str, Any]:
        files = sorted(
            _normalize_relpath(item)
            for item in (getattr(self.graph, "files_indexed", ()) or ())
        )
        total_source_files = _count_repository_source_files(self.graph)
        if total_source_files is not None and len(files) < total_source_files:
            # Fail closed: never emit Turn-0 branch hints derived from an
            # alphabetically truncated graph (e.g. src/a* only).
            return {
                "schema": SUBSYSTEM_ROUTER_SCHEMA,
                "status": "skipped_truncated_graph",
                "enabled": False,
                "adaptive_descent": False,
                "source_file_count": len(files),
                "total_source_files": total_source_files,
                "truncated": True,
                "large_repo_threshold_exclusive": self.large_repo_threshold,
                "unguarded_ratio_basis": "routes_with_observable_auth_metadata",
                "top_subsystems": [],
                "branch_assignments": {"A": [], "B": []},
                "branch_hints": {},
                "model_tokens": 0,
            }
        file_names, adaptive_descent = _assign_subsystems(files)

        def _bucket_for(file_path: Any) -> str:
            rel = _normalize_relpath(file_path)
            return file_names.get(rel) or _subsystem_name(rel)

        root = Path(getattr(self.graph, "root", "."))
        stats: dict[str, dict[str, Any]] = defaultdict(lambda: {
            "file_count": 0,
            "entrypoint_count": 0,
            "sink_count": 0,
            "unguarded_entrypoint_count": 0,
            "route_count": 0,
            "sink_categories": set(),
        })
        for relpath in files:
            row = stats[_bucket_for(relpath)]
            row["file_count"] += 1
            try:
                text = (root / relpath).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                for category, pattern in _SINK_PATTERNS:
                    if pattern.search(line):
                        row["sink_count"] += 1
                        row["sink_categories"].add(category)
                        break

        try:
            routes = list(self.graph.extract_routes())
        except (AttributeError, TypeError):
            routes = []
        try:
            public_apis = list(self.graph.extract_public_apis())
        except (AttributeError, TypeError):
            public_apis = []
        for route in routes:
            row = stats[_bucket_for(str(getattr(route, "file", "")))]
            row["entrypoint_count"] += 1
            row["route_count"] += 1
            if not _route_is_guarded(route):
                row["unguarded_entrypoint_count"] += 1
        for api in public_apis:
            row = stats[_bucket_for(str(getattr(api, "file", "")))]
            row["entrypoint_count"] += 1

        rows: list[dict[str, Any]] = []
        for name, row in stats.items():
            route_count = int(row["route_count"])
            unguarded = int(row["unguarded_entrypoint_count"])
            rows.append({
                "name": name,
                "file_count": int(row["file_count"]),
                "entrypoint_count": int(row["entrypoint_count"]),
                "sink_count": int(row["sink_count"]),
                "unguarded_entrypoint_count": unguarded,
                "unguarded_ratio": round(unguarded / route_count, 6) if route_count else 0.0,
                "unguarded_ratio_basis": "routes_with_observable_auth_metadata",
                "sink_categories": sorted(row["sink_categories"]),
            })
        rows.sort(key=lambda item: (
            -(item["sink_count"] + 2 * item["unguarded_entrypoint_count"] + item["entrypoint_count"]),
            -item["sink_count"], -item["entrypoint_count"], -item["file_count"], item["name"],
        ))
        top = rows[:self.top_n]
        enabled = len(files) > self.large_repo_threshold
        branch_hints: dict[str, str] = {}
        assignments: dict[str, list[str]] = {"A": [], "B": []}
        if enabled and top:
            by_name = {row["name"]: row for row in rows}
            entry_order = sorted(rows, key=lambda item: (
                -item["entrypoint_count"], -item["unguarded_entrypoint_count"],
                -item["file_count"], item["name"],
            ))
            sink_order = sorted(rows, key=lambda item: (
                -item["sink_count"], -item["unguarded_entrypoint_count"],
                -item["entrypoint_count"], item["name"],
            ))
            # Leave at least half of a small subsystem set to Branch B; taking
            # the global Top-2 for A would otherwise make disjoint routing
            # impossible when a repository has only two packages.
            a_count = min(2, max(1, len(rows) // 2))
            assignments["A"] = [row["name"] for row in entry_order[:a_count]]
            assignments["B"] = [row["name"] for row in sink_order if row["name"] not in assignments["A"]][:2]

            def brief(names: list[str]) -> str:
                return "; ".join(
                    f"{name} (files={by_name[name]['file_count']}, "
                    f"entries={by_name[name]['entrypoint_count']}, "
                    f"sinks={by_name[name]['sink_count']}, "
                    f"unguarded={by_name[name]['unguarded_entrypoint_count']})"
                    for name in names if name in by_name
                )

            branch_hints = {
                "bottom_up_sink": (
                    "Turn-0 Subsystem Router (0 Token). BRANCH A priority: "
                    "authentication/route-boundary packages; use their guard differences to locate "
                    "the corresponding downstream dangerous operations. Prefer: " + brief(assignments["A"])
                ),
                "top_down_entry": (
                    "Turn-0 Subsystem Router (0 Token). BRANCH B priority: "
                    "execution/plugin/file/network Sink packages; trace entries into these sinks and "
                    "avoid re-reading Branch A's common files unless needed for a call chain. Prefer: "
                    + brief(assignments["B"])
                ),
            }
        return {
            "schema": SUBSYSTEM_ROUTER_SCHEMA,
            "status": "ok" if enabled else "below_large_repo_threshold",
            "enabled": enabled,
            "adaptive_descent": adaptive_descent,
            "source_file_count": len(files),
            "total_source_files": (
                total_source_files if total_source_files is not None else len(files)
            ),
            "truncated": False,
            "large_repo_threshold_exclusive": self.large_repo_threshold,
            "unguarded_ratio_basis": "routes_with_observable_auth_metadata",
            "top_subsystems": top,
            "branch_assignments": assignments,
            "branch_hints": branch_hints,
            "model_tokens": 0,
        }


__all__ = ["MonorepoSubsystemRouter", "SUBSYSTEM_ROUTER_SCHEMA"]
