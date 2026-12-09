"""Build-free Repository Threat-Surface Cache (Phase III / Idea A).

Pre-computes a compact, reusable security topology digest ONCE per repository
without any LLM tokens or compilation:

- Parent-router mount prefixes & inherited auth/permission guards (via E2
  ``WorkspaceCodeBrowser.get_route_mount_tree``);
- Normalized external entrypoints partitioned into guarded vs unguarded route
  files;
- Optional deterministic JSON disk persistence (keyed by repo fingerprint) so
  multiple advisories or incremental PR audits against the same snapshot reuse
  the threat surface in milliseconds instead of cold-starting every run.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any

from vulnagent.research.code_browser import (
    WorkspaceCodeBrowser,
    is_example_path,
    is_test_path,
)

THREAT_SURFACE_SCHEMA = "repo-threat-surface/1"


@dataclass(frozen=True, slots=True)
class RepoThreatSurface:
    """Compact, immutable threat-surface snapshot for one admitted repository."""

    repo_fingerprint: str
    total_prod_files: int
    mounted_route_files: dict[str, dict[str, Any]]
    guarded_route_files: tuple[str, ...]
    unguarded_route_files: tuple[str, ...]
    top_entrypoints: tuple[dict[str, Any], ...]
    from_cache: bool = False

    def render_compact_brief(self, *, max_chars: int = 900) -> str:
        """Render a concise, prefix-friendly threat-surface digest for specialist agents."""
        lines: list[str] = [
            f"REPO THREAT SURFACE (prod_files={self.total_prod_files}, "
            f"mounted_routers={len(self.mounted_route_files)}, "
            f"unguarded_route_files={len(self.unguarded_route_files)}):"
        ]
        if self.unguarded_route_files:
            lines.append(
                "Unguarded route files: " + ", ".join(self.unguarded_route_files[:8])
            )
        if self.guarded_route_files:
            guarded_desc: list[str] = []
            for rel in self.guarded_route_files[:6]:
                info = self.mounted_route_files.get(rel) or {}
                guards = ",".join(info.get("inherited_guards") or ())
                guarded_desc.append(f"{rel}[{guards}]" if guards else rel)
            lines.append("Parent-guarded route files: " + ", ".join(guarded_desc))
        if self.top_entrypoints:
            ep_items = [
                f"{e['file']}:{e['line']} {e['name']}"
                for e in self.top_entrypoints[:8]
            ]
            lines.append("Key entrypoints: " + "; ".join(ep_items))
        rendered = "\n".join(lines)
        return rendered[:max_chars]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": THREAT_SURFACE_SCHEMA,
            "repo_fingerprint": self.repo_fingerprint,
            "total_prod_files": self.total_prod_files,
            "mounted_route_files": dict(self.mounted_route_files),
            "guarded_route_files": list(self.guarded_route_files),
            "unguarded_route_files": list(self.unguarded_route_files),
            "top_entrypoints": list(self.top_entrypoints),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any], *, from_cache: bool = True) -> "RepoThreatSurface":
        return cls(
            repo_fingerprint=str(raw.get("repo_fingerprint") or ""),
            total_prod_files=int(raw.get("total_prod_files") or 0),
            mounted_route_files=dict(raw.get("mounted_route_files") or {}),
            guarded_route_files=tuple(raw.get("guarded_route_files") or ()),
            unguarded_route_files=tuple(raw.get("unguarded_route_files") or ()),
            top_entrypoints=tuple(raw.get("top_entrypoints") or ()),
            from_cache=from_cache,
        )


def _compute_repo_fingerprint(indexed: tuple[tuple[str, Path], ...]) -> str:
    """Fast structural fingerprint over production relative paths and file sizes."""
    h = hashlib.sha256()
    for rel, path in indexed:
        if is_test_path(rel) or is_example_path(rel):
            continue
        try:
            size = path.stat().st_size
        except OSError:
            size = -1
        h.update(f"{rel}:{size}\n".encode("utf-8"))
    return h.hexdigest()[:24]


def build_or_load_threat_surface(
    browser: WorkspaceCodeBrowser,
    *,
    cache_dir: str | Path | None = None,
    max_entrypoints: int = 40,
) -> RepoThreatSurface:
    """Build or load a cached :class:`RepoThreatSurface` for ``browser.root``."""
    indexed = browser.warm_file_index()
    prod_files = [
        (rel, p) for rel, p in indexed
        if not is_test_path(rel) and not is_example_path(rel)
    ]
    fingerprint = _compute_repo_fingerprint(indexed)

    cache_path: Path | None = None
    if cache_dir is not None:
        cdir = Path(cache_dir)
        cache_path = cdir / f"threat_surface_{fingerprint}.json"
        if cache_path.is_file():
            try:
                loaded = json.loads(cache_path.read_text(encoding="utf-8"))
                if (
                    isinstance(loaded, dict)
                    and loaded.get("schema") == THREAT_SURFACE_SCHEMA
                    and loaded.get("repo_fingerprint") == fingerprint
                ):
                    return RepoThreatSurface.from_dict(loaded, from_cache=True)
            except (OSError, ValueError, TypeError):
                pass

    mount_tree = browser.get_route_mount_tree()
    mounted_dict: dict[str, dict[str, Any]] = {}
    guarded_set: set[str] = set()
    for rel, info in sorted(mount_tree.items()):
        mounted_dict[rel] = {
            "prefixes": list(info.prefixes),
            "inherited_guards": list(info.inherited_guards),
            "mounted_by": list(info.mounted_by),
        }
        if info.inherited_guards:
            guarded_set.add(rel)

    listed = browser.list_entrypoints(kind="all", limit=max_entrypoints)
    entries = list(listed.get("entries") or [])
    route_files: set[str] = set()
    compact_entries: list[dict[str, Any]] = []
    for entry in entries[:max_entrypoints]:
        rel = str(entry.get("file") or "")
        if not rel or is_test_path(rel) or is_example_path(rel):
            continue
        if entry.get("kind") == "route":
            route_files.add(rel)
        compact_entries.append({
            "file": rel,
            "line": int(entry.get("line") or 1),
            "kind": str(entry.get("kind") or "entry"),
            "name": str(entry.get("name") or "")[:80],
        })

    unguarded_route_files = tuple(sorted(route_files - guarded_set))
    guarded_route_files = tuple(sorted(guarded_set))

    surface = RepoThreatSurface(
        repo_fingerprint=fingerprint,
        total_prod_files=len(prod_files),
        mounted_route_files=mounted_dict,
        guarded_route_files=guarded_route_files,
        unguarded_route_files=unguarded_route_files,
        top_entrypoints=tuple(compact_entries[:24]),
        from_cache=False,
    )

    if cache_path is not None:
        try:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            cache_path.write_text(
                json.dumps(surface.to_dict(), ensure_ascii=False, sort_keys=True, indent=2) + "\n",
                encoding="utf-8",
            )
        except OSError:
            pass
    return surface


__all__ = [
    "RepoThreatSurface",
    "THREAT_SURFACE_SCHEMA",
    "build_or_load_threat_surface",
]
