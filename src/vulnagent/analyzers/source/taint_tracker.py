"""Cross-procedural taint tracker.

Tracks data flow from source APIs (user input) to sink APIs (dangerous calls).
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = ["TaintFlow", "TaintTracker"]


@dataclass(frozen=True, slots=True)
class TaintFlow:
    source: str
    sink: str
    path: tuple[str, ...]
    cwe: str = "unknown"


class TaintTracker:
    """Track taint from sources to sinks through the call graph."""

    DEFAULT_SOURCES = {"read", "recv", "readline", "fread", "gets", "scanf", "argv"}
    DEFAULT_SINKS = {"strcpy", "strcat", "sprintf", "memcpy", "gets", "system", "popen"}

    def __init__(self, sources: set[str] | None = None, sinks: set[str] | None = None):
        self.sources = sources or self.DEFAULT_SOURCES
        self.sinks = sinks or self.DEFAULT_SINKS

    def track(self, call_graph: dict[str, tuple[str, ...]]) -> list[TaintFlow]:
        """Find all taint flows from sources to sinks."""
        flows: list[TaintFlow] = []
        for func, callees in call_graph.items():
            if func in self.sources:
                # BFS from this source through the call graph
                visited: set[str] = set()
                queue: list[tuple[str, tuple[str, ...]]] = [(func, (func,))]
                while queue:
                    current, path = queue.pop(0)
                    if current in visited:
                        continue
                    visited.add(current)
                    if current in self.sinks and current != func:
                        flows.append(TaintFlow(
                            source=func, sink=current, path=path,
                            cwe=self._guess_cwe(current),
                        ))
                    for next_func in call_graph.get(current, ()):
                        if next_func not in visited:
                            queue.append((next_func, path + (next_func,)))
        return flows

    def _guess_cwe(self, sink: str) -> str:
        if sink in ("strcpy", "strcat", "sprintf", "memcpy", "gets"):
            return "CWE-120"
        if sink in ("system", "popen"):
            return "CWE-78"
        return "CWE-unknown"
