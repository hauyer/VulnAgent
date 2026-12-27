"""Stage 3: Cross-project variant promotion.

Once a fix pattern is identified, promote it to other projects that use the
same API. Generate ripgrep/semgrep queries for sweeping sibling codebases.
"""

from __future__ import annotations

from dataclasses import dataclass

from vulnagent.research.patch_analyzer import PatchPattern

__all__ = ["CrossProjectTarget", "CrossProjectVariant"]


@dataclass(frozen=True, slots=True)
class CrossProjectTarget:
    project_name: str
    version: str
    source_path: str
    uses_same_api: bool = False


class CrossProjectVariant:
    """Promote a patch pattern to cross-project variant queries."""

    def detect_same_api(self, target: CrossProjectTarget, api: str) -> bool:
        """Heuristic: does the target project use the given API?"""
        # Real implementation greps source; here we trust the flag.
        return target.uses_same_api

    def generate_query(self, pattern: PatchPattern) -> dict:
        """Generate ripgrep + semgrep queries from the fix pattern."""
        sinks = "|".join(pattern.removed_calls) or "strcpy|sprintf|memcpy"
        return {
            "ripgrep": f"-n --type=c '\\b({sinks})\\b'",
            "semgrep": f"patterns:\n  - pattern: {pattern.removed_calls[0] if pattern.removed_calls else 'strcpy'}(...)",
            "target_cwe": pattern.cwe,
            "based_on": pattern.pattern_id,
        }
