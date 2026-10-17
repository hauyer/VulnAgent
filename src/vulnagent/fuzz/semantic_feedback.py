"""Stage 1: Semantic feedback (IJON-style annotations).

Annotate source variables with semantic state, then extract those states
from run logs to guide fuzzing beyond pure edge coverage.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["SemanticAnnotation", "SemanticFeedback"]


@dataclass(frozen=True, slots=True)
class SemanticAnnotation:
    variable: str
    state_value: int
    annotation_type: str  # "max" | "set" | "hash" | "cmp"


class SemanticFeedback:
    """Generate IJON-style annotations and extract runtime states."""

    ANNOTATION_TEMPLATE = '__ijon_annotate("{var}", {val});'

    def annotate(self, source: str, variable: str, value: int) -> str:
        """Insert an IJON annotation line after a variable assignment."""
        line = self.ANNOTATION_TEMPLATE.format(var=variable, val=value)
        return f"{source}\n{line}"

    def extract_states(self, run_log: str) -> list[dict]:
        """Parse run log for annotation states (lines like ANNOT:var=value)."""
        states: list[dict] = []
        for line in run_log.splitlines():
            if line.startswith("ANNOT:"):
                body = line[len("ANNOT:"):]
                if "=" in body:
                    var, val = body.split("=", 1)
                    try:
                        states.append({"variable": var, "value": int(val)})
                    except ValueError:
                        continue
        return states

    def detect_new_state(self, before: list[dict], after: list[dict]) -> bool:
        """True if after has any state value not seen in before."""
        before_set = {(s["variable"], s["value"]) for s in before}
        after_set = {(s["variable"], s["value"]) for s in after}
        return bool(after_set - before_set)
