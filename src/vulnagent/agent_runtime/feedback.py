"""ACI-style compact tool feedback (P0-3).

SWE-agent showed that rebuilding the *tool interface* — not the prompt — is
the highest-leverage change: commands with the fewest options, feedback that
is dense but compact, and built-in error recovery hints.  This module
implements that contract for the logical ToolRegistry:

* ``compact`` shortens long tool output to a head + artifact path instead of
  streaming the whole body into the context window;
* ``recovery_hint`` maps failure families to one actionable next step;
* ``absolutize`` forces absolute paths so tools never guess working
  directories.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class CompactFeedback:
    """One bounded tool-feedback message."""

    text: str
    artifact_path: str | None
    original_chars: int
    truncated: bool


class FeedbackPolicy:
    """Dense-but-compact feedback policy with recovery hints."""

    def __init__(
        self,
        max_feedback_chars: int = 2000,
        artifact_dir: str | Path | None = None,
    ) -> None:
        if max_feedback_chars < 1:
            raise ValueError("max_feedback_chars must be positive")
        self.max_feedback_chars = max_feedback_chars
        self.artifact_dir = (
            Path(artifact_dir) if artifact_dir is not None else None
        )

    def compact(self, value: Any, *, label: str = "tool") -> CompactFeedback:
        """Return a compact representation, spilling long bodies to disk."""
        text = value if isinstance(value, str) else _json_compact(value)
        if len(text) <= self.max_feedback_chars:
            return CompactFeedback(
                text=text,
                artifact_path=None,
                original_chars=len(text),
                truncated=False,
            )
        artifact_path = self._persist(text, label)
        # ``artifact_path`` is a separate structured field, so never append
        # an absolute filesystem path to model-facing text.  Windows paths in
        # particular can be longer than the entire feedback budget.  Reserve
        # room for a compact marker and guarantee the configured hard limit.
        suffix = f"…[truncated {len(text) - self.max_feedback_chars} chars]"
        if len(suffix) >= self.max_feedback_chars:
            compact = suffix[: self.max_feedback_chars]
        else:
            head_chars = self.max_feedback_chars - len(suffix)
            compact = text[:head_chars] + suffix
        return CompactFeedback(
            text=compact,
            artifact_path=artifact_path,
            original_chars=len(text),
            truncated=True,
        )

    def _persist(self, text: str, label: str) -> str | None:
        if self.artifact_dir is None:
            return None
        self.artifact_dir.mkdir(parents=True, exist_ok=True)
        safe = "".join(ch for ch in label if ch.isalnum() or ch in "._-") or "tool"
        path = self.artifact_dir / f"{safe}.txt"
        path.write_text(text, encoding="utf-8")
        return str(path.resolve())

    @staticmethod
    def recovery_hint(exc: Exception) -> str:
        """Return one actionable hint per failure family (ACI recovery)."""
        mapping = (
            (FileNotFoundError, "verify the absolute target path exists before calling the tool"),
            (PermissionError, "grant read permission or run inside the authorized workspace"),
            (TimeoutError, "raise the tool timeout or narrow the input surface"),
        )
        for exc_type, hint in mapping:
            if isinstance(exc, exc_type):
                return f"recovery: {hint}"
        return "recovery: re-run with a smaller input and check the tool prerequisites"

    @staticmethod
    def absolutize(path: str | Path) -> str:
        """Force an absolute path for every tool argument that is a path."""
        return str(Path(path).resolve())


def _json_compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


__all__ = ["CompactFeedback", "FeedbackPolicy"]
