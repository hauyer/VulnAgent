"""ACI feedback normalization (section 7.6).

Every tool result is rendered to the AI with one compact template:
<one-line result> / <key fields> / <artifact pointers> / <next actions>
/ <recovery hint on failure>. Tool-specific long help never enters the
context; details are pulled on demand via fs.read.
"""

from __future__ import annotations

from .base import ToolResult


def render_feedback(result: ToolResult, *, max_fields: int = 6) -> str:
    """Render a ToolResult into the compact ACI feedback text."""
    status = result.status
    lines: list[str] = []

    if status == "ok":
        lines.append(f"OK: {result.summary or 'done'}")
    elif status == "timeout":
        lines.append(f"TIMEOUT: {result.summary or 'exceeded budget'}")
    else:
        lines.append(f"ERROR({status}): {result.summary or 'failed'}")

    fields = list(result.fields.items())[:max_fields]
    for key, value in fields:
        lines.append(f"- {key}: {_shorten(value)}")

    if result.artifacts:
        pointers = ", ".join(
            f"{a.get('evidence_hint', 'artifact')}->{a.get('path', '?')}"
            for a in result.artifacts[:5]
        )
        lines.append(f"artifacts: {pointers}")

    if result.next_actions:
        lines.append("next: " + " | ".join(result.next_actions[:3]))

    if status not in {"ok", "timeout"} and result.recovery_hint:
        lines.append(f"fix: {result.recovery_hint}")

    return "\n".join(lines)


def _shorten(value: object, limit: int = 160) -> str:
    text = str(value)
    if len(text) <= limit:
        return text
    return text[:limit] + "..."
