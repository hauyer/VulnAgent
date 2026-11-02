"""Correlation context for one bounded Discovery action and its Runner calls."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from typing import Iterator


@dataclass(slots=True)
class ResearchOperationCapture:
    """Bounded, secret-safe summaries of Runner invocations in one action."""

    operation_id: str
    decision_evidence_id: str | None = None
    max_calls: int = 32
    call_count: int = 0
    calls: list[dict[str, object]] = field(default_factory=list)

    def add(self, call: dict[str, object]) -> None:
        self.call_count += 1
        if len(self.calls) < self.max_calls:
            self.calls.append(call)

    def snapshot(self) -> dict[str, object]:
        """Return a bounded projection; raw commands and filesystem paths stay out."""
        return {
            "operation_id": self.operation_id,
            "calls": [dict(call) for call in self.calls],
            "call_count": self.call_count,
            "truncated": self.call_count > len(self.calls),
        }


_CURRENT_OPERATION: ContextVar[ResearchOperationCapture | None] = ContextVar(
    "vulnagent_research_operation", default=None,
)


@contextmanager
def bind_research_operation(
    operation_id: str, *, decision_evidence_id: str | None = None,
) -> Iterator[ResearchOperationCapture]:
    """Bind an operation capture while a formal turn action calls adapters."""
    capture = ResearchOperationCapture(
        operation_id=operation_id,
        decision_evidence_id=decision_evidence_id,
    )
    token: Token[ResearchOperationCapture | None] = _CURRENT_OPERATION.set(capture)
    try:
        yield capture
    finally:
        _CURRENT_OPERATION.reset(token)


def current_research_operation() -> tuple[str, str | None] | None:
    """Return the active operation and its decision Evidence reference, if any."""
    capture = _CURRENT_OPERATION.get()
    if capture is None:
        return None
    return capture.operation_id, capture.decision_evidence_id


def record_runner_invocation(
    *,
    runner: str,
    image: str,
    container_name: str,
    timeout_seconds: float,
    inner_command_sha256: str,
    runner_argv_sha256: str,
) -> None:
    """Record a Runner call only when it belongs to an active research action."""
    capture = _CURRENT_OPERATION.get()
    if capture is None:
        return
    capture.add({
        "runner": runner[:120],
        "image": image[:200],
        "container_name": container_name[:120],
        "timeout_seconds": max(0.0, float(timeout_seconds)),
        "inner_command_sha256": inner_command_sha256,
        "runner_argv_sha256": runner_argv_sha256,
    })


def record_runner_output(
    *,
    container_name: str,
    stdout_artifact: str,
    stderr_artifact: str,
    manifest_artifact: str,
    manifest_sha256: str,
    stdout_sha256: str,
    stderr_sha256: str,
    stdout_bytes: int,
    stderr_bytes: int,
    stdout_stored_bytes: int,
    stderr_stored_bytes: int,
    complete: bool,
) -> None:
    """Attach bounded, workspace-relative output artifacts to a Runner call."""
    capture = _CURRENT_OPERATION.get()
    if capture is None:
        return
    paths = (stdout_artifact, stderr_artifact, manifest_artifact)
    if any(
        not isinstance(path, str) or not path or len(path) > 512
        or path.startswith(("/", "\\")) or ".." in path.replace("\\", "/").split("/")
        for path in paths
    ):
        raise ValueError("runner output artifact must be workspace-relative")
    call = next((
        item for item in reversed(capture.calls)
        if item.get("container_name") == container_name
    ), None)
    if call is None:
        return
    call["output"] = {
        "stdout_artifact": stdout_artifact.replace("\\", "/"),
        "stderr_artifact": stderr_artifact.replace("\\", "/"),
        "manifest_artifact": manifest_artifact.replace("\\", "/"),
        "manifest_sha256": manifest_sha256,
        "stdout_sha256": stdout_sha256,
        "stderr_sha256": stderr_sha256,
        "stdout_bytes": max(0, int(stdout_bytes)),
        "stderr_bytes": max(0, int(stderr_bytes)),
        "stdout_stored_bytes": max(0, int(stdout_stored_bytes)),
        "stderr_stored_bytes": max(0, int(stderr_stored_bytes)),
        "complete": bool(complete),
    }
