"""Keep final report projections aligned with the repository's exact Task version."""

from vulnagent.contracts import AgentMessageType, AnalysisContext


def bind_terminal_reports(snapshot: AnalysisContext) -> None:
    """Bind the final Task after repository timestamps have been assigned."""
    for report in snapshot.reports:
        report.content["task"] = snapshot.task.model_dump(mode="json")
    # An earlier report attempt may have been superseded during recovery.
    # Only the last result can represent the published report.
    messages = [m for m in snapshot.messages if m.message_type is AgentMessageType.REPORT_RESULT]
    for message in messages:
        message.payload.pop("report", None)
    if messages and snapshot.reports:
        messages[-1].payload["report"] = snapshot.reports[-1].model_dump(mode="json")
