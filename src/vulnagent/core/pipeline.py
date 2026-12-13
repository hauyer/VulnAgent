"""Single-stage agent execution and context aggregation."""

from copy import deepcopy
from dataclasses import dataclass
from typing import Any

from vulnagent.agents.base import BaseAgent
from vulnagent.utils.task_progress import observe_stage_progress
from vulnagent.utils.collaboration import record_quality_advice_messages
from vulnagent.contracts import (
    AgentResult,
    AnalysisContext,
    TaskStatus,
    VulnerabilityCandidate,
)


@dataclass(frozen=True)
class PipelineStage:
    """Bind one lifecycle state to one agent."""

    status: TaskStatus
    agent: BaseAgent


class Pipeline:
    """Execute one runtime-selected stage and aggregate its result."""

    async def execute_stage(
        self, stage: PipelineStage, context: AnalysisContext, *,
        metadata_updates: dict[str, Any] | None = None,
        allowed_metadata: tuple[str, ...] = (),
    ) -> AgentResult:
        """Give the agent an isolated input. Only stage-owned metadata may return."""
        inputs = context.model_copy(deep=True)

        def record(item, persist):
            # The budget is a recovery input for durable progress, even when
            # the stage never returns. Do not publish any other draft writes.
            keys = [key for key in ("task_budget", "verification_reserve_ms")
                    if key in allowed_metadata and key in inputs.metadata]
            previous = context.metadata.copy()
            context.metadata.update({key: deepcopy(inputs.metadata[key]) for key in keys})
            try:
                persist(item)
            except BaseException:
                context.metadata = previous
                raise
            if not any(e.evidence_id == item.evidence_id for e in inputs.evidence):
                inputs.evidence.append(item.model_copy(deep=True))

        with observe_stage_progress(record):
            result = await stage.agent.run(inputs.task, inputs)
        if metadata_updates is not None:
            for key in allowed_metadata:
                if key in inputs.metadata:
                    metadata_updates[key] = deepcopy(inputs.metadata[key])
        return result

    @staticmethod
    def merge(
        context: AnalysisContext,
        result: AgentResult,
        *,
        replace_findings: bool = False,
        stage_route: str | None = None,
    ) -> None:
        """Preflight the entire result before publishing any of its collections."""
        result = result.model_copy(deep=True)
        if replace_findings:
            missing_ids = Pipeline._undeclared_finding_drops(context.findings, result)
            if missing_ids:
                route = stage_route or result.agent_name
                raise ValueError(
                    "Finding replacement dropped candidates without declaration "
                    f"(route={route}): missing ids={missing_ids}"
                )
        evidence = list(context.evidence)
        existing_evidence = {item.evidence_id: item for item in context.evidence}
        for item in result.evidence:
            previous = existing_evidence.get(item.evidence_id)
            if previous is not None:
                if previous.model_dump(exclude={"created_at"}) != item.model_dump(
                    exclude={"created_at"},
                ):
                    raise ValueError(
                        f"Evidence ID conflicts during Pipeline merge: {item.evidence_id}"
                    )
                continue
            evidence.append(item)
            existing_evidence[item.evidence_id] = item
        context.messages.extend(result.messages)
        record_quality_advice_messages(context, result.messages)
        context.findings = result.findings if replace_findings else [*context.findings, *result.findings]
        context.evidence = evidence
        context.verifications.extend(result.verifications)
        context.reports.extend(result.reports)
        context.artifacts.extend(result.artifacts)

    @staticmethod
    def _undeclared_finding_drops(
        previous: list[VulnerabilityCandidate],
        result: AgentResult,
    ) -> list[str]:
        """Return input finding ids missing from ``result`` and not declared dropped.

        Two structured declarations are honoured: ``result.metadata
        ["dropped_ids"]`` and ``duplicate_ids`` recorded on a surviving
        canonical candidate. An absent or empty declaration means "nothing was
        dropped", so any missing id is an error.
        """
        raw_declared = result.metadata.get("dropped_ids") or ()
        if isinstance(raw_declared, str):
            raise ValueError(
                "dropped_ids must be a sequence of finding ids, not a string"
            )
        try:
            declared = {str(item) for item in raw_declared}
        except TypeError as exc:
            raise ValueError(
                "dropped_ids must be a sequence of finding ids"
            ) from exc
        # Canonical merging keeps the first candidate and records merged-away
        # ids on the survivor; honour that structured declaration instead of
        # demanding a second, redundant one.
        for item in result.findings:
            duplicates = (item.metadata or {}).get("duplicate_ids") or ()
            if not isinstance(duplicates, (list, tuple, set)):
                raise ValueError("duplicate_ids must be a sequence of finding ids")
            declared.update(str(duplicate) for duplicate in duplicates)
        output_ids = {item.vulnerability_id for item in result.findings}
        missing: list[str] = []
        for item in previous:
            identifier = item.vulnerability_id
            if identifier in output_ids or identifier in declared:
                continue
            if identifier in missing:
                continue
            missing.append(identifier)
        return missing
