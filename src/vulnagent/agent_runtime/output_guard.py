"""Structured-output guard and visible-text budget (P0-2).

The evolution guide's second conclusion: separate *thinking* from *speaking*.
Discovery agents must emit only schema-structured artifacts
(``VulnerabilityCandidate`` / ``Evidence``), and their visible free text must
stay bounded so long analysis output cannot rot the context window.  This
guard is applied by the runtime to every agent result before merge:

* ``findings`` / ``evidence`` stay schema-valid (they are Pydantic contracts);
* free text inside message payloads and structured descriptions is shortened
  to the visible budget;
* every truncation is recorded for tracing (never silently dropped).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from vulnagent.contracts import AgentMessage, AgentResult

# Routes whose results are discovery products subject to the structured
# output rule (candidate + evidence only, bounded visible text).
DISCOVERY_ROUTES = frozenset(
    {
        "source_analysis",
        "binary_analysis",
        "fuzz",
        "code_audit",
        "code_deobfuscation",
        "program_restoration",
        "llm_vulnerability",
    }
)

_TRUNCATION_MARK = "…[truncated]"


@dataclass(frozen=True, slots=True)
class TruncationRecord:
    """One visible-text truncation for observability."""

    location: str
    original_chars: int
    truncated_to: int


@dataclass(slots=True)
class OutputGuard:
    """Enforce bounded visible text while keeping artifacts schema-valid."""

    max_text_chars: int = 4000
    truncations: list[TruncationRecord] = field(default_factory=list)

    def guard(
        self, result: AgentResult, *, persisted_evidence_ids: frozenset[str] = frozenset(),
    ) -> AgentResult:
        """Guard visible output while retaining previously persisted Evidence."""
        self.truncations.clear()
        messages = [self._guard_message(item) for item in result.messages]
        findings = [self._guard_finding(item) for item in result.findings]
        evidence = [
            item if item.evidence_id in persisted_evidence_ids
            else self._guard_evidence(item)
            for item in result.evidence
        ]
        return AgentResult(
            agent_name=result.agent_name,
            success=result.success,
            messages=messages,
            findings=findings,
            evidence=evidence,
            verifications=result.verifications,
            reports=result.reports,
            artifacts=result.artifacts,
            error=result.error,
        )

    def _guard_message(self, message: AgentMessage) -> AgentMessage:
        payload = self._trim_text(
            message.payload,
            f"message:{message.message_id}/payload",
        )
        return message.model_copy(update={"payload": payload})

    def _guard_finding(self, finding: Any) -> Any:
        description = self._trim(
            finding.description,
            f"finding:{finding.vulnerability_id}/description",
        )
        metadata = self._trim_text(
            finding.metadata,
            f"finding:{finding.vulnerability_id}/metadata",
        )
        return finding.model_copy(
            update={"description": description, "metadata": metadata}
        )

    def _guard_evidence(self, evidence: Any) -> Any:
        description = self._trim(
            evidence.description,
            f"evidence:{evidence.evidence_id}/description",
        )
        data = self._trim_text(
            evidence.data,
            f"evidence:{evidence.evidence_id}/data",
        )
        return evidence.model_copy(
            update={"description": description, "data": data}
        )

    def _trim_text(self, value: Any, location: str) -> Any:
        if isinstance(value, str):
            return self._trim(value, location)
        if isinstance(value, dict):
            return {
                key: self._trim_text(item, f"{location}/{key}")
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [
                self._trim_text(item, f"{location}[{index}]")
                for index, item in enumerate(value)
            ]
        return value

    def _trim(self, text: str, location: str) -> str:
        if len(text) <= self.max_text_chars:
            return text
        self.truncations.append(
            TruncationRecord(
                location=location,
                original_chars=len(text),
                truncated_to=self.max_text_chars,
            )
        )
        return f"{text[:self.max_text_chars]}{_TRUNCATION_MARK}"


__all__ = ["DISCOVERY_ROUTES", "OutputGuard", "TruncationRecord"]
