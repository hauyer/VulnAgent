"""Structured planning agent with a bounded LLM advisory path."""

import json
from typing import Any

from vulnagent.agents.base import BaseAgent
from vulnagent.contracts import AgentMessage, AgentMessageType, AgentResult, AnalysisContext, TargetType, Task
from vulnagent.llm.base import BaseLLM
from vulnagent.llm.effort import ReasoningEffort
from vulnagent.prompts import role_instructions
from vulnagent.utils.ids import new_message_id


class PlannerAgent(BaseAgent):
    """Describe intended agents and capabilities without executing them."""

    name = "planner"
    instructions = role_instructions("planner")

    def __init__(
        self,
        llm: BaseLLM | None = None,
        *,
        code_audit_enabled: bool = False,
        reasoning_effort: str | ReasoningEffort | None = None,
    ) -> None:
        self.llm = llm
        self.code_audit_enabled = code_audit_enabled
        # P0-1 graded knob: ``None`` / ``off`` keep the legacy disabled
        # thinking-switch behavior; any other value drives the adapter.
        self.reasoning_effort = ReasoningEffort.parse(reasoning_effort)

    async def run(self, task: Task, context: AnalysisContext) -> AgentResult:
        analyzer = "binary_analysis" if task.target.target_type is TargetType.BINARY else "source_audit"
        selected_agents = [analyzer, "verification", "reviewer", "report"]
        requested_capabilities = (
            ["binary.inspect", "binary.logic", "binary.obfuscation"]
            if analyzer == "binary_analysis"
            else ["source.parse", "source.audit"]
        )
        if analyzer == "source_audit" and self.code_audit_enabled:
            selected_agents.insert(1, "code_audit")
        protected_binary = (
            analyzer == "binary_analysis"
            and (
                str(task.target.metadata.get("test_lab_category", "")).casefold()
                in {"packed_binary", "obfuscated_binary"}
                or str(task.target.file_format or "").casefold() in {"dex", "apk"}
            )
        )
        if protected_binary:
            selected_agents = [
                "program_restoration",
                "binary_analysis",
                "code_deobfuscation",
                "verification",
                "reviewer",
                "report",
            ]
            requested_capabilities.extend([
                "binary.restore",
                "binary.deobfuscate",
                "binary.parseability.validate",
            ])
        if task.target.metadata.get("fuzz_authorized") and task.target.metadata.get("dynamic_validation"):
            selected_agents.insert(1, "fuzz")
            requested_capabilities.append("fuzz.execute")
        if task.target.metadata.get("analysis_mode") == "research":
            selected_agents = ["fuzz", "verification", "reviewer", "report"]
            requested_capabilities = ["fuzz.execute", "verification.verify", "report.generate"]
        prepare_without_model = (
            task.target.metadata.get("analysis_mode") == "research"
            and task.target.metadata.get("execute") is not True
            and task.target.metadata.get("generate_harness") is not True
        )
        advisory = {} if prepare_without_model else await self._advisory(
            task, selected_agents, requested_capabilities,
        )
        rationale = str(
            advisory.get("rationale_summary")
            or f"Use {analyzer} for target type {task.target.target_type.value}."
        )[:500]
        message = AgentMessage(
            message_id=new_message_id(),
            task_id=task.task_id,
            sender=self.name,
            receiver="supervisor",
            message_type=AgentMessageType.PLAN,
            payload={
                "selected_agents": selected_agents,
                "rationale_summary": rationale,
                "priorities": {name: index + 1 for index, name in enumerate(selected_agents)},
                "requested_capabilities": requested_capabilities,
                "stop_conditions": ["report_generated", "max_agent_steps_reached"],
                "metadata": {
                    "dynamic": True,
                    "llm_advisory": advisory,
                    "routing_authority": "deterministic_supervisor",
                },
            },
        )
        return AgentResult(agent_name=self.name, messages=[message])

    async def _advisory(
        self,
        task: Task,
        selected_agents: list[str],
        requested_capabilities: list[str],
    ) -> dict[str, Any]:
        """Ask an injected model for non-authoritative structured advice."""
        if self.llm is None:
            return {"used": False, "status": "not_configured", "risk_focus": []}
        prompt = json.dumps(
            {
                "task": "prioritize a bounded vulnerability analysis plan",
                "target": {
                    "target_type": task.target.target_type.value,
                    "language": task.target.language,
                    "file_format": task.target.file_format,
                },
                "allowed_agents": selected_agents,
                "mandatory_capabilities": requested_capabilities,
                "output_schema": {
                    "rationale_summary": "single-line string",
                    "risk_focus": ["short structured labels"],
                },
                "constraints": [
                    "return JSON only",
                    "do not propose exploitation",
                    "do not reveal chain-of-thought",
                    "the deterministic supervisor remains route authority",
                ],
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        try:
            # P1-2: the system prompt is the three-layer assembly
            # (stable prefix + planner role instructions), not a private string.
            generation_kwargs: dict[str, Any] = {
                "system_prompt": self.build_system_prompt(),
                "max_tokens": 256,
                "temperature": 0.0,
                "response_format": {"type": "json_object"},
            }
            if self.reasoning_effort is None or self.reasoning_effort is ReasoningEffort.OFF:
                generation_kwargs["thinking"] = {"type": "disabled"}
            else:
                generation_kwargs["reasoning_effort"] = self.reasoning_effort
            response = await self.llm.generate(
                prompt,
                **generation_kwargs,
            )
            parsed = json.loads(response)
            if not isinstance(parsed, dict):
                raise ValueError("advisory response is not an object")
            raw_focus = parsed.get("risk_focus", [])
            risk_focus = (
                [str(item)[:80] for item in raw_focus[:8]]
                if isinstance(raw_focus, list)
                else []
            )
            raw_rationale = parsed.get("rationale_summary")
            rationale = (
                str(raw_rationale).replace("\r", " ").replace("\n", " ")[:500]
                if raw_rationale
                else None
            )
            return {
                "used": True,
                "status": "accepted",
                "provider": type(self.llm).__name__,
                "rationale_summary": rationale,
                "risk_focus": risk_focus,
            }
        except Exception as exc:
            return {
                "used": True,
                "status": "fallback",
                "provider": type(self.llm).__name__,
                "error_type": type(exc).__name__,
                "risk_focus": [],
            }
