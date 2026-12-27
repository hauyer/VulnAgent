"""Common agent contract."""

from abc import ABC, abstractmethod

from vulnagent.contracts import AgentResult, AnalysisContext, Task


class BaseAgent(ABC):
    """Base interface implemented by every agent."""

    name: str

    # P1-2 layer 2: one stable instruction block per role, written into the
    # agent definition and reused verbatim across runs.
    instructions: str = ""

    def build_system_prompt(self, *, extra_knowledge: str = "") -> str:
        """Assemble the three-layer system prompt for this role.

        Layer 1 (stable cacheable prefix) + layer 2 (role instructions) are
        byte-for-byte stable; trigger-injected knowledge is appended at the
        tail so the cacheable head never changes.
        """
        from vulnagent.prompts import STABLE_PREFIX

        parts = [STABLE_PREFIX]
        if self.instructions:
            parts.append(self.instructions)
        if extra_knowledge:
            parts.append(extra_knowledge)
        return "\n".join(parts)

    @abstractmethod
    async def run(self, task: Task, context: AnalysisContext) -> AgentResult:
        """Run the agent without mutating global state."""
