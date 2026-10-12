"""Role slots and system prompts (section 6.3 / 6.4).

The five research roles are prompt modes over the same kernel session —
they are NOT resident agents (AGENTS.md 2.1 forbids "sequential prompts
as multi-agent"). Each role has: a system prompt (5 fixed sections), a
model tier, and write-permission constraints. Prompts live in
``configs/prompts/research/*.txt``; this module loads them deterministically.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path

_PROMPTS_ROOT = (
    Path(__file__).resolve().parents[3] / "configs" / "prompts" / "research"
)

_FALLBACK_SYSTEM = """角色与目标：你在明确授权的目标上做漏洞研究，目标是让证据说话。当前状态：{state}。本状态任务：{task}。
证据纪律：工具输出=事实，你的话=推断，必须分列；模型推理不能自证漏洞；harness 自崩不算漏洞；不得编造路径/输出；引用必须给 artifact 路径。
安全边界：禁网；不得尝试逃逸；不得触达授权 scope 外目标；不得生成武器化利用。
输出：只输出本状态要求的结构化字段，自由文本受 OutputGuard 限制。"""


class Role(str, Enum):
    LEAD = "lead"
    TOOLSMITH = "toolsmith"
    TRIAGE = "triage"
    CRITIC = "critic"
    LIBRARIAN = "librarian"


@dataclass(frozen=True, slots=True)
class RoleSpec:
    """One role slot: prompt file, model tier, and write constraints."""

    role: Role
    tier: str  # T1 / T2 / T3
    prompt_file: str
    can_write_candidate: bool = False
    can_write_hypothesis: bool = False


_ROLE_SPECS: dict[Role, RoleSpec] = {
    Role.LEAD: RoleSpec(
        role=Role.LEAD,
        tier="T1",
        can_write_hypothesis=True,
        prompt_file="lead.txt",
    ),
    Role.TOOLSMITH: RoleSpec(
        role=Role.TOOLSMITH,
        tier="T2",
        prompt_file="toolsmith.txt",
    ),
    Role.TRIAGE: RoleSpec(
        role=Role.TRIAGE,
        tier="T1",
        prompt_file="triage.txt",
    ),
    Role.CRITIC: RoleSpec(
        role=Role.CRITIC,
        tier="T1",
        prompt_file="critic.txt",
    ),
    Role.LIBRARIAN: RoleSpec(
        role=Role.LIBRARIAN,
        tier="T2",
        prompt_file="librarian.txt",
    ),
}


class RoleError(RuntimeError):
    """Role spec is missing its prompt file or violates constraints."""


class RoleManager:
    """Load role system prompts with deterministic fallback."""

    def __init__(self, prompts_root: Path | None = None) -> None:
        self.root = Path(prompts_root or _PROMPTS_ROOT)

    def spec(self, role: Role) -> RoleSpec:
        return _ROLE_SPECS[role]

    def system_prompt(self, role: Role, *, state: str, task: str) -> str:
        spec = self.spec(role)
        path = self.root / spec.prompt_file
        if path.is_file():
            template = path.read_text(encoding="utf-8")
        else:
            template = _FALLBACK_SYSTEM
        return (
            template.replace("{state}", state).replace("{task}", task)
        )

    def assert_prompt_files_present(self) -> list[str]:
        """Return missing prompt files (used by tests / CI)."""
        missing = [
            spec.prompt_file
            for spec in _ROLE_SPECS.values()
            if not (self.root / spec.prompt_file).is_file()
        ]
        return missing
