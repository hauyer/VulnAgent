"""PUBLIC CONTRACT: safe fuzzing boundary."""
from typing import Any, Protocol
from pydantic import Field
from .common import ContractModel
from .evidence import Evidence

# Optional opt-in for an engine whose run method durably emits its first Task
# Evidence before any model, build, or target execution side effect. An engine
# may additionally expose ``can_safely_replay_pre_execution`` to validate one
# exact, side-effect-free Evidence prefix and workspace state. Without that
# validator, recovery requires an empty Discovery/Fuzz result ledger.
SAFE_PRE_EXECUTION_REPLAY_CONTRACT = "research-discovery-pre-evidence/1"

class FuzzRequest(ContractModel):
    task_id: str
    target_id: str
    target_path: str
    authorized: bool = False
    time_budget_seconds: int = Field(default=1, ge=0)
    metadata: dict[str, Any] = Field(default_factory=dict)

class FuzzResult(ContractModel):
    task_id: str
    target_id: str
    executed: bool = False
    crashes: int = Field(default=0, ge=0)
    coverage: float | None = Field(default=None, ge=0.0)
    evidence: list[Evidence] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

class FuzzEngine(Protocol):
    async def run(self, request: FuzzRequest) -> FuzzResult: ...
