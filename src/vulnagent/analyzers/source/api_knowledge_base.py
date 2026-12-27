"""Dangerous API knowledge base.

Categorizes APIs by risk level and associated CWE.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

__all__ = ["APIRiskLevel", "APIKnowledgeBase"]


class APIRiskLevel(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True, slots=True)
class APIInfo:
    name: str
    risk: APIRiskLevel
    cwe: str
    description: str


class APIKnowledgeBase:
    """Built-in knowledge of dangerous C APIs."""

    def __init__(self):
        self._apis: dict[str, APIInfo] = {}
        self._load_defaults()

    def _load_defaults(self) -> None:
        defaults = [
            ("strcpy", APIRiskLevel.CRITICAL, "CWE-120", "No bounds check"),
            ("strcat", APIRiskLevel.CRITICAL, "CWE-120", "No bounds check on append"),
            ("sprintf", APIRiskLevel.CRITICAL, "CWE-120", "Format string overflow"),
            ("gets", APIRiskLevel.CRITICAL, "CWE-120", "Unbounded read"),
            ("scanf", APIRiskLevel.HIGH, "CWE-120", "Unbounded field read"),
            ("memcpy", APIRiskLevel.HIGH, "CWE-119", "Manual bounds required"),
            ("strncpy", APIRiskLevel.MEDIUM, "CWE-119", "May not null-terminate"),
            ("system", APIRiskLevel.CRITICAL, "CWE-78", "Command injection"),
            ("popen", APIRiskLevel.HIGH, "CWE-78", "Shell command execution"),
            ("malloc", APIRiskLevel.LOW, "CWE-190", "Integer overflow risk"),
            ("free", APIRiskLevel.MEDIUM, "CWE-415", "Double-free risk"),
        ]
        for name, risk, cwe, desc in defaults:
            self._apis[name] = APIInfo(name=name, risk=risk, cwe=cwe, description=desc)

    def get(self, api_name: str) -> APIInfo | None:
        return self._apis.get(api_name)

    def by_risk(self, level: APIRiskLevel) -> list[APIInfo]:
        return [a for a in self._apis.values() if a.risk == level]

    def is_dangerous(self, api_name: str) -> bool:
        info = self._apis.get(api_name)
        return info is not None and info.risk in (APIRiskLevel.CRITICAL, APIRiskLevel.HIGH)
