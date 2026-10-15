"""Internal unified case ledger (DTO layer, not part of the frozen public contract).

依据 ``docs/current/course_high_score_guide.md`` §8。本包不导出到
``vulnagent.contracts``；公共 Schema（Task/AgentMessage/VulnerabilityCandidate/
Evidence）保持冻结。
"""

from .case_ledger import (
    FIX_FIXED_COMPARED,
    FIX_NOT_APPLICABLE,
    FIX_NOT_FIXED,
    FIX_STATUS_VALUES,
    FIX_VULNERABLE_ONLY,
    JUDGE_NOT_SUBMITTED,
    JUDGE_PASSED,
    JUDGE_PENDING,
    JUDGE_REJECTED,
    JUDGE_STATUS_VALUES,
    SEVERITY_VALUES,
    SOURCE_AGENT_AUTONOMOUS,
    SOURCE_HUMAN_AI_COLLAB,
    SOURCE_KNOWN_DISCLOSURE,
    SOURCE_REFERENCE_REPRO,
    SOURCE_TEACHING_SAMPLE,
    SOURCE_VALUES,
    CaseEntry,
    CaseLedger,
)
from .known_cases import build_known_ledger

__all__ = [
    "CaseEntry",
    "CaseLedger",
    "build_known_ledger",
    "SOURCE_VALUES",
    "SOURCE_TEACHING_SAMPLE",
    "SOURCE_KNOWN_DISCLOSURE",
    "SOURCE_REFERENCE_REPRO",
    "SOURCE_HUMAN_AI_COLLAB",
    "SOURCE_AGENT_AUTONOMOUS",
    "SEVERITY_VALUES",
    "FIX_STATUS_VALUES",
    "FIX_NOT_APPLICABLE",
    "FIX_VULNERABLE_ONLY",
    "FIX_FIXED_COMPARED",
    "FIX_NOT_FIXED",
    "JUDGE_STATUS_VALUES",
    "JUDGE_NOT_SUBMITTED",
    "JUDGE_PENDING",
    "JUDGE_PASSED",
    "JUDGE_REJECTED",
]
