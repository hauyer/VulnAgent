"""Contract tests for the research track (contracts/research.py, appendix B)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from vulnagent.contracts.research import (
    Budget,
    ExperimentKind,
    ExperimentPlan,
    ExperimentRecord,
    HypothesisRecord,
    JournalEntry,
    PivotRecord,
    ResearchJournal,
)


def _plan(**overrides: object) -> ExperimentPlan:
    base: dict[str, object] = {
        "kind": ExperimentKind.harness_fuzz,
        "tools": ["libfuzzer"],
        "input_space": "structured xml tokens",
        "success_criteria": ["ASan heap-buffer-overflow at xml.cpp:120"],
        "falsification_criteria": [
            "20000 multi-byte directed inputs without a crash falsify",
        ],
        "time_budget_s": 1200,
    }
    base.update(overrides)
    return ExperimentPlan.model_validate(base)


def test_plan_requires_falsification_criteria() -> None:
    with pytest.raises(ValidationError):
        _plan(falsification_criteria=[])


def test_plan_rejects_empty_string_criteria() -> None:
    with pytest.raises(ValidationError):
        _plan(falsification_criteria=["  ", ""])


def test_plan_rejects_tool_entries_with_paths() -> None:
    with pytest.raises(ValidationError):
        _plan(tools=["/workspace/harness/x.sh"])


def test_plan_accepts_plain_names() -> None:
    plan = _plan()
    assert plan.kind == ExperimentKind.harness_fuzz
    assert plan.falsification_criteria[0].startswith("20000")


def test_budget_defaults() -> None:
    budget = Budget()
    assert budget.wallclock_s == 14_400
    assert budget.kernel_actions == 200
    assert budget.reflexion_rounds == 5
    assert budget.pivots == 2


def test_budget_rejects_zero_wallclock() -> None:
    with pytest.raises(ValidationError):
        Budget(wallclock_s=0)


def test_hypothesis_record_falsifiability() -> None:
    record = HypothesisRecord.model_validate(
        {
            "hypothesis_id": "H3",
            "task_id": "t1",
            "title": "byte/char length confusion in text node",
            "attack_surface_ref": "xml.cpp:textNode",
            "source": "fuzz input bytes",
            "sink": "memcpy len",
            "presumed_path": ["Parse", "textNode"],
            "predicted_fault": "heap-buffer-overflow write",
            "experiment_plan": _plan(),
        }
    )
    assert record.plan_is_falsifiable()


def test_hypothesis_requires_title_and_fault() -> None:
    with pytest.raises(ValidationError):
        HypothesisRecord.model_validate(
            {
                "hypothesis_id": "H4",
                "task_id": "t1",
                "title": "",
                "attack_surface_ref": "x",
                "source": "s",
                "sink": "k",
                "predicted_fault": "",
                "experiment_plan": _plan(),
            }
        )


def test_pivot_record_requires_fields() -> None:
    with pytest.raises(ValidationError):
        PivotRecord.model_validate(
            {"reason": "", "new_information": "x", "next_tool_domain": "y"}
        )


def test_journal_requires_action_and_why() -> None:
    entry = JournalEntry.model_validate(
        {
            "seq": 0,
            "state": "RECON",
            "last_finding": "build ok",
            "next_action": "run codeql build_db",
            "why": "cross-procedure taint needs a database",
        }
    )
    assert entry.seq == 0


def test_journal_rejects_missing_why() -> None:
    with pytest.raises(ValidationError):
        JournalEntry.model_validate(
            {"seq": 1, "state": "RECON", "next_action": "x", "why": ""}
        )


def test_experiment_record_defaults() -> None:
    record = ExperimentRecord.model_validate(
        {
            "experiment_id": "e1",
            "hypothesis_id": "H3",
            "plan": _plan(),
        }
    )
    assert record.status == "planned"
    assert record.build_attempts == 0


def test_research_journal_append_model() -> None:
    journal = ResearchJournal(task_id="t1")
    journal.entries.append(
        JournalEntry.model_validate(
            {"seq": 0, "state": "RECON", "next_action": "x", "why": "y"}
        )
    )
    assert journal.entries[0].seq == 0
    assert journal.checkpoint_at is None
