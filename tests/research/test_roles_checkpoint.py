"""Roles, checkpoint round-trip and prompt-file presence (M2)."""

from __future__ import annotations

import json

from vulnagent.contracts.research import Budget, ResearchJournal
from vulnagent.research.checkpoint import (
    load_checkpoint,
    resume_loop,
    save_checkpoint,
)
from vulnagent.research.loop import HypothesisBoard, ResearchLoop, ResearchState
from vulnagent.research.roles import Role, RoleManager

from test_loop import _hypothesis, _loop  # reuse fixtures


class TestRoles:
    def test_all_five_roles_present(self) -> None:
        manager = RoleManager()
        for role in Role:
            spec = manager.spec(role)
            assert spec.prompt_file
            assert spec.tier in {"T1", "T2", "T3"}

    def test_only_lead_can_write_hypothesis(self) -> None:
        manager = RoleManager()
        assert manager.spec(Role.LEAD).can_write_hypothesis
        for role in (Role.TOOLSMITH, Role.TRIAGE, Role.CRITIC, Role.LIBRARIAN):
            assert not manager.spec(role).can_write_hypothesis

    def test_prompt_files_all_present(self) -> None:
        manager = RoleManager()
        assert manager.assert_prompt_files_present() == []

    def test_system_prompt_interpolates_state(self) -> None:
        manager = RoleManager()
        prompt = manager.system_prompt(Role.LEAD, state="recon", task="map surfaces")
        assert "recon" in prompt
        assert "map surfaces" in prompt

    def test_fallback_when_prompt_missing(self, tmp_path) -> None:
        manager = RoleManager(prompts_root=tmp_path)
        assert manager.assert_prompt_files_present()
        prompt = manager.system_prompt(Role.CRITIC, state="triage", task="x")
        assert "证据纪律" in prompt  # fallback template loaded


class TestCheckpoint:
    def test_round_trip_preserves_state_and_budget(self, tmp_path) -> None:
        loop = _loop()
        loop.transition(ResearchState.SURFACE)
        loop.transition(ResearchState.HYPOTHESIZE)
        loop.charge(wallclock_s=300, cpu_minutes=5, tokens=9_000, actions=3)
        loop.board.add(_hypothesis(), round_no=1)
        loop.journal_entry(
            active_hypothesis="h1",
            last_finding="sink found",
            next_action="plan",
            why="verify hypothesis",
        )
        path = save_checkpoint(loop, tmp_path)
        assert path.is_file()

        restored = resume_loop(tmp_path)
        assert restored.task_id == loop.task_id
        assert restored.state == ResearchState.HYPOTHESIZE
        assert restored.round == loop.round
        assert restored._spent_tokens == 9_000
        assert restored.board.by_id("h1") is not None
        assert len(restored.journal.entries) == 1

    def test_load_checkpoint_json_fields(self, tmp_path) -> None:
        loop = _loop()
        save_checkpoint(loop, tmp_path)
        data = json.loads((tmp_path / ".research" / "checkpoint.json").read_text(encoding="utf-8"))
        assert data["task_id"] == "t1"
        assert data["state"] == "recon"

    def test_resume_without_checkpoint_raises(self, tmp_path) -> None:
        import pytest

        from vulnagent.research.checkpoint import CheckpointError

        with pytest.raises(CheckpointError):
            resume_loop(tmp_path)

    def test_budget_survives_round_trip(self, tmp_path) -> None:
        loop = ResearchLoop(task_id="t1", budget=Budget(wallclock_s=999))
        save_checkpoint(loop, tmp_path)
        restored = resume_loop(tmp_path)
        assert restored.budget.wallclock_s == 999
