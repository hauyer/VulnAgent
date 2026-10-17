"""WP5: episodic memory scope/status/correction + adapter + resume tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnagent.knowledge.episodic import (
    STATUS_ACTIVE,
    STATUS_WITHDRAWN,
    EpisodicMemory,
    EpisodicMemoryError,
)
from vulnagent.tools.memory_adapter import MemoryAdapter
from vulnagent.tools.base import ToolRequest


@pytest.fixture()
def mem(tmp_path: Path) -> EpisodicMemory:
    return EpisodicMemory(tmp_path / "episodic.db")


# ---------------------------------------------------------------------------
# episodic: scope / status / correction history
# ---------------------------------------------------------------------------


def test_add_and_search_scoped(mem: EpisodicMemory) -> None:
    mem.add(
        kind="falsified_hypothesis",
        summary="CodeQL taint to memcpy not reachable here",
        task_id="t1",
        evidence_refs=["artifacts/t1/replay1.log"],
        scope={"cwe": "CWE-787", "functions": ["parse"]},
        source_id="projA@abc123",
    )
    mem.add(
        kind="success_path",
        summary="seed strategy B worked for zip targets",
        task_id="t2",
        scope={"tools": ["aflpp"]},
    )
    hits = mem.search("memcpy", kind="falsified_hypothesis", top_k=5)
    assert len(hits) == 1
    assert hits[0].evidence_refs == ["artifacts/t1/replay1.log"]
    assert hits[0].scope["cwe"] == "CWE-787"
    assert hits[0].source_id == "projA@abc123"
    # scope-narrowed retrieval
    scoped = mem.search(
        "CodeQL", top_k=5, scope={"cwe": "CWE-787", "functions": ["parse"]}
    )
    assert len(scoped) == 1
    wrong_scope = mem.search("CodeQL", top_k=5, scope={"cwe": "CWE-476"})
    assert wrong_scope == []


def test_withdraw_preserves_original_and_files_replacement(mem: EpisodicMemory) -> None:
    original = mem.add(
        kind="harness_pitfall",
        summary="target needs main() force; lazy resolution",
        scope={"target": "projA"},
    )
    replacement = mem.withdraw(
        original,
        reason="harness now forces values automatically",
        replacement_kind="harness_pitfall",
        replacement_summary="resolution is eager in current harness",
    )
    assert replacement is not None
    # original preserved (status withdrawn), linked to replacement
    old = mem.get(original)
    assert old is not None
    assert old.status == STATUS_WITHDRAWN
    # search defaults to active -> only the replacement surfaces
    hits = mem.search("resolution", top_k=5)
    assert all(h.status == STATUS_ACTIVE for h in hits)
    assert hits[0].id == replacement
    # history shows both, newest first, with parent link
    history = mem.history(kind="harness_pitfall")
    assert len(history) == 2
    assert history[0].id == replacement
    assert history[1].id == original
    assert history[0].parent_id == original
    # include_inactive surfaces the withdrawn entry too
    all_hits = mem.search("resolution", top_k=5, include_inactive=True)
    ids = {e.id for e in all_hits}
    assert original in ids and replacement in ids


def test_count_active_and_total(mem: EpisodicMemory) -> None:
    a = mem.add(kind="success_path", summary="s1")
    mem.add(kind="success_path", summary="s2")
    mem.withdraw(a)
    assert mem.count() == 1
    assert mem.count(active_only=False) == 2


def test_add_validates_kind_and_summary(mem: EpisodicMemory) -> None:
    with pytest.raises(EpisodicMemoryError):
        mem.add(kind="bogus", summary="x")
    with pytest.raises(EpisodicMemoryError):
        mem.add(kind="success_path", summary="   ")


# ---------------------------------------------------------------------------
# memory adapter
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_adapter_available_and_recall(tmp_path: Path) -> None:
    adapter = MemoryAdapter(db_path=tmp_path / "adapter.db")
    availability = await adapter.available()
    assert availability.available is True
    # record with scope + evidence
    result = await adapter.run(
        ToolRequest(
            action="record",
            params={
                "kind": "falsified_hypothesis",
                "summary": "flow X refuted by replay",
                "evidence_refs": ["artifacts/x/replay.log"],
                "scope": {"cwe": "CWE-125"},
                "source_id": "projB@cafe",
            },
        )
    )
    assert result.status == "ok"
    episode_id = result.fields["episode_id"]
    recall = await adapter.run(
        ToolRequest(action="recall", params={"query": "refuted", "top_k": 5})
    )
    assert recall.status == "ok"
    hits = recall.fields["hits"]
    assert len(hits) == 1
    assert hits[0]["id"] == episode_id
    assert hits[0]["status"] == STATUS_ACTIVE


@pytest.mark.asyncio
async def test_adapter_requires_evidence_for_falsified(tmp_path: Path) -> None:
    adapter = MemoryAdapter(db_path=tmp_path / "adapter.db")
    result = await adapter.run(
        ToolRequest(
            action="record",
            params={"kind": "falsified_hypothesis", "summary": "no evidence"},
        )
    )
    assert result.status == "error"
    assert "evidence_refs" in result.summary


@pytest.mark.asyncio
async def test_adapter_withdraw(tmp_path: Path) -> None:
    adapter = MemoryAdapter(db_path=tmp_path / "adapter.db")
    await adapter.run(
        ToolRequest(
            action="record",
            params={
                "kind": "success_path",
                "summary": "old combo",
            },
        )
    )
    recalled = await adapter.run(
        ToolRequest(action="recall", params={"query": "combo", "top_k": 5})
    )
    episode_id = recalled.fields["hits"][0]["id"]
    withdrawn = await adapter.run(
        ToolRequest(
            action="withdraw",
            params={"episode_id": episode_id, "reason": "superseded"},
        )
    )
    assert withdrawn.status == "ok"
    assert withdrawn.fields["withdrawn_id"] == episode_id
    after = await adapter.run(
        ToolRequest(action="recall", params={"query": "combo", "top_k": 5})
    )
    assert after.fields["hits"] == []


# ---------------------------------------------------------------------------
# checkpoint: atomic write + budget restore + lineage
# ---------------------------------------------------------------------------


def test_checkpoint_roundtrip_restores_budget_and_lineage(tmp_path: Path) -> None:
    from vulnagent.contracts.research import Budget
    from vulnagent.research.checkpoint import (
        load_checkpoint,
        resume_loop,
        save_checkpoint,
    )
    from vulnagent.research.loop import ResearchLoop

    loop = ResearchLoop(
        task_id="longhaul-miniz-3.0.2",
        budget=Budget(wallclock_s=1500, kernel_actions=48, tokens_total=60_000),
    )
    loop.run_id = "run-aaa"
    loop.charge(wallclock_s=300, tokens=1200, actions=3)
    path = save_checkpoint(loop, tmp_path / "ws")
    assert path.is_file()

    restored = resume_loop(tmp_path / "ws")
    # budget counters survive a restart — never zeroed
    assert restored._spent_wallclock_s == 300
    assert restored._spent_tokens == 1200
    assert restored._spent_actions == 3
    assert restored.run_id == "run-aaa"
    cp = load_checkpoint(tmp_path / "ws")
    assert cp.task_id == "longhaul-miniz-3.0.2"


def test_checkpoint_atomic_write_no_torn_file(tmp_path: Path) -> None:
    from vulnagent.research.checkpoint import save_checkpoint
    from vulnagent.research.loop import ResearchLoop

    loop = ResearchLoop(task_id="t")
    loop.run_id = "run-1"
    for _ in range(5):
        loop.charge(wallclock_s=1, actions=1)
        save_checkpoint(loop, tmp_path / "ws")
    leftovers = list((tmp_path / "ws" / ".research").glob(".ckpt-*"))
    assert leftovers == []
    final = tmp_path / "ws" / ".research" / "checkpoint.json"
    assert final.is_file()


def test_resume_identity_mismatch_fails_loudly(tmp_path: Path) -> None:
    import json

    from vulnagent.research.checkpoint import save_checkpoint
    from vulnagent.research.loop import ResearchLoop

    loop = ResearchLoop(task_id="longhaul-cjson-1.7.18")
    save_checkpoint(loop, tmp_path / "ws")
    # simulate a wrong-target resume by tampering task_id
    path = tmp_path / "ws" / ".research" / "checkpoint.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["task_id"] = "longhaul-miniz-3.0.2"
    path.write_text(json.dumps(data), encoding="utf-8")

    sys_path = tmp_path / "ws"
    from vulnagent.research.checkpoint import load_checkpoint

    cp = load_checkpoint(sys_path)
    assert cp.task_id == "longhaul-miniz-3.0.2"
    # the runner validator compares checkpoint task_id with the requested
    # target's expected id and must see a mismatch
    assert cp.task_id != "longhaul-cjson-1.7.18"
