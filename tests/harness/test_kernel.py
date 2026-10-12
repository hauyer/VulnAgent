"""ResearchKernel facade tests (workspace/snapshot/fs/evidence/budget)."""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnagent.contracts.research import Budget
from vulnagent.harness.kernel import KernelError, ResearchKernel
from vulnagent.harness.workspace import WorkspaceError
from vulnagent.tools.inventory import TargetProfile

_PROFILE = TargetProfile(
    target_type="source",
    language="c",
    has_source=True,
    can_rebuild=True,
)


@pytest.fixture
async def kernel(tmp_path: Path) -> ResearchKernel:
    return ResearchKernel(
        workspace_root=tmp_path / "workspaces",
        snapshots_root=tmp_path / "snapshots",
        backend=None,  # headless planning-only kernel
    )


@pytest.mark.asyncio
async def test_open_creates_workspace_layout(kernel: ResearchKernel) -> None:
    session = await kernel.open("t-1", _PROFILE)
    base = session.workspace.base
    for sub in (
        "target",
        "build",
        "harness",
        "corpus",
        "artifacts/crashes",
        "artifacts/sanitizer",
    ):
        assert (base / sub).is_dir(), sub
    assert (base / "meta.jsonl").is_file()


@pytest.mark.asyncio
async def test_fs_write_read_list_grep(kernel: ResearchKernel) -> None:
    session = await kernel.open("t-2", _PROFILE)
    await kernel.fs_write(session, "notes/h.txt", "hello world\nmemcpy here\n")
    assert (await kernel.fs_read(session, "notes/h.txt")).startswith("hello")
    assert "notes" in await kernel.fs_list(session, ".")
    hits = await kernel.fs_grep(session, "memcpy")
    assert len(hits) == 1
    assert hits[0]["line"] == 2


@pytest.mark.asyncio
async def test_fs_path_escape_rejected(kernel: ResearchKernel) -> None:
    session = await kernel.open("t-3", _PROFILE)
    with pytest.raises(WorkspaceError):
        await kernel.fs_read(session, "../../etc/passwd")


@pytest.mark.asyncio
async def test_snapshot_and_restore(kernel: ResearchKernel) -> None:
    session = await kernel.open("t-4", _PROFILE)
    await kernel.fs_write(session, "harness/h.c", "v1")
    snap = await kernel.snapshot(session, "before-fuzz")
    await kernel.fs_write(session, "harness/h.c", "v2-polluted")
    await kernel.restore(session, snap)
    assert (await kernel.fs_read(session, "harness/h.c")) == "v1"


@pytest.mark.asyncio
async def test_headless_kernel_rejects_exec(kernel: ResearchKernel) -> None:
    session = await kernel.open("t-5", _PROFILE)
    with pytest.raises(KernelError):
        await kernel.exec_python(session, "print(1)", 5)


@pytest.mark.asyncio
async def test_close_marks_session_closed(kernel: ResearchKernel) -> None:
    session = await kernel.open("t-6", _PROFILE)
    assert session.closed_at is None
    await kernel.close(session, "test done")
    assert session.closed_at is not None


@pytest.mark.asyncio
async def test_budget_exhaustion(kernel: ResearchKernel) -> None:
    session = await kernel.open(
        "t-7", _PROFILE, budget=Budget(kernel_actions=2)
    )
    assert not session.budget_exhausted()
    session.bump_kernel_actions()
    session.bump_kernel_actions()
    assert session.budget_exhausted()


@pytest.mark.asyncio
async def test_checkpoint_and_evidence_scan(kernel: ResearchKernel, tmp_path: Path) -> None:
    session = await kernel.open("t-8", _PROFILE)
    checkpoint = await kernel.checkpoint(session)
    assert checkpoint["workspace_snapshot"]
    assert checkpoint["kernel_actions"] == 0

    crash_dir = session.workspace.base / "artifacts" / "crashes"
    crash_dir.mkdir(parents=True, exist_ok=True)
    (crash_dir / "c1.txt").write_text(
        "==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x...",
        encoding="utf-8",
    )
    rows = await kernel.scan_evidence(session)
    assert len(rows) == 1
    assert rows[0]["evidence_kind"] == "sanitizer_output"
