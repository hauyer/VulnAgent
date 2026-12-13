"""Fault injection for stage isolation and single-version terminal publication."""

import pytest

from vulnagent.agent_runtime.fact_graph import LayeredFactGraph
from vulnagent.bootstrap import build_application, build_mock_capabilities
from vulnagent.contracts import (
    AgentMessage, AgentMessageType, AgentResult, AnalysisContext, Evidence,
    EvidenceType, EventType, ReportResult, Target, TargetType, Task, TaskStatus,
    VerificationResult, VulnerabilityStatus,
)
from vulnagent.core.pipeline import Pipeline
from vulnagent.llm.mock import MockLLM
from vulnagent.settings import Settings
from vulnagent.storage.sqlite import SQLiteRepository


def target():
    return Target(target_id="offline", target_type=TargetType.SOURCE, path="unused")


@pytest.mark.parametrize("review_mode", ["pass", "block", "missing"])
async def test_review_survives_trace_compaction_terminal_render_and_reopen(tmp_path, monkeypatch, review_mode):
    from dataclasses import replace
    from vulnagent.automation.cli import _conclusion_markdown
    from vulnagent.report.generator import generate_report
    from vulnagent.report.html import render_report_html

    path = tmp_path / "review.db"
    app = services(path)
    app.runtime.policy = replace(app.runtime.policy, context_compaction_threshold=3,
                                 context_keep_recent_messages=1)
    reviewer = app.agent_registry.get("reviewer")
    original = reviewer.run

    async def check(task, context):
        result = await original(task, context)
        if review_mode == "block":
            # Keep the synthetic blocking review internally consistent: the
            # structured issue, counts and notes must agree with review_passed.
            result.messages[0].payload["issues"].append({
                "code": "EVIDENCE_MISSING", "severity": "blocking",
                "subject_type": "report", "subject_id": "manual",
                "message": "needs manual check", "evidence_ids": [],
            })
            result.messages[0].payload.update(
                review_passed=False,
                review_notes=[*result.messages[0].payload["review_notes"],
                              "needs manual check"],
                blocking_count=result.messages[0].payload["blocking_count"] + 1,
            )
        if review_mode == "missing":
            result.messages.clear()
        return result

    monkeypatch.setattr(reviewer, "run", check)
    report_agent = app.agent_registry.get("report")
    report_run = report_agent.run
    first = []

    async def capture(task, context):
        result = await report_run(task, context)
        first.append(result.reports[0].content["collaboration"])
        return result

    monkeypatch.setattr(report_agent, "run", capture)
    task = app.task_manager.create_task(target())
    await app.orchestrator.run(task.task_id)
    ctx = SQLiteRepository(path).get_context(task.task_id)
    assert ctx.task.status is TaskStatus.COMPLETED
    report = ctx.reports[-1]
    summary = report.content["collaboration"]
    assert summary == first[0] == generate_report(ctx)["collaboration"]
    assert summary["plan"]["requested"] and summary["plan"]["model_adoption_rate"] is None
    assert [s["route"] for s in summary["dispatches"]][-3:] == ["verification", "reviewer", "report"]
    assert all(r["reason"] for r in summary["dispatches"])
    assert summary["review"]["status"] == {
        "pass": "passed", "block": "needs_review", "missing": "unavailable",
    }[review_mode]
    assert report.content["limitations"]["requires_review"] is (review_mode != "pass")
    assert ctx.findings[0].status == ctx.verifications[-1].status
    if review_mode == "block":
        assert "needs manual check" in render_report_html(report.content, title="review")
        assert "needs manual check" in _conclusion_markdown(
            task.task_id, ctx, {}, report.model_dump(mode="json"))
    if review_mode == "pass":
        ctx.findings[0].title += " changed after review"
        stale = generate_report(ctx)
        assert stale["collaboration"]["review"]["status"] == "stale"
        assert stale["limitations"]["requires_review"]


def services(path=None):
    settings = Settings(
        _env_file=None, vulnagent_profile="mock", llm_provider="mock",
        storage_backend="memory" if path is None else "sqlite",
        **({"sqlite_path": str(path)} if path else {}),
    )
    return build_application(
        build_mock_capabilities(), settings=settings, execution_profile="mock", llm=MockLLM(),
    )


def test_reader_observes_latest_committed_context(tmp_path):
    """Two application instances share one database; reads never go stale."""
    path = tmp_path / "shared.db"
    app_a = services(path)
    app_b = services(path)

    task = app_a.task_manager.create_task(target())
    app_a.context_repository.save_context(
        AnalysisContext(task=task, metadata={"revision": 1}))

    assert app_a.orchestrator.get_context(task.task_id).metadata["revision"] == 1

    app_b.context_repository.save_context(
        AnalysisContext(task=task, metadata={"revision": 2}))

    latest = app_a.orchestrator.get_context(task.task_id)
    assert latest.metadata["revision"] == 2

    # A caller mutating the returned object cannot alter committed state.
    latest.metadata["revision"] = 999
    assert app_a.orchestrator.get_context(task.task_id).metadata["revision"] == 2


def test_task_and_context_are_read_as_one_snapshot(tmp_path):
    path = tmp_path / "snapshot.db"
    repository = SQLiteRepository(path)
    task = repository.create_task(target())
    repository.save_context(
        AnalysisContext(task=task, metadata={"revision": 1}))

    snapshot = repository.read_task_snapshot(task.task_id)
    assert snapshot is not None
    read_task, read_context = snapshot
    assert read_task.task_id == read_task.task_id
    assert read_context is not None and read_context.metadata["revision"] == 1

    assert repository.read_task_snapshot("absent-task") is None

    # A context bound to a different target must be reported, never mixed in.
    foreign = AnalysisContext(
        task=task.model_copy(update={
            "target": Target(target_id="other", path="unused",
                             target_type=TargetType.SOURCE)}),
        metadata={"revision": 9},
    )
    repository.save_context(foreign)
    with pytest.raises(ValueError, match="target mismatch"):
        repository.read_task_snapshot(task.task_id)


def evidence(key):
    return Evidence(
        evidence_id=key, task_id="t", evidence_type=EvidenceType.TOOL_RESULT,
        source="test", description=key, reliability=1, created_by="test",
    )


def test_untrusted_stage_cannot_publish_patch_certificate():
    from vulnagent.agent_runtime import AgentRoute, AgentRuntime
    from vulnagent.contracts import ModuleExecutionError
    context = AnalysisContext(task=Task(task_id="t", target=target()))
    item = evidence("foreign")
    item.data["kind"] = "patch_certificate"
    item.created_by = "verification"
    result = AgentResult(agent_name="reviewer", evidence=[item])
    with pytest.raises(ModuleExecutionError, match="patch certificates"):
        AgentRuntime._validate_finding_authority(AgentRoute.REVIEWER, result, context)


@pytest.mark.parametrize("position", [0, 1, 2])
def test_rejected_merge_has_no_observable_prefix(position):
    context = AnalysisContext(task=Task(task_id="t", target=target()), evidence=[evidence("x")])
    before = context.model_copy(deep=True)
    items = [evidence("a"), evidence("b")]
    items.insert(position, evidence("x").model_copy(update={"description": "conflict"}))
    result = AgentResult(
        agent_name="reviewer", evidence=items, artifacts=["partial"],
        messages=[AgentMessage(message_id="m", task_id="t", sender="reviewer",
                               message_type=AgentMessageType.REVIEW_RESULT)],
    )
    with pytest.raises(ValueError, match="conflicts"):
        Pipeline.merge(context, result)
    assert context == before


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [
    "evidence_conflict", "missing", "disagree", "unknown", "foreign_message",
    "sender", "agent", "foreign_target", "foreign_verdict", "foreign_evidence",
    "duplicate_verdict", "dangling", "graph", "foreign_role",
])
async def test_invalid_verification_does_not_escape_even_after_reopen(tmp_path, monkeypatch, error):
    path = tmp_path / "stages.sqlite"
    app = services(path)
    task = app.task_manager.create_task(target())

    async def invalid(task, context):
        item = context.findings[0]
        item.status = VulnerabilityStatus.CONFIRMED
        verdict = VerificationResult(
            task_id=task.task_id, vulnerability_id=item.vulnerability_id,
            status=item.status, confidence=1, rationale="fixture", evidence_ids=item.evidence_ids,
        )
        msg = AgentMessage(task_id=task.task_id, sender="verification", message_id="synthetic",
                           message_type=AgentMessageType.VERIFICATION_RESULT)
        result = AgentResult(agent_name="verification", findings=[item], verifications=[verdict],
                             messages=[msg], artifacts=["not-committed"])
        if error == "evidence_conflict":
            result.evidence = [context.evidence[0].model_copy(update={"description": "conflict"})]
        elif error == "missing":
            result.verifications = []
        elif error == "disagree":
            verdict.status = VulnerabilityStatus.REJECTED
        elif error == "unknown":
            item.vulnerability_id = verdict.vulnerability_id = "unknown"
        elif error == "foreign_message":
            msg.task_id = "other"
        elif error == "sender":
            msg.sender = "other"
        elif error == "agent":
            result.agent_name = "other"
        elif error == "foreign_role":
            msg.message_type = AgentMessageType.REPORT_RESULT
        elif error == "foreign_target":
            item.target_id = "other"
        elif error == "foreign_verdict":
            verdict.task_id = "other"
        elif error == "foreign_evidence":
            result.evidence = [evidence("foreign")]
        elif error == "duplicate_verdict":
            result.verifications.append(verdict)
        elif error == "dangling":
            verdict.evidence_ids = ["absent"]
        elif error == "graph":
            original = LayeredFactGraph.project_from_context

            def fail_projection(snapshot):
                if snapshot.verifications:
                    raise ValueError("synthetic graph failure")
                return original(snapshot)

            monkeypatch.setattr(LayeredFactGraph, "project_from_context", staticmethod(fail_projection))
        return result

    monkeypatch.setattr(app.agent_registry.get("verification"), "run", invalid)
    await app.orchestrator.run(task.task_id)
    snapshot = SQLiteRepository(path).get_context(task.task_id)
    assert snapshot.task.status is TaskStatus.FAILED
    assert snapshot.findings[0].status is VulnerabilityStatus.CANDIDATE
    assert not snapshot.verifications and "not-committed" not in snapshot.artifacts
    assert all(m.message_id != "synthetic" for m in snapshot.messages)
    assert snapshot.reports and snapshot.reports[-1].content["task"]["status"] == "failed"


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["raise", "verdict", "report", "success"])
async def test_reviewer_has_no_write_authority(tmp_path, monkeypatch, mode):
    path = tmp_path / "isolation.sqlite"
    app = services(path)
    task = app.task_manager.create_task(target())

    async def reviewer(task, context):
        task.target.metadata["leaked"] = True
        context.metadata["leaked"] = True
        context.findings[0].status = VulnerabilityStatus.CONFIRMED
        context.evidence[0].data["leaked"] = True
        context.verifications[0].status = VulnerabilityStatus.CONFIRMED
        if mode == "raise":
            raise RuntimeError("synthetic failure")
        return AgentResult(
            agent_name="reviewer",
            verifications=context.verifications if mode == "verdict" else [],
            reports=[ReportResult(task_id=task.task_id)] if mode == "report" else [],
        )

    monkeypatch.setattr(app.agent_registry.get("reviewer"), "run", reviewer)
    await app.orchestrator.run(task.task_id)
    snapshot = SQLiteRepository(path).get_context(task.task_id)
    assert snapshot.task.status is (TaskStatus.COMPLETED if mode == "success" else TaskStatus.FAILED)
    assert "leaked" not in snapshot.metadata and "leaked" not in snapshot.task.target.metadata
    assert all("leaked" not in ev.data for ev in snapshot.evidence)
    assert snapshot.findings[0].status == snapshot.verifications[-1].status == VulnerabilityStatus.UNCERTAIN


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", ["memory", "sqlite"])
@pytest.mark.parametrize("fault", ["render", "grade", "commit", "notify", "none"])
async def test_terminal_publication_is_one_version(tmp_path, monkeypatch, backend, fault):
    path = tmp_path / "terminal.sqlite" if backend == "sqlite" else None
    app = services(path)
    orch = app.orchestrator
    task = app.task_manager.create_task(target())
    triggered = []

    def fail():
        triggered.append(True)
        raise RuntimeError("injected " + fault)

    if fault == "render":
        monkeypatch.setattr(orch, "report_finalizer", lambda ctx: fail())
    elif fault == "grade":
        monkeypatch.setattr(orch, "_evidence_grade", lambda ctx: fail())
    elif fault == "commit":
        repo = app.context_repository
        if path:
            write = repo._write_context_bundle

            def write_fault(connection, snapshot):
                write(connection, snapshot)
                if snapshot.task.status is TaskStatus.COMPLETED:
                    fail()

            monkeypatch.setattr(repo, "_write_context_bundle", write_fault)
        else:
            save = repo.save_context

            def save_fault(snapshot):
                saved = save(snapshot)
                if snapshot.task.status is TaskStatus.COMPLETED:
                    fail()
                return saved

            monkeypatch.setattr(repo, "save_context", save_fault)
    elif fault == "notify":
        publish = orch._publish

        def notify(event, *args, **kwargs):
            if event is EventType.EVIDENCE_ADDED and app.task_manager.get_task(task.task_id).status is TaskStatus.COMPLETED:
                fail()
            return publish(event, *args, **kwargs)

        monkeypatch.setattr(orch, "_publish", notify)

    success = fault in {"notify", "none"}
    if success:
        await orch.run(task.task_id)
    else:
        with pytest.raises(RuntimeError, match="injected"):
            await orch.run(task.task_id)
    if fault != "none":
        assert triggered
    store = SQLiteRepository(path) if path else app.context_repository
    stored = (store if path else app.task_manager).get_task(task.task_id)
    ctx = store.get_context(task.task_id)
    assert stored == ctx.task == orch.get_context(task.task_id).task
    assert stored.status is (TaskStatus.COMPLETED if success else TaskStatus.FAILED)
    assert ctx.metadata["terminal_state"] == stored.status.value
    assert ctx.metadata["termination"] == stored.metadata["termination"]
    assert ctx.metadata["termination"]["execution_failed"] is not success
    assert ("evidence_grade" in stored.metadata) == success
    message = next(m for m in ctx.messages if m.message_type is AgentMessageType.REPORT_RESULT)
    if fault == "render":
        assert not ctx.reports and ctx.metadata["report_error"] == "RuntimeError"
        assert "report" not in message.payload
    else:
        assert ctx.reports[-1].content["task"] == stored.model_dump(mode="json")
        assert message.payload["report"] == ctx.reports[-1].model_dump(mode="json")


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", ["memory", "sqlite"])
async def test_unavailable_terminal_store_preserves_the_last_checkpoint(tmp_path, monkeypatch, backend):
    path = tmp_path / "terminal-down.sqlite" if backend == "sqlite" else None
    app = services(path)
    task = app.task_manager.create_task(target())
    repo = app.context_repository
    name = "_write_context_bundle" if path else "save_context"
    original = getattr(repo, name)

    def fail_terminal(*args):
        result = original(*args)
        if args[-1].task.status in (TaskStatus.FAILED, TaskStatus.COMPLETED):
            raise RuntimeError("terminal unavailable")
        return result

    monkeypatch.setattr(repo, name, fail_terminal)
    with pytest.raises(RuntimeError, match="terminal unavailable"):
        await app.orchestrator.run(task.task_id)
    store = SQLiteRepository(path) if path else repo
    stored = (store if path else app.task_manager).get_task(task.task_id)
    snapshot = store.get_context(task.task_id)
    assert stored == snapshot.task == app.orchestrator.get_context(task.task_id).task
    assert stored.status is TaskStatus.REPORTING
    assert "evidence_grade" not in stored.metadata
    assert "terminal_state" not in snapshot.metadata
    assert snapshot.metadata["runtime_checkpoint"]["phase"] == "ready"


@pytest.mark.asyncio
async def test_progress_failure_does_not_leave_a_memory_row(monkeypatch):
    app = services()
    task = app.task_manager.create_task(target())
    context = AnalysisContext(task=task)
    progress = evidence("progress").model_copy(update={"task_id": task.task_id})
    original = app.context_repository.save_context

    def broken(snapshot):
        original(snapshot)
        raise RuntimeError("progress interrupted")

    monkeypatch.setattr(app.context_repository, "save_context", broken)
    with pytest.raises(RuntimeError, match="progress interrupted"):
        app.orchestrator._persist_partial_evidence(context, progress)
    assert not context.evidence
    assert app.context_repository.get_context(task.task_id) is None
    assert app.evidence_store.get(progress.evidence_id) is None
    monkeypatch.setattr(app.context_repository, "save_context", original)
    app.orchestrator._persist_partial_evidence(context, progress)
    assert app.evidence_store.get(progress.evidence_id) == progress


@pytest.mark.asyncio
async def test_disjoint_durable_stores_rejected_before_any_transition(tmp_path):
    app = services(tmp_path / "tasks.sqlite")
    task = app.task_manager.create_task(target())
    app.orchestrator.context_repository = SQLiteRepository(tmp_path / "other.sqlite")
    with pytest.raises(RuntimeError, match="shared atomic commit"):
        await app.orchestrator.run(task.task_id)
    assert app.task_manager.get_task(task.task_id) == task
    assert not app.orchestrator.is_running(task.task_id)
    assert not app.evidence_store.list_by_task(task.task_id)
