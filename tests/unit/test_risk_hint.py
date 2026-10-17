"""P1: risk-hint channel from static observation to blind fuzz.

Locks the minimal collaboration loop the P1 route requires: the binary
observer derives label-free input-shape hints, the discovery agent collects
them from the structured message stream and the runner records adoption in
the trace.  Hints must never carry mechanism/CVE labels.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any
from pathlib import Path

import pytest

from vulnagent.agents.blind_discovery_agent import (
    BlindBinaryObserverAgent,
    BlindDiscoveryAgent,
)
from vulnagent.benchmark.discovery_ports import (
    AgentTargetSpec,
    ExecutionObservation,
)
from vulnagent.benchmark.risk_hint import (
    RiskHint,
    StaticRiskHintProvider,
    select_policy_from_hints,
)
from vulnagent.benchmark.runner import BlindDiscoveryRunner, DiscoveryPolicy
from vulnagent.contracts import (
    AgentMessage,
    AgentMessageType,
    AnalysisContext,
    Target,
    TargetType,
    Task,
)
from vulnagent.utils.ids import new_message_id

FORBIDDEN_LABELS = (
    "CVE-",
    "op_Const64",
    "build_for_in_iterator",
    "m3_exec.h",
    "quickjs.c:0",
)


class StubExecutor:
    """Deterministic executor: first input crashes, others are clean."""

    def __init__(self) -> None:
        self.calls: list[Path] = []

    def capabilities(self) -> frozenset[str]:
        return frozenset({"cpu_time_limits"})

    def execute(self, spec: AgentTargetSpec, input_path: Path) -> ExecutionObservation:
        self.calls.append(input_path)
        payload = input_path.read_bytes()
        crashed = payload.startswith(b"CRASH")
        return ExecutionObservation(
            input_sha256=hashlib.sha256(payload).hexdigest(),
            target_sha256=spec.target_sha256 or "",
            exit_code=0xC0000005 if crashed else 0,
            timed_out=False,
            crashed=crashed,
            sanitizer_kind=None,
            stack_frames=("target.c:12",) if crashed else (),
            stderr_artifact=None,
            isolation_capabilities=frozenset({"cpu_time_limits"}),
            stderr_head="stub stderr" if crashed else "",
        )


class FixedPolicy:
    """Two inputs; carries no labels."""

    def propose_inputs(
        self,
        spec: AgentTargetSpec,
        *,
        seed: int,
        rng: Any | None = None,
    ) -> list[bytes]:
        return [b"CRASH-INPUT", b"clean-input"]


def _target(tmp: Path, *, kind: str) -> Path:
    path = tmp / "target.exe"
    if kind == "js":
        body = b"MZ" + b"\x00" * 24 + b"SyntaxError quickjs JavaScript eval"
    elif kind == "wasm":
        body = b"MZ" + b"\x00" * 24 + b"WebAssembly module i32 stack runtime"
    else:
        body = b"MZ" + b"\x00" * 24 + b"hello world"
    path.write_bytes(body + b"\x00" * 64)
    return path


def _task(tmp: Path, *, kind: str) -> Task:
    target = _target(tmp, kind=kind)
    return Task(
        task_id="t-risk",
        target=Target(
            target_id="t-risk",
            path=str(target),
            target_type=TargetType.BINARY,
            language="c",
            file_format="exe",
            metadata={"opaque_case_id": "t-risk"},
        ),
    )


def _assert_label_free(hints: list[dict[str, object]]) -> None:
    blob = json.dumps(hints, ensure_ascii=False)
    for label in FORBIDDEN_LABELS:
        assert label not in blob


# ---------------------------------------------------------------------------
# Provider
# ---------------------------------------------------------------------------


def test_js_markers_yield_javascript_hint() -> None:
    provider = StaticRiskHintProvider()
    hints = provider.derive(
        {"strings_sample": ["SyntaxError: unexpected token", "quickjs"]},
        evidence_id="ev-1",
    )
    assert len(hints) == 1
    assert hints[0].input_shape == "javascript_source"
    assert hints[0].entry_id == "input_parser"
    assert hints[0].supporting_evidence_ids == ("ev-1",)


def test_wasm_markers_yield_wasm_hint() -> None:
    provider = StaticRiskHintProvider()
    hints = provider.derive(
        {"strings_sample": ["WebAssembly", "module", "stack overflow"]},
        evidence_id="ev-1",
    )
    assert hints and hints[0].input_shape == "wasm_binary"


def test_no_markers_yield_empty_hints() -> None:
    provider = StaticRiskHintProvider()
    hints = provider.derive({"strings_sample": ["hello world"]})
    assert hints == []


def test_hints_carry_no_mechanism_labels() -> None:
    provider = StaticRiskHintProvider()
    hints = provider.derive(
        {"strings_sample": ["SyntaxError", "quickjs", "eval"]},
        evidence_id="ev-1",
    )
    _assert_label_free([hint.to_dict() for hint in hints])


def test_hint_dict_is_json_serializable() -> None:
    hint = RiskHint(
        entry_id="input_parser",
        input_shape="javascript_source",
        supporting_evidence_ids=("ev-1",),
        confidence=0.55,
    )
    assert json.dumps(hint.to_dict(), ensure_ascii=False)


# ---------------------------------------------------------------------------
# Policy routing (P1 step ③): hint -> input-shape policy, no mechanism labels
# ---------------------------------------------------------------------------


def test_js_hint_routes_to_javascript_policy() -> None:
    from vulnagent.benchmark.runner import GenericJavaScriptPolicy

    policy = select_policy_from_hints(
        [{"input_shape": "javascript_source"}], default=None
    )
    assert isinstance(policy, GenericJavaScriptPolicy)


def test_wasm_hint_routes_to_wasm_policy() -> None:
    from vulnagent.benchmark.runner import GenericWasmPolicy

    policy = select_policy_from_hints(
        [{"input_shape": "wasm_binary"}], default=None
    )
    assert isinstance(policy, GenericWasmPolicy)


def test_unknown_or_empty_hints_keep_default() -> None:
    sentinel = object()
    assert select_policy_from_hints([], default=sentinel) is sentinel
    assert select_policy_from_hints(
        [{"input_shape": "unknown_shape"}], default=sentinel
    ) is sentinel


def test_routing_decision_uses_no_mechanism_labels() -> None:
    # The routed policy must be chosen purely from the neutral input shape;
    # the hints themselves carry no mechanism/CVE text.
    hints = [{"input_shape": "javascript_source"}]
    _assert_label_free(hints)
    from vulnagent.benchmark.runner import GenericJavaScriptPolicy

    assert isinstance(
        select_policy_from_hints(hints, default=None), GenericJavaScriptPolicy
    )


# ---------------------------------------------------------------------------
# Observer -> message -> discovery agent -> runner
# ---------------------------------------------------------------------------


def test_observer_forwards_hints_on_message(tmp_path: Path) -> None:
    task = _task(tmp_path, kind="js")
    agent = BlindBinaryObserverAgent()
    result = asyncio.run(agent.run(task, AnalysisContext(task=task)))
    payload = result.messages[0].payload
    hints = payload["risk_hints"]
    assert hints, "observer must forward risk hints"
    assert hints[0]["input_shape"] == "javascript_source"
    assert payload["conclusion"] == "static_observation_only"
    _assert_label_free(hints)


def test_observer_emits_no_hints_for_unknown_strings(tmp_path: Path) -> None:
    task = _task(tmp_path, kind="plain")
    agent = BlindBinaryObserverAgent()
    result = asyncio.run(agent.run(task, AnalysisContext(task=task)))
    assert result.messages[0].payload["risk_hints"] == []


def test_discovery_agent_collects_hints_from_messages(tmp_path: Path) -> None:
    task = _task(tmp_path, kind="js")
    context = AnalysisContext(task=task)
    context.messages = [
        AgentMessage(
            message_id=new_message_id(),
            task_id="t-risk",
            sender="binary_analysis",
            receiver="supervisor",
            message_type=AgentMessageType.ANALYSIS_RESULT,
            payload={
                "risk_hints": [
                    {
                        "entry_id": "input_parser",
                        "input_shape": "javascript_source",
                        "confidence": 0.55,
                    }
                ]
            },
        )
    ]
    hints = BlindDiscoveryAgent._collect_risk_hints(context)
    assert len(hints) == 1
    assert hints[0]["input_shape"] == "javascript_source"


def test_runner_records_hint_adoption_in_trace(tmp_path: Path) -> None:
    spec = AgentTargetSpec(
        opaque_case_id="t-risk",
        target_path=_target(tmp_path, kind="js"),
        target_sha256="a" * 64,
        seed_dir=tmp_path / "seeds",
        time_budget_seconds=60,
        max_executions=8,
        per_input_timeout_seconds=10.0,
    )
    (tmp_path / "seeds").mkdir(exist_ok=True)
    runner = BlindDiscoveryRunner(tmp_path / "ws")
    outcome = runner.run(
        spec=spec,
        executor=StubExecutor(),
        policy=FixedPolicy(),
        seed=1,
        risk_hints=[
            {
                "entry_id": "input_parser",
                "input_shape": "javascript_source",
                "confidence": 0.55,
            }
        ],
    )
    trace = [
        json.loads(line)
        for line in outcome.trace_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    events = [row for row in trace if row.get("event") == "risk_hints_adopted"]
    assert events and events[0]["count"] == 1
    assert events[0]["input_shapes"] == ["javascript_source"]


def test_runner_without_hints_records_zero_adoption(tmp_path: Path) -> None:
    spec = AgentTargetSpec(
        opaque_case_id="t-risk",
        target_path=_target(tmp_path, kind="js"),
        target_sha256="a" * 64,
        seed_dir=tmp_path / "seeds",
        time_budget_seconds=60,
        max_executions=8,
        per_input_timeout_seconds=10.0,
    )
    (tmp_path / "seeds").mkdir(exist_ok=True)
    runner = BlindDiscoveryRunner(tmp_path / "ws2")
    outcome = runner.run(
        spec=spec, executor=StubExecutor(), policy=FixedPolicy(), seed=1
    )
    trace = [
        json.loads(line)
        for line in outcome.trace_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    events = [row for row in trace if row.get("event") == "risk_hints_adopted"]
    assert events and events[0]["count"] == 0
