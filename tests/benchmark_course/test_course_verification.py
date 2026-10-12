"""W3: 候选关联的受控独立验证测试（验证规格、三层结论、失败分类）。"""

from __future__ import annotations

import json
from pathlib import Path

from vulnagent.benchmark.course_verification import (
    CourseVerificationAdapter,
    FAILURE_BEHAVIOR_ABSENT,
    FAILURE_ENV_UNAVAILABLE,
    FAILURE_NETWORK,
    FAILURE_PORT_CONFLICT,
    FAILURE_TIMEOUT,
    VerificationOutcome,
    build_spec,
    classify_failure,
    save_outcome,
)


def test_classify_failure_categories() -> None:
    assert classify_failure("timed out after 5s", 0) == FAILURE_TIMEOUT
    assert classify_failure("connection refused", 0) == FAILURE_NETWORK
    assert classify_failure("address already in use", 0) == FAILURE_PORT_CONFLICT
    assert classify_failure("no such container", 0) == FAILURE_ENV_UNAVAILABLE


def _stateful_probe(sequence: list[tuple[int, str]]):
    """预置探测序列：前置 200 → 基线 200 → 候选连接失败 → 后置连接失败。"""
    calls = []

    def probe(url: str, *, timeout: float = 5.0) -> tuple[int, str]:
        calls.append(url)
        index = min(len(calls) - 1, len(sequence) - 1)
        return sequence[index]

    return probe, calls


def test_verify_confirms_behavior_and_path_linkage() -> None:
    probe, _ = _stateful_probe([(200, ""), (200, ""), (0, "conn closed"), (0, "refused")])
    adapter = CourseVerificationAdapter(probe=probe, settle_seconds=0)
    spec = build_spec(
        spec_id="spec-1",
        candidate_id="cand-1",
        service_base="http://127.0.0.1:18000",
        trigger_path="/SHUTDOWN%20THE%20SERVER",
        expected_observation="service_down",
        path_refs=["SHUTDOWN THE SERVER"],
    )
    outcome = adapter.verify(spec)
    assert outcome.status == "confirmed_by_observation"
    assert outcome.behavior_observed is True
    assert outcome.path_linked is True
    assert "unauthenticated remote request" in outcome.security_impact


def test_verify_reports_env_unavailable_on_preflight_failure() -> None:
    probe, _ = _stateful_probe([(0, "connection refused")])
    adapter = CourseVerificationAdapter(probe=probe, settle_seconds=0)
    spec = build_spec(
        spec_id="spec-2",
        candidate_id="cand-1",
        service_base="http://127.0.0.1:18000",
        trigger_path="/x",
        expected_observation="service_down",
    )
    outcome = adapter.verify(spec)
    assert outcome.status == FAILURE_ENV_UNAVAILABLE
    assert outcome.behavior_observed is False


def test_verify_reports_behavior_absent_when_service_survives() -> None:
    # 前置 200、基线 200、候选请求后服务仍存活（后置 200）
    probe, _ = _stateful_probe([(200, ""), (200, ""), (200, ""), (200, "")])
    adapter = CourseVerificationAdapter(probe=probe, settle_seconds=0)
    spec = build_spec(
        spec_id="spec-3",
        candidate_id="cand-1",
        service_base="http://127.0.0.1:18000",
        trigger_path="/SHUTDOWN%20THE%20SERVER",
        expected_observation="service_down",
        path_refs=["SHUTDOWN THE SERVER"],
    )
    outcome = adapter.verify(spec)
    assert outcome.status == FAILURE_BEHAVIOR_ABSENT
    assert outcome.behavior_observed is False
    assert outcome.failure_class == FAILURE_BEHAVIOR_ABSENT


def test_verify_does_not_assert_impact_without_path_linkage() -> None:
    probe, _ = _stateful_probe([(200, ""), (200, ""), (0, "conn closed"), (0, "refused")])
    adapter = CourseVerificationAdapter(probe=probe, settle_seconds=0)
    spec = build_spec(
        spec_id="spec-4",
        candidate_id="cand-1",
        service_base="http://127.0.0.1:18000",
        trigger_path="/SHUTDOWN%20THE%20SERVER",
        expected_observation="service_down",
        path_refs=[],  # 无源码路径证据 → 不建立路径关联
    )
    outcome = adapter.verify(spec)
    assert outcome.status == "confirmed_by_observation"
    assert outcome.behavior_observed is True
    assert outcome.path_linked is None
    assert "NOT asserted" in outcome.security_impact


def test_build_spec_contract() -> None:
    spec = build_spec(
        spec_id="spec-5",
        candidate_id="cand-9",
        service_base="http://127.0.0.1:18000",
        trigger_path="/SHUTDOWN%20THE%20SERVER",
        expected_observation="service_down",
        path_refs=["SHUTDOWN THE SERVER"],
    )
    assert spec.baseline_requests[0]["path"] == "/"
    assert spec.candidate_requests[0]["path"] == "/SHUTDOWN%20THE%20SERVER"
    assert spec.retries == 1
    assert spec.preflight


def test_save_outcome_writes_json(tmp_path: Path) -> None:
    outcome = VerificationOutcome(
        spec_id="spec-6",
        candidate_id="cand-1",
        status="confirmed_by_observation",
        behavior_observed=True,
    )
    path = save_outcome(outcome, tmp_path / "verification.jsonl")
    assert path.exists()
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["status"] == "confirmed_by_observation"
