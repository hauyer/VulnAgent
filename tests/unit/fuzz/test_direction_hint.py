"""AUD-17 T1: DirectionHint DTO 的确定性指纹与构造期校验。"""

from __future__ import annotations

import asyncio

import pytest

from vulnagent.agent_runtime.observation import (
    Observation,
    ObservationState,
    make_ledger,
)
from vulnagent.fuzz.direction_hint import (
    HINT_BUDGET_INSUFFICIENT,
    HINT_CALL_BUDGET_ZERO,
    HINT_DEGRADED,
    HINT_DISABLED,
    HINT_EVIDENCE_REFS_MISSING,
    HINT_INVALID_IDENTIFIER,
    HINT_LLM_UNAVAILABLE,
    HINT_NOT_PERMUTATION,
    HINT_OBSERVATION_KEYS,
    HINT_ORDER_ACCEPTED,
    HINT_READY,
    HINT_REUSED,
    HINT_SCHEMA_VIOLATION,
    HINT_SWITCH_OFF,
    HINT_TIMEOUT,
    HINT_UNKNOWN_FUNCTION,
    DirectionHint,
    build_hint_prompt,
    canonical_json,
    hint_effective_digest,
    hint_fact_refs,
    make_hint_key,
    plan_direction_hint,
)
from vulnagent.llm.base import BaseLLM
from vulnagent.research.taint import SinkRef, TaintPath, TaintSource, TaintSummary

CANDIDATES = ("copy_into", "run_cmd", "log_line")
REFS = ("taint:p-1", "taint:p-2", "obs:obs_abc")


def _source(function: str = "read_input") -> TaintSource:
    return TaintSource(
        kind="file", name="input", function=function, file="a.c", line=10,
        callsite_id="cs-src-1", trust_level="untrusted")


def _path(
    path_id: str, tier: str, function: str, *,
    subtype: str = "", driven_by: str = "", field: str = "",
) -> TaintPath:
    sink = SinkRef(
        callsite_id=f"cs-{path_id}", sink_name=f"sink_{tier}", tier=tier,
        subtype=subtype, cwe="CWE-787", file="a.c", line=20, function=function,
        driven_by=driven_by, field=field)
    return TaintPath(
        path_id=path_id, source=_source(), sink=sink, steps=(),
        path_len=1, confidence="low", control_status="unknown")


def _summary(paths=()) -> TaintSummary:
    return TaintSummary(
        status="path_found", taint_digest="td-1", index_digest="ix-1",
        paths=tuple(paths))


def _observation(
    key: str, value: object, *, state: ObservationState,
    reason: str = "", observation_id: str = "obs_x",
) -> Observation:
    return Observation(
        observation_id=observation_id,
        kind="coverage",
        key=key,
        state=state,
        value=value,
        source_kind="fuzz_result",
        source_ref="msg-1",
        field_path=f"metadata.stages.{key}",
        confidence=0.5 if state is ObservationState.MEASURED else 0.0,
        reason=reason,
    )


def _ledger(*observations: Observation):
    return make_ledger(
        task_id="t-1", run_id="r-1", round_index=1,
        observations=list(observations),
    )



def _ready(
    *,
    functions: tuple[str, ...] = ("run_cmd", "copy_into", "log_line"),
    evidence_refs: tuple[str, ...] = REFS,
    hint_key: str = "dh_key",
    ledger_digest: str = "sha256:ledger-a",
) -> DirectionHint:
    return DirectionHint(
        status=HINT_READY,
        reason=HINT_REUSED,
        functions=functions,
        input_order=CANDIDATES,
        accepted=CANDIDATES,
        rejected_names=(),
        call_count=1,
        timeout_ms=3000,
        hint_key=hint_key,
        prompt_digest="pd-1",
        taint_digest="td-1",
        index_digest="ix-1",
        ledger_digest=ledger_digest,
        model_identity="fake",
        evidence_refs=evidence_refs,
        degraded=False,
    )


def test_hint_key_and_effective_digest_are_stable() -> None:
    first = make_hint_key(
        taint_digest="td-1",
        index_digest="ix-1",
        ledger_digest="sha256:ledger-a",
        candidates=CANDIDATES,
        prompt_digest="pd-1",
        model_identity="fake",
        max_calls=1,
        timeout_ms=3000,
    )
    second = make_hint_key(
        taint_digest="td-1",
        index_digest="ix-1",
        ledger_digest="sha256:ledger-a",
        candidates=tuple(reversed(CANDIDATES)),
        prompt_digest="pd-1",
        model_identity="fake",
        max_calls=1,
        timeout_ms=3000,
    )
    # 候选顺序就是事实的一部分：重排必须是不同的缓存键。
    assert first != second
    assert first == make_hint_key(
        taint_digest="td-1",
        index_digest="ix-1",
        ledger_digest="sha256:ledger-a",
        candidates=CANDIDATES,
        prompt_digest="pd-1",
        model_identity="fake",
        max_calls=1,
        timeout_ms=3000,
    )
    assert first.startswith("dh_")

    assert hint_effective_digest(()) == ""
    assert hint_effective_digest(("a", "b")) == hint_effective_digest(("a", "b"))
    assert hint_effective_digest(("a", "b")) != hint_effective_digest(("b", "a"))


def test_ready_requires_permutation_and_refs() -> None:
    with pytest.raises(ValueError):
        _ready(functions=("run_cmd", "copy_into"))
    with pytest.raises(ValueError):
        _ready(functions=("run_cmd", "copy_into", "copy_into"))
    with pytest.raises(ValueError):
        _ready(functions=("run_cmd", "copy_into", "new_func"))
    with pytest.raises(ValueError):
        _ready(evidence_refs=())

    ready = _ready()
    assert ready.functions == ("run_cmd", "copy_into", "log_line")


def test_disabled_and_degraded_keep_input_order() -> None:
    for status, reason, degraded in (
        (HINT_DISABLED, HINT_SWITCH_OFF, False),
        (HINT_DEGRADED, HINT_EVIDENCE_REFS_MISSING, True),
    ):
        hint = DirectionHint(
            status=status,
            reason=reason,
            functions=CANDIDATES,
            input_order=CANDIDATES,
            degraded=degraded,
        )
        assert hint.functions == CANDIDATES
        with pytest.raises(ValueError):
            DirectionHint(
                status=status,
                reason=reason,
                functions=("run_cmd", "copy_into", "log_line"),
                input_order=("copy_into", "run_cmd", "log_line"),
                degraded=degraded,
            )


def test_public_dict_roundtrip_from_resume() -> None:
    ready = _ready()
    public = ready.to_public_dict()
    assert public["effective_digest"] == hint_effective_digest(ready.functions)
    assert canonical_json(public) == canonical_json(ready.to_public_dict())
    assert DirectionHint.from_public_dict(public) == ready

    disabled = DirectionHint(
        status=HINT_DISABLED,
        reason=HINT_SWITCH_OFF,
        functions=CANDIDATES,
        input_order=CANDIDATES,
    )
    assert DirectionHint.from_public_dict(disabled.to_public_dict()) == disabled


def test_evidence_refs_never_look_like_evidence_ids() -> None:
    with pytest.raises(ValueError):
        _ready(evidence_refs=("evidence-abc",))
    with pytest.raises(ValueError):
        _ready(evidence_refs=("p-1",))
    # 合法命名空间可通过。
    _ready(evidence_refs=("taint:p-1", "obs:obs_abc"))


def test_prompt_has_no_source_or_absolute_path() -> None:
    summary = _summary([
        _path("p-1", "write", "copy_into", driven_by="indexed_store",
              field="out[i]"),
    ])
    text, _digest = build_hint_prompt(summary, None, ("copy_into",))
    assert "function=copy_into" in text
    assert "driven_by=indexed_store" in text
    assert "field=out[i]" in text
    assert "a.c" not in text
    assert "file=" not in text
    assert "D:\\" not in text


def test_unmeasured_observation_is_not_zero() -> None:
    ledger = _ledger(
        _observation(
            "coverage.delta", None, state=ObservationState.MISSING,
            reason="coverage_field_absent", observation_id="obs_missing",
        ),
    )
    text, _digest = build_hint_prompt(None, ledger, ())
    assert "key=coverage.delta state=missing" in text
    assert "value=unavailable" in text
    assert "value=0" not in text


def test_prompt_digest_stable_when_ledger_order_reversed() -> None:
    delta = _observation(
        "coverage.delta", 3, state=ObservationState.MEASURED,
        observation_id="obs_delta",
    )
    functions = _observation(
        "coverage.reachable_not_observed", ["copy_into"],
        state=ObservationState.MEASURED, observation_id="obs_functions",
    )
    forward = _ledger(delta, functions)
    backward = _ledger(functions, delta)
    assert forward.digest == backward.digest
    first = build_hint_prompt(None, forward, ("copy_into",))
    second = build_hint_prompt(None, backward, ("copy_into",))
    assert first == second


def test_prompt_caps_candidates_and_observations() -> None:
    candidates = tuple(f"fn_{index}" for index in range(12))
    summary = _summary([
        _path(f"p-{index}", "write", name)
        for index, name in enumerate(candidates)
    ])
    text, digest = build_hint_prompt(summary, None, candidates)
    assert text.count("function=fn_") == 8
    assert "function=fn_8" not in text
    assert build_hint_prompt(summary, None, candidates)[1] == digest
    assert len(HINT_OBSERVATION_KEYS) == 3


def test_prompt_excludes_judgment_keys() -> None:
    text, _digest = build_hint_prompt(None, None, ("copy_into",))
    for forbidden in (
        "harness.validity", "harness.input_reach", "evidence.grade",
        "evidence.missing", "budget.",
    ):
        assert forbidden not in text


def test_hint_fact_refs_use_fact_namespaces_only() -> None:
    summary = _summary([
        _path("p-1", "write", "copy_into"),
        _path("p-2", "exec", "run_cmd"),
    ])
    ledger = _ledger(
        _observation(
            "coverage.delta", 2, state=ObservationState.MEASURED,
            observation_id="obs_delta",
        ),
    )
    refs = hint_fact_refs(summary, ledger, ("copy_into", "run_cmd"))
    assert "taint:p-1" in refs
    assert "taint:p-2" in refs
    assert "obs:obs_delta" in refs
    assert all(ref.startswith(("taint:", "obs:")) for ref in refs)
    assert not any(ref.startswith("evidence-") for ref in refs)


# ---------------------------------------------------------------------------
# T3: 执行、失败关闭、预算与缓存
# ---------------------------------------------------------------------------


class _FakeLLM(BaseLLM):
    provider = "fake"

    def __init__(
        self,
        responses: list[str] | None = None,
        *,
        delay: float = 0.0,
        error: Exception | None = None,
    ) -> None:
        self.responses = list(responses or [])
        self.delay = delay
        self.error = error
        self.calls = 0
        self.prompts: list[str] = []
        self.kwargs: list[dict[str, object]] = []

    async def generate(self, prompt: str, **kwargs: object) -> str:
        self.calls += 1
        self.prompts.append(prompt)
        self.kwargs.append(dict(kwargs))
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error is not None:
            raise self.error
        return self.responses.pop(0)


def _candidate_summary() -> TaintSummary:
    return _summary([
        _path("p-1", "write", "copy_into", driven_by="indexed_store"),
        _path("p-2", "exec", "run_cmd"),
        _path("p-3", "leak", "log_line"),
    ])


async def _plan(
    *,
    enabled: bool = True,
    llm: BaseLLM | None = None,
    summary: TaintSummary | None = None,
    ledger=None,
    candidates: tuple[str, ...] = CANDIDATES,
    cache=None,
    max_calls: int = 1,
    timeout_ms: int = 3000,
    remaining_task_ms: int | None = None,
) -> DirectionHint:
    return await plan_direction_hint(
        enabled=enabled,
        llm=llm,
        summary=_candidate_summary() if summary is None else summary,
        ledger=ledger,
        candidates=candidates,
        cache=cache,
        max_calls=max_calls,
        timeout_ms=timeout_ms,
        remaining_task_ms=remaining_task_ms,
    )


def test_disabled_never_builds_prompt_or_calls() -> None:
    llm = _FakeLLM(['{"order": ["run_cmd", "copy_into", "log_line"]}'])
    hint = asyncio.run(_plan(enabled=False, llm=llm))
    assert hint.status == HINT_DISABLED
    assert hint.reason == HINT_SWITCH_OFF
    assert hint.call_count == 0
    assert hint.functions == CANDIDATES
    assert llm.calls == 0
    assert llm.prompts == []


def test_empty_candidates_never_calls_model() -> None:
    llm = _FakeLLM(['{"order": []}'])
    hint = asyncio.run(_plan(llm=llm, candidates=(), summary=_summary()))
    assert hint.status == HINT_DISABLED
    assert hint.call_count == 0
    assert hint.functions == ()
    assert llm.calls == 0


def test_model_unavailable_returns_input_order() -> None:
    hint = asyncio.run(_plan(llm=None))
    assert hint.status == HINT_DEGRADED
    assert hint.reason == HINT_LLM_UNAVAILABLE
    assert hint.functions == CANDIDATES
    assert hint.call_count == 0
    assert hint.evidence_refs


def test_call_budget_zero_and_insufficient_do_not_call() -> None:
    llm = _FakeLLM(['{"order": ["run_cmd", "copy_into", "log_line"]}'])
    zero = asyncio.run(_plan(llm=llm, max_calls=0))
    assert zero.status == HINT_DEGRADED
    assert zero.reason == HINT_CALL_BUDGET_ZERO
    assert zero.functions == CANDIDATES
    assert llm.calls == 0

    low = asyncio.run(_plan(llm=llm, remaining_task_ms=50))
    assert low.status == HINT_DEGRADED
    assert low.reason == HINT_BUDGET_INSUFFICIENT
    assert low.functions == CANDIDATES
    assert llm.calls == 0


def test_ready_order_is_accepted_and_keeps_refs() -> None:
    llm = _FakeLLM(['{"order": ["run_cmd", "copy_into", "log_line"]}'])
    hint = asyncio.run(_plan(llm=llm))
    assert hint.status == HINT_READY
    assert hint.reason == HINT_ORDER_ACCEPTED
    assert hint.functions == ("run_cmd", "copy_into", "log_line")
    assert hint.call_count == 1
    assert llm.calls == 1
    assert llm.kwargs[0]["temperature"] == 0
    assert llm.kwargs[0]["max_tokens"] == 256
    assert hint.evidence_refs
    assert "taint:p-1" in hint.evidence_refs


def test_ready_requires_taint_ref_per_function() -> None:
    llm = _FakeLLM(['{"order": ["run_cmd", "copy_into", "log_line"]}'])
    hint = asyncio.run(_plan(llm=llm))
    refs = set(hint.evidence_refs)
    for path_id in ("p-1", "p-2", "p-3"):
        assert f"taint:{path_id}" in refs


def test_invalid_identifier_returns_input_order() -> None:
    llm = _FakeLLM(['{"order": ["run_cmd", "not-a-name", "log_line"]}'])
    hint = asyncio.run(_plan(llm=llm))
    assert hint.status == HINT_DEGRADED
    assert hint.reason == HINT_INVALID_IDENTIFIER
    assert hint.functions == CANDIDATES
    assert hint.rejected_names == ("not-a-name",)
    assert llm.calls == 1


def test_unknown_function_returns_input_order() -> None:
    llm = _FakeLLM(['{"order": ["run_cmd", "new_func", "log_line"]}'])
    hint = asyncio.run(_plan(llm=llm))
    assert hint.status == HINT_DEGRADED
    assert hint.reason == HINT_UNKNOWN_FUNCTION
    assert hint.functions == CANDIDATES
    assert hint.rejected_names == ("new_func",)


def test_not_permutation_degrades() -> None:
    llm = _FakeLLM(['{"order": ["run_cmd", "copy_into"]}'])
    hint = asyncio.run(_plan(llm=llm))
    assert hint.status == HINT_DEGRADED
    assert hint.reason == HINT_NOT_PERMUTATION
    assert hint.functions == CANDIDATES


def test_schema_violation_rejects_extra_judgment_fields() -> None:
    llm = _FakeLLM([
        '{"order": ["run_cmd", "copy_into", "log_line"], "severity": "high"}',
    ])
    hint = asyncio.run(_plan(llm=llm))
    assert hint.status == HINT_DEGRADED
    assert hint.reason == HINT_SCHEMA_VIOLATION
    assert hint.functions == CANDIDATES


def test_timeout_returns_input_order_with_one_call() -> None:
    llm = _FakeLLM(
        ['{"order": ["run_cmd", "copy_into", "log_line"]}'], delay=1.0,
    )
    hint = asyncio.run(_plan(llm=llm, timeout_ms=50))
    assert hint.status == HINT_DEGRADED
    assert hint.reason == HINT_TIMEOUT
    assert hint.functions == CANDIDATES
    assert hint.call_count == 1
    assert llm.calls == 1


def test_model_error_is_degraded_without_target_loss() -> None:
    llm = _FakeLLM(error=RuntimeError("provider down"))
    hint = asyncio.run(_plan(llm=llm))
    assert hint.status == HINT_DEGRADED
    assert hint.reason == HINT_LLM_UNAVAILABLE
    assert hint.functions == CANDIDATES
    assert hint.call_count == 1


def test_no_retry_on_parse_failure() -> None:
    llm = _FakeLLM([
        "not-json",
        '{"order": ["run_cmd", "copy_into", "log_line"]}',
    ])
    hint = asyncio.run(_plan(llm=llm))
    assert hint.status == HINT_DEGRADED
    assert hint.reason == HINT_SCHEMA_VIOLATION
    assert llm.calls == 1
    assert len(llm.responses) == 1


def test_cache_hit_makes_zero_calls() -> None:
    first = asyncio.run(_plan(llm=_FakeLLM(
        ['{"order": ["run_cmd", "copy_into", "log_line"]}'])))
    cache = {first.hint_key: first.to_public_dict()}
    llm = _FakeLLM(error=RuntimeError("must not be called"))
    reused = asyncio.run(_plan(llm=llm, cache=cache))
    assert reused.status == HINT_READY
    assert reused.reason == HINT_REUSED
    assert reused.call_count == 0
    assert reused.functions == first.functions
    assert llm.calls == 0


def test_conflicting_cache_keeps_first_order() -> None:
    first = asyncio.run(_plan(llm=_FakeLLM(
        ['{"order": ["run_cmd", "copy_into", "log_line"]}'])))
    cache = {first.hint_key: first.to_public_dict()}
    llm = _FakeLLM(['{"order": ["log_line", "run_cmd", "copy_into"]}'])
    reused = asyncio.run(_plan(llm=llm, cache=cache))
    assert reused.functions == ("run_cmd", "copy_into", "log_line")
    assert llm.calls == 0


def test_unmeasured_observation_not_used_as_fact_ref() -> None:
    ledger = _ledger(
        _observation(
            "coverage.delta", None, state=ObservationState.MISSING,
            reason="coverage_field_absent", observation_id="obs_missing",
        ),
    )
    hint = asyncio.run(_plan(
        llm=_FakeLLM(['{"order": ["run_cmd", "copy_into", "log_line"]}']),
        ledger=ledger,
    ))
    assert hint.status == HINT_READY
    assert all(not ref.startswith("obs:obs_missing") for ref in hint.evidence_refs)


