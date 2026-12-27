"""AUD-17 语义方向提示：只影响 focus 顺序的纯事实投影。

本模块不重算污点、不新增危险名单、不读取任何判定字段。它把已有的
``TaintSummary`` 与 ``ObservationLedger`` 事实投影成一次有界的函数排序
提示；提示缺失或降级时只保持基础顺序，绝不允许变成“没有目标”。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import keyword
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any

from vulnagent.agent_runtime.observation import ObservationLedger, ObservationState
from vulnagent.llm.base import BaseLLM, llm_provider_identity
from vulnagent.research.taint import TaintSummary

SCHEMA = "direction-hint/1"

HINT_DISABLED = "hint_disabled"
HINT_READY = "hint_ready"
HINT_DEGRADED = "hint_degraded"

#: 固定原因码。任何动态原因只能是 ``hint_conflict:<first>-><second>``。
HINT_SWITCH_OFF = "hint_switch_off"
HINT_NO_CANDIDATES = "hint_no_candidates"
HINT_LLM_UNAVAILABLE = "hint_llm_unavailable"
HINT_INVALID_IDENTIFIER = "hint_invalid_identifier"
HINT_UNKNOWN_FUNCTION = "hint_unknown_function"
HINT_TIMEOUT = "hint_timeout"
HINT_SCHEMA_VIOLATION = "hint_schema_violation"
HINT_NOT_PERMUTATION = "hint_not_permutation"
HINT_CALL_BUDGET_ZERO = "hint_call_budget_zero"
HINT_BUDGET_INSUFFICIENT = "hint_budget_insufficient"
HINT_RESUME_UNAVAILABLE = "hint_resume_unavailable"
HINT_EVIDENCE_REFS_MISSING = "hint_evidence_refs_missing"
HINT_REUSED = "hint_reused"
HINT_ORDER_ACCEPTED = "hint_order_accepted"

CONFLICT_PREFIX = "hint_conflict:"

REASONS: frozenset[str] = frozenset({
    HINT_SWITCH_OFF,
    HINT_NO_CANDIDATES,
    HINT_LLM_UNAVAILABLE,
    HINT_INVALID_IDENTIFIER,
    HINT_UNKNOWN_FUNCTION,
    HINT_TIMEOUT,
    HINT_SCHEMA_VIOLATION,
    HINT_NOT_PERMUTATION,
    HINT_CALL_BUDGET_ZERO,
    HINT_BUDGET_INSUFFICIENT,
    HINT_RESUME_UNAVAILABLE,
    HINT_EVIDENCE_REFS_MISSING,
    HINT_REUSED,
    HINT_ORDER_ACCEPTED,
})

#: 事实引用命名空间：提示不是 Evidence，禁止伪装成 ``evidence-``。
EVIDENCE_REF_PREFIXES: tuple[str, ...] = ("taint:", "obs:")

DEFAULT_TIMEOUT_MS = 3000
DEFAULT_MAX_CALLS = 1
DEFAULT_MAX_TOKENS = 256
MIN_REMAINING_MS = 100


def canonical_json(value: object) -> str:
    """稳定 JSON（键排序、紧凑分隔符），用于全部指纹。"""

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _sha16(value: object) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()[:16]


def make_hint_key(
    *,
    taint_digest: str,
    index_digest: str,
    ledger_digest: str,
    candidates: tuple[str, ...],
    prompt_digest: str,
    model_identity: str,
    max_calls: int,
    timeout_ms: int,
) -> str:
    """缓存键只含事实与模型身份，不含模型输出。"""

    payload = {
        "schema": SCHEMA,
        "taint_digest": taint_digest,
        "index_digest": index_digest,
        "ledger_digest": ledger_digest,
        "candidates": list(candidates),
        "prompt_digest": prompt_digest,
        "model_identity": model_identity,
        "max_calls": max_calls,
        "timeout_ms": timeout_ms,
    }
    return "dh_" + _sha16(payload)


def hint_effective_digest(functions: tuple[str, ...]) -> str:
    """实际生效顺序的指纹；空顺序返回空串（显式不可比）。"""

    if not functions:
        return ""
    return "dh_" + _sha16({"schema": SCHEMA, "functions": list(functions)})


# ---------------------------------------------------------------------------
# 提示投影：只读 AUD-15 污点事实 + AUD-16 覆盖观测
# ---------------------------------------------------------------------------

#: 唯一允许进入提示的观测键（不含 crash/budget/判定类字段）。
HINT_OBSERVATION_KEYS: tuple[str, ...] = (
    "coverage.delta",
    "coverage.reachable_not_observed",
    "coverage.target_coverage_rate",
)

MAX_PROMPT_FUNCTIONS = 8
MAX_PROMPT_OBSERVATIONS = 3
MAX_PROMPT_CHARS = 1200

_PROMPT_HEADER = (
    "schema: direction-hint/1\n"
    "Goal: reorder the candidate functions below. Do not add, remove, or rename "
    "any function. Only the order may change.\n"
)
_PROMPT_INSTRUCTION = (
    'Return exactly {"order": ["<name>", ...]} as a permutation of the candidate '
    "list; no other keys.\n"
)


def _path_index(summary: TaintSummary) -> dict[str, dict[str, object]]:
    """每个候选函数取最小 ``path_id`` 的路径事实（稳定、可回查）。"""

    best: dict[str, tuple[str, dict[str, object]]] = {}
    for path in summary.paths:
        function = path.sink.function
        row = {
            "function": function,
            "tier": path.sink.tier,
            "subtype": path.sink.subtype,
            "cwe": path.sink.cwe,
            "driven_by": path.sink.driven_by,
            "field": path.sink.field,
            "source_kind": path.source.kind,
            "path_id": path.path_id,
        }
        current = best.get(function)
        if current is None or path.path_id < current[0]:
            best[function] = (path.path_id, row)
    return {function: row for function, (_path_id, row) in best.items()}


def _format_fact(row: dict[str, object]) -> str:
    """紧凑事实行：空字段直接省略，保证 8 个候选仍能落在字符上限内。"""

    parts = [f"function={row['function']}", f"tier={row['tier']}"]
    for key in ("cwe", "subtype", "driven_by", "field", "source_kind"):
        value = row.get(key)
        if value:
            parts.append(f"{key}={value}")
    parts.append(f"cs={row['path_id']}")
    return "- " + " ".join(parts)


def _observation_rows(ledger: ObservationLedger | None) -> list[dict[str, object]]:
    """按固定键序投影观测；非 MEASURED 原样保留，不折算成 0。"""
    rows: list[dict[str, object]] = []
    for key in HINT_OBSERVATION_KEYS:
        observation = ledger.get(key) if ledger is not None else None
        if observation is None:
            rows.append({
                "key": key,
                "state": "unavailable",
                "value": "unavailable",
                "reason": "observation_absent",
                "observation_id": "",
            })
            continue
        measured = observation.state is ObservationState.MEASURED
        rows.append({
            "key": key,
            "state": observation.state.value,
            "value": (
                canonical_json(observation.value)
                if measured else "unavailable"
            ),
            "reason": observation.reason,
            "observation_id": observation.observation_id,
        })
    return rows[:MAX_PROMPT_OBSERVATIONS]


def build_hint_prompt(
    summary: TaintSummary | None,
    ledger: ObservationLedger | None,
    candidates: tuple[str, ...],
) -> tuple[str, str]:
    """把事实投影成有界提示词，返回 ``(text, prompt_digest)``。

    只包含候选函数名、AUD-15 路径语义与 AUD-16 覆盖观测量；不含源码、
    绝对路径、判定字段或崩溃统计。候选超限按现有顺序截断（确定性）。
    """

    ordered = tuple(candidates)[:MAX_PROMPT_FUNCTIONS]
    facts: list[dict[str, object]] = []
    if summary is not None and summary.status == "path_found":
        index = _path_index(summary)
        facts = [index[name] for name in ordered if name in index]
    observations = _observation_rows(ledger)

    prompt_digest = "pd_" + _sha16({
        "schema": SCHEMA,
        "candidates": list(ordered),
        "facts": facts,
        "observations": observations,
    })

    fact_lines = [_format_fact(row) for row in facts]
    observation_lines = [
        "- key={key} state={state} value={value} reason={reason} ref={observation_id}"
        .format(**row)
        for row in observations
    ]
    lines = ["Candidates:"] + fact_lines + [
        "Observations (facts only; unavailable is not zero):",
    ] + observation_lines

    text = _PROMPT_HEADER + "\n".join(lines) + "\n" + _PROMPT_INSTRUCTION
    while len(text) > MAX_PROMPT_CHARS and (fact_lines or observation_lines):
        if fact_lines:
            fact_lines.pop()
        else:
            observation_lines.pop()
        lines = ["Candidates:"] + fact_lines + [
            "Observations (facts only; unavailable is not zero):",
        ] + observation_lines
        text = _PROMPT_HEADER + "\n".join(lines) + "\n" + _PROMPT_INSTRUCTION
    return text, prompt_digest


def hint_fact_refs(
    summary: TaintSummary | None,
    ledger: ObservationLedger | None,
    candidates: tuple[str, ...],
) -> tuple[str, ...]:
    """每条提示都可回查：每函数一条 taint 路径 + 已测量观测。"""

    refs: set[str] = set()
    ordered = tuple(candidates)[:MAX_PROMPT_FUNCTIONS]
    if summary is not None and summary.status == "path_found":
        index = _path_index(summary)
        for name in ordered:
            row = index.get(name)
            if row is not None:
                refs.add(f"taint:{row['path_id']}")
    if ledger is not None:
        for key in HINT_OBSERVATION_KEYS:
            observation = ledger.get(key)
            if observation is not None and observation.state is ObservationState.MEASURED:
                refs.add(f"obs:{observation.observation_id}")
    return tuple(sorted(refs))



@dataclass(frozen=True, slots=True)
class DirectionHint:
    """一次语义排序提示；只表达“先挖谁”，不表达任何判定。"""

    status: str
    reason: str
    functions: tuple[str, ...] = ()
    input_order: tuple[str, ...] = ()
    accepted: tuple[str, ...] = ()
    rejected_names: tuple[str, ...] = ()
    call_count: int = 0
    timeout_ms: int = DEFAULT_TIMEOUT_MS
    hint_key: str = ""
    prompt_digest: str = ""
    taint_digest: str = ""
    index_digest: str = ""
    ledger_digest: str = ""
    model_identity: str = "unavailable"
    evidence_refs: tuple[str, ...] = ()
    degraded: bool = False

    def __post_init__(self) -> None:
        if self.status not in (HINT_DISABLED, HINT_READY, HINT_DEGRADED):
            raise ValueError(f"unknown direction hint status: {self.status!r}")
        if not self.reason or not (
            self.reason in REASONS or self.reason.startswith(CONFLICT_PREFIX)
        ):
            raise ValueError(f"unknown direction hint reason: {self.reason!r}")
        if self.degraded is not (self.status == HINT_DEGRADED):
            raise ValueError("degraded flag must be true exactly for hint_degraded")
        if isinstance(self.call_count, bool) or self.call_count < 0:
            raise ValueError("call_count must be a non-negative integer")
        if isinstance(self.timeout_ms, bool) or self.timeout_ms < 0:
            raise ValueError("timeout_ms must be a non-negative integer")

        if self.input_order:
            if len(set(self.input_order)) != len(self.input_order):
                raise ValueError("input_order must not contain duplicates")
            if sorted(self.functions) != sorted(self.input_order):
                raise ValueError("functions must be a permutation of input_order")
            if self.status != HINT_READY and self.functions != self.input_order:
                raise ValueError("disabled/degraded hint must keep input_order")
        elif self.functions:
            raise ValueError("functions must be empty when input_order is empty")

        for ref in self.evidence_refs:
            if not isinstance(ref, str) or not ref.startswith(EVIDENCE_REF_PREFIXES):
                raise ValueError(f"evidence ref must use taint:/obs: namespace: {ref!r}")
            if ref.startswith("evidence-"):
                raise ValueError("direction hint refs must not look like evidence ids")

        if self.status == HINT_READY and self.input_order and not self.evidence_refs:
            raise ValueError("hint_ready requires at least one fact reference")

    def to_public_dict(self) -> dict[str, Any]:
        """JSON 安全的公开回执；不含模型原文与私有推理。"""

        return {
            "schema": SCHEMA,
            "status": self.status,
            "reason": self.reason,
            "functions": list(self.functions),
            "input_order": list(self.input_order),
            "accepted": list(self.accepted),
            "rejected_names": list(self.rejected_names),
            "call_count": self.call_count,
            "timeout_ms": self.timeout_ms,
            "hint_key": self.hint_key,
            "prompt_digest": self.prompt_digest,
            "taint_digest": self.taint_digest,
            "index_digest": self.index_digest,
            "ledger_digest": self.ledger_digest,
            "model_identity": self.model_identity,
            "evidence_refs": list(self.evidence_refs),
            "degraded": self.degraded,
            "effective_digest": hint_effective_digest(self.functions)
            if self.status == HINT_READY
            else "",
        }

    @classmethod
    def from_public_dict(cls, data: Mapping[str, object]) -> "DirectionHint":
        """从持久化回执只读恢复；不接受未知 schema。"""

        if not isinstance(data, Mapping) or data.get("schema") != SCHEMA:
            raise ValueError("direction hint schema mismatch")

        def _tuple(key: str) -> tuple[str, ...]:
            raw = data.get(key, ())
            if not isinstance(raw, (list, tuple)):
                raise ValueError(f"{key} must be a sequence")
            return tuple(str(item) for item in raw)

        def _int(key: str, default: int) -> int:
            raw = data.get(key, default)
            if isinstance(raw, bool) or not isinstance(raw, int):
                raise ValueError(f"{key} must be an integer")
            return raw

        return cls(
            status=str(data.get("status", "")),
            reason=str(data.get("reason", "")),
            functions=_tuple("functions"),
            input_order=_tuple("input_order"),
            accepted=_tuple("accepted"),
            rejected_names=_tuple("rejected_names"),
            call_count=_int("call_count", 0),
            timeout_ms=_int("timeout_ms", DEFAULT_TIMEOUT_MS),
            hint_key=str(data.get("hint_key", "")),
            prompt_digest=str(data.get("prompt_digest", "")),
            taint_digest=str(data.get("taint_digest", "")),
            index_digest=str(data.get("index_digest", "")),
            ledger_digest=str(data.get("ledger_digest", "")),
            model_identity=str(data.get("model_identity", "unavailable")),
            evidence_refs=_tuple("evidence_refs"),
            degraded=bool(data.get("degraded", False)),
        )


# ---------------------------------------------------------------------------
# 执行：一次调用、严格解析、失败关闭
# ---------------------------------------------------------------------------


def _parse_order(
    raw: object, candidates: tuple[str, ...],
) -> tuple[tuple[str, ...], str | None, tuple[str, ...]]:
    """严格解析 ``{"order": [...]}``；返回 ``(names, reason, rejected)``。"""

    if not isinstance(raw, str):
        return (), HINT_SCHEMA_VIOLATION, ()
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError):
        return (), HINT_SCHEMA_VIOLATION, ()
    if not isinstance(payload, dict):
        return (), HINT_SCHEMA_VIOLATION, ()
    if set(payload) != {"order"}:
        return (), HINT_SCHEMA_VIOLATION, ()
    order = payload.get("order")
    if not isinstance(order, list):
        return (), HINT_SCHEMA_VIOLATION, ()

    names: list[str] = []
    rejected: list[str] = []
    for item in order:
        if not isinstance(item, str) or not item.isidentifier() or keyword.iskeyword(item):
            rejected.append(str(item))
            return (), HINT_INVALID_IDENTIFIER, tuple(rejected)
        if item not in candidates:
            rejected.append(item)
            return (), HINT_UNKNOWN_FUNCTION, tuple(rejected)
        names.append(item)

    if len(set(names)) != len(names):
        return (), HINT_NOT_PERMUTATION, tuple(rejected)
    if sorted(names) != sorted(candidates):
        return (), HINT_NOT_PERMUTATION, tuple(rejected)
    return tuple(names), None, tuple(rejected)


async def plan_direction_hint(
    *,
    enabled: bool,
    llm: BaseLLM | None,
    summary: TaintSummary | None,
    ledger: ObservationLedger | None,
    candidates: tuple[str, ...],
    cache: Mapping[str, Mapping[str, object]] | None = None,
    max_calls: int = DEFAULT_MAX_CALLS,
    timeout_ms: int = DEFAULT_TIMEOUT_MS,
    remaining_task_ms: int | None = None,
) -> DirectionHint:
    """产出一次有界提示；任何不确定都回落到基础顺序，绝不丢候选。"""

    ordered = tuple(candidates)
    refs = hint_fact_refs(summary, ledger, ordered)
    digests: dict[str, str] = {
        "taint_digest": getattr(summary, "taint_digest", "") if summary else "",
        "index_digest": getattr(summary, "index_digest", "") if summary else "",
        "ledger_digest": ledger.digest if ledger is not None else "",
    }

    def fallback(
        status: str,
        reason: str,
        *,
        call_count: int = 0,
        accepted: tuple[str, ...] = (),
        rejected: tuple[str, ...] = (),
        prompt_digest: str = "",
        hint_key: str = "",
        effective_timeout: int = timeout_ms,
        model_identity: str = "unavailable",
    ) -> DirectionHint:
        return DirectionHint(
            status=status,
            reason=reason,
            functions=ordered,
            input_order=ordered,
            accepted=accepted,
            rejected_names=rejected,
            call_count=call_count,
            timeout_ms=max(int(effective_timeout), 0),
            hint_key=hint_key,
            prompt_digest=prompt_digest,
            model_identity=model_identity,
            evidence_refs=refs,
            degraded=status == HINT_DEGRADED,
            **digests,
        )

    model_identity = llm_provider_identity(llm)
    if enabled is not True:
        return fallback(HINT_DISABLED, HINT_SWITCH_OFF, model_identity=model_identity)
    if not ordered or summary is None or summary.status != "path_found":
        return fallback(HINT_DISABLED, HINT_NO_CANDIDATES, model_identity=model_identity)
    if isinstance(max_calls, bool) or max_calls <= 0:
        return fallback(HINT_DEGRADED, HINT_CALL_BUDGET_ZERO, model_identity=model_identity)
    if llm is None:
        return fallback(HINT_DEGRADED, HINT_LLM_UNAVAILABLE, model_identity=model_identity)
    if remaining_task_ms is not None and remaining_task_ms < MIN_REMAINING_MS:
        return fallback(
            HINT_DEGRADED, HINT_BUDGET_INSUFFICIENT, model_identity=model_identity,
        )
    effective_timeout = timeout_ms
    if remaining_task_ms is not None:
        effective_timeout = min(timeout_ms, remaining_task_ms)
    if effective_timeout <= 0:
        return fallback(
            HINT_DEGRADED, HINT_BUDGET_INSUFFICIENT,
            effective_timeout=0, model_identity=model_identity,
        )

    prompt, prompt_digest = build_hint_prompt(summary, ledger, ordered)
    hint_key = make_hint_key(
        taint_digest=digests["taint_digest"],
        index_digest=digests["index_digest"],
        ledger_digest=digests["ledger_digest"],
        candidates=ordered,
        prompt_digest=prompt_digest,
        model_identity=model_identity,
        max_calls=max_calls,
        timeout_ms=effective_timeout,
    )

    if cache is not None:
        cached = cache.get(hint_key)
        if isinstance(cached, Mapping):
            try:
                previous = DirectionHint.from_public_dict(cached)
            except ValueError:
                previous = None
            if previous is not None and previous.status == HINT_READY:
                return replace(previous, reason=HINT_REUSED, call_count=0)

    try:
        raw = await asyncio.wait_for(
            llm.generate(prompt, temperature=0, max_tokens=DEFAULT_MAX_TOKENS),
            timeout=effective_timeout / 1000,
        )
    except TimeoutError:
        return fallback(
            HINT_DEGRADED, HINT_TIMEOUT,
            call_count=1, prompt_digest=prompt_digest, hint_key=hint_key,
            effective_timeout=effective_timeout, model_identity=model_identity,
        )
    except Exception:
        return fallback(
            HINT_DEGRADED, HINT_LLM_UNAVAILABLE,
            call_count=1, prompt_digest=prompt_digest, hint_key=hint_key,
            effective_timeout=effective_timeout, model_identity=model_identity,
        )

    names, error, rejected = _parse_order(raw, ordered)
    if error is not None:
        return fallback(
            HINT_DEGRADED, error,
            call_count=1, accepted=names, rejected=rejected,
            prompt_digest=prompt_digest, hint_key=hint_key,
            effective_timeout=effective_timeout, model_identity=model_identity,
        )
    if not refs:
        return fallback(
            HINT_DEGRADED, HINT_EVIDENCE_REFS_MISSING,
            call_count=1, accepted=names,
            prompt_digest=prompt_digest, hint_key=hint_key,
            effective_timeout=effective_timeout, model_identity=model_identity,
        )

    return DirectionHint(
        status=HINT_READY,
        reason=HINT_ORDER_ACCEPTED,
        functions=names,
        input_order=ordered,
        accepted=names,
        rejected_names=(),
        call_count=1,
        timeout_ms=effective_timeout,
        hint_key=hint_key,
        prompt_digest=prompt_digest,
        model_identity=model_identity,
        evidence_refs=refs,
        degraded=False,
        **digests,
    )
