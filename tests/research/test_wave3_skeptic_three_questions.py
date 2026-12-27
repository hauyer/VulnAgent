"""Wave 3: three-question Skeptic arbitration + bounded read-only probes."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

from vulnagent.research.skeptic_verifier import (
    SkepticCandidate,
    SkepticVerifier,
)

DOWNLOAD_SOURCE = """1: import { isGlobalAdmin } from '../security/auth';
2: import { download } from './storage';
3: router.get('/download', (req, res) => {
4:   const name = String(req.query.name || '');
5:   if (!isGlobalAdmin(req)) { return res.status(403).end(); }
6:   return download(req.app.locals.root, name);
7: });
"""

AUTH_SOURCE = """1: export function isGlobalAdmin(req) {
2:   return req.user?.role === 'admin';
3: }
"""


class FakeBrowser:
    def __init__(self, files: dict[str, str]) -> None:
        self.files = files
        self.read_lines_calls = 0
        self.read_symbol_calls = 0
        self.find_callers_calls = 0

    def read_lines(self, relpath: str, *, start_line: int = 1,
                   end_line: int = 120) -> dict:
        self.read_lines_calls += 1
        if relpath not in self.files:
            return {"tool": "code.read_lines", "file": relpath,
                    "error": "denied", "content": ""}
        numbered = self.files[relpath].splitlines()
        window = [
            line for line in numbered
            if start_line <= int(line.split(":", 1)[0]) <= end_line
        ]
        return {"tool": "code.read_lines", "file": relpath,
                "content": "\n".join(window)}

    def read_symbol(self, relpath: str, symbol: str, **kwargs: object) -> dict:
        self.read_symbol_calls += 1
        return {"tool": "code.read_symbol", "file": relpath,
                "symbol": symbol, "content": self.files.get(relpath, "")}

    def find_callers(self, symbol: str, **kwargs: object) -> dict:
        self.find_callers_calls += 1
        return {"tool": "code.find_callers", "symbol": symbol,
                "hits": [{"file": "src/routes/download.ts", "line": 5}]}


def _candidate(cid: str = "c1") -> SkepticCandidate:
    return SkepticCandidate(
        candidate_id=cid,
        entry_file="src/routes/download.ts",
        entry_line=3,
        sink_file="src/routes/download.ts",
        sink_line=6,
        claim_brief="user-controlled name reaches download()",
    )


def _three_question_refute(
    *,
    file: str = "src/routes/download.ts",
    line: int = 5,
    quote: str = "if (!isGlobalAdmin(req)) { return res.status(403).end(); }",
    guard_function: str = "isGlobalAdmin",
    guard_line: int | None = 5,
) -> dict:
    return {
        "verdict": "refuted",
        "refutation_kind": "auth_guard",
        "evidence_file": file,
        "evidence_line": line,
        "evidence_quote": quote,
        "source_to_sink_linked": {
            "value": True,
            "evidence": "line 3 binds name; line 6 passes it to download",
        },
        "blocking_guard_verified": {
            "value": True,
            "guard_function": guard_function,
            "evidence_line": guard_line if guard_line is not None else line,
        },
        "cwe_semantics_match": {
            "value": True,
            "reason": "CWE-22 path traversal reaches download",
        },
    }


class StubLLM:
    def __init__(self, answers: list[dict | str]) -> None:
        self.answers = [json.dumps(a) if isinstance(a, dict) else a for a in answers]

    async def generate(self, prompt: str, **_: object) -> str:
        return self.answers.pop(0) if self.answers else "{}"


def test_structured_three_question_refutation_is_verified_and_demoted() -> None:
    browser = FakeBrowser({"src/routes/download.ts": DOWNLOAD_SOURCE})
    review = asyncio.run(SkepticVerifier(
        llm=StubLLM([_three_question_refute()]),
        browser=browser,
    ).review([_candidate()]))
    verdict = review.verdicts["c1"]
    assert verdict.verdict == "refuted"
    assert verdict.quote_verified is True
    assert verdict.source == "llm"
    assert verdict.three_questions["blocking_guard_verified"]["guard_function"] == "isGlobalAdmin"
    assert verdict.as_dict()["three_questions"]["source_to_sink_linked"]["value"] is True
    assert review.telemetry["structured_verdicts"] == 1
    assert review.demoted_ids == ["c1"]


def test_structured_supported_with_consistent_three_questions_is_kept() -> None:
    payload = {
        "verdict": "supported",
        "refutation_kind": "none",
        "evidence_file": "src/routes/download.ts",
        "evidence_line": 6,
        "evidence_quote": "return download(req.app.locals.root, name);",
        "source_to_sink_linked": {
            "value": True,
            "evidence": "line 3 route -> line 6 download",
        },
        "blocking_guard_verified": {"value": False, "guard_function": "", "evidence_line": 0},
        "cwe_semantics_match": {"value": True, "reason": "CWE-22 path traversal"},
    }
    review = asyncio.run(SkepticVerifier(
        llm=StubLLM([payload]),
        browser=FakeBrowser({"src/routes/download.ts": DOWNLOAD_SOURCE}),
    ).review([_candidate()]))
    verdict = review.verdicts["c1"]
    assert verdict.verdict == "supported"
    assert verdict.demotable is False
    assert verdict.three_questions["blocking_guard_verified"]["value"] is False
    assert review.demoted_ids == []


def test_structured_supported_contradicted_by_guard_is_downgraded() -> None:
    payload = {
        "verdict": "supported",
        "refutation_kind": "none",
        "source_to_sink_linked": {
            "value": True,
            "evidence": "route -> sink",
        },
        "blocking_guard_verified": {
            "value": True,
            "guard_function": "isGlobalAdmin",
            "evidence_line": 5,
        },
        "cwe_semantics_match": {"value": True, "reason": "CWE-22"},
    }
    review = asyncio.run(SkepticVerifier(
        llm=StubLLM([payload]),
        browser=FakeBrowser({"src/routes/download.ts": DOWNLOAD_SOURCE}),
    ).review([_candidate()]))
    verdict = review.verdicts["c1"]
    assert verdict.verdict == "uncertain"
    assert verdict.downgraded is True
    assert verdict.reason == "three_question_contradiction"
    assert verdict.as_dict()["three_questions"]["blocking_guard_verified"]["guard_function"] == "isGlobalAdmin"


def test_missing_guard_function_cannot_refute_even_with_real_quote() -> None:
    review = asyncio.run(SkepticVerifier(
        llm=StubLLM([_three_question_refute(guard_function="")]),
        browser=FakeBrowser({"src/routes/download.ts": DOWNLOAD_SOURCE}),
    ).review([_candidate()]))
    verdict = review.verdicts["c1"]
    assert verdict.verdict == "uncertain"
    assert verdict.downgraded is True
    assert verdict.reason == "guard_function_missing"
    assert review.tool_calls == 0
    assert review.demoted_ids == []


def test_fabricated_guard_line_is_downgraded_not_refuted() -> None:
    payload = _three_question_refute(line=900, guard_line=900)
    review = asyncio.run(SkepticVerifier(
        llm=StubLLM([payload]),
        browser=FakeBrowser({"src/routes/download.ts": DOWNLOAD_SOURCE}),
    ).review([_candidate()]))
    verdict = review.verdicts["c1"]
    assert verdict.verdict == "uncertain"
    assert verdict.downgraded is True
    assert verdict.reason.startswith("deterministic_check_failed")
    assert verdict.three_questions  # never lost on downgrade
    assert review.demoted_ids == []


def test_guard_line_mismatch_with_top_level_evidence_is_rejected() -> None:
    payload = _three_question_refute(line=5, guard_line=900)
    review = asyncio.run(SkepticVerifier(
        llm=StubLLM([payload]),
        browser=FakeBrowser({"src/routes/download.ts": DOWNLOAD_SOURCE}),
    ).review([_candidate()]))
    verdict = review.verdicts["c1"]
    assert verdict.verdict == "uncertain"
    assert verdict.reason == "guard_evidence_line_mismatch"


class _ProbeToolLLM:
    """Calls two read-only probes, then submits a structured verdict."""

    model = "deepseek-v4-flash"

    def __init__(self, verdict: dict) -> None:
        self.verdict = verdict
        self.calls = 0
        self.kwargs_seen: list[dict] = []
        self.tool_choices: list[object] = []
        self.messages_seen: list[list] = []

    async def chat_with_tools(self, messages, *, tools=(), max_tokens=1024,
                              tool_choice=None, **kwargs):
        self.calls += 1
        self.kwargs_seen.append(kwargs)
        self.tool_choices.append(tool_choice)
        self.messages_seen.append(list(messages))
        if self.calls == 1:
            return SimpleNamespace(
                tool_calls=[SimpleNamespace(
                    id="probe-1",
                    name="code.read_symbol",
                    arguments={
                        "file": "src/security/auth.ts",
                        "symbol": "isGlobalAdmin",
                    },
                )],
                text="",
            )
        if self.calls == 2:
            return SimpleNamespace(
                tool_calls=[SimpleNamespace(
                    id="probe-2",
                    name="code.find_callers",
                    arguments={"symbol": "isGlobalAdmin"},
                )],
                text="",
            )
        return SimpleNamespace(
            tool_calls=[SimpleNamespace(
                id="submit-1",
                name="submit_verdict",
                arguments=self.verdict,
            )],
            text="",
        )


def test_cross_file_guard_probe_is_executed_and_bounded_to_two_calls() -> None:
    browser = FakeBrowser({
        "src/routes/download.ts": DOWNLOAD_SOURCE,
        "src/security/auth.ts": AUTH_SOURCE,
    })
    llm = _ProbeToolLLM(_three_question_refute())
    review = asyncio.run(SkepticVerifier(
        llm=llm,
        browser=browser,
        enable_guard_probes=True,
        max_guard_probes=2,
        reasoning_effort="off",
    ).review([_candidate()]))
    assert llm.calls == 3
    assert llm.tool_choices[0] == "auto"
    assert llm.tool_choices[2]["function"]["name"] == "submit_verdict"
    assert any(k.get("reasoning_effort") == "off" for k in llm.kwargs_seen)
    assert review.readonly_probe_calls == 2
    assert browser.read_symbol_calls == 1
    assert browser.find_callers_calls == 1
    assert review.verdicts["c1"].verdict == "refuted"
    assert review.demoted_ids == ["c1"]
    assert review.telemetry["readonly_probe_calls"] == 2
    # The second model call must see the first probe's tool result.
    second_messages = llm.messages_seen[1]
    assert any(getattr(m, "role", "") == "tool" for m in second_messages)
    assert any("isGlobalAdmin" in str(getattr(m, "content", ""))
               for m in second_messages)


def test_probe_budget_never_exceeds_two_even_if_model_keeps_probing() -> None:
    class _StubbornProbeLLM:
        model = "deepseek-v4-flash"

        def __init__(self) -> None:
            self.calls = 0
            self.tool_choices: list[object] = []

        async def chat_with_tools(self, messages, *, tools=(), max_tokens=1024,
                                  tool_choice=None, **kwargs):
            self.calls += 1
            self.tool_choices.append(tool_choice)
            return SimpleNamespace(
                tool_calls=[SimpleNamespace(
                    id=f"probe-{self.calls}",
                    name="code.read_lines",
                    arguments={"file": "src/routes/download.ts", "start_line": 1,
                               "end_line": 10},
                )],
                text="",
            )

    browser = FakeBrowser({"src/routes/download.ts": DOWNLOAD_SOURCE})
    llm = _StubbornProbeLLM()
    review = asyncio.run(SkepticVerifier(
        llm=llm,
        browser=browser,
        enable_guard_probes=True,
        max_guard_probes=2,
    ).review([_candidate()]))
    assert llm.calls == 3
    assert llm.tool_choices[-1]["function"]["name"] == "submit_verdict"
    assert review.readonly_probe_calls == 2
    assert review.verdicts["c1"].verdict == "uncertain"
    assert review.verdicts["c1"].reason == "unparsable_answer"


class _TaggedLLM:
    def __init__(self, model: str) -> None:
        self.model = model
        self.calls = 0

    async def generate(self, prompt: str, **kwargs: object) -> str:
        self.calls += 1
        return json.dumps({
            "verdict": "uncertain",
            "refutation_kind": "none",
            "source_to_sink_linked": {"value": False, "evidence": "unclear"},
            "blocking_guard_verified": {"value": False, "guard_function": "",
                                        "evidence_line": 0},
            "cwe_semantics_match": {"value": False, "reason": "unknown"},
        })


def test_top_ten_70_30_routing_only_escalates_contested_fraction() -> None:
    fast = _TaggedLLM("deepseek-v4-flash")
    strong = _TaggedLLM("deepseek-v4.1-flash")
    candidates: list[SkepticCandidate] = []
    for i in range(5):
        candidates.append(SkepticCandidate(
            candidate_id=f"hard-{i}",
            entry_file="src/routes/download.ts",
            entry_line=3,
            sink_file="src/routes/download.ts",
            sink_line=6,
            claim_brief="ambiguous guard conflict in sanitizer",
            runtime_status="inconclusive",
        ))
    for i in range(5):
        candidates.append(SkepticCandidate(
            candidate_id=f"easy-{i}",
            entry_file="src/routes/download.ts",
            entry_line=3,
            sink_file="src/routes/download.ts",
            sink_line=6,
            claim_brief="plain arithmetic result",
        ))
    review = asyncio.run(SkepticVerifier(
        llm=fast,
        escalation_llm=strong,
        browser=FakeBrowser({"src/routes/download.ts": DOWNLOAD_SOURCE}),
        max_top=10,
        max_contested=10,
        max_concurrency=4,
        escalation_max_fraction=0.30,
    ).review(candidates))
    assert fast.calls == 7
    assert strong.calls == 3
    assert review.fast_model_calls == 7
    assert review.escalation_model_calls == 3
    assert len(review.escalated_ids) == 3
    assert set(review.escalated_ids).issubset({f"hard-{i}" for i in range(5)})
    assert review.telemetry["escalation_model_calls"] == 3
    assert review.telemetry["fast_model_calls"] == 7