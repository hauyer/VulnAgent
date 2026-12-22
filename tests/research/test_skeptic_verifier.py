"""Stage 3B tests: a refutation only counts if it is on disk.

The Skeptic model here is a stub, because the property under test is the
deterministic re-check: a fabricated line, a paraphrased quote, an unnamed
mechanism or an exhausted read budget must all end as ``uncertain`` — the same
weight the candidate had before — never as a silent removal.
"""

from __future__ import annotations

import asyncio

from vulnagent.research.skeptic_verifier import (
    SkepticCandidate,
    SkepticVerifier,
    build_skeptic_prompt,
    demote_verified_refutations,
    extract_json_object,
    verify_quote_on_disk,
)

SOURCE = """1: import { Router } from 'express';
2: const router = Router();
3: router.get('/download', (req, res) => {
4:   const name = String(req.query.name || '');
5:   if (!isAdmin(req)) { return res.status(403).end(); }
6:   return download(req.app.locals.root, name);
7: });
"""


class FakeBrowser:
    def __init__(self, files: dict[str, str]) -> None:
        self.files = files
        self.reads = 0

    def read_lines(self, relpath: str, *, start_line: int = 1,
                   end_line: int = 120) -> dict:
        self.reads += 1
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


class StubLLM:
    def __init__(self, answers: list[str]) -> None:
        self.answers = list(answers)
        self.prompts: list[str] = []

    async def generate(self, prompt: str, **_: object) -> str:
        self.prompts.append(prompt)
        return self.answers.pop(0) if self.answers else "{}"


def _candidate(cid: str = "c1") -> SkepticCandidate:
    return SkepticCandidate(
        candidate_id=cid,
        entry_file="src/routes/download.ts",
        entry_line=3,
        sink_file="src/routes/download.ts",
        sink_line=6,
        claim_brief="user-controlled name reaches download()",
    )


def test_runtime_adjudicated_candidates_skip_llm_and_only_five_contested_are_reviewed():
    llm = StubLLM(["{}"] * 20)
    verifier = SkepticVerifier(llm=llm, browser=FakeBrowser({}), max_top=8, max_contested=5)
    candidates = [
        SkepticCandidate(
            candidate_id=f"runtime-{index}",
            runtime_status="confirmed" if index == 0 else "refuted",
        )
        for index in range(2)
    ] + [
        SkepticCandidate(
            candidate_id=f"contested-{index}",
            entry_file="src/routes/download.ts",
            entry_line=3,
            sink_file="src/routes/download.ts",
            sink_line=6,
            claim_brief="still contested",
        )
        for index in range(8)
    ]
    review = asyncio.run(verifier.review(candidates))
    assert review.runtime_skipped == 2
    assert review.model_calls == 5
    assert review.verdicts["runtime-0"].source == "micro_poc"
    assert review.verdicts["runtime-0"].verdict == "supported"
    assert review.verdicts["runtime-1"].verdict == "refuted"
    assert "runtime-1" in review.demoted_ids
    assert any(key.startswith("contested-") for key in review.verdicts)

    browser = FakeBrowser({"a.ts": SOURCE})
    ok, why = verify_quote_on_disk(
        browser, evidence_file="a.ts", evidence_line=5,
        evidence_quote="if (!isAdmin(req)) { return res.status(403).end(); }")
    assert ok and why == ""
    bad, reason = verify_quote_on_disk(
        browser, evidence_file="a.ts", evidence_line=5,
        evidence_quote="if (isAdmin(req)) {")
    assert not bad and reason == "quote_not_found_in_window"
    far, reason2 = verify_quote_on_disk(
        browser, evidence_file="a.ts", evidence_line=1,
        evidence_quote="if (!isAdmin(req)) { return res.status(403).end(); }")
    assert not far and reason2 == "quote_not_found_in_window"
    denied, reason3 = verify_quote_on_disk(
        browser, evidence_file="../etc/passwd", evidence_line=1,
        evidence_quote="root")
    assert not denied and reason3 == "denied"


def test_fabricated_line_is_downgraded_not_refuted():
    llm = StubLLM(['{"verdict": "refuted", "refutation_kind": "auth_guard", '
                   '"evidence_file": "src/routes/download.ts", '
                   '"evidence_line": 900, "evidence_quote": "if (!isAdmin(req)) '
                   '{ return res.status(403).end(); }"}'])
    verifier = SkepticVerifier(
        llm=llm, browser=FakeBrowser({"src/routes/download.ts": SOURCE}))
    review = asyncio.run(verifier.review([_candidate()]))
    verdict = review.verdicts["c1"]
    assert verdict.verdict == "uncertain"
    assert verdict.downgraded is True
    assert verdict.quote_verified is False
    assert review.demoted_ids == []


def test_paraphrased_quote_is_downgraded():
    llm = StubLLM(['{"verdict": "refuted", "refutation_kind": "input_sanitizer", '
                   '"evidence_file": "src/routes/download.ts", "evidence_line": 5, '
                   '"evidence_quote": "the admin check blocks this"}'])
    review = asyncio.run(SkepticVerifier(
        llm=llm, browser=FakeBrowser({"src/routes/download.ts": SOURCE})
    ).review([_candidate()]))
    assert review.verdicts["c1"].verdict == "uncertain"
    assert review.verdicts["c1"].reason.startswith("deterministic_check_failed")


def test_real_guard_is_refuted_and_demoted_to_tail():
    llm = StubLLM(['{"verdict": "refuted", "refutation_kind": "auth_guard", '
                   '"evidence_file": "src/routes/download.ts", "evidence_line": 5, '
                   '"evidence_quote": "if (!isAdmin(req)) { return '
                   'res.status(403).end(); }"}'])
    ranked = [_candidate("c1"), _candidate("c2")]
    review = asyncio.run(SkepticVerifier(
        llm=llm, browser=FakeBrowser({"src/routes/download.ts": SOURCE})
    ).review(ranked))
    verdict = review.verdicts["c1"]
    assert verdict.verdict == "refuted" and verdict.quote_verified
    assert review.demoted_ids == ["c1"]
    reordered, tail = demote_verified_refutations(
        ranked, review, id_of=lambda c: c.candidate_id)
    assert [c.candidate_id for c in reordered] == ["c2", "c1"]
    assert [c.candidate_id for c in tail] == ["c1"]


def test_refutation_without_mechanism_stays_uncertain():
    llm = StubLLM(['{"verdict": "refuted", "refutation_kind": "none", '
                   '"evidence_file": "src/routes/download.ts", "evidence_line": 5, '
                   '"evidence_quote": "if (!isAdmin(req)) { return '
                   'res.status(403).end(); }"}'])
    review = asyncio.run(SkepticVerifier(
        llm=llm, browser=FakeBrowser({"src/routes/download.ts": SOURCE})
    ).review([_candidate()]))
    assert review.verdicts["c1"].verdict == "uncertain"
    assert review.verdicts["c1"].reason == "refutation_without_mechanism"


def test_budget_limits_reads_and_top_n():
    answers = [json_refute() for _ in range(6)]
    browser = FakeBrowser({"src/routes/download.ts": SOURCE})
    llm = StubLLM(answers)
    review = asyncio.run(SkepticVerifier(
        llm=llm, browser=browser, max_top=4, max_tool_calls=2
    ).review([_candidate(f"c{i}") for i in range(6)]))
    assert review.model_calls == 4          # max_top caps the work
    assert browser.reads == 2               # max_tool_calls caps the reads
    assert review.tool_calls == 2
    assert len(review.demoted_ids) == 2
    assert review.telemetry["uncertain"] == 2


def test_each_judgement_sends_an_explicit_output_budget():
    """The first real run lost 4/8 calls to reasoning-only answers."""
    seen: list[dict[str, object]] = []

    class _RecordingLLM:
        async def generate(self, prompt: str, **kwargs: object) -> str:
            seen.append(kwargs)
            return json_refute()

    asyncio.run(SkepticVerifier(
        llm=_RecordingLLM(), browser=FakeBrowser(
            {"src/routes/download.ts": SOURCE})
    ).review([_candidate()]))
    assert seen, "skeptic made no model call"
    for kwargs in seen:
        # ``max_tokens`` is the only output-budget name the provider accepts;
        # ``max_output_tokens`` raised ValueError and left every review unrun.
        assert set(kwargs) <= {"max_tokens", "reasoning_effort",
                           "response_format"}
        assert kwargs.get("max_tokens", 0) > 512


def test_timeout_is_not_counted_as_budget_exhaustion():
    """A slow candidate is a timeout, not a budget decision.

    The P6 uncovered20 run reported 43 ``budget_exhausted`` skips that were in
    fact per-candidate timeouts, which made the ablation table read as if the
    staged total had run out. Keep the two counters apart.
    """

    class _SlowLLM:
        async def generate(self, prompt: str, **kwargs: object) -> str:
            await asyncio.sleep(5.0)
            return json_refute()

    review = asyncio.run(SkepticVerifier(
        llm=_SlowLLM(), browser=FakeBrowser({"src/routes/download.ts": SOURCE}),
        per_candidate_timeout_seconds=0.05, total_timeout_seconds=1.0,
    ).review([_candidate("c1")]))
    assert review.verdicts == {}
    assert review.timed_out == 1
    assert review.budget_exhausted == 0
    telemetry = review.telemetry
    assert telemetry["timed_out"] == 1 and telemetry["budget_exhausted"] == 0


def test_unparsable_answer_and_missing_llm_are_safe():
    review = asyncio.run(SkepticVerifier(
        llm=StubLLM(["I think this is fine."]), browser=FakeBrowser({})
    ).review([_candidate()]))
    assert review.verdicts["c1"].verdict == "uncertain"
    assert review.verdicts["c1"].reason == "unparsable_answer"
    empty = asyncio.run(SkepticVerifier().review([_candidate()]))
    assert empty.verdicts == {} and "no_llm" in empty.errors


def test_prompt_carries_the_contract_and_no_truth():
    prompt = build_skeptic_prompt(_candidate(), claimed="branch hint")
    assert "supported|refuted|uncertain" in prompt
    assert "character-for-character" in prompt
    assert "advisory" not in prompt.lower()


def json_refute() -> str:
    return ('{"verdict": "refuted", "refutation_kind": "auth_guard", '
            '"evidence_file": "src/routes/download.ts", "evidence_line": 5, '
            '"evidence_quote": "if (!isAdmin(req)) { return '
            'res.status(403).end(); }"}')


def test_extract_json_object_ignores_prose():
    assert extract_json_object('ok\n{"a": 1}\nthanks') == {"a": 1}
    assert extract_json_object("no json") is None
    assert extract_json_object('{"a": ') is None


def test_sink_kind_at_reads_the_call_on_that_line(tmp_path):
    from vulnagent.benchmark.vulngym.interactive_adapter import sink_kind_at

    (tmp_path / "a.c").write_text(
        "int offset = 0;\nmemcpy (dst, src, n);\nreturn 0;\n", encoding="utf-8")
    assert sink_kind_at(tmp_path, "a.c", 2) == "memcpy"
    # a line without a catalogued dangerous call is reported as no evidence,
    # not as "risk 0"
    assert sink_kind_at(tmp_path, "a.c", 1) == ""
    assert sink_kind_at(tmp_path, "a.c", 99) == ""
    assert sink_kind_at(tmp_path, "missing.c", 2) == ""


def test_adapter_and_cli_expose_the_skeptic_switch():
    import inspect

    from vulnagent.benchmark import course_vulngym_batch as batch
    from vulnagent.benchmark.vulngym import interactive_adapter as adapter

    params = inspect.signature(
        adapter._run_dual_parallel_localization).parameters
    assert "enable_skeptic" in params and "skeptic_top_k" in params
    # the public entry is the one the batch actually calls, so it must accept
    # the switch too and forward it; a missing kwarg here fails at runtime for
    # every entry instead of at import time
    public_params = inspect.signature(
        adapter.interactive_localize_with_code_browser).parameters
    assert "enable_skeptic" in public_params
    assert "skeptic_top_k" in public_params
    args = batch._build_parser().parse_args(
        ["--vendor", "vendor", "--out", "out"])
    assert args.enable_skeptic is True
    assert args.skeptic_top_k == 5
    assert args.interactive_max_turns == 4


def test_every_kwarg_passed_to_the_dual_localizer_exists_on_it():
    """Guard the wiring itself: keyword calls must match the callee signature.

    The p4 run died on ``interactive_localize_with_code_browser() got an
    unexpected keyword argument 'enable_skeptic'`` for all 20 entries, because
    the switch was added to the inner function and to the call site but not to
    the public entry's signature. The unit tests passed anyway. This checks the
    whole chain offline: for each known callee, every keyword used at any call
    site in ``course_vulngym_batch`` and the adapter must exist in its signature.
    """
    import ast
    import inspect
    from pathlib import Path

    from vulnagent.benchmark import course_vulngym_batch as batch
    from vulnagent.benchmark.vulngym import interactive_adapter as adapter

    targets = {
        "interactive_localize_with_code_browser":
            inspect.signature(adapter.interactive_localize_with_code_browser),
        "_run_dual_parallel_localization":
            inspect.signature(adapter._run_dual_parallel_localization),
    }
    files = [
        Path(inspect.getsourcefile(adapter)),
        Path(inspect.getsourcefile(batch)),
    ]
    from vulnagent.benchmark import course_exam_runner as runner_module

    files.append(Path(inspect.getsourcefile(runner_module)))
    seen = 0
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = (func.id if isinstance(func, ast.Name)
                    else func.attr if isinstance(func, ast.Attribute) else "")
            signature = targets.get(name)
            if signature is None:
                continue
            seen += 1
            for keyword in node.keywords:
                if keyword.arg is None:      # **kwargs passthrough
                    continue
                assert keyword.arg in signature.parameters, (
                    f"{name}() has no parameter {keyword.arg!r} "
                    f"({path.name}:{node.lineno})")
    assert seen >= 3       # public call site, batch call site, dual dispatch


def test_forced_tool_call_is_preferred_and_quote_is_rechecked():
    """The gateway answers a forced function call in ~1.5s; JSON text took 9-20s."""
    from types import SimpleNamespace

    class _ToolLLM:
        def __init__(self) -> None:
            self.calls = 0
            self.tool_choice: object = None

        async def chat_with_tools(self, messages, *, tools=(), max_tokens=1024,
                                  tool_choice=None):
            self.calls += 1
            self.tool_choice = tool_choice
            return SimpleNamespace(tool_calls=[SimpleNamespace(
                name="submit_verdict",
                arguments={
                    "verdict": "refuted",
                    "refutation_kind": "auth_guard",
                    "evidence_file": "src/routes/download.ts",
                    "evidence_line": 5,
                    "evidence_quote": "if (!isAdmin(req)) { return res.status(403).end(); }",
                },
            )])

        async def generate(self, prompt: str, **kwargs: object) -> str:  # pragma: no cover
            raise AssertionError("the JSON-text path must not be used")

    llm = _ToolLLM()
    review = asyncio.run(SkepticVerifier(
        llm=llm, browser=FakeBrowser({"src/routes/download.ts": SOURCE})
    ).review([_candidate()]))
    assert llm.calls == 1
    assert llm.tool_choice["function"]["name"] == "submit_verdict"
    assert review.demoted_ids == ["c1"]
    assert review.verdicts["c1"].quote_verified is True


def test_prefetch_excerpt_puts_real_disk_lines_in_the_prompt():
    """Without code the reviewer can only answer ``uncertain`` (stage was inert)."""
    seen: list[str] = []

    class _PromptLLM:
        async def generate(self, prompt: str, **kwargs: object) -> str:
            seen.append(prompt)
            return "{}"

    asyncio.run(SkepticVerifier(
        llm=_PromptLLM(),
        browser=FakeBrowser({"src/routes/download.ts": SOURCE}),
        prefetch_excerpt=True,
    ).review([_candidate()]))
    assert seen and "5:   if (!isAdmin(req))" in seen[0]


def test_skeptic_defaults_bound_gateway_concurrency_and_cover_worst_case():
    """P6 measured 44/151 forced-tool calls timing out at concurrency 6.

    Two invariants keep the stage from silently degrading into "uncertain":
    the default concurrency stays small enough for the gateway, and the total
    deadline still covers the worst-case serialisation of ``max_top`` calls.
    """
    import math

    verifier = SkepticVerifier(llm=StubLLM([]))
    assert verifier.max_concurrency == 3
    rounds = math.ceil(verifier.max_top / verifier.max_concurrency)
    assert verifier.total_timeout_seconds >= rounds * verifier.per_candidate_timeout_seconds


def test_skeptic_never_exceeds_configured_concurrency():
    """In-flight verdict calls are capped, so the gateway is not queue-starved."""
    state = {"in_flight": 0, "peak": 0}

    class _SlowToolLLM:
        async def chat_with_tools(self, messages, **kwargs):
            state["in_flight"] += 1
            state["peak"] = max(state["peak"], state["in_flight"])
            await asyncio.sleep(0.02)
            state["in_flight"] -= 1

            class _Call:
                name = "submit_verdict"
                arguments = {
                    "verdict": "uncertain",
                    "reason": "not enough evidence",
                    "mechanism": "unknown",
                }

            class _Resp:
                tool_calls = (_Call(),)
                text = ""

            return _Resp()

    candidates = [_candidate(f"c{i}") for i in range(8)]
    review = asyncio.run(SkepticVerifier(
        llm=_SlowToolLLM(),
        browser=FakeBrowser({"src/routes/download.ts": SOURCE}),
    ).review(candidates))
    assert state["peak"] <= 3
    assert len(review.verdicts) == 5


def test_review_records_provider_usage_for_the_run_ledger():
    """Skeptic spend must reach the manifest, not vanish after the call."""

    from vulnagent.llm.base import LLMResponse, LLMUsage

    usage = LLMUsage(prompt_tokens=800, completion_tokens=120, total_tokens=920)

    class _MeteredLLM:
        async def generate_with_usage(self, prompt: str, **kwargs: object) -> LLMResponse:
            return LLMResponse(text=json_refute(), usage=usage)

    review = asyncio.run(SkepticVerifier(
        llm=_MeteredLLM(),
        browser=FakeBrowser({"src/routes/download.ts": SOURCE}),
    ).review([_candidate()]))
    assert review.usage_records == [usage]
    assert review.telemetry["usage_records"] == 1
    assert review.telemetry["metered_calls"] == 1


def test_unmetered_provider_is_reported_as_unmetered_not_zero():
    from vulnagent.llm.base import LLMResponse, LLMUsage

    class _UnmeteredLLM:
        async def generate_with_usage(self, prompt: str, **kwargs: object) -> LLMResponse:
            return LLMResponse(text=json_refute(), usage=LLMUsage())

    review = asyncio.run(SkepticVerifier(
        llm=_UnmeteredLLM(),
        browser=FakeBrowser({"src/routes/download.ts": SOURCE}),
    ).review([_candidate()]))
    assert len(review.usage_records) == 1
    assert review.telemetry["metered_calls"] == 0


def test_one_and_a_half_round_arbitration_repairs_a_bad_quote():
    """A failed deterministic quote may be repaired once, same mechanism only."""
    bad = ('{"verdict": "refuted", "refutation_kind": "auth_guard", '
           '"evidence_file": "src/routes/download.ts", "evidence_line": 900, '
           '"evidence_quote": "if (!isAdmin(req)) { return res.status(403).end(); }"}')
    llm = StubLLM([bad, json_refute()])
    review = asyncio.run(SkepticVerifier(
        llm=llm, browser=FakeBrowser({"src/routes/download.ts": SOURCE})
    ).review([_candidate()]))
    verdict = review.verdicts["c1"]
    assert verdict.verdict == "refuted"
    assert verdict.quote_verified is True
    assert review.arbitration_calls == 1
    assert review.arbitration_corrected == 1
    assert review.model_calls == 2
    assert review.tool_calls >= 1


def test_arbitration_cannot_introduce_a_new_mechanism():
    """A new refutation kind is rejected; the primary downgrade survives."""
    bad = ('{"verdict": "refuted", "refutation_kind": "auth_guard", '
           '"evidence_file": "src/routes/download.ts", "evidence_line": 900, '
           '"evidence_quote": "if (!isAdmin(req)) { return res.status(403).end(); }"}')
    changed = ('{"verdict": "refuted", "refutation_kind": "input_sanitizer", '
               '"evidence_file": "src/routes/download.ts", "evidence_line": 5, '
               '"evidence_quote": "if (!isAdmin(req)) { return res.status(403).end(); }"}')
    llm = StubLLM([bad, changed])
    review = asyncio.run(SkepticVerifier(
        llm=llm, browser=FakeBrowser({"src/routes/download.ts": SOURCE})
    ).review([_candidate()]))
    verdict = review.verdicts["c1"]
    assert verdict.verdict == "uncertain"
    assert verdict.downgraded is True
    assert verdict.reason.startswith("deterministic_check_failed")
    assert review.arbitration_calls == 1
    assert review.arbitration_corrected == 0
    assert review.model_calls == 2


def test_guard_probe_tool_names_match_openai_function_name_contract():
    import re

    from vulnagent.research.skeptic_verifier import _GUARD_PROBE_TOOLS

    names = [tool.name for tool in _GUARD_PROBE_TOOLS]
    assert names == ["code_read_lines", "code_read_symbol", "code_find_callers"]
    assert all(re.fullmatch(r"[a-zA-Z0-9_-]+", name) for name in names)
    prompt = build_skeptic_prompt(_candidate(), enable_guard_probes=True)
    assert "code_read_symbol" in prompt
    assert "code_read_lines" in prompt
    assert "middleware" in prompt.lower()
    assert "ownership" in prompt.lower()


def test_refusal_is_classified_as_budget_exhausted_not_uncertain():
    from vulnagent.llm.spend_ledger import SpendBlocked

    class _RefusingLLM:
        async def generate(self, prompt: str, **_: object) -> str:
            raise SpendBlocked("inflight_limit")

    review = asyncio.run(SkepticVerifier(
        llm=_RefusingLLM(), browser=FakeBrowser({"src/routes/download.ts": SOURCE}),
    ).review([_candidate("c-blocked")]))
    telemetry = review.telemetry
    assert telemetry["refused_calls"] == 1
    assert telemetry["budget_exhausted"] >= 1
    assert review.verdicts == {}
    assert review.errors and review.errors[0].startswith("spend_blocked:c-blocked:")
    assert len(review.refusals) == 1
    assert review.refusals[0]["candidate_id"] == "c-blocked"


def test_plain_transport_error_is_recorded_before_uncertain():
    class _BrokenLLM:
        async def generate(self, prompt: str, **_: object) -> str:
            raise ConnectionError("gateway unreachable")

    review = asyncio.run(SkepticVerifier(
        llm=_BrokenLLM(), browser=FakeBrowser({"src/routes/download.ts": SOURCE}),
    ).review([_candidate("c-broken")]))
    telemetry = review.telemetry
    assert telemetry["refused_calls"] == 0
    assert review.verdicts == {}
    assert any("ConnectionError" in item for item in review.errors)
    assert telemetry["model_calls"] == 1
    assert telemetry["reviewed"] == 0
