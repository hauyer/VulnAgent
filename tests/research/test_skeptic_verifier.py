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


def test_quote_on_disk_requires_the_window_and_exact_text():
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
    args = batch._build_parser().parse_args(
        ["--vendor", "vendor", "--out", "out"])
    assert args.enable_skeptic is False
    assert args.skeptic_top_k == 8
