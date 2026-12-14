"""Deterministic L3 orchestration: no model decides whether it runs.

The wave-L3 stage must enrich every top candidate even when the explorer never
calls ``code.trace_calls`` or ``code.prove_micro_poc`` itself, and the resulting
context must reach the Skeptic prompt as quoted on-disk evidence.
"""

from __future__ import annotations

import asyncio

from vulnagent.benchmark.vulngym.interactive_adapter import apply_deterministic_l3
from vulnagent.research.skeptic_verifier import (
    SkepticCandidate,
    SkepticVerifier,
    build_skeptic_prompt,
)

SOURCE = """function download(req, res) {
  const name = String(req.query.name || '');
  return writeFile('/srv/' + name);
}
"""


class TraceBrowser:
    def __init__(self) -> None:
        self.trace_calls_seen = 0
        self.runtime_probes = 0
        self.micro_poc_runtime = self._runtime

    def trace_calls(self, symbol: str, **_kwargs: object) -> dict:
        self.trace_calls_seen += 1
        return {
            "status": "ok",
            "edge_count": 1,
            "paths": [{
                "symbols": [symbol, "writeFile"],
                "files": [{"file": "src/app.js", "line": 3, "kind": "call"}],
            }],
        }

    def _runtime(self, _probe: object) -> dict:
        self.runtime_probes += 1
        return {"guard_blocked": False, "runtime": "test"}


def _record() -> dict:
    return {
        "key": ("src/app.js", 2, "src/app.js", 3),
        "note": "query name reaches writeFile",
        "score": 3.0,
        "sink_category": "path_traversal",
    }


def test_l3_runs_trace_and_real_sandbox_without_a_model(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.js").write_text(SOURCE, encoding="utf-8")
    browser = TraceBrowser()
    records = [_record()]

    stats = apply_deterministic_l3(
        records, browser, tmp_path,
        category_text="path traversal", max_trace=10, max_probe=5,
    )

    assert stats["trace_calls"] >= 1
    assert stats["middleware_calls"] == 1
    assert stats["micro_poc_runs"] == 1
    assert stats["micro_poc_control_accepted"] == 1
    assert stats["micro_poc_target_confirmed"] == 0
    assert stats["micro_poc_target_refuted"] == 0
    assert stats["score_changed"] == 0
    assert browser.trace_calls_seen >= 1 and browser.runtime_probes == 2
    assert records[0]["micro_poc_status"] == "control_accepted"
    assert records[0].get("skeptic_runtime_status") is None
    assert records[0]["score"] == 3.0
    assert records[0]["micro_poc_evidence"]["target_access"] is False
    assert records[0]["micro_poc_evidence"]["scope"] == (
        "generic_guard_control_not_target")
    assert "call_chain: download -> writeFile" in records[0]["l3_guard_context"]


def test_l3_keeps_middleware_candidate_contested(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.js").write_text(
        "router.get('/download', isAdmin, download)\n"
        "const name = String(req.query.name || '');\n"
        "return writeFile('/srv/' + name);\n",
        encoding="utf-8",
    )
    browser = TraceBrowser()
    records = [{
        "key": ("src/app.js", 1, "src/app.js", 3),
        "note": "route reaches writeFile",
        "score": 3.0,
        "sink_category": "path_traversal",
    }]

    apply_deterministic_l3(
        records, browser, tmp_path,
        category_text="path traversal", max_trace=10, max_probe=5,
    )

    assert records[0]["l3_effective_middleware"] == ["isAdmin"]
    assert records[0].get("skeptic_runtime_status") is None
    assert "route_middleware@1: isAdmin" in records[0]["l3_guard_context"]


def test_skeptic_prompt_carries_deterministic_guard_context():
    candidate = SkepticCandidate(
        candidate_id="c1",
        entry_file="src/app.js",
        entry_line=2,
        sink_file="src/app.js",
        sink_line=3,
        claim_brief="query name reaches writeFile",
        guard_context="call_chain: download -> writeFile | route_middleware@1: isAdmin",
        runtime_evidence={
            "status": "unavailable",
            "kind": "path_traversal",
            "scope": "generic_guard_control_not_target",
        },
    )
    prompt = build_skeptic_prompt(candidate, claimed="2: const name = ...")
    assert "Deterministic on-disk guard context" in prompt
    assert "call_chain: download -> writeFile" in prompt
    assert "Sandbox control: status=unavailable" in prompt
    assert "it never accesses the target" in prompt


def test_runtime_confirmed_candidate_skips_llm_and_is_supported():
    class NoCallLLM:
        def __init__(self) -> None:
            self.calls = 0

        async def generate(self, *_args: object, **_kwargs: object) -> str:
            self.calls += 1
            return "{}"

    llm = NoCallLLM()
    review = asyncio.run(SkepticVerifier(
        llm=llm, max_top=1, max_contested=1,
    ).review([SkepticCandidate(candidate_id="c1", runtime_status="confirmed")]))
    assert review.runtime_skipped == 1
    assert review.model_calls == 0
    assert review.verdicts["c1"].source == "micro_poc"
    assert llm.calls == 0
