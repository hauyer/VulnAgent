"""Unit tests for Wave V4 mechanisms: Listwise Adjudicator, bidirectional callgraph
completion, Sanitizer-Causal Patch Investigator, and --overlay-build plumbing."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from vulnagent.benchmark.vulngym.interactive_adapter import (
    _extract_delegated_callee_symbol,
    _rank_interactive_findings_for_top_k,
)
from vulnagent.llm.base import LLMResponse, LLMUsage
from vulnagent.llm.remote_policy import RemoteCallDenied
from vulnagent.research.code_browser import WorkspaceCodeBrowser
from vulnagent.research.listwise_adjudicator import (
    LISTWISE_ADJUDICATOR_SCHEMA,
    ListwiseEvidenceAdjudicator,
)
from vulnagent.verification.patch_investigator import (
    PatchInvestigationAgent,
    PatchInvestigator,
    parse_asan_stacks,
)


class _ScriptedAdjudicatorLLM:
    model = "deepseek-v4-flash"

    def __init__(self, reply: str | Exception) -> None:
        self.reply = reply
        self.prompts: list[str] = []

    async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
        self.prompts.append(prompt)
        if isinstance(self.reply, Exception):
            raise self.reply
        return LLMResponse(
            text=self.reply,
            usage=LLMUsage(
                prompt_tokens=420,
                completion_tokens=85,
                total_tokens=505,
            ),
            provider_attempts=({"status": "ok", "http_status": 200},),
        )


def _sample_finding(
    ep_file: str,
    ep_line: int,
    co_file: str,
    co_line: int,
    *,
    origin: str = "interactive_code_browser:bottom_up_sink",
    skeptic_verdict: str = "",
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "repo_url": "https://github.com/example/app",
        "commit": "abcdef123456",
        "origin": origin,
        "note": f"{ep_file}:{ep_line} -> {co_file}:{co_line}",
        "entry_point": {"file": ep_file, "line": ep_line},
        "critical_operation": {"file": co_file, "line": co_line},
    }
    if skeptic_verdict:
        item["skeptic_verdict"] = skeptic_verdict
    return item


def test_listwise_adjudicator_lossless_reorder_and_snippets(tmp_path: Path) -> None:
    (tmp_path / "routes.ts").write_text(
        "\n".join([
            "import { runTask } from './svc';",
            "app.post('/admin/exec', async (req, res) => {",
            "  const out = await runTask(req.body.cmd);",
            "  res.json({ out });",
            "});",
            "app.get('/health', (req, res) => res.send('ok'));",
        ]) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "svc.ts").write_text(
        "\n".join([
            "import { exec } from 'child_process';",
            "export function runTask(cmd: string) {",
            "  return exec(cmd);",
            "}",
        ]) + "\n",
        encoding="utf-8",
    )
    browser = WorkspaceCodeBrowser(tmp_path)
    findings = [
        _sample_finding("routes.ts", 6, "routes.ts", 6, skeptic_verdict="refuted"),
        _sample_finding("routes.ts", 3, "routes.ts", 3),
        _sample_finding("routes.ts", 2, "svc.ts", 3, origin="interactive_code_browser:callee_forward_hop1"),
    ]
    llm = _ScriptedAdjudicatorLLM(
        '{"ranked_ids": ["C3", "C2"], "reasons": {"C3": "exact admin route to exec sink"}}'
    )
    adj = ListwiseEvidenceAdjudicator(llm, browser, max_candidates=10, top_k=5)
    res = asyncio.run(
        adj.adjudicate(findings, title="Unauthenticated command execution on /admin/exec", category="RCE")
    )

    assert res.telemetry["schema"] == LISTWISE_ADJUDICATOR_SCHEMA
    assert res.telemetry["status"] == "ok"
    assert res.telemetry["changed_top5"] is True
    assert len(res.findings) == 3  # strictly lossless
    assert res.findings[0]["entry_point"] == {"file": "routes.ts", "line": 2}
    assert res.findings[0]["critical_operation"] == {"file": "svc.ts", "line": 3}
    assert res.findings[0]["adjudicator_rank"] == 1
    assert len(res.usage_records) == 1
    assert len(res.provider_attempt_records) == 1
    assert res.usage_records[0].total_tokens == 505
    assert "skeptic=refuted" in llm.prompts[0]
    assert "return exec(cmd);" in llm.prompts[0]


def test_listwise_adjudicator_propagates_refusal_never_swallows(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    browser = WorkspaceCodeBrowser(tmp_path)
    findings = [
        _sample_finding("a.py", 1, "a.py", 2),
        _sample_finding("a.py", 2, "a.py", 2),
    ]
    llm = _ScriptedAdjudicatorLLM(
        RemoteCallDenied("remote chat disabled", operation="chat")
    )
    adj = ListwiseEvidenceAdjudicator(llm, browser)
    with pytest.raises(RemoteCallDenied):
        asyncio.run(adj.adjudicate(findings, title="Test advisory"))


def test_listwise_adjudicator_fail_closed_on_bad_json(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    browser = WorkspaceCodeBrowser(tmp_path)
    findings = [
        _sample_finding("a.py", 1, "a.py", 2),
        _sample_finding("a.py", 2, "a.py", 2),
    ]
    llm = _ScriptedAdjudicatorLLM("not valid json at all")
    adj = ListwiseEvidenceAdjudicator(llm, browser)
    res = asyncio.run(adj.adjudicate(findings, title="Test advisory"))
    assert res.telemetry["status"] == "parse_failed"
    assert res.findings == findings
    assert len(res.usage_records) == 1
    assert len(res.provider_attempt_records) == 1


def test_extract_delegated_callee_symbol_and_backtrack_ranking() -> None:
    assert _extract_delegated_callee_symbol("  const r = await runtime.startWorkspace(opts);") == "runtime.startWorkspace"
    assert _extract_delegated_callee_symbol("  return execFile(bin, args);") == ""
    assert _extract_delegated_callee_symbol("  logger.info('starting');") == ""
    assert _extract_delegated_callee_symbol("  // helperCall(x)") == ""

    items = [
        _sample_finding("a.ts", 1, "a.ts", 10, origin="interactive_code_browser:dual_consensus"),
        _sample_finding("b.ts", 1, "b.ts", 20, origin="interactive_code_browser:caller_backtrack_hop1"),
        _sample_finding("c.ts", 1, "d.ts", 30, origin="interactive_code_browser:callee_forward_hop1"),
        _sample_finding("e.ts", 1, "e.ts", 40, origin="interactive_code_browser:enclosing_entry_anchor"),
        _sample_finding("f.ts", 1, "f.ts", 50, origin="interactive_code_browser:enclosing_sink_anchor"),
        _sample_finding("g.ts", 1, "g.ts", 60, origin="interactive_code_browser:enclosing_both_anchor"),
    ]
    ranked = _rank_interactive_findings_for_top_k(items)
    assert len(ranked) == len(items)
    origins = [it["origin"] for it in ranked]
    assert origins.index("interactive_code_browser:callee_forward_hop1") < origins.index(
        "interactive_code_browser:caller_backtrack_hop1"
    )


def test_parse_asan_stacks_extracts_cross_thread_and_same_thread_uaf(tmp_path: Path) -> None:
    cross_log = """
==12==ERROR: AddressSanitizer: heap-use-after-free on address 0x60600001
READ of size 4 at 0x60600001 thread T3
    #0 0x401000 in get_words_lossless /src/wavpack/src/read_words.c:416:9
freed by thread T2 here:
    #0 0x402000 in free /src/llvm/asan.cpp:52:3
    #1 0x403000 in free_single_stream /src/wavpack/src/common_utils.c:577:5
previously allocated by thread T0 here:
    #0 0x404000 in malloc /src/llvm/asan.cpp:60:3
    #1 0x405000 in unpack_init /src/wavpack/src/unpack_utils.c:154:12
"""
    parsed = parse_asan_stacks(cross_log)
    assert parsed["schema"] == "asan-stack-summary/2"
    assert parsed["crash_thread"] == "T3"
    assert parsed["freed_thread"] == "T2"
    assert parsed["allocated_thread"] == "T0"
    assert parsed["cross_thread_uaf"] is True
    assert parsed["causal_class"] == "cross_thread_uaf"

    (tmp_path / "a.c").write_text("int f(void){return 0;}\n", encoding="utf-8")
    inv = PatchInvestigator(
        tmp_path,
        WorkspaceCodeBrowser(tmp_path),
        work_dir=tmp_path / "work",
        crash_log=cross_log,
    )
    agent = PatchInvestigationAgent(inv, llm=object(), max_steps=6)
    prompt = agent._prompt("fix wavpack", [], 1)
    assert "cross-thread UAF: use in T3, freed in T2, allocated in T0" in prompt

    same_log = """
==7==ERROR: AddressSanitizer: heap-use-after-free on address 0x60f000c04e50
WRITE of size 8 at 0x60f000c04e50 thread T0
    #0 0x58fd8d in __list_add /src/quickjs/./list.h:51:16
freed by thread T0 here:
    #0 0x530022 in free /src/llvm/asan.cpp:52:3
    #1 0x682ab7 in async_func_init /src/quickjs/quickjs.c:18648:9
"""
    same_parsed = parse_asan_stacks(same_log)
    assert same_parsed["cross_thread_uaf"] is False
    assert same_parsed["causal_class"] == "same_thread_uaf"


def test_run_patch_loop_parser_supports_overlay_build() -> None:
    from experiments.run_patch_loop import build_parser, safe_receipt_candidate_id

    assert safe_receipt_candidate_id("arvo:1972") == "arvo-1972"
    assert safe_receipt_candidate_id("arvo-40617") == "arvo-40617"
    parser = build_parser()
    args = parser.parse_args([
        "--task", "arvo:22244",
        "--project", "ndpi",
        "--image", "n132/arvo:22244-vul",
        "--fuzzer", "fuzz_ndpi_reader",
        "--poc", "poc.pcap",
        "--corpus", "corpus",
        "--crash-log", "crash.log",
        "--crash-frame", "/src/ndpi/example/reader_util.c:1467",
        "--root-cause", "ndpi::heap-buffer-overflow::reader_util",
        "--out-dir", "out",
        "--overlay-build",
    ])
    assert args.overlay_build is True


def test_crash_excerpt_preserves_uaf_freed_and_allocated_on_deep_stacks(tmp_path: Path) -> None:
    from experiments.run_patch_loop import crash_excerpt

    deep_frames = "\n".join(
        f"    #{i} 0x761608 in js_parse_expr_binary /src/quickjs/quickjs.c:{24950 + i}:9"
        for i in range(60)
    )
    log_text = (
        "==7==ERROR: AddressSanitizer: heap-use-after-free on address 0x60f0001\n"
        "WRITE of size 8 at 0x60f0001 thread T0\n"
        + deep_frames
        + "\nfreed by thread T0 here:\n"
        "    #0 0x530022 in free /src/llvm-project/asan.cpp:52:3\n"
        "    #1 0x682ab7 in async_func_init /src/quickjs/quickjs.c:18648:9\n"
        "previously allocated by thread T0 here:\n"
        "    #0 0x5302c6 in malloc /src/llvm-project/asan.cpp:69:3\n"
        "    #1 0x681e94 in async_func_init /src/quickjs/quickjs.c:18632:9\n"
        "SUMMARY: AddressSanitizer: heap-use-after-free\n"
    )
    log_path = tmp_path / "deep.log"
    log_path.write_text(log_text, encoding="utf-8")
    excerpt = crash_excerpt(log_path, limit=2500)
    assert "async_func_init /src/quickjs/quickjs.c:18648:9" in excerpt
    assert "async_func_init /src/quickjs/quickjs.c:18632:9" in excerpt
    assert "SUMMARY: AddressSanitizer: heap-use-after-free" in excerpt


def test_crash_signature_progression_detects_distinct_downstream_bug_and_rejects_cycles() -> None:
    from experiments.run_patch_loop import (
        extract_crash_signature,
        is_distinct_crash_progression,
    )

    uaf_log = """
==7==ERROR: AddressSanitizer: heap-use-after-free on address 0x60f000c04e50
WRITE of size 8 at 0x60f000c04e50 thread T0
    #0 0x58fd8d in __list_add /src/quickjs/./list.h:51:16
    #1 0x58fd8d in list_add_tail /src/quickjs/./list.h:66:5
    #2 0x58fd8d in add_gc_object /src/quickjs/quickjs.c:5576:5
DEDUP_TOKEN: __list_add--list_add_tail--add_gc_object
"""
    bof_log = """
==44==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6150000016e8
READ of size 4 at 0x6150000016e8 thread T0
    #0 0x737d63 in emit_goto /src/quickjs/quickjs.c:21399:50
    #1 0x767200 in js_parse_for_in_of /src/quickjs/quickjs.c:25860:18
DEDUP_TOKEN: emit_goto--js_parse_for_in_of--js_parse_statement_or_decl
"""
    same_func_shifted_log = """
==45==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000
    #0 0x58fd99 in __list_add /src/quickjs/./list.h:55:9
DEDUP_TOKEN: __list_add--other_caller
"""
    sig_uaf = extract_crash_signature(uaf_log)
    sig_bof = extract_crash_signature(bof_log)
    sig_same_func = extract_crash_signature(same_func_shifted_log)

    assert sig_uaf["error_kind"] == "heap-use-after-free"
    assert sig_uaf["top_func"] == "__list_add"
    assert sig_bof["error_kind"] == "heap-buffer-overflow"
    assert sig_bof["top_func"] == "emit_goto"

    # Distinct downstream bug is promoted.
    assert is_distinct_crash_progression(sig_bof, [sig_uaf]) is True
    # Same function (even with different error kind) is rejected as local breakage.
    assert is_distinct_crash_progression(sig_same_func, [sig_uaf]) is False
    # Cycling back to an already-eliminated bug is rejected.
    assert is_distinct_crash_progression(sig_uaf, [sig_uaf, sig_bof]) is False
    # Empty signature or empty history is rejected.
    assert is_distinct_crash_progression({}, [sig_uaf]) is False
    assert is_distinct_crash_progression(sig_bof, []) is False

