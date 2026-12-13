"""Wave L1: structured Search-Replace compilation and read-only investigation."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

from vulnagent.llm.remote_policy import RemoteCallDenied
from vulnagent.research.code_browser import WorkspaceCodeBrowser
from vulnagent.verification.patch_investigator import (
    PatchEdit,
    PatchInvestigationAgent,
    PatchInvestigator,
    PatchPlan,
    InvestigatorPatchGenerator,
    RootCauseMemo,
    SearchReplaceCompiler,
    parse_asan_stacks,
)

ASAN = """\
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x01 at pc 0x02
READ of size 1 at 0x01 thread T0
    #0 0x02 in exif_get_sshort /src/libexif/exif-utils.c:92:10
    #1 0x03 in exif_mnote_data_apple_load /src/libexif/apple/exif-mnote-data-apple.c:115:7
    #2 0x04 in main /src/fuzzer.cc:20:3

freed by thread T0 here:
    #0 0x05 in free /build/asan.c:10
    #1 0x06 in release /src/code.c:40:2

previously allocated by thread T0 here:
    #0 0x07 in malloc /build/asan.c:20
    #1 0x08 in make /src/code.c:30:2
"""


def _memo() -> RootCauseMemo:
    return RootCauseMemo(
        bug_class="heap-buffer-overflow",
        allocation_site="src/code.c:30",
        free_or_mutation_site="src/code.c:40",
        violated_invariant="entry count must cover 12 bytes per entry",
        bug_location_scope="library",
        functional_invariants_to_preserve=("normal inputs still parse",),
    )


def _root(tmp_path: Path) -> Path:
    root = tmp_path / "src"
    root.mkdir()
    (root / "code.c").write_text(
        "int read_one(const char *p) {\n"
        "    int n = 10;\n"
        "    return p[n];\n"
        "}\n",
        encoding="utf-8",
    )
    (root / "other.c").write_text(
        "int add(int a, int b) {\n    return a + b;\n}\n",
        encoding="utf-8",
    )
    return root


def test_compiler_emits_multi_file_diff_without_malformed_hunks(tmp_path: Path) -> None:
    root = _root(tmp_path)
    plan = PatchPlan(
        root_cause_memo=_memo(),
        edits=(
            PatchEdit("code.c", "int n = 10;\n    return p[n];",
                      "int n = 9;\n    return p[n];"),
            PatchEdit("other.c", "return a + b;", "return a + b + 0;"),
        ),
    )
    result = SearchReplaceCompiler(root, tmp_path / "work").compile(plan)
    assert result.status == "ok"
    assert result.semantic_audit["passed"] is True
    assert "--- a/code.c" in result.patch_text
    assert "--- a/other.c" in result.patch_text
    assert Path(result.patch_path).is_file()


def test_non_unique_old_block_is_rejected_before_build(tmp_path: Path) -> None:
    root = tmp_path / "src"
    root.mkdir()
    (root / "dup.c").write_text("x();\nx();\n", encoding="utf-8")
    plan = PatchPlan(
        root_cause_memo=_memo(),
        edits=(PatchEdit("dup.c", "x();", "y();"),),
    )
    result = SearchReplaceCompiler(root, tmp_path / "work").compile(plan)
    assert result.status == "edit_block_not_unique"
    assert result.patch_path == ""


def test_path_escape_is_rejected(tmp_path: Path) -> None:
    root = _root(tmp_path)
    plan = PatchPlan(
        root_cause_memo=_memo(),
        edits=(PatchEdit("../outside.c", "x", "y"),),
    )
    result = SearchReplaceCompiler(root, tmp_path / "work").compile(plan)
    assert result.status == "edit_path_unsafe"


def test_semantic_audit_blocks_deleted_free(tmp_path: Path) -> None:
    root = tmp_path / "src"
    root.mkdir()
    (root / "free.c").write_text(
        "void f(char *p) {\n    if (p) {\n        free(p);\n    }\n}\n",
        encoding="utf-8",
    )
    plan = PatchPlan(
        root_cause_memo=_memo(),
        edits=(PatchEdit("free.c", "        free(p);\n", ""),),
    )
    result = SearchReplaceCompiler(root, tmp_path / "work").compile(plan)
    assert result.status == "semantic_rejected"
    assert any("semantic_audit:" in item for item in result.errors)


def test_asan_parser_keeps_crash_free_and_allocation_stacks() -> None:
    parsed = parse_asan_stacks(ASAN)
    assert parsed["error_kind"] == "heap-buffer-overflow"
    assert parsed["access"] == "READ of size 1"
    assert parsed["crash_frames"][0]["function"] == "exif_get_sshort"
    assert parsed["freed_by"][1]["function"] == "release"
    assert parsed["previously_allocated_by"][1]["function"] == "make"


def test_asan_parser_splits_region_allocation_from_crash_stack() -> None:
    log = """\
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x01
READ of size 4 at 0x01 thread T0
    #0 0x02 in LoadASCIIFromString /src/tiny_gltf.h:6149:10
    #1 0x03 in LLVMFuzzerTestOneInput /src/fuzz.cc:30:5

0x01 is located 0 bytes to the right of 24-byte region [0x10,0x28)
allocated by thread T0 here:
    #0 0x04 in operator new /c++/new:1:1
    #1 0x05 in allocate /c++/vector:2:2
"""
    parsed = parse_asan_stacks(log)
    assert [item["function"] for item in parsed["crash_frames"]] == [
        "LoadASCIIFromString", "LLVMFuzzerTestOneInput"]
    assert [item["function"] for item in parsed["previously_allocated_by"]] == [
        "operator new", "allocate"]


def test_investigator_tools_are_bounded_and_plan_compiles(tmp_path: Path) -> None:
    root = _root(tmp_path)
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work",
        crash_log=ASAN, max_tool_calls=5,
    )
    assert investigator.inspect_asan_stacks()["error_kind"] == "heap-buffer-overflow"
    assert investigator.read_lines("code.c")["content"]
    assert investigator.search_text("return p")["hits"]
    assert investigator.get_symbol_def("read_one")["definitions"]
    assert investigator.inspect_build_and_harness()["status"] == "not_configured"


def test_investigator_budget_stops_before_a_sixth_tool_call(tmp_path: Path) -> None:
    root = _root(tmp_path)
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work",
        max_tool_calls=2,
    )
    assert investigator.inspect_asan_stacks()
    assert investigator.read_lines("code.c")
    assert investigator.search_text("return")["status"] == "budget_exhausted"


def test_investigator_submits_plan_and_returns_semantic_result(tmp_path: Path) -> None:
    root = _root(tmp_path)
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work")
    payload = {
        "root_cause_memo": {
            "bug_class": "heap-buffer-overflow",
            "allocation_site": "src/code.c:2",
            "free_or_mutation_site": "src/code.c:3",
            "violated_invariant": "index must be inside the buffer",
            "bug_location_scope": "library",
            "functional_invariants_to_preserve": ["normal reads still work"],
        },
        "edits": [{
            "file": "code.c",
            "old_block": "int n = 10;\n    return p[n];",
            "new_block": "int n = 9;\n    return p[n];",
        }],
    }
    result = investigator.submit_patch_plan(payload)
    assert result["status"] == "ok"
    assert investigator.plan is not None
    assert investigator.compile_result is not None


class _ScriptedLLM:
    def __init__(self, responses: list[str]) -> None:
        self.responses = list(responses)
        self.prompts: list[str] = []

    async def generate(self, prompt: str, **_kwargs):
        self.prompts.append(prompt)
        return SimpleNamespace(text=self.responses.pop(0))


def test_read_lines_accepts_container_frame_paths(tmp_path: Path) -> None:
    """ASan frames carry /src/<project>/...; those must resolve, not error."""
    root = _root(tmp_path)
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work")
    result = investigator.read_lines("/src/demo/code.c", start=1, end=3)
    assert result["status"] == "ok"
    assert "return p" in result["content"]
    assert investigator.search_text("return", "/src/demo/*.c")["status"] == "ok"


def test_agent_reads_real_tool_output_then_compiles_plan(tmp_path: Path) -> None:
    root = _root(tmp_path)
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work")
    plan_payload = {
        "root_cause_memo": {
            "bug_class": "heap-buffer-overflow",
            "allocation_site": "code.c:2",
            "free_or_mutation_site": "code.c:3",
            "violated_invariant": "index must be < 10",
            "bug_location_scope": "library",
            "functional_invariants_to_preserve": ["normal reads still work"],
        },
        "edits": [{
            "file": "code.c",
            "old_block": "int n = 10;\n    return p[n];",
            "new_block": "int n = 9;\n    return p[n];",
        }],
    }
    llm = _ScriptedLLM([
        '{"tool":"read_lines","arguments":{"path":"code.c","start":1,"end":10}}',
        '{"tool":"submit_patch_plan","arguments":'
        + json.dumps(plan_payload) + "}",
    ])
    agent = PatchInvestigationAgent(investigator, llm, max_steps=4)
    result = asyncio.run(agent.run("fix the bounds bug"))
    assert result["status"] == "ok"
    assert result["steps"] == 2
    assert [item["tool"] for item in result["trace"]] == [
        "read_lines", "submit_patch_plan"]
    assert result["compile"]["semantic_audit"]["passed"] is True


def test_agent_reports_invalid_action_without_faking_a_plan(tmp_path: Path) -> None:
    root = _root(tmp_path)
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work")
    agent = PatchInvestigationAgent(
        investigator, _ScriptedLLM(["not json", "still not json"]), max_steps=2)
    result = asyncio.run(agent.run("investigate"))
    assert result["status"] == "budget_exhausted"
    assert result["compile"] is None
    assert investigator.plan is None


def test_last_steps_force_a_submit_instead_of_more_reads(tmp_path: Path) -> None:
    root = _root(tmp_path)
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work")
    read = '{"tool":"read_lines","arguments":{"path":"code.c","start":1,"end":3}}'
    agent = PatchInvestigationAgent(
        investigator, _ScriptedLLM([read, read, read]), max_steps=3)
    result = asyncio.run(agent.run("investigate"))
    assert result["status"] == "budget_exhausted"
    assert [item["status"] for item in result["trace"]] == [
        "ok", "submit_required", "submit_required"]


def test_failed_round_must_probe_before_submitting_again(tmp_path: Path) -> None:
    """A second plan is refused until a real runtime probe was taken."""
    root = _root(tmp_path)
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work")
    plan_payload = {
        "root_cause_memo": {
            "bug_class": "heap-buffer-overflow",
            "allocation_site": "code.c:2",
            "free_or_mutation_site": "code.c:3",
            "violated_invariant": "index must be < 10",
            "bug_location_scope": "library",
        },
        "edits": [{
            "file": "code.c",
            "old_block": "int n = 10;\n    return p[n];",
            "new_block": "int n = 9;\n    return p[n];",
        }],
    }
    submit = ('{"tool":"submit_patch_plan","arguments":'
              + json.dumps(plan_payload) + "}")
    llm = _ScriptedLLM([submit, submit])
    agent = PatchInvestigationAgent(
        investigator, llm, max_steps=2, require_probe_first=True,
        prior_observation="poc_still_triggers at code.c:5")
    result = asyncio.run(agent.run("fix the bounds bug"))
    assert result["status"] == "budget_exhausted"
    assert result["probe_calls"] == 0
    assert [item["status"] for item in result["trace"]] == [
        "probe_required", "probe_required"]
    # The tree was never rewritten: submit_patch_plan was not called.
    assert investigator.plan is None
    assert "LAST REAL FAILURE" in llm.prompts[0]
    assert "poc_still_triggers" in llm.prompts[0]


def test_empty_plan_is_rejected_and_the_loop_continues(tmp_path: Path) -> None:
    root = _root(tmp_path)
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work")
    memo = {
        "bug_class": "heap-buffer-overflow",
        "allocation_site": "code.c:2",
        "free_or_mutation_site": "code.c:3",
        "violated_invariant": "index must be < 10",
        "bug_location_scope": "library",
    }
    empty = ('{"tool":"submit_patch_plan","arguments":'
             + json.dumps({"root_cause_memo": memo, "edits": []}) + "}")
    valid = ('{"tool":"submit_patch_plan","arguments":' + json.dumps({
        "root_cause_memo": memo,
        "edits": [{
            "file": "code.c",
            "old_block": "int n = 10;\n    return p[n];",
            "new_block": "int n = 9;\n    return p[n];",
        }],
    }) + "}")
    agent = PatchInvestigationAgent(
        investigator, _ScriptedLLM([empty, valid]), max_steps=2)
    result = asyncio.run(agent.run("fix the bounds bug"))
    assert result["status"] == "ok"
    assert [item["status"] for item in result["trace"]] == [
        "plan_has_no_edits", "ok"]
    assert investigator.plan is not None


def test_unsafe_path_is_rejected_and_the_loop_continues(tmp_path: Path) -> None:
    root = _root(tmp_path)
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work")
    memo = {
        "bug_class": "heap-buffer-overflow",
        "allocation_site": "code.c:2",
        "free_or_mutation_site": "code.c:3",
        "violated_invariant": "index must be < 10",
        "bug_location_scope": "library",
    }
    unsafe = ('{"tool":"submit_patch_plan","arguments":' + json.dumps({
        "root_cause_memo": memo,
        "edits": [{"file": "../outside.c", "old_block": "x", "new_block": "y"}],
    }) + "}")
    valid = ('{"tool":"submit_patch_plan","arguments":' + json.dumps({
        "root_cause_memo": memo,
        "edits": [{
            "file": "code.c",
            "old_block": "int n = 10;\n    return p[n];",
            "new_block": "int n = 9;\n    return p[n];",
        }],
    }) + "}")
    agent = PatchInvestigationAgent(
        investigator, _ScriptedLLM([unsafe, valid]), max_steps=2)
    result = asyncio.run(agent.run("fix the bounds bug"))
    assert result["status"] == "ok"
    assert [item["status"] for item in result["trace"]] == [
        "edit_path_unsafe", "ok"]
    assert investigator.plan is not None


def test_generator_returns_only_a_compiled_suggestion(tmp_path: Path) -> None:
    root = _root(tmp_path)
    plan_payload = {
        "root_cause_memo": {
            "bug_class": "heap-buffer-overflow",
            "allocation_site": "code.c:2",
            "free_or_mutation_site": "code.c:3",
            "violated_invariant": "index must be < 10",
            "bug_location_scope": "library",
        },
        "edits": [{
            "file": "code.c",
            "old_block": "int n = 10;\n    return p[n];",
            "new_block": "int n = 9;\n    return p[n];",
        }],
    }
    llm = _ScriptedLLM([
        '{"tool":"read_lines","arguments":{"path":"code.c","start":1,"end":10}}',
        '{"tool":"submit_patch_plan","arguments":' + json.dumps(plan_payload) + "}",
    ])
    generator = InvestigatorPatchGenerator(root, tmp_path / "work")
    result = asyncio.run(generator.generate_llm_diff(
        llm=llm, project="demo", root_cause="bounds", crash_log="",
        source_context=""))
    assert "--- a/code.c" in result.diff_text
    assert result.verified is False
    assert result.applies_cleanly is False
    assert "INVESTIGATOR_ROUND=1" in result.note
    trace = json.loads((tmp_path / "work" / "round-1" / "investigation.json")
                       .read_text(encoding="utf-8"))
    assert trace["status"] == "ok"
    assert trace["trace"][0]["tool"] == "read_lines"


class _ReasoningLLM:
    """First turn spends its budget on reasoning; later turns must recover."""

    def __init__(self, responses: list[object]) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, object]] = []

    async def generate(self, prompt: str, **kwargs: object):
        self.calls.append(dict(kwargs))
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return SimpleNamespace(text=item)


def test_agent_does_not_retry_a_policy_refusal(tmp_path: Path) -> None:
    """A budget/authorization refusal is terminal and must stay visible."""
    root = _root(tmp_path)
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work")
    llm = _ReasoningLLM([RemoteCallDenied("model_calls_disabled", operation="chat")])
    agent = PatchInvestigationAgent(investigator, llm, max_steps=3)
    result = asyncio.run(agent.run("investigate"))
    assert result["status"] == "refused"
    assert result["refusal"]["code"] == "remote_denied"
    assert len(llm.calls) == 1


def test_agent_escalates_token_bound_instead_of_failing_on_empty_content(
    tmp_path: Path,
) -> None:
    root = _root(tmp_path)
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work")
    llm = _ReasoningLLM([
        "",
        RuntimeError("provider closed the stream"),
        '{"tool":"read_lines","arguments":{"path":"code.c","start":1,"end":10}}',
        "not json",
    ])
    agent = PatchInvestigationAgent(investigator, llm, max_steps=2)
    result = asyncio.run(agent.run("investigate"))
    assert result["trace"][0] == {
        "step": 1, "status": "empty_content", "attempt": 0}
    assert [call.get("max_tokens") for call in llm.calls[:3]] == [4096, 4096, 8192]
    assert llm.calls[0]["extra_body"] == {"enable_thinking": False}
    assert "read_lines" in [item.get("tool") for item in result["trace"]]
