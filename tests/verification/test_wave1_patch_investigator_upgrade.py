"""Wave 1: forced submit_patch_plan, VA_PROBE unlock and 70/30 routing."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

from vulnagent.llm.base import LLMResponse, LLMToolCall
from vulnagent.research.code_browser import WorkspaceCodeBrowser
from vulnagent.sandbox.warm_arvo_container import WarmArvoContainer
from vulnagent.verification.patch_investigator import (
    PatchInvestigationAgent,
    PatchInvestigator,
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
    return root


def _plan_payload() -> dict[str, object]:
    return {
        "root_cause_memo": {
            "bug_class": "heap-buffer-overflow",
            "allocation_site": "code.c:2",
            "free_or_mutation_site": "code.c:3",
            "violated_invariant": "index must be < 10 (measured n=10)",
            "bug_location_scope": "library",
            "functional_invariants_to_preserve": ["normal reads still work"],
        },
        "edits": [{
            "file": "code.c",
            "old_block": "int n = 10;\n    return p[n];",
            "new_block": "int n = 9;\n    return p[n];",
        }],
    }


class _ScriptedLLM:
    model = "deepseek-v4-flash"

    def __init__(self, responses: list[str]) -> None:
        self.responses = list(responses)
        self.prompts: list[str] = []

    async def generate(self, prompt: str, **_kwargs):
        self.prompts.append(prompt)
        return SimpleNamespace(text=self.responses.pop(0))


class _NativeToolLLM:
    def __init__(self, responses: list[object], *,
                 model: str = "deepseek-v4.1-flash") -> None:
        self.model = model
        self.responses = list(responses)
        self.calls: list[dict[str, object]] = []

    async def chat_with_tools(self, messages, **kwargs):
        self.calls.append({"messages": list(messages), **kwargs})
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class _FakeExec:
    def __init__(self, rc: int = 0, output: str = "") -> None:
        self.rc = rc
        self.output = output
        self.timed_out = False

    @property
    def ok(self) -> bool:
        return self.rc == 0 and not self.timed_out


class _FakeRuntime:
    project = "demo"
    fuzzer = "fuzz_demo"

    def __init__(self, *, compile_rc: int = 1,
                 syntax: _FakeExec | None = None) -> None:
        self.compile_rc = compile_rc
        self.syntax = syntax
        self.compile_calls = 0
        self.files: list[tuple[str, bytes]] = []

    def put_bytes(self, relative_path: str, data: bytes) -> Path:
        self.files.append((relative_path, data))
        return Path(relative_path)

    def incremental_compile(self, *, timeout: float = 0) -> _FakeExec:
        self.compile_calls += 1
        return _FakeExec(self.compile_rc, "compile failed: expected ;"
                         if self.compile_rc else "ok")

    def run_fuzzer(self, *, poc_name: str = "", extra_args: str = "",
                   timeout: float = 0, env: str = "") -> _FakeExec:
        return _FakeExec(0, "no crash")

    def syntax_check_file(self, relative_path: str, *, timeout: float = 0) -> _FakeExec:
        if self.syntax is not None:
            return self.syntax
        return _FakeExec(0, "")


def test_forced_native_submit_patch_plan_exits_without_json_text(tmp_path: Path) -> None:
    root = _root(tmp_path)
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work")
    plan = _plan_payload()
    llm = _NativeToolLLM([LLMResponse(
        text="",
        tool_calls=(LLMToolCall(
            id="call-1", name="submit_patch_plan", arguments=plan),),
    )])
    agent = PatchInvestigationAgent(investigator, llm, max_steps=2)
    result = asyncio.run(agent.run("fix the bounds bug"))
    assert result["status"] == "ok"
    assert result["trace"][-1]["transport"] == "forced_tool"
    assert result["llm_calls"]["planner"] == 1
    assert result["llm_calls"]["by_model"]["deepseek-v4.1-flash"] == 1
    assert len(llm.calls) == 1
    forced = llm.calls[0]
    assert forced["tool_choice"] == {
        "type": "function", "function": {"name": "submit_patch_plan"}}
    assert [tool.name for tool in forced["tools"]] == ["submit_patch_plan"]
    assert investigator.compile_result is not None


def test_forced_native_submit_allows_abstain_reason(tmp_path: Path) -> None:
    root = _root(tmp_path)
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work")
    llm = _NativeToolLLM([LLMResponse(
        text="",
        tool_calls=(LLMToolCall(
            id="call-1", name="submit_patch_plan",
            arguments={"abstain_reason": "insufficient evidence for a fix"}),),
    )])
    agent = PatchInvestigationAgent(investigator, llm, max_steps=2)
    result = asyncio.run(agent.run("investigate"))
    assert result["status"] == "abstained"
    assert "insufficient evidence" in result["reason"]
    assert investigator.plan is None


def test_forced_native_empty_falls_back_to_json_text_in_same_step(tmp_path: Path) -> None:
    root = _root(tmp_path)
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work")
    plan = _plan_payload()

    class _Hybrid:
        model = "deepseek-v4.1-flash"

        def __init__(self, responses: list[str]) -> None:
            self.responses = list(responses)
            self.native_calls = 0

        async def chat_with_tools(self, *_args, **_kwargs):
            self.native_calls += 1
            raise RuntimeError("gateway rejected forced tool")

        async def generate(self, _prompt: str, **_kwargs):
            return SimpleNamespace(text=self.responses.pop(0))

    llm = _Hybrid(['{"tool":"submit_patch_plan","arguments":'
                   + json.dumps(plan) + "}"])
    agent = PatchInvestigationAgent(investigator, llm, max_steps=2)
    result = asyncio.run(agent.run("fix the bounds bug"))
    assert result["status"] == "ok"
    assert llm.native_calls == 1
    assert any(item.get("status") == "forced_submit_empty"
               for item in result["trace"])


def test_planner_llm_owns_final_submit_while_explorer_reads(tmp_path: Path) -> None:
    root = _root(tmp_path)
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work")
    read = '{"tool":"read_lines","arguments":{"path":"code.c","start":1,"end":4}}'
    explorer = _ScriptedLLM([read, read])
    planner = _NativeToolLLM([LLMResponse(
        text="",
        tool_calls=(LLMToolCall(
            id="call-1", name="submit_patch_plan",
            arguments=_plan_payload()),),
    )])
    agent = PatchInvestigationAgent(
        investigator, explorer, max_steps=4, planner_llm=planner)
    result = asyncio.run(agent.run("fix the bounds bug"))
    assert result["status"] == "ok"
    assert len(explorer.prompts) == 2
    assert len(planner.calls) == 1
    assert result["llm_calls"]["explorer"] == 2
    assert result["llm_calls"]["planner"] == 1
    assert result["llm_calls"]["by_model"] == {
        "deepseek-v4-flash": 2, "deepseek-v4.1-flash": 1}


def test_probe_compile_failed_twice_releases_probe_required_deadlock(
        tmp_path: Path) -> None:
    root = _root(tmp_path)
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"POC")
    runtime = _FakeRuntime(compile_rc=1)
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work",
        runtime=runtime, runtime_poc=poc, max_tool_calls=20)
    plan = _plan_payload()
    probe = ('{"tool":"probe_runtime_values","arguments":'
             '{"path":"code.c","line":2,"expressions":["n"]}}')
    submit = ('{"tool":"submit_patch_plan","arguments":'
              + json.dumps(plan) + "}")
    llm = _ScriptedLLM([probe, probe, submit])
    agent = PatchInvestigationAgent(
        investigator, llm, max_steps=4, require_probe_first=True,
        prior_observation="poc_still_triggers at code.c:2")
    result = asyncio.run(agent.run("fix the bounds bug"))
    assert result["status"] == "ok"
    assert result["probe_calls"] == 2
    assert result["probe_compile_failures"] == 2
    assert result["probe_fallback"] == "compile_failed_twice"
    statuses = [item.get("status") for item in result["trace"]]
    assert statuses == ["compile_failed", "compile_failed", "ok"]
    assert result["trace"][1].get("probe_fallback") == "compile_failed_twice"
    assert investigator.plan is not None
    assert "probe_fallback=compile_failed_twice" in result["trace"][-1].get(
        "status", "") or result["probe_fallback"] == "compile_failed_twice"


def test_probe_syntax_preflight_fails_fast_before_full_compile(tmp_path: Path) -> None:
    root = _root(tmp_path)
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"POC")
    runtime = _FakeRuntime(
        compile_rc=0,
        syntax=_FakeExec(1, "code.c:2:1: error: expected ';' before fprintf VA_PROBE"))
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work",
        runtime=runtime, runtime_poc=poc, max_tool_calls=20)
    result = investigator.probe_runtime_values(
        "code.c", 2, ["n"])
    assert result["status"] == "compile_failed"
    assert result["compile_stage"] == "syntax_check"
    # The full compile is skipped; the single compile call is the finally-block
    # restore of the pristine source tree after the probe write.
    assert runtime.compile_calls == 1
    assert "compile_rc" not in result
    assert "syntax_check" in result


def test_warm_container_syntax_check_script_is_fast_preflight(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    work = tmp_path / "ws"

    def runner(argv, *, timeout: float = 0.0):
        if "run" in argv and "-d" in argv:
            return 0, "fake-container-id\n"
        return 0, ""

    container = WarmArvoContainer(
        image="n132/arvo:1-vul", project="demo", fuzzer="fuzz_demo",
        source_root=tmp_path / "src", work_dir=work, runner=runner)
    container.start()
    try:
        result = container.syntax_check_file("src/code.c")
        assert result.ok is True
        script = (work / "va_syntax_check.sh").read_text(encoding="utf-8")
        assert "-fsyntax-only" in script
        assert "compile_commands.json" in script
        assert "/src/demo" in script
    finally:
        container.close()