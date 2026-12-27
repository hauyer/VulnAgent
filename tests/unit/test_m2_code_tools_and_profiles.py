"""Milestone M2 unit tests: list_entrypoints, resolve_callee, inspect_function_ops, profiles."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from vulnagent.agent_runtime.interactive_loop import (
    InteractiveAgentLoop,
    InteractiveLoopConfig,
)
from vulnagent.agent_runtime.research_tools import register_research_tools
from vulnagent.agent_runtime.tool_registry import ToolRegistry
from vulnagent.research.code_browser import WorkspaceCodeBrowser


def _build_polyglot_workspace(root: Path) -> None:
    (root / "pkg" / "routes").mkdir(parents=True)
    (root / "pkg" / "services").mkdir(parents=True)
    (root / "web" / "routes").mkdir(parents=True)
    (root / "web" / "services").mkdir(parents=True)
    (root / "native").mkdir(parents=True)
    (root / "cmd").mkdir(parents=True)
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / "tests").mkdir(parents=True)
    (root / "examples").mkdir(parents=True)

    (root / "pkg" / "__init__.py").write_text(
        "def public_entry(data):\n    return data\n\n"
        "def _private_helper():\n    return None\n",
        encoding="utf-8",
    )
    (root / "pkg" / "routes" / "files.py").write_text(
        "from pkg.services.store import save_blob\n\n"
        "@router.post('/api/files/upload')\n"
        "def upload_file(req, session):\n"
        "    return save_blob(req.path, req.body, session)\n",
        encoding="utf-8",
    )
    (root / "pkg" / "services" / "store.py").write_text(
        "import os\n"
        "import subprocess\n\n"
        "def save_blob(rel_path, payload, session):\n"
        '    """Persist uploaded blob to disk and DB.\n'
        "    open(fake_doc_call) must be ignored.\n"
        '    """\n'
        "    logger.info('saving %s', rel_path)\n"
        "    require_admin(session)\n"
        "    target = os.path.join('/srv/data', rel_path)\n"
        "    with open(target, 'r+b') as fh:\n"
        "        fh.write(payload)\n"
        "    session.add(target)\n"
        "    subprocess.run(['sync'], check=False)\n"
        "    return target\n",
        encoding="utf-8",
    )
    (root / "web" / "services" / "runner.ts").write_text(
        "export function execJob(cmd: string) {\n"
        "  return cmd;\n"
        "}\n",
        encoding="utf-8",
    )
    (root / "web" / "routes" / "jobs.ts").write_text(
        "import { execJob } from '../services/runner';\n"
        "router.post('/jobs/run', (req, res) => {\n"
        "  return execJob(req.body.cmd);\n"
        "});\n",
        encoding="utf-8",
    )
    (root / "native" / "parser.h").write_text(
        "int parse_packet(const char *buf, int len) {\n"
        "    return len;\n"
        "}\n",
        encoding="utf-8",
    )
    (root / "native" / "main.c").write_text(
        '#include "parser.h"\n'
        "int handle_frame(const char *p, int n) {\n"
        "    return parse_packet(p, n);\n"
        "}\n",
        encoding="utf-8",
    )
    (root / "cmd" / "cli.go").write_text(
        'package main\n'
        'var rootCmd = &cobra.Command{Use: "scan-target"}\n',
        encoding="utf-8",
    )
    (root / ".github" / "workflows" / "release.yaml").write_text(
        "name: Release\n"
        "on:\n"
        "  workflow_dispatch:\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n",
        encoding="utf-8",
    )
    # Noise files that MUST be excluded from entrypoints.
    (root / "tests" / "routes_test.py").write_text(
        "@router.post('/test-only')\ndef test_ep():\n    pass\n", encoding="utf-8",
    )
    (root / "examples" / "demo_server.py").write_text(
        "@router.post('/example-only')\ndef demo_ep():\n    pass\n", encoding="utf-8",
    )


def test_list_entrypoints_polyglot_filters_and_hygiene(tmp_path: Path) -> None:
    _build_polyglot_workspace(tmp_path)
    browser = WorkspaceCodeBrowser(tmp_path)

    all_res = browser.list_entrypoints()
    entries = all_res["entries"]
    files = {e["file"] for e in entries}
    kinds = {e["kind"] for e in entries}

    assert {"route", "cli", "export", "workflow"}.issubset(kinds)
    assert "pkg/routes/files.py" in files
    assert "web/routes/jobs.ts" in files
    assert "cmd/cli.go" in files
    assert "pkg/__init__.py" in files
    assert ".github/workflows/release.yaml" in files
    # Test and example trees strictly excluded!
    assert "tests/routes_test.py" not in files
    assert "examples/demo_server.py" not in files
    # Private _private_helper excluded from exports.
    assert not any(e["name"] == "_private_helper" for e in entries)

    # Query + kind filtering
    q_res = browser.list_entrypoints(kind="route", query="upload")
    assert len(q_res["entries"]) == 1
    assert q_res["entries"][0]["file"] == "pkg/routes/files.py"

    # Async wrapper omits verbose entries list and delivers compact entries_text.
    async_tools = browser.as_async_tools()
    async_res = asyncio.run(async_tools["code.list_entrypoints"](kind="route"))
    assert "entries" not in async_res
    assert "pkg/routes/files.py" in async_res["entries_text"]


def test_resolve_callee_import_aware_across_python_ts_and_c(tmp_path: Path) -> None:
    _build_polyglot_workspace(tmp_path)
    browser = WorkspaceCodeBrowser(tmp_path)

    py_res = browser.resolve_callee("pkg/routes/files.py", "save_blob")
    assert py_res["resolution_source"] == "import"
    assert py_res["definitions"][0]["file"] == "pkg/services/store.py"
    assert py_res["definitions"][0]["start_line"] == 4

    ts_res = browser.resolve_callee("web/routes/jobs.ts", "execJob")
    assert ts_res["resolution_source"] == "import"
    assert ts_res["definitions"][0]["file"] == "web/services/runner.ts"
    assert ts_res["definitions"][0]["start_line"] == 1

    c_res = browser.resolve_callee("native/main.c", "parse_packet")
    assert c_res["resolution_source"] == "import"
    assert c_res["definitions"][0]["file"] == "native/parser.h"
    assert c_res["definitions"][0]["start_line"] == 1

    # Path traversal fails closed.
    bad = browser.resolve_callee("../outside.py", "save_blob")
    assert bad.get("error")
    assert bad["definitions"] == []


def test_inspect_function_ops_classifies_sinks_and_guards_skipping_docs_and_logs(
    tmp_path: Path,
) -> None:
    _build_polyglot_workspace(tmp_path)
    browser = WorkspaceCodeBrowser(tmp_path)

    res = browser.inspect_function_ops("pkg/services/store.py", "save_blob")
    assert not res.get("error")
    by_line = {op["line"]: op["op_kind"] for op in res["ops"]}
    # Docstring line 6 (`open(fake_doc_call)`) and logger line 8 MUST be skipped.
    assert 6 not in by_line
    assert 8 not in by_line
    # Guard, filesystem, DB, and command exec operations accurately classified!
    assert by_line[9] == "auth_guard"
    assert by_line[10] == "io_fs"
    assert by_line[11] == "io_fs"
    assert by_line[13] == "db_store"
    assert by_line[14] == "exec_cmd"
    assert "L11 [io_fs]" in res["ops_text"]


def test_directional_tool_profiles_and_json_safe_truncation(tmp_path: Path) -> None:
    _build_polyglot_workspace(tmp_path)
    browser = WorkspaceCodeBrowser(tmp_path)

    for profile in ("all", "bottom_up", "top_down"):
        tools = browser.as_async_tools(profile=profile)
        descs = browser.tool_descriptions(profile=profile)
        assert set(tools.keys()) == set(descs.keys())

    bu = set(browser.as_async_tools(profile="bottom_up").keys())
    td = set(browser.as_async_tools(profile="top_down").keys())
    assert {"code.find_callers", "code.inspect_function_ops"}.issubset(bu)
    assert {"code.list_entrypoints", "code.diff_sibling_routes", "code.resolve_callee"}.isdisjoint(bu)
    assert {"code.list_entrypoints", "code.diff_sibling_routes", "code.resolve_callee"}.issubset(td)
    assert {"code.find_callers", "code.inspect_function_ops"}.isdisjoint(td)

    # JSON-safe truncation in InteractiveAgentLoop._invoke_tool under tight char limit.
    loop = InteractiveAgentLoop(
        None,
        browser.as_async_tools(),
        config=InteractiveLoopConfig(max_tool_output_chars=300),
    )
    status, payload = asyncio.run(loop._invoke_tool("code.list_entrypoints", {}))
    assert status == "ok"
    parsed = json.loads(payload)
    assert parsed["tool"] == "code.list_entrypoints"


def test_repo_map_and_call_trace_are_mounted_browser_tools(tmp_path: Path) -> None:
    _build_polyglot_workspace(tmp_path)
    browser = WorkspaceCodeBrowser(tmp_path)

    atlas = browser.repo_map()
    assert atlas["status"] == "ok"
    assert atlas["total_files"] > 0
    assert atlas["packages"]

    traced = browser.trace_calls("upload_file", direction="down", max_hops=2)
    assert traced["status"] == "ok"
    symbols = [path["symbols"] for path in traced["paths"]]
    assert ["upload_file", "save_blob"] in symbols

    tools = browser.as_async_tools()
    assert "code.repo_map" in tools
    assert "code.trace_calls" in tools
    assert "code.prove_micro_poc" in tools
    unavailable = asyncio.run(tools["code.prove_micro_poc"](
        kind="path_traversal", payload="../x", expectation="blocked"))
    assert unavailable["status"] == "unavailable"


def test_micro_poc_tool_is_mounted_only_with_a_sandbox_runtime(tmp_path: Path) -> None:
    _build_polyglot_workspace(tmp_path)
    browser = WorkspaceCodeBrowser(tmp_path)
    browser.micro_poc_runtime = lambda probe: {
        "guard_blocked": False, "probe": probe.kind,
    }

    tools = browser.as_async_tools()
    assert "code.prove_micro_poc" in tools
    result = asyncio.run(tools["code.prove_micro_poc"](
        kind="path_traversal", payload="../../etc/passwd", expectation="allowed",
    ))
    assert result["status"] == "confirmed"
    assert result["confirmed"] is True



def test_research_tools_registry_registers_and_invokes_m2_tools(tmp_path: Path) -> None:
    _build_polyglot_workspace(tmp_path)
    reg = ToolRegistry()
    names = register_research_tools(reg)
    assert len(names) == 27
    for expected in (
        "research.code_list_entrypoints",
        "research.code_resolve_callee",
        "research.code_inspect_function_ops",
    ):
        assert expected in names

    ep_out = asyncio.run(reg.invoke("research.code_list_entrypoints", source_root=str(tmp_path)))
    assert "pkg/routes/files.py" in ep_out.text
    cal_out = asyncio.run(
        reg.invoke(
            "research.code_resolve_callee",
            source_root=str(tmp_path),
            relpath="pkg/routes/files.py",
            symbol="save_blob",
        )
    )
    assert "pkg/services/store.py" in cal_out.text
    ops_out = asyncio.run(
        reg.invoke(
            "research.code_inspect_function_ops",
            source_root=str(tmp_path),
            relpath="pkg/services/store.py",
            symbol="save_blob",
        )
    )
    assert "io_fs" in ops_out.text and "exec_cmd" in ops_out.text
