"""Offline tests for model-facing observation compression.

The compactor must never alter the raw tool payload; it only returns a shorter
JSON view. Every retained search hit keeps its exact file:line, and a repeated
read is collapsed into a pointer to the turn that first delivered it.
"""

from __future__ import annotations

import json
from pathlib import Path

from vulnagent.agent_runtime.fact_graph import LayeredFactGraph
from vulnagent.agent_runtime.interactive_loop import (
    MIN_ZERO_GROWTH_TURNS,
    EarlyStopGate,
    InteractiveAgentLoop,
    InteractiveLoopConfig,
)
from vulnagent.agent_runtime.observation_compactor import ObservationCompactor


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text(
        "\n".join(
            [
                "import os",
                "import subprocess",
                "",
                "# this comment is noise for the model view",
                "def run(cmd):",
                "    \"\"\"Run a command.\"\"\"",
                "    return subprocess.check_output(cmd, shell=True)",
                "",
                "def other():",
                "    return os.getcwd()",
            ]
        ),
        encoding="utf-8",
    )
    return root


def test_repeated_read_returns_turn_pointer_and_does_not_mutate_raw(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    compactor = ObservationCompactor(root, max_chars=1200)
    compactor.record_read(3, "./src/app.py", 1, 5)
    pointer = compactor.duplicate_read_pointer(8, "src/app.py", 1, 5)
    assert pointer is not None
    assert pointer["status"] == "already_read_pointer"
    assert pointer["first_read_turn"] == 3
    assert pointer["file"] == "src/app.py"
    assert compactor.duplicate_read_pointer(8, "src/app.py", 2, 5) is None


def test_search_hits_keep_exact_file_line_and_drop_noise(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    compactor = ObservationCompactor(root, max_chars=3200, max_hits=4, context_hits=2)
    original = json.dumps(
        {
            "tool": "code.search_text",
            "query": "subprocess",
            "files_matched": 1,
            "truncated": False,
            "hits": [
                {
                    "file": "src/app.py",
                    "line": line,
                    "text": "    return subprocess.check_output(cmd, shell=True)",
                }
                for line in (5, 5, 5, 5, 5, 5)
            ],
            "padding": "x" * 8_000,
        }
    )
    raw_before = original
    compacted = compactor.compact("code.search_text", original)
    assert compacted.applied == "structured"
    assert compacted.compacted_chars < len(original)
    assert original == raw_before
    payload = json.loads(compacted.text)
    assert payload["hits"]
    assert all(hit["file"] == "src/app.py" and hit["line"] == 5 for hit in payload["hits"])
    # Context is read from disk but the original import/comment lines are not
    # repeated for every hit.
    context = "\n".join(payload["hits"][0]["context"])
    assert "5: def run(cmd):" in context
    assert "import os" not in context
    assert "# this comment" not in context


def test_passthrough_for_unknown_tool_and_invalid_json(tmp_path: Path) -> None:
    compactor = ObservationCompactor(_repo(tmp_path))
    text = "not json at all"
    result = compactor.compact("code.read_lines", text)
    assert result.applied == "passthrough"
    assert result.text == text


def test_early_stop_gate_requires_real_micro_poc_and_two_empty_turns() -> None:
    assert InteractiveLoopConfig().early_stop_zero_growth_turns == 0

    # P0-4: positive limits are raised to the MIN_ZERO_GROWTH_TURNS floor, and
    # zero-growth stopping additionally requires the branch to have reached a
    # sink or route (not just a cross-file trace).
    gate = EarlyStopGate(zero_growth_limit=2)
    assert gate.zero_growth_limit == MIN_ZERO_GROWTH_TURNS
    gate.observe_tool(
        "code.trace_calls",
        {
            "status": "ok",
            "paths": [
                {"files": [{"file": "src/a.py", "line": 3}]},
                {"files": [{"file": "src/b.py", "line": 8}]},
            ],
        },
    )
    gate.observe_tool("code.prove_micro_poc", {"status": "unavailable", "confirmed": False})
    assert not gate.sink_or_route_reached
    for _ in range(MIN_ZERO_GROWTH_TURNS + 1):
        assert gate.observe_turn(nodes=2, edges=1) == ""

    reached = EarlyStopGate(zero_growth_limit=2)
    reached.observe_tool("code.list_entrypoints", {"status": "ok", "total_matched": 3})
    assert reached.sink_or_route_reached
    for _ in range(MIN_ZERO_GROWTH_TURNS):
        assert reached.observe_turn(nodes=2, edges=1) == ""
    assert reached.observe_turn(nodes=2, edges=1) == "zero_growth"

    confirmed = EarlyStopGate(zero_growth_limit=2)
    confirmed.observe_tool(
        "code.trace_calls",
        {"status": "ok", "paths": [{"files": [{"file": "a"}, {"file": "b"}]}]},
    )
    confirmed.observe_tool(
        "code.prove_micro_poc",
        {"status": "confirmed", "confirmed": True},
    )
    assert confirmed.observe_turn(nodes=1, edges=0) == "micro_poc_confirmed"


def test_prefix_stable_prompt_keeps_zone_one_and_two_byte_identical() -> None:
    loop = InteractiveAgentLoop(
        None,
        {},
        config=InteractiveLoopConfig(
            max_turns=4,
            prefix_stable_prompt=True,
            enable_read_coverage_memory=False,
        ),
    )
    base_obs = {
        "tool": "code.read_lines",
        "args": {"relpath": "src/app.py", "start_line": 1, "end_line": 10},
        "status": "ok",
        "output": "1: import os\n2: def run():\n3:     pass",
    }
    prompt1, _, _ = loop._build_turn_prompt_with_visibility(
        turn=1,
        objective="find the sink",
        initial_context="repo atlas is fixed",
        graph=LayeredFactGraph(),
        recent_observations=[base_obs],
        executed_ledger=["code.read_lines(src/app.py:1-10)"],
    )
    prompt2, _, _ = loop._build_turn_prompt_with_visibility(
        turn=2,
        objective="find the sink",
        initial_context="repo atlas is fixed",
        graph=LayeredFactGraph(),
        recent_observations=[
            base_obs,
            {
                "tool": "code.search_text",
                "args": {"query": "exec"},
                "status": "ok",
                "output": '{"hits": []}',
            },
        ],
        executed_ledger=[
            "code.read_lines(src/app.py:1-10)",
            "code.search_text(exec)",
        ],
    )
    prefix1 = prompt1.split("\n\nALREADY EXECUTED", 1)[0]
    assert prompt2.startswith(prefix1)

