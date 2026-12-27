from __future__ import annotations

import asyncio
import inspect
import json
from pathlib import Path
from typing import Any

from vulnagent.llm.base import LLMResponse, LLMUsage
from vulnagent.research.code_browser import WorkspaceCodeBrowser
from vulnagent.research.listwise_adjudicator import (
    ListwiseEvidenceAdjudicator,
    prune_adjudicated_findings,
)
from vulnagent.research.multi_perspective_explorer import (
    ExplorationRequest,
    _build_branch_brief,
)
from vulnagent.research.program_graph import MultiLangProgramGraph
from vulnagent.research.subsystem_router import MonorepoSubsystemRouter


class _ReplyLLM:
    model = "offline-test-double"

    def __init__(self, payload: dict[str, Any]) -> None:
        self.payload = payload
        self.prompts: list[str] = []

    async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
        self.prompts.append(prompt)
        return LLMResponse(
            text=json.dumps(self.payload),
            usage=LLMUsage(prompt_tokens=1, completion_tokens=1, total_tokens=2),
        )


def _finding(
    index: int,
    *,
    origin: str = "interactive_code_browser:bottom_up_sink",
    tier: str = "",
    quote_valid: bool | None = None,
    rank: int | None = None,
    primary: bool = True,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "repo_url": "https://github.com/example/app",
        "commit": "abc123",
        "origin": origin,
        "is_primary": primary,
        "entry_point": {"file": f"pkg/f{index}.py", "line": 10 + index * 30},
        "critical_operation": {"file": f"pkg/f{index}.py", "line": 20 + index * 30},
    }
    if tier:
        item["adjudicator_tier"] = tier
    if quote_valid is not None:
        item["adjudicator_quote_valid"] = quote_valid
        item["adjudicator_quoted_symbol"] = "verified_symbol"
    if rank is not None:
        item["adjudicator_rank"] = rank
    return item


def test_adjudicator_36_window_preserves_deep_structural_candidates(tmp_path: Path) -> None:
    source = tmp_path / "a.py"
    source.write_text("\n".join(f"value_{i} = dangerous_sink({i})" for i in range(1, 130)), encoding="utf-8")
    findings = [_finding(i) for i in range(38)]
    for item in findings:
        item["entry_point"] = {"file": "a.py", "line": 1}
        item["critical_operation"] = {"file": "a.py", "line": 2}
    findings.append({
        **_finding(38, origin="interactive_code_browser:cross_wave_bridge"),
        "entry_point": {"file": "a.py", "line": 3},
        "critical_operation": {"file": "a.py", "line": 4},
    })
    findings.append({
        **_finding(39, origin="interactive_code_browser:callee_forward_hop1"),
        "entry_point": {"file": "a.py", "line": 5},
        "critical_operation": {"file": "a.py", "line": 6},
    })
    llm = _ReplyLLM({"ranked_ids": ["C35", "C36"], "reasons": {"C35": "deep bridge"}})
    result = asyncio.run(ListwiseEvidenceAdjudicator(llm, WorkspaceCodeBrowser(tmp_path)).adjudicate(
        findings, title="deep cross-file defect",
    ))

    assert result.telemetry["candidates_evaluated"] == 36
    assert result.telemetry["priority_candidates_evaluated"] == 2
    assert result.telemetry["priority_candidates_deferred"] == 0
    assert result.findings[0]["origin"].endswith("cross_wave_bridge")
    assert result.findings[1]["origin"].endswith("callee_forward_hop1")
    assert len(result.findings) == len(findings)


def test_quoted_symbol_is_checked_against_disk_card_and_demotes_fake_high(tmp_path: Path) -> None:
    (tmp_path / "routes.ts").write_text("app.post('/exec', runTask);\n", encoding="utf-8")
    (tmp_path / "svc.ts").write_text("export function runTask(cmd) {\n  return exec(cmd);\n}\n", encoding="utf-8")
    findings = [
        {
            **_finding(0),
            "entry_point": {"file": "routes.ts", "line": 1},
            "critical_operation": {"file": "svc.ts", "line": 2},
        },
        {
            **_finding(1),
            "entry_point": {"file": "routes.ts", "line": 1},
            "critical_operation": {"file": "svc.ts", "line": 1},
        },
    ]
    llm = _ReplyLLM({
        "ranked_ids": ["C1", "C2"],
        "candidate_evidence": {
            "C1": {"tier": "high", "quoted_symbol": "inventedAuthBypass"},
            "C2": {"tier": "high", "quoted_symbol": "runTask"},
        },
    })
    result = asyncio.run(ListwiseEvidenceAdjudicator(llm, WorkspaceCodeBrowser(tmp_path)).adjudicate(
        findings, title="command injection",
    ))

    assert result.findings[0]["adjudicator_tier"] == "medium"
    assert result.findings[0]["adjudicator_quote_valid"] is False
    assert result.findings[1]["adjudicator_tier"] == "high"
    assert result.findings[1]["adjudicator_quote_valid"] is True
    assert result.telemetry["quoted_symbols_rejected"] == 1
    assert result.telemetry["quoted_symbols_verified"] == 1
    assert result.telemetry["high_tier_demoted"] == 1


def test_prune_near_duplicates_keeps_highest_adjudicator_rank() -> None:
    low = _finding(0, rank=2)
    high = {
        **_finding(1, rank=1),
        "entry_point": {"file": "pkg/f0.py", "line": 15},
        "critical_operation": {"file": "pkg/f0.py", "line": 25},
    }
    distant = _finding(2, rank=3)
    result = prune_adjudicated_findings([low, high, distant], {}, max_keep=12)
    assert result == [high, distant]


def test_prune_requires_two_trusted_high_before_aggressive_cap() -> None:
    trusted = [_finding(0, tier="high", quote_valid=True, rank=1), _finding(1, tier="high", quote_valid=True, rank=2)]
    orphan = _finding(2, origin="interactive_code_browser:enclosing_entry_anchor", rank=3, primary=False)
    middle = [_finding(i, rank=i + 1) for i in range(3, 8)]
    noise = _finding(8, tier="noise", rank=9)
    tail = [_finding(i, rank=i + 1) for i in range(9, 17)]
    result = prune_adjudicated_findings([*trusted, orphan, *middle, noise, *tail], {}, max_keep=12)

    assert len(result) == 12
    assert all(item.get("origin", "").endswith("enclosing_entry_anchor") is False for item in result)
    assert noise not in result
    assert all(item in result for item in trusted)


def test_prune_with_insufficient_high_only_deduplicates_and_never_caps() -> None:
    one_high = _finding(0, tier="high", quote_valid=True, rank=1)
    orphan = _finding(1, origin="interactive_code_browser:enclosing_entry_anchor", rank=2, primary=False)
    middle = [_finding(i, rank=i + 1) for i in range(2, 7)]
    noise = _finding(7, tier="noise", rank=8)
    tail = [_finding(i, rank=i + 1) for i in range(8, 15)]
    original = [one_high, orphan, *middle, noise, *tail]
    result = prune_adjudicated_findings(original, {}, max_keep=12)
    assert result == original
    assert len(result) > 12


def test_prune_refuted_high_does_not_unlock_aggressive_mode() -> None:
    first = _finding(0, tier="high", quote_valid=True, rank=1)
    second = {**_finding(1, tier="high", quote_valid=True, rank=2), "skeptic_verdict": "refuted"}
    orphan = _finding(2, origin="interactive_code_browser:enclosing_entry_anchor", rank=3, primary=False)
    assert prune_adjudicated_findings([first, second, orphan], {}) == [first, second, orphan]


def _router_repo(root: Path) -> MultiLangProgramGraph:
    auth = root / "packages" / "auth" / "src"
    execution = root / "packages" / "executor" / "src"
    auth.mkdir(parents=True)
    execution.mkdir(parents=True)
    (auth / "routes.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n"
        "@app.get('/login')\ndef login():\n    return 'ok'\n",
        encoding="utf-8",
    )
    (execution / "worker.py").write_text(
        "import subprocess\n\ndef run(cmd):\n    return subprocess.Popen(cmd)\n",
        encoding="utf-8",
    )
    return MultiLangProgramGraph(root)


def test_subsystem_router_ranks_real_graph_and_builds_orthogonal_hints(tmp_path: Path) -> None:
    graph = _router_repo(tmp_path)
    result = MonorepoSubsystemRouter(graph, large_repo_threshold=0).summarize()

    assert result["enabled"] is True
    assert result["model_tokens"] == 0
    assert len(result["top_subsystems"]) == 2
    by_name = {row["name"]: row for row in result["top_subsystems"]}
    assert by_name["packages/auth"]["entrypoint_count"] >= 1
    assert by_name["packages/auth"]["unguarded_entrypoint_count"] >= 1
    assert by_name["packages/executor"]["sink_count"] >= 1
    assert set(result["branch_assignments"]["A"]).isdisjoint(result["branch_assignments"]["B"])
    assert "authentication/route-boundary" in result["branch_hints"]["bottom_up_sink"]
    assert "execution/plugin/file/network Sink" in result["branch_hints"]["top_down_entry"]

    request = ExplorationRequest(
        source_root=tmp_path,
        objective_summary="test",
        branch_hints=result["branch_hints"],
    )
    _objective_a, context_a = _build_branch_brief(
        role="bottom_up_sink", repo_shape="service", request=request,
        entry_preview_files=(), entry_preview_text="", enable_symbol_tools=True,
    )
    _objective_b, context_b = _build_branch_brief(
        role="top_down_entry", repo_shape="service", request=request,
        entry_preview_files=(), entry_preview_text="", enable_symbol_tools=True,
    )
    assert "BRANCH A priority" in context_a
    assert "BRANCH B priority" in context_b


def test_subsystem_router_threshold_is_exclusive_and_zero_token(tmp_path: Path) -> None:
    graph = _router_repo(tmp_path)
    result = MonorepoSubsystemRouter(graph, large_repo_threshold=len(graph.files_indexed)).summarize()
    assert result["source_file_count"] == len(graph.files_indexed)
    assert result["enabled"] is False
    assert result["status"] == "below_large_repo_threshold"
    assert result["branch_hints"] == {}
    assert result["model_tokens"] == 0


def test_subsystem_router_auto_expands_monolithic_src_root_800_files(tmp_path: Path) -> None:
    route_modules = ("gateway", "agents", "auth", "sessions")
    sink_modules = ("plugins", "infra", "browser", "media")
    submodules = route_modules + sink_modules
    for index, module in enumerate(submodules):
        folder = tmp_path / "src" / module
        folder.mkdir(parents=True)
        for file_index in range(100):
            if module in route_modules and file_index == 0:
                body = (
                    "from flask import Flask\napp = Flask(__name__)\n"
                    f"@app.get('/{module}/entry')\ndef handler_{index}():\n    return 'ok'\n"
                )
            elif module in sink_modules and file_index == 0:
                body = (
                    "import subprocess\n"
                    f"def run_{index}(cmd):\n    return subprocess.Popen(cmd)\n"
                )
            else:
                body = f"VALUE_{index}_{file_index} = {index} + {file_index}\n"
            (folder / f"mod_{file_index}.py").write_text(body, encoding="utf-8")

    graph = MultiLangProgramGraph(tmp_path)
    assert len(graph.files_indexed) == 800
    result = MonorepoSubsystemRouter(graph, large_repo_threshold=0).summarize()

    assert result["enabled"] is True
    assert result["source_file_count"] == 800
    assert result["model_tokens"] == 0
    names = {row["name"] for row in result["top_subsystems"]}
    assert len(result["top_subsystems"]) == 5
    assert all(name.startswith("src/") and name.count("/") == 1 for name in names)
    assert {f"src/{module}" for module in route_modules} & names
    assert {f"src/{module}" for module in sink_modules} & names
    branch_a = result["branch_assignments"]["A"]
    branch_b = result["branch_assignments"]["B"]
    assert branch_a and branch_b
    assert set(branch_a).isdisjoint(branch_b)
    assert "Prefer: src/" in result["branch_hints"]["bottom_up_sink"]
    assert "Prefer: src/" in result["branch_hints"]["top_down_entry"]
    assert not result["branch_hints"]["top_down_entry"].endswith("Prefer: ")


def test_subsystem_router_descends_nested_package_src_submodules(tmp_path: Path) -> None:
    auth = tmp_path / "packages" / "app" / "src" / "auth"
    execution = tmp_path / "packages" / "app" / "src" / "exec"
    util = tmp_path / "packages" / "app" / "src" / "util"
    for folder in (auth, execution, util):
        folder.mkdir(parents=True)
    (auth / "routes.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n"
        "@app.get('/login')\ndef login():\n    return 'ok'\n",
        encoding="utf-8",
    )
    (auth / "guard.py").write_text("def check(user):\n    return bool(user)\n", encoding="utf-8")
    (execution / "worker.py").write_text(
        "import subprocess\n\ndef run(cmd):\n    return subprocess.Popen(cmd)\n",
        encoding="utf-8",
    )
    (execution / "spawn.py").write_text("import os\n\ndef spawn(x):\n    return os.system(x)\n", encoding="utf-8")
    (util / "helpers.py").write_text("def helper(x):\n    return x\n", encoding="utf-8")

    graph = MultiLangProgramGraph(tmp_path)
    result = MonorepoSubsystemRouter(graph, large_repo_threshold=0).summarize()

    assert result["adaptive_descent"] is True
    names = {row["name"] for row in result["top_subsystems"]}
    assert names == {
        "packages/app/src/auth", "packages/app/src/exec", "packages/app/src/util",
    }
    branch_a = result["branch_assignments"]["A"]
    branch_b = result["branch_assignments"]["B"]
    assert branch_a and branch_b
    assert set(branch_a).isdisjoint(branch_b)
    assert all(name.startswith("packages/app/src/") for name in branch_a + branch_b)
    assert "Prefer: packages/app/src/" in result["branch_hints"]["bottom_up_sink"]
    assert "Prefer: packages/app/src/" in result["branch_hints"]["top_down_entry"]


def test_subsystem_router_fails_closed_on_alphabetically_truncated_graph(
    tmp_path: Path,
) -> None:
    aaa = tmp_path / "src" / "aaa"
    zzz = tmp_path / "src" / "zzz"
    aaa.mkdir(parents=True)
    zzz.mkdir(parents=True)
    for index in range(50):
        (aaa / f"mod_{index:03d}.py").write_text(
            f"VALUE_{index} = {index}\n", encoding="utf-8",
        )
    (zzz / "routes.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n"
        "@app.get('/login')\ndef login():\n    return 'ok'\n",
        encoding="utf-8",
    )
    (zzz / "worker.py").write_text(
        "import subprocess\n\ndef run(cmd):\n    return subprocess.Popen(cmd)\n",
        encoding="utf-8",
    )

    truncated = MultiLangProgramGraph(tmp_path, max_files=50)
    assert len(truncated.files_indexed) == 50
    result = MonorepoSubsystemRouter(truncated, large_repo_threshold=0).summarize()

    assert result["status"] == "skipped_truncated_graph"
    assert result["enabled"] is False
    assert result["truncated"] is True
    assert result["source_file_count"] == 50
    assert result["total_source_files"] == 52
    assert result["branch_hints"] == {}
    assert result["branch_assignments"] == {"A": [], "B": []}
    assert result["top_subsystems"] == []
    assert result["model_tokens"] == 0

    complete = MultiLangProgramGraph(tmp_path, max_files=52)
    complete_result = MonorepoSubsystemRouter(
        complete, large_repo_threshold=0,
    ).summarize()
    assert complete_result["status"] == "ok"
    assert complete_result["truncated"] is False
    assert complete_result["branch_hints"]


def test_subsystem_router_is_opt_in_for_batch_and_interactive_adapters() -> None:
    from vulnagent.benchmark.course_vulngym_batch import (
        CourseVulnGymBatchRunner,
        _build_parser,
    )
    from vulnagent.benchmark.vulngym.interactive_adapter import (
        _run_dual_parallel_localization,
        interactive_localize_with_code_browser,
    )

    for target in (
        CourseVulnGymBatchRunner.__init__,
        interactive_localize_with_code_browser,
        _run_dual_parallel_localization,
    ):
        assert inspect.signature(target).parameters[
            "enable_subsystem_router"
        ].default is False

    parser = _build_parser()
    default_args = parser.parse_args(["--vendor", "v", "--out", "o"])
    assert default_args.enable_subsystem_router is False
    opt_in_args = parser.parse_args([
        "--vendor", "v", "--out", "o", "--enable-subsystem-router",
    ])
    assert opt_in_args.enable_subsystem_router is True
