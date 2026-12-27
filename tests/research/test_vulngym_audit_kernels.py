"""Synthetic repository tests for the Stage 1 VulnGym audit kernels."""

from __future__ import annotations

from pathlib import Path

from vulnagent.research.auth_matrix_analyzer import analyze_auth_matrix
from vulnagent.research.config_surface_analyzer import analyze_config_surface
from vulnagent.research.program_graph import build_program_graph
from vulnagent.research.repo_slice_engine import slice_repository


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_auth_matrix_flags_missing_auth_sibling_route(tmp_path: Path) -> None:
    _write(
        tmp_path / "app.py",
        """
from fastapi import APIRouter, Depends, Request

router = APIRouter(prefix="/api/admin")

def require_auth(request: Request):
    token = request.headers.get("authorization")
    if not token:
        raise PermissionError("missing auth")
    return request.user

def check_owner(request: Request, item_id: str):
    return request.user.id == item_id

@router.get("/items/{item_id}")
def get_item(item_id: str, request: Request = Depends(require_auth)):
    check_owner(request, item_id)
    return {"id": item_id}

@router.delete("/users/{user_id}")
def delete_user(user_id: str):
    db.delete(user_id)
    return {"deleted": user_id}
""",
    )
    report = analyze_auth_matrix(tmp_path)
    assert report.endpoints
    gaps = [gap for gap in report.gaps if "users" in gap.route.path]
    assert len(gaps) == 1
    gap = gaps[0]
    assert gap.missing_auth is True
    assert gap.cwe_guess == "CWE-862"
    assert gap.sibling_count >= 1
    assert gap.sibling_auth_coverage >= 0.5
    assert gap.route.method == "DELETE"
    assert gap.handler_line >= gap.route.line
    assert gap.sibling_reference is not None
    assert gap.sibling_reference["has_auth"] is True
    assert "delete" in gap.reason or gap.route.method.lower() in gap.reason


def test_slice_engine_finds_pure_python_library_path_traversal(tmp_path: Path) -> None:
    _write(
        tmp_path / "pkg" / "files.py",
        """
import os

BASE = "/srv/data"

def read_user_file(name):
    return open(os.path.join(BASE, name)).read()
""",
    )
    graph = build_program_graph(tmp_path)
    report = slice_repository(tmp_path, graph=graph)
    packets = [
        packet for packet in report.packets
        if packet.entry_kind == "public_api" and packet.sink_kind == "path"
    ]
    assert packets, report.as_dict()
    packet = packets[0]
    assert "read_user_file" in packet.entry_node
    assert packet.cwe_guess == "CWE-22"
    assert packet.unguarded is True
    assert packet.hop_count >= 1
    assert any("open" in snippet["text"] for snippet in packet.snippets)
    assert all(len(snippet["sha256"]) == 64 for snippet in packet.snippets)


def test_slice_engine_tracks_ts_two_hop_command_injection(tmp_path: Path) -> None:
    _write(
        tmp_path / "src" / "export.ts",
        """
import { build } from './exec';

export function runTask(name: string) {
  return build(name);
}
""",
    )
    _write(
        tmp_path / "src" / "exec.ts",
        """
import { execSync } from 'child_process';

export function build(name: string) {
  return execSync(name);
}
""",
    )
    packets = slice_repository(tmp_path)
    command = [
        packet for packet in packets.packets
        if packet.entry_kind == "public_api"
        and packet.sink_kind == "command"
        and "runTask" in packet.entry_node
    ]
    assert command, packets.as_dict()
    packet = command[0]
    assert "runTask" in packet.entry_node
    assert any("build" in node for node in packet.call_path)
    assert packet.hop_count == 2
    assert packet.cwe_guess == "CWE-78"
    assert packet.unguarded is True


def test_slice_engine_marks_deterministic_guard(tmp_path: Path) -> None:
    _write(
        tmp_path / "pkg" / "guarded.py",
        """
import os

BASE = "/srv/data"

def read_guarded(name):
    target = os.path.realpath(os.path.join(BASE, name))
    if not target.startswith(BASE + os.sep):
        raise ValueError("path escape")
    return open(target).read()
""",
    )
    packets = slice_repository(tmp_path).packets
    path_packets = [packet for packet in packets if packet.sink_kind == "path"]
    assert path_packets
    assert path_packets[0].unguarded is False
    assert any(guard["pattern"].lower().startswith("realpath") for guard in path_packets[0].guards)


def test_config_surface_flags_workflow_injection_defaults_merge_and_eval(tmp_path: Path) -> None:
    _write(
        tmp_path / ".github" / "workflows" / "ci.yml",
        """
name: CI
on: [issue_comment]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.comment.body }}"
""",
    )
    _write(
        tmp_path / "web" / "app.ts",
        """
const config: Record<string, unknown> = { debug: true, allow_origins: ['*'] };

export function mergeSettings(req: any) {
  Object.assign(config, req.body);
}

export function render(input: string) {
  return eval(input);
}
""",
    )
    report = analyze_config_surface(tmp_path)
    kinds = {packet.kind for packet in report.packets}
    assert report.workflow_files == 1
    assert {"ci_workflow", "insecure_default", "prototype_merge", "template_sandbox"} <= kinds
    workflow = next(packet for packet in report.packets if packet.kind == "ci_workflow")
    assert workflow.file.endswith(".github/workflows/ci.yml")
    assert "github.event.comment.body" in workflow.evidence
    merge = next(packet for packet in report.packets if packet.kind == "prototype_merge")
    assert "Object.assign" in merge.evidence
    template = next(packet for packet in report.packets if packet.kind == "template_sandbox")
    assert "eval" in template.evidence


def test_slice_first_bundle_formats_and_seeds_disk_verified_packets(tmp_path: Path) -> None:
    from vulnagent.benchmark.vulngym.slice_first import (
        build_audit_bundle,
        format_packet_brief,
        packet_seed_candidates,
    )

    _write(
        tmp_path / "app.py",
        """
from fastapi import APIRouter, Depends, Request

router = APIRouter(prefix="/api/admin")

def require_auth(request: Request):
    token = request.headers.get("authorization")
    if not token:
        raise PermissionError("missing auth")
    return request.user

def check_owner(request: Request, item_id: str):
    return request.user.id == item_id

@router.get("/items/{item_id}")
def get_item(item_id: str, request: Request = Depends(require_auth)):
    check_owner(request, item_id)
    return {"id": item_id}

@router.delete("/users/{user_id}")
def delete_user(user_id: str):
    db.delete(user_id)
    return {"deleted": user_id}
""",
    )
    public = {"repo_url": "https://example.invalid/repo", "commit": "a" * 40}
    bundle = build_audit_bundle(tmp_path)
    assert bundle["schema"] == "vulngym-slice-first/1"
    assert bundle["summary"]["auth_gaps"] >= 1
    brief = format_packet_brief(bundle)
    assert "AUTH GAP PACKETS" in brief
    seeds = packet_seed_candidates(bundle, tmp_path, public)
    assert seeds
    auth_seed = next(seed for seed in seeds if seed["packet_kind"] == "auth_gap")
    assert auth_seed["origin"] == "interactive_code_browser:slice_first_packet"
    assert auth_seed["entry_point"]["file"] == "app.py"
    assert auth_seed["critical_operation"]["line"] >= auth_seed["entry_point"]["line"]
    assert "missing_auth=True" in auth_seed["guard_context"]
    assert len(auth_seed["note"]) <= 160


def test_adapter_defaults_use_slice_first_skeptic_top5() -> None:
    import inspect

    from vulnagent.benchmark import course_vulngym_batch as batch
    from vulnagent.benchmark.vulngym import interactive_adapter as adapter

    public = inspect.signature(adapter.interactive_localize_with_code_browser)
    assert "audit_bundle" in public.parameters
    assert public.parameters["skeptic_top_k"].default == 5
    assert public.parameters["localization_strategy"].default == "single"
    assert public.parameters["max_turns"].default == 4
    dual = inspect.signature(adapter._run_dual_parallel_localization)
    assert "audit_bundle" in dual.parameters
    assert dual.parameters["skeptic_top_k"].default == 6
    args = batch._build_parser().parse_args(["--vendor", "v", "--out", "o"])
    assert args.enable_skeptic is True
    assert args.skeptic_top_k == 5
    assert args.localization_strategy == "single"
    assert args.interactive_max_turns == 4
    assert args.enable_slice_first is True
    assert args.neural_rerank is True
    runner_sig = inspect.signature(batch.CourseVulnGymBatchRunner.__init__)
    assert runner_sig.parameters["skeptic_top_k"].default == 5
    assert runner_sig.parameters["localization_strategy"].default == "single"
    assert runner_sig.parameters["interactive_max_turns"].default == 4
    assert runner_sig.parameters["enable_slice_first"].default is True
    assert args.reasoning_effort == "off"
    dual_args = batch._build_parser().parse_args([
        "--vendor", "v", "--out", "o", "--localization-strategy", "dual_parallel",
    ])
    assert dual_args.localization_strategy == "dual_parallel"


def test_packet_brief_has_no_7000_char_cliff_and_reports_totals() -> None:
    from vulnagent.benchmark.vulngym.slice_first import format_packet_brief

    bundle = {
        "auth_gaps": [
            {"cwe_guess": "CWE-862", "score": i, "route": {
                "method": "GET", "path": f"/route/{i}", "file": "app.py",
                "line": i + 1}, "handler_line": i + 2,
             "missing_auth": True, "missing_ownership": False,
             "sibling_count": 2, "reason": "x" * 80}
            for i in range(20)
        ],
        "slices": [
            {"cwe_guess": "CWE-22", "sink_kind": "path", "score": i,
             "unguarded": True, "entry_label": f"f{i}",
             "entry_file": "app.py", "entry_line": i + 1,
             "sink_symbol": f"s{i}", "sink_file": "app.py",
             "sink_line": i + 5, "hop_count": 2}
            for i in range(25)
        ],
        "configs": [
            {"kind": "insecure_default", "cwe_guess": "CWE-1188",
             "file": f"config/{i}.yml", "line": i + 1,
             "title": f"title {i}", "reason": "reason " * 20, "kind_detail": "x"}
            for i in range(5)
        ],
        "summary": {
            "auth_gap_packets_total": 20, "slice_packets_total": 25,
            "config_packets_total": 5,
        },
    }
    text = format_packet_brief(bundle)
    assert len(text) > 7000
    assert "AUTH GAP PACKETS (20/20 emitted" in text
    assert "INTERPROCEDURAL SLICE PACKETS (25/25 emitted" in text
    assert "CONFIG / TRUST-BOUNDARY PACKETS (5/5 emitted)" in text
    assert "/route/19" in text
    assert "f24" in text
    assert "config/4.yml" in text


def test_slice_review_llm_validates_disk_and_propagates_refusal(tmp_path: Path) -> None:
    import asyncio
    import json
    import re
    from types import SimpleNamespace

    from vulnagent.benchmark.vulngym.slice_first import (
        review_audit_bundle_with_llm,
    )
    from vulnagent.llm.spend_ledger import SpendBlocked

    _write(tmp_path / "app.py", "def get_item():\n    return 1\n\ndef sink():\n    return 2\n")
    _write(tmp_path / "tests" / "test_app.py", "def test_x():\n    pass\n")
    public = {"repo_url": "https://example.invalid/repo", "commit": "a" * 40}
    bundle = {
        "schema": "vulngym-slice-first/1",
        "auth_gaps": [{
            "packet_id": "auth:0", "cwe_guess": "CWE-862", "score": 2.0,
            "route": {"method": "GET", "path": "/item", "file": "app.py", "line": 1},
            "handler_line": 1, "missing_auth": True, "missing_ownership": False,
            "sibling_count": 1,
            "sibling_reference": {
                "route": {"method": "GET", "path": "/other", "file": "app.py", "line": 4},
                "has_auth": True, "has_ownership_check": True,
                "ownership_signals": ["user.id"],
            },
        }],
        "slices": [], "configs": [],
    }

    class FakeLLM:
        def __init__(self, sink_line: int = 4, entry_file: str = "app.py"):
            self.prompts: list[str] = []
            self.sink_line = sink_line
            self.entry_file = entry_file

        async def generate_with_usage(self, prompt: str, **kwargs):
            self.prompts.append(prompt)
            assert kwargs["reasoning_effort"] == "off"
            assert kwargs["max_tokens"] == 1400
            pid = re.search(r"PACKET (\S+)", prompt).group(1)
            payload = [{
                "packet_id": pid, "vulnerable": True,
                "entry_file": self.entry_file, "entry_line": 1,
                "sink_file": "app.py", "sink_line": self.sink_line,
                "cwe": "CWE-862", "confidence": 0.8, "reason": "missing auth",
            }]
            return SimpleNamespace(text=json.dumps(payload), usage=None)

    llm = FakeLLM()
    findings, telemetry, usage = asyncio.run(review_audit_bundle_with_llm(
        bundle, tmp_path, llm, public))
    assert len(findings) == 1
    assert findings[0]["origin"] == "interactive_code_browser:slice_first_reviewed"
    assert findings[0]["entry_point"] == {"file": "app.py", "line": 1}
    assert "sibling_auth_comparison" in llm.prompts[0]
    assert "global/route middleware" not in llm.prompts[0]  # that's Skeptic's prompt
    assert telemetry["packets_selected"] == 1
    assert telemetry["llm_calls"] == 1

    # An ungrounded line or a test path must be rejected, not converted.
    bad_llm = FakeLLM(sink_line=999)
    bad_findings, bad_telemetry, _ = asyncio.run(
        review_audit_bundle_with_llm(bundle, tmp_path, bad_llm, public))
    assert bad_findings == []
    assert bad_telemetry["rejected_disk_mismatch"] == 1

    test_llm = FakeLLM(entry_file="tests/test_app.py")
    test_findings, test_telemetry, _ = asyncio.run(
        review_audit_bundle_with_llm(bundle, tmp_path, test_llm, public))
    assert test_findings == []
    assert test_telemetry["rejected_non_production"] >= 1

    class RefusingLLM:
        async def generate_with_usage(self, prompt: str, **kwargs):
            raise SpendBlocked("inflight_limit")

    import pytest
    with pytest.raises(SpendBlocked):
        asyncio.run(review_audit_bundle_with_llm(bundle, tmp_path, RefusingLLM(), public))


def test_l3_trace_reuses_program_graph_without_browser_trace(tmp_path: Path) -> None:
    from vulnagent.benchmark.vulngym.interactive_adapter import apply_deterministic_l3

    _write(tmp_path / "app.py", "def helper():\n    return 1\n\ndef get_item():\n    return helper()\n")
    graph = build_program_graph(tmp_path)

    class NoTraceBrowser:
        def trace_calls(self, *args, **kwargs):
            raise AssertionError("browser.trace_calls must not be called when graph provided")

    records = [{
        "key": ("app.py", 4, "app.py", 5), "score": 1.0,
        "origin": "interactive_code_browser", "note": "x",
    }]
    stats = apply_deterministic_l3(
        records, NoTraceBrowser(), tmp_path, enable_micro_probe=False,
        program_graph=graph)
    assert stats["program_graph_reused"] is True
    assert stats["trace_calls_browser"] == 0
    assert stats["trace_calls_graph"] >= 1
    assert records[0]["l3_call_chain"]["status"] == "ok"


def test_seed_merge_does_not_append_raw_packets_but_reviewed_does(tmp_path: Path) -> None:
    from vulnagent.benchmark.vulngym.interactive_adapter import (
        _merge_reviewed_slice_findings,
        _merge_slice_first_seed_findings,
    )
    from vulnagent.research.code_browser import WorkspaceCodeBrowser

    _write(tmp_path / "app.py", "def handler():\n    return 1\n")
    public = {"repo_url": "https://example.invalid/repo", "commit": "a" * 40}
    bundle = {
        "auth_gaps": [{
            "packet_id": "auth:0", "cwe_guess": "CWE-862", "score": 2.0,
            "route": {"method": "GET", "path": "/x", "file": "app.py", "line": 1},
            "handler_line": 1, "missing_auth": True, "missing_ownership": False,
        }],
        "slices": [], "configs": [],
    }
    validated: list[dict] = []
    seen: set = set()
    telemetry: dict = {}
    added = _merge_slice_first_seed_findings(
        validated, seen, public, tmp_path, WorkspaceCodeBrowser(tmp_path),
        bundle, max_findings=10, telemetry=telemetry)
    assert added == 0
    assert validated == []
    assert telemetry["packet_seed_raw_merge_disabled"] is True

    reviewed = [{
        "repo_url": public["repo_url"], "commit": public["commit"],
        "origin": "interactive_code_browser:slice_first_reviewed",
        "note": "reviewed", "entry_point": {"file": "app.py", "line": 1},
        "critical_operation": {"file": "app.py", "line": 2},
        "l3_guard_context": "auth_packet missing_auth=True",
    }]
    added = _merge_reviewed_slice_findings(validated, seen, reviewed, max_findings=10)
    assert added == 1
    assert validated[0]["l3_guard_context"] == "auth_packet missing_auth=True"


def test_explore_and_skeptic_scopes_are_independent(tmp_path: Path) -> None:
    import pytest

    from vulnagent.llm.spend_ledger import SpendBlocked, SpendLedger

    ledger = SpendLedger(
        str(tmp_path / "ledger.sqlite3"), max_inflight_attempts=10)
    ledger._task_explore_limits = (1, 2 ** 31 - 1, 100)
    ledger._task_skeptic_limits = (2, 2 ** 31 - 1, 100)
    ledger.ensure_explore_task_scope("run:entry")
    ledger.ensure_skeptic_task_scope("run:entry")
    ledger.reserve("explore-1", ["task:run:entry:explore"], 10, tokens=10)
    with pytest.raises(SpendBlocked):
        ledger.reserve("explore-2", ["task:run:entry:explore"], 10, tokens=10)
    # Exhausting exploration must not lock the independent Skeptic scope.
    assert ledger.reserve(
        "skeptic-1", ["task:run:entry:skeptic"], 10, tokens=10) is True


def test_slice_review_skips_zero_relevant_packets_without_llm(tmp_path: Path) -> None:
    import asyncio

    from vulnagent.benchmark.vulngym.slice_first import (
        advisory_relevance,
        review_audit_bundle_with_llm,
    )

    _write(tmp_path / "app.py", "def get_item():\n    return 1\n")
    public = {
        "vuln_title": "Template injection via attribute access in mustache.py",
        "vuln_category_l1": "模板注入",
        "vuln_category_l2": "服务端模板注入 (SSTI)",
        "project": "langchain-core",
    }
    bundle = {
        "schema": "vulngym-slice-first/1",
        "auth_gaps": [{
            "packet_id": "auth:0", "cwe_guess": "CWE-862", "score": 2.0,
            "route": {"method": "GET", "path": "/item", "file": "app.py", "line": 1},
            "handler_line": 1, "missing_auth": True, "missing_ownership": False,
            "sibling_count": 1,
        }],
        "slices": [], "configs": [],
    }
    class MustNotCallLLM:
        async def generate_with_usage(self, prompt: str, **kwargs):
            raise AssertionError("zero-relevant bundle must skip the model")

    telemetry = asyncio.run(review_audit_bundle_with_llm(
        bundle, tmp_path, MustNotCallLLM(), public))[1]
    assert advisory_relevance(
        {"kind": "auth_gap", "entry_file": "app.py", "sink_file": "app.py",
         "packet": bundle["auth_gaps"][0], "summary": "CWE-862 missing_auth=True",
         "score": 2.0}, public) == 0.0
    assert telemetry["status"] == "skipped_no_relevant_packets"
    assert telemetry["packets_selected"] == 0
    assert telemetry["llm_calls"] == 0
    assert telemetry["batches"] == 0


def test_slice_review_top6_single_batch_and_no_typeerror_fallback(tmp_path: Path) -> None:
    import asyncio
    import json
    import re
    from types import SimpleNamespace

    from vulnagent.benchmark.vulngym.slice_first import (
        review_audit_bundle_with_llm,
    )

    _write(tmp_path / "utils" / "mustache.py", "def render():\n    return getattr(x, 'y')\n")
    public = {
        "vuln_title": "Template Injection via Attribute Access in Prompt Templates - mustache.py",
        "vuln_category_l1": "模板注入",
        "vuln_category_l2": "服务端模板注入 (SSTI)",
        "project": "langchain-core",
    }
    slices = []
    for idx in range(8):
        slices.append({
            "packet_id": f"slice-{idx}", "cwe_guess": "CWE-1336",
            "sink_kind": "template", "score": 12.0 - idx * 0.1,
            "entry_label": f"render_{idx}", "entry_file": "utils/mustache.py",
            "entry_line": 1, "sink_symbol": "getattr",
            "sink_file": "utils/mustache.py", "sink_line": 2, "hop_count": 1,
            "unguarded": True,
        })
    bundle = {"schema": "vulngym-slice-first/1", "auth_gaps": [],
              "slices": slices, "configs": []}

    class FakeLLM:
        def __init__(self) -> None:
            self.prompts: list[str] = []
            self.kwargs: list[dict] = []

        async def generate_with_usage(self, prompt: str, **kwargs):
            self.prompts.append(prompt)
            self.kwargs.append(kwargs)
            assert kwargs["reasoning_effort"] == "off"
            assert kwargs["max_tokens"] == 1400
            pids = re.findall(r"PACKET (\S+)", prompt)
            assert len(pids) == 6
            return SimpleNamespace(
                text=json.dumps([
                    {"packet_id": pid, "vulnerable": False} for pid in pids
                ]), usage=None)

    llm = FakeLLM()
    findings, telemetry, _ = asyncio.run(review_audit_bundle_with_llm(
        bundle, tmp_path, llm, public,
        prebrief_files=["utils/mustache.py"]))
    assert findings == []
    assert len(llm.prompts) == 1
    assert telemetry["batches"] == 1
    assert telemetry["llm_calls"] == 1
    assert telemetry["packets_selected"] == 6
    assert "<=60 chars" in llm.prompts[0]

    class TypeErrorLLM:
        calls = 0

        async def generate_with_usage(self, prompt: str, **kwargs):
            self.calls += 1
            if kwargs:
                raise TypeError("kwargs not accepted")
            return SimpleNamespace(text="[]", usage=None)

    strict = TypeErrorLLM()
    _, strict_telemetry, _ = asyncio.run(review_audit_bundle_with_llm(
        bundle, tmp_path, strict, public))
    # No silent fallback that drops reasoning_effort/max_tokens.
    assert strict.calls == 1
    assert strict_telemetry["errors"]


def test_template_sink_rules_cover_python_js_and_constructors() -> None:
    from vulnagent.research.repo_slice_engine import _classify_sink

    for name in (
        "mustache.render", "render", "jinja2.Template", "format_map", "getattr",
        "Template", "Environment",
    ):
        assert _classify_sink(name) == "template", name
    # Lowercase variable attribute calls are not template engines.
    assert _classify_sink("template.split") is None
    assert _classify_sink("template.startswith") is None


def test_skeptic_verdicts_summary_and_single_explorer_deadline_defaults() -> None:
    from vulnagent.agent_runtime.interactive_loop import (
        InteractiveLoopConfig,
        salvage_findings_from_fact_graph,
    )
    from vulnagent.agent_runtime.fact_graph import FactKind, FactNode, LayeredFactGraph
    from vulnagent.research.multi_perspective_explorer import MultiPerspectiveConfig
    from vulnagent.research.skeptic_verifier import SkepticReview, SkepticVerdict

    review = SkepticReview(
        verdicts={
            "a": SkepticVerdict(
                candidate_id="a", verdict="refuted",
                refutation_kind="auth_guard", quote_verified=True,
                reason="decorator guard verified"),
            "b": SkepticVerdict(
                candidate_id="b", verdict="uncertain",
                reason="tool_budget_exhausted"),
        },
        tool_calls=2,
    )
    summary = review.telemetry["verdicts_summary"]
    assert summary == [
        {"candidate_id": "a", "verdict": "refuted", "reason": "decorator guard verified",
         "refutation_kind": "auth_guard", "quote_verified": True, "downgraded": False},
        {"candidate_id": "b", "verdict": "uncertain", "reason": "tool_budget_exhausted",
         "refutation_kind": "none", "quote_verified": False, "downgraded": False},
    ]
    cfg = MultiPerspectiveConfig()
    assert cfg.strategy == "single"
    assert cfg.max_turns_per_agent == 4
    assert cfg.request_deadline_seconds is not None and cfg.request_deadline_seconds >= 120
    assert cfg.max_wall_seconds is not None and cfg.max_wall_seconds >= 240
    assert InteractiveLoopConfig(request_deadline_seconds=180.0).request_deadline_seconds == 180.0
    graph = LayeredFactGraph()
    graph.upsert_node(FactNode(
        fact_id="x:1", kind=FactKind.CODE_LOCATION.value,
        title="mustache.py:382", summary="observed",
        status="observed",
        metadata={"file": "utils/mustache.py", "start_line": 382}))
    salvaged = salvage_findings_from_fact_graph(graph)
    assert salvaged and salvaged[0]["entry_point"]["line"] == 382
    assert salvaged[0]["origin"] == "interactive_code_browser:fact_graph_salvaged"