"""Two-pass heterogeneous exploration and its deterministic fusion, end to end.

Measured on the VulnGym ``uncovered20`` slice: one ``deepseek-v4-flash`` pass
recovers 4-5 of 20 advisories and costs about $0.15, while the *union* of two
independent passes recovers 8. The gap is sampling variance, not model quality,
so a second bounded pass with a complementary focus is the cheapest recall gain
available. These tests pin the contract of that second pass:

(a) the default single-pass run is unchanged, down to the absence of new trace
    keys and byte-identical findings;
(b) a pair both passes agree on is fused to Rank #1;
(c) candidates within ±5 lines of each other are one location, never duplicates;
(d) a failing/slow secondary model degrades gracefully instead of failing a case;
(e) per-route token and cost accounting is exact.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from vulnagent.benchmark.course_vulngym_localize import (
    interactive_localize_with_code_browser,
)
from vulnagent.benchmark.vulngym.interactive_adapter import ast_anchor_companions
from vulnagent.llm.base import BaseLLM, LLMResponse, LLMUsage
from vulnagent.research.code_browser import WorkspaceCodeBrowser
from vulnagent.research.symbol_outline import extract_symbol_outline

PUBLIC = {
    "repo_url": "https://example.invalid/demo",
    "commit": "deadbeef",
    "project": "demo",
    "vuln_title": "Command injection in exec_cmd via /exec",
    "vuln_category_l1": "Injection",
    "vuln_category_l2": "CMDI",
}


def _write_repo(root: Path) -> None:
    (root / "api").mkdir(parents=True)
    (root / "core").mkdir(parents=True)
    (root / "api" / "routes.py").write_text(
        "from core.service import run_service\n"
        "\n"
        "@router.post('/exec')\n"
        "def exec_route(req):\n"
        "    return run_service(req.cmd)\n",
        encoding="utf-8",
    )
    (root / "core" / "service.py").write_text(
        "from core.sink import exec_cmd\n"
        "\n"
        "def run_service(cmd):\n"
        "    return exec_cmd(cmd)\n",
        encoding="utf-8",
    )
    (root / "core" / "sink.py").write_text(
        "import subprocess\n"
        "\n"
        "def exec_cmd(cmd):\n"
        "    # execute user command\n"
        "    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (root / "core" / "decoy.py").write_text(
        "def decoy_a(value):\n"
        "    return eval(value)\n",
        encoding="utf-8",
    )


class _HeterogeneousLLM(BaseLLM):
    """One fake per model; routes turns by perspective and by pass."""

    provider = "fake"
    model = "fake-primary"
    prompt_tokens = 100
    cached_prompt_tokens = 40
    completion_tokens = 20
    cost = 0.01

    def __init__(
        self,
        *,
        model: str,
        pass1: dict[str, list[dict[str, Any] | Exception]] | None = None,
        pass2: dict[str, list[dict[str, Any] | Exception]] | None = None,
        always_fail: bool = False,
    ) -> None:
        self.model = model
        self._queues: dict[str, list[dict[str, Any] | Exception]] = {
            "A": list((pass1 or {}).get("A") or []),
            "B": list((pass1 or {}).get("B") or []),
            "A2": list((pass2 or {}).get("A") or []),
            "B2": list((pass2 or {}).get("B") or []),
        }
        self.always_fail = always_fail
        self.calls = 0

    def _bucket(self, prompt: str) -> str:
        second = "SECOND PASS (INDEPENDENT RESAMPLING)" in prompt
        if "PERSPECTIVE A (BOTTOM-UP" in prompt:
            return "A2" if second else "A"
        return "B2" if second else "B"

    async def generate(self, prompt: str, **kwargs: Any) -> str:
        return (await self.generate_with_usage(prompt, **kwargs)).text

    async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
        if self.always_fail:
            self.calls += 1
            raise RuntimeError(f"{self.model} simulated outage")
        bucket = self._bucket(prompt)
        queue = self._queues[bucket]
        self.calls += 1
        payload = queue.pop(0) if queue else {
            "action": "finish", "answer": {"findings": []},
        }
        if isinstance(payload, Exception):
            raise payload
        return LLMResponse(
            text=json.dumps(payload, ensure_ascii=False),
            usage=LLMUsage(
                prompt_tokens=self.prompt_tokens,
                cached_prompt_tokens=self.cached_prompt_tokens,
                completion_tokens=self.completion_tokens,
                total_tokens=self.prompt_tokens + self.completion_tokens,
                cost=self.cost,
                currency="USD",
                cost_is_estimate=True,
            ),
        )


def _finish(findings: list[dict[str, Any]]) -> dict[str, Any]:
    return {"action": "finish", "answer": {"findings": findings}}


def _pair(entry_file: str, entry_line: int, sink_file: str, sink_line: int) -> dict:
    return {
        "entry_point": {"file": entry_file, "line": entry_line},
        "critical_operation": {"file": sink_file, "line": sink_line},
        "rationale": f"{entry_file}:{entry_line} -> {sink_file}:{sink_line}",
    }


TRUE_PAIR = _pair("core/service.py", 3, "core/sink.py", 5)
DECOY_PAIR = _pair("core/decoy.py", 1, "core/decoy.py", 2)


@pytest.mark.asyncio
async def test_single_pass_default_is_unchanged(tmp_path: Path) -> None:
    """(a) No second pass: no fusion trace key, and identical findings."""
    _write_repo(tmp_path)

    def _llm() -> _HeterogeneousLLM:
        return _HeterogeneousLLM(
            model="fake-primary",
            pass1={"A": [_finish([TRUE_PAIR])], "B": [_finish([DECOY_PAIR])]},
        )

    baseline_findings, baseline_trace = await interactive_localize_with_code_browser(
        PUBLIC, tmp_path, _llm(),
        max_findings=48, localization_strategy="dual_parallel", dual_max_turns=3,
    )
    again_findings, again_trace = await interactive_localize_with_code_browser(
        PUBLIC, tmp_path, _llm(),
        max_findings=48, localization_strategy="dual_parallel", dual_max_turns=3,
        ensemble_passes=1,
    )
    assert "ensemble" not in baseline_trace
    assert "ensemble" not in again_trace
    phases = baseline_trace["phase_timings_seconds"]
    assert set(phases) == {
        "audit_bundle", "pre_retrieval", "interactive_browse", "l3_trace",
        "neural_rerank", "skeptic", "target_micro_exec",
    }
    assert all(isinstance(value, (int, float)) and value >= 0.0
               for value in phases.values())
    assert baseline_trace["target_micro_exec_telemetry"]["enabled"] is False
    assert baseline_findings == again_findings
    assert [f["entry_point"] for f in baseline_findings] == [
        f["entry_point"] for f in again_findings
    ]
    # The only branch pair that may legitimately exist must be a validated one.
    assert any(
        f["entry_point"] == {"file": "core/service.py", "line": 3}
        and f["critical_operation"] == {"file": "core/sink.py", "line": 5}
        for f in baseline_findings
    )


@pytest.mark.asyncio
async def test_two_pass_consensus_is_fused_to_rank_one(tmp_path: Path) -> None:
    """(b) A pair both passes agree on must outrank a single-pass pair."""
    _write_repo(tmp_path)
    primary = _HeterogeneousLLM(
        model="fake-primary",
        pass1={"A": [_finish([DECOY_PAIR, TRUE_PAIR])], "B": [_finish([])]},
    )
    secondary = _HeterogeneousLLM(
        model="fake-secondary",
        pass2={"A": [_finish([TRUE_PAIR])], "B": [_finish([])]},
    )
    findings, trace = await interactive_localize_with_code_browser(
        PUBLIC, tmp_path, primary,
        max_findings=48, localization_strategy="dual_parallel", dual_max_turns=3,
        ensemble_passes=2, llm_secondary=secondary,
    )
    assert trace["ensemble"]["passes"] == 2
    assert trace["ensemble"]["secondary_model"] == "fake-secondary"
    assert findings, "two-pass run must still produce candidates"
    top = findings[0]
    assert top["entry_point"] == {"file": "core/service.py", "line": 3}
    assert top["critical_operation"] == {"file": "core/sink.py", "line": 5}
    assert top["origin"] == "interactive_code_browser:ensemble_consensus"
    assert secondary.calls > 0, "the secondary model must actually be driven"
    fusion = trace["ensemble"]["fusion"]
    assert fusion["cross_pass_clusters"] >= 1
    assert fusion["passes"] == [1, 2]


@pytest.mark.asyncio
async def test_near_miss_lines_across_passes_do_not_duplicate(tmp_path: Path) -> None:
    """(c) Same location within ±5 lines is one candidate, not two."""
    _write_repo(tmp_path)
    primary = _HeterogeneousLLM(
        model="fake-primary",
        pass1={"A": [_finish([_pair("core/service.py", 3, "core/sink.py", 5)])],
               "B": [_finish([])]},
    )
    secondary = _HeterogeneousLLM(
        model="fake-secondary",
        pass2={"A": [_finish([_pair("core/service.py", 4, "core/sink.py", 5)])],
               "B": [_finish([])]},
    )
    findings, trace = await interactive_localize_with_code_browser(
        PUBLIC, tmp_path, primary,
        max_findings=48, localization_strategy="dual_parallel", dual_max_turns=3,
        ensemble_passes=2, llm_secondary=secondary,
    )
    same_location = [
        f for f in findings
        if f["entry_point"]["file"] == "core/service.py"
        and f["critical_operation"]["file"] == "core/sink.py"
    ]
    assert len(same_location) == 1
    assert trace["ensemble"]["fusion"]["clusters"] >= 1
    # No two validated findings may describe one location.
    coordinates = [
        (f["entry_point"]["file"], f["entry_point"]["line"],
         f["critical_operation"]["file"], f["critical_operation"]["line"])
        for f in findings
    ]
    for i, left in enumerate(coordinates):
        for right in coordinates[i + 1:]:
            duplicate = (
                left[0] == right[0] and left[2] == right[2]
                and abs(left[1] - right[1]) <= 5
                and abs(left[3] - right[3]) <= 5
            )
            assert not duplicate, f"duplicate location kept: {left} vs {right}"


@pytest.mark.asyncio
async def test_failing_secondary_model_degrades_without_losing_primary(tmp_path: Path) -> None:
    """(d) A broken second model must not cost the case its first-pass hits."""
    _write_repo(tmp_path)
    primary = _HeterogeneousLLM(
        model="fake-primary",
        pass1={"A": [_finish([TRUE_PAIR])], "B": [_finish([DECOY_PAIR])]},
    )
    secondary = _HeterogeneousLLM(model="fake-secondary", always_fail=True)
    findings, trace = await interactive_localize_with_code_browser(
        PUBLIC, tmp_path, primary,
        max_findings=48, localization_strategy="dual_parallel", dual_max_turns=3,
        ensemble_passes=2, llm_secondary=secondary,
    )
    assert any(
        f["entry_point"] == {"file": "core/service.py", "line": 3}
        for f in findings
    ), "primary-pass findings must survive a secondary outage"
    ensemble = trace["ensemble"]
    assert ensemble["passes"] == 2
    pass2 = next(row for row in ensemble["pass_usage"] if row["pass"] == 2)
    # The failing model is still charged for the calls it burned, and it must be
    # reported as empty rather than silently treated as a productive pass.
    assert pass2["calls"] > 0
    assert pass2["findings"] == 0
    assert pass2["empty_routes"] or pass2["degraded_routes"]
    pass1_findings = next(
        row["findings"] for row in ensemble["pass_usage"] if row["pass"] == 1
    )
    assert pass1_findings > 0
    assert all(row["status"] == "ok" for row in ensemble["route_usage"]
               if row["pass"] == 1)


@pytest.mark.asyncio
async def test_per_route_token_and_cost_accounting_is_exact(tmp_path: Path) -> None:
    """(e) Each pass must carry its own model, tokens, and cost."""
    _write_repo(tmp_path)
    primary = _HeterogeneousLLM(
        model="fake-primary",
        pass1={"A": [_finish([TRUE_PAIR])], "B": [_finish([DECOY_PAIR])]},
    )
    secondary = _HeterogeneousLLM(
        model="fake-secondary",
        pass2={"A": [_finish([TRUE_PAIR])], "B": [_finish([DECOY_PAIR])]},
    )
    _, trace = await interactive_localize_with_code_browser(
        PUBLIC, tmp_path, primary,
        max_findings=48, localization_strategy="dual_parallel", dual_max_turns=3,
        ensemble_passes=2, llm_secondary=secondary,
    )
    ensemble = trace["ensemble"]
    routes = ensemble["route_usage"]
    pass_usage = {row["pass"]: row for row in ensemble["pass_usage"]}

    assert {row["model"] for row in routes if row["pass"] == 1} == {"fake-primary"}
    assert {row["model"] for row in routes if row["pass"] == 2} == {"fake-secondary"}
    assert pass_usage[1]["models"] == ["fake-primary"]
    assert pass_usage[2]["models"] == ["fake-secondary"]

    for row in routes:
        expected_calls = row["calls"]
        expected_prompt = (
            primary.prompt_tokens if row["pass"] == 1 else secondary.prompt_tokens
        )
        assert row["prompt_tokens"] == expected_calls * expected_prompt
        assert row["cached_prompt_tokens"] == expected_calls * (
            primary.cached_prompt_tokens if row["pass"] == 1
            else secondary.cached_prompt_tokens
        )
        assert row["completion_tokens"] == expected_calls * (
            primary.completion_tokens if row["pass"] == 1
            else secondary.completion_tokens
        )
        assert row["cost"] == pytest.approx(expected_calls * (
            primary.cost if row["pass"] == 1 else secondary.cost
        ))

    assert pass_usage[1]["cost"] == pytest.approx(primary.calls * primary.cost)
    assert pass_usage[2]["cost"] == pytest.approx(secondary.calls * secondary.cost)
    # The blended total must equal what the per-route rows claim.
    assert sum(row["cost"] for row in routes) == pytest.approx(
        primary.calls * primary.cost + secondary.calls * secondary.cost)


def test_cli_defaults_keep_ensembles_off(tmp_path: Path) -> None:
    """The new switches default to a single pass and no secondary model."""
    from vulnagent.benchmark.course_vulngym_batch import (
        CourseVulnGymBatchRunner,
        _build_parser,
    )

    parser = _build_parser()
    args = parser.parse_args(["--vendor", str(tmp_path), "--out", str(tmp_path / "o")])
    assert args.ensemble_passes == 1
    assert args.secondary_model is None

    runner = CourseVulnGymBatchRunner(
        vendor_dir=tmp_path, out_dir=tmp_path / "o", use_model=False,
    )
    assert runner.ensemble_passes == 1
    assert runner._resolve_secondary_llm() is None
    # A single-pass run must not pay for a manifest section it cannot fill.
    from vulnagent.benchmark.course_vulngym_batch import EntryResult

    empty = EntryResult(
        entry_id="e1", report_id="R1", project="p", repo_url="u", commit="c",
        findings=[], n_ranked=0, top_files=[], model_raw="", model_error=None,
        model_picks={}, decision_trace=[], snapshot=None,
    )
    assert runner._ensemble_usage_summary([empty])["passes"] == 1
    assert runner._ensemble_usage_summary([empty])["routes"] == []

    with pytest.raises(ValueError):
        CourseVulnGymBatchRunner(
            vendor_dir=tmp_path, out_dir=tmp_path / "o2",
            use_model=False, ensemble_passes=0,
        )


def test_manifest_ensemble_usage_splits_by_pass_and_model(tmp_path: Path) -> None:
    """Per-pass attribution must survive the aggregation into ``manifest.json``."""
    from vulnagent.benchmark.course_vulngym_batch import (
        CourseVulnGymBatchRunner,
        EntryResult,
    )

    trace = {
        "interactive_code_browser": {
            "ensemble": {
                "passes": 2,
                "secondary_model": "qwen3.8-27b",
                "route_usage": [
                    {
                        "agent_id": "bottom_up_sink", "route": "bottom_up_sink",
                        "model": "deepseek-v4-flash", "pass": 1, "status": "ok",
                        "turns_executed": 4, "calls": 3, "prompt_tokens": 900,
                        "cached_prompt_tokens": 600, "completion_tokens": 90,
                        "total_tokens": 990, "cost": 0.03,
                        "cost_is_estimate": True,
                    },
                    {
                        "agent_id": "bottom_up_sink#p2", "route": "bottom_up_sink",
                        "model": "qwen3.8-27b", "pass": 2, "status": "ok",
                        "turns_executed": 3, "calls": 2, "prompt_tokens": 400,
                        "cached_prompt_tokens": 100, "completion_tokens": 40,
                        "total_tokens": 440, "cost": 0.02,
                        "cost_is_estimate": True,
                    },
                ],
                "pass_usage": [
                    {
                        "pass": 1, "models": ["deepseek-v4-flash"], "calls": 3,
                        "prompt_tokens": 900, "cached_prompt_tokens": 600,
                        "completion_tokens": 90, "cost": 0.03,
                        "degraded_routes": [], "findings": 2,
                    },
                    {
                        "pass": 2, "models": ["qwen3.8-27b"], "calls": 2,
                        "prompt_tokens": 400, "cached_prompt_tokens": 100,
                        "completion_tokens": 40, "cost": 0.02,
                        "degraded_routes": [], "findings": 1,
                    },
                ],
            },
        },
    }
    result = EntryResult(
        entry_id="e1", report_id="R1", project="p", repo_url="u", commit="c",
        findings=[], n_ranked=0, top_files=[], model_raw="", model_error=None,
        model_picks={}, decision_trace=[trace], snapshot=None,
    )
    summary = CourseVulnGymBatchRunner._ensemble_usage_summary([result])
    assert summary["passes"] == 2
    assert summary["models"] == ["deepseek-v4-flash", "qwen3.8-27b"]
    assert [row["pass"] for row in summary["routes"]] == [1, 2]
    assert summary["pass_usage"][0]["cost"] == pytest.approx(0.03)
    assert summary["pass_usage"][1]["cost"] == pytest.approx(0.02)
    assert sum(row["cost"] for row in summary["routes"]) == pytest.approx(0.05)
    assert sum(row["prompt_tokens"] for row in summary["routes"]) == 1300


def test_ast_anchor_companions_reanchor_entry_and_sink(tmp_path: Path) -> None:
    """Entry mid-body and sink on a wrapper line get bounded precise companions."""
    (tmp_path / "svc.py").write_text(
        "import subprocess\n"
        "\n"
        "@router.post('/run')\n"
        "def run_handler(req):\n"
        "    value = req.value\n"
        "    first = prepare(value)\n"
        "    second = validate(first)\n"
        "    third = normalize(second)\n"
        "    fourth = coerce(third)\n"
        "    counted = tally(fourth)\n"
        "    return subprocess.run(counted, shell=True)\n",
        encoding="utf-8",
    )
    browser = WorkspaceCodeBrowser(tmp_path)
    lines = (tmp_path / "svc.py").read_text(encoding="utf-8").splitlines()
    symbols = extract_symbol_outline("svc.py", lines, max_symbols=100)

    # Entry reported mid-body (line 10), sink reported on a wrapper line (6).
    companions = ast_anchor_companions(
        browser, symbols, "svc.py", 10, "svc.py", 6, sink_symbols=symbols,
    )
    tags = {comp["tag"] for comp in companions}
    assert "ast_entry_anchor" in tags, "entry mid-body must be re-anchored to the declaration"
    entry_comp = next(c for c in companions if c["tag"] == "ast_entry_anchor")
    assert entry_comp["entry_line"] == 3, "the route decorator is the entry anchor"
    assert entry_comp["sink_line"] == 6
    # The real sink is the subprocess call on line 11, not the wrapper on line 6.
    assert "ast_sink_anchor" in tags
    sink_comp = next(c for c in companions if c["tag"] == "ast_sink_anchor")
    assert sink_comp["sink_line"] == 11

    # An already-exact pair produces no companion, so nothing is inflated.
    exact = ast_anchor_companions(
        browser, symbols, "svc.py", 3, "svc.py", 11, sink_symbols=symbols,
    )
    assert exact == []
    # And the helper is hard-bounded.
    assert len(companions) <= 2