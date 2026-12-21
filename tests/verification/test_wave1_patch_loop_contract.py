"""Wave 1 offline contracts for run_patch_loop arms, guards and 70/30 routing."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.verification import arvo_behavior_baseline
from vulnagent.sandbox import warm_arvo_container
from vulnagent.verification import patch_investigator
from vulnagent.verification import patch_stress_tester


def _load_loop_module():
    path = Path(__file__).resolve().parents[2] / "experiments" / "run_patch_loop.py"
    name = "run_patch_loop_wave1_contract"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class _Ledger:
    def __init__(self) -> None:
        self.ensured: list[str] = []

    def ensure_task_scope(self, name: str) -> str:
        self.ensured.append(str(name))
        return str(name)


class _FakeLLM:
    def __init__(self, model: str, ledger: _Ledger) -> None:
        self.model = model
        self.spend_ledger = ledger

    def with_model(self, model: str) -> "_FakeLLM":
        return _FakeLLM(model, self.spend_ledger)

    async def generate(self, _prompt: str, **_kwargs):
        return SimpleNamespace(text="fake diff")


class _FakeRouter:
    def __init__(self, ledger: _Ledger) -> None:
        self.ledger = ledger

    def get(self, provider: str) -> _FakeLLM:
        if provider == "escalation":
            raise RuntimeError("not configured")
        return _FakeLLM("deepseek-v4-flash", self.ledger)


def _base_args(tmp_path: Path, *, arm: str, generator: str,
               max_rounds: int = 1, planner_model: str = "deep"):
    crash = tmp_path / "crash.log"
    crash.write_text(
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n"
        "#0 0x1 in read_one /src/demo/code.c:3\n",
        encoding="utf-8")
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"POC")
    corpus = tmp_path / "corpus"
    corpus.mkdir(exist_ok=True)
    (corpus / "seed0").write_bytes(b"seed")
    assets = tmp_path / "assets"
    assets.mkdir(exist_ok=True)
    (assets / "seed0").write_bytes(b"seed")
    return SimpleNamespace(
        task="arvo:1", project="demo", image="n132/arvo:1-vul",
        fuzzer="fuzz_demo", poc=str(poc), corpus=str(corpus),
        crash_log=str(crash), crash_frame="/src/demo/code.c:3",
        root_cause="heap-buffer-overflow", extra_frame=[],
        auto_frames=0, context_symbol=[], out_dir=str(tmp_path / arm),
        max_rounds=max_rounds, generator=generator, arm=arm,
        provider="deepseek", model="fast", planner_model=planner_model,
        escalation_model="", escalation_base_url="", escalation_api_key="",
        escalation_rounds=0, escalation_max_output_tokens=12288,
        runtime_probe=True, stress_gate=True, stress_fuzz_seconds=1.0,
        stress_variants=24, stress_timeout=10.0, behavior_receipts=True,
        baseline_dir="", baseline_local_dir=str(assets),
        baseline_suffix=[".bin"], baseline_samples=2,
        investigator_steps=10,
    )


def _install_fakes(monkeypatch, tmp_path: Path, *, state: dict):
    loop = _load_loop_module()
    ledger = _Ledger()
    router = _FakeRouter(ledger)
    state.update({
        "ledger": ledger, "select_calls": [], "freeze_calls": [],
        "reader_calls": [], "apply_calls": [], "publish_calls": [],
        "warm_kwargs": [], "stress_kwargs": [], "stress_run_calls": [],
        "adapter_kwargs": [], "export_calls": [], "validator_outcomes": [],
        "observations": [], "generator_calls": [], "build_shas": [],
    })

    class _FakeWarm:
        def __init__(self, **kwargs) -> None:
            self.kwargs = kwargs
            state["warm_kwargs"].append(kwargs)
            self.reset_calls = 0
            self.snapshot_calls = 0

        def start(self):
            return self

        def binary_sha256(self) -> str:
            return "a" * 64

        def snapshot_src(self) -> str:
            self.snapshot_calls += 1
            return "snapshot"

        def reset_src(self):
            self.reset_calls += 1
            return SimpleNamespace(rc=0)

    class _FakeStress:
        def __init__(self, warm, **kwargs) -> None:
            state["stress_kwargs"].append(kwargs)
            self.warm = warm

        def run(self, patch_text: str, apply_patch: bool = True):
            state["stress_run_calls"].append(
                {"patch_text": patch_text, "apply_patch": apply_patch})
            payload = {
                "schema": "patch-stress/2", "status": "clean",
                "variants_total": 24, "semantic_variants_total": 9,
                "crash_kind": "buffer-overflow",
            }
            return SimpleNamespace(status="clean", as_dict=lambda: payload)

    class _FakeSuite:
        def __init__(self, root: Path) -> None:
            self.root = root
            self.ft_baseline = 500
            self.samples = [SimpleNamespace(name="seed0")]

        def as_dict(self) -> dict:
            return {"ft_baseline": 500,
                    "samples": [{"name": "seed0"}],
                    "root": str(self.root)}

    suite_root = tmp_path / "suite"
    suite_root.mkdir(exist_ok=True)
    (suite_root / "seed0").write_bytes(b"seed")
    suite = _FakeSuite(suite_root)
    commitment = SimpleNamespace(suite_sha256="c" * 64)
    reader_token = object()

    def fake_candidate_files(assets, *, suffixes=(), limit=60):
        state["select_calls"].append({"stage": "candidates"})
        return [Path(assets) / "seed0"]

    def fake_select(**kwargs):
        state["select_calls"].append(kwargs)
        return suite

    def fake_freeze(**kwargs):
        state["freeze_calls"].append(kwargs)
        return commitment

    def fake_reader(root):
        state["reader_calls"].append(Path(root))
        return reader_token

    def fake_apply(warm, patch_text):
        count = len(state["build_shas"]) + 1
        sha = ("b" * 63) + str(count)
        state["build_shas"].append(sha)
        state["apply_calls"].append(patch_text)
        return {
            "status": "ok", "apply_rc": 0, "compile_rc": 0,
            "apply_output": "apply ok", "compile_output": "compile ok",
            "patched_build_sha256": sha,
        }

    def fake_publish(**kwargs):
        state["publish_calls"].append(kwargs)
        return None

    def fake_runner(warm, suite, *, work_prefix=""):
        state["runner_prefixes"] = state.get("runner_prefixes", []) + [
            work_prefix]
        return lambda *args, **kwargs: None

    class _FakeAdapter:
        def __init__(self, **kwargs) -> None:
            self.kwargs = kwargs
            state["adapter_kwargs"].append(kwargs)

        async def verify_and_patch(self, request, context):
            index = len(state["validator_outcomes"])
            sha = state["build_shas"][-1]
            verified = index >= state.get("fail_first", 0)
            reasons = [] if verified else ["regression_gate_failed"]
            outcome = SimpleNamespace(
                applied=True, patched_build_sha256=sha,
                vuln_build_sha256="a" * 64, poc_exit_code_after=0,
                ft_baseline=500, ft_fixed=500 if verified else 400,
                fix_validated=verified, verified=verified,
                leak_check_status="clean", semantic_audit={},
                reasons=reasons, notes="", certificate_path="",
                certificate={},
            )
            state["validator_outcomes"].append(outcome)
            return outcome

    class _FakeLegacyGenerator:
        def __init__(self, *args, **kwargs) -> None:
            self.args = args
            self.kwargs = kwargs

        async def generate_llm_diff(self, *, llm, round_index: int, **kwargs):
            state["generator_calls"].append({
                "arm": "legacy", "round": round_index,
                "model": getattr(llm, "model", ""),
            })
            await llm.generate("fake prompt")
            return SimpleNamespace(
                diff_text=(
                    f"--- a/code.c\n+++ b/code.c\n@@ -1 +1 @@\n"
                    f"-int x = 1;\n+int x = {round_index + 1};\n"),
                note="fake legacy")

    class _FakeInvestigatorGenerator:
        def __init__(self, source_root, work_root, *, browser=None,
                     runtime=None, runtime_poc="", max_steps=12,
                     planner_llm=None) -> None:
            self.source_root = source_root
            self.work_root = work_root
            self.browser = browser
            self.runtime = runtime
            self.runtime_poc = runtime_poc
            self.max_steps = max_steps
            self.planner_llm = planner_llm
            self.last_round_metrics: dict = {}
            state.setdefault("investigator_planner_models", []).append(
                getattr(planner_llm, "model", "") if planner_llm else "")

        async def generate_llm_diff(self, *, llm, round_index: int, **kwargs):
            state["generator_calls"].append({
                "arm": "investigator", "round": round_index,
                "model": getattr(llm, "model", ""),
            })
            explorer_model = str(getattr(llm, "model", "") or "")
            planner_model = (
                str(getattr(self.planner_llm, "model", "") or "")
                if self.planner_llm is not None else "")
            by_model: dict[str, int] = {}
            if explorer_model:
                by_model[explorer_model] = 1
            if planner_model:
                by_model[planner_model] = by_model.get(planner_model, 0) + 1
            self.last_round_metrics = {
                "llm_calls": {
                    "explorer": 1, "planner": 1 if planner_model else 0,
                    "total": 1 + (1 if planner_model else 0),
                    "by_model": by_model,
                },
                "round": round_index, "status": "ok",
            }
            return SimpleNamespace(
                diff_text=(
                    f"--- a/code.c\n+++ b/code.c\n@@ -1 +1 @@\n"
                    f"-int x = 1;\n+int x = {10 + round_index};\n"),
                note="fake investigator")

    monkeypatch.setattr(loop, "get_settings", lambda: SimpleNamespace())
    from vulnagent.llm import router as router_module
    monkeypatch.setattr(
        router_module.LLMRouter, "from_settings",
        staticmethod(lambda settings: router))
    monkeypatch.setattr(loop, "build_source_context", lambda *a, **k: "stub source")
    monkeypatch.setattr(
        loop, "export_source_tree",
        lambda image, project, out_root: (
            state["export_calls"].append((image, project)),
            (Path(out_root) / "source" / project).mkdir(
                parents=True, exist_ok=True) or (
                Path(out_root) / "source" / project))[1])
    monkeypatch.setattr(loop, "anchor_diff", lambda diff, image, project: diff)
    monkeypatch.setattr(loop, "PatchGenerator", _FakeLegacyGenerator)
    monkeypatch.setattr(
        loop, "ContainerPatchVerificationAdapter", _FakeAdapter)
    monkeypatch.setattr(
        warm_arvo_container, "WarmArvoContainer", _FakeWarm)
    monkeypatch.setattr(
        patch_stress_tester, "PatchStressTester", _FakeStress)
    monkeypatch.setattr(
        patch_investigator, "InvestigatorPatchGenerator",
        _FakeInvestigatorGenerator)
    monkeypatch.setattr(
        arvo_behavior_baseline, "candidate_files", fake_candidate_files)
    monkeypatch.setattr(
        arvo_behavior_baseline, "select_clean_suite", fake_select)
    monkeypatch.setattr(arvo_behavior_baseline, "freeze_suite", fake_freeze)
    monkeypatch.setattr(arvo_behavior_baseline, "reader_for", fake_reader)
    monkeypatch.setattr(
        arvo_behavior_baseline, "apply_and_build", fake_apply)
    monkeypatch.setattr(
        arvo_behavior_baseline, "publish_observations", fake_publish)
    monkeypatch.setattr(
        arvo_behavior_baseline, "warm_suite_runner", fake_runner)
    state["suite_root"] = suite_root
    state["reader_token"] = reader_token
    state["loop"] = loop
    return loop, state


def test_legacy_and_investigator_arms_share_guards_with_isolated_scopes(
        monkeypatch, tmp_path: Path) -> None:
    state: dict = {}
    loop, state = _install_fakes(monkeypatch, tmp_path, state=state)
    scopes: list[str] = []
    summaries: dict[str, dict] = {}
    for arm, generator in (("legacy", "legacy"),
                           ("investigator", "investigator")):
        before_select = len(state["select_calls"])
        before_apply = len(state["apply_calls"])
        before_publish = len(state["publish_calls"])
        before_stress = len(state["stress_run_calls"])
        before_adapter = len(state["adapter_kwargs"])
        before_export = len(state["export_calls"])
        args = _base_args(tmp_path, arm=arm, generator=generator)
        rc = asyncio.run(loop.main_async(args))
        assert rc == 0
        summary = json.loads(
            (Path(args.out_dir) / "summary.json").read_text(encoding="utf-8"))
        summaries[arm] = summary
        scope = summary["task_scope"]
        assert scope.startswith(f"arvo:1:{arm}:patch-loop-")
        assert scope in state["ledger"].ensured
        scopes.append(scope)
        # Shared warm suite and T0-T4 receipt machinery on both arms.
        assert len(state["select_calls"]) > before_select
        assert len(state["freeze_calls"]) >= 1
        assert len(state["reader_calls"]) >= 1
        assert len(state["apply_calls"]) > before_apply
        assert len(state["publish_calls"]) > before_publish
        assert summary["rounds"][0]["behavior_receipt"]["status"] == "published"
        # Both arms actually built the warm container over the same clean suite
        # and ran the stress gate on the cleared PoC.
        assert len(state["export_calls"]) > before_export
        warm_kwargs = state["warm_kwargs"][-1]
        assert Path(warm_kwargs["corpus_dir"]) == state["suite_root"]
        assert len(state["stress_run_calls"]) > before_stress
        assert summary["rounds"][0]["stress"]["status"] == "clean"
        # Shared port receives the read-only behavior receipt reader.
        adapter_kwargs = state["adapter_kwargs"][-1]
        assert adapter_kwargs["behavior_reader"] is state["reader_token"]
        assert adapter_kwargs["require_observation_bundle"] is True
        assert isinstance(state["stress_kwargs"][-1].get("crash_log"), str)
    assert len(set(scopes)) == 2
    assert summaries["legacy"]["generator"] == "legacy"
    assert summaries["investigator"]["generator"] == "investigator"


def test_planner_model_routes_final_submit_and_round2_repair(
        monkeypatch, tmp_path: Path) -> None:
    state: dict = {"fail_first": 1}
    loop, state = _install_fakes(monkeypatch, tmp_path, state=state)
    args = _base_args(
        tmp_path, arm="investigator", generator="investigator",
        max_rounds=2, planner_model="deep")
    rc = asyncio.run(loop.main_async(args))
    assert rc == 0
    summary = json.loads(
        (Path(args.out_dir) / "summary.json").read_text(encoding="utf-8"))
    assert summary["model_routing"] == {
        "explorer": "deepseek-v4-flash",
        "planner": "deepseek-v4.1-flash",
        "round2_repair": "planner",
    }
    assert summary["explorer_model"] == "deepseek-v4-flash"
    assert summary["planner_model"] == "deepseek-v4.1-flash"
    assert len(summary["rounds"]) == 2
    first, second = summary["rounds"]
    assert first["round_model"] == "deepseek-v4-flash"
    assert first["round_model_role"] == "explorer"
    assert first["llm_calls"]["by_model"] == {
        "deepseek-v4-flash": 1, "deepseek-v4.1-flash": 1}
    assert second["round_model"] == "deepseek-v4.1-flash"
    assert second["round_model_role"] == "planner_repair"
    assert second["llm_calls"]["by_model"]["deepseek-v4.1-flash"] == 2
    # The investigator generator received the deep planner client, and round 2
    # ran the whole round on it.
    assert state["investigator_planner_models"] == ["deepseek-v4.1-flash"]
    assert [item["model"] for item in state["generator_calls"]] == [
        "deepseek-v4-flash", "deepseek-v4.1-flash"]


def test_resolve_model_alias_keeps_literal_names() -> None:
    loop = _load_loop_module()
    assert loop.resolve_model_alias("fast") == "deepseek-v4-flash"
    assert loop.resolve_model_alias("deep") == "deepseek-v4.1-flash"
    assert loop.resolve_model_alias("custom/model") == "custom/model"
    assert loop.resolve_model_alias("") == ""