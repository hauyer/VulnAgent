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
        self.with_model_calls: list[tuple[str, float | None]] = []

    def ensure_task_scope(self, name: str) -> str:
        self.ensured.append(str(name))
        return str(name)

    def report_snapshot(self):
        return {"unresolved": []}


class _FakeLLM:
    def __init__(self, model: str, ledger: _Ledger) -> None:
        self.model = model
        self.spend_ledger = ledger

    def with_model(self, model: str, *,
                   timeout_seconds: float | None = None) -> "_FakeLLM":
        self.spend_ledger.with_model_calls.append((model, timeout_seconds))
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
        planner_round=4, planner_timeout_seconds=120.0,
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
            payload = state.get("stress_payload") or {
                "schema": "patch-stress/2", "status": "clean",
                "variants_total": 24, "semantic_variants_total": 9,
                "crash_kind": "buffer-overflow",
            }
            payload = dict(payload)
            return SimpleNamespace(
                status=str(payload.get("status", "clean")),
                as_dict=lambda: dict(payload))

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
            factory = state.get("outcome_factory")
            if factory is not None:
                outcome = factory(index, sha)
                state["validator_outcomes"].append(outcome)
                return outcome
            verified = index >= state.get("fail_first", 0)
            reasons = [] if verified else ["regression_gate_failed"]
            outcome = SimpleNamespace(
                applied=True, patched_build_sha256=sha,
                vuln_build_sha256="a" * 64, poc_exit_code_after=0,
                ft_baseline=500, ft_fixed=500 if verified else 400,
                fix_validated=verified, verified=verified,
                leak_check_status="clean", semantic_audit={},
                reasons=reasons, notes="", certificate_path="",
                certificate={}, logs={},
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
                "request_options": kwargs.get("request_options"),
                "compact_context": kwargs.get("compact_context"),
            })
            state.setdefault("generator_kwargs", []).append({
                "round": round_index, **kwargs})
            if state.get("legacy_raises"):
                from vulnagent.llm.spend_ledger import SpendBlocked
                raise SpendBlocked(
                    str(state["legacy_raises"]), scope="task:test")
            await llm.generate("fake prompt")
            return SimpleNamespace(
                diff_text=(
                    f"--- a/code.c\n+++ b/code.c\n@@ -1 +1 @@\n"
                    f"-int x = 1;\n+int x = {round_index + 1};\n"),
                note="fake legacy")

    class _FakeInvestigatorGenerator:
        def __init__(self, source_root, work_root, *, browser=None,
                     harness_files=(), build_files=(),
                     runtime=None, runtime_poc="", max_steps=12,
                     planner_llm=None) -> None:
            self.source_root = source_root
            self.work_root = work_root
            self.browser = browser
            self.harness_files = tuple(harness_files or ())
            self.build_files = tuple(build_files or ())
            self.runtime = runtime
            self.runtime_poc = runtime_poc
            self.max_steps = max_steps
            self.planner_llm = planner_llm
            self.last_round_metrics: dict = {}

        async def generate_llm_diff(self, *, llm, round_index: int, **kwargs):
            state["generator_calls"].append({
                "arm": "investigator", "round": round_index,
                "model": getattr(llm, "model", ""),
                "request_options": kwargs.get("request_options"),
                "compact_context": kwargs.get("compact_context"),
            })
            state.setdefault("generator_kwargs", []).append({
                "round": round_index, **kwargs})
            state.setdefault("investigator_planner_models", []).append(
                getattr(self.planner_llm, "model", "")
                if self.planner_llm else "")
            if state.get("investigator_returns_refusal"):
                self.last_round_metrics = {
                    "llm_calls": {
                        "explorer": 0, "planner": 0, "total": 0,
                        "by_model": {}},
                    "round": round_index, "status": "refused",
                }
                return SimpleNamespace(
                    diff_text="", note="INVESTIGATOR_ROUND refused",
                    refusal=dict(state["investigator_returns_refusal"]))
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


def test_planner_model_only_used_in_round4_with_compact_low_effort(
        monkeypatch, tmp_path: Path) -> None:
    state: dict = {"fail_first": 3}
    loop, state = _install_fakes(monkeypatch, tmp_path, state=state)
    args = _base_args(
        tmp_path, arm="investigator", generator="investigator",
        max_rounds=4, planner_model="deep")
    rc = asyncio.run(loop.main_async(args))
    assert rc == 0
    summary = json.loads(
        (Path(args.out_dir) / "summary.json").read_text(encoding="utf-8"))
    assert summary["model_routing"] == {
        "explorer": "deepseek-v4-flash",
        "planner": "deepseek-v4.1-flash",
        "fast_rounds": "1-3",
        "deep_rounds": "4+",
        "deep_context": "compact_6k",
        "round2_repair": "explorer",
    }
    assert summary["explorer_model"] == "deepseek-v4-flash"
    assert summary["planner_model"] == "deepseek-v4.1-flash"
    assert summary["planner_round"] == 4
    assert summary["planner_request_options"]["reasoning_effort"] == "low"
    assert summary["planner_request_options"]["max_tokens"] == 6144
    assert summary["planner_request_options"]["timeout_seconds"] == 120.0
    assert ("deepseek-v4.1-flash", 120.0) in state["ledger"].with_model_calls
    assert len(summary["rounds"]) == 4
    first, second, third, fourth = summary["rounds"]
    for item in (first, second, third):
        assert item["round_model"] == "deepseek-v4-flash"
        assert item["round_model_role"] == "explorer"
        assert item["context_mode"] == "full"
        assert item["request_options"] == {}
        assert item["llm_calls"]["by_model"] == {"deepseek-v4-flash": 1}
    assert fourth["round_model"] == "deepseek-v4.1-flash"
    assert fourth["round_model_role"] == "planner_repair"
    assert fourth["context_mode"] == "compact_deep"
    assert fourth["request_options"] == {
        "max_tokens": 6144, "reasoning_effort": "low",
        "timeout_seconds": 120.0}
    assert fourth["prompt_chars"] <= 24000
    assert fourth["llm_calls"]["by_model"]["deepseek-v4.1-flash"] == 2
    assert state["investigator_planner_models"] == [
        "", "", "", "deepseek-v4.1-flash"]
    assert [item["model"] for item in state["generator_calls"]] == [
        "deepseek-v4-flash", "deepseek-v4-flash", "deepseek-v4-flash",
        "deepseek-v4.1-flash"]
    fourth_kwargs = [item for item in state["generator_kwargs"]
                     if item["round"] == 4][-1]
    assert fourth_kwargs["compact_context"] is True
    assert fourth_kwargs["request_options"] == {
        "max_tokens": 6144, "reasoning_effort": "low",
        "timeout_seconds": 120.0}


def test_generate_llm_diff_propagates_spend_blocked() -> None:
    from vulnagent.llm.spend_ledger import SpendBlocked
    from vulnagent.verification.patch_generator import PatchGenerator

    class _BlockedLLM:
        def __init__(self) -> None:
            self.calls = 0

        async def generate(self, _prompt: str, **_kwargs):
            self.calls += 1
            raise SpendBlocked("usage_unresolved", scope="task:test")

    llm = _BlockedLLM()
    with pytest.raises(SpendBlocked):
        asyncio.run(PatchGenerator(mock=False).generate_llm_diff(
            llm=llm, project="demo", root_cause="heap-buffer-overflow",
            crash_log="log", source_context="ctx"))
    # It must stop at the first refusal, not retry the other bound variants.
    assert llm.calls == 1


def test_legacy_spend_blocked_is_recorded_as_refused_and_terminates(
        monkeypatch, tmp_path: Path) -> None:
    state: dict = {"legacy_raises": "usage_unresolved"}
    loop, state = _install_fakes(monkeypatch, tmp_path, state=state)
    args = _base_args(
        tmp_path, arm="legacy-refused", generator="legacy",
        max_rounds=4, planner_model="deep")
    rc = asyncio.run(loop.main_async(args))
    assert rc == 2
    summary = json.loads(
        (Path(args.out_dir) / "summary.json").read_text(encoding="utf-8"))
    assert summary["status"] == "refused"
    assert summary["refusal_code"] == "usage_unresolved"
    assert summary["refusal"]["sent"] is False
    assert len(summary["rounds"]) == 1
    assert summary["rounds"][0]["status"] == "refused"
    assert summary["rounds"][0]["refusal_code"] == "usage_unresolved"
    assert state["validator_outcomes"] == []
    assert len(state["generator_calls"]) == 1


def test_investigator_refusal_is_recorded_and_terminates(
        monkeypatch, tmp_path: Path) -> None:
    state: dict = {
        "investigator_returns_refusal": {
            "code": "budget_exhausted",
            "reason": "quota_missing_or_exhausted",
            "scope": "task:test",
            "sent": False,
        },
    }
    loop, state = _install_fakes(monkeypatch, tmp_path, state=state)
    args = _base_args(
        tmp_path, arm="inv-refused", generator="investigator",
        max_rounds=4, planner_model="deep")
    rc = asyncio.run(loop.main_async(args))
    assert rc == 2
    summary = json.loads(
        (Path(args.out_dir) / "summary.json").read_text(encoding="utf-8"))
    assert summary["status"] == "refused"
    assert summary["refusal_code"] == "budget_exhausted"
    assert len(summary["rounds"]) == 1
    assert summary["rounds"][0]["status"] == "refused"
    assert state["validator_outcomes"] == []


def test_investigator_generator_preserves_refusal_on_patch_result(
        monkeypatch, tmp_path: Path) -> None:
    from vulnagent.verification import patch_investigator

    class _RefusingAgent:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def run(self, _task: str) -> dict:
            return {
                "schema": "patch-investigation/1",
                "status": "refused",
                "steps": 1,
                "refusal": {
                    "code": "remote_denied",
                    "reason": "model_calls_disabled",
                    "sent": False,
                },
                "llm_calls": {
                    "explorer": 0, "planner": 0, "total": 0,
                    "by_model": {},
                },
            }

    monkeypatch.setattr(
        patch_investigator, "PatchInvestigationAgent", _RefusingAgent)
    generator = patch_investigator.InvestigatorPatchGenerator(
        tmp_path, tmp_path / "work")
    result = asyncio.run(generator.generate_llm_diff(
        llm=SimpleNamespace(model="deepseek-v4-flash"),
        project="demo", root_cause="x", crash_log="", source_context=""))
    assert result.diff_text == ""
    assert result.refusal["code"] == "remote_denied"
    assert "refusal_code=remote_denied" in result.note
    assert generator.last_round_metrics["status"] == "refused"
    assert generator.last_round_metrics["refusal_code"] == "remote_denied"


def test_feedback_for_leak_includes_allocation_stack(tmp_path: Path) -> None:
    loop = _load_loop_module()
    leak_log = tmp_path / "leak_poc.log"
    leak_log.write_text(
        "==1==ERROR: LeakSanitizer: detected memory leaks\n\n"
        "Direct leak of 32 byte(s) in 1 object(s) allocated from:\n"
        + "".join(
            f"    #{i} 0x1000 in leak_frame_{i} /src/demo/code.c:{10 + i}\n"
            for i in range(8))
        + "SUMMARY: LeakSanitizer: 32 byte(s) leaked\n",
        encoding="utf-8")
    outcome = SimpleNamespace(
        reasons=["leak_detected"], logs={"leak_poc": str(leak_log)},
        applied=True, ft_baseline=100, ft_fixed=100)
    text = loop.feedback_for(outcome)
    assert "Direct leak of 32 byte(s)" in text
    assert "leak_frame_0" in text and "leak_frame_4" in text
    assert "leak_frame_5" in text
    assert "leak_frame_6" not in text
    assert "never delete or weaken an existing free()" in text


def test_feedback_for_regression_collapse_has_ft_and_precise_guard() -> None:
    loop = _load_loop_module()
    outcome = SimpleNamespace(
        reasons=["regression_gate_failed"], logs={}, applied=True,
        ft_baseline=633, ft_fixed=175, certificate={})
    text = loop.feedback_for(
        outcome, patch_diff="--- a/src/x.c\n+++ b/src/x.c\n-if (ok) parse()\n")
    assert "633 -> 175" in text
    assert "Do NOT suppress coverage by early-returning" in text
    assert "out-of-bounds/underflow" in text
    assert "REBASE TO THE ORIGINAL BASELINE" in text
    assert "do NOT stack another edit" in text
    assert "--- a/src/x.c" in text


def test_stress_failure_stack_is_injected_into_next_round(
        monkeypatch, tmp_path: Path) -> None:
    stress_error = (
        "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0\n"
        + "".join(
            f"    #{i} 0x1234 in frame_{i} /src/libplist/src/jplist.c:{100 + i}\n"
            for i in range(8))
        + "SUMMARY: AddressSanitizer: SEGV\n")
    layer_b_error = (
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n"
        + "".join(
            f"    #{i} 0x9999 in plist_new_key /src/libplist/src/plist.c:{200 + i}\n"
            for i in range(7))
        + "SUMMARY: AddressSanitizer: heap-buffer-overflow\n")

    def outcome_factory(_index: int, sha: str) -> SimpleNamespace:
        return SimpleNamespace(
            applied=True, patched_build_sha256=sha,
            vuln_build_sha256="a" * 64, poc_exit_code_after=0,
            ft_baseline=633, ft_fixed=633, fix_validated=True, verified=True,
            leak_check_status="clean", semantic_audit={}, reasons=[],
            notes="", certificate_path="", certificate={}, logs={})

    state: dict = {
        "stress_payload": {
            "schema": "patch-stress/2",
            "status": "bandaid_patch_bypassed",
            "variants_total": 24, "variants_crashed": 1,
            "semantic_variants_total": 9,
            "crash_kind": "buffer-overflow",
            "bypassed_variants": [{
                "name": "sem-len32@0=0x00000000",
                "source": "semantic:buffer-overflow",
                "sha256": "f" * 64, "bytes": 128, "rc": -11,
                "poc_path": "/tmp/crash.bin", "log_tail": stress_error,
            }],
            "layer_b": {
                "rc": 1, "crashed": True, "seconds": 30.0, "corpus": 24,
                "log_tail": layer_b_error,
            },
        },
        "outcome_factory": outcome_factory,
    }
    loop, state = _install_fakes(monkeypatch, tmp_path, state=state)
    args = _base_args(
        tmp_path, arm="stress-feedback", generator="investigator",
        max_rounds=2, planner_model="deep")
    asyncio.run(loop.main_async(args))
    round2_kwargs = [item for item in state["generator_kwargs"]
                     if item["round"] == 2][-1]
    feedback = round2_kwargs["prior_observation"]
    assert "name=sem-len32@0=0x00000000" in feedback
    assert "source=semantic:buffer-overflow" in feedback
    assert "bytes=128" in feedback
    assert "ERROR: AddressSanitizer: SEGV" in feedback
    assert "frame_0" in feedback and "frame_4" in feedback
    assert "frame_5" not in feedback
    assert "Layer B ERROR + top 8 frames" in feedback
    assert "plist_new_key" in feedback
    assert round2_kwargs.get("require_probe") is False


def test_regression_ft_collapse_is_injected_into_next_round(
        monkeypatch, tmp_path: Path) -> None:
    calls = {"n": 0}

    def outcome_factory(_index: int, sha: str) -> SimpleNamespace:
        calls["n"] += 1
        first = calls["n"] == 1
        return SimpleNamespace(
            applied=True, patched_build_sha256=sha,
            vuln_build_sha256="a" * 64,
            poc_exit_code_after=0 if first else 0,
            ft_baseline=633, ft_fixed=175 if first else 633,
            fix_validated=not first, verified=not first,
            leak_check_status="clean", semantic_audit={},
            reasons=["regression_gate_failed"] if first else [],
            notes="", certificate_path="", certificate={}, logs={})

    state: dict = {"outcome_factory": outcome_factory}
    loop, state = _install_fakes(monkeypatch, tmp_path, state=state)
    args = _base_args(
        tmp_path, arm="ft-feedback", generator="investigator",
        max_rounds=2, planner_model="deep")
    asyncio.run(loop.main_async(args))
    round2_kwargs = [item for item in state["generator_kwargs"]
                     if item["round"] == 2][-1]
    feedback = round2_kwargs["prior_observation"]
    assert "633 -> 175" in feedback
    assert "FUNCTIONAL COLLAPSE" in feedback
    assert "Do NOT suppress coverage by early-returning" in feedback
    assert "out-of-bounds/underflow" in feedback
    assert "REBASE TO THE ORIGINAL BASELINE" in feedback


def test_resolve_model_alias_keeps_literal_names() -> None:
    loop = _load_loop_module()
    assert loop.resolve_model_alias("fast") == "deepseek-v4-flash"
    assert loop.resolve_model_alias("deep") == "deepseek-v4.1-flash"
    assert loop.resolve_model_alias("custom/model") == "custom/model"
    assert loop.resolve_model_alias("") == ""


def test_tar_export_replaces_read_only_partial_docker_cp(
        monkeypatch, tmp_path: Path) -> None:
    import io
    import tarfile

    loop = _load_loop_module()
    out_root = tmp_path / "out"
    target = out_root / "source" / "ndpi"
    stale = target / ".git" / "objects" / "pack" / "stale.pack"
    stale.parent.mkdir(parents=True)
    stale.write_bytes(b"stale")
    stale.chmod(0o444)
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tf:
        payload = b"int main(void) { return 0; }\n"
        info = tarfile.TarInfo("ndpi/example/demo.c")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    archive_bytes = archive.getvalue()
    calls: list[list[str]] = []

    def fake_run(argv, **_kwargs):
        argv = list(argv)
        calls.append(argv)
        if argv[:2] == ["docker", "create"]:
            return SimpleNamespace(returncode=0, stdout="cid\n", stderr="")
        if argv[:2] == ["docker", "cp"]:
            partial = target / ".git" / "objects" / "pack" / "partial.pack"
            partial.parent.mkdir(parents=True, exist_ok=True)
            partial.write_bytes(b"partial")
            partial.chmod(0o444)
            return SimpleNamespace(returncode=1, stdout="", stderr="symlink denied")
        if argv[:2] == ["docker", "run"]:
            return SimpleNamespace(returncode=0, stdout=archive_bytes, stderr=b"")
        if argv[:2] == ["docker", "rm"]:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        raise AssertionError(argv)

    monkeypatch.setattr(loop.subprocess, "run", fake_run)
    exported = loop.export_source_tree("img", "ndpi", out_root)
    assert (exported / "example" / "demo.c").read_bytes().startswith(b"int main")
    assert not stale.exists()
    assert not (target / ".git" / "objects" / "pack" / "partial.pack").exists()
    assert (out_root / "source" / ".ndpi.export-complete").is_file()
    creates = len([call for call in calls if call[:2] == ["docker", "create"]])
    assert loop.export_source_tree("img", "ndpi", out_root) == exported
    assert len([call for call in calls if call[:2] == ["docker", "create"]]) == creates