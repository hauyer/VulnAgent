"""Stage ``harness`` (station 4.1 Batch B) unit tests.

Locks the two Batch-B invariants that touch model calls and the snapshot:

* generation requests go through the *injected* ledger, and only the summaries
  recorded inside this stage are referenced / consumed;
* the harness is frozen as an immutable ``harness-v0`` snapshot and the
  evidence binds that path, never the promoted ``workspace/harness`` view.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.automation.stages import harness_and_build as hb
from vulnagent.automation.stages.context import DiscoveryContext
from vulnagent.automation.stages.contracts import ModelLedgerHooks
from vulnagent.llm.policy import ModelPurpose


class _Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict, Path | None]] = []

    def __call__(self, stage, payload, path=None):
        self.calls.append((stage, payload, path))
        return SimpleNamespace(evidence_id=f"ev-{len(self.calls)}")


def _spec() -> SimpleNamespace:
    return SimpleNamespace(
        name="libarchive",
        source_snapshot_id="snap-1",
        entry_functions=[
            SimpleNamespace(name="archive_read_open", signature="int f()", header="a.h"),
        ],
        header_files=["a.h"],
    )


def _ctx(tmp_path: Path) -> DiscoveryContext:
    return DiscoveryContext(
        request=SimpleNamespace(task_id="task-harness"),
        workspace=tmp_path / "ws",
        metadata={"generate_harness": True},
        run_id="run-harness-0001",
        record=_Recorder(),
        stages={},
        spec=_spec(),
    )


def _hooks(*, available: bool = True, summaries: list | None = None, calls=None):
    seen = SimpleNamespace(refs=[], consumption=[], prompts=[])
    summaries = summaries if summaries is not None else []
    calls = calls if calls is not None else [0]

    def _generate(prompt, **kwargs):
        seen.prompts.append((prompt, kwargs))
        calls[0] += 1
        summaries.append({"call_id": f"call-{len(summaries)}"})
        return 'int LLVMFuzzerTestOneInput(void) { return 0; }'

    def _refs(items):
        seen.refs.append([item.get("call_id") for item in items])
        return [{"call_id": item.get("call_id")} for item in items]

    def _consumption(items, **kwargs):
        seen.consumption.append(([item.get("call_id") for item in items], kwargs))
        return SimpleNamespace(evidence_id="ev-harness-consumed")

    hooks = ModelLedgerHooks(
        generate=_generate,
        refs=_refs,
        consumption=_consumption,
        call_count=lambda: calls[0],
        model_available=lambda: (available, "" if available else "no model"),
        summaries=summaries,
    )
    return hooks, seen


class _FakeGenerator:
    """Stand-in for HarnessGenerator that still exercises the ledger adapter."""

    def __init__(self, spec, client=None, focus_symbols=(), excluded_symbols=(),
                 allow_model_generation=False):
        self.spec = spec
        self.client = client
        self.focus_symbols = tuple(focus_symbols)
        self.excluded_symbols = tuple(excluded_symbols)
        self.allow_model_generation = allow_model_generation
        self.text = ""
        if client is not None and allow_model_generation:
            available, _ = client.is_available()
            if available:
                self.text = client.generate("prompt", max_tokens=16)

    def generate(self):
        return SimpleNamespace(
            harness_c="#include <stdint.h>\nint LLVMFuzzerTestOneInput(void){return 0;}\n",
            build_sh="#!/bin/sh\necho build\n",
            build_cov_sh="#!/bin/sh\necho cov\n",
            build_fixed_sh="#!/bin/sh\necho fixed\n",
            dict_text='"AAAA"\n',
            generator="model:fake" if self.text else "template:fallback",
            degraded=False,
            degradation_reason=None,
            focused_mode=True,
            entry_candidates=[
                {"name": "archive_read_open", "confidence": "low",
                 "confidence_reason": "regex-only"},
            ],
        )


@pytest.fixture(autouse=True)
def _fake_generator(monkeypatch):
    monkeypatch.setattr(hb, "HarnessGenerator", _FakeGenerator)


def _prepare(ctx, hooks):
    return hb.prepare_harness(
        ctx,
        spec=ctx.spec,
        metadata=ctx.metadata,
        client=SimpleNamespace(
            is_available=hooks.model_available,
            calls=0,
        ),
        llm=SimpleNamespace(model="fake-model"),
        hooks=hooks,
        program_index_evidence=SimpleNamespace(evidence_id="ev-program-index"),
    )


def test_snapshot_is_immutable_and_promoted(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    hooks, seen = _hooks()

    outcome = _prepare(ctx, hooks)

    snapshot = ctx.workspace / "harness-v0"
    assert outcome.vdir == snapshot
    assert (snapshot / "libarchive_fuzzer.c").read_text(encoding="utf-8").startswith(
        "#include"
    )
    assert (snapshot / "harness_candidates.json").is_file()
    assert (ctx.workspace / "harness" / "build.sh").is_file()
    manifest = json.loads(
        (ctx.workspace / "harness_manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["active_version"] == 0
    assert manifest["versions"]["0"]["harness_sha256"] == outcome.vhashes[
        "libarchive_fuzzer.c"
    ]
    assert (outcome.corpus / "bootstrap").read_bytes() == bytes(64)
    # Generation alone publishes nothing: the stage entry appears with the
    # evidence, at the historical position in the run.
    assert ctx.stages == {}
    assert ctx.record.calls == []
    assert outcome.focused_libarchive is True
    assert seen.prompts and seen.prompts[0][1]["purpose"] == (
        ModelPurpose.HARNESS_GENERATION
    )
    assert outcome.model_call_count == 1


def test_record_stage_binds_immutable_snapshot(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    hooks, seen = _hooks()
    outcome = _prepare(ctx, hooks)

    consumption = hb.record_harness_stage(ctx, outcome, spec=ctx.spec, hooks=hooks)

    assert consumption.evidence_id == "ev-harness-consumed"
    payload = ctx.stages["harness"]
    assert payload["status"] == "prepared"
    assert payload["generator"] == "model:fake"
    assert payload["model_call_refs"] == [{"call_id": "call-0"}]
    assert payload["model_call_consumption_evidence_id"] == "ev-harness-consumed"
    assert payload["active_version"] == 0
    assert payload["low_confidence_entries"] == [
        {"name": "archive_read_open", "reason": "regex-only"}
    ]
    stage, recorded_payload, path = ctx.record.calls[0]
    assert stage == "harness"
    assert recorded_payload is payload
    assert path == ctx.workspace / "harness-v0" / "libarchive_fuzzer.c"
    items, kwargs = seen.consumption[0]
    assert items == ["call-0"]
    assert kwargs["downstream_consumer"] == "HarnessGenerator.generate"
    assert kwargs["consumer_status"] == "accepted"
    assert kwargs["output_artifact"] == path


def test_previous_summaries_are_not_reconsumed(tmp_path: Path) -> None:
    prior = [{"call_id": "earlier-stage"}]
    hooks, seen = _hooks(summaries=prior)
    ctx = _ctx(tmp_path)

    outcome = _prepare(ctx, hooks)
    hb.record_harness_stage(ctx, outcome, spec=ctx.spec, hooks=hooks)

    assert seen.refs == [["call-1"]]
    assert seen.consumption[0][0] == ["call-1"]


def test_model_unavailable_keeps_deterministic_fallback(tmp_path: Path) -> None:
    hooks, seen = _hooks(available=False)
    ctx = _ctx(tmp_path)

    outcome = _prepare(ctx, hooks)
    hb.record_harness_stage(ctx, outcome, spec=ctx.spec, hooks=hooks)

    assert outcome.artifact.generator == "template:fallback"
    assert outcome.model_call_count == 0
    assert seen.consumption[0][1]["consumer_status"] == (
        "deterministic_fallback_or_model_not_used"
    )