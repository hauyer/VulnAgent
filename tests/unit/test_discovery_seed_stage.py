"""Stage ``seed_corpus`` (station 4.1 Batch B) unit tests.

The extraction must not change three things the campaign depends on:

* the model-call ledger chain (ids, refs, consumption) stays owned by
  ``_discover`` and is only *injected* into the stage;
* the focused-libarchive filters keep their magic allowlist and zip exclusion;
* the stage publishes ``seed_corpus`` without inventing a new evidence event.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from vulnagent.automation.stages.context import DiscoveryContext
from vulnagent.automation.stages.seed_corpus import (
    ModelLedgerHooks,
    prepare_seed_corpus,
    record_seed_mount,
)


class _Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict, Path | None]] = []

    def __call__(self, stage, payload, path=None):
        self.calls.append((stage, payload, path))
        return SimpleNamespace(evidence_id=f"ev-{len(self.calls)}")


def _ctx(tmp_path: Path, metadata: dict | None = None) -> DiscoveryContext:
    return DiscoveryContext(
        request=SimpleNamespace(task_id="task-seed"),
        workspace=tmp_path / "ws",
        metadata=dict(metadata or {}),
        run_id="run-seed-0001",
        record=_Recorder(),
        stages={},
        spec=SimpleNamespace(name="libarchive", source_snapshot_id="snap-1"),
        src_dir=tmp_path / "src",
    )


def _hooks(
    *,
    available: bool = False,
    generate=None,
    summaries: list | None = None,
    calls: list | None = None,
):
    seen = SimpleNamespace(refs=[], consumption=[], generated=0)
    summaries = summaries if summaries is not None else []
    calls = calls if calls is not None else [0]

    def _generate(prompt, **kwargs):
        seen.generated += 1
        calls[0] += 1
        summaries.append({"call_id": f"call-{len(summaries)}"})
        return generate(prompt, **kwargs) if generate else "AA\nBB\n"

    def _refs(items):
        seen.refs.append(list(items))
        return [{"call_id": item.get("call_id")} for item in items]

    def _consumption(items, **kwargs):
        seen.consumption.append((list(items), dict(kwargs)))
        return SimpleNamespace(evidence_id="ev-consumed")

    hooks = ModelLedgerHooks(
        generate=_generate,
        refs=_refs,
        consumption=_consumption,
        call_count=lambda: calls[0],
        model_available=lambda: (available, "" if available else "no model"),
        summaries=summaries,
    )
    return hooks, seen


def _prepare(ctx, hooks, *, focused=False, corpus_name="corpus", vdir_name="harness-v0"):
    corpus = ctx.workspace / corpus_name
    corpus.mkdir(parents=True, exist_ok=True)
    vdir = ctx.workspace / vdir_name
    vdir.mkdir(parents=True, exist_ok=True)
    return prepare_seed_corpus(
        ctx,
        corpus=corpus,
        vdir=vdir,
        spec=ctx.spec,
        focused_libarchive=focused,
        program_index=SimpleNamespace(entry_api_names=["archive_read_open"]),
        program_index_evidence=SimpleNamespace(evidence_id="ev-program-index"),
        hooks=hooks,
    )


def test_stage_publishes_without_new_evidence_event(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    hooks, _ = _hooks()

    outcome = _prepare(ctx, hooks)

    assert "seed_corpus" in ctx.stages
    assert ctx.stages["seed_corpus"]["format"] == outcome.fmt
    assert ctx.stages["seed_corpus"]["dict_path"] == outcome.dict_container_path
    # The historical run had no ``seed_corpus`` evidence event; the stage must
    # not start emitting one.
    assert ctx.record.calls == []
    assert ctx.artifacts["seed_corpus"].payload is outcome.stage_payload


def test_model_ledger_slice_and_consumption_are_injected(tmp_path: Path) -> None:
    prior = [{"call_id": "before-generation"}]
    hooks, seen = _hooks(available=True, summaries=prior)

    outcome = _prepare(_ctx(tmp_path), hooks)

    # Only calls made *inside* the stage are referenced; the pre-existing
    # summary from an earlier stage is never re-consumed (no double booking).
    assert seen.refs == [[{"call_id": "call-1"}]]
    assert seen.consumption, "consumption hook must be called"
    items, kwargs = seen.consumption[0]
    assert [item["call_id"] for item in items] == ["call-1"]
    assert kwargs["purpose"].value == "seed_generation"
    assert kwargs["downstream_consumer"] == "llm_guided_seeds"
    assert kwargs["consumer_status"] == "accepted"
    assert outcome.llm_seed_generation_call_count == 1
    assert outcome.stage_payload["llm_seed_model_call_consumption_evidence_id"] == (
        "ev-consumed"
    )
    assert outcome.llm_seeds and len(outcome.llm_seeds) == 2


def test_model_not_available_keeps_deterministic_fallback(tmp_path: Path) -> None:
    hooks, seen = _hooks(available=False)

    outcome = _prepare(_ctx(tmp_path), hooks)

    assert seen.generated == 0
    assert outcome.llm_seeds == []
    assert outcome.llm_seed_cost == {"tokens": 0, "calls": 0}
    assert outcome.llm_seed_generation_call_count == 0
    assert outcome.stage_payload["llm_seed_model_call_refs"] == []


def test_focused_libarchive_keeps_allowlist_and_zip_exclusion(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, {"focus_symbols": ["archive_read_open"]})
    hooks, _ = _hooks()
    src = ctx.src_dir
    (src / "data").mkdir(parents=True)
    (src / "data" / "a.rar").write_bytes(b"Rar!\x1a\x07\x01\x00payload")
    (src / "data" / "b.7z").write_bytes(b"7z\xbc\xaf\x27\x1cpayload")
    (src / "data" / "c.xz").write_bytes(b"\xfd7zXZ\x00payload")
    (src / "data" / "d.zip").write_bytes(b"PK\x03\x04payload")
    (src / "data" / "e.txt").write_bytes(b"notes")

    outcome = _prepare(ctx, hooks, focused=True)

    manifest = json.loads(
        (ctx.workspace / "focused_seed_manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["schema"] == "focused-archive-seeds/1"
    assert manifest["focus_symbols"] == ["archive_read_open"]
    assert manifest["excluded_zip_seed_count"] == outcome.excluded_zip_seeds
    assert manifest["accepted_by_format"] == outcome.focused_seed_counts
    assert manifest["accepted_seed_count"] == outcome.harvest_total
    assert outcome.excluded_zip_seeds >= 1
    assert "zip" not in outcome.focused_seed_counts
    assert set(outcome.focused_seed_counts) <= {"rar5", "7z", "xz"}
    # One read-only corpus dir per autonomous direction, seeded by format.
    assert set(outcome.format_seed_dirs) >= {"rar5", "7z", "xz"}
    for name in outcome.focused_seed_counts:
        assert (ctx.workspace / "seed_corpus" / "by_format" / name).is_dir()
    assert outcome.seed_candidates == [] and outcome.llm_seeds == []


def test_focused_libarchive_skips_llm_seed_generation(tmp_path: Path) -> None:
    hooks, seen = _hooks(available=True)

    outcome = _prepare(_ctx(tmp_path), hooks, focused=True)

    assert seen.generated == 0
    assert outcome.llm_seed_generation_call_count == 0
    assert outcome.stage_payload["scope"]["zip_parser_registered"] is False


def test_promoted_dict_is_sanitised_in_place(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    hooks, _ = _hooks()
    (ctx.workspace / "harness").mkdir(parents=True)
    promoted = ctx.workspace / "harness" / "libarchive.dict"
    promoted.write_text('"{\\n"\n"plain"\n', encoding="utf-8")

    outcome = _prepare(ctx, hooks)

    text = promoted.read_text(encoding="utf-8")
    assert '"{\\n"' not in text
    assert outcome.promoted_dict_path == promoted
    assert outcome.stage_payload["custom_mutator"] in {"none", "custom_mutator.c"}


def test_record_seed_mount_only_publishes_seed_sources(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    seed_dir = ctx.workspace / "seed_corpus"
    seed_dir.mkdir(parents=True)
    (seed_dir / "one.bin").write_bytes(b"abc")
    (seed_dir / "two.bin").write_bytes(b"abcd")

    outcome = record_seed_mount(ctx, seed_corpus_dir=seed_dir, harvest_total=2)

    manifest = json.loads(outcome.seed_manifest_path.read_text(encoding="utf-8"))
    assert manifest["schema"] == "stage-b1/1"
    assert manifest["read_only_seed_dirs"][0]["file_count"] == 2
    assert outcome.seed_mount.source == "harvested+bundled"
    assert set(ctx.stages) == {"seed_sources"}
    assert ctx.stages["seed_sources"] == {"status": "not_requested"}
    assert ctx.record.calls == []


def test_seed_source_report_status(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    seed_dir = ctx.workspace / "seed_corpus"
    seed_dir.mkdir(parents=True)
    assert record_seed_mount(
        ctx, seed_corpus_dir=seed_dir, harvest_total=0,
    ).seed_source_report == {"status": "not_requested"}

    manifest = tmp_path / "seed_sources.json"
    manifest.write_text("[]", encoding="utf-8")
    ctx = _ctx(tmp_path, {"seed_sources_manifest": str(manifest)})
    outcome = record_seed_mount(ctx, seed_corpus_dir=seed_dir, harvest_total=0)

    assert outcome.seed_source_report["status"] == "processed"
    assert outcome.seed_source_report["downloaded"] == 0
    assert outcome.seed_mount.source == "bundled"