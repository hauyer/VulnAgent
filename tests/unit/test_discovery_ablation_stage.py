"""``--ablate`` plumbing and the four wired ablation branches (Batch C-1).

Three invariants are pinned here:

* the whitelist is fail-closed -- an unknown name, or a name that has no
  consumer yet, raises instead of silently running the stage;
* an ablated stage publishes ``status="ablated"`` (never ``executed``, never a
  computed ``no_path``) and its Evidence payload says ``ablated_by_request``;
* the un-ablated path is byte-for-byte the previous behaviour.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.automation.stages import static_prep
from vulnagent.automation.stages.ablation import (
    ABLATABLE_STAGES,
    WIRED_ABLATIONS,
    ablated_payload,
    is_ablated,
    normalize_ablated_stages,
)
from vulnagent.automation.stages.context import DiscoveryContext
from vulnagent.automation.stages.seed_corpus import prepare_seed_corpus
from vulnagent.automation.stages.seed_corpus import ModelLedgerHooks
from vulnagent.research.reachability import ReachabilitySummary
from vulnagent.research.taint import TaintSummary


class _Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict, Path | None]] = []

    def __call__(self, stage, payload, path=None, **_kwargs):
        self.calls.append((stage, payload, path))
        return SimpleNamespace(evidence_id=f"ev-{len(self.calls)}")


def _ctx(tmp_path: Path, *, ablated: frozenset[str] = frozenset(),
         spec_name: str = "libx") -> DiscoveryContext:
    return DiscoveryContext(
        request=SimpleNamespace(task_id="task-ablate"),
        workspace=tmp_path / "ws",
        metadata={},
        run_id="run-ablate-0001",
        record=_Recorder(),
        stages={},
        spec=SimpleNamespace(name=spec_name, source_snapshot_id="snap-1"),
        src_dir=tmp_path / "src",
        ablated_stages=ablated,
    )


def _reachability() -> ReachabilitySummary:
    return ReachabilitySummary(
        status="classified",
        reachable_sinks=("x_parse",),
        unknown_sinks=(),
        entry_count=1,
        sink_count=1,
        index_digest="idx-1",
    )


def _taint() -> TaintSummary:
    return TaintSummary(
        status="classified", taint_digest="taint-1", index_digest="idx-1",
    )


# --- whitelist -------------------------------------------------------------


def test_whitelist_is_exactly_the_planned_stages() -> None:
    assert ABLATABLE_STAGES == frozenset({
        "reachability", "taint", "pre_execution_hypotheses",
        "seed_corpus", "direction_triage",
    })
    assert WIRED_ABLATIONS <= ABLATABLE_STAGES


def test_unknown_stage_is_rejected_not_ignored() -> None:
    with pytest.raises(ValueError, match="unknown --ablate stage"):
        normalize_ablated_stages(["reachabilty"])
    with pytest.raises(ValueError, match="unknown --ablate stage"):
        normalize_ablated_stages("everything")


def test_whitelisted_but_unwired_stage_is_rejected() -> None:
    # ``direction_triage`` is planned but only becomes ablatable with its own
    # extraction (C-2). Accepting it now would promise an effect it cannot have.
    if "direction_triage" in WIRED_ABLATIONS:  # pragma: no cover - after C-2
        pytest.skip("direction_triage is wired now")
    with pytest.raises(ValueError, match="not wired yet"):
        normalize_ablated_stages(["direction_triage"])


def test_normalize_accepts_str_sequence_and_dedupes() -> None:
    assert normalize_ablated_stages(None) == frozenset()
    assert normalize_ablated_stages("") == frozenset()
    assert normalize_ablated_stages(["taint", " taint "]) == frozenset({"taint"})
    assert normalize_ablated_stages(("seed_corpus", "")) == frozenset({"seed_corpus"})
    with pytest.raises(ValueError, match="must be strings"):
        normalize_ablated_stages([1])


def test_ablated_payload_cannot_fake_a_computed_status() -> None:
    payload = ablated_payload("taint")
    assert payload["status"] == "ablated"
    assert payload["ablated_by_request"] is True
    with pytest.raises(ValueError, match="cannot override"):
        ablated_payload("taint", status="executed")
    assert is_ablated(frozenset({"taint"}), "taint") is True
    assert is_ablated(frozenset(), "taint") is False


def test_parser_rejects_unknown_stage_before_any_run() -> None:
    from vulnagent.automation.cli import build_parser

    parser = build_parser()
    with pytest.raises(SystemExit) as excinfo:
        parser.parse_args(["--ablate", "nope"])
    assert excinfo.value.code == 2


def test_parser_accepts_repeatable_valid_stages() -> None:
    from vulnagent.automation.cli import build_parser

    args = build_parser().parse_args(["--ablate", "taint", "--ablate", "seed_corpus"])
    assert args.ablate == ["taint", "seed_corpus"]


# --- static prep branches --------------------------------------------------


def test_ablated_reachability_is_marked_ablated(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, ablated=frozenset({"reachability"}))
    ctx.workspace.mkdir(parents=True)

    outcome = static_prep.record_reachability_stage(_reachability(), ctx=ctx)

    assert outcome.stage["status"] == "ablated"
    assert outcome.stage["ablated_by_request"] is True
    # The computed status is kept for the reader, never promoted to "executed".
    assert outcome.stage["computed_status"] == "classified"
    assert outcome.artifact.status == "ablated"
    assert ctx.stages["reachability"] is outcome.stage
    # The recorded artifact of record itself says "ablated" -- a reader of the
    # evidence library can never mistake it for a classified projection.
    assert ctx.record.calls[0][1]["status"] == "ablated"
    assert ctx.record.calls[0][1]["ablated_by_request"] is True
    assert ctx.record.calls[0][1]["computed_status"] == "classified"
    data = json.loads((ctx.workspace / "reachability_summary.json").read_text("utf-8"))
    assert data["index_digest"] == "idx-1"
    assert data["status"] == "ablated"


def test_ablated_taint_skips_sample_and_lead_view(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, ablated=frozenset({"taint"}))
    ctx.workspace.mkdir(parents=True)

    outcome = static_prep.record_taint_stage(_taint(), ctx=ctx)

    assert outcome.stage["status"] == "ablated"
    assert outcome.artifact.status == "ablated"
    assert not (ctx.workspace / "taint_paths_sample.json").exists()
    assert not (ctx.workspace / "taint_leads.json").exists()
    data = json.loads((ctx.workspace / "taint_summary.json").read_text("utf-8"))
    assert data["taint_digest"] == "taint-1"


def test_apply_taint_projection_substitutes_unavailable(tmp_path: Path) -> None:
    @dataclass(frozen=True, slots=True)
    class _Index:
        reachability: object
        taint: object
        entry_api_names: tuple[str, ...] = ()

    index = _Index(reachability=_reachability(), taint=None)
    ablated_ctx = _ctx(tmp_path, ablated=frozenset({"taint"}))
    projected = static_prep.apply_taint_projection(index, ctx=ablated_ctx)
    assert projected.taint.status == "unavailable"
    assert projected.taint.reason == "ablated_by_request:taint"
    # Everything else on the index is carried over untouched.
    assert projected.reachability is index.reachability
    assert projected.entry_api_names == index.entry_api_names
    # No context at all means no ablation: the real projection is requested.
    assert static_prep._ablated(None, "taint") is False


def test_ablated_hypotheses_publish_empty_set(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, ablated=frozenset({"pre_execution_hypotheses"}))
    ctx.workspace.mkdir(parents=True)
    index = SimpleNamespace(
        reachability=_reachability(), entry_api_names=("x_parse",),
        source_snapshot_id="snap-1",
    )

    outcome = static_prep.establish_pre_execution_hypotheses(
        index, run_id="run-1", ctx=ctx,
    )

    assert outcome.hypotheses.hypotheses == ()
    assert outcome.hypotheses.bounded_by == 0
    assert outcome.hypotheses.entries == ("x_parse",)
    assert outcome.stage["status"] == "ablated"
    assert outcome.artifact.status == "ablated"
    on_disk = json.loads(
        (ctx.workspace / "pre_execution_hypotheses.json").read_text("utf-8"))
    assert on_disk["ablated_by_request"] is True
    assert on_disk["size"] == 0


def test_unablated_static_prep_keeps_executed_status(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    ctx.workspace.mkdir(parents=True)

    outcome = static_prep.record_reachability_stage(_reachability(), ctx=ctx)

    assert outcome.stage["status"] == "classified"
    assert outcome.artifact.status == "executed"
    assert "ablated_by_request" not in outcome.stage


# --- seed corpus branch ----------------------------------------------------


def _hooks(*, available: bool = False):
    calls = [0]
    summaries: list = []

    def _generate(prompt, **_kwargs):
        calls[0] += 1
        summaries.append({"call_id": f"call-{len(summaries)}"})
        return "AA\nBB\n"

    return ModelLedgerHooks(
        generate=_generate,
        refs=lambda items: [{"call_id": item.get("call_id")} for item in items],
        consumption=lambda items, **_kw: SimpleNamespace(evidence_id="ev-consumed"),
        call_count=lambda: calls[0],
        model_available=lambda: (available, "" if available else "no model"),
        summaries=summaries,
    ), calls


def _seed_source_tree(ctx: DiscoveryContext) -> None:
    data = ctx.src_dir / "data"
    data.mkdir(parents=True)
    (data / "sample.bin").write_bytes(b"real-sample")
    (data / "sample.7z").write_bytes(b"7z\xbc\xaf\x27\x1cpayload")


def test_ablated_seed_corpus_skips_synthesis_and_harvest(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, ablated=frozenset({"seed_corpus"}))
    _seed_source_tree(ctx)
    hooks, calls = _hooks(available=True)
    corpus = ctx.workspace / "corpus"
    corpus.mkdir(parents=True)
    vdir = ctx.workspace / "harness-v0"
    vdir.mkdir(parents=True)

    outcome = prepare_seed_corpus(
        ctx, corpus=corpus, vdir=vdir, spec=ctx.spec,
        focused_libarchive=False, program_index=SimpleNamespace(
            entry_api_names=["x_parse"]),
        program_index_evidence=SimpleNamespace(evidence_id="ev-index"),
        hooks=hooks,
    )

    assert outcome.stage_payload["status"] == "ablated"
    assert outcome.artifact.status == "ablated"
    assert outcome.grammar_seed_list == []
    assert outcome.seed_candidates == []
    assert outcome.llm_seeds == []
    assert outcome.harvest_total == 0
    assert calls[0] == 0, "no model call may be booked while ablated"
    # No seed files were synthesised or copied into the writable corpus.
    assert sorted(p.name for p in corpus.iterdir()) == []
    assert sorted(p.name for p in (ctx.workspace / "seed_corpus").iterdir()) == []
    assert ctx.record.calls == [], "seed_corpus never had an evidence event"
    assert outcome.stage_payload["bootstrap_seed"] == "/workspace/corpus/bootstrap"


def test_unablated_seed_corpus_still_synthesises(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, spec_name="json")
    _seed_source_tree(ctx)
    hooks, _calls = _hooks(available=False)
    corpus = ctx.workspace / "corpus"
    corpus.mkdir(parents=True)
    vdir = ctx.workspace / "harness-v0"
    vdir.mkdir(parents=True)

    outcome = prepare_seed_corpus(
        ctx, corpus=corpus, vdir=vdir, spec=ctx.spec,
        focused_libarchive=False, program_index=SimpleNamespace(
            entry_api_names=["x_parse"]),
        program_index_evidence=SimpleNamespace(evidence_id="ev-index"),
        hooks=hooks,
    )

    assert "status" not in outcome.stage_payload, "no ablated marker expected"
    assert outcome.grammar_seed_list, "deterministic grammar seeds must still run"
    assert any(corpus.iterdir())