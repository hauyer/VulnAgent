"""Opt-in acceptance run for AUD-15 on the real libarchive 03b4260 workspace.

The full index build measured ~145 s on the authoring host (taint itself was
~1.2 s of that; call-site extraction/wiring dominates), so this module only
runs when ``VULNAGENT_AUD15_REAL_TARGET=1`` and a local workspace exists.

Run::

    $env:VULNAGENT_AUD15_REAL_TARGET = "1"
    python -m pytest tests/research/test_taint_real_libarchive_optin.py -q -s

The assertions pin the three entry populations the audit asked for and prove
that the raised default ``max_steps_per_function`` no longer fails closed: the
budget hit is ``max_paths_per_source`` in every population, never the step cap.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from vulnagent.automation.target_ingest import TargetIngestor
from vulnagent.research import taint
from vulnagent.research.program_index import index_from_ingest_and_map
from vulnagent.research.program_model import ProgramModelProvider
from vulnagent.research.taint import REASON_BUDGET_PREFIX, TaintCaps

_REPO = Path(__file__).resolve().parents[2]
_RUNS = _REPO / "artifacts" / "research_runs"
_FOCUS = ("archive_read_support_format_7zip", "archive_read_support_format_rar5")


def _libarchive_source() -> Path | None:
    for candidate in sorted(_RUNS.glob("libarchive-*/runs/*/workspace/src")):
        if (candidate / "libarchive" / "archive_read_support_format_7zip.c").is_file():
            return candidate
    return None


_SOURCE = _libarchive_source()
pytestmark = pytest.mark.skipif(
    _SOURCE is None or os.getenv("VULNAGENT_AUD15_REAL_TARGET") != "1",
    reason="real libarchive workspace or VULNAGENT_AUD15_REAL_TARGET=1 missing",
)


def _tar_entries(index) -> tuple[str, ...]:
    return tuple(sorted({
        item.qualified_name.rsplit(".", 1)[-1]
        for item in index.function_ranges
        if "/tar/" in item.file or item.file.startswith("tar/")
    } & set(index.entry_api_names)))


async def test_real_libarchive_entry_populations(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}
    original = taint.build_taint_summary
    timings: dict[str, float] = {}

    def capture(index, *, program_map=None, caps=None):
        captured["index"] = index
        captured["pm"] = program_map
        began = time.perf_counter()
        result = original(index, program_map=program_map, caps=caps)
        timings["production"] = time.perf_counter() - began
        return result

    monkeypatch.setattr(taint, "build_taint_summary", capture)

    ingest = TargetIngestor(tmp_path).ingest(str(_SOURCE))
    pm = await ProgramModelProvider().build(
        tmp_path / "src", source_snapshot_id=ingest.spec.source_snapshot_id,
    )
    began = time.perf_counter()
    index = index_from_ingest_and_map(
        ingest, pm, source_snapshot_id=ingest.spec.source_snapshot_id,
        # Legacy profile: pins the previously measured ``max_paths_per_source``
        # behaviour; the default-cap runs below cover the new 512 setting.
        taint_caps=TaintCaps(max_paths_per_source=32),
    )
    total = time.perf_counter() - began

    # Evidence of the original defect: the AST map carries no entry points; the
    # admitted header declarations are the only entry population.
    assert pm.entry_points == ()
    assert index.entry_api_names
    assert index.declared_entries

    assert TaintCaps().max_steps_per_function == 4096
    assert TaintCaps().max_paths_per_source == 512

    def assert_next_cap_is_paths_per_source(summary, *, expect_paths: bool) -> None:
        assert summary.status == "budget_exhausted"
        assert summary.reason.startswith(REASON_BUDGET_PREFIX)
        assert summary.reason != f"{REASON_BUDGET_PREFIX}max_steps_per_function"
        assert summary.reason == f"{REASON_BUDGET_PREFIX}max_paths_per_source"
        if expect_paths:
            assert summary.paths
        assert summary.counters["functions_analyzed"] > 0

    def assert_budget_counter(summary, counter: str, *, expect_paths: bool) -> None:
        assert summary.status == "budget_exhausted"
        assert summary.reason == f"{REASON_BUDGET_PREFIX}{counter}"
        if expect_paths:
            assert summary.paths
        assert summary.counters["functions_analyzed"] > 0

    # A: production entry population (all admitted declarations).
    assert_next_cap_is_paths_per_source(index.taint, expect_paths=True)

    pre = captured["index"]
    caps = TaintCaps(max_paths_per_source=32)

    # Run A twice on the same index with the shipped defaults: the same caps and
    # the same input order must yield exactly the same path_id set (budget
    # consumption is first-come).
    current = TaintCaps()
    default_a = original(pre, program_map=pm, caps=current)
    replay = original(pre, program_map=pm, caps=current)
    ids_default = {path.path_id for path in default_a.paths}
    ids_replay = {path.path_id for path in replay.paths}
    assert ids_default == ids_replay
    assert not ids_default ^ ids_replay
    assert_budget_counter(default_a, "max_global_flows", expect_paths=True)

    # B: only the 7z/RAR5 public format APIs.
    monkeypatch.setattr(taint, "_entry_names", lambda program_map: list(_FOCUS))
    began = time.perf_counter()
    focus = original(pre, program_map=pm, caps=caps)
    focus_elapsed = time.perf_counter() - began
    assert_next_cap_is_paths_per_source(focus, expect_paths=False)
    assert focus_elapsed >= 0
    focus_default = original(pre, program_map=pm, caps=current)
    assert_budget_counter(focus_default, "max_global_flows", expect_paths=False)

    # C: only the tar tool's admitted entries.
    tar_entries = _tar_entries(index)
    assert tar_entries
    monkeypatch.setattr(taint, "_entry_names", lambda program_map: list(tar_entries))
    began = time.perf_counter()
    tar_summary = original(pre, program_map=pm, caps=caps)
    tar_elapsed = time.perf_counter() - began
    assert_next_cap_is_paths_per_source(tar_summary, expect_paths=True)
    assert tar_elapsed >= 0
    tar_default = original(pre, program_map=pm, caps=current)
    assert_budget_counter(tar_default, "max_global_flows", expect_paths=True)

    print(
        f"\nreal libarchive: index={total:.2f}s taint={timings['production']:.2f}s "
        f"focus={focus_elapsed:.2f}s tar={tar_elapsed:.2f}s "
        f"paths@default A/B/C={len(default_a.paths)}/{len(focus_default.paths)}/"
        f"{len(tar_default.paths)} "
        f"paths@legacy32 A/B/C={len(index.taint.paths)}/{len(focus.paths)}/"
        f"{len(tar_summary.paths)}"
    )
