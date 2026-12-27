"""Opt-in acceptance run for AUD-15 on the real libarchive 03b4260 workspace.

The full index build measured ~120 s on the authoring host (taint itself is a
small part of that; call-site extraction/wiring dominates), so this module only
runs when ``VULNAGENT_AUD15_REAL_TARGET=1`` and a local workspace exists.

Run::

    $env:VULNAGENT_AUD15_REAL_TARGET = "1"
    python -m pytest tests/research/test_taint_real_libarchive_optin.py -q -s

The assertions pin the three entry populations the audit asked for. The legacy
profiles (``max_paths_per_source=32``, ``max_global_flows=64``) still fail closed
with their own counters. The calibrated defaults come from one unbounded run per
population on 2026-11-05 (every cap lifted to ``1 << 31``); the same peaks are
reproduced by the default runs because no cap binds there.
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

#: Unbounded-measurement peaks on libarchive 03b4260 (2026-11-05). Each entry
#: population ran once with every cap at ``1 << 31``; these are the observed
#: maxima, and the calibrated defaults are the smallest power of two >= 2x them.
_MEASURED = {
    "all_declared": {
        "paths": 435_847, "global": 67_440, "per_source": 40_182,
        "edges": 16, "depth": 7, "steps": 1_176_553, "functions": 1_133,
    },
    "focus": {
        "paths": 465, "global": 258, "per_source": 279,
        "edges": 9, "depth": 5, "steps": 8_568, "functions": 29,
    },
    "tar": {
        "paths": 105_671, "global": 63_847, "per_source": 40_161,
        "edges": 16, "depth": 7, "steps": 1_176_553, "functions": 625,
    },
}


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


class _PeakProbe:
    """Record the unbounded peaks a run would reach (caps never bind)."""

    def __init__(self) -> None:
        self.peaks = {
            "global": 0, "per_source": 0, "edges": 0, "depth": 0, "steps": 0,
        }

    def install(self, monkeypatch) -> None:
        tracer = taint._Tracer
        original_record = tracer._record
        original_walk = tracer._walk
        original_trace = tracer.trace
        original_substitute = taint._substitute

        def record(self_tracer, path, tier):
            self.peaks["global"] = max(self.peaks["global"], self_tracer.global_flows)
            self.peaks["per_source"] = max(
                self.peaks["per_source"], self_tracer.per_source
            )
            return original_record(self_tracer, path, tier)

        def walk(self_tracer, function, tainted, *, edges=0, **kwargs):
            self.peaks["edges"] = max(self.peaks["edges"], edges)
            return original_walk(
                self_tracer, function, tainted, edges=edges, **kwargs
            )

        def trace(self_tracer, function, parameter_name):
            try:
                return original_trace(self_tracer, function, parameter_name)
            finally:
                if self_tracer.steps_per_function:
                    self.peaks["steps"] = max(
                        self.peaks["steps"],
                        max(self_tracer.steps_per_function.values()),
                    )
                self.peaks["per_source"] = max(
                    self.peaks["per_source"], self_tracer.per_source
                )
                self.peaks["global"] = max(
                    self.peaks["global"], self_tracer.global_flows
                )

        def substitute(function, facts, summaries, by_base, caps, depth, steps):
            result = original_substitute(
                function, facts, summaries, by_base, caps, depth, steps
            )
            if depth:
                self.peaks["depth"] = max(self.peaks["depth"], max(depth.values()))
            return result

        monkeypatch.setattr(tracer, "_record", record)
        monkeypatch.setattr(tracer, "_walk", walk)
        monkeypatch.setattr(tracer, "trace", trace)
        monkeypatch.setattr(taint, "_substitute", substitute)

    def reset(self) -> None:
        for key in self.peaks:
            self.peaks[key] = 0


def _assert_measured(tag: str, summary, peaks: dict[str, int], elapsed: float) -> None:
    """A default-cap run must reproduce the unbounded measurement exactly."""

    expected = _MEASURED[tag]
    caps = TaintCaps()
    # Fail-closed never triggers: every counter stays under its cap.
    assert summary.status == "path_found"
    assert summary.reason == ""
    assert summary.truncated is False
    assert len(summary.paths) == expected["paths"]
    assert summary.counters["functions_analyzed"] == expected["functions"]
    assert peaks["global"] == expected["global"]
    assert peaks["per_source"] == expected["per_source"]
    assert peaks["edges"] == expected["edges"]
    assert peaks["depth"] == expected["depth"]
    assert peaks["steps"] == expected["steps"]
    assert elapsed >= 0
    # Calibration rule: default = smallest power of two >= 2x measured peak.
    assert expected["global"] * 2 <= caps.max_global_flows
    assert expected["per_source"] * 2 <= caps.max_paths_per_source
    assert expected["paths"] * 2 <= caps.max_total_paths
    assert expected["edges"] * 2 <= caps.max_path_len
    assert expected["depth"] * 2 <= caps.max_summary_depth
    assert expected["steps"] * 2 <= caps.max_steps_per_function
    assert expected["functions"] * 2 <= caps.max_functions


async def test_real_libarchive_entry_populations(tmp_path: Path, monkeypatch) -> None:
    captured: dict[str, object] = {}
    original = taint.build_taint_summary
    original_entry_names = taint._entry_names
    timings: dict[str, float] = {}

    def capture(index, *, program_map=None, caps=None):
        captured["index"] = index
        captured["pm"] = program_map
        began = time.perf_counter()
        result = original(index, program_map=program_map, caps=caps)
        timings["production"] = time.perf_counter() - began
        return result

    monkeypatch.setattr(taint, "build_taint_summary", capture)
    probe = _PeakProbe()
    probe.install(monkeypatch)

    ingest = TargetIngestor(tmp_path).ingest(str(_SOURCE))
    pm = await ProgramModelProvider().build(
        tmp_path / "src", source_snapshot_id=ingest.spec.source_snapshot_id,
    )
    began = time.perf_counter()
    index = index_from_ingest_and_map(
        ingest, pm, source_snapshot_id=ingest.spec.source_snapshot_id,
        # Legacy profile: pins the previously measured ``max_paths_per_source``
        # behaviour; the default-cap runs below cover the calibrated settings.
        taint_caps=TaintCaps(max_paths_per_source=32),
    )
    total = time.perf_counter() - began

    # Evidence of the original defect: the AST map carries no entry points; the
    # admitted header declarations are the only entry population.
    assert pm.entry_points == ()
    assert index.entry_api_names
    assert index.declared_entries

    # Calibrated defaults (2026-11-05 unbounded measurement, 2x peak -> pow2).
    assert TaintCaps().max_steps_per_function == 4_194_304
    # Lower-bound derivation, not a measured peak: the 17-entry unbounded run
    # hit the 120 s external cap, so the default is 2x the known bound
    # (truncated at 131_072) -> 2**18.
    assert TaintCaps().max_paths_per_source == 262_144
    assert TaintCaps().max_functions == 4096
    assert TaintCaps().max_summary_depth == 16
    assert TaintCaps().max_total_paths == 1_048_576
    assert TaintCaps().max_path_len == 32
    assert TaintCaps().max_global_flows == 262_144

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
    legacy_global = TaintCaps(max_global_flows=64)

    # Run A twice on the same index with the same caps: the same input order
    # must yield exactly the same path_id set (budget consumption is first-come).
    default_a = original(pre, program_map=pm, caps=legacy_global)
    replay = original(pre, program_map=pm, caps=legacy_global)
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
    focus_default = original(pre, program_map=pm, caps=legacy_global)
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
    tar_default = original(pre, program_map=pm, caps=legacy_global)
    assert_budget_counter(tar_default, "max_global_flows", expect_paths=True)

    # Calibrated defaults: each population finishes without hitting any cap and
    # reproduces the 2026-11-05 unbounded peaks (no cap binds, so the traversal
    # is identical to the sentinel run).
    calibrated = TaintCaps()

    # Restore the default entry population (all admitted declarations).
    monkeypatch.setattr(taint, "_entry_names", original_entry_names)
    probe.reset()
    began = time.perf_counter()
    a_calibrated = original(pre, program_map=pm, caps=calibrated)
    a_calibrated_elapsed = time.perf_counter() - began
    _assert_measured("all_declared", a_calibrated, probe.peaks, a_calibrated_elapsed)
    a_paths = len(a_calibrated.paths)
    del a_calibrated, a_calibrated_elapsed

    monkeypatch.setattr(taint, "_entry_names", lambda program_map: list(_FOCUS))
    probe.reset()
    began = time.perf_counter()
    b_calibrated = original(pre, program_map=pm, caps=calibrated)
    b_calibrated_elapsed = time.perf_counter() - began
    _assert_measured("focus", b_calibrated, probe.peaks, b_calibrated_elapsed)
    b_paths = len(b_calibrated.paths)
    del b_calibrated, b_calibrated_elapsed

    monkeypatch.setattr(taint, "_entry_names", lambda program_map: list(tar_entries))
    probe.reset()
    began = time.perf_counter()
    c_calibrated = original(pre, program_map=pm, caps=calibrated)
    c_calibrated_elapsed = time.perf_counter() - began
    _assert_measured("tar", c_calibrated, probe.peaks, c_calibrated_elapsed)
    c_paths = len(c_calibrated.paths)
    del c_calibrated, c_calibrated_elapsed

    print(
        f"\nreal libarchive: index={total:.2f}s taint={timings['production']:.2f}s "
        f"focus={focus_elapsed:.2f}s tar={tar_elapsed:.2f}s "
        f"paths@legacy32 A/B/C={len(index.taint.paths)}/{len(focus.paths)}/"
        f"{len(tar_summary.paths)} "
        f"paths@legacy_global A/B/C={len(default_a.paths)}/"
        f"{len(focus_default.paths)}/{len(tar_default.paths)} "
        f"paths@calibrated A/B/C={a_paths}/{b_paths}/{c_paths}"
    )
