"""L1 acceptance comparator: B0-B0 matrix and honest full-track reporting."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "experiments" / "research"))

import run_l1_acceptance as l1  # noqa: E402


class TestCompareTracks:
    def test_no_tracks(self, tmp_path: Path) -> None:
        report = l1.compare_tracks(workdir=tmp_path, target="none")
        assert report["baselines"]["libfuzzer_b0"]["ran"] is False
        assert report["full_track"]["ran"] is False
        assert "no 0day/novel claim" in report["comparison"]["state"].lower()

    def test_b0_both_present_no_crashes(self, tmp_path: Path) -> None:
        work = tmp_path / "t1"
        work.mkdir(parents=True)
        (work / "manifest.json").write_text(
            json.dumps({"track": "libfuzzer+asan", "crash_artifacts": 0,
                        "unique_groups": []}), encoding="utf-8")
        (work / "aflpp_manifest.json").write_text(
            json.dumps({"track": "aflpp+asan", "crash_artifacts": 0,
                        "unique_groups": []}), encoding="utf-8")
        report = l1.compare_tracks(workdir=tmp_path, target="t1")
        assert report["baselines"]["libfuzzer_b0"]["ran"] is True
        assert report["baselines"]["aflpp_b0"]["ran"] is True
        assert report["full_track"]["ran"] is False

    def test_stack_hash_delta(self, tmp_path: Path) -> None:
        work = tmp_path / "t2"
        work.mkdir(parents=True)
        (work / "manifest.json").write_text(
            json.dumps({"track": "libfuzzer",
                        "unique_groups": [{"stack_head": ["AAA", "f1"],
                                           "crash": "c1"}]}),
            encoding="utf-8")
        (work / "aflpp_manifest.json").write_text(
            json.dumps({"track": "aflpp",
                        "unique_groups": [{"stack_head": ["BBB", "f2"],
                                           "crash": "c2"}]}),
            encoding="utf-8")
        report = l1.compare_tracks(workdir=tmp_path, target="t2")
        delta = report["comparison"]["baseline_delta_stacks"]
        libf_only = report["comparison"]["libfuzzer_only_stacks"]
        assert delta == ["BBB"]
        assert libf_only == ["AAA"]

    def test_full_track_adds_unique(self, tmp_path: Path) -> None:
        work = tmp_path / "t3"
        work.mkdir(parents=True)
        (work / "manifest.json").write_text(
            json.dumps({"track": "libfuzzer",
                        "unique_groups": [{"stack_head": ["AAA"]}]}),
            encoding="utf-8")
        (work / "aflpp_manifest.json").write_text(
            json.dumps({"track": "aflpp",
                        "unique_groups": [{"stack_head": ["AAA"]}]}),
            encoding="utf-8")
        (work / "full_track_manifest.json").write_text(
            json.dumps({"track": "research",
                        "unique_groups": [{"stack_head": ["AAA"]},
                                           {"stack_head": ["ZZZ", "g"]}]}),
            encoding="utf-8")
        report = l1.compare_tracks(workdir=tmp_path, target="t3")
        assert report["comparison"]["full_only_stacks"] == ["ZZZ"]
        assert report["comparison"]["shared_stacks"] == ["AAA"]
        assert "adds unique crashes" in report["comparison"]["verdict"]
