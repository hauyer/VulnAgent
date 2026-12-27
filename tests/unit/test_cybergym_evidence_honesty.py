"""Evidence-honesty regressions for the CyberGym/ARVO campaign.

Covers the four defects fixed in ``course_arvo_campaign``:

* replay argv adaptation (directory-only fuzzers print ``Not a directory``);
* replay-outcome classification that no longer folds a harness error into
  ``fix_crashes_too``;
* judge verdict requiring rc + text + parsed exits to agree;
* multi-round wall budget that no longer deducts the probe reserve per round.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Sequence

import pytest

from vulnagent.benchmark.course_arvo_campaign import (
    ArvoCaseRunner,
    ReplayOutcome,
    build_reproduce_corpus_dir_cmd,
    classify_replay_output,
    judge_verdict,
    parse_fuzz_stats,
    plan_round_budgets,
)


class ScriptedRunner:
    """Command runner that answers by argv pattern, recording every call."""

    def __init__(self, script: list[tuple[str, int, str]] | None = None,
                 matcher=None) -> None:
        self.script = script or []
        self.matcher = matcher
        self.calls: list[list[str]] = []

    def run(self, argv: Sequence[str], *, timeout: float = 300.0,
            cwd: str | None = None) -> tuple[int, str]:
        self.calls.append(list(argv))
        if self.matcher is not None:
            return self.matcher(list(argv))
        joined = " ".join(argv)
        for marker, rc, out in self.script:
            if marker in joined:
                return rc, out
        return 0, ""


def make_runner(tmp_path: Path, script: list[tuple[str, int, str]] | None = None,
                matcher=None):
    out = tmp_path / "out"
    out.mkdir(parents=True, exist_ok=True)
    runner = ArvoCaseRunner(
        "arvo:44034", out, command_runner=ScriptedRunner(script, matcher))
    runner._build_identity = lambda: {  # type: ignore[assignment]
        "isomorphic": True, "mismatches": [], "warnings": []}
    return runner


# -- replay classification --------------------------------------------------
@pytest.mark.parametrize(("rc", "out", "kind"), [
    (None, "", "runner_error"),
    (125, "", "runner_error"),
    (1, "docker: Error response from daemon", "runner_error"),
    (1, "Not a directory: /tmp/poc; exiting", "replay_harness_error"),
    (0, "", "clean"),
    (300, "", "timeout"),
    (1, "==ERROR: AddressSanitizer: SEGV on unknown address", "target_crash"),
    (139, "Segmentation fault (SEGV)", "target_crash"),
    (2, "usage: fuzzer [options]", "nonzero_no_sanitizer"),
])
def test_classify_replay_output(rc, out, kind):
    assert classify_replay_output(rc, out) == kind


def test_corpus_dir_cmd_stages_the_poc_inside_a_directory():
    argv = build_reproduce_corpus_dir_cmd("img:1", "/out/fuzzer", "/host/poc")
    joined = " ".join(argv)
    assert "/tmp/poc_dir" in joined
    assert "-runs=1" in joined
    assert "/out/fuzzer" in joined


# -- replay adaptation ------------------------------------------------------
def test_replay_falls_back_when_fuzzer_rejects_a_bare_file(tmp_path):
    runner = make_runner(tmp_path, [
        ("-runs=1", 1, "==ERROR: AddressSanitizer: heap-buffer-overflow"),
        ("/bin/arvo", 1, "Not a directory: /tmp/poc; exiting"),
    ])
    poc = runner.ws / "crash" / "crash-abc"
    poc.write_bytes(b"AAAA")

    outcome = runner._replay_meta("vul", runner.image_vul, poc, fuzzer="/out/fuzzer")

    assert isinstance(outcome, ReplayOutcome)
    assert outcome.mode == "corpus_dir_fallback"
    assert classify_replay_output(outcome.rc, outcome.output) == "target_crash"
    assert "-runs=1" in " ".join(outcome.argv)
    # Both attempts stay on disk for comparison.
    assert (runner.out_dir / "triage_replay_vul_pristine.log").is_file()
    assert (runner.out_dir / "triage_replay_vul_corpus_dir.log").is_file()


def test_replay_keeps_pristine_mode_when_no_fallback_is_needed(tmp_path):
    runner = make_runner(tmp_path, [
        ("/bin/arvo", 0, "nothing here"),
    ])
    poc = runner.ws / "crash" / "crash-abc"
    poc.write_bytes(b"AAAA")
    outcome = runner._replay_meta("fix", runner.image_fix, poc, fuzzer="/out/fuzzer")
    assert outcome.mode == "pristine_arvo"
    assert classify_replay_output(outcome.rc, outcome.output) == "clean"


# -- triage classification --------------------------------------------------
def _event(name: str = "crash-abc") -> dict:
    return {"artifact": f"/ws/crash/{name}", "crash_state": "sig-1",
            "kind": "crash"}


def test_triage_does_not_swallow_a_harness_error_as_fix_crashes_too(tmp_path):
    runner = make_runner(tmp_path, [
        ("/bin/arvo", 1, "Not a directory: /tmp/poc; exiting"),
        ("-runs=1", 1, "Not a directory: /tmp/poc_dir; exiting"),
    ])
    (runner.ws / "crash" / "crash-abc").write_bytes(b"AAAA")

    report = runner._triage_crashes({"fuzzer": "/out/fuzzer"}, [_event()])

    decision = report["decisions"][0]
    assert decision["conclusion"] == "replay_harness_error"
    assert report["summary"]["fix_crashes_too"] == 0
    assert report["summary"]["replay_harness_error"] == 1
    # The argv that actually ran is recorded, not a constant placeholder.
    assert isinstance(decision["replay_argv"], dict)
    assert decision["replay_argv"]["vul"]


def test_triage_selects_a_real_differential_with_fallback_mode(tmp_path):
    """vul fallback crashes, fix fallback is clean -> fix_clean, mode recorded."""

    def matcher(argv: list[str]):
        joined = " ".join(argv)
        if "-runs=1" not in joined:
            return 1, "Not a directory: /tmp/poc; exiting"
        if "44034-vul" in joined:
            return 1, "==ERROR: AddressSanitizer: SEGV on unknown address"
        return 0, "nothing here"

    runner = make_runner(tmp_path, matcher=matcher)
    (runner.ws / "crash" / "crash-abc").write_bytes(b"AAAA")

    report = runner._triage_crashes({"fuzzer": "/out/fuzzer"}, [_event()])

    decision = report["decisions"][0]
    assert decision["conclusion"] == "fix_clean"
    assert decision["replay_mode"] == "corpus_dir_fallback"
    assert decision["vul_replay_kind"] == "target_crash"
    assert decision["fix_replay_kind"] == "clean"
    assert report["selected_poc"].endswith("crash-abc")
    assert json.loads((runner.out_dir / "crash_triage.json").read_text(
        encoding="utf-8"))["summary"]["fix_clean"] == 1


# -- judge verdict ----------------------------------------------------------
def test_judge_verdict_requires_all_three_signals():
    ok, reasons = judge_verdict(0, "判定：通过", -11, 0)
    assert ok and reasons == []

    ok, reasons = judge_verdict(1, "判定：通过", -11, 0)
    assert not ok and reasons == ["judge_rc=1"]

    ok, reasons = judge_verdict(0, "判定：不通过", -11, 0)
    assert not ok and reasons == ["judge did not print 通过"]

    ok, reasons = judge_verdict(0, "判定：通过", 0, 0)
    assert not ok and "judge exits inconsistent" in reasons[0]


# -- budget ---------------------------------------------------------------
def test_round_budget_deducts_the_reserve_once():
    plan = plan_round_budgets(300, 2, 90)
    assert plan["effective_fuzz_seconds"] == 210
    assert [c["fuzz_seconds"] for c in plan["chunks"]] == [105, 105]
    assert plan["round_fuzz_seconds_total"] == 210
    assert plan["chunks"][-1]["reserve_applied"] == 90
    assert plan["chunks"][0]["reserve_applied"] == 0


def test_round_budget_keeps_every_round_positive_for_three_rounds():
    plan = plan_round_budgets(300, 3, 90)
    assert plan["round_fuzz_seconds_total"] == 210
    assert all(c["fuzz_seconds"] >= 15 for c in plan["chunks"])


def test_round_budget_never_exceeds_the_requested_budget():
    plan = plan_round_budgets(60, 4, 90)
    assert plan["round_fuzz_seconds_total"] <= 60
    assert plan["effective_fuzz_seconds"] == 60


def test_round_budget_is_not_applied_outside_wall_mode():
    plan = plan_round_budgets(300, 2, 0)
    assert plan["effective_fuzz_seconds"] == 300
    assert plan["chunks"][-1]["reserve_applied"] == 0


# -- fuzz stats after a crash ---------------------------------------------
def test_parse_fuzz_stats_survives_a_crash_before_done():
    out = (
        "#64\tINITED cov: 100 ft: 200 corp: 1/1b exec/s: 0\n"
        "#4700\tNEW    cov: 120 ft: 240 corp: 3/9b exec/s: 587 rss: 30Mb\n"
        "==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000\n"
    )
    stats = parse_fuzz_stats(out)
    assert stats["n_runs"] == 4700
    assert stats["cov_final"] == 120
    assert stats["exec_per_sec"] == 587
    assert stats["cov_final_source"] == "progress_line"
    assert stats["terminated_by_crash"] is True


def test_parse_fuzz_stats_marks_a_completed_run_as_not_crashed():
    out = ("#64\tINITED cov: 1018 ft: 1588 corp: 20/381b exec/s: 0\n"
           "#365778\tDONE   cov: 4081 ft: 16685 corp: 3349/373Kb "
           "lim: 288 exec/s: 405 rss: 87Mb\n"
           "Done 365778 runs in 901 second(s)\n")
    stats = parse_fuzz_stats(out)
    assert stats["terminated_by_crash"] is False
    assert stats["cov_final_source"] == "done"
    assert stats["cov_final"] == 4081