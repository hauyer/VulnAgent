"""Unit tests for vulnagent.automation.episode_runner. No docker: fake runner."""
from __future__ import annotations

import io
import json
import re
import shlex
import subprocess

import pytest

from vulnagent.automation.episode_runner import (
    COV_SETS_INNER_CMD,
    EpisodeExecutionError,
    EpisodeRunner,
    ExecResult,
    RunVerdict,
    SubprocessDockerRunner,
    parse_cov_sets_json,
    parse_round_log,
)

SAMPLE_ROUND_LOG = """INFO: Running with 16 jobs
#0      READ units/executed : 0 exec/s
#1      INITED cov: 12 ft: 35 corp: 1/1b
#2      pulse 0: cov: 12 ft: 35
#3      NEW_FUNC cov: 20 ft: 60 corp: 2/10b
stat::number_of_executed_units: 12345
stat::new_units_added: 3
DONE cov: 20 ft: 60 exec/s: 205 rss: 50Mb
"""

CRASH_LOG = """#1      INITED cov: 12 ft: 35
ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010
#0 0x41b2c0 in x_parse /workspace/src/libx.c:42:13
#1 0x41a000 in x_open /workspace/src/libx.c:10:5
SUMMARY: AddressSanitizer: heap-buffer-overflow libx.c:42:13
"""

# Pure UBSan report: NO ``ERROR:`` prefix.  libFuzzer exits 1 and the only
# evidence is the ``path:line:col: runtime error:`` line plus the
# ``SUMMARY: UndefinedBehaviorSanitizer:`` line.  The old ERROR-only regex
# left parsed.crashed=False, so _validate_round raised ENV_FAILURE and the
# crash descriptor was never built (uavs3d v5 regression).
PURE_UBSAN_LOG = """#2      pulse 0: cov: 12 ft: 35
stat::number_of_executed_units: 4321
/work/src/uavs3d/dec-bitstream.c:412:9: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'
    #0 0x41b2c0 in dec_parse_bits /work/src/uavs3d/dec-bitstream.c:412:9
    #1 0x41a000 in dec_decode_one /work/src/uavs3d/dec.c:100:5
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /work/src/uavs3d/dec-bitstream.c:412:9 in dec_parse_bits
"""


class FakeRunner:
    def __init__(self, logs: dict[int, str], crashes: list[str], *, round_crashes=None, preexisting=()):
        self._logs = logs
        self._crashes = crashes
        self._round_crashes = round_crashes
        self._visible_crashes = list(preexisting)
        self.commands: list[str] = []

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600):
        self.commands.append(inner_cmd)
        m = re.search(r"echo round_(\d+)_exit", inner_cmd)
        if not m:
            # non-round command: build.sh, cov_sets provider, pocs copy, ...
            return ExecResult(returncode=0, stdout="", stderr="")
        index = int(m.group(1))
        log = self._logs.get(index, "")
        if self._round_crashes is not None:
            self._visible_crashes.extend(self._round_crashes.get(index, []))
        elif "ERROR:" in log:
            self._visible_crashes.extend(self._crashes)
            self._crashes = []
        return ExecResult(returncode=0, stdout=f"round_{index}_exit={77 if 'ERROR:' in log else 0}\n", stderr="")

    def list_crash_files(self):
        return list(self._visible_crashes)

    def read_file(self, container_path: str):
        for idx, text in self._logs.items():
            if container_path.endswith(f"round_{idx}.log"):
                return text
        return ""


def test_parse_round_log_done_line():
    r = parse_round_log(SAMPLE_ROUND_LOG)
    assert r.cov == 20
    assert r.ft == 60
    assert r.executed == 12345
    assert r.new_units == 3
    assert r.crashed is False


def test_parse_round_log_crash_fallback_pulse():
    r = parse_round_log(CRASH_LOG)
    assert r.crashed is True
    # No DONE line: falls back to last cov/ft pulse.
    assert r.cov == 12
    assert r.ft == 35


def test_run_episodes_calls_plateau_and_collects_crashes():
    logs = {0: CRASH_LOG, 1: SAMPLE_ROUND_LOG, 2: SAMPLE_ROUND_LOG, 3: SAMPLE_ROUND_LOG}
    runner = FakeRunner(logs, crashes=["crash-abc123"])
    ep = EpisodeRunner(runner, "libx_fuzzer", reachable={"x_parse", "x_open"}, observed={"x_parse"})
    report = ep.run_episodes([60, 60, 90, 90])
    assert len(report.rounds) == 4
    # Round 0 crash-stop, later rounds carry -ignore_crashes=1.
    assert report.rounds[0].ignore_crashes is False
    assert report.rounds[1].ignore_crashes is True
    assert any("--network" not in c for c in runner.commands)  # inner commands, not docker argv
    assert len(report.crashes) == 1
    rec = report.crashes[0]
    assert rec.input_name == "crash-abc123"
    assert rec.root_cause_key  # crash_signature produced a key
    assert rec.round_index == 0
    # reachable_gap: observed subset of reachable -> 0.5 ratio, one uncovered.
    assert report.gap_ratio == 0.5
    assert report.blocker_class == "none" or report.blocker_class in (
        "entry_unreachable", "reached_not_triggered", "mixed", "no-reachable-set"
    )


def test_run_episodes_builds_before_rounds_and_propagates_fuzz_exit_code():
    logs = {0: SAMPLE_ROUND_LOG}
    runner = FakeRunner(logs, crashes=[])
    EpisodeRunner(runner, "libx_fuzzer").run_episodes([60])
    # build.sh is the very first container command, before any fuzz round
    assert runner.commands[0] == "sh /workspace/harness/build.sh"
    round_cmd = next(c for c in runner.commands if "round_0" in c)
    # ends with the fuzz command's own exit code, not a silent echo
    assert "exit $rc" in round_cmd


def test_parse_cov_sets_json_real_sets():
    reach, obs = parse_cov_sets_json(
        '{"reachable": ["a", "b", "c"], "observed": ["a", "b"]}'
    )
    assert reach == {"a", "b", "c"}
    assert obs == {"a", "b"}
    # malformed input degrades to empty sets, never raises
    assert parse_cov_sets_json("not json") == (set(), set())
    assert parse_cov_sets_json("") == (set(), set())
    assert parse_cov_sets_json("[]") == (set(), set())
    assert parse_cov_sets_json('{"reachable": "abc", "observed": []}') == (set(), set())
    assert parse_cov_sets_json('{"reachable": ["a"], "observed": ["a", "stale"]}') == ({"a"}, {"a"})


def test_container_export_counts_only_positive_functions_as_observed(capsys):
    # Exercise the exact in-container JSON converter without a shell or LLVM.
    tokens = shlex.split(COV_SETS_INNER_CMD)
    converter = tokens[tokens.index("python3") + 2]
    export = {"data": [{"functions": [
        {"name": "hit", "count": 7},
        {"name": "missed", "count": 0},
        {"name": "unknown"},
    ]}]}
    exec(converter, {"open": lambda *args: io.StringIO(json.dumps(export))})
    reachable, observed = parse_cov_sets_json(capsys.readouterr().out)
    assert reachable == {"hit", "missed", "unknown"}
    assert observed == {"hit"}
    # Always remeasure; a stale precomputed cov_sets.json must not short circuit.
    assert "if [ -f /workspace/build/cov_sets.json ]" not in COV_SETS_INNER_CMD


def test_run_episodes_consumes_cov_sets_provider():
    logs = {0: SAMPLE_ROUND_LOG, 1: SAMPLE_ROUND_LOG}
    runner = FakeRunner(logs, crashes=[])
    blob = '{"reachable": ["f1", "f2", "f3"], "observed": ["f1"]}'
    ep = EpisodeRunner(runner, "libx_fuzzer", cov_sets_provider=lambda: blob).run_episodes([60, 60])
    # real llvm-cov sets fed into analyze_gap: 1/3 covered, 2 uncovered
    assert round(ep.gap_ratio, 2) == 0.33
    assert ep.blocker_class in ("entry_unreachable", "reached_not_triggered", "mixed")


def test_docker_argv_is_network_isolated():
    import os
    from vulnagent.automation.episode_runner import SubprocessDockerRunner
    r = SubprocessDockerRunner(host_workspace="rel/ws", image="research-base:m1", docker_bin="docker")
    argv = r._base()
    assert "--network" in argv and "none" in argv
    assert "--entrypoint" in argv and "sh" in argv
    assert "research-base:m1" in argv
    assert argv[argv.index("--cpus") + 1] == "2.0"
    assert argv[argv.index("--memory") + 1] == "2g"
    assert argv[argv.index("--memory-swap") + 1] == "2g"
    assert argv[argv.index("--pids-limit") + 1] == "256"
    # -v mount must be absolute + forward-slash (relative mount -> exit 125)
    mount = argv[argv.index("-v") + 1]
    host_side = mount.rsplit(":/workspace", 1)[0]
    assert os.path.isabs(host_side), host_side
    assert "\\" not in host_side, host_side


def test_plateau_stops_before_later_budgets_are_spent():
    runner = FakeRunner({idx: SAMPLE_ROUND_LOG for idx in range(6)}, [])
    budgets = [10, 20, 30, 40, 50, 60]
    report = EpisodeRunner(runner, "libx_fuzzer").run_episodes(budgets)
    assert report.plateau_stop is True
    assert report.plateau_reason == "plateau_detected"
    # build.sh + the post-build binary-existence check, then one command per round
    assert len(report.rounds) == 3
    assert len(runner.commands) == len(report.rounds) + 2
    assert runner.commands[0] == "sh /workspace/harness/build.sh"
    assert runner.commands[1].startswith("test -x /workspace/build/libx_fuzzer")
    assert [r.secs for r in report.rounds] == [10, 20, 30]
    assert sum(r.secs for r in report.rounds) <= sum(budgets)
    # spent / remaining budget is recorded for the upper-bound check.
    assert report.spent_seconds == 60
    assert report.remaining_seconds == sum(budgets) - 60


@pytest.mark.parametrize("log, target_exit, kind", [
    ("/workspace/build/missing: not found", 127, "target_missing"),
    (SAMPLE_ROUND_LOG, 137, "oom"),
    ("ERROR: AddressSanitizer: out of memory", 77, "oom"),
    ("libFuzzer: timeout after 30 seconds", 70, "timeout"),
    ("unknown option or invalid corpus", 1, "env_failure"),
    ("", 0, "env_failure"),
])
def test_failed_round_is_not_reported_as_normal_fuzz(log, target_exit, kind):
    class FailedRunner(FakeRunner):
        def run_shell(self, inner_cmd, timeout_s=3600):
            self.commands.append(inner_cmd)
            return ExecResult(0, f"round_0_exit={target_exit}\n", "")

    runner = FailedRunner({0: log}, [])
    with pytest.raises(EpisodeExecutionError) as caught:
        EpisodeRunner(runner, "libx_fuzzer").run_episodes([10, 20])
    assert caught.value.failure_kind == kind
    # build.sh + binary check + the single failing round
    assert len(runner.commands) == 3
    assert runner.commands[0] == "sh /workspace/harness/build.sh"


def test_round_exit_marker_is_required_even_when_log_contains_coverage():
    class NoStatusRunner(FakeRunner):
        def run_shell(self, inner_cmd, timeout_s=3600):
            return ExecResult(0, "", "")

    with pytest.raises(EpisodeExecutionError, match="no target exit status"):
        EpisodeRunner(NoStatusRunner({0: SAMPLE_ROUND_LOG}, []), "libx_fuzzer").run_episodes([10])


def test_missing_feature_measurement_does_not_become_zero_coverage():
    no_ft = "stat::number_of_executed_units: 30\n"
    runner = FakeRunner({0: SAMPLE_ROUND_LOG, 1: no_ft, 2: SAMPLE_ROUND_LOG, 3: SAMPLE_ROUND_LOG}, [])
    report = EpisodeRunner(runner, "libx_fuzzer").run_episodes([10] * 4)
    assert report.plateau_stop is False
    assert len(report.rounds) == 4
    assert report.rounds[1].ft is None


def test_crashes_are_bound_to_their_actual_round_without_reusing_first_signature():
    second = CRASH_LOG.replace("heap-buffer-overflow", "heap-use-after-free").replace("x_parse", "x_free")
    runner = FakeRunner(
        {0: CRASH_LOG, 1: second}, [],
        round_crashes={0: ["crash-first"], 1: ["crash-second"]}, preexisting=["crash-old"],
    )
    report = EpisodeRunner(runner, "libx_fuzzer").run_episodes([10, 10])
    assert [(c.input_name, c.round_index) for c in report.crashes] == [("crash-first", 0), ("crash-second", 1)]
    assert report.crashes[0].root_cause_key != report.crashes[1].root_cause_key


def test_multiple_new_crashes_in_one_round_keep_unknown_attribution():
    runner = FakeRunner({0: CRASH_LOG}, [], round_crashes={0: ["crash-a", "crash-b"]})
    report = EpisodeRunner(runner, "libx_fuzzer").run_episodes([10])
    assert len(report.crashes) == 2
    assert {c.root_cause_key for c in report.crashes} == {"unattributed"}
    assert {c.fault_kind for c in report.crashes} == {"unknown"}


@pytest.mark.parametrize("returncode, kind", [
    (125, "env_failure"),
    (137, "oom"),
    (143, "timeout"),
])
def test_docker_resource_exit_is_classified_with_no_real_process(monkeypatch, returncode, kind):
    monkeypatch.setattr(subprocess, "run", lambda *args, **kw: subprocess.CompletedProcess(args[0], returncode, "", "failed"))
    with pytest.raises(EpisodeExecutionError) as caught:
        SubprocessDockerRunner("fake/workspace").run_shell("unused")
    assert caught.value.failure_kind == kind


@pytest.mark.parametrize("returncode", [1, 2, 126, 127])
def test_docker_generic_nonzero_is_returned_for_contextual_classification(monkeypatch, returncode):
    # A generic inner-command nonzero (compile error, target exit, missing
    # binary) is RETURNED, not raised, so the caller that knows the context
    # (build.sh vs a fuzz round) labels it build_failed / target_missing.
    monkeypatch.setattr(subprocess, "run", lambda *args, **kw: subprocess.CompletedProcess(args[0], returncode, "out", "err"))
    res = SubprocessDockerRunner("fake/workspace").run_shell("unused")
    assert res.returncode == returncode


def test_docker_timeout_removes_only_its_named_container(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        if "run" in argv:
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(EpisodeExecutionError) as caught:
        SubprocessDockerRunner("fake/workspace").run_shell("unused", timeout_s=3)
    assert caught.value.failure_kind == "timeout"
    name = calls[0][calls[0].index("--name") + 1]
    assert calls[1] == ["docker", "rm", "--force", name]


@pytest.mark.parametrize("budgets", [[], [0], [-1], [1.5], [True]])
def test_invalid_budget_fails_before_execution(budgets):
    runner = FakeRunner({}, [])
    with pytest.raises(ValueError, match="positive integer"):
        EpisodeRunner(runner, "libx_fuzzer").run_episodes(budgets)
    assert runner.commands == []


# --- WP4 combination tests: verdict taxonomy, budget upper bound, coverage ---


class _BuildFailRunner(FakeRunner):
    """build.sh exits nonzero (compile/link error) and no binary is produced."""

    def run_shell(self, inner_cmd, timeout_s=3600):
        self.commands.append(inner_cmd)
        if inner_cmd == "sh /workspace/harness/build.sh":
            return ExecResult(1, "", "fatal error: lexbor/core/conv.h: No such file or directory")
        return ExecResult(0, "", "")


class _MissingBinaryRunner(FakeRunner):
    """build.sh succeeds but the fuzz binary is never produced."""

    def run_shell(self, inner_cmd, timeout_s=3600):
        self.commands.append(inner_cmd)
        if inner_cmd.startswith("test -x "):
            return ExecResult(1, "", "")
        return ExecResult(0, "", "")


def test_build_failure_aborts_before_any_fuzz_round():
    runner = _BuildFailRunner({}, [])
    with pytest.raises(EpisodeExecutionError) as caught:
        EpisodeRunner(runner, "libx_fuzzer").run_episodes([60, 60])
    assert caught.value.failure_kind == "build_failed"
    # build.sh ran; NO fuzz round command was ever issued.
    assert runner.commands == ["sh /workspace/harness/build.sh"]


def test_missing_binary_is_target_missing_and_no_normal_round():
    runner = _MissingBinaryRunner({0: SAMPLE_ROUND_LOG}, [])
    with pytest.raises(EpisodeExecutionError) as caught:
        EpisodeRunner(runner, "libx_fuzzer").run_episodes([60, 60])
    assert caught.value.failure_kind == "target_missing"
    # build.sh + the existence check ran; no fuzz round.
    assert runner.commands[0] == "sh /workspace/harness/build.sh"
    assert not any("round_0" in c for c in runner.commands)


def test_clean_round_verdict_is_clean_and_crash_round_is_target_crash():
    runner = FakeRunner({0: SAMPLE_ROUND_LOG, 1: CRASH_LOG}, [])
    rep = EpisodeRunner(runner, "libx_fuzzer").run_episodes([10, 10])
    assert rep.rounds[0].verdict == "clean"
    assert rep.rounds[1].verdict == "target_crash"
    # only a real sanitizer fault counts as a target fault; resource/build/env
    # terminations raise and never land here.
    assert rep.rounds[1].verdict in RunVerdict.TARGET_FAULTS


def test_pure_ubsan_exit1_is_target_crash_not_env_failure():
    """Regression: libFuzzer+UBSan exits 1 with NO ``ERROR:`` prefix.  The old
    ERROR-only regex left parsed.crashed=False and _validate_round raised
    ENV_FAILURE, dropping the crash descriptor.  Now the shared sanitizer
    classifier recognises the UBSan marker so the round survives as a real
    target fault and the artifact is bound into a CrashRecord."""

    class UbsanExitRunner(FakeRunner):
        def run_shell(self, inner_cmd, timeout_s=3600):
            self.commands.append(inner_cmd)
            m = re.search(r"echo round_(\d+)_exit", inner_cmd)
            if not m:
                return ExecResult(0, "", "")
            index = int(m.group(1))
            if index == 0:
                # the container wrote exactly one UBSan artifact this round
                self._visible_crashes.extend(["crash-ubsan1"])
            return ExecResult(0, f"round_{index}_exit={1 if index == 0 else 0}\n", "")

    runner = UbsanExitRunner({0: PURE_UBSAN_LOG, 1: SAMPLE_ROUND_LOG}, [])
    rep = EpisodeRunner(runner, "uavs3d_fuzzer").run_episodes([10, 10])
    # round 0: the UBSan fault survives as target_crash instead of ENV_FAILURE
    assert rep.rounds[0].crashed is True
    assert rep.rounds[0].verdict == RunVerdict.TARGET_CRASH
    # the crash descriptor WAS generated and bound to the artifact
    assert len(rep.crashes) == 1
    assert rep.crashes[0].input_name == "crash-ubsan1"
    assert rep.crashes[0].root_cause_key  # attributed via the shared classifier
    # the later clean round is still clean
    assert rep.rounds[1].verdict == RunVerdict.CLEAN


def test_oom_does_not_produce_a_round_result_or_a_crash():
    # marker 137 (OOM-kill) raises before any RoundResult/record is built.
    class OomRunner(FakeRunner):
        def run_shell(self, inner_cmd, timeout_s=3600):
            self.commands.append(inner_cmd)
            if "round_0" in inner_cmd:
                return ExecResult(0, "round_0_exit=137\n", "")
            return ExecResult(0, "", "")

    runner = OomRunner({0: SAMPLE_ROUND_LOG}, [])
    with pytest.raises(EpisodeExecutionError) as caught:
        EpisodeRunner(runner, "libx_fuzzer").run_episodes([10, 10])
    assert caught.value.failure_kind == "oom"
    # no crash artifact, no candidate: resource termination is not a finding.
    assert not hasattr(caught.value, "crashes")


def test_total_budget_upper_bound_stops_loop_inside_run():
    runner = FakeRunner({idx: SAMPLE_ROUND_LOG for idx in range(6)}, [])
    budgets = [10, 10, 10, 10]
    rep = EpisodeRunner(runner, "libx_fuzzer").run_episodes(budgets, total_budget_s=25)
    # round0(10)+round1(10)=20 <=25; round2(10) would make 30 > 25 -> stop.
    assert [r.secs for r in rep.rounds] == [10, 10]
    assert rep.spent_seconds == 20
    assert rep.remaining_seconds == 5


def test_cov_unavailable_is_recorded_not_fabricated():
    runner = FakeRunner({0: SAMPLE_ROUND_LOG}, [])
    rep = EpisodeRunner(
        runner, "libx_fuzzer",
        cov_sets_provider=lambda: '{"status":"unavailable"}',
    ).run_episodes([10])
    assert rep.coverage_status == "unavailable"
    assert rep.functions_pct == 0.0 and rep.regions_pct == 0.0 and rep.lines_pct == 0.0
    assert rep.blocker_class == "no-reachable-set"


def test_cov_report_splits_ft_from_function_region_line_and_zero_count():
    # llvm-cov blob: one function hit, one function with count 0, and separate
    # region/line percentages. count=0 must NOT be observed.
    blob = (
        '{"status":"ok","reachable":["hit","zero"],"observed":["hit"],'
        '"metrics":{"functions":{"percent":50.0},"regions":{"percent":40.0},'
        '"lines":{"percent":45.0}}}'
    )
    from vulnagent.automation.episode_runner import parse_cov_report
    report = parse_cov_report(blob)
    assert report.status == "ok"
    assert report.observed == {"hit"}  # count=0 excluded
    assert report.functions_pct == 50.0
    assert report.regions_pct == 40.0
    assert report.lines_pct == 45.0
    # ft (libFuzzer edges) lives separately on RoundResult, never conflated here.


def test_cov_binary_identity_is_fixed_not_globbed():
    from vulnagent.automation.episode_runner import build_cov_sets_cmd
    cmd = build_cov_sets_cmd("lexbor_fuzzer_cov")
    assert "/workspace/build/lexbor_fuzzer_cov" in cmd
    assert "ls /workspace/build/*_cov" not in cmd  # no wildcard selection
    # missing cov binary/profile writes an explicit unavailable marker
    assert '"status":"unavailable"' in cmd


class _ShaRunner(FakeRunner):
    """FakeRunner that answers sha256sum like a real container would."""
    def run_shell(self, inner_cmd: str, timeout_s: int = 3600):
        if "sha256sum" in inner_cmd:
            self.commands.append(inner_cmd)
            return ExecResult(0, "5404191a29e334e5428c35e16416cf0367bdae4432d96d62041810fb75728dff  /workspace/crashes/crash-abc\n", "")
        return super().run_shell(inner_cmd, timeout_s)


def test_crash_record_binds_input_sha256_and_stages_pocs():
    """e2e problem 3: CrashRecord carries the byte SHA-256 and the input is
    auto-copied into pocs/ by the runner -- no orchestrator step required."""
    runner = _ShaRunner({0: CRASH_LOG}, ["crash-abc"])
    rep = EpisodeRunner(runner, "libx_fuzzer").run_episodes([10])
    assert len(rep.crashes) == 1
    rec = rep.crashes[0]
    assert rec.input_sha256 == "5404191a29e334e5428c35e16416cf0367bdae4432d96d62041810fb75728dff"
    # sha256sum asked for the crash file
    assert any("sha256sum" in c and "crash-abc" in c for c in runner.commands)
    # a pocs copy command was emitted, keyed by the sanitized root cause
    poc_cmds = [c for c in runner.commands if "cp" in c and "/workspace/pocs/" in c]
    assert poc_cmds
    assert "5404191a29e334e5428c35e16416cf0367bdae4432d96d62041810fb75728dff.bin" in poc_cmds[0]
    # the unsafe ClusterFuzz key (spaces/pipes) is sanitized into the dir name
    assert "|" not in poc_cmds[0] and " ;" not in poc_cmds[0]
