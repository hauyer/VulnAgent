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
    # one container command per round, plus the mandatory build.sh first
    assert len(report.rounds) == 3
    assert len(runner.commands) == len(report.rounds) + 1
    assert runner.commands[0] == "sh /workspace/harness/build.sh"
    assert [r.secs for r in report.rounds] == [10, 20, 30]
    assert sum(r.secs for r in report.rounds) <= sum(budgets)


@pytest.mark.parametrize("log, target_exit, kind", [
    ("/workspace/build/missing: not found", 127, "missing_executable"),
    (SAMPLE_ROUND_LOG, 137, "resource_limit"),
    ("ERROR: AddressSanitizer: out of memory", 77, "resource_limit"),
    ("libFuzzer: timeout after 30 seconds", 70, "resource_limit"),
    ("unknown option or invalid corpus", 1, "execution"),
    ("", 0, "observation_missing"),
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
    # build.sh + the single failing round
    assert len(runner.commands) == 2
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


@pytest.mark.parametrize("returncode, kind", [(125, "infrastructure"), (127, "missing_executable"), (137, "resource_limit"), (1, "execution")])
def test_docker_exit_is_classified_with_no_real_process(monkeypatch, returncode, kind):
    monkeypatch.setattr(subprocess, "run", lambda *args, **kw: subprocess.CompletedProcess(args[0], returncode, "", "failed"))
    with pytest.raises(EpisodeExecutionError) as caught:
        SubprocessDockerRunner("fake/workspace").run_shell("unused")
    assert caught.value.failure_kind == kind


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
