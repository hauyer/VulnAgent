"""Unit tests for vulnagent.automation.episode_runner. No docker: fake runner."""
from __future__ import annotations

import io
import json
import re
import shlex
import subprocess
import threading
import time

import pytest

from vulnagent.automation.episode_runner import (
    COV_SETS_INNER_CMD,
    EpisodeExecutionError,
    EpisodeReport,
    EpisodeRunner,
    ExecResult,
    RoundResult,
    RunVerdict,
    SubprocessDockerRunner,
    bound_episode_budgets,
    parse_cov_sets_json,
    parse_round_log,
)
from vulnagent.utils.research_operation import bind_research_operation


@pytest.fixture(autouse=True)
def _image_available(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the runner tests docker-free; the probe is tested in tests/harness."""
    import vulnagent.automation.episode_runner as episode_runner_module

    monkeypatch.setattr(
        episode_runner_module,
        "require_image_available_sync",
        lambda *args, **kwargs: None,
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


def test_bound_episode_budgets_trims_rounds_to_local_cap() -> None:
    assert bound_episode_budgets((60, 60, 90), 100.9) == (60, 40)
    assert bound_episode_budgets((60, 60), 0.9) == ()
    with pytest.raises(ValueError, match="positive integer"):
        bound_episode_budgets((60, 0), 60)


def test_episode_runner_accepts_only_workspace_corpus_and_sets_fixed_seed() -> None:
    runner = EpisodeRunner(
        FakeRunner({}, []), "target_fuzzer",
        already_built=True,
        working_corpus_path="/workspace/seed-probes/candidate corpus",
        random_seed=123,
        focus_function="x_parse",
    )
    command = runner._round_cmd(0, 30, False)
    assert "'/workspace/seed-probes/candidate corpus'/" in command
    assert "-seed=123" in command
    assert "-focus_function=x_parse" in command
    with pytest.raises(ValueError, match="inside /workspace"):
        EpisodeRunner(
            FakeRunner({}, []), "target_fuzzer",
            working_corpus_path="/tmp/outside",
        )


def test_subprocess_docker_runner_checkpoint_identity_tracks_container_config(
    tmp_path,
) -> None:
    workspace = tmp_path / "workspace"
    seed = tmp_path / "seeds"
    first = SubprocessDockerRunner(
        host_workspace=workspace, image="research-base:m1", docker_bin="docker",
        cpus=2.0, memory="2g", pids_limit=256,
        read_only_mounts=((seed, "/workspace/seed_corpus/"),),
    )
    changed = SubprocessDockerRunner(
        host_workspace=workspace, image="research-base:m2", docker_bin="docker",
        cpus=2.0, memory="2g", pids_limit=256,
        read_only_mounts=((seed, "/workspace/seed_corpus/"),),
    )

    identity = first.checkpoint_identity()
    assert identity["image"] == "research-base:m1"
    assert identity["read_only_mounts"] == [
        {"host": first._container_path(seed),
         "container": "/workspace/seed_corpus/"},
    ]
    assert identity != changed.checkpoint_identity()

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

    def list_crash_files(self, timeout_s: float = 60):
        return list(self._visible_crashes)

    def read_file(self, container_path: str, timeout_s: float = 60):
        for idx, text in self._logs.items():
            if container_path.endswith(f"round_{idx}.log"):
                return text
        return ""


def test_parse_round_log_done_line():
    r = parse_round_log(SAMPLE_ROUND_LOG)
    assert r.cov == 20
    assert r.ft == 60
    assert r.initial_ft == 35
    assert r.executed == 12345
    assert r.execution_count_source == "final_stats"
    assert r.execution_count_complete is True
    assert r.execs_per_sec == 205
    assert r.new_units == 3
    assert r.crashed is False


def test_parse_round_log_crash_fallback_pulse():
    r = parse_round_log(CRASH_LOG)
    assert r.crashed is True
    # No DONE line: falls back to last cov/ft pulse.
    assert r.cov == 12
    assert r.ft == 35
    assert r.initial_ft == 35


def test_single_round_inline_feature_bounds_use_inited_and_final_values():
    round_result = parse_round_log(
        "#66 INITED cov: 3433 ft: 9333\n"
        "#338491 NEW cov: 4624 ft: 16382\n"
        "DONE cov: 4624 ft: 16382 exec/s: 1126\n"
    )
    episode = EpisodeReport(
        rounds=(round_result,), plateau_stop=False,
        plateau_reason="insufficient_history", plateau_flat_rounds=0,
        gap_ratio=0.0, blocker_class="no-reachable-set", crashes=(),
        runner="fake",
    )

    assert episode.inline_feature_bounds == (9333, 16382)

    missing_init = EpisodeReport(
        rounds=(RoundResult(
            round_index=0, secs=1, cov=10, ft=20, executed=1,
            new_units=0, crashed=False, ignore_crashes=False,
        ),),
        plateau_stop=False, plateau_reason="", plateau_flat_rounds=0,
        gap_ratio=0.0, blocker_class="unknown", crashes=(), runner="fake",
    )
    assert missing_init.inline_feature_bounds == (None, 20)


def test_parse_round_log_preserves_incomplete_fork_progress_count():
    r = parse_round_log("#987: cov: 12 ft: 35 corp: 4/8b\n")
    assert r.executed == 987
    assert r.execution_count_source == "progress_counter"
    assert r.execution_count_complete is False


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


def test_short_remaining_budget_runs_a_shortened_final_round():
    """311 s left must fund a 161 s round, not be reported as exhaustion."""
    class AvailableRunner(FakeRunner):
        available = 311.0

    runner = AvailableRunner({0: SAMPLE_ROUND_LOG}, [])
    report = EpisodeRunner(runner, "libx_fuzzer").run_episodes([240], total_budget_s=900)
    assert report.rounds, "a shortened final round must still run"
    assert report.rounds[0].secs == 161  # 311 - 30 (timeout) - 120 (readback)
    assert report.failure_kind is None


def test_remainder_below_the_useful_minimum_is_exhaustion():
    class AvailableRunner(FakeRunner):
        available = 140.0  # 140 - 30 - 120 = -10

    runner = AvailableRunner({}, [])
    report = EpisodeRunner(runner, "libx_fuzzer").run_episodes([240], total_budget_s=900)
    assert report.rounds == ()
    assert report.failure_kind == RunVerdict.BUDGET_EXHAUSTED


def test_round_output_quota_seals_a_prefix_and_never_counts_as_clean():
    """A flooding round must be stopped at the quota and sealed, not timed out."""
    log = (
        "#100 INITED cov: 20 ft: 60\n"
        "#2000: cov: 40 ft: 120 corp: 3/0b\n"
        "\n[vulnagent] round_output_quota_exceeded kept_bytes=8388608 quota_bytes=8388608\n"
    )

    class QuotaRunner(FakeRunner):
        def run_shell(self, inner_cmd: str, timeout_s: int = 3600):
            self.commands.append(inner_cmd)
            m = re.search(r"echo round_(\d+)_exit", inner_cmd)
            if not m:
                return ExecResult(returncode=0, stdout="", stderr="")
            index = int(m.group(1))
            return ExecResult(
                returncode=0,
                stdout=(
                    f"round_{index}_output_quota=exceeded kept_bytes=12345\n"
                    f"round_{index}_exit=143\n"
                ),
                stderr="",
            )

    runner = QuotaRunner({0: log}, [])
    with pytest.raises(EpisodeExecutionError) as caught:
        EpisodeRunner(runner, "libx_fuzzer").run_episodes([240])
    assert caught.value.failure_kind == RunVerdict.OUTPUT_LIMIT
    report = caught.value.partial_report
    assert report is not None
    assert report.failure_kind == RunVerdict.OUTPUT_LIMIT
    # The round is present with real prefix coverage, and marked as truncated.
    assert len(report.rounds) == 1
    limited = report.rounds[0]
    assert limited.verdict == RunVerdict.OUTPUT_LIMIT
    assert limited.output_quota_exceeded is True
    # output_bytes is the shell's measured total (wrapper log + worker logs),
    # not just the wrapper log that libFuzzer's -jobs mode echoes at the end.
    assert limited.output_bytes == 12345
    assert limited.ft == 120 and limited.cov == 40
    # The schedule stops: no second round is launched after the flood.
    round_commands = [c for c in runner.commands if "echo round_1_exit" in c]
    assert round_commands == []


def test_round_command_carries_an_in_container_output_watchdog():
    runner = FakeRunner({0: SAMPLE_ROUND_LOG}, [])
    episode = EpisodeRunner(runner, "libx_fuzzer")
    cmd = episode._round_cmd(0, 60, False)
    # Regression: libFuzzer -jobs writes the real stream to fuzz-0.log in its
    # CWD and only echoes it into the wrapper log when the job ends. The
    # watchdog must therefore run the fuzzer in a per-round job directory and
    # sum BOTH files, otherwise it reads ~0 bytes while a flooding target
    # writes unbounded bytes to the child log.
    assert "round_0.d" in cmd
    assert "cd /workspace/rounds/round_0.d && exec" in cmd
    assert 'for __f in /workspace/rounds/round_0.log /workspace/rounds/round_0.d/fuzz-*.log' in cmd
    assert 'wc -c < "$__f"' in cmd
    assert "-ge 8388608" in cmd
    assert "round_0_output_quota=exceeded kept_bytes=$kept" in cmd
    assert "round_0_exit=$rc" in cmd
    # The fuzzer is a background job so the watchdog can observe it.
    assert "fuzz_pid=$!" in cmd
    # A TERM'd -jobs parent can leave its worker writing; the quota path also
    # kills any surviving worker of this exact binary.
    assert "pkill -KILL -f" in cmd



def test_run_episodes_preserves_execution_count_metadata_from_log():
    runner = FakeRunner({0: SAMPLE_ROUND_LOG}, [])
    report = EpisodeRunner(runner, "libx_fuzzer").run_episodes([10])

    assert report.rounds[0].initial_ft == 35
    assert report.inline_feature_bounds == (35, 60)
    assert report.rounds[0].executed == 12345
    assert report.rounds[0].execution_count_source == "final_stats"
    assert report.rounds[0].execution_count_complete is True


def test_crash_listing_error_preserves_completed_round_as_partial_report():
    class ListingFailureRunner(FakeRunner):
        def __init__(self):
            super().__init__({0: SAMPLE_ROUND_LOG}, [])
            self.list_calls = 0

        def list_crash_files(self, timeout_s: float = 60):
            self.list_calls += 1
            if self.list_calls == 2:
                raise OSError("crash directory unavailable after round")
            return super().list_crash_files(timeout_s=timeout_s)

    runner = ListingFailureRunner()
    with pytest.raises(EpisodeExecutionError) as caught:
        EpisodeRunner(runner, "libx_fuzzer").run_episodes([10])

    partial = caught.value.partial_report
    assert partial is not None
    assert partial.failure_kind == RunVerdict.ENV_FAILURE
    assert len(partial.rounds) == 1
    assert partial.rounds[0].execution_count_source == "final_stats"
    assert partial.rounds[0].execution_count_complete is True


def test_run_episodes_builds_before_rounds_and_propagates_fuzz_exit_code():
    logs = {0: SAMPLE_ROUND_LOG}
    runner = FakeRunner(logs, crashes=[])
    EpisodeRunner(runner, "libx_fuzzer").run_episodes([60])
    # build.sh is the very first container command, before any fuzz round
    assert runner.commands[0] == "sh /workspace/harness/build.sh"
    round_cmd = next(c for c in runner.commands if "round_0" in c)
    # ends with the fuzz command's own exit code, not a silent echo
    assert "exit $rc" in round_cmd


def test_run_build_delivers_build_output_to_provenance_sink():
    runner = FakeRunner({0: SAMPLE_ROUND_LOG}, crashes=[])
    captured: list[ExecResult] = []

    EpisodeRunner(
        runner, "libx_fuzzer", build_log_sink=captured.append,
    ).run_episodes([60])

    assert len(captured) == 1
    assert captured[0].returncode == 0
    assert runner.commands[0] == "sh /workspace/harness/build.sh"


def test_run_build_routes_build_and_binary_check_through_injected_action():
    runner = FakeRunner({0: SAMPLE_ROUND_LOG}, crashes=[])
    calls: list[tuple[str, float]] = []

    def run_action(command: str, timeout_s: float) -> ExecResult:
        calls.append((command, timeout_s))
        return runner.run_shell(command, timeout_s=timeout_s)

    EpisodeRunner(
        runner, "libx_fuzzer", build_action=run_action,
    ).run_build()

    assert calls == [
        ("sh /workspace/harness/build.sh", 1800.0),
        ("test -x /workspace/build/libx_fuzzer", 30.0),
    ]
    assert runner.commands == [command for command, _ in calls]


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


def test_docker_argv_is_network_isolated(tmp_path):
    import os
    from vulnagent.automation.episode_runner import SubprocessDockerRunner
    workspace = tmp_path / "rel" / "ws"
    workspace.mkdir(parents=True)
    r = SubprocessDockerRunner(host_workspace=workspace, image="research-base:m1", docker_bin="docker")
    argv = r._base()
    assert "--pull=never" in argv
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
    # SIGKILL alone does not establish that the target was OOM-killed.
    (SAMPLE_ROUND_LOG, 137, "env_failure"),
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
    # Both artifacts came from one unambiguous sanitizer event, so the event
    # fingerprint is shared while individual root-cause attribution stays unknown.
    assert len({c.crash_fingerprint for c in report.crashes}) == 1
    assert all(c.fingerprint_kind == "crash_event" for c in report.crashes)


def test_multiple_sanitizer_traces_do_not_share_an_invented_event_identity():
    second_trace = CRASH_LOG.replace("heap-buffer-overflow", "stack-buffer-overflow")
    runner = FakeRunner(
        {0: CRASH_LOG + second_trace}, [],
        round_crashes={0: ["crash-a", "crash-b"]},
    )
    report = EpisodeRunner(runner, "libx_fuzzer").run_episodes([10])
    assert {c.root_cause_key for c in report.crashes} == {"unattributed"}
    assert all(not c.crash_fingerprint for c in report.crashes)
    assert all(not c.fingerprint_kind for c in report.crashes)


@pytest.mark.parametrize("returncode, kind", [
    (125, "env_failure"),
    (137, "env_failure"),
    (143, "timeout"),
])
def test_docker_resource_exit_is_classified_with_no_real_process(
    monkeypatch, tmp_path, returncode, kind,
):
    class Proc:
        def __init__(self, *args, **kwargs):
            self.returncode = returncode
            self.stdout = io.BytesIO()
            self.stderr = io.BytesIO()

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            return self.returncode

    monkeypatch.setattr(subprocess, "Popen", Proc)
    with pytest.raises(EpisodeExecutionError) as caught:
        SubprocessDockerRunner(tmp_path, image="research-base:test").run_shell("unused")
    assert caught.value.failure_kind == kind


@pytest.mark.parametrize("returncode", [1, 2, 126, 127])
def test_docker_generic_nonzero_is_returned_for_contextual_classification(
    monkeypatch, tmp_path, returncode,
):
    # A generic inner-command nonzero (compile error, target exit, missing
    # binary) is RETURNED, not raised, so the caller that knows the context
    # (build.sh vs a fuzz round) labels it build_failed / target_missing.
    class Proc:
        def __init__(self, *args, **kwargs):
            self.returncode = returncode
            self.stdout = io.BytesIO(b"out")
            self.stderr = io.BytesIO(b"err")

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            return self.returncode

    monkeypatch.setattr(subprocess, "Popen", Proc)
    res = SubprocessDockerRunner(tmp_path, image="research-base:test").run_shell("unused")
    assert res.returncode == returncode


def test_runner_invocation_identity_is_captured_without_command_text(monkeypatch, tmp_path):
    class Proc:
        returncode = 0

        def __init__(self, *args, **kwargs):
            self.stdout = io.BytesIO()
            self.stderr = io.BytesIO()

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            return self.returncode

    monkeypatch.setattr(subprocess, "Popen", Proc)
    command = "echo private-command-contents"
    runner = SubprocessDockerRunner(tmp_path, image="research-base:test")
    with bind_research_operation("op-runner-test") as capture:
        result = runner.run_shell(command, timeout_s=7)

    summary = capture.snapshot()
    assert result.returncode == 0
    assert summary["operation_id"] == "op-runner-test"
    assert summary["call_count"] == 1
    call = summary["calls"][0]
    assert call["runner"] == "SubprocessDockerRunner"
    assert call["image"] == "research-base:test"
    assert call["timeout_seconds"] == 7
    assert len(call["inner_command_sha256"]) == 64
    assert len(call["runner_argv_sha256"]) == 64
    assert command not in str(summary)


def test_docker_timeout_removes_only_its_named_container(monkeypatch, tmp_path):
    calls = []

    class TimedOutProc:
        def __init__(self, argv, **kwargs):
            self.argv = argv
            self.returncode = None
            self.stdout = io.BytesIO()
            self.stderr = io.BytesIO()

        def poll(self):
            return self.returncode

        def terminate(self):
            self.returncode = -15

        def wait(self, timeout=None):
            return self.returncode

        def kill(self):
            self.returncode = -9

    def fake_run(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(subprocess, "Popen", TimedOutProc)
    with pytest.raises(EpisodeExecutionError) as caught:
        SubprocessDockerRunner(tmp_path, image="research-base:test").run_shell("unused", timeout_s=0.02)
    assert caught.value.failure_kind == "timeout"
    assert len(calls) == 1
    assert calls[0][:3] == ["docker", "rm", "--force"]


def test_docker_timeout_force_kills_unresponsive_client_and_removes_its_container(
    monkeypatch, tmp_path,
):
    calls = []
    processes = []

    class UnresponsiveProc:
        def __init__(self, argv, **kwargs):
            self.argv = list(argv)
            self.returncode = None
            self.stdout = io.BytesIO()
            self.stderr = io.BytesIO()
            self.terminate_calls = 0
            self.kill_calls = 0
            processes.append(self)

        def poll(self):
            return self.returncode

        def terminate(self):
            self.terminate_calls += 1
            # Simulate a Docker CLI process that ignores SIGTERM.

        def wait(self, timeout=None):
            if self.returncode is None:
                raise subprocess.TimeoutExpired(self.argv, timeout)
            return self.returncode

        def kill(self):
            self.kill_calls += 1
            self.returncode = -9

    def fake_run(argv, **kwargs):
        calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "Popen", UnresponsiveProc)
    monkeypatch.setattr(subprocess, "run", fake_run)

    with pytest.raises(EpisodeExecutionError) as caught:
        SubprocessDockerRunner(tmp_path, image="research-base:test").run_shell("unused", timeout_s=0.02)

    assert caught.value.failure_kind == "timeout"
    assert len(processes) == 1
    assert processes[0].terminate_calls == 1
    assert processes[0].kill_calls == 1
    assert len(calls) == 1
    assert calls[0][:3] == ["docker", "rm", "--force"]
    container_name = processes[0].argv[processes[0].argv.index("--name") + 1]
    assert calls[0][3] == container_name
    assert container_name.startswith("vulnagent-episode-")


def test_docker_cancel_stops_only_active_container(monkeypatch, tmp_path):
    calls = []
    process_started = threading.Event()

    class BlockingProc:
        def __init__(self, argv, **kwargs):
            self.argv = argv
            self.returncode = None
            self.stdout = io.BytesIO()
            self.stderr = io.BytesIO()
            self.stopped = threading.Event()
            process_started.set()

        def poll(self):
            return self.returncode

        def terminate(self):
            self.returncode = -15
            self.stopped.set()

        def wait(self, timeout=None):
            return self.returncode

        def kill(self):
            self.returncode = -9
            self.stopped.set()

    def fake_run(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "Popen", BlockingProc)
    monkeypatch.setattr(subprocess, "run", fake_run)
    runner = SubprocessDockerRunner(tmp_path, image="research-base:test")
    outcomes = []

    def run():
        try:
            runner.run_shell("unused", timeout_s=30)
        except EpisodeExecutionError as exc:
            outcomes.append(exc.failure_kind)

    worker = threading.Thread(target=run)
    worker.start()
    assert process_started.wait(timeout=2)
    deadline = time.monotonic() + 2
    while runner._active_container_name is None and time.monotonic() < deadline:
        time.sleep(0.005)
    active_name = runner._active_container_name
    assert active_name
    runner.cancel()
    worker.join(timeout=2)

    assert not worker.is_alive()
    assert outcomes == [RunVerdict.CANCELLED]
    assert calls == [["docker", "rm", "--force", active_name]]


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


def test_unconfirmed_sigkill_does_not_produce_an_oom_verdict_or_crash():
    # Exit 137 alone is not enough evidence to classify an OOM.
    class OomRunner(FakeRunner):
        def run_shell(self, inner_cmd, timeout_s=3600):
            self.commands.append(inner_cmd)
            if "round_0" in inner_cmd:
                return ExecResult(0, "round_0_exit=137\n", "")
            return ExecResult(0, "", "")

    runner = OomRunner({0: SAMPLE_ROUND_LOG}, [])
    with pytest.raises(EpisodeExecutionError) as caught:
        EpisodeRunner(runner, "libx_fuzzer").run_episodes([10, 10])
    assert caught.value.failure_kind == "env_failure"
    # no crash artifact, no candidate: resource termination is not a finding.
    assert not hasattr(caught.value, "crashes")


def test_later_round_failure_carries_prior_crash_and_round_facts():
    class CrashThenTimeoutRunner(FakeRunner):
        def run_shell(self, inner_cmd, timeout_s=3600):
            match = re.search(r"echo round_(\d+)_exit", inner_cmd)
            if match and int(match.group(1)) == 1:
                raise EpisodeExecutionError(RunVerdict.TIMEOUT, "round 1 timeout")
            return super().run_shell(inner_cmd, timeout_s=timeout_s)

    runner = CrashThenTimeoutRunner(
        {0: CRASH_LOG, 1: SAMPLE_ROUND_LOG}, [],
        round_crashes={0: ["crash-first"]},
    )
    with pytest.raises(EpisodeExecutionError) as caught:
        EpisodeRunner(runner, "libx_fuzzer").run_episodes([10, 10])

    partial = caught.value.partial_report
    assert partial is not None
    assert partial.failure_kind == RunVerdict.TIMEOUT
    assert len(partial.rounds) == 1
    assert partial.rounds[0].crashed is True
    assert [crash.input_name for crash in partial.crashes] == ["crash-first"]


def test_total_budget_upper_bound_stops_loop_inside_run():
    runner = FakeRunner({idx: SAMPLE_ROUND_LOG for idx in range(6)}, [])
    budgets = [10, 10, 10, 10]
    rep = EpisodeRunner(runner, "libx_fuzzer").run_episodes(budgets, total_budget_s=25)
    # round0(10)+round1(10)=20 <=25; round2(10) would make 30 > 25 -> stop.
    assert [r.secs for r in rep.rounds] == [10, 10]
    assert rep.spent_seconds == 20
    assert rep.remaining_seconds == 5


def test_task_budget_shortens_long_fuzz_round_and_leaves_readback_reserve():
    class BudgetedFakeRunner(FakeRunner):
        def __init__(self):
            super().__init__({0: SAMPLE_ROUND_LOG}, [])
            self.available = 600.0
            self.round_timeouts: list[float] = []

        def run_shell(self, inner_cmd: str, timeout_s: int = 3600):
            if "-max_total_time=" in inner_cmd:
                self.round_timeouts.append(float(timeout_s))
                seconds = int(re.search(r"-max_total_time=(\d+)", inner_cmd).group(1))
                self.available -= seconds
            return super().run_shell(inner_cmd, timeout_s=timeout_s)

    runner = BudgetedFakeRunner()
    report = EpisodeRunner(
        runner, "libx_fuzzer", already_built=True,
    ).run_episodes([600], total_budget_s=2400)

    # 600 available - 30 timeout overhead - 120 readback reserve = 450.
    assert [round_.secs for round_ in report.rounds] == [450]
    assert "-max_total_time=450" in runner.commands[0]
    assert runner.round_timeouts == [480.0]
    assert report.remaining_seconds == 150
    assert runner.available == 150.0


def test_episode_does_not_start_a_round_below_execution_and_readback_reserve():
    class BudgetedFakeRunner(FakeRunner):
        def __init__(self):
            super().__init__({0: SAMPLE_ROUND_LOG}, [])
            self.available = 149.0  # 149 - 30 - 120 < 30s useful minimum

    runner = BudgetedFakeRunner()
    report = EpisodeRunner(
        runner, "libx_fuzzer", already_built=True,
    ).run_episodes([600], total_budget_s=2400)

    assert report.rounds == ()
    assert report.failure_kind == RunVerdict.BUDGET_EXHAUSTED
    assert report.failure_reason
    assert not any("-max_total_time=" in command for command in runner.commands)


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


def test_fresh_coverage_replay_uses_exact_corpus_files_and_profile_identity():
    from vulnagent.automation.episode_runner import (
        build_cov_replay_cmd, build_cov_sets_cmd,
    )

    measurement_id = "a1b2c3d4e5f60718"
    replay = build_cov_replay_cmd(
        "lexbor_fuzzer_cov", measurement_id, max_len=8192)
    export = build_cov_sets_cmd(
        "lexbor_fuzzer_cov", measurement_id=measurement_id,
        identity={
            "build_hash": "build-1", "source_hash": "source-1",
            "harness_hash": "harness-1", "corpus_id": "corpus-1",
            "corpus_hash": "corpus-hash-1",
        },
    )

    assert "xargs -0 /workspace/build/lexbor_fuzzer_cov" in replay
    assert "-max_len=8192" in replay
    assert "-runs=" not in replay  # file-list mode replays without fuzzing
    assert f"/workspace/coverage/{measurement_id}/cov-%m-%p.profraw" in replay
    assert f"/workspace/coverage/{measurement_id}/cov-*.profraw" in export
    assert "llvm-profdata-18 merge \"$@\"" in export
    assert "HARNESS_SHA=harness-1" in export
    assert "CORPUS_SHA=corpus-hash-1" in export
    assert "measurement_id" in export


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
