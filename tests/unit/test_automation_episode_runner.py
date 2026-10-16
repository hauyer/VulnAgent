"""Unit tests for vulnagent.automation.episode_runner. No docker: fake runner."""
from __future__ import annotations

from vulnagent.automation.episode_runner import (
    EpisodeRunner,
    ExecResult,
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
    def __init__(self, logs: dict[int, str], crashes: list[str]):
        self._logs = logs
        self._crashes = crashes
        self.commands: list[str] = []

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600):
        self.commands.append(inner_cmd)
        return ExecResult(returncode=0, stdout="", stderr="")

    def list_crash_files(self):
        return list(self._crashes)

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


def test_parse_cov_sets_json_real_sets():
    reach, obs = parse_cov_sets_json(
        '{"reachable": ["a", "b", "c"], "observed": ["a", "b"]}'
    )
    assert reach == {"a", "b", "c"}
    assert obs == {"a", "b"}
    # malformed input degrades to empty sets, never raises
    assert parse_cov_sets_json("not json") == (set(), set())
    assert parse_cov_sets_json("") == (set(), set())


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
    # -v mount must be absolute + forward-slash (relative mount -> exit 125)
    mount = argv[argv.index("-v") + 1]
    host_side = mount.rsplit(":/workspace", 1)[0]
    assert os.path.isabs(host_side), host_side
    assert "\\" not in host_side, host_side
