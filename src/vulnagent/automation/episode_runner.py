"""Stage 3: closed-loop fuzz episodes inside the network-isolated container.

Runs the episode sequence the hand-run longhaul loop used
(``60/60/90/120s`` by default, round 0 crash-stop, later rounds
``-ignore_crashes=1`` so the coverage-plateau module sees a real ft series),
and makes calls into the existing decision modules after each round:

* :mod:`vulnagent.research.coverage_plateau` -- per-round observations and the
  early-stop / next-budget decision;
* :mod:`vulnagent.research.reachable_gap` -- reachable-vs-observed diff and
  blocker classification (sets come from llvm-cov, injected by the caller);
* :mod:`vulnagent.verification.crash_signature` -- root-cause key per crash.

Container interaction goes through the :class:`ContainerRunner` Protocol so the
episode orchestration is unit-testable without docker; the default
:class:`SubprocessDockerRunner` composes the exact manual invocation:
``docker run --rm --network none --entrypoint sh -v <workspace>:/workspace
research-base:m1``.
"""

from __future__ import annotations

import logging
import os
import re
import shlex
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, Sequence

from vulnagent.research import reachable_gap
from vulnagent.research.coverage_plateau import (
    RoundObservation,
    should_stop_on_plateau,
)
from vulnagent.verification import crash_signature

__all__ = [
    "RoundResult",
    "CrashRecord",
    "EpisodeReport",
    "ExecResult",
    "ContainerRunner",
    "SubprocessDockerRunner",
    "EpisodeRunner",
    "parse_round_log",
    "parse_cov_sets_json",
    "EpisodeExecutionError",
]

logger = logging.getLogger(__name__)

DEFAULT_ROUNDS: tuple[int, ...] = (60, 60, 90, 120)

#: Inner-shell step that turns a measured .profraw into a
#: build/cov_sets.json reachable/observed dump, using the llvm-18 tools that
#: ship inside research-base:m1 (same pipeline as
#: vulnagent.harness.clang_coverage, but executed in-container).
COV_SETS_INNER_CMD = (
    "PR=$(ls /workspace/build/*.profraw 2>/dev/null | head -1); "
    "BIN=$(ls /workspace/build/*_cov 2>/dev/null | head -1); "
    "if [ -n \"$PR\" ] && [ -n \"$BIN\" ]; then "
    "llvm-profdata-18 merge \"$PR\" -o /workspace/build/cov.profdata && "
    "llvm-cov-18 export --format=json -instr-profile=/workspace/build/cov.profdata \"$BIN\" "
    "> /workspace/build/cov_raw.json 2>/dev/null && "
    "python3 -c 'import json; d=json.load(open(\"/workspace/build/cov_raw.json\")); "
    "fs=[f for b in d.get(\"data\",[]) for f in b.get(\"functions\",[]) if f.get(\"name\")]; "
    "r={f[\"name\"] for f in fs}; "
    "o={f[\"name\"] for f in fs if isinstance(f.get(\"count\",0),(int,float)) and f.get(\"count\",0)>0}; "
    "print(json.dumps({\"reachable\":sorted(r),\"observed\":sorted(o)}))' "
    "> /workspace/build/cov_sets.json 2>/dev/null; "
    "cat /workspace/build/cov_sets.json; "
    "fi"
)


def parse_cov_sets_json(text: str) -> tuple[set[str], set[str]]:
    """Pure parser for a ``cov_sets.json`` blob into (reachable, observed).

    Empty/malformed input degrades to two empty sets rather than raising --
    gap analysis then records ``no-reachable-set`` instead of fabricating names.
    """
    import json
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return set(), set()
    if not isinstance(data, dict):
        return set(), set()
    reachable = data.get("reachable")
    observed = data.get("observed")
    if not isinstance(reachable, list) or not isinstance(observed, list):
        return set(), set()
    reachable_names = {name for name in reachable if isinstance(name, str) and name}
    observed_names = {name for name in observed if isinstance(name, str) and name}
    return reachable_names, observed_names & reachable_names

_ENV_EXPORT = (
    "export ASAN_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer-18; "
    "export LLVM_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer-18; "
    "export ASAN_OPTIONS=symbolize=1:detect_leaks=0; "
    "export UBSAN_OPTIONS=symbolize=1:halt_on_error=0:print_stacktrace=0; "
)


@dataclass(frozen=True, slots=True)
class RoundResult:
    """Parsed outcome of one libFuzzer round log."""

    round_index: int
    secs: int
    cov: int | None
    ft: int | None
    executed: int | None
    new_units: int | None
    crashed: bool
    ignore_crashes: bool


@dataclass(frozen=True, slots=True)
class CrashRecord:
    """One crash artifact discovered during the episodes."""

    input_name: str
    round_index: int
    fault_kind: str
    root_cause_key: str


@dataclass(frozen=True, slots=True)
class ExecResult:
    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True, slots=True)
class EpisodeReport:
    rounds: tuple[RoundResult, ...]
    plateau_stop: bool
    plateau_reason: str
    plateau_flat_rounds: int
    gap_ratio: float
    blocker_class: str
    crashes: tuple[CrashRecord, ...]
    runner: str


class EpisodeExecutionError(RuntimeError):
    """A failed execution, distinguished from a target sanitizer finding."""

    def __init__(self, failure_kind: str, message: str) -> None:
        super().__init__(message)
        self.failure_kind = failure_kind


def parse_round_log(text: str) -> RoundResult:
    """Pure parser for one ``round_N.log``. Extracted from the hand-run
    ``analyze_rounds.py`` so it can be unit-tested against fixture logs.

    Matches libFuzzer's ``DONE cov: N ft: M`` final line, falling back to the
    last ``cov: N ft: M`` pulse for crash-stop rounds that never print DONE.
    """
    import re

    done = re.findall(r"DONE\s+cov:\s*(\d+)\s+ft:\s*(\d+)", text)
    if done:
        cov = int(done[-1][0])
        ft = int(done[-1][1])
    else:
        pulses = re.findall(r"cov:\s*(\d+)\s+ft:\s*(\d+)", text)
        cov = int(pulses[-1][0]) if pulses else None
        ft = int(pulses[-1][1]) if pulses else None

    def _stat(name: str) -> int | None:
        m = re.search(rf"stat::{name}:\s*(\d+)", text)
        return int(m.group(1)) if m else None

    crashed = bool(re.search(r"ERROR:\s*(AddressSanitizer|UndefinedBehaviorSanitizer)", text))
    ignore = "-ignore_crashes=1" in text
    # round_index / secs are stamped by the runner, not parsed from the log.
    return RoundResult(
        round_index=0, secs=0, cov=cov, ft=ft,
        executed=_stat("number_of_executed_units"),
        new_units=_stat("new_units_added"),
        crashed=crashed, ignore_crashes=ignore,
    )


class ContainerRunner(Protocol):
    """Boundary around docker so episode orchestration stays testable."""

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult: ...

    def list_crash_files(self) -> list[str]: ...

    def read_file(self, container_path: str) -> str: ...


@dataclass
class SubprocessDockerRunner:
    """Default runner: ``docker run --rm --network none --entrypoint sh ...``.

    Attributes:
        host_workspace: the host dir mounted at ``/workspace`` in the container.
        image: fuzz image, default ``research-base:m1``.
        docker_bin: override when docker is not on PATH.
    """

    host_workspace: Path
    image: str = "research-base:m1"
    docker_bin: str = "docker"
    cpus: float = 2.0
    memory: str = "2g"
    pids_limit: int = 256

    def __post_init__(self) -> None:
        if not 0 < self.cpus < float("inf"):
            raise ValueError("cpus must be finite and positive")
        if not re.fullmatch(r"[1-9][0-9]*[bkmg]?", self.memory, flags=re.IGNORECASE):
            raise ValueError("memory must be a positive Docker memory limit")
        if self.pids_limit <= 0:
            raise ValueError("pids_limit must be positive")

    @staticmethod
    def _container_path(p: Path | str) -> str:
        """Absolute, forward-slash path for ``docker -v``. Relative mount paths
        make docker refuse with exit 125; Windows backslashes must be flipped.
        """
        return os.path.abspath(str(p)).replace("\\", "/")

    def _base(self) -> list[str]:
        return [
            self.docker_bin, "run", "--rm", "--network", "none",
            "--cpus", str(self.cpus), "--memory", self.memory,
            "--memory-swap", self.memory, "--pids-limit", str(self.pids_limit),
            "--entrypoint", "sh",
            "-v", f"{self._container_path(self.host_workspace)}:/workspace",
            "-w", "/workspace",
            self.image,
        ]

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
        container_name = f"vulnagent-episode-{uuid.uuid4().hex}"
        base = self._base()
        argv = base[:-1] + ["--name", container_name, base[-1], "-c", inner_cmd]
        logger.info("docker: %s", inner_cmd)
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_s)
        except subprocess.TimeoutExpired as exc:
            # Killing the Docker client alone can leave the workload running.
            # This name belongs only to the container created for this call.
            try:
                subprocess.run(
                    [self.docker_bin, "rm", "--force", container_name],
                    capture_output=True, text=True, timeout=10,
                )
            except (OSError, subprocess.TimeoutExpired):
                logger.exception("Unable to remove timed-out container %s", container_name)
            raise EpisodeExecutionError("timeout", f"container execution exceeded {timeout_s}s") from exc
        except OSError as exc:
            raise EpisodeExecutionError("infrastructure", f"Docker unavailable: {exc}") from exc
        if proc.returncode != 0:
            kind = "resource_limit" if proc.returncode in {137, 143} else "execution"
            if proc.returncode == 125:
                kind = "infrastructure"
            elif proc.returncode in {126, 127}:
                kind = "missing_executable"
            raise EpisodeExecutionError(
                kind,
                f"docker run exited {proc.returncode}: {proc.stderr[-500:] or proc.stdout[-500:]}"
            )
        return ExecResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)

    def list_crash_files(self) -> list[str]:
        res = self.run_shell(
            "ls -1 /workspace/crashes/ 2>/dev/null || true", timeout_s=60,
        )
        return [ln.strip() for ln in res.stdout.splitlines() if ln.strip().startswith("crash-")]

    def read_file(self, container_path: str) -> str:
        res = self.run_shell(f"cat {container_path} 2>/dev/null || true", timeout_s=60)
        return res.stdout


class EpisodeRunner:
    """Run the episode sequence over one built fuzz binary."""

    def __init__(
        self,
        runner: ContainerRunner,
        binary_name: str,
        *,
        reachable: set[str] | None = None,
        observed: set[str] | None = None,
        cov_sets_provider: "object | None" = None,
    ) -> None:
        self.runner = runner
        if not re.fullmatch(r"[A-Za-z0-9_.+-]+", binary_name):
            raise ValueError("binary_name must be a simple executable filename")
        self.binary_name = binary_name
        self.reachable = reachable or set()
        self.observed = observed or set()
        #: Optional ``() -> str`` returning a cov_sets.json blob (reachable/
        #: observed from llvm-cov). When reachable/observed are not injected,
        #: episodes pull the REAL sets through this provider before analyze_gap.
        self.cov_sets_provider = cov_sets_provider

    def _round_cmd(self, index: int, secs: int, ignore: bool) -> str:
        extra = " -ignore_crashes=1" if ignore else ""
        binary = shlex.quote(f"/workspace/build/{self.binary_name}")
        # End with the FUZZ COMMAND's own exit code: not-found (127) and any
        # unexpected nonzero status must propagate as a docker failure, NOT be
        # swallowed by a trailing `; echo`. Only the two expected fuzz exits
        # (ASan crash=1, libFuzzer timeout=77 on a crash-stop round) collapse
        # to 0; the numeric status is still recorded in the marker for
        # _validate_round.
        return (
            f"{_ENV_EXPORT}"
            f"mkdir -p /workspace/rounds /workspace/crashes /workspace/corpus; "
            f"test -x {binary} || {{ echo episode_error=missing_binary >&2; exit 127; }}; "
            f"{binary} /workspace/corpus/ "
            f"-max_total_time={secs} -print_final_stats=1 -jobs=1 -workers=1{extra} "
            f"-artifact_prefix=/workspace/crashes/ "
            f"> /workspace/rounds/round_{index}.log 2>&1; "
            f"rc=$?; echo round_{index}_exit=$rc; "
            f"if [ $rc -eq 1 ] || [ $rc -eq 77 ]; then exit 0; fi; exit $rc"
        )

    def run_build(self) -> None:
        """Build the fuzz binary inside the container before any episode.

        Runs ``sh /workspace/harness/build.sh``; a non-zero docker exit (build
        failure, missing static archive, link error) raises out of run_shell,
        so the pipeline never starts fuzzing a binary that was never built.
        """
        logger.info("running container build.sh for %s", self.binary_name)
        self.runner.run_shell("sh /workspace/harness/build.sh", timeout_s=1800)

    def run_episodes(self, budgets: Sequence[int] = DEFAULT_ROUNDS) -> EpisodeReport:
        if not budgets or any(isinstance(secs, bool) or not isinstance(secs, int) or secs <= 0 for secs in budgets):
            raise ValueError("episode budgets must be positive integer seconds")
        self.run_build()
        rounds: list[RoundResult] = []
        observations: list[RoundObservation] = []
        plateau = None
        crashes: list[CrashRecord] = []
        # Artifacts already present before this run cannot be attributed to it.
        known_crashes = set(self.runner.list_crash_files())
        for idx, secs in enumerate(budgets):
            ignore = idx > 0  # round 0 crash-stop, later rounds keep accumulating ft
            outcome = self.runner.run_shell(self._round_cmd(idx, secs, ignore), timeout_s=secs + 30)
            log_text = self.runner.read_file(f"/workspace/rounds/round_{idx}.log")
            parsed = parse_round_log(log_text)
            self._validate_round(idx, outcome, log_text, parsed)
            rounds.append(RoundResult(
                round_index=idx, secs=int(secs), cov=parsed.cov, ft=parsed.ft,
                executed=parsed.executed, new_units=parsed.new_units,
                crashed=parsed.crashed, ignore_crashes=ignore,
            ))
            new_crashes = set(self.runner.list_crash_files()) - known_crashes
            known_crashes.update(new_crashes)
            # A single new input plus one sanitizer failure in this round can
            # be linked to this log. Several inputs or failure traces have no
            # per-input log: retain them without inventing a common root cause.
            traces = len(re.findall(r"ERROR:\s*(?:AddressSanitizer|UndefinedBehaviorSanitizer)", log_text))
            attributed = len(new_crashes) == 1 and traces == 1 and parsed.crashed
            key = crash_signature.crash_root_cause_key(log_text) if attributed else "unattributed"
            fault = key.split("|", 1)[0].strip() if attributed else "unknown"
            crashes.extend(
                CrashRecord(input_name=name, round_index=idx, fault_kind=fault, root_cause_key=key)
                for name in sorted(new_crashes)
            )
            # Missing measurements never become synthetic zero coverage.
            # Break adjacency across a round without a feature measurement.
            if parsed.ft is None:
                observations.clear()
                plateau = None
            else:
                observations.append(RoundObservation(
                    round_index=idx, coverage_value=float(parsed.ft), wall_seconds=float(secs),
                ))
                plateau = should_stop_on_plateau(observations)
                if plateau.stop:
                    # The original budget sequence is a hard allocation ceiling;
                    # early stopping spends less and never extends later rounds.
                    break

        # Real llvm-cov sets win over injected/empty ones: pull the in-container
        # reachable/observed dump and feed analyze_gap for real, not empty.
        reachable, observed = self.reachable, self.observed
        if not reachable and self.cov_sets_provider is not None:
            try:
                reachable, observed = parse_cov_sets_json(self.cov_sets_provider())
            except Exception as exc:  # provider must never kill the episode loop
                logger.warning("cov_sets provider failed: %s", exc)
        gap = reachable_gap.analyze_gap(reachable, observed) if reachable else None
        blocker = (
            reachable_gap.classify_blocker(gap.reachable_not_covered, reachable)
            if gap else "no-reachable-set"
        )

        return EpisodeReport(
            rounds=tuple(rounds),
            plateau_stop=bool(plateau and plateau.stop),
            plateau_reason=(plateau.reason if plateau else "insufficient_history"),
            plateau_flat_rounds=(plateau.consecutive_flat_rounds if plateau else 0),
            gap_ratio=(gap.coverage_ratio if gap else 0.0),
            blocker_class=blocker,
            crashes=tuple(crashes),
            runner=type(self.runner).__name__,
        )

    @staticmethod
    def _validate_round(index: int, outcome: ExecResult, log: str, parsed: RoundResult) -> None:
        """Require an execution status and real run evidence before continuing."""
        if outcome.returncode != 0:
            kind = "resource_limit" if outcome.returncode in {137, 143} else "execution"
            raise EpisodeExecutionError(kind, f"episode {index} shell exited {outcome.returncode}")
        marker = re.search(rf"^round_{index}_exit=(\d+)\s*$", outcome.stdout, flags=re.MULTILINE)
        if marker is None:
            raise EpisodeExecutionError("status_missing", f"episode {index} has no target exit status")
        code = int(marker.group(1))
        if code in {126, 127} or re.search(r"(?:not found|No such file or directory|Permission denied)", log):
            raise EpisodeExecutionError("missing_executable", f"episode {index} could not execute the target")
        if code in {137, 143} or re.search(
            r"out[- ]of[- ]memory|out of memory|oom.kill|resource temporarily unavailable|libFuzzer: timeout|==\d+==\s*Killed",
            log, flags=re.IGNORECASE,
        ):
            raise EpisodeExecutionError("resource_limit", f"episode {index} exceeded a resource limit")
        if code != 0 and not parsed.crashed:
            raise EpisodeExecutionError("execution", f"episode {index} target exited {code} without a sanitizer finding")
        if not parsed.crashed and parsed.ft is None and parsed.executed is None:
            raise EpisodeExecutionError("observation_missing", f"episode {index} has no libFuzzer execution evidence")
