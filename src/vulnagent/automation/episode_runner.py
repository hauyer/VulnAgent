"""Stage 3: closed-loop fuzz episodes inside the network-isolated container.

Runs the episode sequence the hand-run longhaul loop used
(``60/60/90/120s`` by default, round 0 crash-stop, later rounds
``-ignore_crashes=1`` so the coverage-plateau module sees a real ft series),
then makes *real calls* into the existing decision modules:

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
import subprocess
from dataclasses import dataclass, field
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
]

logger = logging.getLogger(__name__)

DEFAULT_ROUNDS: tuple[int, ...] = (60, 60, 90, 120)

#: Inner-shell step that turns the longest-round .profraw into a
#: build/cov_sets.json reachable/observed dump, using the llvm-18 tools that
#: ship inside research-base:m1 (same pipeline as
#: vulnagent.harness.clang_coverage, but executed in-container).
COV_SETS_INNER_CMD = (
    "if [ -f /workspace/build/cov_sets.json ]; then cat /workspace/build/cov_sets.json; "
    "else PR=$(ls /workspace/build/*.profraw 2>/dev/null | head -1); "
    "BIN=$(ls /workspace/build/*_cov 2>/dev/null | head -1); "
    "if [ -n \"$PR\" ] && [ -n \"$BIN\" ]; then "
    "llvm-profdata-18 merge \"$PR\" -o /workspace/build/cov.profdata && "
    "llvm-cov-18 export --format=json -instr-profile=/workspace/build/cov.profdata \"$BIN\" "
    "> /workspace/build/cov_raw.json 2>/dev/null && "
    "python3 -c 'import json; d=json.load(open(\"/workspace/build/cov_raw.json\")); "
    "r=set(); o=set(); "
    "[(r.add(f[\"name\"]), o.add(f[\"name\"])) for b in d.get(\"data\",[]) for f in b.get(\"functions\",[]) if f.get(\"name\") and f.get(\"count\",0)>0 or f.get(\"name\") and not f.get(\"count\",0)>0]; "
    "print(json.dumps({\"reachable\":sorted(r),\"observed\":sorted(o)}))' "
    "> /workspace/build/cov_sets.json 2>/dev/null; "
    "cat /workspace/build/cov_sets.json; "
    "fi; fi"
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
    reachable = set(data.get("reachable") or [])
    observed = set(data.get("observed") or [])
    return reachable, observed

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

    @staticmethod
    def _container_path(p: Path | str) -> str:
        """Absolute, forward-slash path for ``docker -v``. Relative mount paths
        make docker refuse with exit 125; Windows backslashes must be flipped.
        """
        return os.path.abspath(str(p)).replace("\\", "/")

    def _base(self) -> list[str]:
        return [
            self.docker_bin, "run", "--rm", "--network", "none",
            "--entrypoint", "sh",
            "-v", f"{self._container_path(self.host_workspace)}:/workspace",
            "-w", "/workspace",
            self.image,
        ]

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600) -> ExecResult:
        argv = self._base() + ["-c", inner_cmd]
        logger.info("docker: %s", inner_cmd)
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_s)
        # Infrastructure failure (bad mount, missing image, daemon down) must
        # not pass silently. Inner episode/replay commands self-terminate 0 by
        # construction (they end with `echo`, `tail` or `|| true`), so a
        # non-zero docker exit here always means the container itself failed.
        if proc.returncode != 0:
            raise RuntimeError(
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
        self.binary_name = binary_name
        self.reachable = reachable or set()
        self.observed = observed or set()
        #: Optional ``() -> str`` returning a cov_sets.json blob (reachable/
        #: observed from llvm-cov). When reachable/observed are not injected,
        #: episodes pull the REAL sets through this provider before analyze_gap.
        self.cov_sets_provider = cov_sets_provider

    def _round_cmd(self, index: int, secs: int, ignore: bool) -> str:
        extra = " -ignore_crashes=1" if ignore else ""
        return (
            f"{_ENV_EXPORT}"
            f"mkdir -p /workspace/rounds /workspace/crashes /workspace/corpus; "
            f"/workspace/build/{self.binary_name} /workspace/corpus/ "
            f"-max_total_time={secs} -print_final_stats=1 -jobs=1 -workers=1{extra} "
            f"-artifact_prefix=/workspace/crashes/ "
            f"> /workspace/rounds/round_{index}.log 2>&1; "
            f"echo round_{index}_exit=$?"
        )

    def run_episodes(self, budgets: Sequence[int] = DEFAULT_ROUNDS) -> EpisodeReport:
        rounds: list[RoundResult] = []
        for idx, secs in enumerate(budgets):
            ignore = idx > 0  # round 0 crash-stop, later rounds keep accumulating ft
            self.runner.run_shell(self._round_cmd(idx, secs, ignore))
            log_text = self.runner.read_file(f"/workspace/rounds/round_{idx}.log")
            parsed = parse_round_log(log_text)
            rounds.append(RoundResult(
                round_index=idx, secs=int(secs), cov=parsed.cov, ft=parsed.ft,
                executed=parsed.executed, new_units=parsed.new_units,
                crashed=parsed.crashed, ignore_crashes=ignore,
            ))

        observations = [
            RoundObservation(round_index=r.round_index, coverage_value=float(r.ft or 0), wall_seconds=float(r.secs))
            for r in rounds
        ]
        plateau = should_stop_on_plateau(observations) if len(observations) >= 2 else None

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

        crashes = self._collect_crashes(rounds)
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

    def _collect_crashes(self, rounds: list[RoundResult]) -> list[CrashRecord]:
        crashed_round = next((r for r in rounds if r.crashed), None)
        names = self.runner.list_crash_files()
        if not crashed_round or not names:
            return []
        log_text = self.runner.read_file(f"/workspace/rounds/round_{crashed_round.round_index}.log")
        key = crash_signature.crash_root_cause_key(log_text)
        fault = key.split("|", 1)[0].strip()
        return [
            CrashRecord(input_name=n, round_index=crashed_round.round_index,
                        fault_kind=fault, root_cause_key=key)
            for n in names
        ]
