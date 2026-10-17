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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, Sequence

from vulnagent.research import reachable_gap
from vulnagent.research.coverage_plateau import (
    RoundObservation,
    should_stop_on_plateau,
)
from vulnagent.verification import crash_signature

class RunVerdict:
    """Canonical, mutually-exclusive outcome labels for one build / round.

    Every episode outcome maps to EXACTLY one of these so a build failure, a
    missing target, an environment problem, a wall-timeout, an OOM-kill, a real
    target fault and a clean exit are never collapsed into a single "failed".
    These are internal labels (not a frozen contract); discovery.py forwards
    them verbatim into the episode metadata.
    """

    CLEAN = "clean"
    TARGET_CRASH = "target_crash"
    BUILD_FAILED = "build_failed"
    TARGET_MISSING = "target_missing"
    ENV_FAILURE = "env_failure"
    TIMEOUT = "timeout"
    OOM = "oom"

    #: labels that mean "the target itself faulted" (a finding candidate), as
    #: opposed to a harness/environment/build problem. Only these may ever feed
    #: a candidate; resource/build/env terminations MUST NOT confirm a bug.
    TARGET_FAULTS = frozenset({"target_crash"})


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
    "RunVerdict",
]

logger = logging.getLogger(__name__)

DEFAULT_ROUNDS: tuple[int, ...] = (60, 60, 90, 120)

#: Inner-shell step that turns a measured .profraw into a reachable/observed
#: function dump for vulnagent.research.reachable_gap, using the llvm-18 tools
#: that ship inside research-base:m1. The coverage binary and the fuzz binary are
#: DIFFERENT identities: the fuzz binary is ``<name>_fuzzer`` (ASan/UBSan, built
#: by build.sh) and the coverage binary is ``<name>_fuzzer_cov`` (pure
#: instrumentation, built by build_cov.sh). The cov command below is parameterized
#: on the exact cov binary name so it can never pick up the wrong executable.
#: It only runs llvm-cov when BOTH a cov binary AND a measured .profraw exist;
#: otherwise it writes an explicit ``unavailable`` marker instead of fabricating
#: an empty reachable set. Function / region / line coverage are reported as
#: separate summary metrics and are NEVER conflated with the libFuzzer ``ft``
#: (edge/feature) count that comes from the round log.
def build_cov_sets_cmd(cov_binary_name: str) -> str:
    cov_bin = shlex.quote(f"/workspace/build/{cov_binary_name}")
    return (
        "PR=$(ls /workspace/build/*.profraw 2>/dev/null | head -1); "
        f"BIN={cov_bin}; "
        'if [ ! -x "$BIN" ] || [ -z "$PR" ]; then '
        "  printf '{\"status\":\"unavailable\"}\\n' > /workspace/build/cov_sets.json; "
        "  cat /workspace/build/cov_sets.json; exit 0; "
        "fi; "
        "llvm-profdata-18 merge \"$PR\" -o /workspace/build/cov.profdata && "
        # LLVM 18's `llvm-cov export` already emits JSON by default; the
        # `--format=json` flag only exists since LLVM 19 and made export
        # fail with "Cannot find option named 'json'" on research-base:m1,
        # which left cov_raw.json empty and coverage stuck "unavailable".
        "llvm-cov-18 export -instr-profile=/workspace/build/cov.profdata \"$BIN\" "
        "> /workspace/build/cov_raw.json 2>/dev/null && "
        "python3 -c 'import json; d=json.load(open(\"/workspace/build/cov_raw.json\")); "
        "data=d.get(\"data\",[{}])[0]; "
        "fs=[f for f in data.get(\"functions\",[]) if f.get(\"name\")]; "
        "r=[f[\"name\"] for f in fs]; "
        # W4: the historical \"reachable\" label was actually the INSTRUMENTED
        # UNIVERSE (every function the coverage binary compiled in), NOT the
        # statically entry-reachable set. We now emit both honestly:
        #   instrumented = all instrumented functions;
        #   observed     = functions with a measured count>0 THIS run;
        #   observed_detail[name->filename] lets the caller split target vs
        #   harness. `reachable` is kept as a BACK-COMPAT alias = instrumented.
        "o=[f for f in fs if isinstance(f.get(\"count\",0),(int,float)) and f.get(\"count\",0)>0]; "
        "on=[f[\"name\"] for f in o]; "
        "detail=[{\"name\":f[\"name\"],\"filename\":(f.get(\"filenames\") or [\"\"])[0]} for f in o]; "
        # LLVM 18 export puts granular metrics under data[0].totals (the
        # legacy `summary` key never existed); reading `summary` here made
        # every functions/regions/lines percent degrade to 0.0.
        "sm=data.get(\"totals\",{}); "
        "out={\"status\":\"ok\",\"reachable\":sorted(set(r)),\"instrumented\":sorted(set(r)),"
        "\"observed\":sorted(set(on)),\"observed_detail\":detail,"
        "\"metrics\":{\"functions\":{\"percent\":sm.get(\"functions\",{}).get(\"percent\",0.0)},"
        "\"regions\":{\"percent\":sm.get(\"regions\",{}).get(\"percent\",0.0)},"
        "\"lines\":{\"percent\":sm.get(\"lines\",{}).get(\"percent\",0.0)}}}; "
        "print(json.dumps(out))' "
        "> /workspace/build/cov_sets.json 2>/dev/null; "
        "cat /workspace/build/cov_sets.json; "
    )


# Backwards-compatible default: the legacy glob form. New code must call
# build_cov_sets_cmd(<cov_binary_name>) so the cov binary identity is fixed.
COV_SETS_INNER_CMD = build_cov_sets_cmd("target_fuzzer_cov")


def parse_cov_sets_json(text: str) -> tuple[set[str], set[str]]:
    """Pure parser for a ``cov_sets.json`` blob into (reachable, observed).

    Empty/malformed input degrades to two empty sets rather than raising --
    gap analysis then records ``no-reachable-set`` instead of fabricating names.
    An explicit ``{"status":"unavailable"}`` (no cov binary / no profraw) also
    degrades to two empty sets; the caller records coverage as unavailable
    rather than as zero coverage.
    """
    report = parse_cov_report(text)
    return report.reachable, report.observed


@dataclass(frozen=True, slots=True)
class CovReport:
    """Parsed llvm-cov reachable/observed sets plus per-granularity metrics.

    ``status`` is ``"ok"`` when llvm-cov actually ran, ``"unavailable"`` when no
    cov binary / profraw existed, or ``"error"`` on malformed output. ft (the
    libFuzzer edge/feature count) lives separately on RoundResult and is never
    folded into these function/region/line numbers.

    W4: ``reachable`` is retained for back-compat but IS the instrumented
    universe, not the statically entry-reachable set. ``instrumented`` is the
    same universe under its honest name; ``observed_detail`` maps observed
    function -> source file so target-vs-harness can be split upstream.
    """

    status: str
    reachable: set[str]
    observed: set[str]
    functions_pct: float
    regions_pct: float
    lines_pct: float
    instrumented: set[str] = field(default_factory=set)
    observed_detail: dict[str, str] = field(default_factory=dict)


def parse_cov_report(text: str) -> CovReport:
    """Parse the full cov_sets.json blob (sets + granular metrics) safely."""
    import json
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        data = None
    if not isinstance(data, dict):
        return CovReport("error", set(), set(), 0.0, 0.0, 0.0)
    if data.get("status") == "unavailable":
        return CovReport("unavailable", set(), set(), 0.0, 0.0, 0.0)
    reachable = data.get("reachable")
    observed = data.get("observed")
    if not isinstance(reachable, list) or not isinstance(observed, list):
        return CovReport("error", set(), set(), 0.0, 0.0, 0.0)
    reachable_names = {name for name in reachable if isinstance(name, str) and name}
    observed_names = {name for name in observed if isinstance(name, str) and name}
    # W4: honest universe name. When the blob predates W4, reachable IS the
    # universe, so fall back to it rather than fabricating an empty universe.
    instrumented_raw = data.get("instrumented")
    instrumented_names = (
        {n for n in instrumented_raw if isinstance(n, str)}
        if isinstance(instrumented_raw, list) else set(reachable_names)
    )
    detail_raw = data.get("observed_detail") or []
    observed_detail: dict[str, str] = {}
    for item in detail_raw:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            observed_detail[item["name"]] = str(item.get("filename", ""))
    metrics = data.get("metrics") if isinstance(data.get("metrics"), dict) else {}

    def _pct(key: str) -> float:
        m = metrics.get(key)
        return float(m.get("percent", 0.0)) if isinstance(m, dict) else 0.0

    return CovReport(
        status="ok",
        reachable=reachable_names,
        observed=observed_names & reachable_names,
        functions_pct=_pct("functions"),
        regions_pct=_pct("regions"),
        lines_pct=_pct("lines"),
        instrumented=instrumented_names,
        observed_detail=observed_detail,
    )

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
    #: one of :class:`RunVerdict` for rounds that actually ran (clean /
    #: target_crash). Fatal build/env/resource failures raise instead of
    #: producing a RoundResult.
    verdict: str = RunVerdict.CLEAN


@dataclass(frozen=True, slots=True)
class CrashRecord:
    """One crash artifact discovered during the episodes.

    ``input_sha256`` binds the record to the exact crash-input bytes: the
    independent replay must re-feed the identical bytes, and the discovery
    record is otherwise "identity-free" (only a libFuzzer artifact filename).
    Empty when the container could not produce the digest.
    """

    input_name: str
    round_index: int
    fault_kind: str
    root_cause_key: str
    input_sha256: str = ""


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
    #: "ok" when llvm-cov actually produced reachable/observed sets;
    #: "unavailable" when no cov binary/profile existed; "error" on bad output.
    coverage_status: str = "unavailable"
    #: separate llvm-cov granular metrics (NOT the libFuzzer ft edge count).
    functions_pct: float = 0.0
    regions_pct: float = 0.0
    lines_pct: float = 0.0
    #: wall seconds actually spent across completed rounds (for the budget cap).
    spent_seconds: int = 0
    #: remaining budget the plateau / cap decision left on the table.
    remaining_seconds: int = 0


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

    # Crash detection reuses the single truth source in verification.crash_signature:
    # pure UBSan prints ``path:line:col: runtime error:`` + ``SUMMARY:
    # UndefinedBehaviorSanitizer:`` and libFuzzer exits 1 with NO ``ERROR:`` prefix,
    # so the old ``ERROR: (Address|UndefinedBehavior)Sanitizer`` regex missed it and
    # _validate_round downgraded a real UBSan fault to ENV_FAILURE.  A marker-less
    # nonzero exit still returns False here and stays an environment failure.
    crashed = crash_signature.detect_sanitizer_fault(text) is not None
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
            raise EpisodeExecutionError(RunVerdict.TIMEOUT, f"container execution exceeded {timeout_s}s") from exc
        except OSError as exc:
            raise EpisodeExecutionError(RunVerdict.ENV_FAILURE, f"Docker unavailable: {exc}") from exc
        # Only docker-layer resource / infrastructure failures raise here. A
        # generic inner-command nonzero (compile error, target exit, ...) is
        # returned as an ExecResult so the caller that knows the context
        # (build.sh vs a fuzz round) can classify it as build_failed /
        # target_missing / target_crash rather than guessing.
        if proc.returncode == 125:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                f"docker daemon error (125): {proc.stderr[-500:] or proc.stdout[-500:]}",
            )
        if proc.returncode == 137:
            raise EpisodeExecutionError(RunVerdict.OOM, "container OOM-killed (137 / SIGKILL)")
        if proc.returncode == 143:
            raise EpisodeExecutionError(RunVerdict.TIMEOUT, "container terminated (143 / SIGTERM)")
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
        cov_binary_name: str | None = None,
        already_built: bool = False,
        dict_path: str | None = None,
        max_len: int | None = None,
    ) -> None:
        self.runner = runner
        if not re.fullmatch(r"[A-Za-z0-9_.+-]+", binary_name):
            raise ValueError("binary_name must be a simple executable filename")
        self.binary_name = binary_name
        # The coverage binary is a FIXED, separate identity from the fuzz
        # binary: <name>_fuzzer (ASan/UBSan) vs <name>_fuzzer_cov (pure
        # instrumentation). llvm-cov always runs against the cov binary, never
        # the fuzz binary.
        self.cov_binary_name = cov_binary_name or f"{binary_name}_cov"
        self.reachable = reachable or set()
        self.observed = observed or set()
        #: Optional ``() -> str`` returning a cov_sets.json blob (reachable/
        #: observed from llvm-cov). When reachable/observed are not injected,
        #: episodes pull the REAL sets through this provider before analyze_gap.
        self.cov_sets_provider = cov_sets_provider
        #: When True, the caller already ran build.sh and verified the binary
        #: exists; run_episodes skips the internal run_build() so the caller's
        #: own build loop (e.g. LLM harness repair) is not duplicated.
        self.already_built = already_built
        #: W3-A: container path of the generated libFuzzer dictionary; attached
        #: as ``-dict=`` only when present (a missing dict never fails the run).
        self.dict_path = dict_path
        #: W3-A: per-format max input length for libFuzzer (``-max_len=``).
        self.max_len = max_len

    def _round_cmd(self, index: int, secs: int, ignore: bool) -> str:
        extra = " -ignore_crashes=1" if ignore else ""
        binary = shlex.quote(f"/workspace/build/{self.binary_name}")
        # W3-A: attach the generated dictionary (if the caller materialized one)
        # and a format-aware max_len. Both are optional flags; absence is not an
        # error. The dict path is a fixed container path under /workspace/harness.
        flags = ""
        if self.dict_path:
            flags += f" -dict={shlex.quote(self.dict_path)}"
        if self.max_len:
            flags += f" -max_len={int(self.max_len)}"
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
            f"-max_total_time={secs} -print_final_stats=1 -jobs=1 -workers=1{extra}{flags} "
            f"-artifact_prefix=/workspace/crashes/ "
            f"> /workspace/rounds/round_{index}.log 2>&1; "
            f"rc=$?; echo round_{index}_exit=$rc; "
            f"if [ $rc -eq 1 ] || [ $rc -eq 77 ]; then exit 0; fi; exit $rc"
        )

    @staticmethod
    def _safe_poc_dir(root_cause_key: str) -> str:
        """Turn a ClusterFuzz-style root-cause key into a filesystem-safe dir.

        Keys look like ``heap-buffer-overflow | uavs3d_decode ; bitstream`` --
        pipes, semicolons and spaces are not safe directory characters.
        """
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", root_cause_key).strip("_.")
        return safe[:64] or "unsorted"

    def _stage_poc_artifacts(self, input_names: list[str], root_cause_key: str) -> dict[str, str]:
        """Bind new crash inputs to their byte SHA-256 and copy them into pocs/.

        Runs ``sha256sum`` inside the container and copies each crash input to
        ``/workspace/pocs/<root_cause>/<sha256>.bin``. Because the workspace is
        mounted, the poc bytes land on the host automatically -- no orchestrator
        or human step required. Failures degrade to empty digests rather than
        killing the episode loop.

        Returns ``{input_name: sha256_hex}``.
        """
        sha_by_name: dict[str, str] = {}
        if not input_names:
            return sha_by_name
        quoted = " ".join(shlex.quote(n) for n in input_names)
        try:
            res = self.runner.run_shell(
                f"cd /workspace/crashes && sha256sum {quoted} 2>/dev/null; true",
                timeout_s=60,
            )
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    sha_by_name[Path(parts[1]).name] = parts[0]
        except Exception as exc:  # defensive: staging must never kill fuzzing
            logger.warning("sha256sum of crash inputs failed: %s", exc)
        poc_dir = self._safe_poc_dir(root_cause_key)
        copies = []
        for name in input_names:
            digest = sha_by_name.get(name, "")
            target = f"/workspace/pocs/{poc_dir}/{digest or name}.bin"
            copies.append(
                f"mkdir -p /workspace/pocs/{shlex.quote(poc_dir)} && "
                f"cp {shlex.quote('/workspace/crashes/' + name)} {shlex.quote(target)}"
            )
        if copies:
            try:
                self.runner.run_shell("; ".join(copies), timeout_s=60)
            except Exception as exc:  # defensive
                logger.warning("pocs copy failed: %s", exc)
            for name in input_names:
                digest = sha_by_name.get(name, "")
                logger.info(
                    "crash input %s staged to pocs/%s/%s.bin",
                    name, poc_dir, digest or name,
                )
        return sha_by_name

    def run_build(self) -> None:
        """Build the fuzz binary inside the container before any episode.

        Runs ``sh /workspace/harness/build.sh``. A nonzero build exit is
        classified as :attr:`RunVerdict.BUILD_FAILED` (configure/compile/link
        error in the target itself) and raised -- the pipeline never starts
        fuzzing a binary that was never built. Docker-layer timeout / OOM /
        environment failures propagate from ``run_shell`` with their own verdict
        and are NOT relabelled as a build failure.
        """
        logger.info("running container build.sh for %s", self.binary_name)
        res = self.runner.run_shell("sh /workspace/harness/build.sh", timeout_s=1800)
        if res.returncode != 0:
            raise EpisodeExecutionError(
                RunVerdict.BUILD_FAILED,
                f"build.sh exited {res.returncode}: {(res.stderr or res.stdout)[-400:]}",
            )
        # build.sh succeeded on its own; the fuzz binary must actually exist.
        check = self.runner.run_shell(
            f"test -x /workspace/build/{self.binary_name}", timeout_s=30,
        )
        if check.returncode != 0:
            raise EpisodeExecutionError(
                RunVerdict.TARGET_MISSING,
                f"build.sh finished but /workspace/build/{self.binary_name} is missing",
            )

    def run_episodes(
        self,
        budgets: Sequence[int] = DEFAULT_ROUNDS,
        *,
        total_budget_s: float | None = None,
    ) -> EpisodeReport:
        if not budgets or any(isinstance(secs, bool) or not isinstance(secs, int) or secs <= 0 for secs in budgets):
            raise ValueError("episode budgets must be positive integer seconds")
        if total_budget_s is not None and total_budget_s <= 0:
            raise ValueError("total_budget_s must be positive when given")
        if not self.already_built:
            self.run_build()
        rounds: list[RoundResult] = []
        observations: list[RoundObservation] = []
        plateau = None
        crashes: list[CrashRecord] = []
        spent = 0
        # Artifacts already present before this run cannot be attributed to it.
        known_crashes = set(self.runner.list_crash_files())
        for idx, secs in enumerate(budgets):
            # --- budget upper bound, enforced INSIDE the loop before spending ---
            if total_budget_s is not None and spent + secs > total_budget_s:
                # Plateau / remaining-budget control really stops the loop; the
                # leftover budget is reported, not silently extended.
                break
            ignore = idx > 0  # round 0 crash-stop, later rounds keep accumulating ft
            outcome = self.runner.run_shell(self._round_cmd(idx, secs, ignore), timeout_s=secs + 30)
            log_text = self.runner.read_file(f"/workspace/rounds/round_{idx}.log")
            parsed = parse_round_log(log_text)
            self._validate_round(idx, outcome, log_text, parsed)
            spent += secs
            verdict = RunVerdict.TARGET_CRASH if parsed.crashed else RunVerdict.CLEAN
            rounds.append(RoundResult(
                round_index=idx, secs=int(secs), cov=parsed.cov, ft=parsed.ft,
                executed=parsed.executed, new_units=parsed.new_units,
                crashed=parsed.crashed, ignore_crashes=ignore, verdict=verdict,
            ))
            new_crashes = set(self.runner.list_crash_files()) - known_crashes
            known_crashes.update(new_crashes)
            # A single new input plus one sanitizer failure in this round can
            # be linked to this log. Several inputs or failure traces have no
            # per-input log: retain them without inventing a common root cause.
            traces = crash_signature.count_sanitizer_traces(log_text)
            attributed = len(new_crashes) == 1 and traces == 1 and parsed.crashed
            key = crash_signature.crash_root_cause_key(log_text) if attributed else "unattributed"
            fault = key.split("|", 1)[0].strip() if attributed else "unknown"
            # Bind each new crash input to its byte SHA-256 and auto-stage a
            # copy into pocs/; the discovery record otherwise carries only a
            # libFuzzer artifact name, which the independent replay cannot use.
            sha_by_name = self._stage_poc_artifacts(sorted(new_crashes), key)
            crashes.extend(
                CrashRecord(input_name=name, round_index=idx, fault_kind=fault,
                            root_cause_key=key, input_sha256=sha_by_name.get(name, ""))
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
        # reachable/observed dump and feed analyze_gap for real, not empty. The
        # cov binary/profile identity is fixed to self.cov_binary_name; when no
        # cov artifact exists the provider reports "unavailable" instead of a
        # fabricated empty reachable set.
        reachable, observed = self.reachable, self.observed
        cov_status = "unavailable" if not reachable else "ok"
        fn_pct = reg_pct = line_pct = 0.0
        if not reachable and self.cov_sets_provider is not None:
            try:
                report = parse_cov_report(self.cov_sets_provider())
            except Exception as exc:  # provider must never kill the episode loop
                logger.warning("cov_sets provider failed: %s", exc)
                report = CovReport("error", set(), set(), 0.0, 0.0, 0.0)
            cov_status = report.status
            reachable, observed = report.reachable, report.observed
            fn_pct, reg_pct, line_pct = report.functions_pct, report.regions_pct, report.lines_pct
        gap = reachable_gap.analyze_gap(reachable, observed) if reachable else None
        blocker = (
            reachable_gap.classify_blocker(gap.reachable_not_covered, reachable)
            if gap else "no-reachable-set"
        )
        total_budget = total_budget_s if total_budget_s is not None else float(sum(budgets))

        return EpisodeReport(
            rounds=tuple(rounds),
            plateau_stop=bool(plateau and plateau.stop),
            plateau_reason=(plateau.reason if plateau else "insufficient_history"),
            plateau_flat_rounds=(plateau.consecutive_flat_rounds if plateau else 0),
            gap_ratio=(gap.coverage_ratio if gap else 0.0),
            blocker_class=blocker,
            crashes=tuple(crashes),
            runner=type(self.runner).__name__,
            coverage_status=cov_status,
            functions_pct=fn_pct,
            regions_pct=reg_pct,
            lines_pct=line_pct,
            spent_seconds=spent,
            remaining_seconds=max(0, int(total_budget - spent)),
        )

    @staticmethod
    def _validate_round(index: int, outcome: ExecResult, log: str, parsed: RoundResult) -> None:
        """Require an execution status and real run evidence before continuing.

        Every abnormal exit raises an :class:`EpisodeExecutionError` whose
        ``failure_kind`` is one of the :class:`RunVerdict` labels, so a missing
        binary, an OOM, a wall-timeout, an environment/harness fault and a real
        target crash are never collapsed into one "failed". Only a crash with a
        sanitizer ERROR survives as a normal RoundResult (verdict=target_crash);
        resource/build/env terminations MUST NOT be treated as a vuln.
        """
        if outcome.returncode != 0:
            # 137/143 already raised by run_shell; reaching here means a generic
            # nonzero docker exit for the round = environment/harness fault.
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE, f"episode {index} shell exited {outcome.returncode}"
            )
        marker = re.search(rf"^round_{index}_exit=(\d+)\s*$", outcome.stdout, flags=re.MULTILINE)
        if marker is None:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE, f"episode {index} has no target exit status"
            )
        code = int(marker.group(1))
        if code in {126, 127} or re.search(
            r"(?:not found|No such file or directory|Permission denied)", log
        ):
            raise EpisodeExecutionError(
                RunVerdict.TARGET_MISSING, f"episode {index} could not execute the target"
            )
        if code == 137 or re.search(
            r"out[- ]of[- ]memory|oom.kill|resource temporarily unavailable|==\d+==\s*Killed",
            log, flags=re.IGNORECASE,
        ):
            raise EpisodeExecutionError(RunVerdict.OOM, f"episode {index} was OOM-killed")
        if code == 143 or re.search(r"libFuzzer: timeout", log):
            raise EpisodeExecutionError(RunVerdict.TIMEOUT, f"episode {index} timed out")
        if code != 0 and not parsed.crashed:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                f"episode {index} target exited {code} without a sanitizer finding",
            )
        if not parsed.crashed and parsed.ft is None and parsed.executed is None:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE, f"episode {index} has no libFuzzer execution evidence"
            )
