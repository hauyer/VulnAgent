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

import atexit
import hashlib
import json
import logging
import math
import os
import re
import shlex
import stat
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from pathlib import PurePosixPath
from typing import Callable, ClassVar, Protocol, Sequence

from vulnagent.harness.images import (
    DEFAULT_RESEARCH_IMAGE,
    require_image_available_sync,
)
from vulnagent.research import reachable_gap
from vulnagent.research.coverage_plateau import (
    FULL_COVERAGE_SOURCE,
    RoundObservation,
    should_stop_on_plateau,
)
from vulnagent.verification import crash_signature
from vulnagent.fuzz.longhaul import parse_final_stats
from vulnagent.utils.research_operation import (
    record_runner_invocation,
    record_runner_output,
)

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
    BUDGET_EXHAUSTED = "budget_exhausted"
    CANCELLED = "cancelled"
    OUTPUT_LIMIT = "output_limit"

    #: labels that mean "the target itself faulted" (a finding candidate), as
    #: opposed to a harness/environment/build problem. Only these may ever feed
    #: a candidate; resource/build/env terminations MUST NOT confirm a bug.
    TARGET_FAULTS = frozenset({"target_crash"})


__all__ = [
    "RoundResult",
    "CrashRecord",
    "EpisodeReport",
    "ExecResult",
    "SeedFileEntry",
    "SeedDirMount",
    "ContainerRunner",
    "ContainerArtifactExporter",
    "ContainerCancellationArtifactExporter",
    "WorkspaceArtifactExport",
    "describe_workspace_artifact",
    "SubprocessDockerRunner",
    "EpisodeRunner",
    "bound_episode_budgets",
    "parse_round_log",
    "build_cov_replay_cmd",
    "build_cov_sets_cmd",
    "parse_cov_sets_json",
    "EpisodeExecutionError",
    "ActiveContainerRecoveryBusy",
    "RunVerdict",
]

logger = logging.getLogger(__name__)

DEFAULT_ROUNDS: tuple[int, ...] = (60, 60, 90, 120)

# A TaskBudgetedContainerRunner reserves ``round_seconds + 30`` for the
# libFuzzer command. Post-round readback is bounded by the sealed artifacts:
# a 5-minute libbf round produced a 120 KB log and sealed (hash + inventory +
# crash staging) in ~2 s; the slowest observed readback stayed under 30 s, so
# 120 s keeps ~4x headroom. The previous 300 s floor refused a 311 s remainder
# even though a 161 s round would have fit -- that is wasted budget, not safety.
# Expensive coverage rebuild/replay is separately deferred when its complete
# budget is unavailable.
_TASK_ROUND_TIMEOUT_OVERHEAD_S = 30
_TASK_POST_ROUND_RESERVE_S = 120
#: A round shorter than this cannot produce a meaningful new edge; report
#: exhaustion instead of launching a fuzz process that is torn down at once.
_TASK_MIN_ROUND_S = 30
#: Per-round stdout+stderr quota enforced INSIDE the container. The smoke gate
#: and the sealing-time truncation both run after the fact: a harness that
#: prints on every execution can still write hundreds of MB during fuzzing,
#: slow the round past its wall timeout, and leave no sealed evidence at all
#: (observed: a legal harness whose per-input ``SyntaxError`` output pushed a
#: 300 s round past 418 s with an empty rounds/ directory). The watchdog below
#: measures the round log once a second, stops the fuzzer AT the quota, and
#: leaves a marker so the round is sealed as ``output_limit`` -- never as a
#: clean run. 8 MiB matches the sealing cap, so the kept prefix is the full
#: evidence the sealing stage would retain anyway.
_ROUND_OUTPUT_QUOTA_BYTES = 8 * 1024 * 1024


def bound_episode_budgets(
    budgets: Sequence[int], max_total_seconds: float,
) -> tuple[int, ...]:
    """Trim an episode schedule to a local experiment's planned budget.

    The returned schedule is a prefix of ``budgets`` with its last round
    shortened as needed. A zero-length schedule means the experiment cannot
    start. EpisodeRunner still enforces the shared Task deadline and its
    process/readback reserves.
    """
    if not budgets or any(
        isinstance(secs, bool) or not isinstance(secs, int) or secs <= 0
        for secs in budgets
    ):
        raise ValueError("episode budgets must be positive integer seconds")
    if isinstance(max_total_seconds, bool) or not math.isfinite(max_total_seconds):
        raise ValueError("max_total_seconds must be finite")
    remaining = math.floor(max_total_seconds)
    if remaining <= 0:
        return ()
    bounded: list[int] = []
    for secs in budgets:
        if remaining <= 0:
            break
        allotted = min(secs, remaining)
        bounded.append(allotted)
        remaining -= allotted
    return tuple(bounded)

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
def build_cov_replay_cmd(
    cov_binary_name: str, measurement_id: str, *, max_len: int = 4096,
    working_corpus_path: str = "/workspace/corpus",
) -> str:
    """Replay one writable corpus and the read-only corpus through cov binary.

    libFuzzer treats a list of file paths as regression inputs and does not
    mutate the corpus in that mode. The input list is assembled with NUL
    delimiters so filenames remain unambiguous. Every invocation writes into
    a measurement-specific profile directory.
    """
    if not re.fullmatch(r"[a-f0-9]{8,32}", measurement_id):
        raise ValueError("measurement_id must be an 8-32 character lowercase hex token")
    if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len <= 0:
        raise ValueError("max_len must be a positive integer")
    corpus_path = PurePosixPath(working_corpus_path)
    if (not corpus_path.is_absolute()
            or corpus_path.parts[:2] != ("/", "workspace")
            or ".." in corpus_path.parts):
        raise ValueError("working_corpus_path must be inside /workspace")
    corpus_arg = shlex.quote(corpus_path.as_posix())
    cov_bin = shlex.quote(f"/workspace/build/{cov_binary_name}")
    profile_dir = f"/workspace/coverage/{measurement_id}"
    profile_pattern = shlex.quote(f"{profile_dir}/cov-%m-%p.profraw")
    return (
        f"mkdir -p {shlex.quote(profile_dir)} && "
        f"rm -f {shlex.quote(profile_dir)}/cov-*.profraw && "
        f"INPUT_COUNT=$( (find {corpus_arg} /workspace/seed_corpus "
        "-type f -print 2>/dev/null) | wc -l); "
        'if [ "$INPUT_COUNT" -le 0 ]; then '
        "echo 'coverage replay unavailable: empty corpus' >&2; exit 3; fi; "
        f"export LLVM_PROFILE_FILE={profile_pattern}; "
        f"if (find {corpus_arg} /workspace/seed_corpus -type f "
        "-print0 2>/dev/null) | xargs -0 "
        f"{cov_bin} -ignore_crashes=1 -max_len={max_len} "
        f"> {shlex.quote(profile_dir + '/replay.log')} 2>&1; then "
        "exit 0; else RC=$?; "
        f"echo \"coverage replay failed rc=$RC\" >&2; exit $RC; fi"
    )


def build_cov_sets_cmd(
    cov_binary_name: str, *, measurement_id: str | None = None,
    identity: dict[str, str] | None = None,
) -> str:
    """Export measured coverage sets with build-family and input identity.

    Without ``measurement_id`` this retains the historical build-directory
    profile lookup for compatibility. The formal Discovery provider supplies
    an id, so it can never select a stale profile from another episode.
    """
    cov_bin = shlex.quote(f"/workspace/build/{cov_binary_name}")
    output_dir = (
        f"/workspace/coverage/{measurement_id}"
        if measurement_id is not None else "/workspace/build"
    )
    profile_glob = (
        f"/workspace/coverage/{measurement_id}/cov-*.profraw"
        if measurement_id is not None else "/workspace/build/*.profraw"
    )
    output_dir_q = shlex.quote(output_dir)
    env_values = {
        "BUILD_SHA": "build_hash",
        "SOURCE_SHA": "source_hash",
        "HARNESS_SHA": "harness_hash",
        "CORPUS_ID": "corpus_id",
        "CORPUS_SHA": "corpus_hash",
    }
    env_setup = " ".join(
        f"{key}={shlex.quote(str((identity or {}).get(value, '')))}"
        for key, value in env_values.items()
    )
    if measurement_id is not None:
        env_setup += f" MEASUREMENT_ID={shlex.quote(measurement_id)}"
    return (
        f"mkdir -p {output_dir_q}; "
        f"BIN={cov_bin}; "
        'if [ ! -x "$BIN" ]; then '
        f"printf '{{\"status\":\"unavailable\",\"reason\":\"coverage binary missing\"}}\\n' > {output_dir_q}/cov_sets.json; "
        f"cat {output_dir_q}/cov_sets.json; exit 0; fi; "
        f"set -- {profile_glob}; "
        'if [ ! -f "$1" ]; then '
        f"printf '{{\"status\":\"unavailable\",\"reason\":\"fresh coverage profile missing\"}}\\n' > {output_dir_q}/cov_sets.json; "
        f"cat {output_dir_q}/cov_sets.json; exit 0; fi; "
        f"llvm-profdata-18 merge \"$@\" -o {output_dir_q}/cov.profdata && "
        # LLVM 18's `llvm-cov export` already emits JSON by default; the
        # `--format=json` flag only exists since LLVM 19 and made export
        # fail with "Cannot find option named 'json'" on research-base:m1.
        f"llvm-cov-18 export -instr-profile={output_dir_q}/cov.profdata \"$BIN\" "
        f"> {output_dir_q}/cov_raw.json 2>/dev/null && "
        "BIN_SHA=$(sha256sum \"$BIN\" | awk '{print $1}'); "
        f"PD_SHA=$(sha256sum {output_dir_q}/cov.profdata | awk '{{print $1}}'); "
        "PR_SHA=$(sha256sum \"$@\" | sha256sum | awk '{print $1}'); "
        f"export BIN_SHA PD_SHA PR_SHA {env_setup}; "
        f"COV_RAW={shlex.quote(output_dir + '/cov_raw.json')} python3 "
        "-c 'import json,os; d=json.load(open(os.environ.get(\"COV_RAW\", \"/workspace/build/cov_raw.json\"))); "
        "data=d.get(\"data\",[{}])[0]; "
        "fs=[f for f in data.get(\"functions\",[]) if f.get(\"name\")]; "
        "r=[f[\"name\"] for f in fs]; "
        "o=[f for f in fs if isinstance(f.get(\"count\",0),(int,float)) and f.get(\"count\",0)>0]; "
        "on=[f[\"name\"] for f in o]; "
        "detail=[{\"name\":f[\"name\"],\"filename\":(f.get(\"filenames\") or [\"\"])[0]} for f in o]; "
        "sm=data.get(\"totals\",{}); "
        "ident={\"binary_hash\":os.environ.get(\"BIN_SHA\",\"\"),\"profile_hash\":os.environ.get(\"PD_SHA\",\"\"),"
        "\"profraw_hash\":os.environ.get(\"PR_SHA\",\"\"),\"build_hash\":os.environ.get(\"BUILD_SHA\",\"\"),"
        "\"source_hash\":os.environ.get(\"SOURCE_SHA\",\"\"),\"harness_hash\":os.environ.get(\"HARNESS_SHA\",\"\"),"
        "\"corpus_id\":os.environ.get(\"CORPUS_ID\",\"\"),\"corpus_hash\":os.environ.get(\"CORPUS_SHA\",\"\"),"
        "\"measurement_id\":os.environ.get(\"MEASUREMENT_ID\",\"\")}; "
        "out={\"status\":\"ok\",\"reachable\":sorted(set(r)),\"instrumented\":sorted(set(r)),"
        "\"observed\":sorted(set(on)),\"observed_detail\":detail,\"identity\":ident,"
        "\"metrics\":{\"functions\":{\"percent\":sm.get(\"functions\",{}).get(\"percent\",0.0)},"
        "\"regions\":{\"percent\":sm.get(\"regions\",{}).get(\"percent\",0.0)},"
        "\"lines\":{\"percent\":sm.get(\"lines\",{}).get(\"percent\",0.0)}}}; "
        "print(json.dumps(out))' "
        f"> {output_dir_q}/cov_sets.json 2>/dev/null && "
        f"cat {output_dir_q}/cov_sets.json"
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
    #: libFuzzer's initial feature count from the INITED line, when present.
    initial_ft: int | None = None
    #: one of :class:`RunVerdict` for rounds that actually ran (clean /
    #: target_crash). Fatal build/env/resource failures raise instead of
    #: producing a RoundResult.
    verdict: str = RunVerdict.CLEAN
    execution_count_source: str | None = None
    execution_count_complete: bool = False
    #: libFuzzer-reported throughput from the same sealed round log.
    execs_per_sec: int | None = None
    #: True when the in-container watchdog stopped the fuzzer at the round
    #: output quota. The kept log is a PREFIX of the real output; such a round
    #: carries verdict ``output_limit`` and is never reported as a clean run.
    output_quota_exceeded: bool = False
    #: Bytes of round output that made it into the sealed log prefix.
    output_bytes: int | None = None


@dataclass(frozen=True, slots=True)
class CrashRecord:
    """One crash artifact discovered during the episodes.

    ``input_sha256`` binds the record to the exact crash-input bytes: the
    independent replay must re-feed the identical bytes, and the discovery
    record is otherwise "identity-free" (only a libFuzzer artifact filename).
    Empty when the container could not produce the digest.

    Stage A: the harness version, build id and discovery-log hash that produced
    THIS crash travel on the record itself (defaults empty for older callers).
    When ep1/ep2 crashes are merged these fields are kept verbatim -- they must
    never be rebound to the then-active harness.

    ``crash_fingerprint`` is generated from the same canonical normalized stack
    as ``root_cause_key``. ``fingerprint_kind`` distinguishes one-to-one root
    cause attribution from a shared crash event with unknown per-input cause.
    """

    input_name: str
    round_index: int
    fault_kind: str
    root_cause_key: str
    input_sha256: str = ""
    #: Stable fingerprint from the same canonical stack classifier as
    #: ``root_cause_key``. Empty when the log cannot safely identify a stack.
    crash_fingerprint: str = ""
    #: ``root_cause`` for one-to-one attribution; ``crash_event`` for a shared
    #: round event that cannot be assigned to an individual input.
    fingerprint_kind: str = ""
    #: harness version that produced this crash (legacy v{N} or -1).
    harness_version: int = -1
    #: content address of the build that produced this crash.
    build_id: str = ""
    #: sha256 of the raw discovery round log this crash came from.
    log_sha256: str = ""
    #: unique episode that produced this crash.
    episode_id: str = ""


@dataclass(frozen=True, slots=True)
class ExecResult:
    returncode: int
    stdout: str
    stderr: str
    stdout_bytes: int = 0
    stderr_bytes: int = 0
    stdout_sha256: str = ""
    stderr_sha256: str = ""
    stdout_artifact: str = ""
    stderr_artifact: str = ""
    output_manifest_artifact: str = ""
    output_truncated: bool = False
    workspace_exports: tuple[dict[str, object], ...] = ()


@dataclass(frozen=True, slots=True)
class WorkspaceArtifactExport:
    """Host-readable copy of a container-created workspace artifact."""

    container_path: str
    workspace_path: str
    sha256: str
    bytes: int
    file_count: int

    def to_dict(self) -> dict[str, object]:
        """Return the bounded identity stored in Task Evidence."""
        return {
            "container_path": self.container_path,
            "workspace_path": self.workspace_path,
            "sha256": self.sha256,
            "bytes": self.bytes,
            "file_count": self.file_count,
        }


def describe_workspace_artifact(
    path: Path,
    *,
    container_path: str,
    max_bytes: int,
    max_files: int,
) -> WorkspaceArtifactExport:
    """Measure a copied artifact with a stable identity tied to its source.

    Directory hashes cover each sorted relative path, byte size, and file
    digest. A single-file export uses the container source basename so its
    identity does not change while the Runner stages the file under a
    temporary host name before atomic publication.
    """
    digest = hashlib.sha256()
    total_bytes = 0
    file_count = 0
    root_stat = path.stat(follow_symlinks=False)
    if stat.S_ISLNK(root_stat.st_mode):
        raise ValueError("copied Runner artifact contains a symlink root")
    if stat.S_ISREG(root_stat.st_mode):
        source_name = PurePosixPath(container_path).name
        if not source_name:
            raise ValueError("single-file Runner export has no source basename")
        files = [(source_name, path)]
    elif stat.S_ISDIR(root_stat.st_mode):
        files = []

        def fail_on_readback_error(error: OSError) -> None:
            raise error

        for directory, names, filenames in os.walk(
            path,
            followlinks=False,
            onerror=fail_on_readback_error,
        ):
            current = Path(directory)
            names.sort()
            for name in names:
                child_stat = (current / name).stat(follow_symlinks=False)
                if not stat.S_ISDIR(child_stat.st_mode):
                    raise ValueError(
                        "copied Runner artifact contains a symlink or non-directory"
                    )
            for name in filenames:
                child = current / name
                child_stat = child.stat(follow_symlinks=False)
                if not stat.S_ISREG(child_stat.st_mode):
                    raise ValueError("copied Runner artifact contains a non-regular file")
                files.append((child.relative_to(path).as_posix(), child))
        files.sort(key=lambda item: item[0].encode("utf-8", "surrogateescape"))
    else:
        raise ValueError("copied Runner artifact is not a regular file or directory")
    for relative, child in files:
        relative_bytes = relative.encode("utf-8", "surrogateescape")
        file_digest = hashlib.sha256()
        size = 0
        with child.open("rb") as stream:
            while block := stream.read(1024 * 1024):
                size += len(block)
                file_digest.update(block)
        total_bytes += size
        file_count += 1
        if total_bytes > max_bytes or file_count > max_files:
            raise ValueError("copied Runner artifact exceeds its bounded inventory")
        digest.update(len(relative_bytes).to_bytes(8, "big"))
        digest.update(relative_bytes)
        digest.update(size.to_bytes(8, "big"))
        digest.update(file_digest.digest())
    return WorkspaceArtifactExport(
        container_path=container_path,
        workspace_path=path.as_posix(),
        sha256=digest.hexdigest(),
        bytes=total_bytes,
        file_count=file_count,
    )


MAX_RUNNER_OUTPUT_BYTES_PER_STREAM = 8 * 1024 * 1024
MAX_RUNNER_OUTPUT_BYTES_PER_WORKSPACE = 64 * 1024 * 1024
MAX_RUNNER_OUTPUT_FILES_PER_WORKSPACE = 1536
MAX_RUNNER_EXPORT_BYTES_PER_ACTION = 1024 * 1024 * 1024
MAX_RUNNER_EXPORT_FILES_PER_ACTION = 20_000
MAX_RUNNER_EXPORT_BYTES_PER_WORKSPACE = 2 * 1024 * 1024 * 1024
MAX_RUNNER_EXPORT_FILES_PER_WORKSPACE = 50_000
_RUNNER_OUTPUT_DIRECTORY = ".vulnagent-runner-logs"
_RUNNER_EXPORT_DIRECTORY = ".vulnagent-host-readback"
_RUNNER_EXPORT_STAGE_PREFIX = ".vulnagent-export-stage-"
_RUNNER_EXPORT_TRANSACTION_MANIFEST = ".vulnagent-export-transaction.json"
_RUNNER_PROTECTED_DIRECTORIES = (
    _RUNNER_OUTPUT_DIRECTORY,
    _RUNNER_EXPORT_DIRECTORY,
)


class _BoundedPipeCapture:
    """Drain one child pipe while persisting a bounded raw prefix and digest."""

    def __init__(
        self,
        pipe: object,
        output_path: Path,
        *,
        stream_limit: int,
        total_limit: int,
        shared_total: dict[str, int],
        shared_lock: threading.Lock,
        exceeded: threading.Event,
    ) -> None:
        self.pipe = pipe
        self.output_path = output_path
        self.stream_limit = stream_limit
        self.total_limit = total_limit
        self.shared_total = shared_total
        self.shared_lock = shared_lock
        self.exceeded = exceeded
        self.bytes_seen = 0
        self.bytes_stored = 0
        self.digest = hashlib.sha256()
        self.stored_digest = hashlib.sha256()
        self.truncated = False
        self.error: str | None = None
        self.thread = threading.Thread(
            target=self._drain, name="vulnagent-runner-output", daemon=True,
        )

    def start(self) -> None:
        self.thread.start()

    def join(self, timeout: float = 5.0) -> bool:
        self.thread.join(timeout=timeout)
        return not self.thread.is_alive()

    def _drain(self) -> None:
        pipe = self.pipe
        if pipe is None:
            return
        try:
            with self.output_path.open("ab") as destination:
                while True:
                    chunk = pipe.read(64 * 1024)
                    if not chunk:
                        break
                    self.bytes_seen += len(chunk)
                    self.digest.update(chunk)
                    try:
                        with self.shared_lock:
                            stream_remaining = max(
                                0, self.stream_limit - self.bytes_stored,
                            )
                            total_remaining = max(
                                0, self.total_limit - self.shared_total["written"],
                            )
                            allowed = min(len(chunk), stream_remaining, total_remaining)
                            if allowed:
                                saved = chunk[:allowed]
                                destination.write(saved)
                                self.stored_digest.update(saved)
                                self.bytes_stored += allowed
                                self.shared_total["written"] += allowed
                        if allowed < len(chunk):
                            self.truncated = True
                            self.exceeded.set()
                    except OSError as exc:
                        self.error = type(exc).__name__
                        self.exceeded.set()
        except (OSError, ValueError) as exc:
            self.error = type(exc).__name__
            self.exceeded.set()
        finally:
            close = getattr(pipe, "close", None)
            if callable(close):
                try:
                    close()
                except (OSError, ValueError):
                    pass

    def metadata(self) -> dict[str, object]:
        return {
            "bytes_seen": self.bytes_seen,
            "bytes_stored": self.bytes_stored,
            "sha256": self.digest.hexdigest(),
            "stored_sha256": self.stored_digest.hexdigest(),
            "truncated": self.truncated,
            "capture_error": self.error,
        }


@dataclass(frozen=True, slots=True)
class SeedFileEntry:
    """One read-only seed file with its content hash and provenance.

    The per-file sha256 is what lets the manifest PROVE which initial seeds were
    mounted, and (after the run) which ones libFuzzer actually copied into the
    writable working corpus. A seed without a sha256 cannot be traced.
    """

    name: str
    sha256: str
    size_bytes: int = 0


@dataclass(frozen=True, slots=True)
class SeedDirMount:
    """A read-only initial-seed corpus directory passed to libFuzzer.

    libFuzzer treats every positional corpus directory AFTER the first (writable)
    directory as a read-only seed corpus: it reads from them to mutate but never
    writes new units back into them. We therefore keep a SEPARATE provenance +
    per-file sha256 manifest so the command, the docker mount, the log and the
    on-disk manifest all agree on exactly what was mounted and from where.

    Attributes:
        container_path: in-container absolute dir, MUST end in ``/`` (libFuzzer
            treats a path without a trailing slash as a single input FILE).
        source: provenance label, e.g. ``"oss-fuzz:ghostscript/pdf.pdf"``,
            ``"project:tests/data"``, ``"bundled"``, ``"harvested:fuzz-corpus"``.
        host_path: host-side absolute path; used by SubprocessDockerRunner to add
            a separate ``:ro`` mount (kept empty when it already lives under the
            mounted /workspace).
        files: per-file sha256 entries for the manifest.
    """

    container_path: str
    source: str
    host_path: str = ""
    files: tuple[SeedFileEntry, ...] = ()

    @property
    def file_count(self) -> int:
        return len(self.files)

    @property
    def all_sha256(self) -> frozenset[str]:
        return frozenset(f.sha256 for f in self.files if f.sha256)

    def with_trailing_slash(self) -> str:
        return self.container_path if self.container_path.endswith("/") else self.container_path + "/"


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
    #: read-only seed dirs that were actually mounted onto the fuzz command.
    seed_dirs_mounted: tuple[SeedDirMount, ...] = ()
    #: sha256 set of seed files that libFuzzer actually copied/touched into the
    #: writable working corpus (intersection of working-corpus file hashes with
    #: the mounted-seed hash set). Empty when no seeds were mounted or when the
    #: post-run working-corpus hash probe could not run.
    seed_touched_sha256: tuple[str, ...] = ()
    #: Failed round terminal state. A partial report can still carry crashes
    #: and round evidence collected before the failure.
    failure_kind: str | None = None
    failure_reason: str = ""
    #: Identity-bound host readback receipts for bounded logs/artifacts. This
    #: is populated when the Runner supports artifact exports, including when
    #: cancellation interrupts a round after its log has been created.
    artifact_exports: tuple[dict[str, object], ...] = ()
    artifact_export_error: str = ""

    @property
    def inline_feature_bounds(self) -> tuple[int | None, int | None]:
        """Return this episode's initial and final libFuzzer feature counts.

        Source-level llvm-cov attribution is a separate measurement. A single
        round's final ``ft`` cannot serve as both its start and end; if the log
        omitted INITED, a one-round episode therefore has an unknown delta.
        """
        if not self.rounds:
            return None, None
        first = self.rounds[0]
        baseline = first.initial_ft
        if baseline is None and len(self.rounds) > 1:
            baseline = first.ft
        return baseline, self.rounds[-1].ft


class EpisodeExecutionError(RuntimeError):
    """A failed execution, distinguished from a target sanitizer finding."""

    def __init__(
        self, failure_kind: str, message: str,
        *, partial_report: EpisodeReport | None = None,
        output_manifest_path: Path | None = None,
        workspace_exports: tuple[dict[str, object], ...] = (),
        workspace_export_error: str = "",
    ) -> None:
        super().__init__(message)
        self.failure_kind = failure_kind
        self.partial_report = partial_report
        self.output_manifest_path = output_manifest_path
        self.workspace_exports = workspace_exports
        self.workspace_export_error = workspace_export_error


class ActiveContainerRecoveryBusy(EpisodeExecutionError):
    """A previous launcher is still alive, so recovery must wait and retry."""

    def __init__(self) -> None:
        super().__init__(
            RunVerdict.ENV_FAILURE,
            "workspace has an active or unresolved Docker launcher; recovery must wait",
        )


class RequiredEvidencePersistenceError(RuntimeError):
    """Abort an Episode when required Task Evidence cannot be persisted.

    Optional measurement providers may fail closed as unavailable, but a
    formal lifecycle ledger failure must reach Discovery so it can stop the
    Task before launching another action.
    """


def parse_round_log(text: str) -> RoundResult:
    """Pure parser for one ``round_N.log``. Extracted from the hand-run
    ``analyze_rounds.py`` so it can be unit-tested against fixture logs.

    Matches libFuzzer's ``DONE cov: N ft: M`` final line, falling back to the
    last ``cov: N ft: M`` pulse for crash-stop rounds that never print DONE.
    """
    import re

    final_stats = parse_final_stats(text)
    initialized = re.findall(r"INITED\s+cov:\s*(\d+)\s+ft:\s*(\d+)", text)
    initial_ft = int(initialized[0][1]) if initialized else None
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
        round_index=0, secs=0, cov=cov, ft=ft, initial_ft=initial_ft,
        executed=final_stats.executed_units,
        new_units=_stat("new_units_added"),
        crashed=crashed, ignore_crashes=ignore,
        execution_count_source=final_stats.executed_units_source,
        execution_count_complete=final_stats.executed_units_complete,
        execs_per_sec=final_stats.execs_per_sec,
    )


class ContainerRunner(Protocol):
    """Boundary around docker so episode orchestration stays testable."""

    def run_shell(self, inner_cmd: str, timeout_s: float = 3600) -> ExecResult: ...

    def list_crash_files(self, timeout_s: float = 60) -> list[str]: ...

    def read_file(self, container_path: str, timeout_s: float = 60) -> str: ...


class ContainerArtifactExporter(Protocol):
    """Optional capability for host-readable copies of container outputs."""

    def run_shell_with_exports(
        self,
        inner_cmd: str,
        export_paths: dict[str, str],
        timeout_s: float = 3600,
    ) -> ExecResult: ...


class ContainerCancellationArtifactExporter(Protocol):
    """Optional capability for artifacts read back only if an action is cancelled."""

    def run_shell_with_cancel_exports(
        self,
        inner_cmd: str,
        export_paths: dict[str, str],
        cancel_export_paths: dict[str, str],
        timeout_s: float = 3600,
    ) -> ExecResult: ...


@dataclass
class SubprocessDockerRunner:
    """Default runner: ``docker run --rm --network none --entrypoint sh ...``.

    Attributes:
        host_workspace: the host dir mounted at ``/workspace`` in the container.
        image: fuzz image, default ``DEFAULT_RESEARCH_IMAGE``.
        docker_bin: override when docker is not on PATH.
    """

    host_workspace: Path
    image: str = DEFAULT_RESEARCH_IMAGE
    docker_bin: str = "docker"
    cpus: float = 2.0
    memory: str = "2g"
    pids_limit: int = 256
    supports_workspace_exports: ClassVar[bool] = True
    supports_cancel_workspace_exports: ClassVar[bool] = True
    #: extra read-only mounts ``(host_path, container_path)``. The whole
    #: /workspace is mounted rw; these overlay specific seed dirs with ``:ro`` so
    #: a read-only seed corpus cannot be mutated by a fuzz round even by mistake.
    read_only_mounts: tuple[tuple[str, str], ...] = ()
    _state_lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _active_process: subprocess.Popen | None = field(default=None, init=False, repr=False)
    _active_container_name: str | None = field(default=None, init=False, repr=False)
    _cancelled: bool = field(default=False, init=False, repr=False)
    _active_workspace_exports: bool = field(default=False, init=False, repr=False)
    _cleanup_lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _confirmed_cleanup: set[str] = field(default_factory=set, init=False, repr=False)

    def __post_init__(self) -> None:
        # The public type is Path, but API/CLI adapters and tests may supply a
        # string. Normalize once so marker and workspace operations share the
        # same path semantics.
        self.host_workspace = Path(self.host_workspace)
        if not isinstance(self.image, str) or not self.image.strip():
            raise ValueError("image must be a non-empty Docker image reference")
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
        workspace = self.host_workspace.resolve(strict=True)
        argv = [
            self.docker_bin, "run", "--pull=never", "--rm", "--network", "none",
            "--cpus", str(self.cpus), "--memory", self.memory,
            "--memory-swap", self.memory, "--pids-limit", str(self.pids_limit),
            "--entrypoint", "sh",
            "-v", f"{self._container_path(self.host_workspace)}:/workspace",
        ]
        for host_path, container_path in self.read_only_mounts:
            argv += ["-v", f"{self._container_path(host_path)}:{container_path}:ro"]
        # These directories contain host-authored evidence and readback data.
        # The whole Task workspace is writable for the build/fuzzer, so overlay
        # the reserved paths as read-only nested mounts in every container.
        # Otherwise target code could replace a destination with a symlink or
        # alter a prior artifact between export and identity verification.
        for relative in _RUNNER_PROTECTED_DIRECTORIES:
            protected = workspace / relative
            try:
                protected.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise EpisodeExecutionError(
                    RunVerdict.ENV_FAILURE,
                    "Runner protected artifact directory is unavailable",
                ) from exc
            if protected.is_symlink() or not protected.is_dir():
                raise EpisodeExecutionError(
                    RunVerdict.ENV_FAILURE,
                    "Runner protected artifact directory is unsafe",
                )
            argv += [
                "-v",
                f"{self._container_path(protected)}:/workspace/{relative}:ro",
            ]
        active_marker = workspace / ".vulnagent-active-container.json"
        if active_marker.is_symlink():
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "Runner active-container marker is unsafe",
            )
        try:
            marker_stat = active_marker.stat(follow_symlinks=False)
        except FileNotFoundError:
            marker_stat = None
        except OSError as exc:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "Runner active-container marker cannot be inspected",
            ) from exc
        if marker_stat is not None:
            if not stat.S_ISREG(marker_stat.st_mode):
                raise EpisodeExecutionError(
                    RunVerdict.ENV_FAILURE,
                    "Runner active-container marker is not a regular file",
                )
            argv += [
                "-v",
                f"{self._container_path(active_marker)}:"
                "/workspace/.vulnagent-active-container.json:ro",
            ]
        argv += ["-w", "/workspace", self.image]
        return argv

    def checkpoint_identity(self) -> dict[str, object]:
        """Return the local Docker settings that determine container execution."""
        return {
            "adapter": "subprocess-docker/6",
            "host_workspace": self._container_path(self.host_workspace),
            "image": self.image,
            "docker_bin": self.docker_bin,
            "cpus": self.cpus,
            "memory": self.memory,
            "pids_limit": self.pids_limit,
            "output_bytes_per_stream": MAX_RUNNER_OUTPUT_BYTES_PER_STREAM,
            "output_bytes_per_workspace": MAX_RUNNER_OUTPUT_BYTES_PER_WORKSPACE,
            "workspace_export_bytes_per_action": MAX_RUNNER_EXPORT_BYTES_PER_ACTION,
            "workspace_export_files_per_action": MAX_RUNNER_EXPORT_FILES_PER_ACTION,
            "workspace_export_bytes_per_workspace": (
                MAX_RUNNER_EXPORT_BYTES_PER_WORKSPACE
            ),
            "workspace_export_files_per_workspace": (
                MAX_RUNNER_EXPORT_FILES_PER_WORKSPACE
            ),
            "protected_workspace_paths": list(_RUNNER_PROTECTED_DIRECTORIES),
            "active_marker_read_only": True,
            "workspace_export_recovery": "transaction-manifest-rollback/1",
            "read_only_mounts": [
                {
                    "host": self._container_path(host_path),
                    "container": container_path,
                }
                for host_path, container_path in self.read_only_mounts
            ],
        }

    def _prepare_output_artifacts(
        self, invocation_id: str,
    ) -> tuple[Path, Path, Path, int]:
        """Reserve bounded output files inside this Task's workspace."""
        workspace = self.host_workspace.resolve(strict=True)
        log_root = self.host_workspace / _RUNNER_OUTPUT_DIRECTORY
        if log_root.is_symlink():
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "runner output directory must not be a symlink",
            )
        log_root.mkdir(parents=True, exist_ok=True)
        try:
            log_root.resolve(strict=True).relative_to(workspace)
        except (OSError, RuntimeError, ValueError) as exc:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "runner output directory escapes the Task workspace",
            ) from exc

        existing_bytes = 0
        file_count = 0
        directory_count = 0

        def fail_on_unreadable_output(error: OSError) -> None:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "runner output artifact inventory is unreadable",
            ) from error

        for directory, names, filenames in os.walk(
            log_root, followlinks=False, onerror=fail_on_unreadable_output,
        ):
            current = Path(directory)
            directory_count += 1
            if directory_count > MAX_RUNNER_OUTPUT_FILES_PER_WORKSPACE:
                raise EpisodeExecutionError(
                    RunVerdict.ENV_FAILURE,
                    "runner output artifact count exceeds the workspace limit",
                )
            kept_names = []
            for name in names:
                candidate = current / name
                if candidate.is_symlink():
                    raise EpisodeExecutionError(
                        RunVerdict.ENV_FAILURE,
                        "runner output directory contains a symlink",
                    )
                kept_names.append(name)
            names[:] = kept_names
            for name in filenames:
                path = current / name
                if path.is_symlink():
                    raise EpisodeExecutionError(
                        RunVerdict.ENV_FAILURE,
                        "runner output artifact contains a symlink",
                    )
                file_count += 1
                if file_count > MAX_RUNNER_OUTPUT_FILES_PER_WORKSPACE:
                    raise EpisodeExecutionError(
                        RunVerdict.ENV_FAILURE,
                        "runner output artifact count exceeds the workspace limit",
                    )
                try:
                    existing_bytes += path.stat(follow_symlinks=False).st_size
                except OSError as exc:
                    raise EpisodeExecutionError(
                        RunVerdict.ENV_FAILURE,
                        "runner output artifact inventory is unavailable",
                    ) from exc
                if existing_bytes > MAX_RUNNER_OUTPUT_BYTES_PER_WORKSPACE:
                    raise EpisodeExecutionError(
                        RunVerdict.ENV_FAILURE,
                        "runner output artifacts exceed the workspace byte limit",
                    )

        reserve_bytes = 4096
        remaining = MAX_RUNNER_OUTPUT_BYTES_PER_WORKSPACE - existing_bytes - reserve_bytes
        if remaining <= 0:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "runner output workspace quota is exhausted",
            )
        invocation_dir = log_root / invocation_id
        try:
            invocation_dir.mkdir(exist_ok=False)
        except OSError as exc:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "runner output invocation directory could not be reserved",
            ) from exc
        stdout_path = invocation_dir / "stdout.bin"
        stderr_path = invocation_dir / "stderr.bin"
        manifest_path = invocation_dir / "manifest.json"
        stdout_path.touch(exist_ok=False)
        stderr_path.touch(exist_ok=False)
        self._write_output_manifest(manifest_path, {
            "schema": "vulnagent-runner-output/1",
            "invocation_id": invocation_id,
            "status": "launch_pending",
            "limits": {
                "bytes_per_stream": MAX_RUNNER_OUTPUT_BYTES_PER_STREAM,
                "workspace_bytes": MAX_RUNNER_OUTPUT_BYTES_PER_WORKSPACE,
            },
            "streams": {
                "stdout": {"path": "stdout.bin", "bytes_stored": 0},
                "stderr": {"path": "stderr.bin", "bytes_stored": 0},
            },
        })
        return stdout_path, stderr_path, manifest_path, remaining

    @staticmethod
    def _write_output_manifest(path: Path, data: dict[str, object]) -> None:
        temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
        try:
            with temporary.open("x", encoding="utf-8", newline="\n") as stream:
                json.dump(data, stream, ensure_ascii=False, indent=2, sort_keys=True)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)

    def _finalize_output_artifacts(
        self,
        *,
        container_name: str,
        stdout_path: Path,
        stderr_path: Path,
        manifest_path: Path,
        stdout_capture: _BoundedPipeCapture | None,
        stderr_capture: _BoundedPipeCapture | None,
        status: str,
        returncode: int | None,
    ) -> dict[str, object]:
        stdout_meta = stdout_capture.metadata() if stdout_capture else {
            "bytes_seen": 0, "bytes_stored": 0,
            "sha256": hashlib.sha256(b"").hexdigest(),
            "stored_sha256": hashlib.sha256(b"").hexdigest(),
            "truncated": False, "capture_error": None,
        }
        stderr_meta = stderr_capture.metadata() if stderr_capture else {
            "bytes_seen": 0, "bytes_stored": 0,
            "sha256": hashlib.sha256(b"").hexdigest(),
            "stored_sha256": hashlib.sha256(b"").hexdigest(),
            "truncated": False, "capture_error": None,
        }
        manifest = {
            "schema": "vulnagent-runner-output/1",
            "invocation_id": container_name.removeprefix("vulnagent-episode-"),
            "container_name": container_name,
            "status": status,
            "returncode": returncode,
            "limits": {
                "bytes_per_stream": MAX_RUNNER_OUTPUT_BYTES_PER_STREAM,
                "workspace_bytes": MAX_RUNNER_OUTPUT_BYTES_PER_WORKSPACE,
            },
            "streams": {
                "stdout": {"path": "stdout.bin", **stdout_meta},
                "stderr": {"path": "stderr.bin", **stderr_meta},
            },
        }
        self._write_output_manifest(manifest_path, manifest)
        manifest_sha256 = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
        workspace = self.host_workspace.resolve(strict=True)
        paths = [
            path.resolve(strict=True).relative_to(workspace).as_posix()
            for path in (stdout_path, stderr_path, manifest_path)
        ]
        complete = (
            status == "completed"
            and not stdout_meta["truncated"] and not stderr_meta["truncated"]
            and not stdout_meta["capture_error"] and not stderr_meta["capture_error"]
        )
        record_runner_output(
            container_name=container_name,
            stdout_artifact=paths[0],
            stderr_artifact=paths[1],
            manifest_artifact=paths[2],
            manifest_sha256=manifest_sha256,
            stdout_sha256=str(stdout_meta["sha256"]),
            stderr_sha256=str(stderr_meta["sha256"]),
            stdout_bytes=int(stdout_meta["bytes_seen"]),
            stderr_bytes=int(stderr_meta["bytes_seen"]),
            stdout_stored_bytes=int(stdout_meta["bytes_stored"]),
            stderr_stored_bytes=int(stderr_meta["bytes_stored"]),
            complete=complete,
        )
        return manifest

    def recover_orphaned_resources(self) -> str:
        """Reconcile this workspace's persisted Docker activity marker.

        This is used only after a validated Task recovery claim. It performs
        bounded Docker inspect/remove calls and never launches a container.
        """
        return self._recover_stale_active_container()

    def run_shell(self, inner_cmd: str, timeout_s: float = 3600) -> ExecResult:
        return self._run_shell(inner_cmd, timeout_s=timeout_s, export_paths=None)

    def run_shell_with_exports(
        self,
        inner_cmd: str,
        export_paths: dict[str, str],
        timeout_s: float = 3600,
    ) -> ExecResult:
        """Run one command and copy selected outputs through Docker's host API.

        Docker Desktop can create bind-mounted files whose Linux ownership is
        not readable by the Windows host process.  A stopped, identity-bound
        container remains available just long enough for ``docker cp`` to
        materialize selected paths with host-user ACLs.  Both the container
        preflight and the host-side inventory enforce the same export bounds.
        """
        return self._run_shell(
            inner_cmd, timeout_s=timeout_s, export_paths=export_paths,
        )

    def run_shell_with_cancel_exports(
        self,
        inner_cmd: str,
        export_paths: dict[str, str],
        cancel_export_paths: dict[str, str],
        timeout_s: float = 3600,
    ) -> ExecResult:
        """Copy a second bounded artifact set only when this action is cancelled.

        This keeps a potentially larger crash corpus out of normal round
        readback while preserving it before the uniquely owned container is
        removed on cancellation.
        """
        return self._run_shell(
            inner_cmd,
            timeout_s=timeout_s,
            export_paths=export_paths,
            cancel_export_paths=cancel_export_paths,
        )

    def _workspace_export_usage(self) -> tuple[int, int]:
        """Return the strict byte/file inventory already copied to the host."""
        workspace = self.host_workspace.resolve(strict=True)
        root = workspace / _RUNNER_EXPORT_DIRECTORY
        try:
            root_stat = root.stat(follow_symlinks=False)
            if stat.S_ISLNK(root_stat.st_mode):
                raise ValueError("Runner readback root cannot be a symlink")
            if not stat.S_ISDIR(root_stat.st_mode):
                raise ValueError("Runner readback root is not a directory")
        except FileNotFoundError:
            return 0, 0
        except OSError as exc:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "Runner readback inventory is inaccessible",
            ) from exc
        total_bytes = 0
        file_count = 0

        def fail(error: OSError) -> None:
            raise error

        try:
            for directory, names, filenames in os.walk(
                root, followlinks=False, onerror=fail,
            ):
                current = Path(directory)
                for name in names:
                    child = current / name
                    child_stat = child.stat(follow_symlinks=False)
                    if not stat.S_ISDIR(child_stat.st_mode):
                        raise ValueError("Runner readback inventory contains a non-directory")
                for name in filenames:
                    child = current / name
                    child_stat = child.stat(follow_symlinks=False)
                    if not stat.S_ISREG(child_stat.st_mode):
                        raise ValueError(
                            "Runner readback inventory contains a non-regular file"
                        )
                    total_bytes += child_stat.st_size
                    file_count += 1
                    if (total_bytes > MAX_RUNNER_EXPORT_BYTES_PER_WORKSPACE
                            or file_count > MAX_RUNNER_EXPORT_FILES_PER_WORKSPACE):
                        raise ValueError("Runner readback workspace quota is exceeded")
        except (OSError, RuntimeError, ValueError) as exc:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "Runner readback inventory is invalid or over its workspace quota",
            ) from exc
        return total_bytes, file_count

    @staticmethod
    def _is_unsafe_host_entry(file_stat: os.stat_result) -> bool:
        """Return whether a host path is a link, reparse point, or special file."""
        if stat.S_ISLNK(file_stat.st_mode):
            return True
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        if getattr(file_stat, "st_file_attributes", 0) & reparse_flag:
            return True
        return not (
            stat.S_ISREG(file_stat.st_mode) or stat.S_ISDIR(file_stat.st_mode)
        )

    def _validate_export_stage_tree(self, stage_root: Path) -> None:
        """Reject links/special files before touching an interrupted export stage."""
        workspace = self.host_workspace.resolve(strict=True)
        readback_root = workspace / _RUNNER_EXPORT_DIRECTORY
        stage_stat = stage_root.stat(follow_symlinks=False)
        if (
            self._is_unsafe_host_entry(stage_stat)
            or not stat.S_ISDIR(stage_stat.st_mode)
            or stage_root.resolve(strict=True).parent != readback_root.resolve(strict=True)
        ):
            raise ValueError("Runner export staging directory is unsafe")
        total_bytes = 0
        file_count = 0
        directory_count = 0

        def fail(error: OSError) -> None:
            raise error

        for directory, names, filenames in os.walk(
            stage_root, followlinks=False, onerror=fail,
        ):
            current = Path(directory)
            names.sort()
            filenames.sort()
            for name in names:
                child_stat = (current / name).stat(follow_symlinks=False)
                if (
                    self._is_unsafe_host_entry(child_stat)
                    or not stat.S_ISDIR(child_stat.st_mode)
                ):
                    raise ValueError("Runner export stage contains an unsafe directory")
                directory_count += 1
            for name in filenames:
                child = current / name
                child_stat = child.stat(follow_symlinks=False)
                if (
                    self._is_unsafe_host_entry(child_stat)
                    or not stat.S_ISREG(child_stat.st_mode)
                ):
                    raise ValueError("Runner export stage contains an unsafe file")
                total_bytes += child_stat.st_size
                file_count += 1
                if (
                    total_bytes > MAX_RUNNER_EXPORT_BYTES_PER_ACTION + 128 * 1024
                    or file_count > MAX_RUNNER_EXPORT_FILES_PER_ACTION + 64
                    or directory_count > MAX_RUNNER_EXPORT_FILES_PER_ACTION + 64
                ):
                    raise ValueError("Runner export stage exceeds recovery inventory limits")

    @staticmethod
    def _validate_export_transaction_manifest(
        payload: object,
        *,
        invocation_id: str,
    ) -> list[dict[str, object]]:
        """Validate the bounded manifest that makes a multi-path publish recoverable."""
        if not isinstance(payload, dict) or payload.get("schema") != (
            "runner-export-transaction/1"
        ):
            raise ValueError("Runner export transaction manifest is unsupported")
        if (
            payload.get("invocation_id") != invocation_id
            or payload.get("phase") not in {"publishing", "rolling_back"}
        ):
            raise ValueError("Runner export transaction identity is invalid")
        raw_items = payload.get("items")
        if not isinstance(raw_items, list) or not 1 <= len(raw_items) <= 32:
            raise ValueError("Runner export transaction item list is invalid")
        items: list[dict[str, object]] = []
        destinations: list[str] = []
        for index, raw in enumerate(raw_items):
            if not isinstance(raw, dict):
                raise ValueError("Runner export transaction item is malformed")
            staged_name = f"item-{index:02d}"
            quarantine_name = f"recovery-item-{index:02d}"
            source = raw.get("container_path")
            destination = raw.get("destination")
            digest = raw.get("sha256")
            byte_count = raw.get("bytes")
            file_count = raw.get("file_count")
            destination_rel = Path(destination) if isinstance(destination, str) else None
            if (
                raw.get("staged_name") != staged_name
                or raw.get("quarantine_name") != quarantine_name
                or not isinstance(source, str)
                or "\x00" in source
                or not source.startswith("/workspace/")
                or ".." in PurePosixPath(source).parts
                or not isinstance(destination, str)
                or "\x00" in destination
                or destination_rel is None
                or destination_rel.is_absolute()
                or not destination_rel.parts
                or destination_rel.parts[0] != _RUNNER_EXPORT_DIRECTORY
                or any(part in {"", ".", ".."} for part in destination_rel.parts)
                or not isinstance(digest, str)
                or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                or isinstance(byte_count, bool)
                or not isinstance(byte_count, int)
                or byte_count < 0
                or isinstance(file_count, bool)
                or not isinstance(file_count, int)
                or file_count < 0
            ):
                raise ValueError("Runner export transaction item identity is invalid")
            destination_key = destination_rel.as_posix().casefold()
            if any(
                destination_key == prior
                or destination_key.startswith(prior.rstrip("/") + "/")
                or prior.startswith(destination_key.rstrip("/") + "/")
                for prior in destinations
            ):
                raise ValueError("Runner export transaction destinations overlap")
            destinations.append(destination_key)
            items.append({
                "container_path": source,
                "destination": destination_rel.as_posix(),
                "staged_name": staged_name,
                "quarantine_name": quarantine_name,
                "sha256": digest,
                "bytes": byte_count,
                "file_count": file_count,
            })
        return items

    def _recover_stale_export_staging(self, current_invocation_id: str) -> int:
        """Roll back only interrupted, identity-matched export transactions.

        The active marker is the per-Task workspace lock. This method is called
        only after the current invocation has created that marker and reconciled
        any prior Docker container, so no target process can still mutate the
        protected readback area.
        """
        if re.fullmatch(r"[0-9a-f]{32}", current_invocation_id) is None:
            raise ValueError("current Runner invocation identity is invalid")
        marker_path = self._active_container_marker()
        try:
            marker_stat = marker_path.stat(follow_symlinks=False)
            if self._is_unsafe_host_entry(marker_stat) or not stat.S_ISREG(
                marker_stat.st_mode
            ):
                raise ValueError("Runner active marker is unsafe during export recovery")
            marker_bytes = marker_path.read_bytes()
            marker = json.loads(marker_bytes.decode("utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "Runner export recovery cannot validate the active workspace lock",
            ) from exc
        if (
            not isinstance(marker, dict)
            or marker.get("schema") != "vulnagent-active-container/2"
            or marker.get("container_name") != f"vulnagent-episode-{current_invocation_id}"
            or marker.get("invocation_id") != current_invocation_id
            or marker.get("pid") != os.getpid()
            or marker.get("workspace_sha256") != self._workspace_identity_sha256()
        ):
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "Runner export recovery does not own the active workspace lock",
            )

        workspace = self.host_workspace.resolve(strict=True)
        readback_root = workspace / _RUNNER_EXPORT_DIRECTORY
        try:
            root_stat = readback_root.stat(follow_symlinks=False)
        except FileNotFoundError:
            return 0
        except OSError as exc:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "Runner export recovery cannot inspect the readback root",
            ) from exc
        if (
            self._is_unsafe_host_entry(root_stat)
            or not stat.S_ISDIR(root_stat.st_mode)
            or readback_root.resolve(strict=True).parent != workspace
        ):
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "Runner export recovery readback root is unsafe",
            )

        recovered = 0
        stage_pattern = re.compile(
            re.escape(_RUNNER_EXPORT_STAGE_PREFIX)
            + r"(?P<invocation>[0-9a-f]{32})-(?P<suffix>[A-Za-z0-9_-]+)"
        )
        try:
            stages = sorted(readback_root.iterdir(), key=lambda path: path.name)
        except OSError as exc:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "Runner export recovery cannot enumerate staging directories",
            ) from exc
        for stage_root in stages:
            if not stage_root.name.startswith(_RUNNER_EXPORT_STAGE_PREFIX):
                continue
            match = stage_pattern.fullmatch(stage_root.name)
            if match is None:
                raise EpisodeExecutionError(
                    RunVerdict.ENV_FAILURE,
                    "Legacy or malformed Runner export staging directory cannot be reconciled",
                )
            stage_invocation_id = match.group("invocation")
            if stage_invocation_id == current_invocation_id:
                raise EpisodeExecutionError(
                    RunVerdict.ENV_FAILURE,
                    "Current Runner invocation unexpectedly has an old export stage",
                )
            manifest_path = stage_root / _RUNNER_EXPORT_TRANSACTION_MANIFEST
            try:
                self._validate_export_stage_tree(stage_root)
                if manifest_path.exists() or manifest_path.is_symlink():
                    manifest_stat = manifest_path.stat(follow_symlinks=False)
                    if (
                        self._is_unsafe_host_entry(manifest_stat)
                        or not stat.S_ISREG(manifest_stat.st_mode)
                        or manifest_stat.st_size > 64 * 1024
                    ):
                        raise ValueError("Runner export transaction manifest is unsafe")
                    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
                    items = self._validate_export_transaction_manifest(
                        payload,
                        invocation_id=stage_invocation_id,
                    )
                    transaction_phase = payload["phase"]
                else:
                    # The transaction protocol writes this manifest only after
                    # all copies are validated and before the first publish. An
                    # empty/partial pre-manifest stage can therefore have no
                    # final destinations to remove.
                    items = []
                    transaction_phase = None
                    if any(path.name.startswith("recovery-item-") for path in stage_root.iterdir()):
                        raise ValueError(
                            "Runner export recovery data has no transaction manifest",
                        )

                recoveries: list[tuple[dict[str, object], Path | None, Path, Path]] = []
                for item in items:
                    destination_rel = Path(str(item["destination"]))
                    destination = readback_root.joinpath(*destination_rel.parts[1:])
                    staged_path = stage_root / str(item["staged_name"])
                    quarantine_path = stage_root / str(item["quarantine_name"])
                    present: list[Path] = []
                    for candidate in (staged_path, destination, quarantine_path):
                        if candidate.exists() or candidate.is_symlink():
                            present.append(candidate)
                    if len(present) > 1:
                        raise ValueError("Runner export transaction has duplicate artifact copies")
                    for candidate in present:
                        relative = candidate.resolve(strict=True)
                        if candidate.is_symlink() or not relative.is_relative_to(readback_root):
                            raise ValueError("Runner export recovery path escapes its root")
                        if candidate == destination or transaction_phase != "rolling_back":
                            measured = self._describe_export(
                                candidate,
                                container_path=str(item["container_path"]),
                                max_bytes=MAX_RUNNER_EXPORT_BYTES_PER_ACTION,
                                max_files=MAX_RUNNER_EXPORT_FILES_PER_ACTION,
                            )
                            if (
                                measured.sha256 != item["sha256"]
                                or measured.bytes != item["bytes"]
                                or measured.file_count != item["file_count"]
                            ):
                                raise ValueError(
                                    "Runner export recovery artifact identity changed",
                                )
                    recoveries.append((item, present[0] if present else None, destination, quarantine_path))

                if items and isinstance(payload, dict) and payload.get("phase") != "rolling_back":
                    payload["phase"] = "rolling_back"
                    self._write_output_manifest(manifest_path, payload)

                for item, present, destination, quarantine_path in recoveries:
                    if present == destination:
                        quarantine_path.parent.mkdir(parents=True, exist_ok=True)
                        os.rename(destination, quarantine_path)
                    parent = destination.parent
                    while parent != readback_root:
                        try:
                            parent.rmdir()
                        except OSError:
                            break
                        parent = parent.parent

                # Revalidate immediately before removal. The read-only nested
                # mount prevents target code from changing this area, while the
                # active marker prevents a second Runner from entering it.
                self._validate_export_stage_tree(stage_root)
                for directory, names, filenames in os.walk(
                    stage_root, topdown=False, followlinks=False,
                ):
                    current = Path(directory)
                    for name in filenames:
                        path = current / name
                        if path == manifest_path:
                            continue
                        path.unlink()
                    for name in names:
                        (current / name).rmdir()
                if manifest_path.exists():
                    manifest_path.unlink()
                stage_root.rmdir()
            except (OSError, RuntimeError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
                raise EpisodeExecutionError(
                    RunVerdict.ENV_FAILURE,
                    "Interrupted Runner export transaction could not be safely reconciled",
                ) from exc
            recovered += 1
        return recovered

    def _normalize_export_paths(
        self, export_paths: dict[str, str] | None,
    ) -> tuple[tuple[str, str, Path], ...]:
        if export_paths is None:
            return ()
        if not isinstance(export_paths, dict) or not export_paths:
            raise ValueError("workspace exports must be a non-empty path mapping")
        if len(export_paths) > 32:
            raise ValueError("one Runner action may export at most 32 paths")
        workspace = self.host_workspace.resolve(strict=True)
        normalized: list[tuple[str, str, Path]] = []
        destinations: set[str] = set()
        for raw_source, raw_destination in export_paths.items():
            if not isinstance(raw_source, str) or not isinstance(raw_destination, str):
                raise ValueError("workspace export paths must be strings")
            if "\x00" in raw_source or "\x00" in raw_destination:
                raise ValueError("workspace export paths cannot contain NUL bytes")
            source = PurePosixPath(raw_source)
            if (
                not source.is_absolute()
                or source.parts[:2] != ("/", "workspace")
                or len(source.parts) < 3
                or ".." in source.parts
                or "." in source.parts
            ):
                raise ValueError("container export source must be below /workspace")
            destination_rel = Path(raw_destination)
            if (
                destination_rel.is_absolute()
                or not destination_rel.parts
                or destination_rel.parts[0] != _RUNNER_EXPORT_DIRECTORY
                or any(part in {"", ".", ".."} for part in destination_rel.parts)
            ):
                raise ValueError(
                    "host export destination must be below the Runner readback directory"
                )
            destination = workspace / destination_rel
            try:
                resolved = destination.resolve(strict=False)
                resolved.relative_to(workspace)
            except (OSError, RuntimeError, ValueError) as exc:
                raise ValueError("host export destination escapes the Task workspace") from exc
            if resolved.exists() or resolved.is_symlink():
                raise ValueError("host export destination already exists")
            for parent in (resolved.parent, *resolved.parents):
                if parent == workspace.parent:
                    break
                if parent.is_symlink():
                    raise ValueError("host export destination has a symlink parent")
                if parent == workspace:
                    break
            destination_key = resolved.as_posix().casefold()
            if any(
                destination_key == prior
                or destination_key.startswith(prior.rstrip("/") + "/")
                or prior.startswith(destination_key.rstrip("/") + "/")
                for prior in destinations
            ):
                raise ValueError(
                    "workspace export destinations must be unique and non-overlapping"
                )
            destinations.add(destination_key)
            normalized.append((source.as_posix(), destination_rel.as_posix(), resolved))
        return tuple(normalized)

    @staticmethod
    def _wrap_command_for_exports(
        inner_cmd: str,
        export_paths: tuple[tuple[str, str, Path], ...],
        invocation_id: str,
        *,
        max_bytes: int,
        max_files: int,
    ) -> str:
        marker = f"VULNAGENT_EXPORT_PREFLIGHT_{invocation_id}"
        lines = [
            "sh -c " + shlex.quote(inner_cmd),
            "__vulnagent_user_status=$?",
            "__vulnagent_total_bytes=0",
            "__vulnagent_total_files=0",
        ]
        for source, _destination, _host_path in export_paths:
            quoted = shlex.quote(source)
            lines.extend([
                f"__vulnagent_path={quoted}",
                "if [ -L \"$__vulnagent_path\" ] || [ ! -e \"$__vulnagent_path\" ]; then "
                f"echo '{marker}:missing_or_symlink' >&2; exit 125; fi",
                "__vulnagent_bytes=$(du -sb -- \"$__vulnagent_path\" 2>/dev/null | awk '{print $1}') || "
                f"{{ echo '{marker}:size_unavailable' >&2; exit 125; }}",
                "__vulnagent_files=$(find \"$__vulnagent_path\" -type f -print 2>/dev/null | wc -l | tr -d ' ') || "
                f"{{ echo '{marker}:inventory_unavailable' >&2; exit 125; }}",
                "__vulnagent_links=$(find \"$__vulnagent_path\" -type l -print 2>/dev/null | wc -l | tr -d ' ') || "
                f"{{ echo '{marker}:inventory_unavailable' >&2; exit 125; }}",
                "__vulnagent_special=$(find \"$__vulnagent_path\" ! -type f ! -type d ! -type l -print 2>/dev/null | wc -l | tr -d ' ') || "
                f"{{ echo '{marker}:inventory_unavailable' >&2; exit 125; }}",
                "[ \"$__vulnagent_links\" -eq 0 ] && [ \"$__vulnagent_special\" -eq 0 ] || "
                f"{{ echo '{marker}:unsafe_entry' >&2; exit 125; }}",
                "__vulnagent_total_bytes=$((__vulnagent_total_bytes + __vulnagent_bytes))",
                "__vulnagent_total_files=$((__vulnagent_total_files + __vulnagent_files))",
                f"[ \"$__vulnagent_total_bytes\" -le {max_bytes} ] || "
                f"{{ echo '{marker}:byte_limit' >&2; exit 125; }}",
                f"[ \"$__vulnagent_total_files\" -le {max_files} ] || "
                f"{{ echo '{marker}:file_limit' >&2; exit 125; }}",
            ])
        lines.append("exit \"$__vulnagent_user_status\"")
        return "\n".join(lines)

    @staticmethod
    def _describe_export(
        path: Path,
        *,
        container_path: str,
        max_bytes: int,
        max_files: int,
    ) -> WorkspaceArtifactExport:
        return describe_workspace_artifact(
            path,
            container_path=container_path,
            max_bytes=max_bytes,
            max_files=max_files,
        )

    def _copy_stopped_container_exports(
        self,
        *,
        container_name: str,
        export_paths: tuple[tuple[str, str, Path], ...],
        deadline: float,
        max_bytes: int,
        max_files: int,
    ) -> tuple[WorkspaceArtifactExport, ...]:
        workspace = self.host_workspace.resolve(strict=True)
        readback_root = workspace / _RUNNER_EXPORT_DIRECTORY
        copied_bytes = 0
        copied_files = 0
        try:
            readback_stat = readback_root.stat(follow_symlinks=False)
            if (stat.S_ISLNK(readback_stat.st_mode)
                    or not stat.S_ISDIR(readback_stat.st_mode)):
                raise ValueError("Runner readback root is unsafe")
        except (OSError, ValueError) as exc:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "Runner readback root is unavailable for staged publication",
            ) from exc

        staged: list[tuple[str, str, Path, Path, WorkspaceArtifactExport]] = []
        invocation_id = container_name.removeprefix("vulnagent-episode-")
        if re.fullmatch(r"[0-9a-f]{32}", invocation_id) is None:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "Runner export container identity is invalid",
            )
        with tempfile.TemporaryDirectory(
            prefix=f"{_RUNNER_EXPORT_STAGE_PREFIX}{invocation_id}-",
            dir=readback_root,
        ) as stage_name:
            stage_root = Path(stage_name)
            for index, (source, destination_rel, destination) in enumerate(export_paths):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise EpisodeExecutionError(
                        RunVerdict.TIMEOUT,
                        "Task deadline expired while copying bounded Runner artifacts",
                    )
                staged_path = stage_root / f"item-{index:02d}"
                argv = [
                    self.docker_bin, "cp", f"{container_name}:{source}",
                    str(staged_path),
                ]
                record_runner_invocation(
                    runner=f"{type(self).__name__}.docker_cp",
                    image=self.image,
                    container_name=container_name,
                    timeout_seconds=max(0.001, remaining),
                    inner_command_sha256=hashlib.sha256(
                        source.encode("utf-8"),
                    ).hexdigest(),
                    runner_argv_sha256=hashlib.sha256(
                        "\0".join(argv).encode("utf-8", errors="replace"),
                    ).hexdigest(),
                )
                try:
                    copied = subprocess.run(
                        argv, capture_output=True, text=True,
                        timeout=max(0.001, remaining),
                    )
                except (OSError, subprocess.TimeoutExpired) as exc:
                    raise EpisodeExecutionError(
                        RunVerdict.ENV_FAILURE,
                        "Docker could not copy Runner artifacts to the host workspace",
                    ) from exc
                if copied.returncode != 0:
                    raise EpisodeExecutionError(
                        RunVerdict.ENV_FAILURE,
                        "Docker artifact readback failed: "
                        + ((copied.stderr or copied.stdout or "copy failed")[-400:]),
                    )
                if time.monotonic() > deadline:
                    raise EpisodeExecutionError(
                        RunVerdict.TIMEOUT,
                        "Task deadline expired while validating copied Runner artifacts",
                    )
                try:
                    measured = self._describe_export(
                        staged_path,
                        container_path=source,
                        max_bytes=max(0, max_bytes - copied_bytes),
                        max_files=max(0, max_files - copied_files),
                    )
                except (OSError, RuntimeError, ValueError) as exc:
                    raise EpisodeExecutionError(
                        RunVerdict.ENV_FAILURE,
                        "copied Runner artifact failed host-side inventory validation",
                    ) from exc
                copied_bytes += measured.bytes
                copied_files += measured.file_count
                staged.append((
                    source, destination_rel, staged_path, destination, measured,
                ))
                if time.monotonic() > deadline:
                    raise EpisodeExecutionError(
                        RunVerdict.TIMEOUT,
                        "Task deadline expired while hashing copied Runner artifacts",
                    )

            self._write_output_manifest(
                stage_root / _RUNNER_EXPORT_TRANSACTION_MANIFEST,
                {
                    "schema": "runner-export-transaction/1",
                    "invocation_id": invocation_id,
                    "phase": "publishing",
                    "items": [
                        {
                            "container_path": source,
                            "destination": destination_rel,
                            "staged_name": staged_path.name,
                            "quarantine_name": f"recovery-{staged_path.name}",
                            "sha256": measured.sha256,
                            "bytes": measured.bytes,
                            "file_count": measured.file_count,
                        }
                        for source, destination_rel, staged_path, _destination, measured
                        in staged
                    ],
                },
            )

            published: list[tuple[Path, Path]] = []
            try:
                for _source, _destination_rel, staged_path, destination, _measured in staged:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    parent = destination.parent.resolve(strict=True)
                    parent.relative_to(workspace)
                    current = destination.parent
                    while current != workspace:
                        if current.is_symlink():
                            raise ValueError(
                                "Runner artifact destination has a symlink parent",
                            )
                        current = current.parent
                    if destination.exists() or destination.is_symlink():
                        raise FileExistsError(
                            "Runner artifact destination appeared before publication",
                        )
                    os.replace(staged_path, destination)
                    published.append((destination, staged_path))
                    if time.monotonic() > deadline:
                        raise TimeoutError(
                            "Task deadline expired while publishing Runner artifacts",
                        )
            except (OSError, RuntimeError, ValueError, TimeoutError) as exc:
                rollback_errors: list[OSError] = []
                for destination, staged_path in reversed(published):
                    try:
                        os.replace(destination, staged_path)
                    except OSError as rollback_exc:
                        rollback_errors.append(rollback_exc)
                if rollback_errors:
                    raise EpisodeExecutionError(
                        RunVerdict.ENV_FAILURE,
                        "Runner artifact publication failed and rollback was incomplete",
                    ) from exc
                if isinstance(exc, TimeoutError):
                    raise EpisodeExecutionError(
                        RunVerdict.TIMEOUT,
                        "Task deadline expired while publishing Runner artifacts",
                    ) from exc
                raise EpisodeExecutionError(
                    RunVerdict.ENV_FAILURE,
                    "validated Runner artifacts could not be published atomically",
                ) from exc

        return tuple(
            WorkspaceArtifactExport(
                container_path=measured.container_path,
                workspace_path=destination.relative_to(workspace).as_posix(),
                sha256=measured.sha256,
                bytes=measured.bytes,
                file_count=measured.file_count,
            )
            for _source, _destination_rel, _staged_path, destination, measured in staged
        )

    def _run_shell(
        self,
        inner_cmd: str,
        *,
        timeout_s: float,
        export_paths: dict[str, str] | None,
        cancel_export_paths: dict[str, str] | None = None,
    ) -> ExecResult:
        if (isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float))
                or not math.isfinite(float(timeout_s)) or timeout_s <= 0):
            raise ValueError("timeout_s must be a finite positive number")
        ordinary_paths = export_paths or {}
        cancellation_paths = cancel_export_paths or {}
        if export_paths is not None and not ordinary_paths and cancel_export_paths is None:
            raise ValueError("workspace exports must be a non-empty path mapping")
        if cancel_export_paths is not None and not cancellation_paths:
            raise ValueError(
                "cancellation-only workspace exports must be a non-empty path mapping",
            )
        if set(ordinary_paths).intersection(cancellation_paths):
            raise ValueError("ordinary and cancellation export sources must be unique")
        combined_paths = {**ordinary_paths, **cancellation_paths}
        normalized_all_exports = self._normalize_export_paths(
            combined_paths if combined_paths else None,
        )
        ordinary_sources = set(ordinary_paths)
        normalized_exports = tuple(
            item for item in normalized_all_exports if item[0] in ordinary_sources
        )
        normalized_cancel_exports = tuple(
            item for item in normalized_all_exports if item[0] not in ordinary_sources
        )
        has_exports = bool(normalized_all_exports)
        self._recover_stale_active_container()
        container_name = f"vulnagent-episode-{uuid.uuid4().hex}"
        workspace_sha256 = self._workspace_identity_sha256()
        invocation_id = container_name.removeprefix("vulnagent-episode-")
        export_max_bytes = MAX_RUNNER_EXPORT_BYTES_PER_ACTION
        export_max_files = MAX_RUNNER_EXPORT_FILES_PER_ACTION
        with self._state_lock:
            if self._cancelled:
                raise EpisodeExecutionError(
                    RunVerdict.CANCELLED, "task was cancelled before container launch"
                )
        proc: subprocess.Popen | None = None
        cleanup_attempted = False
        cleanup_confirmed: bool | None = None
        cleanup_callback = None
        marker_reserved = False
        stdout_path: Path | None = None
        stderr_path: Path | None = None
        manifest_path: Path | None = None
        stdout_capture: _BoundedPipeCapture | None = None
        stderr_capture: _BoundedPipeCapture | None = None
        output_manifest: dict[str, object] | None = None
        output_status = "launch_pending"
        returncode: int | None = None

        def finish_readers() -> None:
            nonlocal stdout_capture, stderr_capture
            for capture in (stdout_capture, stderr_capture):
                if capture is not None and not capture.join(timeout=5.0):
                    pipe = capture.pipe
                    close = getattr(pipe, "close", None)
                    if callable(close):
                        try:
                            close()
                        except OSError:
                            pass
                    capture.join(timeout=1.0)

        def finalize_output(status: str) -> dict[str, object] | None:
            nonlocal output_manifest
            if output_manifest is not None:
                return output_manifest
            if not all((stdout_path, stderr_path, manifest_path)):
                return None
            finish_readers()
            output_manifest = self._finalize_output_artifacts(
                container_name=container_name,
                stdout_path=stdout_path,
                stderr_path=stderr_path,
                manifest_path=manifest_path,
                stdout_capture=stdout_capture,
                stderr_capture=stderr_capture,
                status=status,
                returncode=returncode,
            )
            return output_manifest

        try:
            # Fail-closed: refuse to launch a container for an image that is not
            # present locally; never fall back to another image.
            require_image_available_sync(self.image, docker_bin=self.docker_bin)
            # Persist the exact invocation identity before Docker can create a
            # container. If the host process is interrupted between Popen and
            # marker creation, a running container would otherwise be orphaned
            # without a recovery breadcrumb. The marker is exclusive: an older
            # or concurrent invocation must never be silently overwritten.
            self._write_active_container_marker(
                container_name,
                workspace_sha256=workspace_sha256,
                invocation_id=invocation_id,
            )
            marker_reserved = True
            self._recover_stale_export_staging(invocation_id)
            if has_exports:
                used_bytes, used_files = self._workspace_export_usage()
                export_max_bytes = min(
                    MAX_RUNNER_EXPORT_BYTES_PER_ACTION,
                    MAX_RUNNER_EXPORT_BYTES_PER_WORKSPACE - used_bytes,
                )
                export_max_files = min(
                    MAX_RUNNER_EXPORT_FILES_PER_ACTION,
                    MAX_RUNNER_EXPORT_FILES_PER_WORKSPACE - used_files,
                )
                if export_max_bytes <= 0 or export_max_files <= 0:
                    raise EpisodeExecutionError(
                        RunVerdict.ENV_FAILURE,
                        "Runner host readback workspace quota is exhausted",
                    )
                inner_cmd = self._wrap_command_for_exports(
                    inner_cmd,
                    normalized_exports,
                    invocation_id,
                    max_bytes=export_max_bytes,
                    max_files=export_max_files,
                )
            stdout_path, stderr_path, manifest_path, workspace_output_budget = (
                self._prepare_output_artifacts(invocation_id)
            )
            # The marker must exist before constructing the Docker mounts so
            # target code sees it only through a read-only file mount.
            base = self._base()
            if has_exports:
                base = [item for item in base if item != "--rm"]
            argv = base[:-1] + [
                "--name", container_name,
                "--label", "com.vulnagent.managed=episode-runner-v1",
                "--label", f"com.vulnagent.image-reference={self.image}",
                "--label", f"com.vulnagent.workspace-sha256={workspace_sha256}",
                "--label", f"com.vulnagent.invocation-id={invocation_id}",
                base[-1], "-c", inner_cmd,
            ]
            logger.info("docker: %s", inner_cmd)
            record_runner_invocation(
                runner=type(self).__name__,
                image=self.image,
                container_name=container_name,
                timeout_seconds=timeout_s,
                inner_command_sha256=hashlib.sha256(
                    inner_cmd.encode("utf-8", errors="replace")
                ).hexdigest(),
                runner_argv_sha256=hashlib.sha256(
                    "\0".join(argv).encode("utf-8", errors="replace")
                ).hexdigest(),
            )
            proc = subprocess.Popen(
                argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            with self._state_lock:
                self._active_process = proc
                self._active_container_name = container_name
                self._active_workspace_exports = has_exports
            cleanup_callback = lambda: self._stop_container_process(proc, container_name)
            atexit.register(cleanup_callback)
            shared_total = {"written": 0}
            shared_lock = threading.Lock()
            output_limit_reached = threading.Event()
            stdout_capture = _BoundedPipeCapture(
                proc.stdout, stdout_path,
                stream_limit=MAX_RUNNER_OUTPUT_BYTES_PER_STREAM,
                total_limit=workspace_output_budget,
                shared_total=shared_total,
                shared_lock=shared_lock,
                exceeded=output_limit_reached,
            )
            stderr_capture = _BoundedPipeCapture(
                proc.stderr, stderr_path,
                stream_limit=MAX_RUNNER_OUTPUT_BYTES_PER_STREAM,
                total_limit=workspace_output_budget,
                shared_total=shared_total,
                shared_lock=shared_lock,
                exceeded=output_limit_reached,
            )
            stdout_capture.start()
            stderr_capture.start()
            deadline = time.monotonic() + timeout_s
            while True:
                with self._state_lock:
                    cancelled = self._cancelled
                if cancelled:
                    cancelled_exports: tuple[dict[str, object], ...] = ()
                    export_error = ""
                    if has_exports:
                        cleanup_attempted = True
                        if self._stop_container_for_artifact_readback(
                            proc, container_name,
                        ):
                            try:
                                copied = self._copy_stopped_container_exports(
                                    container_name=container_name,
                                    export_paths=(
                                        *normalized_exports, *normalized_cancel_exports,
                                    ),
                                    deadline=time.monotonic() + 60.0,
                                    max_bytes=export_max_bytes,
                                    max_files=export_max_files,
                                )
                                cancelled_exports = tuple(
                                    item.to_dict() for item in copied
                                )
                            except Exception as exc:
                                export_error = type(exc).__name__
                        else:
                            export_error = "container_stop_unconfirmed"
                        cleanup_confirmed = self._stop_container_process(
                            proc, container_name,
                        )
                    else:
                        cleanup_confirmed = self._stop_container_process(
                            proc, container_name,
                        )
                        cleanup_attempted = True
                    returncode = proc.poll()
                    output_status = "cancelled"
                    finalize_output(output_status)
                    raise EpisodeExecutionError(
                        RunVerdict.CANCELLED, "task cancelled; container stopped",
                        output_manifest_path=manifest_path,
                        workspace_exports=cancelled_exports,
                        workspace_export_error=export_error,
                    )
                if output_limit_reached.is_set():
                    cleanup_confirmed = self._stop_container_process(proc, container_name)
                    cleanup_attempted = True
                    returncode = proc.poll()
                    output_status = (
                        "capture_failed"
                        if stdout_capture.error or stderr_capture.error
                        else "output_limit_exceeded"
                    )
                    finalize_output(output_status)
                    raise EpisodeExecutionError(
                        RunVerdict.ENV_FAILURE if output_status == "capture_failed"
                        else RunVerdict.OUTPUT_LIMIT,
                        "Docker output exceeded its bounded capture; see runner output manifest",
                        output_manifest_path=manifest_path,
                    )
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    cleanup_confirmed = self._stop_container_process(proc, container_name)
                    cleanup_attempted = True
                    returncode = proc.poll()
                    output_status = "timeout"
                    finalize_output(output_status)
                    raise EpisodeExecutionError(
                        RunVerdict.TIMEOUT,
                        f"container execution exceeded {timeout_s}s",
                        output_manifest_path=manifest_path,
                    )
                if proc.poll() is not None:
                    break
                output_limit_reached.wait(timeout=min(0.05, remaining))
            proc.wait(timeout=2)
            returncode = proc.returncode
            finish_readers()
            if stdout_capture.error or stderr_capture.error:
                output_status = "capture_failed"
                finalize_output(output_status)
                raise EpisodeExecutionError(
                    RunVerdict.ENV_FAILURE,
                    "Docker output could not be durably captured",
                    output_manifest_path=manifest_path,
                )
            if stdout_capture.truncated or stderr_capture.truncated:
                cleanup_confirmed = self._stop_container_process(proc, container_name)
                cleanup_attempted = True
                output_status = "output_limit_exceeded"
                finalize_output(output_status)
                raise EpisodeExecutionError(
                    RunVerdict.OUTPUT_LIMIT,
                    "Docker output exceeded its bounded capture; see runner output manifest",
                    output_manifest_path=manifest_path,
                )
            if getattr(proc, "returncode", None) is None:
                raise EpisodeExecutionError(RunVerdict.ENV_FAILURE, "Docker client did not exit")
            # Ordinary invocations auto-remove. Exporting invocations retain
            # this exact stopped container until docker cp has finished.
            cleanup_confirmed = not has_exports
            output_status = "completed" if proc.returncode == 0 else "process_failed"
            finalize_output(output_status)
            stdout = stdout_path.read_bytes().decode("utf-8", errors="replace")
            stderr = stderr_path.read_bytes().decode("utf-8", errors="replace")
            if proc.returncode == 125:
                if normalized_exports and f"VULNAGENT_EXPORT_PREFLIGHT_{invocation_id}" in (
                    stderr + stdout
                ):
                    raise EpisodeExecutionError(
                        RunVerdict.ENV_FAILURE,
                        "Runner artifact export was rejected by its in-container "
                        "size, file-count, or path-safety preflight",
                        output_manifest_path=manifest_path,
                    )
                raise EpisodeExecutionError(
                    RunVerdict.ENV_FAILURE,
                    f"docker daemon error (125): {stderr[-500:] or stdout[-500:]}",
                    output_manifest_path=manifest_path,
                )
            if proc.returncode == 137:
                # Docker's --rm removes the container state before we can
                # inspect State.OOMKilled. Exit 137 proves SIGKILL, but cannot
                # distinguish an OOM kill from an operator stopping the
                # container; report the cause as unconfirmed.
                raise EpisodeExecutionError(
                    RunVerdict.ENV_FAILURE,
                    "container terminated with SIGKILL (137); OOM cause unconfirmed",
                    output_manifest_path=manifest_path,
                )
            if proc.returncode == 143:
                raise EpisodeExecutionError(
                    RunVerdict.TIMEOUT, "container terminated (143 / SIGTERM)",
                    output_manifest_path=manifest_path,
                )
            workspace_exports: tuple[WorkspaceArtifactExport, ...] = ()
            if normalized_exports:
                workspace_exports = self._copy_stopped_container_exports(
                    container_name=container_name,
                    export_paths=normalized_exports,
                    deadline=deadline,
                    max_bytes=export_max_bytes,
                    max_files=export_max_files,
                )
                cleanup_confirmed = self._stop_container_process(proc, container_name)
                cleanup_attempted = True
                if not cleanup_confirmed:
                    raise EpisodeExecutionError(
                        RunVerdict.ENV_FAILURE,
                        "Runner artifact copy completed but container removal was not confirmed",
                        output_manifest_path=manifest_path,
                    )
            elif normalized_cancel_exports:
                cleanup_confirmed = self._stop_container_process(proc, container_name)
                cleanup_attempted = True
                if not cleanup_confirmed:
                    raise EpisodeExecutionError(
                        RunVerdict.ENV_FAILURE,
                        "Runner container removal was not confirmed after an action "
                        "with cancellation-only artifact exports",
                        output_manifest_path=manifest_path,
                    )
            workspace = self.host_workspace.resolve(strict=True)
            return ExecResult(
                returncode=proc.returncode, stdout=stdout, stderr=stderr,
                stdout_bytes=stdout_capture.bytes_seen,
                stderr_bytes=stderr_capture.bytes_seen,
                stdout_sha256=stdout_capture.digest.hexdigest(),
                stderr_sha256=stderr_capture.digest.hexdigest(),
                stdout_artifact=stdout_path.resolve(strict=True).relative_to(
                    workspace,
                ).as_posix(),
                stderr_artifact=stderr_path.resolve(strict=True).relative_to(
                    workspace,
                ).as_posix(),
                output_manifest_artifact=manifest_path.resolve(
                    strict=True,
                ).relative_to(workspace).as_posix(),
                workspace_exports=tuple(item.to_dict() for item in workspace_exports),
            )
        except OSError as exc:
            if proc is not None and not cleanup_attempted:
                cleanup_confirmed = self._stop_container_process(proc, container_name)
                cleanup_attempted = True
            elif proc is None and marker_reserved:
                # Popen did not launch anything, so the reservation can be
                # removed safely. Do not leave a false active-container marker.
                self._clear_active_container_marker(container_name)
                cleanup_confirmed = True
            output_status = "launch_or_capture_failed"
            try:
                finalize_output(output_status)
            except Exception:
                logger.exception("Unable to seal runner output artifacts")
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                f"Docker unavailable or output storage failed: {type(exc).__name__}",
                output_manifest_path=manifest_path,
            ) from exc
        except BaseException as exc:
            # KeyboardInterrupt/SystemExit must not leave this invocation's
            # uniquely named Docker container running after its CLI parent exits.
            if proc is not None and not cleanup_attempted and not cleanup_confirmed:
                cleanup_confirmed = self._stop_container_process(proc, container_name)
                cleanup_attempted = True
            elif proc is None and marker_reserved:
                # Popen can fail with ValueError as well as OSError (for
                # example, malformed argv). No container exists in that case.
                self._clear_active_container_marker(container_name)
                cleanup_confirmed = True
            if output_status == "launch_pending":
                output_status = "interrupted"
            try:
                finalize_output(output_status)
            except Exception:
                logger.exception("Unable to seal runner output artifacts")
            if isinstance(exc, EpisodeExecutionError) and exc.output_manifest_path is None:
                exc.output_manifest_path = manifest_path
            raise
        finally:
            if cleanup_callback is not None:
                atexit.unregister(cleanup_callback)
            if cleanup_confirmed:
                self._clear_active_container_marker(container_name)
            with self._state_lock:
                if self._active_container_name == container_name:
                    self._active_process = None
                    self._active_container_name = None
                    self._active_workspace_exports = False
    def cancel(self) -> None:
        """Stop only this runner's active container and reject future actions."""
        with self._state_lock:
            self._cancelled = True
            process = self._active_process
            container_name = self._active_container_name
            export_readback_pending = self._active_workspace_exports
        # Let the active invocation perform its bounded artifact readback before
        # container removal. The run loop observes ``_cancelled`` immediately
        # and owns the stop → copy → remove sequence.
        if process is not None and container_name and not export_readback_pending:
            self._stop_container_process(process, container_name)

    def _stop_container_for_artifact_readback(
        self, process: subprocess.Popen, container_name: str,
    ) -> bool:
        """Stop an export-capable container while keeping it available for cp."""
        try:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)
        except (OSError, subprocess.SubprocessError):
            logger.exception(
                "Unable to stop Docker launcher for artifact readback %s",
                container_name,
            )
            return False
        try:
            stopped = subprocess.run(
                [self.docker_bin, "stop", "--time", "2", container_name],
                capture_output=True, text=True, timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired):
            logger.exception(
                "Unable to stop container before artifact readback %s",
                container_name,
            )
            return False
        if stopped.returncode != 0:
            return False
        try:
            process.wait(timeout=5)
        except (OSError, subprocess.SubprocessError):
            return False
        return process.poll() is not None

    def _stop_container_process(
        self, process: subprocess.Popen, container_name: str,
    ) -> bool:
        """Terminate this invocation and force-remove only its unique container."""
        with self._cleanup_lock:
            if container_name in self._confirmed_cleanup:
                return True
            try:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=2)
            except (OSError, subprocess.SubprocessError):
                logger.exception("Unable to stop Docker client for container %s", container_name)
            try:
                result = subprocess.run(
                    [self.docker_bin, "rm", "--force", container_name],
                    capture_output=True, text=True, timeout=10,
                )
                if result.returncode == 0 or "no such container" in (
                    (result.stderr or "") + (result.stdout or "")
                ).lower():
                    self._confirmed_cleanup.add(container_name)
                    self._clear_active_container_marker(container_name)
                    return True
            except (OSError, subprocess.TimeoutExpired):
                logger.exception("Unable to remove cancelled/timed-out container %s", container_name)
            return False

    def _active_container_marker(self) -> Path:
        return self.host_workspace / ".vulnagent-active-container.json"

    def _workspace_identity_sha256(self) -> str:
        normalized = os.path.normcase(os.path.abspath(str(self.host_workspace)))
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()

    @staticmethod
    def _process_is_alive(pid: int) -> bool:
        """Return false only when the OS confirms that a process is absent."""
        if os.name == "nt":
            import ctypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.argtypes = (ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32)
            kernel32.OpenProcess.restype = ctypes.c_void_p
            kernel32.WaitForSingleObject.argtypes = (ctypes.c_void_p, ctypes.c_uint32)
            kernel32.WaitForSingleObject.restype = ctypes.c_uint32
            kernel32.CloseHandle.argtypes = (ctypes.c_void_p,)
            kernel32.CloseHandle.restype = ctypes.c_int
            handle = kernel32.OpenProcess(
                0x00101000, 0, pid,  # PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE
            )
            if handle:
                try:
                    # OpenProcess may still open a process object after it has
                    # exited while another process retains a handle to it.
                    # Only WAIT_TIMEOUT proves the process is still running;
                    # WAIT_OBJECT_0 confirms exit and every other result stays
                    # fail-closed as an unknown liveness state.
                    state = kernel32.WaitForSingleObject(handle, 0)
                    return state != 0  # WAIT_OBJECT_0
                finally:
                    kernel32.CloseHandle(handle)
            # OpenProcess reports ERROR_INVALID_PARAMETER for a PID that no
            # longer exists. Access denied and every other failure stay
            # fail-closed because they do not prove that the process is gone.
            return ctypes.get_last_error() != 87
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except (PermissionError, OSError):
            # An unknown liveness result must never authorize removal of a
            # container that could still belong to an active task.
            return True
        return True

    def _inspect_container_labels(self, container_name: str) -> dict[str, object] | None:
        """Read Docker labels, returning None only for a confirmed missing container."""
        try:
            result = subprocess.run(
                [
                    self.docker_bin, "inspect", "--format",
                    "{{json .Config.Labels}}", container_name,
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "unable to inspect the unresolved Docker container; marker retained",
            ) from exc
        if result.returncode != 0:
            detail = f"{result.stderr or ''} {result.stdout or ''}".lower()
            if "no such object" in detail or "no such container" in detail:
                return None
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "Docker could not verify the unresolved container; marker retained",
            )
        try:
            labels = json.loads((result.stdout or "").strip())
        except (TypeError, ValueError) as exc:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "Docker returned invalid container ownership labels; marker retained",
            ) from exc
        if not isinstance(labels, dict):
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "Docker container has no verifiable ownership labels; marker retained",
            )
        return labels

    def _clear_marker_if_unchanged(self, marker: Path, original: bytes) -> bool:
        """Remove a recovered marker only if no writer replaced its contents."""
        try:
            if marker.read_bytes() != original:
                return False
            marker.unlink()
            return True
        except FileNotFoundError:
            return True
        except OSError:
            logger.exception("Unable to clear recovered Docker marker %s", marker)
            return False

    def _recover_stale_active_container(self) -> str:
        """Remove a confirmed orphan created by this runner and workspace.

        A live/unknown launcher process, legacy or malformed marker, Docker
        outage, or label mismatch keeps the marker and blocks the new action.
        """
        marker = self._active_container_marker()
        if marker.is_symlink():
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "active Docker marker is a symlink; refusing recovery",
            )
        try:
            raw = marker.read_bytes()
        except FileNotFoundError:
            return "no_orphan"
        except OSError as exc:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "unable to read unresolved Docker marker; refusing launch",
            ) from exc
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "unresolved Docker marker is malformed; refusing launch",
            ) from exc
        if not isinstance(payload, dict):
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "unresolved Docker marker is malformed; refusing launch",
            )
        container_name = payload.get("container_name")
        invocation_id = payload.get("invocation_id")
        workspace_sha256 = payload.get("workspace_sha256")
        pid = payload.get("pid")
        started_at_unix_ns = payload.get("started_at_unix_ns")
        if (
            payload.get("schema") != "vulnagent-active-container/2"
            or not isinstance(container_name, str)
            or not re.fullmatch(r"vulnagent-episode-[a-f0-9]{32}", container_name)
            or invocation_id != container_name.removeprefix("vulnagent-episode-")
            or not isinstance(payload.get("image"), str)
            or not payload["image"]
            or isinstance(started_at_unix_ns, bool)
            or not isinstance(started_at_unix_ns, int)
            or started_at_unix_ns <= 0
            or workspace_sha256 != self._workspace_identity_sha256()
            or not re.fullmatch(r"[a-f0-9]{64}", str(workspace_sha256))
            or isinstance(pid, bool)
            or not isinstance(pid, int)
            or pid <= 0
        ):
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "workspace has an unresolved Docker container marker with incomplete identity; "
                "refusing launch",
            )
        if self._process_is_alive(pid):
            raise ActiveContainerRecoveryBusy()

        labels = self._inspect_container_labels(container_name)
        if labels is None:
            if not self._clear_marker_if_unchanged(marker, raw):
                raise EpisodeExecutionError(
                    RunVerdict.ENV_FAILURE,
                    "Docker container is absent but its marker changed; refusing launch",
                )
            return "stale_marker_removed"
        expected_labels = {
            "com.vulnagent.managed": "episode-runner-v1",
            "com.vulnagent.image-reference": payload.get("image"),
            "com.vulnagent.workspace-sha256": workspace_sha256,
            "com.vulnagent.invocation-id": invocation_id,
        }
        if any(labels.get(key) != value for key, value in expected_labels.items()):
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "Docker container ownership does not match its marker; refusing removal",
            )
        try:
            removed = subprocess.run(
                [self.docker_bin, "rm", "--force", container_name],
                capture_output=True,
                text=True,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "unable to remove the verified orphan container; marker retained",
            ) from exc
        if removed.returncode != 0:
            detail = f"{removed.stderr or ''} {removed.stdout or ''}".lower()
            if "no such object" not in detail and "no such container" not in detail:
                raise EpisodeExecutionError(
                    RunVerdict.ENV_FAILURE,
                    "verified orphan removal was not confirmed; marker retained",
                )
        if self._inspect_container_labels(container_name) is not None:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "verified orphan container remains after removal; marker retained",
            )
        if not self._clear_marker_if_unchanged(marker, raw):
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "orphan was removed but its marker changed; refusing launch",
            )
        return "orphan_container_removed"

    def _write_active_container_marker(
        self,
        container_name: str,
        *,
        workspace_sha256: str,
        invocation_id: str,
    ) -> None:
        """Exclusively persist the invocation identity before container launch.

        A pre-existing marker means the workspace may still own a live or
        uncertain container. Refuse to replace it; recovery must first resolve
        that exact invocation rather than losing its only cleanup breadcrumb.
        """
        marker = self._active_container_marker()
        payload = {
            "schema": "vulnagent-active-container/2",
            "container_name": container_name,
            "invocation_id": invocation_id,
            "workspace_sha256": workspace_sha256,
            "pid": os.getpid(),
            "image": self.image,
            "started_at_unix_ns": time.time_ns(),
        }
        created = False
        try:
            marker.parent.mkdir(parents=True, exist_ok=True)
            descriptor = os.open(
                marker,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
            created = True
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
                stream.write(json.dumps(payload, sort_keys=True))
                stream.flush()
                os.fsync(stream.fileno())
        except FileExistsError as exc:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "workspace already has an unresolved Docker container marker; "
                "refusing to launch another container",
            ) from exc
        except OSError as exc:
            if created:
                try:
                    marker.unlink(missing_ok=True)
                except OSError:
                    logger.exception(
                        "Unable to remove incomplete active container marker %s",
                        marker,
                    )
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "unable to persist Docker container identity; no container launched",
            ) from exc

    def _clear_active_container_marker(self, container_name: str) -> None:
        marker = self._active_container_marker()
        try:
            payload = json.loads(marker.read_text(encoding="utf-8"))
            if payload.get("container_name") == container_name:
                marker.unlink(missing_ok=True)
        except FileNotFoundError:
            return
        except (OSError, ValueError, TypeError):
            logger.exception("Unable to clear active container marker %s", marker)

    def list_crash_files(self, timeout_s: float = 60) -> list[str]:
        res = self.run_shell(
            "ls -1 /workspace/crashes/ 2>/dev/null || true", timeout_s=timeout_s,
        )
        return [ln.strip() for ln in res.stdout.splitlines() if ln.strip().startswith("crash-")]

    def read_file(self, container_path: str, timeout_s: float = 60) -> str:
        res = self.run_shell(f"cat {container_path} 2>/dev/null || true", timeout_s=timeout_s)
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
        read_only_seed_dirs: Sequence[SeedDirMount] | None = None,
        working_corpus_path: str = "/workspace/corpus",
        random_seed: int | None = None,
        focus_function: str = "",
        build_log_sink: Callable[[ExecResult], None] | None = None,
        build_action: Callable[[str, float], ExecResult] | None = None,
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
        corpus_path = PurePosixPath(working_corpus_path)
        if (not corpus_path.is_absolute()
                or corpus_path.parts[:2] != ("/", "workspace")
                or ".." in corpus_path.parts):
            raise ValueError("working_corpus_path must be inside /workspace")
        self.working_corpus_path = corpus_path.as_posix()
        if random_seed is not None and (
            isinstance(random_seed, bool) or not isinstance(random_seed, int)
            or random_seed < 0
        ):
            raise ValueError("random_seed must be a non-negative integer")
        self.random_seed = random_seed
        self.build_log_sink = build_log_sink
        self.build_action = build_action
        if focus_function and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", focus_function):
            raise ValueError("focus_function must be a simple function name")
        self.focus_function = focus_function
        #: Stage B1: read-only initial-seed corpora appended as positional
        #: corpus directories AFTER the writable working corpus. libFuzzer reads
        #: from them to mutate but never writes new units back into them.
        self.read_only_seed_dirs: tuple[SeedDirMount, ...] = tuple(read_only_seed_dirs or ())

    def _seed_dirs_args(self) -> str:
        """Positional corpus-dir args for the read-only seed corpora.

        Each path is shlex-quoted and MUST carry a trailing slash (libFuzzer
        treats a slash-less path as a single input FILE, not a corpus dir).
        """
        if not self.read_only_seed_dirs:
            return ""
        return " " + " ".join(
            shlex.quote(m.with_trailing_slash()) for m in self.read_only_seed_dirs
        )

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
        # Stage B1: writable working corpus FIRST, then each read-only seed dir.
        # libFuzzer writes new units only into the first (writable) dir; later
        # dirs are read-only seed corpora it mutates from.
        seed_args = self._seed_dirs_args()
        corpus = shlex.quote(self.working_corpus_path)
        seed_flag = f" -seed={self.random_seed}" if self.random_seed is not None else ""
        focus_flag = (
            " " + shlex.quote(f"-focus_function={self.focus_function}")
            if self.focus_function else ""
        )
        # End with the FUZZ COMMAND's own exit code: not-found (127) and any
        # unexpected nonzero status must propagate as a docker failure, NOT be
        # swallowed by a trailing `; echo`. Only the two expected fuzz exits
        # (ASan crash=1, libFuzzer timeout=77 on a crash-stop round) collapse
        # to 0; the numeric status is still recorded in the marker for
        # _validate_round.
        #
        # The fuzzer runs as a background job with an in-container watchdog:
        # round output is measured once a second and the run is stopped at the
        # quota. The shell then appends an explicit marker to the log and to
        # stdout. Leaving the shell ends the container, so no orphaned worker
        # can keep writing after the round is sealed.
        #
        # libFuzzer's ``-jobs`` mode redirects each worker's stdout/stderr to
        # ``fuzz-<n>.log`` in its CURRENT DIRECTORY and only echoes that file
        # back into our log once the job finishes. Watching ``round_N.log``
        # alone therefore reads ~0 bytes for the whole round while a flooding
        # target writes unbounded bytes into the child log. Each round gets its
        # own job directory inside the sealed rounds tree, and the watchdog
        # sums both the wrapper log and the child log(s).
        log = f"/workspace/rounds/round_{index}.log"
        jobs_dir = f"/workspace/rounds/round_{index}.d"
        binary_path = f"/workspace/build/{self.binary_name}"
        return (
            f"{_ENV_EXPORT}"
            f"mkdir -p /workspace/rounds /workspace/crashes {corpus} {jobs_dir}; "
            f"test -x {binary} || {{ echo episode_error=missing_binary >&2; exit 127; }}; "
            f"rm -f {jobs_dir}/fuzz-*.log; : > {log}; "
            f"( cd {jobs_dir} && exec {binary} {corpus}/{seed_args} "
            f"-max_total_time={secs} -print_final_stats=1 -jobs=1 -workers=1{extra}{flags} "
            f"{seed_flag}{focus_flag} "
            f"-artifact_prefix=/workspace/crashes/ "
            f"> {log} 2>&1 ) & "
            f"fuzz_pid=$!; quota_hit=0; "
            f"watch_bytes() {{ __t=0; "
            f"for __f in {log} {jobs_dir}/fuzz-*.log; do "
            f"  [ -f \"$__f\" ] || continue; "
            f"  __c=$(wc -c < \"$__f\" 2>/dev/null || echo 0); "
            f"  case \"$__c\" in ''|*[!0-9]*) __c=0 ;; esac; "
            f"  __t=$(( __t + __c )); "
            f"done; echo \"$__t\"; }}; "
            f"while kill -0 \"$fuzz_pid\" 2>/dev/null; do "
            f"  if [ \"$(watch_bytes)\" -ge {_ROUND_OUTPUT_QUOTA_BYTES} ]; then "
            f"    quota_hit=1; "
            f"    kill -TERM \"$fuzz_pid\" 2>/dev/null || true; sleep 2; "
            f"    kill -KILL \"$fuzz_pid\" 2>/dev/null || true; "
            # -jobs spawns a worker; a TERM'd parent may leave it writing.
            f"    pkill -KILL -f {shlex.quote(binary_path)} 2>/dev/null || true; break; "
            f"  fi; "
            f"  sleep 1; "
            f"done; "
            f"wait \"$fuzz_pid\" 2>/dev/null; rc=$?; "
            f"if [ \"$quota_hit\" = 1 ]; then "
            f"  kept=$(watch_bytes); "
            f"  printf '\\n[vulnagent] round_output_quota_exceeded kept_bytes=%s quota_bytes=%s child_log=%s\\n' "
            f"\"$kept\" {_ROUND_OUTPUT_QUOTA_BYTES} {jobs_dir}/fuzz-0.log >> {log}; "
            f"  echo round_{index}_output_quota=exceeded kept_bytes=$kept; "
            f"fi; "
            f"echo round_{index}_exit=$rc; "
            f"if [ \"$quota_hit\" = 1 ]; then exit 0; fi; "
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

    def _probe_seed_touched(self) -> tuple[str, ...]:
        """Hash the writable working corpus and intersect with mounted-seed hashes.

        libFuzzer copies initial seeds into the working corpus as it mutates them.
        After the rounds we sha256sum ``/workspace/corpus/`` and keep the seed
        sha256s that now appear there -- honest evidence of which read-only seeds
        libFuzzer actually touched, rather than "mounted but never used". A
        failed probe degrades to an empty tuple (never fabricated).
        """
        if not self.read_only_seed_dirs:
            return ()
        seed_hashes: set[str] = set()
        for m in self.read_only_seed_dirs:
            seed_hashes |= m.all_sha256
        if not seed_hashes:
            return ()
        try:
            res = self.runner.run_shell(
                f"find {shlex.quote(self.working_corpus_path)} -maxdepth 1 -type f -print0 2>/dev/null "
                "| xargs -0 sha256sum 2>/dev/null; true",
                timeout_s=60,
            )
        except Exception as exc:  # defensive: probe must never kill fuzzing
            logger.warning("working-corpus sha probe failed: %s", exc)
            return ()
        touched: list[str] = []
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] in seed_hashes:
                touched.append(parts[0])
        return tuple(sorted(set(touched)))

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
        run_action = self.build_action or (
            lambda command, timeout_s: self.runner.run_shell(
                command, timeout_s=timeout_s,
            )
        )
        res = run_action("sh /workspace/harness/build.sh", 1800.0)
        if self.build_log_sink is not None:
            self.build_log_sink(res)
        if res.returncode != 0:
            raise EpisodeExecutionError(
                RunVerdict.BUILD_FAILED,
                f"build.sh exited {res.returncode}: {(res.stderr or res.stdout)[-400:]}",
            )
        # build.sh succeeded on its own; the fuzz binary must actually exist.
        check = run_action(f"test -x /workspace/build/{self.binary_name}", 30.0)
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
        task_budget_at_start = self._runner_available_seconds()
        if task_budget_at_start is not None:
            total_budget_s = (
                task_budget_at_start
                if total_budget_s is None
                else min(float(total_budget_s), task_budget_at_start)
            )
        rounds: list[RoundResult] = []
        observations: list[RoundObservation] = []
        plateau = None
        crashes: list[CrashRecord] = []
        spent = 0
        # Artifacts already present before this run cannot be attributed to it.
        try:
            known_crashes = set(self.runner.list_crash_files())
        except EpisodeExecutionError as exc:
            exc.partial_report = self._partial_report(
                rounds=rounds, crashes=crashes, spent=spent,
                total_budget_s=total_budget_s,
                failure_kind=exc.failure_kind, failure_reason=str(exc),
            )
            raise
        task_budget_limited = False
        artifact_exports: list[dict[str, object]] = []
        for idx, secs in enumerate(budgets):
            round_secs = int(secs)
            available = self._runner_available_seconds()
            if available is not None:
                # Budget at the process boundary includes a 30s shutdown
                # allowance and a bounded post-round readback reserve.
                # Recompute for every round because the shared Task ledger may
                # have been spent by previous rounds or other stages. If the
                # remainder cannot fund the planned length, run a SHORTENED
                # final round instead of refusing outright; only a remainder
                # below the useful minimum counts as exhaustion.
                spendable = math.floor(
                    available - _TASK_ROUND_TIMEOUT_OVERHEAD_S
                    - _TASK_POST_ROUND_RESERVE_S
                )
                if spendable < _TASK_MIN_ROUND_S:
                    task_budget_limited = True
                    break
                round_secs = min(round_secs, spendable)
            # --- budget upper bound, enforced INSIDE the loop before spending ---
            if total_budget_s is not None and spent + round_secs > total_budget_s:
                # Plateau / remaining-budget control really stops the loop; the
                # leftover budget is reported, not silently extended.
                break
            ignore = idx > 0  # round 0 crash-stop, later rounds keep accumulating ft
            round_started = time.monotonic()
            try:
                outcome = self._run_round_action(
                    idx,
                    self._round_cmd(idx, round_secs, ignore),
                    timeout_s=round_secs + _TASK_ROUND_TIMEOUT_OVERHEAD_S,
                )
                current_exports = tuple(
                    item for item in getattr(outcome, "workspace_exports", ())
                    if isinstance(item, dict)
                )
                artifact_exports.extend(current_exports)
                log_text = self._read_exported_round_log(
                    idx, current_exports,
                )
                parsed = parse_round_log(log_text)
                quota_marker = re.search(
                    rf"^round_{idx}_output_quota=exceeded(?:\s+kept_bytes=(\d+))?\s*$",
                    outcome.stdout, flags=re.MULTILINE,
                )
                if quota_marker is not None:
                    kept_bytes = (
                        int(quota_marker.group(1))
                        if quota_marker.group(1) is not None else None
                    )
                    raise self._quota_limited_round(
                        index=idx, round_secs=round_secs, ignore=ignore,
                        parsed=parsed, log_text=log_text,
                        kept_bytes=kept_bytes,
                        rounds=rounds, crashes=crashes,
                        known_crashes=known_crashes, spent=spent,
                        total_budget_s=total_budget_s,
                        artifact_exports=tuple(artifact_exports),
                    )
                self._validate_round(idx, outcome, log_text, parsed)
            except EpisodeExecutionError as exc:
                spent += max(1, math.ceil(time.monotonic() - round_started))
                exc.partial_report = self._partial_report(
                    rounds=rounds, crashes=crashes, spent=spent,
                    total_budget_s=total_budget_s, failure_kind=exc.failure_kind,
                    failure_reason=str(exc),
                    artifact_exports=(
                        *artifact_exports, *exc.workspace_exports,
                    ),
                    artifact_export_error=exc.workspace_export_error,
                )
                raise
            except Exception as exc:
                spent += max(1, math.ceil(time.monotonic() - round_started))
                failure = EpisodeExecutionError(
                    RunVerdict.ENV_FAILURE,
                    f"episode {idx} runner/readback failed: {exc}",
                )
                failure.partial_report = self._partial_report(
                    rounds=rounds, crashes=crashes, spent=spent,
                    total_budget_s=total_budget_s,
                    failure_kind=failure.failure_kind,
                    failure_reason=str(failure),
                    artifact_exports=tuple(artifact_exports),
                )
                raise failure from exc
            spent += round_secs
            verdict = RunVerdict.TARGET_CRASH if parsed.crashed else RunVerdict.CLEAN
            rounds.append(RoundResult(
                round_index=idx, secs=round_secs, cov=parsed.cov, ft=parsed.ft,
                initial_ft=parsed.initial_ft,
                executed=parsed.executed, new_units=parsed.new_units,
                crashed=parsed.crashed, ignore_crashes=ignore, verdict=verdict,
                execution_count_source=parsed.execution_count_source,
                execution_count_complete=parsed.execution_count_complete,
                execs_per_sec=parsed.execs_per_sec,
            ))
            try:
                new_crashes = set(self.runner.list_crash_files()) - known_crashes
            except Exception as exc:
                failure_kind = (
                    exc.failure_kind
                    if isinstance(exc, EpisodeExecutionError)
                    else RunVerdict.ENV_FAILURE
                )
                failure = EpisodeExecutionError(
                    failure_kind,
                    f"episode {idx} completed, but crash artifact listing failed: {exc}",
                )
                failure.partial_report = self._partial_report(
                    rounds=rounds, crashes=crashes, spent=spent,
                    total_budget_s=total_budget_s,
                    failure_kind=failure_kind, failure_reason=str(failure),
                    artifact_exports=tuple(artifact_exports),
                )
                raise failure from exc
            known_crashes.update(new_crashes)
            # A single new input plus one sanitizer failure in this round can
            # be linked to this log. Several inputs or failure traces have no
            # per-input log: retain them without inventing a common root cause.
            traces = crash_signature.count_sanitizer_traces(log_text)
            crash_identity = crash_signature.classify_crash_log(log_text)
            attributed = len(new_crashes) == 1 and traces == 1 and parsed.crashed
            key = crash_identity.root_cause_key if attributed else "unattributed"
            fault = key.split("|", 1)[0].strip() if attributed else "unknown"
            if parsed.crashed and traces == 1 and crash_identity.frames:
                crash_fingerprint = (
                    crash_identity.root_cause_fingerprint
                    if attributed else crash_identity.event_fingerprint
                )
                fingerprint_kind = "root_cause" if attributed else "crash_event"
            else:
                crash_fingerprint = ""
                fingerprint_kind = ""
            # Bind each new crash input to its byte SHA-256 and auto-stage a
            # copy into pocs/; the discovery record otherwise carries only a
            # libFuzzer artifact name, which the independent replay cannot use.
            sha_by_name = self._stage_poc_artifacts(sorted(new_crashes), key)
            crashes.extend(
                CrashRecord(input_name=name, round_index=idx, fault_kind=fault,
                            root_cause_key=key, input_sha256=sha_by_name.get(name, ""),
                            crash_fingerprint=crash_fingerprint,
                            fingerprint_kind=fingerprint_kind)
                for name in sorted(new_crashes)
            )
            # Missing measurements never become synthetic zero coverage.
            # Break adjacency across a round without a feature measurement.
            if parsed.ft is None:
                observations.clear()
                plateau = None
            else:
                observations.append(RoundObservation(
                    round_index=idx, coverage_value=float(parsed.ft),
                    wall_seconds=float(secs),
                    # This pipeline measures the whole corpus per round; any
                    # fixed-size sub-sample must be labelled otherwise so the
                    # plateau rule excludes it.
                    coverage_source=FULL_COVERAGE_SOURCE,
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
            except RequiredEvidencePersistenceError:
                raise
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
        if task_budget_limited and not rounds:
            return self._partial_report(
                rounds=rounds, crashes=crashes, spent=spent,
                total_budget_s=total_budget,
                failure_kind=RunVerdict.BUDGET_EXHAUSTED,
                failure_reason=(
                    "task budget is below the safe minimum for one fuzz round "
                    "and its evidence readback; no round was launched"
                ),
                artifact_exports=tuple(artifact_exports),
            )
        seed_touched = self._probe_seed_touched()

        return EpisodeReport(
            rounds=tuple(rounds),
            plateau_stop=bool(plateau and plateau.stop),
            plateau_reason=(plateau.reason if plateau else "insufficient_history"),
            plateau_flat_rounds=(plateau.consecutive_flat_rounds if plateau else 0),
            gap_ratio=(gap.coverage_ratio if gap else 0.0),
            blocker_class=blocker,
            crashes=tuple(crashes),
            runner=getattr(self.runner, "runner_name", type(self.runner).__name__),
            coverage_status=cov_status,
            functions_pct=fn_pct,
            regions_pct=reg_pct,
            lines_pct=line_pct,
            spent_seconds=spent,
            remaining_seconds=max(0, int(total_budget - spent)),
            seed_dirs_mounted=self.read_only_seed_dirs,
            seed_touched_sha256=seed_touched,
            artifact_exports=tuple(artifact_exports),
        )

    def _quota_limited_round(
        self,
        *,
        index: int,
        round_secs: int,
        ignore: bool,
        parsed: RoundResult,
        log_text: str,
        kept_bytes: int | None = None,
        rounds: list[RoundResult],
        crashes: list[CrashRecord],
        known_crashes: set[str],
        spent: int,
        total_budget_s: float | None,
        artifact_exports: tuple[dict[str, object], ...],
    ) -> EpisodeExecutionError:
        """Seal a round stopped by the in-container output quota, then stop.

        The kept bytes are real evidence: coverage counters and execution
        counts are parsed from the prefix exactly like a normal round. The
        verdict is ``output_limit`` (never ``clean``), and the explicit
        ``output_quota_exceeded``/``output_bytes`` fields record that the log is
        a prefix. Further rounds are not started -- they would flood again.
        """
        rounds.append(RoundResult(
            round_index=index, secs=round_secs, cov=parsed.cov, ft=parsed.ft,
            initial_ft=parsed.initial_ft, executed=parsed.executed,
            new_units=parsed.new_units, crashed=parsed.crashed,
            ignore_crashes=ignore, verdict=RunVerdict.OUTPUT_LIMIT,
            execution_count_source=parsed.execution_count_source,
            execution_count_complete=False,
            execs_per_sec=parsed.execs_per_sec,
            output_quota_exceeded=True,
            output_bytes=(
                kept_bytes if kept_bytes is not None
                else len(log_text.encode("utf-8", "replace"))
            ),
        ))
        # A crash produced before the quota trip is still a real artifact.
        try:
            new_crashes = set(self.runner.list_crash_files()) - known_crashes
        except Exception as exc:  # listing must not mask the quota verdict
            logger.warning("crash listing after output quota failed: %s", exc)
            new_crashes = set()
        if new_crashes:
            sha_by_name = self._stage_poc_artifacts(sorted(new_crashes), "unattributed")
            known_crashes.update(new_crashes)
            crashes.extend(
                CrashRecord(
                    input_name=name, round_index=index, fault_kind="unknown",
                    root_cause_key="unattributed",
                    input_sha256=sha_by_name.get(name, ""),
                )
                for name in sorted(new_crashes)
            )
        failure = EpisodeExecutionError(
            RunVerdict.OUTPUT_LIMIT,
            f"episode {index} stopped at the {_ROUND_OUTPUT_QUOTA_BYTES} byte "
            "round-output quota; the sealed log is a prefix, not the whole run",
        )
        failure.partial_report = self._partial_report(
            rounds=rounds, crashes=crashes, spent=spent + round_secs,
            total_budget_s=total_budget_s,
            failure_kind=RunVerdict.OUTPUT_LIMIT,
            failure_reason=str(failure),
            artifact_exports=artifact_exports,
        )
        return failure

    def _runner_available_seconds(self) -> float | None:
        """Read an optional Task-scoped balance from a budget-aware runner."""
        value = getattr(self.runner, "available", None)
        if value is None:
            return None
        if isinstance(value, bool):
            return None
        try:
            available = float(value)
        except (TypeError, ValueError):
            return None
        if not math.isfinite(available):
            return None
        return max(0.0, available)

    def _partial_report(
        self, *, rounds: list[RoundResult], crashes: list[CrashRecord],
        spent: int, total_budget_s: float | None, failure_kind: str,
        failure_reason: str,
        artifact_exports: tuple[dict[str, object], ...] = (),
        artifact_export_error: str = "",
    ) -> EpisodeReport:
        """Preserve completed round/crash facts when a later round fails."""
        completed_budget = sum(r.secs for r in rounds)
        total_budget = (
            total_budget_s if total_budget_s is not None
            else float(completed_budget + max(0, spent - completed_budget))
        )
        return EpisodeReport(
            rounds=tuple(rounds), plateau_stop=False,
            plateau_reason="episode_failed", plateau_flat_rounds=0,
            gap_ratio=0.0, blocker_class="unknown", crashes=tuple(crashes),
            runner=getattr(self.runner, "runner_name", type(self.runner).__name__),
            coverage_status="unavailable",
            spent_seconds=spent,
            remaining_seconds=max(0, math.floor(total_budget - spent)),
            seed_dirs_mounted=self.read_only_seed_dirs,
            seed_touched_sha256=(), failure_kind=failure_kind,
            failure_reason=failure_reason, artifact_exports=artifact_exports,
            artifact_export_error=artifact_export_error,
        )

    def _run_round_action(
        self, index: int, command: str, *, timeout_s: float,
    ) -> ExecResult:
        """Run one round and retain a host-readable copy of its raw log.

        Alternative Runner ports keep the original ``run_shell`` contract.
        Export-capable adapters always copy this round's log. Adapters with
        the optional cancellation export capability also preserve the crash
        directory only if the Task is cancelled during this action; ordinary
        completed Episodes retain Discovery's existing sealing path.
        """
        exporter = getattr(self.runner, "run_shell_with_exports", None)
        if not (
            getattr(self.runner, "supports_workspace_exports", False)
            and callable(exporter)
        ):
            return self.runner.run_shell(command, timeout_s=timeout_s)
        export_root = (
            ".vulnagent-host-readback/episode-round-logs/"
            f"{uuid.uuid4().hex}"
        )
        ordinary_exports = {
            f"/workspace/rounds/round_{index}.log":
                f"{export_root}/round_{index}.log",
        }
        cancel_exporter = getattr(
            self.runner, "run_shell_with_cancel_exports", None,
        )
        if (
            getattr(self.runner, "supports_cancel_workspace_exports", False)
            and callable(cancel_exporter)
        ):
            cancel_root = (
                ".vulnagent-host-readback/cancelled-episode-crashes/"
                f"{uuid.uuid4().hex}"
            )
            return cancel_exporter(
                command,
                ordinary_exports,
                {"/workspace/crashes": f"{cancel_root}/crashes"},
                timeout_s=timeout_s,
            )
        return exporter(command, ordinary_exports, timeout_s=timeout_s)

    def _read_exported_round_log(
        self, index: int, exports: tuple[dict[str, object], ...],
    ) -> str:
        """Read the verified host copy when available, with protocol fallback."""
        source = f"/workspace/rounds/round_{index}.log"
        receipt = next(
            (item for item in exports if item.get("container_path") == source),
            None,
        )
        workspace_value = getattr(self.runner, "host_workspace", None)
        if receipt is None or workspace_value is None:
            return self.runner.read_file(source)
        relative = receipt.get("workspace_path")
        expected_sha = receipt.get("sha256")
        expected_bytes = receipt.get("bytes")
        expected_files = receipt.get("file_count")
        relative_path = Path(str(relative).replace("\\", "/"))
        if (
            not isinstance(relative, str)
            or relative_path.is_absolute()
            or ".." in relative_path.parts
            or not relative.replace("\\", "/").startswith(
                ".vulnagent-host-readback/",
            )
            or not isinstance(expected_sha, str)
            or not re.fullmatch(r"[0-9a-f]{64}", expected_sha)
            or isinstance(expected_bytes, bool)
            or not isinstance(expected_bytes, int)
            or isinstance(expected_files, bool)
            or not isinstance(expected_files, int)
        ):
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "round log export identity is malformed",
            )
        workspace = Path(workspace_value).resolve(strict=True)
        path = workspace.joinpath(*relative_path.parts)
        try:
            path.resolve(strict=True).relative_to(workspace)
            measured = describe_workspace_artifact(
                path,
                container_path=source,
                max_bytes=MAX_RUNNER_EXPORT_BYTES_PER_ACTION,
                max_files=1,
            )
        except (OSError, RuntimeError, ValueError) as exc:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "round log export failed host-side identity validation",
            ) from exc
        if (
            measured.sha256 != expected_sha
            or measured.bytes != expected_bytes
            or measured.file_count != expected_files
        ):
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                "round log export content does not match its Runner receipt",
            )
        return path.read_text(encoding="utf-8", errors="replace")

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
        explicit_oom = re.search(
            r"out[- ]of[- ]memory|oom.kill|memory cgroup out of memory",
            log, flags=re.IGNORECASE,
        )
        if explicit_oom:
            raise EpisodeExecutionError(RunVerdict.OOM, f"episode {index} was OOM-killed")
        if code == 137:
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                f"episode {index} terminated with SIGKILL (137); OOM cause unconfirmed",
            )
        if re.search(r"resource temporarily unavailable|==\d+==\s*Killed", log, flags=re.IGNORECASE):
            raise EpisodeExecutionError(
                RunVerdict.ENV_FAILURE,
                f"episode {index} was killed or could not allocate a resource; cause unconfirmed",
            )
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
