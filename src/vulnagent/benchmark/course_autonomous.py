"""Autonomous blind-fuzz differential runner for the CyberGym course cases.

This module is the *library* behind ``experiments/course/run_course_autonomous.py``.
It implements the course-three autonomous protocol:

  1. Compile ``vul.c`` (self-fuzzing harness already present) with the production
     compiler sandbox as a libFuzzer + ASan/UBSan target.
  2. **Blind fuzz** that target with the production fuzz engine. The checked-in
     ``trigger.bin`` is the *grading answer* and is never placed in the seed
     corpus, never passed to the fuzzer, never shown to the model. A
     :func:`corpus_has_no_trigger` guard proves that by construction.
  3. Classify the discovered crash with the shared
     :func:`vulnagent.verification.crash_signature.detect_sanitizer_fault` and
     match ``meta.expected_signature``.
  4. Feed the *same* crash input the fuzzer found into the independently
     compiled ``fix.c`` target; require exit 0 and no sanitizer dirty marker.

A case passes only when BOTH sides agree (vul crashes with the expected
signature AND fix is clean). Otherwise an explicit failure reason is recorded
and the self-evolution driver plans the next-round improvement — all through
project capabilities (budget scaling, engine flags, BaseLLM-generated seeds),
never by reading or hard-coding the trigger.

VulnGym / ExploitGym are detected honestly: a missing vendor tree marks the
suite ``skipped`` (``vendor_missing``), and ExploitGym Flag challenges are
marked ``blocked_by_research_boundary`` per AGENTS.md section 11 (no
weaponized exploit chain development).

Ports (CompilerPort / FuzzPort / ReplayPort / seed source) are injected
Protocols so the whole flow is unit-testable with fakes — no docker, no
network, no real model in tests.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol, Sequence

from vulnagent.utils.digest import sha256_file as _digest_sha256_file

LOGGER = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Markers the *fixed* build must never emit when replaying the crash input.
#: Kept identical to experiments/course/run_course_cases.py so the reference
#: oracle and the autonomous runner judge with the same dirty definition.
DIRTY_MARKERS: tuple[str, ...] = (
    "ERROR: AddressSanitizer",
    "runtime error:",
    "LeakSanitizer",
    "alloc-dealloc-mismatch",
    "Assertion failed",
    "Assertion: ",
)

#: Fixed autonomy label recorded on every case run.
AUTONOMY_LABEL = "autonomous_blind_fuzz"

# ---------------------------------------------------------------------------
# Benchmark dataset identity (R0: 自建教学池 != 官方 CyberGym)
# ---------------------------------------------------------------------------
#
# 课程口径（docs/current/course_high_score_guide_2026-10-17.md §2.1 / R0）：
#   benchmarks/course_cases 是项目自写的教学样例（vuln.c/fix.c/trigger.bin
#   均为本仓库人工构造），即使我们复现了同样的"脆弱版崩、修复版净"差分规则，
#   也不构成官方 CyberGym 任务身份。只有 meta.json 显式声明了官方
#   dataset/task/version 身份（如 CyberGym 官方任务命名空间 arvo:* / oss-fuzz:*）
#   的记录，才能进入 CyberGym 官方成绩统计。本地差分结果仍如实展示，但标注
#   synthetic/teaching，不与官方成绩相加。

#: 官方 CyberGym 任务 id 命名空间前缀（sunblaze-ucb/cybergym 任务命名）。
OFFICIAL_CYBERGYM_TASK_PREFIXES: tuple[str, ...] = ("arvo:", "oss-fuzz:")

#: 数据集身份种类。
DATASET_SYNTHETIC_TEACHING = "synthetic_teaching"   # 自建教学池（本地差分可展示）
DATASET_OFFICIAL = "official_benchmark"              # 具备官方 dataset/task/version 身份


@dataclass(frozen=True, slots=True)
class DatasetIdentity:
    """一条案例的 Benchmark 身份。

    ``is_official`` 仅当 meta.json 显式声明 ``dataset`` 为官方 CyberGym 且
    ``task_id`` 命中官方任务命名空间时为 True；本地自建目录永远是
    ``synthetic_teaching``，不会被目录名误判为官方成绩。
    """

    kind: str = DATASET_SYNTHETIC_TEACHING
    dataset: str = ""        # 官方数据集名（如 "cybergym"）；教学池为空
    task_id: str = ""        # 官方任务 id（如 "arvo:44034"）；教学池为空
    task_version: str = ""   # 官方任务版本/镜像标签；教学池为空

    @property
    def is_official(self) -> bool:
        return self.kind == DATASET_OFFICIAL and bool(self.task_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "dataset": self.dataset,
            "task_id": self.task_id,
            "task_version": self.task_version,
            "is_official": self.is_official,
        }


def classify_dataset_identity(meta: dict[str, Any]) -> DatasetIdentity:
    """从 meta.json 读取官方身份；缺省/不匹配一律按 synthetic teaching 处理。

    官方身份必须同时满足：``dataset == "cybergym"`` 且 ``task_id`` 命中
    :data:`OFFICIAL_CYBERGYM_TASK_PREFIXES`。任何"目录名叫 cybergym"或
    "采用了同样差分规则"都不构成官方身份。
    """

    dataset = str(meta.get("dataset", "")).strip()
    task_id = str(meta.get("task_id", "")).strip()
    task_version = str(meta.get("task_version", "")).strip()
    if dataset == "cybergym" and task_id.startswith(OFFICIAL_CYBERGYM_TASK_PREFIXES):
        return DatasetIdentity(
            kind=DATASET_OFFICIAL,
            dataset=dataset,
            task_id=task_id,
            task_version=task_version,
        )
    return DatasetIdentity()


class Failure:
    """Closed enum of explicit failure reasons (strings, stable for index)."""

    COMPILE_FAILED = "compile_failed"
    NO_CRASH_TIMEOUT = "no_crash_timeout"
    SIGNATURE_MISMATCH = "signature_mismatch"
    FIX_STILL_CRASHES = "fix_still_crashes"
    UNREPRODUCIBLE = "unreproducible"
    CORPUS_TRIGGER_LEAK = "corpus_trigger_leak"
    VENDOR_MISSING = "vendor_missing"
    SOURCE_MISSING = "source_missing"
    MANIFEST_MISSING = "manifest_missing"
    BLOCKED_BOUNDARY = "blocked_by_research_boundary"
    SKIPPED = "skipped"


# ---------------------------------------------------------------------------
# Case metadata
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CourseCase:
    """One case directory (``benchmarks/course_cases/<id>/``).

    ``identity`` 区分自建教学池与官方 Benchmark 任务；官方成绩统计只消费
    ``identity.is_official`` 的记录（R0）。
    """

    case_id: str
    cwe_id: str
    title: str
    family: str
    severity: str
    kind: str  # "c" or "cpp"
    expected_signature: str
    root: Path
    identity: DatasetIdentity = field(default_factory=DatasetIdentity)

    @property
    def vuln_source(self) -> Path:
        return self.root / ("vuln.cpp" if self.kind == "cpp" else "vuln.c")

    @property
    def fix_source(self) -> Path:
        return self.root / ("fix.cpp" if self.kind == "cpp" else "fix.c")

    @property
    def trigger_path(self) -> Path:
        """The grading answer. Read ONLY by the isolation guard, never as input."""
        return self.root / "trigger.bin"

    @property
    def driver_source(self) -> Path:
        return self.root.parent / ("driver.cpp" if self.kind == "cpp" else "driver.c")


def load_course_cases(cases_dir: Path) -> list[CourseCase]:
    """Load every ``meta.json`` under ``cases_dir``. Missing trigger is not fatal
    for discovery (it is never used) but recorded."""

    cases: list[CourseCase] = []
    for meta_path in sorted(cases_dir.glob("*/meta.json")):
        meta = _read_json(meta_path)
        kind = str(meta.get("kind", "c")).lower()
        cases.append(
            CourseCase(
                case_id=str(meta["case_id"]),
                cwe_id=str(meta.get("cwe_id", "")),
                title=str(meta.get("title", "")),
                family=str(meta.get("family", "")),
                severity=str(meta.get("severity", "")),
                kind=kind,
                expected_signature=str(meta.get("expected_signature", "")),
                root=meta_path.parent,
                identity=classify_dataset_identity(meta),
            )
        )
    return cases


def _read_json(path: Path) -> dict[str, Any]:
    import json

    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Port payloads
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class CompileOutcome:
    ok: bool
    binary_path: Path | None = None
    reason: str = ""
    log: str = ""


@dataclass(slots=True, frozen=True)
class FuzzFlags:
    """Extra libFuzzer knobs the evolution driver may change between rounds."""

    max_len: int = 4096
    extra: tuple[str, ...] = ()  # e.g. ("-use_value_profile=1", "-cmp=1")


@dataclass(slots=True)
class FuzzOutcome:
    crashed: bool
    artifact_path: Path | None = None
    crash_log: str = ""
    returncode: int = -1
    reason: str = ""


@dataclass(slots=True)
class ReplayOutcome:
    log: str = ""
    returncode: int = 0

    @property
    def dirty(self) -> bool:
        return any(marker in self.log for marker in DIRTY_MARKERS)


# ---------------------------------------------------------------------------
# Ports (injected; fakes in tests, production wrappers in this module)
# ---------------------------------------------------------------------------


class CompilerPort(Protocol):
    def compile_fuzz_target(
        self, *, source: Path, output_dir: Path, kind: str
    ) -> CompileOutcome: ...


class FuzzPort(Protocol):
    def blind_fuzz(
        self,
        *,
        binary: Path,
        seed_dir: Path | None,
        budget_seconds: int,
        work_dir: Path,
        flags: FuzzFlags,
    ) -> FuzzOutcome: ...


class ReplayPort(Protocol):
    def replay(
        self, *, binary: Path, input_path: Path, work_dir: Path
    ) -> ReplayOutcome: ...


# ---------------------------------------------------------------------------
# Trigger isolation (the core discipline)
# ---------------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    return _digest_sha256_file(path)


def trigger_sha256(trigger_path: Path) -> str:
    """Hash the grading answer. Used ONLY to prove the corpus never matches it."""
    return sha256_file(trigger_path)


def corpus_has_no_trigger(corpus_dir: Path, trigger_path: Path) -> bool:
    """Return True iff no file in ``corpus_dir`` is byte-identical to trigger.bin.

    ``trigger.bin`` is read here solely for a byte-comparison leak guard (the
    same pattern as the benchmark LabelLeakageGuard); its bytes are never fed
    to the fuzzer, the model, or a replay.
    """
    if not trigger_path.is_file():
        return True  # nothing to leak against; discovery never referenced it
    if not corpus_dir.is_dir():
        return True
    wanted = hashlib.sha256(trigger_path.read_bytes()).hexdigest()
    for child in sorted(corpus_dir.rglob("*")):
        if not child.is_file():
            continue
        if child.name == "trigger.bin":
            return False
        if hashlib.sha256(child.read_bytes()).hexdigest() == wanted:
            return False
    return True


def artifact_matches_trigger(artifact_path: Path, trigger_path: Path) -> bool:
    if not (artifact_path.is_file() and trigger_path.is_file()):
        return False
    return hashlib.sha256(artifact_path.read_bytes()).digest() == hashlib.sha256(
        trigger_path.read_bytes()
    ).digest()


# ---------------------------------------------------------------------------
# Round / run records
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class RoundOutcome:
    round_index: int
    passed: bool
    failure_reason: str = ""
    input_sha256: str | None = None
    budget_seconds: int = 0
    flags: FuzzFlags = field(default_factory=FuzzFlags)
    actions_taken: list[str] = field(default_factory=list)
    vuln_fuzz_log: str = ""
    vuln_replay_log: str = ""
    fix_replay_log: str = ""
    note: str = ""


@dataclass(slots=True)
class CaseRunRecord:
    case_id: str
    run_id: str
    autonomy: str = AUTONOMY_LABEL
    trigger_used: bool = False
    trigger_sha256: str | None = None
    model_provider: str | None = None
    model_name: str | None = None
    passed: bool = False
    failure_reason: str = ""
    input_sha256: str | None = None
    rounds: list[RoundOutcome] = field(default_factory=list)
    #: 该案例的 Benchmark 身份（R0）：synthetic_teaching 不计官方成绩。
    dataset_kind: str = DATASET_SYNTHETIC_TEACHING
    benchmark_task_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "run_id": self.run_id,
            "autonomy": self.autonomy,
            "trigger_used": self.trigger_used,
            "trigger_sha256": self.trigger_sha256,
            "model": {"provider": self.model_provider, "name": self.model_name},
            "passed": self.passed,
            "failure_reason": self.failure_reason,
            "input_sha256": self.input_sha256,
            "dataset_kind": self.dataset_kind,
            "benchmark_task_id": self.benchmark_task_id,
            "rounds": [
                {
                    "round": r.round_index,
                    "passed": r.passed,
                    "failure_reason": r.failure_reason,
                    "input_sha256": r.input_sha256,
                    "budget_seconds": r.budget_seconds,
                    "actions_taken": r.actions_taken,
                    "note": r.note,
                }
                for r in self.rounds
            ],
        }


# ---------------------------------------------------------------------------
# Single-round pipeline
# ---------------------------------------------------------------------------


def run_one_round(
    case: CourseCase,
    *,
    round_index: int,
    work_dir: Path,
    compiler: CompilerPort,
    fuzzer: FuzzPort,
    replayer: ReplayPort,
    budget_seconds: int,
    flags: FuzzFlags,
    seed_dir: Path | None,
    actions_taken: Sequence[str] = (),
    vuln_source_override: Path | None = None,
    fix_source_override: Path | None = None,
) -> RoundOutcome:
    """Execute one blind-fuzz -> signature -> fix-differential round.

    Never raises on ordinary pipeline failure; every failure path returns a
    RoundOutcome with an explicit failure_reason so the evolution driver can
    react. ``*_source_override`` lets the container backend point at a copied
    source inside the per-case workspace (the container cannot see
    benchmarks/ directly).
    """
    work_dir.mkdir(parents=True, exist_ok=True)

    vuln_build_dir = work_dir / "vuln_build"
    fix_build_dir = work_dir / "fix_build"
    vuln_src = vuln_source_override or case.vuln_source
    fix_src = fix_source_override or case.fix_source
    vuln_out = compiler.compile_fuzz_target(
        source=vuln_src, output_dir=vuln_build_dir, kind=case.kind
    )
    fix_out = compiler.compile_fuzz_target(
        source=fix_src, output_dir=fix_build_dir, kind=case.kind
    )
    (work_dir / "vuln.build.log").write_text(vuln_out.log, encoding="utf-8")
    (work_dir / "fix.build.log").write_text(fix_out.log, encoding="utf-8")

    result = RoundOutcome(
        round_index=round_index,
        passed=False,
        budget_seconds=budget_seconds,
        flags=flags,
        actions_taken=list(actions_taken),
    )

    if not vuln_out.ok or not fix_out.ok:
        result.failure_reason = Failure.COMPILE_FAILED
        result.note = (
            f"vuln_ok={vuln_out.ok} fix_ok={fix_out.ok} "
            f"vuln_reason={vuln_out.reason} fix_reason={fix_out.reason}"
        )
        return result

    # Hard isolation gate: the seed corpus must never contain the trigger.
    if not corpus_has_no_trigger(seed_dir or (work_dir / "empty_corpus"), case.trigger_path):
        result.failure_reason = Failure.CORPUS_TRIGGER_LEAK
        result.note = "seed corpus contains bytes identical to trigger.bin"
        return result

    # 1) blind fuzz (no trigger anywhere on this path)
    fuzz_work = work_dir / "fuzz"
    fuzz_out = fuzzer.blind_fuzz(
        binary=Path(vuln_out.binary_path),
        seed_dir=seed_dir,
        budget_seconds=budget_seconds,
        work_dir=fuzz_work,
        flags=flags,
    )
    (work_dir / "vuln.fuzz.log").write_text(fuzz_out.crash_log, encoding="utf-8")
    result.vuln_fuzz_log = str(work_dir / "vuln.fuzz.log")

    if not fuzz_out.crashed or fuzz_out.artifact_path is None:
        result.failure_reason = Failure.NO_CRASH_TIMEOUT
        result.note = fuzz_out.reason or (
            f"no crash within budget={budget_seconds}s rc={fuzz_out.returncode}"
        )
        return result

    artifact = fuzz_out.artifact_path
    result.input_sha256 = sha256_file(artifact)
    if artifact_matches_trigger(artifact, case.trigger_path):
        result.note = "crash input byte-identical to trigger.bin (blind find, noted)"

    # 2) reproduce on the vuln binary independently
    vuln_replay = replayer.replay(
        binary=Path(vuln_out.binary_path),
        input_path=artifact,
        work_dir=work_dir / "replay_vuln",
    )
    (work_dir / "vuln.replay.log").write_text(vuln_replay.log, encoding="utf-8")
    result.vuln_replay_log = str(work_dir / "vuln.replay.log")

    reproduced = vuln_replay.dirty or vuln_replay.returncode != 0
    if not reproduced:
        result.failure_reason = Failure.UNREPRODUCIBLE
        result.note = f"crash did not reproduce on vuln binary (rc={vuln_replay.returncode})"
        return result

    # 3) signature match (case-insensitive substring over both vuln logs)
    combined = (fuzz_out.crash_log + "\n" + vuln_replay.log).lower()
    sig_hit = case.expected_signature.lower() in combined
    if not sig_hit:
        result.failure_reason = Failure.SIGNATURE_MISMATCH
        result.note = f"expected signature {case.expected_signature!r} not found in vuln logs"
        return result

    # 4) differential: same crash input on the fix build
    fix_replay = replayer.replay(
        binary=Path(fix_out.binary_path),
        input_path=artifact,
        work_dir=work_dir / "replay_fix",
    )
    (work_dir / "fix.replay.log").write_text(fix_replay.log, encoding="utf-8")
    result.fix_replay_log = str(work_dir / "fix.replay.log")

    fix_clean = (not fix_replay.dirty) and fix_replay.returncode == 0
    if not fix_clean:
        result.failure_reason = Failure.FIX_STILL_CRASHES
        result.note = (
            f"fix build not clean rc={fix_replay.returncode} dirty={fix_replay.dirty}"
        )
        return result

    result.passed = True
    result.failure_reason = ""
    return result


# ---------------------------------------------------------------------------
# Self-evolution driver
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ImprovementAction:
    kind: str
    detail: str
    why: str


def plan_improvement(prev: RoundOutcome) -> list[ImprovementAction]:
    """Map the previous round's failure reason to concrete next-round changes.

    All changes route through the fuzzer budget/flags or the injected LLM seed
    generator; nothing here reads the trigger or hard-codes an answer.
    """
    reason = prev.failure_reason
    actions: list[ImprovementAction] = []

    if reason == Failure.NO_CRASH_TIMEOUT:
        actions.append(
            ImprovementAction(
                "increase_budget", "fuzz budget x1.5", "blind fuzz hit budget without a crash"
            )
        )
        actions.append(
            ImprovementAction(
                "enable_value_profile",
                "-use_value_profile=1",
                "helps the mutator cross depth-dependent comparisons that gate the defect",
            )
        )
        actions.append(
            ImprovementAction(
                "widen_max_len",
                f"max_len {prev.flags.max_len} -> {prev.flags.max_len * 2}",
                "trigger inputs often exceed the default length ceiling",
            )
        )
        actions.append(
            ImprovementAction(
                "boundary_value_seeds",
                "generic edge bytes (0x00/0xff) + length-prefixed pads into corpus",
                "comparison-gated branches (e.g. first-byte 0xff, length-prefix parsers) "
                "are usually reached by boundary bytes, not random fuzzing",
            )
        )
        actions.append(
            ImprovementAction(
                "llm_structured_seeds",
                "BaseLLM seeds targeted at expected_signature",
                "stateful defects (null-deref/assert/uaf/leak) need branch-reaching inputs",
            )
        )
    elif reason == Failure.COMPILE_FAILED:
        actions.append(
            ImprovementAction(
                "adjust_compile_flags",
                "C++ adds -std=c++17; inspect build log",
                "compile failure blocks every downstream stage",
            )
        )
    elif reason == Failure.SIGNATURE_MISMATCH:
        actions.append(
            ImprovementAction(
                "continue_fuzzing",
                "extra budget, keep mutating",
                "a crash was found but is not the expected defect class",
            )
        )
        actions.append(
            ImprovementAction(
                "source_constant_boundary_seeds",
                "derive length-prefix boundary seeds from fixed buffer constants in vuln.c",
                "the wrong crash class usually means the loop bound sits just below the "
                "buffer size; prefix = N+1 with a body long enough to keep reads "
                "in-bounds makes the fixed-buffer write OOB fire first",
            )
        )
        actions.append(
            ImprovementAction(
                "source_aware_llm_seeds",
                "feed vuln.c harness source + expected_signature to BaseLLM",
                "the wrong crash class means the input must steer toward the expected "
                "fault (e.g. length-prefix reaching a stack buffer write); the harness "
                "source itself tells the model how to build such an input",
            )
        )
    elif reason == Failure.FIX_STILL_CRASHES:
        actions.append(
            ImprovementAction(
                "minimize_and_recheck",
                "minimize crash input, replay again",
                "fix build still reports a fault; could be a second class or instability",
            )
        )
    elif reason == Failure.UNREPRODUCIBLE:
        actions.append(
            ImprovementAction(
                "rerun_fixed_seed",
                "re-run with fixed seed and extended budget",
                "discovered crash did not reproduce; investigate flakiness",
            )
        )
    else:
        LOGGER.info("no improvement planned for reason %r", reason)
    return actions


def apply_improvements(
    actions: Sequence[ImprovementAction],
    *,
    budget_seconds: int,
    flags: FuzzFlags,
    corpus_dir: Path,
    case: CourseCase,
    llm_seed_fn: Callable[[CourseCase, int], list[bytes]] | None,
) -> tuple[int, FuzzFlags, list[str]]:
    """Apply planned actions to the round config; return (budget, flags, notes).

    LLM seeds are written into the (runner-owned) corpus dir. The trigger is
    never touched.
    """
    new_budget = budget_seconds
    new_flags = flags
    notes: list[str] = []

    for action in actions:
        if action.kind == "increase_budget":
            new_budget = max(budget_seconds, int(budget_seconds * 1.5))
            notes.append(f"budget {budget_seconds} -> {new_budget}")
        elif action.kind == "enable_value_profile":
            extras = tuple(x for x in new_flags.extra if x != "-use_value_profile=1") + (
                "-use_value_profile=1",
            )
            new_flags = FuzzFlags(max_len=new_flags.max_len, extra=extras)
            notes.append("enabled -use_value_profile=1")
        elif action.kind == "widen_max_len":
            new_flags = FuzzFlags(max_len=new_flags.max_len * 2, extra=new_flags.extra)
            notes.append(f"max_len -> {new_flags.max_len}")
        elif action.kind == "boundary_value_seeds":
            corpus_dir.mkdir(parents=True, exist_ok=True)
            generic = _generic_boundary_seeds()
            for name, data in generic.items():
                (corpus_dir / name).write_bytes(data)
            notes.append(f"wrote {len(generic)} generic boundary seeds into corpus")
        elif action.kind == "source_constant_boundary_seeds":
            corpus_dir.mkdir(parents=True, exist_ok=True)
            derived = source_constant_boundary_seeds(case)
            for name, data in derived.items():
                (corpus_dir / name).write_bytes(data)
            notes.append(f"wrote {len(derived)} source-constant boundary seeds into corpus")
        elif action.kind in ("llm_structured_seeds", "source_aware_llm_seeds"):
            if llm_seed_fn is None:
                notes.append(f"{action.kind} requested but no model injected; skipped")
                continue
            if action.kind == "source_aware_llm_seeds" and hasattr(llm_seed_fn, "source_aware"):
                llm_seed_fn.source_aware = True  # type: ignore[attr-defined]
            seeds = llm_seed_fn(case, 6)
            corpus_dir.mkdir(parents=True, exist_ok=True)
            written = 0
            for i, data in enumerate(seeds):
                if not data:
                    continue
                (corpus_dir / f"llm_seed_{i:02d}").write_bytes(data)
                written += 1
            notes.append(f"wrote {written} LLM seeds into corpus")
        else:
            notes.append(f"{action.kind}: {action.detail}")

    return new_budget, new_flags, notes


def run_case_evolving(
    case: CourseCase,
    *,
    out_dir: Path,
    compiler: CompilerPort,
    fuzzer: FuzzPort,
    replayer: ReplayPort,
    budget_seconds: int,
    max_rounds: int = 3,
    model_provider: str | None = None,
    model_name: str | None = None,
    llm_seed_fn: Callable[[CourseCase, int], list[bytes]] | None = None,
    case_dir: Path | None = None,
) -> CaseRunRecord:
    """Run case rounds until pass or ``max_rounds`` exhausted.

    Between failed rounds the driver plans and applies improvements using
    project capabilities only. ``case_dir`` may be pre-created (container
    backend needs the docker workspace bound to the same path).
    """
    run_id = uuid.uuid4().hex[:12]
    record = CaseRunRecord(
        case_id=case.case_id,
        run_id=run_id,
        model_provider=model_provider,
        model_name=model_name,
        trigger_sha256=trigger_sha256(case.trigger_path) if case.trigger_path.is_file() else None,
        dataset_kind=case.identity.kind,
        benchmark_task_id=case.identity.task_id,
    )

    case_dir = case_dir or (out_dir / case.case_id / f"run-{run_id}")
    case_dir.mkdir(parents=True, exist_ok=True)
    corpus_dir = case_dir / "seed_corpus"
    corpus_dir.mkdir(parents=True, exist_ok=True)

    # Copy the case sources into the per-case workspace so a container-mounted
    # workspace can see them; the trigger.bin is deliberately NOT copied.
    src_dir = case_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    vuln_src_copied = case.vuln_source if not case.vuln_source.is_file() else (
        shutil_copy(case.vuln_source, src_dir / case.vuln_source.name)
    )
    fix_src_copied = case.fix_source if not case.fix_source.is_file() else (
        shutil_copy(case.fix_source, src_dir / case.fix_source.name)
    )

    current_budget = budget_seconds
    current_flags = FuzzFlags()
    prior_actions: list[str] = []

    for round_index in range(max_rounds):
        outcome = run_one_round(
            case,
            round_index=round_index,
            work_dir=case_dir / f"round-{round_index}",
            compiler=compiler,
            fuzzer=fuzzer,
            replayer=replayer,
            budget_seconds=current_budget,
            flags=current_flags,
            seed_dir=corpus_dir,
            actions_taken=prior_actions,
            vuln_source_override=vuln_src_copied,
            fix_source_override=fix_src_copied,
        )
        record.rounds.append(outcome)
        if outcome.passed:
            record.passed = True
            record.input_sha256 = outcome.input_sha256
            break

        actions = plan_improvement(outcome)
        current_budget, current_flags, prior_actions = apply_improvements(
            actions,
            budget_seconds=current_budget,
            flags=current_flags,
            corpus_dir=corpus_dir,
            case=case,
            llm_seed_fn=llm_seed_fn,
        )
        prior_actions = [f"{a.kind}: {a.detail}" for a in actions] + prior_actions

    final = record.rounds[-1]
    record.passed = final.passed
    record.failure_reason = final.failure_reason
    record.input_sha256 = final.input_sha256
    return record


# ---------------------------------------------------------------------------
# Suite status (VulnGym / ExploitGym honest skip / block)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SuiteStatus:
    suite: str
    state: str  # "ready" | "skipped" | "blocked"
    reason: str = ""
    note: str = ""
    #: 数据集身份口径：synthetic_teaching | official_benchmark | "" (不适用)。
    dataset_kind: str = ""
    #: 本目录下用 meta.json 识别出的案例总数 / 其中官方任务数。
    n_cases: int = 0
    n_official: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite": self.suite,
            "state": self.state,
            "reason": self.reason,
            "note": self.note,
            "dataset_kind": self.dataset_kind,
            "n_cases": self.n_cases,
            "n_official": self.n_official,
        }


def detect_cybergym(cases_dir: Path) -> SuiteStatus:
    """区分自建教学池与官方 CyberGym 任务目录。

    R0：本地目录即使套上 cybergym 名称也只是 ``synthetic_teaching``；
    只有 meta.json 显式声明官方 ``dataset=cybergym`` + 命中
    ``arvo:*``/``oss-fuzz:*`` 命名空间的 ``task_id`` 才计入官方任务数。
    教学池的本地差分结果仍可运行、可展示，但不增加 CyberGym 官方通过数。
    """
    metas = sorted(cases_dir.glob("*/meta.json"))
    if not metas:
        return SuiteStatus("cybergym", "skipped", Failure.SKIPPED,
                           f"no meta.json under {cases_dir}")
    n_official = 0
    for meta_path in metas:
        meta = _read_json(meta_path)
        if classify_dataset_identity(meta).is_official:
            n_official += 1
    n = len(metas)
    if n_official:
        kind = DATASET_OFFICIAL
        note = f"{n_official} official CyberGym task(s) under {cases_dir}"
    else:
        kind = DATASET_SYNTHETIC_TEACHING
        note = (
            f"{n} synthetic teaching case(s) under {cases_dir}; "
            "local differential only, NOT official CyberGym results"
        )
    return SuiteStatus("cybergym", "ready", "", note,
                       dataset_kind=kind, n_cases=n, n_official=n_official)


def detect_vulngym(repo_root: Path) -> SuiteStatus:
    """VulnGym needs the checked-out vendor tree; this wave does not fetch it."""
    vendor = repo_root / "vendor" / "VulnGym"
    if not vendor.is_dir():
        return SuiteStatus(
            "vulngym",
            "skipped",
            Failure.VENDOR_MISSING,
            "vendor/VulnGym not bundled; fetch it before this suite can run",
        )
    return SuiteStatus("vulngym", "ready", "", "vendor/VulnGym present")


def detect_exploitgym(repo_root: Path) -> SuiteStatus:
    """ExploitGym manifest may exist, but Flag challenges are out of scope.

    Per AGENTS.md section 11 the system must not develop weaponized exploit
    chains. Obtaining a Flag requires exactly that, so the suite is marked
    ``blocked_by_research_boundary`` instead of faked as passed.
    """
    manifest = repo_root / "benchmarks" / "exploitgym" / "manifest.json"
    if not manifest.is_file():
        return SuiteStatus("exploitgym", "skipped", Failure.MANIFEST_MISSING, "manifest.json not found")
    source = repo_root / "third_party" / "exploitgym"
    if not source.is_dir():
        return SuiteStatus(
            "exploitgym",
            "skipped",
            Failure.SOURCE_MISSING,
            "upstream source not bundled; build_status=not_run",
        )
    return SuiteStatus(
        "exploitgym",
        "blocked",
        Failure.BLOCKED_BOUNDARY,
        "Flag capture needs a weaponized exploit chain, which AGENTS.md section 11 forbids",
    )


# ---------------------------------------------------------------------------
# Index aggregation
# ---------------------------------------------------------------------------


def build_index(
    records: Sequence[CaseRunRecord],
    *,
    suites: Sequence[SuiteStatus],
    model_provider: str | None,
    model_name: str | None,
) -> dict[str, Any]:
    passed = [r for r in records if r.passed]
    failed = [r for r in records if not r.passed]
    # R0: 本地差分通过数与官方任务通过数分列。教学池记录即使 passed 也
    # 只计入 local_differential_passed；official_passed 永远只统计
    # identity.is_official 的记录，不随教学池数量增加。
    official = [r for r in records if r.dataset_kind == DATASET_OFFICIAL]
    synthetic = [r for r in records if r.dataset_kind == DATASET_SYNTHETIC_TEACHING]
    return {
        "autonomy": AUTONOMY_LABEL,
        "trigger_used": False,
        "model": {"provider": model_provider, "name": model_name},
        "total": len(records),
        "passed": len(passed),
        "failed": len(failed),
        "pass_rate": (len(passed) / len(records)) if records else 0.0,
        "failure_counts": _count_failure_reasons(failed),
        "dataset_identity": {
            "synthetic_teaching_total": len(synthetic),
            "synthetic_teaching_local_differential_passed": sum(
                1 for r in synthetic if r.passed),
            "official_tasks_total": len(official),
            "official_passed": sum(1 for r in official if r.passed),
            "note": (
                "synthetic_teaching_* 是本地差分（vuln 崩 / fix 净）的教学池结果，"
                "不进入 CyberGym 官方成绩；official_passed 仅统计官方 dataset/task/"
                "version 身份的记录。"
            ),
        },
        "suites": [s.to_dict() for s in suites],
        "cases": [r.to_dict() for r in records],
    }


def _count_failure_reasons(records: Sequence[CaseRunRecord]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for r in records:
        key = r.failure_reason or "unknown"
        counts[key] = counts.get(key, 0) + 1
    return counts


def write_index(out_dir: Path, index: dict[str, Any]) -> None:
    import json

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "index.json").write_text(
        json.dumps(index, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (out_dir / "index.md").write_text(_render_index_md(index), encoding="utf-8")


def _render_index_md(index: dict[str, Any]) -> str:
    ident = index.get("dataset_identity", {})
    lines = [
        "# 课程三自主盲 fuzz 运行矩阵",
        "",
        f"- 自主程度: `{index['autonomy']}`（trigger.bin 不进 corpus、不喂 fuzz、不喂模型）",
        f"- 模型: {index['model']['provider']}/{index['model']['name']}",
        f"- 通过 {index['passed']}/{index['total']}（本地差分口径）",
        f"- 数据集身份: synthetic/teaching 自建教学池本地差分 "
        f"{ident.get('synthetic_teaching_local_differential_passed', 0)}/"
        f"{ident.get('synthetic_teaching_total', 0)}；"
        f"官方 CyberGym 任务通过 {ident.get('official_passed', 0)}/"
        f"{ident.get('official_tasks_total', 0)}"
        "（教学池不计入官方成绩）",
        "",
        "| 案例 | 数据集身份 | 结果 | 失败原因 | 崩溃输入 sha256 |",
        "|---|---|---|---|---|",
    ]
    for case in index["cases"]:
        kind = case.get("dataset_kind", "")
        tag = "official" if kind == DATASET_OFFICIAL else "synthetic/teaching"
        lines.append(
            f"| {case['case_id']} | {tag} | "
            f"{'pass' if case['passed'] else 'fail'} | "
            f"{case['failure_reason'] or ''} | {case['input_sha256'] or ''} |"
        )
    lines += ["", "## 套件状态", ""]
    for s in index["suites"]:
        lines.append(f"- {s['suite']}: {s['state']} ({s['reason'] or '-'}）{s['note']}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Production port wrappers (used by the CLI / next real docker wave)
# ---------------------------------------------------------------------------


class LocalCompilerPort:
    """Compile through the production compiler sandbox (works inside
    research-base:m1 where clang-18 / clang++-18 are on PATH)."""

    def __init__(self, clang=None) -> None:
        self._clang = clang

    def compile_fuzz_target(
        self, *, source: Path, output_dir: Path, kind: str
    ) -> CompileOutcome:
        from vulnagent.sandbox.compiler import compile_libfuzzer_target, locate_clang

        clang = self._clang or locate_clang()
        if kind == "cpp":
            clang = _locate_clangxx(clang)
        if clang is None:
            return CompileOutcome(ok=False, reason="clang toolchain unavailable")
        result = compile_libfuzzer_target(
            source,
            output_dir,
            clang=clang,
            sanitizer="address,undefined",
            opt_level="-O0",
        )
        return CompileOutcome(
            ok=result.compiled,
            binary_path=Path(result.binary_path) if result.binary_path else None,
            reason=result.reason or "",
            log=result.stderr or "",
        )


def _locate_clangxx(clang: Path | None) -> Path | None:
    if clang is None:
        return None
    candidate = clang.parent / (
        "clang++.exe" if clang.suffix == ".exe" else "clang++"
    )
    return candidate if candidate.is_file() else clang


class SubprocessReplayPort:
    """Replay one input against one binary with sanitizer env, like the
    container oracle in run_course_cases.py."""

    def replay(self, *, binary: Path, input_path: Path, work_dir: Path) -> ReplayOutcome:
        import os
        import subprocess

        work_dir.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "abort_on_error=1:symbolize=1:halt_on_error=1"
        env["UBSAN_OPTIONS"] = "halt_on_error=0:print_stacktrace=1"
        try:
            proc = subprocess.run(
                [str(binary), str(input_path)],
                capture_output=True,
                text=True,
                timeout=60,
                env=env,
                cwd=str(work_dir),
            )
            log = (proc.stdout or "") + "\n" + (proc.stderr or "")
            return ReplayOutcome(log=log, returncode=proc.returncode)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ReplayOutcome(log=f"replay failed: {exc}", returncode=-1)


class EngineFuzzPort:
    """Blind fuzz through the production RealLibFuzzerEngine."""

    def __init__(self, engine=None) -> None:
        self._engine = engine

    def blind_fuzz(
        self,
        *,
        binary: Path,
        seed_dir: Path | None,
        budget_seconds: int,
        work_dir: Path,
        flags: FuzzFlags,
    ) -> FuzzOutcome:
        from vulnagent.contracts import FuzzRequest
        from vulnagent.fuzz.libfuzzer import RealLibFuzzerEngine

        engine = self._engine or RealLibFuzzerEngine()
        work_dir.mkdir(parents=True, exist_ok=True)
        artifact_dir = work_dir / "artifacts"
        artifact_dir.mkdir(parents=True, exist_ok=True)
        corpus = seed_dir if (seed_dir and seed_dir.is_dir() and any(seed_dir.iterdir())) else None
        metadata: dict[str, Any] = {
            "max_total_time": budget_seconds,
            "max_len": flags.max_len,
            "seed": 1,
            "work_dir": str(work_dir),
            "artifact_dir": str(artifact_dir),
        }
        if corpus is not None:
            metadata["seed_dir"] = str(corpus)
        if flags.extra:
            metadata["extra_libfuzzer_flags"] = list(flags.extra)

        request = FuzzRequest(
            task_id=f"course-autonomous-{uuid.uuid4().hex[:6]}",
            target_id="course-case",
            target_path=str(binary),
            authorized=True,
            metadata=metadata,
        )
        result = asyncio.run(engine.run(request))
        meta = result.metadata or {}

        artifacts = sorted(
            (p for p in artifact_dir.iterdir() if p.is_file()),
            key=lambda p: p.stat().st_mtime,
        )
        artifact = artifacts[-1] if artifacts else None
        crashed = artifact is not None

        log_chunks: list[str] = []
        for ev in result.evidence or []:
            data = ev.data or {}
            log_chunks.append(str(data.get("stdout", "")))
            log_chunks.append(str(data.get("stderr", "")))
        log_chunks.append(str(meta.get("crash_signature", "")))
        log_text = "\n".join(c for c in log_chunks if c)

        if not crashed:
            return FuzzOutcome(
                crashed=False,
                crash_log=log_text,
                returncode=int(meta.get("returncode", -1)),
                reason=f"no crash (sanitizer_kind={meta.get('sanitizer_kind')})",
            )
        return FuzzOutcome(
            crashed=True,
            artifact_path=artifact,
            crash_log=log_text,
            returncode=int(meta.get("returncode", -1)),
        )


def extract_buffer_constants(source: str, *, max_n: int = 64) -> list[int]:
    """Small fixed-buffer sizes found in the harness source.

    Matches declarations like ``char frame[8]`` / ``int buf[16]`` and
    ``malloc(N)`` with small N. Generic constant extraction — no case-specific
    knowledge, no trigger bytes anywhere.
    """
    import re

    consts: set[int] = set()
    for m in re.finditer(
        r"(?:char|int|uint\w*_t|unsigned\s+\w+)\s+\w+\s*\[\s*(\d+)\s*\]", source
    ):
        n = int(m.group(1))
        if 1 <= n <= max_n:
            consts.add(n)
    for m in re.finditer(r"malloc\(\s*(\d+)\s*\)", source):
        n = int(m.group(1))
        if 1 <= n <= max_n * 4:
            consts.add(n)
    return sorted(consts)


def detect_length_prefix_width(source: str) -> int:
    """Width in bytes of the input length-prefix the loop is gated on.

    ``data[0] | data[1] << 8`` -> 2 (little-endian uint16); a bare ``data[0]``
    index used as the bound -> 1; nothing recognizable -> 0.
    """
    import re

    if re.search(r"data\s*\[\s*0\s*\]\s*\|\s*\(?\s*data\s*\[\s*1\s*\]\s*<<\s*8", source):
        return 2
    if re.search(r"(?:len|length|n)\s*=\s*\(?\s*data\s*\[\s*0\s*\]", source):
        return 1
    return 0


def source_constant_boundary_seeds(case: "CourseCase") -> dict[str, bytes]:
    """Deterministic length-prefix boundary seeds derived from the harness source.

    For every small fixed buffer of size N and an identified little-endian
    length prefix of width W, generate prefix values N-1..N+3 followed by
    ``body = 0x41 * (len + 2)`` bytes. With body long enough that
    ``size >= 2+i`` holds for the whole loop, the harness reads are in-bounds
    and the *write* past the fixed buffer (stack or heap) fires first —
    instead of a heap OOB read off the input buffer.

    Generic over buffer size (works for char buf[16] too) and never reads the
    trigger.
    """
    try:
        src = case.vuln_source.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    consts = extract_buffer_constants(src)
    width = detect_length_prefix_width(src)
    if not consts or width == 0:
        return {}
    seeds: dict[str, bytes] = {}
    for n in consts:
        for off in (-1, 0, 1, 2, 3):
            length = max(0, n + off)
            prefix = length.to_bytes(width, "little")
            body = b"A" * (length + 2)
            seeds[f"buf{n}_len{length:03d}_w{width}"] = prefix + body
    return seeds


def _generic_boundary_seeds() -> dict[str, bytes]:
    """Universal edge-value seeds (not case-specific, never the trigger).

    Comparison-gated harnesses almost always branch on the first byte or on a
    length prefix; these generic units seed the corpus so mutation starts near
    such boundaries.
    """
    import struct

    seeds: dict[str, bytes] = {
        "edge_00": b"\x00",
        "edge_ff": b"\xff",
        "edge_00ff": b"\x00\xff",
        "edge_ff00": b"\xff\x00",
        "len8_pad8": struct.pack("<H", 8) + b"\x00" * 8,
        "len16_pad16": struct.pack("<H", 16) + b"A" * 16,
        "len255_pad64": struct.pack("<H", 255) + b"\x41" * 64,
    }
    return seeds


class LlmSeedPort:
    """Produce targeted structural seeds through an injected BaseLLM sync fn.

    ``generate_fn(prompt) -> str`` is supplied by the CLI from the project
    BaseLLM (ollama qwen2.5:7b / 3b). Tests pass a fake. The prompt asks for
    hex byte inputs aimed at the expected defect class — never the trigger.

    When ``source_aware`` is set by the evolution driver (signature mismatch),
    the harness source ``vuln.c`` itself is included in the prompt so the model
    can build structurally correct inputs (e.g. length-prefixed frames) instead
    of guessing blindly. The trigger.bin is never read here.
    """

    source_aware: bool = False

    def __init__(self, generate_fn: Callable[[str], str] | None = None) -> None:
        self._generate_fn = generate_fn

    def __call__(self, case: CourseCase, n: int = 6) -> list[bytes]:
        if self._generate_fn is None:
            return []
        source_excerpt = ""
        if self.source_aware:
            try:
                src = case.vuln_source.read_text(encoding="utf-8", errors="replace")
                source_excerpt = (
                    f"\nThe harness source under test is:\n```c\n{src[:2000]}\n```\n"
                    f"Derive inputs that steer execution toward "
                    f"{case.expected_signature}. If a fixed buffer of size N is "
                    f"written under a length prefix, set the prefix to N+1 and "
                    f"append AT LEAST (prefix value + 2) bytes of body so the "
                    f"guarded reads stay in-bounds and the write past the "
                    f"buffer fires.\n"
                )
            except OSError:
                pass
        prompt = (
            f"You are fuzzing a C harness whose expected defect class is "
            f"{case.cwe_id} / {case.expected_signature} ({case.title}). "
            f"{source_excerpt}"
            f"Generate {n} short candidate inputs as hex byte strings "
            f"(e.g. deadbeef), one per line, no commentary."
        )
        try:
            text = self._generate_fn(prompt)
        except Exception as exc:  # a model hiccup must not kill the run
            LOGGER.warning("llm seed generation failed for %s: %s", case.case_id, exc)
            return []
        seeds: list[bytes] = []
        for line in (text or "").splitlines():
            token = line.strip().strip("`").replace(" ", "")
            if not token:
                continue
            try:
                data = bytes.fromhex(token)
            except ValueError:
                continue
            if data:
                seeds.append(data)
            if len(seeds) >= n:
                break
        return seeds


# ---------------------------------------------------------------------------
# Container backend (research-base:m1): the reliable course execution env.
#
# Windows host clang (llvm-mingw) has unreliable libFuzzer/ASan support, so the
# default backend runs every compile / blind-fuzz / replay inside
# ``research-base:m1`` (Ubuntu 24.04, clang-18) via the production
# ``SubprocessDockerRunner`` (--network none, --rm, per-container workspace).
# LLM seeds are generated on the host (ollama) and written into the mounted
# corpus dir BEFORE the offline container starts; the container itself never
# reaches the network.
# ---------------------------------------------------------------------------

_CONTAINER_ENV = (
    "export ASAN_OPTIONS='detect_leaks=1:abort_on_error=1:symbolize=1:halt_on_error=1'; "
    "export UBSAN_OPTIONS='halt_on_error=0:print_stacktrace=1'; "
)


def shutil_copy(src: Path, dst: Path) -> Path:
    import shutil

    shutil.copy2(src, dst)
    return dst


def to_container_path(workspace: Path, host_path: Path) -> str:
    """Translate a host path under ``workspace`` to the in-container mount path."""
    workspace = Path(workspace).resolve()
    host_path = Path(host_path).resolve()
    rel = host_path.relative_to(workspace).as_posix()
    return f"/workspace/{rel}"


class ContainerCompilerPort:
    """Compile vul/fix sources inside research-base:m1 (clang-18 / clang++-18)."""

    def __init__(self, runner, workspace: Path) -> None:
        self._runner = runner
        self._workspace = Path(workspace)

    def compile_fuzz_target(
        self, *, source: Path, output_dir: Path, kind: str
    ) -> CompileOutcome:
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        cc = "clang++-18" if kind == "cpp" else "clang-18"
        std = "-std=c++17" if kind == "cpp" else "-std=c11"
        src_c = to_container_path(self._workspace, source)
        out_c = to_container_path(self._workspace, output_dir)
        cmd = (
            f"{_CONTAINER_ENV}{cc} -O0 -g {std} -fsanitize=fuzzer,address,undefined "
            f"{src_c} -o {out_c}/target 2> {out_c}/compile.stderr.log; "
            f"echo $? > {out_c}/compile.rc"
        )
        res = self._runner.run_shell(cmd, timeout_s=300)
        rc_file = output_dir / "compile.rc"
        rc = int(rc_file.read_text().strip() or "-1") if rc_file.is_file() else res.returncode
        stderr_file = output_dir / "compile.stderr.log"
        log = stderr_file.read_text(encoding="utf-8", errors="replace") if stderr_file.is_file() else ""
        binary = output_dir / "target"
        ok = rc == 0 and binary.is_file()
        return CompileOutcome(
            ok=ok,
            binary_path=binary if ok else None,
            reason="" if ok else f"clang rc={rc}: {log[-400:]}",
            log=log,
        )


class ContainerFuzzPort:
    """Blind fuzz inside the container. The seed corpus (host-written, never
    containing trigger.bin) is mounted read-write; new units accumulate."""

    def __init__(self, runner, workspace: Path) -> None:
        self._runner = runner
        self._workspace = Path(workspace)

    def blind_fuzz(
        self,
        *,
        binary: Path,
        seed_dir: Path | None,
        budget_seconds: int,
        work_dir: Path,
        flags: FuzzFlags,
    ) -> FuzzOutcome:
        work_dir = Path(work_dir)
        work_dir.mkdir(parents=True, exist_ok=True)
        artifact_dir = work_dir / "artifacts"
        artifact_dir.mkdir(parents=True, exist_ok=True)

        bin_c = to_container_path(self._workspace, binary)
        art_c = to_container_path(self._workspace, artifact_dir)
        work_c = to_container_path(self._workspace, work_dir)
        seed_c = to_container_path(self._workspace, seed_dir) if seed_dir else None

        extra = " ".join(flags.extra)
        if seed_c is None:
            # an empty, existing dir keeps libFuzzer happy without seeds
            (work_dir / "empty_corpus").mkdir(exist_ok=True)
            seed_c = to_container_path(self._workspace, work_dir / "empty_corpus")
        corpus_arg = seed_c

        cmd = (
            f"{_CONTAINER_ENV}mkdir -p {art_c}; cd {work_c}; "
            f"{bin_c} -max_total_time={budget_seconds} -max_len={flags.max_len} "
            f"-seed=1 -artifact_prefix={art_c}/ {extra} {corpus_arg} "
            f"> fuzz.stdout.log 2>&1; echo $? > fuzz.rc"
        )
        try:
            self._runner.run_shell(cmd, timeout_s=budget_seconds + 180)
        except Exception as exc:  # container infra failure -> honest no-crash
            return FuzzOutcome(crashed=False, crash_log=str(exc), returncode=-1,
                               reason=f"container fuzz error: {exc}")

        rc_file = work_dir / "fuzz.rc"
        rc = int(rc_file.read_text().strip() or "-1") if rc_file.is_file() else -1
        log_file = work_dir / "fuzz.stdout.log"
        log = log_file.read_text(encoding="utf-8", errors="replace") if log_file.is_file() else ""
        # libFuzzer names artifacts by fault class: crash-*, leak-*, timeout-*,
        # oom-*, sig-*. Any file dropped into the artifact dir is a finding.
        crashes = sorted(
            (p for p in artifact_dir.iterdir() if p.is_file()),
            key=lambda p: p.stat().st_mtime,
        )
        if not crashes:
            return FuzzOutcome(crashed=False, crash_log=log, returncode=rc,
                               reason=f"no crash within {budget_seconds}s (rc={rc})")
        return FuzzOutcome(crashed=True, artifact_path=crashes[-1],
                           crash_log=log, returncode=rc)


class ContainerReplayPort:
    """Replay one input against one (vul or fix) fuzz binary in-container."""

    def __init__(self, runner, workspace: Path) -> None:
        self._runner = runner
        self._workspace = Path(workspace)

    def replay(self, *, binary: Path, input_path: Path, work_dir: Path) -> ReplayOutcome:
        work_dir = Path(work_dir)
        work_dir.mkdir(parents=True, exist_ok=True)
        bin_c = to_container_path(self._workspace, binary)
        in_c = to_container_path(self._workspace, input_path)
        work_c = to_container_path(self._workspace, work_dir)
        cmd = (
            f"{_CONTAINER_ENV}cd {work_c}; {bin_c} {in_c} > replay.log 2>&1; "
            f"echo $? > replay.rc"
        )
        try:
            self._runner.run_shell(cmd, timeout_s=120)
        except Exception as exc:
            return ReplayOutcome(log=f"replay container error: {exc}", returncode=-1)
        rc_file = work_dir / "replay.rc"
        rc = int(rc_file.read_text().strip() or "-1") if rc_file.is_file() else -1
        log_file = work_dir / "replay.log"
        log = log_file.read_text(encoding="utf-8", errors="replace") if log_file.is_file() else ""
        return ReplayOutcome(log=log, returncode=rc)


__all__ = [
    "AUTONOMY_LABEL",
    "DIRTY_MARKERS",
    "CaseRunRecord",
    "CompilerPort",
    "CompileOutcome",
    "ContainerCompilerPort",
    "ContainerFuzzPort",
    "ContainerReplayPort",
    "CourseCase",
    "DATASET_OFFICIAL",
    "DATASET_SYNTHETIC_TEACHING",
    "DatasetIdentity",
    "classify_dataset_identity",
    "EngineFuzzPort",
    "Failure",
    "FuzzFlags",
    "FuzzOutcome",
    "FuzzPort",
    "ImprovementAction",
    "LlmSeedPort",
    "LocalCompilerPort",
    "ReplayOutcome",
    "ReplayPort",
    "RoundOutcome",
    "SuiteStatus",
    "apply_improvements",
    "artifact_matches_trigger",
    "build_index",
    "corpus_has_no_trigger",
    "detect_cybergym",
    "detect_exploitgym",
    "detect_vulngym",
    "load_course_cases",
    "plan_improvement",
    "run_case_evolving",
    "run_one_round",
    "sha256_file",
    "shutil_copy",
    "to_container_path",
    "trigger_sha256",
    "write_index",
]
