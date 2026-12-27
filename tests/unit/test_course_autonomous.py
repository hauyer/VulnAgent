"""Unit tests for the autonomous course runner (no docker / network / real model).

Fake compiler/fuzzer/replay ports plus a synthetic case directory prove the
discipline: trigger.bin never enters the corpus, the blind differential
pass/fail matrix is correct, and the self-evolution driver reacts to failure
reasons using project capabilities only.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from vulnagent.benchmark.course_autonomous import (
    CompileOutcome,
    CourseCase,
    Failure,
    FuzzFlags,
    FuzzOutcome,
    ReplayOutcome,
    apply_improvements,
    artifact_matches_trigger,
    build_index,
    corpus_has_no_trigger,
    detect_exploitgym,
    detect_vulngym,
    load_course_cases,
    plan_improvement,
    run_case_evolving,
    run_one_round,
    write_index,
)


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class FakeCompiler:
    """Compiles by writing a marker binary; records which sources were built."""

    def __init__(self, vuln_ok: bool = True, fix_ok: bool = True) -> None:
        self.vuln_ok = vuln_ok
        self.fix_ok = fix_ok
        self.built: list[Path] = []

    def compile_fuzz_target(self, *, source: Path, output_dir: Path, kind: str) -> CompileOutcome:
        output_dir.mkdir(parents=True, exist_ok=True)
        self.built.append(source)
        is_vuln = source.name.startswith("vuln")
        ok = self.vuln_ok if is_vuln else self.fix_ok
        if not ok:
            return CompileOutcome(ok=False, reason="clang build failed", log="fake error")
        binary = output_dir / "target"
        binary.write_bytes(b"fake-binary")
        return CompileOutcome(ok=True, binary_path=binary)


class ScriptedFuzzer:
    """Returns queued outcomes per call; records every call config."""

    def __init__(self, outcomes: list[FuzzOutcome]) -> None:
        self._outcomes = list(outcomes)
        self.calls: list[dict] = []

    def blind_fuzz(self, *, binary, seed_dir, budget_seconds, work_dir, flags):
        self.calls.append(
            {"budget": budget_seconds, "seed_dir": seed_dir, "flags": flags}
        )
        return self._outcomes.pop(0) if self._outcomes else FuzzOutcome(
            crashed=False, reason="no crash"
        )


class FakeReplayer:
    """vuln side crashes unless told otherwise; fix side dirty unless told clean."""

    def __init__(self, *, vuln_crashes: bool = True, fix_clean: bool = True) -> None:
        self.vuln_crashes = vuln_crashes
        self.fix_clean = fix_clean

    def replay(self, *, binary, input_path, work_dir):
        if "vuln_build" in str(binary):
            if not self.vuln_crashes:
                return ReplayOutcome(log="normal exit", returncode=0)
            return ReplayOutcome(
                log="ERROR: AddressSanitizer: heap-buffer-overflow on address",
                returncode=1,
            )
        if self.fix_clean:
            return ReplayOutcome(log="clean run, no sanitizer report", returncode=0)
        return ReplayOutcome(
            log="ERROR: AddressSanitizer: heap-buffer-overflow on address",
            returncode=1,
        )


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


SIG = "heap-buffer-overflow"


def _make_case(root: Path, *, case_id: str = "c_test", kind: str = "c",
               expected_signature: str = SIG, trigger: bytes = b"TRIGGER-ANSWER") -> CourseCase:
    cdir = root / case_id
    cdir.mkdir(parents=True, exist_ok=True)
    (cdir / "vuln.c").write_text("int LLVMFuzzerTestOneInput(const uint8_t*d,size_t s){return 0;}", encoding="utf-8")
    (cdir / "fix.c").write_text("int LLVMFuzzerTestOneInput(const uint8_t*d,size_t s){return 0;}", encoding="utf-8")
    (cdir / "trigger.bin").write_bytes(trigger)
    meta = {
        "case_id": case_id,
        "cwe_id": "CWE-119",
        "title": "fake",
        "family": "test",
        "severity": "critical",
        "kind": kind,
        "expected_signature": expected_signature,
    }
    (cdir / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    return CourseCase(
        case_id=case_id, cwe_id="CWE-119", title="fake", family="test",
        severity="critical", kind=kind, expected_signature=expected_signature,
        root=cdir,
    )


def _crash_outcome(work_dir: Path, signature: str = SIG) -> FuzzOutcome:
    art_dir = work_dir / "artifacts"
    art_dir.mkdir(parents=True, exist_ok=True)
    art = art_dir / "crash-abcdef"
    art.write_bytes(b"discovered-crash-input")
    return FuzzOutcome(
        crashed=True,
        artifact_path=art,
        crash_log=f"ERROR: AddressSanitizer: {signature} on address 0x...",
        returncode=1,
    )


def _nocrash_outcome() -> FuzzOutcome:
    return FuzzOutcome(crashed=False, crash_log="INITED cov:10 corp:1/2b", returncode=0)


# ---------------------------------------------------------------------------
# Isolation
# ---------------------------------------------------------------------------


def test_trigger_bytes_never_count_as_clean(tmp_path: Path) -> None:
    case = _make_case(tmp_path)
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    # corpus starts empty -> clean
    assert corpus_has_no_trigger(corpus, case.trigger_path) is True
    # a file byte-identical to trigger leaks -> not clean
    (corpus / "seed_01").write_bytes(case.trigger_path.read_bytes())
    assert corpus_has_no_trigger(corpus, case.trigger_path) is False
    # a different seed is fine
    (corpus / "seed_01").write_bytes(b"random-seed")
    assert corpus_has_no_trigger(corpus, case.trigger_path) is True
    # artifact comparison helper
    art = tmp_path / "art.bin"
    art.write_bytes(case.trigger_path.read_bytes())
    assert artifact_matches_trigger(art, case.trigger_path) is True


def test_trigger_bin_filename_in_corpus_rejected(tmp_path: Path) -> None:
    case = _make_case(tmp_path)
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "trigger.bin").write_bytes(b"x")
    assert corpus_has_no_trigger(corpus, case.trigger_path) is False


# ---------------------------------------------------------------------------
# Differential pipeline
# ---------------------------------------------------------------------------


def test_pass_when_blind_crash_matches_and_fix_clean(tmp_path: Path) -> None:
    case = _make_case(tmp_path)
    fuzzer = ScriptedFuzzer([_crash_outcome(tmp_path / "fuzz")])
    outcome = run_one_round(
        case,
        round_index=0,
        work_dir=tmp_path / "round0",
        compiler=FakeCompiler(),
        fuzzer=fuzzer,
        replayer=FakeReplayer(),
        budget_seconds=30,
        flags=FuzzFlags(),
        seed_dir=None,
    )
    assert outcome.passed is True
    assert outcome.failure_reason == ""
    assert outcome.input_sha256 == hashlib.sha256(b"discovered-crash-input").hexdigest()
    # corpus used by the fuzzer must not contain trigger bytes
    assert fuzzer.calls[0]["seed_dir"] is None or corpus_has_no_trigger(
        fuzzer.calls[0]["seed_dir"], case.trigger_path
    )


def test_fail_when_fix_still_crashes(tmp_path: Path) -> None:
    case = _make_case(tmp_path)
    outcome = run_one_round(
        case,
        round_index=0,
        work_dir=tmp_path / "round0",
        compiler=FakeCompiler(),
        fuzzer=ScriptedFuzzer([_crash_outcome(tmp_path / "fuzz")]),
        replayer=FakeReplayer(fix_clean=False),
        budget_seconds=30,
        flags=FuzzFlags(),
        seed_dir=None,
    )
    assert outcome.passed is False
    assert outcome.failure_reason == Failure.FIX_STILL_CRASHES


def test_fail_when_signature_mismatch(tmp_path: Path) -> None:
    case = _make_case(tmp_path, expected_signature="stack-buffer-overflow")
    outcome = run_one_round(
        case,
        round_index=0,
        work_dir=tmp_path / "round0",
        compiler=FakeCompiler(),
        fuzzer=ScriptedFuzzer([_crash_outcome(tmp_path / "fuzz", signature="heap-buffer-overflow")]),
        replayer=FakeReplayer(),
        budget_seconds=30,
        flags=FuzzFlags(),
        seed_dir=None,
    )
    assert outcome.failure_reason == Failure.SIGNATURE_MISMATCH


def test_fail_when_crash_unreproducible(tmp_path: Path) -> None:
    case = _make_case(tmp_path)
    outcome = run_one_round(
        case,
        round_index=0,
        work_dir=tmp_path / "round0",
        compiler=FakeCompiler(),
        fuzzer=ScriptedFuzzer([_crash_outcome(tmp_path / "fuzz")]),
        replayer=FakeReplayer(vuln_crashes=False),
        budget_seconds=30,
        flags=FuzzFlags(),
        seed_dir=None,
    )
    assert outcome.failure_reason == Failure.UNREPRODUCIBLE


def test_fail_when_no_crash_within_budget(tmp_path: Path) -> None:
    case = _make_case(tmp_path)
    outcome = run_one_round(
        case,
        round_index=0,
        work_dir=tmp_path / "round0",
        compiler=FakeCompiler(),
        fuzzer=ScriptedFuzzer([_nocrash_outcome()]),
        replayer=FakeReplayer(),
        budget_seconds=30,
        flags=FuzzFlags(),
        seed_dir=None,
    )
    assert outcome.failure_reason == Failure.NO_CRASH_TIMEOUT


def test_fail_when_compile_failed(tmp_path: Path) -> None:
    case = _make_case(tmp_path)
    outcome = run_one_round(
        case,
        round_index=0,
        work_dir=tmp_path / "round0",
        compiler=FakeCompiler(vuln_ok=False),
        fuzzer=ScriptedFuzzer([_nocrash_outcome()]),
        replayer=FakeReplayer(),
        budget_seconds=30,
        flags=FuzzFlags(),
        seed_dir=None,
    )
    assert outcome.failure_reason == Failure.COMPILE_FAILED


# ---------------------------------------------------------------------------
# Self-evolution driver
# ---------------------------------------------------------------------------


def test_plan_improvement_maps_failure_reasons() -> None:
    nocrash = type("O", (), {"failure_reason": Failure.NO_CRASH_TIMEOUT,
                             "flags": FuzzFlags(max_len=256)})()
    kinds = {a.kind for a in plan_improvement(nocrash)}
    assert {"increase_budget", "enable_value_profile", "widen_max_len",
            "llm_structured_seeds"} <= kinds

    sig = type("O", (), {"failure_reason": Failure.SIGNATURE_MISMATCH,
                         "flags": FuzzFlags()})()
    assert "continue_fuzzing" in {a.kind for a in plan_improvement(sig)}


def test_evolution_retries_and_eventually_passes(tmp_path: Path) -> None:
    case = _make_case(tmp_path)
    # round 1: no crash; round 2: crash
    fuzzer = ScriptedFuzzer([_nocrash_outcome(), _crash_outcome(tmp_path / "fuzz2")])
    llm_seeds = [b"seed-one", b"seed-two"]

    def llm_seed_fn(_case, n):
        return llm_seeds

    record = run_case_evolving(
        case,
        out_dir=tmp_path / "runs",
        compiler=FakeCompiler(),
        fuzzer=fuzzer,
        replayer=FakeReplayer(),
        budget_seconds=30,
        max_rounds=3,
        llm_seed_fn=llm_seed_fn,
    )
    assert record.passed is True
    assert len(record.rounds) == 2
    assert record.rounds[0].failure_reason == Failure.NO_CRASH_TIMEOUT
    # second round ran with increased budget
    assert fuzzer.calls[1]["budget"] > fuzzer.calls[0]["budget"]
    # LLM seeds were written into the runner-owned corpus
    corpus_files = list((tmp_path / "runs" / case.case_id).rglob("llm_seed_*"))
    assert corpus_files, "LLM seeds should have been written into corpus"
    # and the trigger itself must never be there
    corpus_dir = tmp_path / "runs" / case.case_id
    assert corpus_has_no_trigger(corpus_dir, case.trigger_path) is True


def test_evolution_stops_after_max_rounds(tmp_path: Path) -> None:
    case = _make_case(tmp_path)
    fuzzer = ScriptedFuzzer([_nocrash_outcome()])  # always no crash
    record = run_case_evolving(
        case,
        out_dir=tmp_path / "runs",
        compiler=FakeCompiler(),
        fuzzer=fuzzer,
        replayer=FakeReplayer(),
        budget_seconds=20,
        max_rounds=3,
        llm_seed_fn=None,
    )
    assert record.passed is False
    assert record.failure_reason == Failure.NO_CRASH_TIMEOUT
    assert len(record.rounds) == 3


def test_apply_improvements_writes_llm_seeds(tmp_path: Path) -> None:
    case = _make_case(tmp_path)
    corpus = tmp_path / "corpus"
    actions = plan_improvement(
        type("O", (), {"failure_reason": Failure.NO_CRASH_TIMEOUT,
                        "flags": FuzzFlags(max_len=64)})()
    )
    budget, flags, notes = apply_improvements(
        actions,
        budget_seconds=60,
        flags=FuzzFlags(max_len=64),
        corpus_dir=corpus,
        case=case,
        llm_seed_fn=lambda _c, _n: [b"aabb", b"ccdd"],
    )
    assert budget == 90
    assert flags.max_len == 128
    assert any("-use_value_profile=1" in f for f in flags.extra)
    assert any("wrote 2 LLM seeds" in n for n in notes)
    names = sorted(p.name for p in corpus.iterdir())
    assert "llm_seed_00" in names and "llm_seed_01" in names
    assert "edge_ff" in names  # generic boundary seeds also written


# ---------------------------------------------------------------------------
# Index aggregation + suite detection
# ---------------------------------------------------------------------------


def test_index_counts_pass_fail(tmp_path: Path) -> None:
    from vulnagent.benchmark.course_autonomous import CaseRunRecord

    r1 = CaseRunRecord(case_id="a", run_id="r1", passed=True)
    r2 = CaseRunRecord(case_id="b", run_id="r2", passed=False,
                       failure_reason=Failure.NO_CRASH_TIMEOUT)
    r3 = CaseRunRecord(case_id="c", run_id="r3", passed=False,
                       failure_reason=Failure.FIX_STILL_CRASHES)
    index = build_index([r1, r2, r3], suites=[], model_provider="ollama",
                        model_name="qwen2.5:7b")
    assert index["total"] == 3
    assert index["passed"] == 1
    assert index["failure_counts"][Failure.NO_CRASH_TIMEOUT] == 1
    write_index(tmp_path / "out", index)
    assert (tmp_path / "out" / "index.json").is_file()
    assert (tmp_path / "out" / "index.md").is_file()
    text = (tmp_path / "out" / "index.md").read_text(encoding="utf-8")
    assert "autonomous_blind_fuzz" in text


def test_vulngym_skipped_when_vendor_missing(tmp_path: Path) -> None:
    status = detect_vulngym(tmp_path)
    assert status.state == "skipped"
    assert status.reason == Failure.VENDOR_MISSING

    (tmp_path / "vendor" / "VulnGym").mkdir(parents=True)
    assert detect_vulngym(tmp_path).state == "ready"


def test_exploitgym_blocked_or_skipped(tmp_path: Path) -> None:
    # no manifest
    assert detect_exploitgym(tmp_path).reason == Failure.MANIFEST_MISSING
    (tmp_path / "benchmarks" / "exploitgym").mkdir(parents=True)
    (tmp_path / "benchmarks" / "exploitgym" / "manifest.json").write_text("{}", encoding="utf-8")
    # manifest present, source missing
    assert detect_exploitgym(tmp_path).reason == Failure.SOURCE_MISSING
    (tmp_path / "third_party" / "exploitgym").mkdir(parents=True)
    # source present: Flag capture is blocked by research boundary
    status = detect_exploitgym(tmp_path)
    assert status.state == "blocked"
    assert status.reason == Failure.BLOCKED_BOUNDARY


def test_load_course_cases_parses_meta(tmp_path: Path) -> None:
    _make_case(tmp_path, case_id="c_alpha")
    _make_case(tmp_path, case_id="c_beta")
    cases = load_course_cases(tmp_path)
    assert [c.case_id for c in cases] == ["c_alpha", "c_beta"]
    assert cases[0].expected_signature == SIG


# ---------------------------------------------------------------------------
# Container backend ports (fake docker runner; no real docker here)
# ---------------------------------------------------------------------------


class FakeDockerRunner:
    """Records commands and lets the test script file-side effects."""

    def __init__(self) -> None:
        self.commands: list[str] = []

    def run_shell(self, inner_cmd: str, timeout_s: int = 3600):
        self.commands.append(inner_cmd)
        # no real execution; tests write the expected artifacts themselves
        return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()


def test_to_container_path(tmp_path: Path) -> None:
    from vulnagent.benchmark.course_autonomous import to_container_path

    ws = tmp_path / "ws"
    (ws / "round-0" / "vuln_build").mkdir(parents=True)
    p = ws / "round-0" / "vuln_build" / "target"
    assert to_container_path(ws, p) == "/workspace/round-0/vuln_build/target"


def test_container_compiler_issues_clang_command(tmp_path: Path) -> None:
    from vulnagent.benchmark.course_autonomous import ContainerCompilerPort

    ws = tmp_path / "ws"
    out = ws / "round-0" / "vuln_build"
    out.mkdir(parents=True)
    src = ws / "round-0" / "vuln.c"
    src.write_text("x", encoding="utf-8")
    runner = FakeDockerRunner()
    port = ContainerCompilerPort(runner, ws)
    # simulate the container compile succeeding
    (out / "compile.rc").write_text("0\n", encoding="utf-8")
    (out / "target").write_bytes(b"binary")
    res = port.compile_fuzz_target(source=src, output_dir=out, kind="c")
    assert res.ok is True
    cmd = runner.commands[-1]
    assert "clang-18" in cmd
    assert "-fsanitize=fuzzer,address,undefined" in cmd
    # cpp case uses clang++
    runner2 = FakeDockerRunner()
    port2 = ContainerCompilerPort(runner2, ws)
    (out / "compile.rc").write_text("0\n", encoding="utf-8")
    res2 = port2.compile_fuzz_target(source=src, output_dir=out, kind="cpp")
    assert "clang++-18" in runner2.commands[-1]
    assert "-std=c++17" in runner2.commands[-1]


def test_container_fuzz_detects_crash_artifact(tmp_path: Path) -> None:
    from vulnagent.benchmark.course_autonomous import ContainerFuzzPort, FuzzFlags

    ws = tmp_path / "ws"
    work = ws / "round-0" / "fuzz"
    work.mkdir(parents=True)
    runner = FakeDockerRunner()
    port = ContainerFuzzPort(runner, ws)
    # no crash first
    (work / "fuzz.rc").write_text("0\n", encoding="utf-8")
    (work / "fuzz.stdout.log").write_text("INITED cov:10", encoding="utf-8")
    out1 = port.blind_fuzz(
        binary=ws / "vuln_build" / "target", seed_dir=None,
        budget_seconds=30, work_dir=work, flags=FuzzFlags(),
    )
    assert out1.crashed is False
    assert "-max_total_time=30" in runner.commands[-1]

    # now a crash appears in artifacts/
    (work / "artifacts" / "crash-123456").parent.mkdir(parents=True, exist_ok=True)
    (work / "artifacts" / "crash-123456").write_bytes(b"boom")
    (work / "fuzz.rc").write_text("1\n", encoding="utf-8")
    (work / "fuzz.stdout.log").write_text(
        "ERROR: AddressSanitizer: heap-buffer-overflow on address", encoding="utf-8")
    out2 = port.blind_fuzz(
        binary=ws / "vuln_build" / "target", seed_dir=None,
        budget_seconds=30, work_dir=work, flags=FuzzFlags(max_len=128, extra=("-use_value_profile=1",)),
    )
    assert out2.crashed is True
    assert out2.artifact_path is not None
    assert "use_value_profile=1" in runner.commands[-1]
    assert "max_len=128" in runner.commands[-1]


def test_container_replay_parses_rc_and_dirty(tmp_path: Path) -> None:
    from vulnagent.benchmark.course_autonomous import ContainerReplayPort

    ws = tmp_path / "ws"
    work = ws / "round-0" / "replay_fix"
    work.mkdir(parents=True)
    runner = FakeDockerRunner()
    port = ContainerReplayPort(runner, ws)
    (work / "replay.rc").write_text("0\n", encoding="utf-8")
    (work / "replay.log").write_text("clean run", encoding="utf-8")
    clean = port.replay(binary=ws / "fix_build" / "target",
                        input_path=ws / "crash.bin", work_dir=work)
    assert clean.returncode == 0
    assert clean.dirty is False

    (work / "replay.rc").write_text("1\n", encoding="utf-8")
    (work / "replay.log").write_text("ERROR: AddressSanitizer: heap-buffer-overflow",
                                     encoding="utf-8")
    dirty = port.replay(binary=ws / "fix_build" / "target",
                        input_path=ws / "crash.bin", work_dir=work)
    assert dirty.returncode == 1
    assert dirty.dirty is True


def test_container_fuzz_detects_leak_artifact(tmp_path: Path) -> None:
    """libFuzzer names LSan artifacts ``leak-*``; they must count as a finding."""
    from vulnagent.benchmark.course_autonomous import ContainerFuzzPort, FuzzFlags

    ws = tmp_path / "ws"
    work = ws / "round-0" / "fuzz"
    work.mkdir(parents=True)
    port = ContainerFuzzPort(FakeDockerRunner(), ws)
    (work / "artifacts" / "leak-abcd1234").parent.mkdir(parents=True, exist_ok=True)
    (work / "artifacts" / "leak-abcd1234").write_bytes(b"\xff")
    (work / "fuzz.rc").write_text("23\n", encoding="utf-8")
    (work / "fuzz.stdout.log").write_text(
        "ERROR: LeakSanitizer: detected memory leaks\nSUMMARY: AddressSanitizer: leaked",
        encoding="utf-8",
    )
    out = port.blind_fuzz(
        binary=ws / "vuln_build" / "target", seed_dir=None,
        budget_seconds=30, work_dir=work, flags=FuzzFlags(),
    )
    assert out.crashed is True
    assert out.artifact_path is not None
    assert out.artifact_path.name.startswith("leak-")
    assert "LeakSanitizer" in out.crash_log


def test_boundary_seeds_generic_and_no_trigger(tmp_path: Path) -> None:
    """no_crash_timeout evolution writes generic boundary seeds, never trigger bytes."""
    case = _make_case(tmp_path, case_id="c_leak", expected_signature="LeakSanitizer",
                      trigger=b"SECRET-TRIGGER-BYTES")
    corpus = tmp_path / "corpus"
    actions = plan_improvement(type(
        "R", (), {"failure_reason": Failure.NO_CRASH_TIMEOUT, "flags": FuzzFlags()}
    )())
    kinds = [a.kind for a in actions]
    assert "boundary_value_seeds" in kinds
    budget, flags, notes = apply_improvements(
        actions, budget_seconds=60, flags=FuzzFlags(), corpus_dir=corpus,
        case=case, llm_seed_fn=None,
    )
    files = {p.name: p.read_bytes() for p in corpus.iterdir()}
    assert "edge_ff" in files and files["edge_ff"] == b"\xff"
    assert "edge_00" in files
    # the trigger bytes must not appear verbatim in any seed
    assert all(b"SECRET-TRIGGER" not in data for data in files.values())
    assert corpus_has_no_trigger(corpus, case.trigger_path) is True
    assert any("boundary seeds" in n for n in notes)


def test_source_aware_llm_seed_prompt_includes_harness(tmp_path: Path) -> None:
    """signature_mismatch evolution turns on source-aware prompting; the harness
    source and expected signature reach the model, the trigger does not."""
    from vulnagent.benchmark.course_autonomous import LlmSeedPort

    case = _make_case(tmp_path, case_id="c_stack", expected_signature="stack-buffer-overflow",
                      trigger=b"ANSWER")
    case.vuln_source.write_text(
        "char frame[8]; for(i=0;i<len;i++) frame[i]=data[2+i];", encoding="utf-8")
    seen: dict[str, str] = {}

    def fake_generate(prompt: str) -> str:
        seen["prompt"] = prompt
        return "deadbeef\n09004141\n"

    port = LlmSeedPort(fake_generate)
    # simulate the driver flipping the flag on signature mismatch
    actions = plan_improvement(type(
        "R", (), {"failure_reason": Failure.SIGNATURE_MISMATCH, "flags": FuzzFlags()}
    )())
    assert "source_aware_llm_seeds" in [a.kind for a in actions]
    corpus = tmp_path / "corpus"
    apply_improvements(
        actions, budget_seconds=60, flags=FuzzFlags(), corpus_dir=corpus,
        case=case, llm_seed_fn=port,
    )
    prompt = seen["prompt"]
    assert "stack-buffer-overflow" in prompt
    assert "frame[8]" in prompt or "frame[i]" in prompt
    assert "ANSWER" not in prompt  # trigger bytes never shown to the model
    # parsed hex seeds land in the corpus
    assert (corpus / "llm_seed_00").is_file()
    assert (corpus / "llm_seed_01").read_bytes() == bytes.fromhex("09004141")


def test_source_constant_seeds_c121_shape(tmp_path: Path) -> None:
    """c121-style harness: char frame[8] + uint16 little-endian prefix.

    The generator must produce a len=9 (N+1) seed with body >= 9 bytes so the
    guarded reads stay in-bounds and the frame[8] stack write OOB fires —
    without reading the trigger.
    """
    from vulnagent.benchmark.course_autonomous import (
        detect_length_prefix_width,
        extract_buffer_constants,
        source_constant_boundary_seeds,
    )

    src = (
        "volatile uint16_t len = (uint16_t)(data[0] | (data[1] << 8));\n"
        "char frame[8];\n"
        "for (size_t i = 0; i < len; i++)\n"
        "    frame[i] = (char)((size >= 2 + i) ? data[2 + i] : 0);\n"
    )
    assert extract_buffer_constants(src) == [8]
    assert detect_length_prefix_width(src) == 2

    case = _make_case(tmp_path, case_id="c_stack2", expected_signature="stack-buffer-overflow",
                      trigger=b"SECRET")
    case.vuln_source.write_text(src, encoding="utf-8")
    seeds = source_constant_boundary_seeds(case)
    assert seeds, "generator must derive seeds"
    # find the N+1 seed for N=8: prefix 09 00, body length = 9+2 = 11
    len9 = [d for d in seeds.values() if d[:2] == b"\x09\x00"]
    assert len9, "must include len=9 little-endian prefix"
    assert len9[0] == b"\x09\x00" + b"A" * 11
    # total size = 2 + 11 = 13 >= 2 + 8 = 10  -> guarded reads in-bounds at i=8
    assert len(len9[0]) >= 12
    # generic: another buffer size works too
    src16 = "char buf[16]; for(i=0;i<(data[0]|data[1]<<8);i++) buf[i]=data[i];\n"
    case16 = _make_case(tmp_path, case_id="c_buf16", expected_signature="stack-buffer-overflow",
                        trigger=b"SECRET")
    case16.vuln_source.write_text(src16, encoding="utf-8")
    seeds16 = source_constant_boundary_seeds(case16)
    assert any(d[:2] == b"\x11\x00" for d in seeds16.values()), "N=17 (16+1) variant required"
    # trigger bytes must never appear
    assert all(b"SECRET" not in d for d in seeds.values())


def test_source_constant_action_applies_on_signature_mismatch(tmp_path: Path) -> None:
    """The evolution driver writes derived seeds into the corpus on signature mismatch."""
    case = _make_case(tmp_path, case_id="c_stack3", expected_signature="stack-buffer-overflow",
                      trigger=b"ANSWER")
    case.vuln_source.write_text(
        "uint16_t len = data[0] | data[1] << 8; char frame[8];\n"
        "for (i=0;i<len;i++) frame[i] = (size>=2+i)?data[2+i]:0;\n",
        encoding="utf-8",
    )
    actions = plan_improvement(type(
        "R", (), {"failure_reason": Failure.SIGNATURE_MISMATCH, "flags": FuzzFlags()}
    )())
    assert "source_constant_boundary_seeds" in [a.kind for a in actions]
    corpus = tmp_path / "corpus"
    _, _, notes = apply_improvements(
        actions, budget_seconds=60, flags=FuzzFlags(), corpus_dir=corpus,
        case=case, llm_seed_fn=None,
    )
    assert any("source-constant boundary seeds" in n for n in notes)
    assert corpus_has_no_trigger(corpus, case.trigger_path) is True
    names = {p.name for p in corpus.iterdir()}
    assert any(n.startswith("buf8_len009") for n in names)
