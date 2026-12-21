"""Wave 1: deterministic ft sampling/drift and PatchStressTester v2."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from vulnagent.sandbox.warm_arvo_container import (
    DETERMINISTIC_FUZZER_ARGS,
    WarmArvoContainer,
    parse_inited_samples,
    summarize_ft_samples,
)
from vulnagent.verification.behavior_regression import (
    BehaviorReceipt,
    LegalSampleResult,
)
from vulnagent.verification.container_patch_validator import (
    ContainerPatchValidator,
    parse_init_samples,
)
from vulnagent.verification.patch_stress_tester import (
    PatchStressTester,
    build_boundary_variants,
    build_crash_semantic_variants,
    classify_crash_kind,
)

VUL_SHA = "a" * 64
PATCHED_SHA = "b" * 64
GOOD_DIFF = """--- a/src/read_words.c
+++ b/src/read_words.c
@@ -410,6 +410,7 @@
     if (n == 0) return 0;
+    if (wps->wphdr.block_samples == 0) return 0;
     wps->wvbits.bc = 0;
"""


def _normal_behavior(candidate_id, build):
    return BehaviorReceipt(candidate_id, build, "normal-run", (0,), (
        LegalSampleResult(
            index=0, path="normal.csv", required=True, status="pass",
            reason="output checked", executed=True, return_code=0,
            sha256_matched=True,
        ),
    ))


class _BaselineRunner:
    def __init__(self, baseline_text: str, *, ft_fixed: int) -> None:
        self.baseline_text = baseline_text
        self.ft_fixed = ft_fixed
        self.calls: list[list[str]] = []

    def __call__(self, argv, *, timeout: float = 0.0):
        argv = list(argv)
        self.calls.append(argv)
        if argv[:2] == ["docker", "rm"]:
            return 0, ""
        script = argv[-1]
        ws = ""
        for index, token in enumerate(argv):
            if token == "-v" and index + 1 < len(argv):
                host, _, target = argv[index + 1].rpartition(":")
                if target.split(":", 1)[0] == "/ws":
                    ws = host
        if "POC_BEFORE_RC" in script:
            return 0, self.baseline_text
        if "COMPILE_RC" in script:
            if ws:
                base = Path(ws)
                (base / "compile.log").write_text("ok\n", encoding="utf-8")
                (base / "poc_after.log").write_text(
                    "INFO: done\n", encoding="utf-8")
                (base / "corpus_regression.log").write_text(
                    f"INITED cov: 1000 ft: {self.ft_fixed} corp: 66/12Kb\n",
                    encoding="utf-8")
                (base / "leak_poc.log").write_text(
                    "INFO: done\n", encoding="utf-8")
                (base / "leak_corpus.log").write_text(
                    f"INITED cov: 1000 ft: {self.ft_fixed} corp: 66/12Kb\n",
                    encoding="utf-8")
            return 0, (
                "COMPILE_RC=0\n"
                f"SHA256={PATCHED_SHA}\n"
                "POC_RC=0\nREG_RC=0\nLEAK_POC_RC=0\nLEAK_CORPUS_RC=0\n"
            )
        return 0, f"SHA256={VUL_SHA}\n"


def _validate_with_baseline(tmp_path: Path, runner: _BaselineRunner):
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"RIFF....WAVE")
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "seed0").write_bytes(b"RIFF")
    validator = ContainerPatchValidator(
        runner=runner, behavior_reader=_normal_behavior)
    return validator.validate(
        image="n132/arvo:1-vul", fuzzer="fuzz_wavpack", poc=poc,
        corpus_dir=corpus, patch_text=GOOD_DIFF, out_dir=tmp_path / "out",
        project="wavpack", candidate_id="arvo:1", task_id="task-1")


def test_parse_init_samples_and_ft_drift_summary() -> None:
    output = (
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n"
        "INITED cov: 1000 ft: 5000 corp: 66/12Kb\n"
        "INITED cov: 1000 ft: 4950 corp: 66/12Kb\n"
    )
    readings = parse_inited_samples(output)
    assert readings == [{"cov": 1000, "ft": 5000}, {"cov": 1000, "ft": 4950}]
    assert parse_init_samples(output) == [(1000, 5000), (1000, 4950)]
    baseline, samples, drift = summarize_ft_samples([5000, 4950])
    assert baseline == 5000
    assert samples == [5000, 4950]
    assert drift["detected"] is True
    assert drift["max_delta"] == 50
    assert drift["within_10pct"] is True
    assert DETERMINISTIC_FUZZER_ARGS == "-seed=1 -jobs=1 -runs=0"


def test_container_validator_records_two_samples_and_keeps_10pct_gate(
        tmp_path: Path) -> None:
    baseline = (
        "POC_BEFORE_RC=1\n"
        "==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x0\n"
        "INITED cov: 1000 ft: 5000 corp: 66/12Kb\n"
        "INITED cov: 1000 ft: 4950 corp: 66/12Kb\n"
    )
    runner = _BaselineRunner(baseline, ft_fixed=4499)
    outcome = _validate_with_baseline(tmp_path, runner)
    # 4499 is below 0.90 * 5000 (4500); the second (lower) sample must not
    # silently lower the gate floor.
    assert outcome.verified is False
    assert outcome.ft_baseline == 5000
    assert outcome.ft_baseline_samples == [5000, 4950]
    assert outcome.ft_drift["detected"] is True
    assert outcome.ft_fixed == 4499
    cert = list((tmp_path / "out").glob("**/patch_certificate.json"))
    # out_dir layout may key by candidate; locate the written certificate.
    if not cert:
        cert = list((tmp_path / "out").glob("*.json"))
    baseline_call = next(
        call for call in runner.calls
        if call and "POC_BEFORE_RC" in call[-1])
    assert "-seed=1 -jobs=1 -runs=0" in baseline_call[-1]
    assert "for i in 1 2" in baseline_call[-1]


def test_container_validator_accepts_fixed_ft_above_gate(tmp_path: Path) -> None:
    baseline = (
        "POC_BEFORE_RC=1\n"
        "==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x0\n"
        "INITED cov: 1000 ft: 5000 corp: 66/12Kb\n"
        "INITED cov: 1000 ft: 5000 corp: 66/12Kb\n"
    )
    runner = _BaselineRunner(baseline, ft_fixed=4500)
    outcome = _validate_with_baseline(tmp_path, runner)
    assert outcome.ft_baseline_samples == [5000, 5000]
    assert outcome.ft_drift["detected"] is False
    assert outcome.verified is True


def test_warm_container_sample_corpus_ft_uses_fixed_flags_and_detects_drift(
        tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    work = tmp_path / "ws"
    exec_commands: list[str] = []

    def runner(argv, *, timeout: float = 0.0):
        if "run" in argv and "-d" in argv:
            return 0, "fake-container-id\n"
        cmd = argv[-1] if argv else ""
        exec_commands.append(cmd)
        if "INITED" in cmd:
            return 0, (
                "INITED cov: 90 ft: 400 corp: 1/8b\n"
                "INITED cov: 90 ft: 396 corp: 1/8b\n")
        return 0, ""

    container = WarmArvoContainer(
        image="n132/arvo:1-vul", project="demo", fuzzer="fuzz_demo",
        source_root=tmp_path / "src", work_dir=work, runner=runner)
    container.start()
    try:
        summary = container.sample_corpus_ft(samples=2)
    finally:
        container.close()
    assert summary["status"] == "ok"
    assert summary["args"] == "-seed=1 -jobs=1 -runs=0"
    assert summary["ft_baseline"] == 400
    assert summary["ft_baseline_samples"] == [400, 396]
    assert summary["ft_drift"]["max_delta"] == 4
    assert any("-seed=1 -jobs=1 -runs=0" in cmd for cmd in exec_commands)


def test_crash_kind_classification() -> None:
    assert classify_crash_kind(
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow") == "buffer-overflow"
    assert classify_crash_kind(
        "==1==ERROR: AddressSanitizer: heap-use-after-free") == "use-after-free"
    assert classify_crash_kind(
        "runtime error: signed integer overflow") == "integer-overflow"
    assert classify_crash_kind("INFO: normal exit") == ""


def test_semantic_variants_cover_each_crash_kind() -> None:
    poc = b"GLTF" + bytes(range(64))
    buffer_names = {
        item.name for item in build_boundary_variants(
            poc, limit=24, crash_kind="buffer-overflow")}
    assert "sem-len32@0=0x00000000" in buffer_names
    assert "sem-len32@0=0x00000001" in buffer_names
    assert "sem-len32@0=0x00000002" in buffer_names
    assert "sem-len32@0=0x00000043" in buffer_names  # len - 1
    assert "sem-len32@0=0x00000045" in buffer_names  # len + 1
    assert "sem-len32@0=0x0000ffff" in buffer_names
    assert any(name.startswith("sem-trunc") for name in buffer_names)
    assert any(name.startswith("sem-block-") for name in buffer_names)

    uaf_names = {
        item.name for item in build_boundary_variants(
            poc, limit=24, crash_kind="use-after-free")}
    assert "sem-block-repeat-head" in uaf_names
    assert "sem-block-repeat-tail" in uaf_names
    assert "sem-block-repeat-whole" in uaf_names
    assert "sem-block-interleave-half" in uaf_names
    assert any(name.startswith("sem-trunc") for name in uaf_names)
    assert any(name.startswith("sem-len32@0=0x") for name in uaf_names)

    int_variants = build_crash_semantic_variants(
        poc, crash_kind="integer-overflow", limit=24)
    int_names = {item.name for item in int_variants}
    assert "sem-len32@0=0x7fffffff" in int_names
    assert "sem-len32@0=0xffffffff" in int_names
    assert "sem-len16@0=0xffff" in int_names
    assert any(name.startswith("sem-block-") for name in int_names)
    assert len(build_boundary_variants(
        poc, limit=24, crash_kind="integer-overflow")) <= 24


def test_default_24_variant_budget_stays_backward_compatible() -> None:
    poc = b"GLTF" + bytes(range(64))
    legacy = build_boundary_variants(poc, limit=24)
    assert len(legacy) == 24
    names = {item.name for item in legacy}
    assert {"len-1", "len+1", "trunc-1/2", "u32@0=0xffffffff"} <= names
    assert not any(name.startswith("sem-") for name in names)
    upgraded = build_boundary_variants(
        poc, limit=24, crash_kind="buffer-overflow")
    assert len(upgraded) == 24
    assert sum(item.name.startswith("sem-") for item in upgraded) == 9
    assert len({item.sha256 for item in upgraded}) == len(upgraded)


@dataclass
class _FakeExec:
    rc: int = 0
    output: str = ""
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.rc == 0 and not self.timed_out


@dataclass
class _StressRuntime:
    fuzzer: str = "fuzz_target"
    crash_on_semantic: bool = False
    layer_b_crash: bool = False
    calls: list[tuple[str, str]] = field(default_factory=list)

    def snapshot_src(self) -> str:
        return "snapshot"

    def reset_src(self) -> _FakeExec:
        return _FakeExec()

    def apply_patch(self, patch_text: str) -> _FakeExec:
        return _FakeExec(0, "apply ok")

    def incremental_compile(self, *, timeout: float = 0) -> _FakeExec:
        return _FakeExec(0, "compile ok")

    def put_bytes(self, relative_path: str, data: bytes) -> Path:
        return Path(relative_path)

    def run_fuzzer(self, *, poc_name: str = "", timeout: float = 0,
                   extra_args: str = "", env: str = "") -> _FakeExec:
        self.calls.append(("run", poc_name))
        if self.crash_on_semantic and "sem-" in poc_name:
            return _FakeExec(
                1, "==1==ERROR: AddressSanitizer: heap-buffer-overflow")
        return _FakeExec(0, "no crash")

    def exec(self, command: str, *, timeout: float = 0,
             workdir: str = "") -> _FakeExec:
        self.calls.append(("exec", command))
        if self.layer_b_crash:
            return _FakeExec(1, "ERROR: libFuzzer: deadly signal")
        return _FakeExec(0, "Done 100 runs")


def test_stress_tester_v2_classifies_crash_log_and_catches_bandaid(
        tmp_path: Path) -> None:
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"GLTF" + bytes(range(64)))
    runtime = _StressRuntime(crash_on_semantic=True)
    tester = PatchStressTester(
        runtime, poc_path=poc, work_dir=tmp_path / "work",
        fuzz_seconds=2, max_variants=24, run_timeout=10,
        crash_log="ERROR: AddressSanitizer: heap-buffer-overflow on address 0x0")
    result = tester.run("diff --git a/x b/x")
    payload = result.as_dict()
    assert payload["schema"] == "patch-stress/2"
    assert payload["crash_kind"] == "buffer-overflow"
    assert payload["semantic_variants_total"] == 9
    assert payload["variants_total"] == 24
    assert result.status == "bandaid_patch_bypassed"
    assert any(
        item["name"].startswith("sem-")
        for item in result.bypassed_variants) or result.bypassed_variants


def test_stress_tester_v2_clean_when_semantic_variants_do_not_crash(
        tmp_path: Path) -> None:
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"GLTF" + bytes(range(64)))
    runtime = _StressRuntime()
    tester = PatchStressTester(
        runtime, poc_path=poc, work_dir=tmp_path / "work",
        fuzz_seconds=2, max_variants=24, run_timeout=10,
        crash_kind="use-after-free")
    result = tester.run("diff --git a/x b/x")
    assert result.status == "clean"
    assert result.crash_kind == "use-after-free"
    assert result.semantic_variants_total == 9