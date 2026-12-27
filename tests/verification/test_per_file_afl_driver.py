from __future__ import annotations

from vulnagent.sandbox.warm_arvo_container import parse_driver_mode
from vulnagent.verification.behavior_producer import BehaviorProducer
from vulnagent.verification.container_patch_validator import (
    coverage_gate_mode_for_behavior,
)


def test_parse_driver_mode_requires_libfuzzer_proof() -> None:
    assert parse_driver_mode("INFO: Running with entropic -seed=1\n-runs=0") == "libfuzzer"
    assert parse_driver_mode("00000000004012a0 T LLVMFuzzerRunDriver") == "libfuzzer"
    assert parse_driver_mode("usage: fuzz_ndpi_reader [file]") == "per_file_afl"
    assert parse_driver_mode("") == "per_file_afl"


def test_warm_container_driver_probe_fails_closed() -> None:
    from vulnagent.sandbox.warm_arvo_container import WarmArvoContainer

    container = object.__new__(WarmArvoContainer)
    container.fuzzer = "fuzzer"

    def _raise(*args, **kwargs):
        raise RuntimeError("probe failed")

    container.exec = _raise  # type: ignore[method-assign]
    assert container.detect_driver_mode() == "per_file_afl"
    assert container.driver_mode == "per_file_afl"


def test_validator_coverage_gate_projection() -> None:
    assert coverage_gate_mode_for_behavior(
        {"driver_mode": "per_file_afl", "functional_validation": True}
    ) == "per_file_behavior_suite"
    assert coverage_gate_mode_for_behavior(
        {"functional_validation": True}
    ) == "libfuzzer_coverage_suite"
    assert coverage_gate_mode_for_behavior(
        {"driver_mode": "per_file_afl", "functional_validation": False}
    ) == "unavailable"
    assert coverage_gate_mode_for_behavior(None) == "unavailable"


def test_behavior_producer_driver_mode_is_explicit(tmp_path) -> None:
    def runner(path, timeout):  # pragma: no cover - construction only
        raise AssertionError("not executed")

    default = BehaviorProducer(tmp_path, producer_id="p", runner_fn=runner)
    assert default.driver_mode == "libfuzzer"
    per_file = BehaviorProducer(
        tmp_path, producer_id="p", runner_fn=runner,
        driver_mode="per_file_afl")
    assert per_file.driver_mode == "per_file_afl"


def test_per_file_afl_stress_run_skips_layer_b(tmp_path) -> None:
    from vulnagent.verification.patch_stress_tester import PatchStressTester

    class FakeRuntime:
        driver_mode = "per_file_afl"

        def __init__(self) -> None:
            self.corpus_dir_used = False
            self.executed: list[str] = []

        def snapshot_src(self):
            return None

        def apply_patch(self, text):
            class R:
                ok = True
                output = ""
            return R()

        def incremental_compile(self, timeout):
            class R:
                rc = 0
                ok = True
                output = ""
            return R()

        def reset_src(self):
            return None

        def put_bytes(self, name, data):
            self.executed.append(name)

        def exec(self, cmd, timeout=None):
            if "-runs=" in str(cmd) or "corpus" in str(cmd):
                self.corpus_dir_used = True
            class R:
                rc = 0
                output = ""
                timed_out = False
                ok = True
            return R()

        def run_fuzzer(self, poc_name, timeout=None):
            class R:
                rc = 0
                output = "ok"
                timed_out = False
            return R()

    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"hello world")
    runtime = FakeRuntime()
    tester = PatchStressTester(
        runtime, poc_path=poc, work_dir=tmp_path / "stress", max_variants=4)
    result = tester.run("", apply_patch=True)
    assert result.layer_b["status"] == "skipped_non_libfuzzer_driver"
    assert result.variants_crashed == 0
    assert result.variants_total == 4
    assert result.original_poc_rc == 0
    assert result.status == "clean"
    assert runtime.corpus_dir_used is False


def test_per_file_afl_stress_crashing_variant_bypassed(tmp_path) -> None:
    from vulnagent.verification.patch_stress_tester import PatchStressTester

    class CrashRuntime:
        driver_mode = "per_file_afl"

        def snapshot_src(self):
            return None

        def apply_patch(self, text):
            class R:
                ok = True
                output = ""
            return R()

        def incremental_compile(self, timeout):
            class R:
                rc = 0
                ok = True
                output = ""
            return R()

        def reset_src(self):
            return None

        def put_bytes(self, name, data):
            pass

        def exec(self, cmd, timeout=None):
            class R:
                rc = 0
                output = ""
                timed_out = False
                ok = True
            return R()

        def run_fuzzer(self, poc_name, timeout=None):
            if poc_name == "stress_poc_original.bin":
                class R0:
                    rc = 0
                    output = "ok"
                    timed_out = False
                return R0()
            class R:
                rc = 1
                output = "ERROR: AddressSanitizer: heap-buffer-overflow"
                timed_out = False
            return R()

    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"payload")
    tester = PatchStressTester(
        CrashRuntime(), poc_path=poc, work_dir=tmp_path / "stress", max_variants=3)
    result = tester.run("", apply_patch=True)
    assert result.layer_b["status"] == "skipped_non_libfuzzer_driver"
    assert result.variants_crashed == 3
    assert result.status == "bandaid_patch_bypassed"
    def runner(path, timeout):  # pragma: no cover - construction only
        raise AssertionError("not executed")

    default = BehaviorProducer(tmp_path, producer_id="p", runner_fn=runner)
    assert default.driver_mode == "libfuzzer"
    per_file = BehaviorProducer(
        tmp_path, producer_id="p", runner_fn=runner,
        driver_mode="per_file_afl")
    assert per_file.driver_mode == "per_file_afl"


def test_receipt_driver_mode_roundtrip(tmp_path) -> None:
    from vulnagent.verification.behavior_regression import (
        BehaviorReceipt,
        LegalSampleResult,
    )

    receipt = BehaviorReceipt(
        candidate_id="c1", patched_build_sha256="a" * 64, run_id="r1",
        required_indices=(0,),
        results=(LegalSampleResult(index=0, path="s0", required=True, status="pass",
                          reason="ok", return_code=0),),
        task_id="t1", suite_sha256="b" * 64, producer_id="p",
        observation_manifest_sha256="c" * 64,
        driver_mode="per_file_afl",
    )
    assert receipt.as_dict()["driver_mode"] == "per_file_afl"
    legacy = BehaviorReceipt(
        candidate_id="c1", patched_build_sha256="a" * 64, run_id="r1",
        required_indices=(0,),
        results=(LegalSampleResult(index=0, path="s0", required=True, status="pass",
                          reason="ok", return_code=0),),
    )
    assert legacy.as_dict()["driver_mode"] == "libfuzzer"


def test_ft_not_collapsed_per_file_gate() -> None:
    import importlib.util
    from types import SimpleNamespace

    spec = importlib.util.spec_from_file_location(
        "run_patch_loop_ft", "experiments/run_patch_loop.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    per_file = SimpleNamespace(
        ft_baseline=None, ft_fixed=None,
        certificate={
            "driver_mode": "per_file_afl",
            "coverage_gate_mode": "per_file_behavior_suite",
            "baseline_confirmed": True,
            "regression_exit_code": 0,
            "new_crashes_on_fixed": False,
        })
    assert module.ft_not_collapsed(per_file) is True
    crashed = SimpleNamespace(
        ft_baseline=None, ft_fixed=None,
        certificate={
            "driver_mode": "per_file_afl",
            "coverage_gate_mode": "per_file_behavior_suite",
            "baseline_confirmed": True,
            "regression_exit_code": 0,
            "new_crashes_on_fixed": True,
        })
    assert module.ft_not_collapsed(crashed) is False
    libfuzzer = SimpleNamespace(
        ft_baseline=100, ft_fixed=100, certificate={"driver_mode": "libfuzzer"})
    assert module.ft_not_collapsed(libfuzzer) is True


def test_validator_per_file_end_to_end(tmp_path) -> None:
    """Full validate() with a fake runner proving per-file commands and gates."""
    import json

    from vulnagent.verification.container_patch_validator import (
        ContainerPatchValidator,
    )

    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"PCAP")
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "s0").write_bytes(b"seed0")
    (corpus / "s1").write_bytes(b"seed1")

    scripts: list[str] = []
    vul_sha = "a" * 64
    patched_sha = "b" * 64

    def runner(argv, *, timeout=0.0):
        argv = list(argv)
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
            scripts.append(script)
            return 0, (
                "POC_BEFORE_RC=1\n"
                "==7==ERROR: AddressSanitizer: heap-buffer-overflow\n"
            )
        if "COMPILE_RC" in script:
            scripts.append(script)
            if ws:
                base = __import__("pathlib").Path(ws)
                (base / "compile.log").write_text("ok\n", encoding="utf-8")
                (base / "poc_after.log").write_text("INFO: done\n", encoding="utf-8")
                (base / "corpus_regression.log").write_text("ok\n", encoding="utf-8")
                (base / "leak_poc.log").write_text("INFO: done\n", encoding="utf-8")
                (base / "leak_corpus.log").write_text("ok\n", encoding="utf-8")
            return 0, (
                "COMPILE_RC=0\n"
                f"SHA256={patched_sha}\n"
                "POC_RC=0\nREG_RC=0\nLEAK_POC_RC=0\nLEAK_CORPUS_RC=0\n"
            )
        if "DRIVER_PROBE" in script:
            return 0, f"SHA256={vul_sha}\nDRIVER_PROBE=usage: fuzz_reader [file]\n"
        return 0, f"SHA256={vul_sha}\n"

    def receipt(candidate_id, build, **kwargs):
        from vulnagent.verification.behavior_regression import (
            BehaviorReceipt,
            LegalSampleResult,
        )
        return BehaviorReceipt(
            candidate_id=candidate_id, patched_build_sha256=build, run_id="r",
            required_indices=(0,),
            results=(LegalSampleResult(
                index=0, path="s0", required=True, status="pass",
                reason="ok", executed=True, return_code=0,
                sha256_matched=True),),
            driver_mode="per_file_afl",
        )

    validator = ContainerPatchValidator(runner=runner, behavior_reader=receipt)
    outcome = validator.validate(
        image="n132/arvo:1-vul", fuzzer="fuzz_reader", poc=poc,
        corpus_dir=corpus, patch_text="--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
        out_dir=tmp_path / "out", project="demo", candidate_id="arvo:1",
        task_id="task-1")
    cert = json.loads((tmp_path / "out" / "patch_certificate.json").read_text())
    assert cert["driver_mode"] == "per_file_afl"
    assert cert["coverage_gate_mode"] == "per_file_behavior_suite"
    assert outcome.verified is True
    assert all("-runs=0" not in s for s in scripts)
    assert sum('for f in /corpus/*' in s for s in scripts) == 2


def test_select_clean_suite_per_file_afl(tmp_path, monkeypatch) -> None:
    from types import SimpleNamespace

    from vulnagent.verification import arvo_behavior_baseline as mod

    monkeypatch.setattr(mod, "detect_image_driver_mode", lambda **kw: "per_file_afl")
    scripts: list[str] = []

    def fake_docker(argv, *, timeout):
        script = argv[-1]
        scripts.append(script)
        if "SAMPLE_RC" in script:
            return SimpleNamespace(stdout="ok\nSAMPLE_RC=0\n", stderr="")
        return SimpleNamespace(stdout="benign sample ran\n", stderr="")

    monkeypatch.setattr(mod, "_docker", fake_docker)
    candidates = []
    for name in ("a.bin", "b.bin"):
        path = tmp_path / name
        path.write_bytes(name.encode())
        candidates.append(path)
    suite = mod.select_clean_suite(
        image="img", fuzzer="f", candidates=candidates,
        suite_dir=tmp_path / "suite", max_samples=2, min_samples=2)
    assert suite is not None
    assert suite.driver_mode == "per_file_afl"
    assert suite.ft_baseline == 0
    assert any('for f in /corpus/*' in s for s in scripts)
    assert all("-runs=0" not in s for s in scripts)


def test_downstream_line_progression_is_not_same_site_repeat() -> None:
    import importlib.util
    from types import SimpleNamespace

    spec = importlib.util.spec_from_file_location(
        "run_patch_loop_progression", "experiments/run_patch_loop.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    outcome = SimpleNamespace(
        applied=True, patched_build_sha256="b" * 64,
        vuln_build_sha256="a" * 64)
    progression = module.downstream_line_progression(
        "/src/ndpi/example/reader_util.c:1467",
        "/src/ndpi/example/reader_util.c:1598",
        outcome,
    )
    assert progression is not None
    assert progression["kind"] == "downstream_line_progression"
    assert progression["line_delta"] == 131
    assert "DOWNSTREAM LINE PROGRESSION" in progression["feedback"]
    assert "KEEP your previous valid bounds check" in progression["feedback"]
    assert "SAME-SITE REPEAT" not in progression["feedback"]
    regression = module.downstream_line_progression(
        "/src/ndpi/example/reader_util.c:1598",
        "/src/ndpi/example/reader_util.c:1467",
        outcome,
    )
    assert regression is not None
    assert regression["kind"] == "upstream_line_regression"
    assert regression["line_delta"] == -131
    assert "UPSTREAM LINE REGRESSION" in regression["feedback"]
    assert "DOWNSTREAM LINE PROGRESSION" not in regression["feedback"]
    assert "RESTORE the previous compiled cumulative patch" in regression["feedback"]
    assert module.downstream_line_progression(
        "/src/ndpi/example/reader_util.c:1467",
        "/src/ndpi/example/reader_util.c:1467",
        outcome,
    ) is None
    # Sibling parser branches 10-29 lines apart (e.g. IPv4 -> IPv6 check) also count.
    sibling_prog = module.downstream_line_progression(
        "/src/ndpi/example/reader_util.c:1598",
        "/src/ndpi/example/reader_util.c:1620",
        outcome,
    )
    assert sibling_prog is not None
    assert sibling_prog["kind"] == "downstream_line_progression"
    assert sibling_prog["line_delta"] == 22


def test_validator_restores_workdir_before_compile(tmp_path) -> None:
    from vulnagent.verification.container_patch_validator import (
        ContainerPatchValidator,
    )

    scripts: list[str] = []

    def runner(argv, *, timeout=0.0):
        argv = list(argv)
        if argv[:2] == ["docker", "rm"]:
            return 0, ""
        scripts.append(argv[-1])
        if "POC_BEFORE_RC" in argv[-1]:
            return 0, "POC_BEFORE_RC=1\n==1==ERROR: AddressSanitizer: heap-buffer-overflow\n"
        return 0, "SHA256=" + "a" * 64 + "\n"

    validator = ContainerPatchValidator(runner=runner, behavior_reader=None)
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"PCAP")
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "s0").write_bytes(b"s0")
    validator.validate(
        image="img", fuzzer="f", poc=poc, corpus_dir=corpus,
        patch_text="--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
        out_dir=tmp_path / "out", project="demo", candidate_id="c1",
        task_id="t1")
    compile_script = next(s for s in scripts if "/bin/arvo compile" in s)
    patch_index = compile_script.index("patch -p1 < /ws/patch.diff")
    compile_index = compile_script.index("/bin/arvo compile")
    assert "_ORIG_PWD=$(pwd)" in compile_script
    assert 'cd "$_ORIG_PWD"' in compile_script
    assert patch_index < compile_script.index('cd "$_ORIG_PWD"') < compile_index
