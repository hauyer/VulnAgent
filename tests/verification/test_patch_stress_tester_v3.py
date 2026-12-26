"""Offline tests for PatchStressTester v3 differential crash attribution.

Layer B crashing the patched build is no longer automatically a bypass: the
exact crash unit is replayed on the pristine baseline.  Only an identical
sanitizer signature on both builds, strictly different from the original bug
and outside the patched functions, releases the gate.  Every other branch stays
conservative.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from vulnagent.verification.patch_stress_tester import (
    PatchStressTester,
    extract_crash_signature,
    patched_code_tokens,
)

ORIGINAL_LOG = """==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020000000 at pc 0x1 bp 0x2 sp 0x3
WRITE of size 4 at 0x6020000000 thread T0
    #0 0x55 in orig_vuln_func /src/proj/src/orig.c:42:5
    #1 0x66 in fuzzer_entry /src/proj/fuzz.c:10:3
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/proj/src/orig.c:42 in orig_vuln_func
DEDUP_TOKEN: abc111
"""

PREEXISTING_LAYER_B_LOG = """==2==ERROR: AddressSanitizer: heap-use-after-free on address 0x60 at pc 0x1 bp 0x2 sp 0x3
READ of size 8 at 0x60 thread T0
    #0 0x77 in find_own_property /src/proj/quickjs.c:5219:11
    #1 0x88 in js_free /src/proj/quickjs.c:900:3
SUMMARY: AddressSanitizer: heap-use-after-free /src/proj/quickjs.c:5219 in find_own_property
DEDUP_TOKEN: def222
Test unit written to /ws/stress_crash/crash-abc
"""

OTHER_PATCH = (
    "--- a/quickjs.c\n+++ b/quickjs.c\n"
    "@@ -100,2 +100,3 @@ int unrelated_helper(void)\n"
    "     int value = 0;\n+    value += 1;\n"
    "     return value;\n"
)


@dataclass
class FakeExec:
    rc: int = 0
    output: str = ""
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.rc == 0 and not self.timed_out


@dataclass
class V3Runtime:
    work_dir: Path
    fuzzer: str = "fuzz_target"
    layer_b_log: str = ""
    layer_b_rc: int = 0
    baseline_log: str = ""
    baseline_rc: int = 0
    write_crash_artifact: bool = True
    patched_single_rc: int | None = None
    patched_corpus_log: str = ""
    patched_corpus_rc: int = 0
    baseline_corpus_log: str = ""
    baseline_corpus_rc: int = 0
    baseline_fuzz_log: str = ""
    baseline_fuzz_rc: int = 0
    original_trigger: bytes = b""
    state: str = "patched"
    files: dict = field(default_factory=dict)
    calls: list = field(default_factory=list)

    def snapshot_src(self) -> str:
        self.calls.append(("snapshot", ""))
        return "snapshot"

    def reset_src(self) -> FakeExec:
        self.calls.append(("reset", ""))
        self.state = "baseline"
        return FakeExec()

    def apply_patch(self, patch_text: str) -> FakeExec:
        self.calls.append(("apply", patch_text))
        self.state = "patched"
        return FakeExec()

    def incremental_compile(self, *, timeout: float = 0) -> FakeExec:
        self.calls.append(("compile", str(timeout)))
        return FakeExec()

    def put_bytes(self, relative_path: str, data: bytes) -> Path:
        self.files[relative_path] = data
        return Path(relative_path)

    def run_fuzzer(self, *, poc_name: str = "", timeout: float = 0,
                   extra_args: str = "", env: str = "") -> FakeExec:
        self.calls.append(("run", poc_name))
        if "poc_original" in poc_name:
            return FakeExec()
        if "replay_crash_unit" in poc_name:
            return FakeExec(rc=self.baseline_rc, output=self.baseline_log)
        if "stress_patched_single" in poc_name:
            rc = self.layer_b_rc if self.patched_single_rc is None else self.patched_single_rc
            return FakeExec(rc=rc, output=self.layer_b_log if rc else "no crash")
        if "stress_state_unit" in poc_name:
            if self.original_trigger and self.files.get("stress_state_unit.bin") == self.original_trigger:
                return FakeExec(rc=1, output=ORIGINAL_LOG)
            return FakeExec()
        return FakeExec()

    def exec(self, command: str, *, timeout: float = 0,
             workdir: str = "") -> FakeExec:
        self.calls.append(("exec", command))
        if "mkdir -p /ws/stress_crash" in command:
            (self.work_dir / "stress_crash").mkdir(parents=True, exist_ok=True)
            return FakeExec()
        if "-runs=0" in command:
            if self.state == "baseline":
                return FakeExec(rc=self.baseline_corpus_rc, output=self.baseline_corpus_log)
            return FakeExec(rc=self.patched_corpus_rc, output=self.patched_corpus_log)
        if "max_total_time" in command:
            if self.state == "baseline":
                return FakeExec(rc=self.baseline_fuzz_rc, output=self.baseline_fuzz_log)
            if self.write_crash_artifact and self.layer_b_log:
                crash_dir = self.work_dir / "stress_crash"
                crash_dir.mkdir(parents=True, exist_ok=True)
                (crash_dir / "crash-abc").write_bytes(b"crash-unit-payload")
            return FakeExec(rc=self.layer_b_rc, output=self.layer_b_log)
        return FakeExec()


def _poc(tmp_path: Path) -> Path:
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"POC" + bytes(range(64)))
    return poc


def _runtime(tmp_path: Path, **kwargs) -> V3Runtime:
    work = tmp_path / "work"
    work.mkdir(parents=True, exist_ok=True)
    return V3Runtime(work_dir=work, **kwargs)


def _tester(runtime: V3Runtime, tmp_path: Path, **kwargs) -> PatchStressTester:
    return PatchStressTester(
        runtime,
        poc_path=_poc(tmp_path),
        work_dir=tmp_path / "stress-host",
        fuzz_seconds=2,
        max_variants=4,
        run_timeout=10,
        crash_log=ORIGINAL_LOG,
        **kwargs,
    )


def test_signature_and_patch_tokens_are_deterministic() -> None:
    sig = extract_crash_signature(ORIGINAL_LOG)
    assert sig["error_kind"] == "heap-buffer-overflow"
    assert sig["top_func"] == "orig_vuln_func"
    assert sig["top_file"] == "orig.c"
    assert sig["dedup_token"] == "abc111"
    assert "unrelated_helper" in patched_code_tokens(OTHER_PATCH)
    assert "find_own_property" not in patched_code_tokens(OTHER_PATCH)


def test_preexisting_bug_is_released_with_note_not_bypass(tmp_path: Path) -> None:
    runtime = _runtime(
        tmp_path,
        layer_b_log=PREEXISTING_LAYER_B_LOG,
        layer_b_rc=1,
        baseline_log=PREEXISTING_LAYER_B_LOG,
        baseline_rc=1,
    )
    result = _tester(runtime, tmp_path).run(OTHER_PATCH)
    assert result.status == "clean_with_preexisting_note"
    assert result.clean is True
    assert result.bypassed is False
    # The crash is preserved honestly, never reported as "zero crashes".
    assert result.layer_b["crashed"] is True
    assert result.layer_b["crash_unit_bytes"] == len(b"crash-unit-payload")
    diff = result.differential
    assert diff["attribution"] == "preexisting_unrelated_bug"
    assert diff["baseline_rc"] == 1
    assert diff["same_as_original_crash"] is False
    assert diff["top_func_in_patched_code"] is False
    payload = result.as_dict()
    assert payload["schema"] == "patch-stress/3"
    assert payload["differential"]["attribution"] == "preexisting_unrelated_bug"


def test_baseline_that_does_not_crash_is_introduced_regression(
        tmp_path: Path) -> None:
    runtime = _runtime(
        tmp_path,
        layer_b_log=PREEXISTING_LAYER_B_LOG,
        layer_b_rc=1,
        baseline_log="no crash",
        baseline_rc=0,
    )
    result = _tester(runtime, tmp_path).run(OTHER_PATCH)
    assert result.status == "introduced_regression"
    assert result.clean is False
    assert result.differential["attribution"] == "introduced_regression"
    assert result.differential["reason"] == "pristine_baseline_does_not_crash_on_same_input"


def test_same_as_original_crash_stays_bandaid(tmp_path: Path) -> None:
    runtime = _runtime(
        tmp_path,
        layer_b_log=ORIGINAL_LOG + "Test unit written to /ws/stress_crash/crash-abc\n",
        layer_b_rc=1,
        baseline_log=ORIGINAL_LOG,
        baseline_rc=1,
    )
    result = _tester(runtime, tmp_path).run(OTHER_PATCH)
    assert result.status == "bandaid_patch_bypassed"
    assert result.differential["attribution"] == "bandaid_patch_bypassed"
    assert result.differential["same_as_original_crash"] is True


def test_top_frame_in_patched_code_stays_bandaid(tmp_path: Path) -> None:
    patch = OTHER_PATCH.replace(
        "+    value += 1;", "+    if (find_own_property(ctx)) value += 1;")
    runtime = _runtime(
        tmp_path,
        layer_b_log=PREEXISTING_LAYER_B_LOG,
        layer_b_rc=1,
        baseline_log=PREEXISTING_LAYER_B_LOG,
        baseline_rc=1,
    )
    result = _tester(runtime, tmp_path).run(patch)
    assert result.status == "bandaid_patch_bypassed"
    assert result.differential["top_func_in_patched_code"] is True
    assert result.differential["attribution"] == "bandaid_patch_bypassed"


def test_missing_crash_unit_stays_bandaid(tmp_path: Path) -> None:
    log = PREEXISTING_LAYER_B_LOG.replace(
        "Test unit written to /ws/stress_crash/crash-abc\n", "")
    runtime = _runtime(
        tmp_path, layer_b_log=log, layer_b_rc=1,
        write_crash_artifact=False, baseline_log=PREEXISTING_LAYER_B_LOG,
        baseline_rc=1,
    )
    result = _tester(runtime, tmp_path).run(OTHER_PATCH)
    assert result.status == "bandaid_patch_bypassed"
    assert result.differential["attribution"] == "unattributed"
    assert result.differential["reason"] == "crash_unit_unavailable"


def test_injected_baseline_replayer_releases_caller_owned_tree(
        tmp_path: Path) -> None:
    seen: list[bytes] = []

    def replayer(crash_unit: bytes, name: str):
        seen.append(crash_unit)
        return (1, PREEXISTING_LAYER_B_LOG, False)

    runtime = _runtime(
        tmp_path,
        layer_b_log=PREEXISTING_LAYER_B_LOG,
        layer_b_rc=1,
    )
    result = _tester(
        runtime, tmp_path, baseline_replayer=replayer).run(
        OTHER_PATCH, apply_patch=False)
    assert result.status == "clean_with_preexisting_note"
    assert seen == [b"crash-unit-payload"]
    kinds = [name for name, _ in runtime.calls]
    assert "snapshot" not in kinds and "reset" not in kinds


def test_caller_owned_tree_without_replayer_stays_conservative(
        tmp_path: Path) -> None:
    runtime = _runtime(
        tmp_path,
        layer_b_log=PREEXISTING_LAYER_B_LOG,
        layer_b_rc=1,
        baseline_log=PREEXISTING_LAYER_B_LOG,
        baseline_rc=1,
    )
    result = _tester(runtime, tmp_path).run(OTHER_PATCH, apply_patch=False)
    assert result.status == "bandaid_patch_bypassed"
    assert result.differential["reason"] == "baseline_unavailable_caller_owned_tree"


def test_variant_crash_is_never_released_by_layer_b_attribution(
        tmp_path: Path) -> None:
    class VariantCrashRuntime(V3Runtime):
        def run_fuzzer(self, *, poc_name: str = "", timeout: float = 0,
                       extra_args: str = "", env: str = "") -> FakeExec:
            if "poc_original" in poc_name:
                return FakeExec()
            if "replay_crash_unit" in poc_name:
                return FakeExec(rc=1, output=PREEXISTING_LAYER_B_LOG)
            return FakeExec(rc=1, output="==3==ERROR: AddressSanitizer: heap-buffer-overflow")

    work = tmp_path / "work"
    work.mkdir(parents=True, exist_ok=True)
    runtime = VariantCrashRuntime(
        work_dir=work,
        layer_b_log=PREEXISTING_LAYER_B_LOG,
        layer_b_rc=1,
    )
    result = _tester(runtime, tmp_path).run(OTHER_PATCH)
    assert result.status == "bandaid_patch_bypassed"
    assert result.bypassed_variants
    assert result.differential == {}

def _stateful_runtime(tmp_path: Path, **kwargs) -> V3Runtime:
    work = tmp_path / "work"
    work.mkdir(parents=True, exist_ok=True)
    defaults = dict(
        layer_b_log=PREEXISTING_LAYER_B_LOG,
        layer_b_rc=1,
        patched_single_rc=0,
    )
    defaults.update(kwargs)
    return V3Runtime(work_dir=work, **defaults)


def test_stateful_preexisting_bug_released_only_when_both_corpus_crashes_match(
        tmp_path: Path) -> None:
    runtime = _stateful_runtime(
        tmp_path,
        baseline_corpus_rc=1, baseline_corpus_log=PREEXISTING_LAYER_B_LOG,
        patched_corpus_rc=1, patched_corpus_log=PREEXISTING_LAYER_B_LOG,
    )
    result = _tester(runtime, tmp_path).run(OTHER_PATCH)
    assert result.status == "clean_with_preexisting_note"
    assert result.clean is True
    diff = result.differential
    assert diff["attribution"] == "preexisting_stateful_unrelated_bug"
    assert diff["stateful_corpus_crash"] is True
    assert diff["patched_single_rc"] == 0
    assert diff["patched_corpus_rc"] == 1 and diff["baseline_corpus_rc"] == 1
    assert diff["same_as_original_crash"] is False
    assert diff["top_func_in_patched_code"] is False
    assert Path(diff["patched_corpus_log"]).is_file()
    assert Path(diff["baseline_corpus_log"]).is_file()
    assert Path(diff["corpus_manifest"]).is_file()


def test_stateful_baseline_clean_patched_crash_is_introduced_regression(
        tmp_path: Path) -> None:
    runtime = _stateful_runtime(
        tmp_path,
        baseline_corpus_rc=0, baseline_corpus_log="Done 0 runs",
        patched_corpus_rc=1, patched_corpus_log=PREEXISTING_LAYER_B_LOG,
    )
    result = _tester(runtime, tmp_path).run(OTHER_PATCH)
    assert result.status == "introduced_regression"
    assert result.clean is False
    assert result.differential["attribution"] == "introduced_regression"
    assert result.differential["reason"] == "pristine_baseline_corpus_does_not_crash"


def test_stateful_without_comparable_subset_is_unverified_reject(
        tmp_path: Path) -> None:
    from vulnagent.verification.patch_stress_tester import build_boundary_variants

    poc = _poc(tmp_path).read_bytes()
    first_variant = build_boundary_variants(poc, limit=4)[0]
    runtime = _stateful_runtime(
        tmp_path,
        original_trigger=first_variant.data,
    )
    result = _tester(runtime, tmp_path).run(OTHER_PATCH)
    assert result.status == "stateful_unverified_regression"
    assert result.clean is False
    diff = result.differential
    assert diff["attribution"] == "stateful_unverified_regression"
    assert diff["corpus_excluded_for_original_signature"]
    # every remaining isolated file triggers the original bug on the baseline
    # is not the case here; this variant only excludes the first input, so the
    # run must not be released by a mismatching corpus signature either.
    assert diff["corpus_kept"] == diff["corpus_total"] - 1


def test_stateful_corpus_includes_non_original_layer_b_additions(tmp_path: Path) -> None:
    """Layer-B newly discovered corpus items (excluding original_signature triggers)
    must be carried into stress_state_corpus for faithful stateful differential."""
    runtime = _stateful_runtime(
        tmp_path,
        baseline_corpus_rc=1,
        baseline_corpus_log=PREEXISTING_LAYER_B_LOG,
        patched_corpus_rc=1,
        patched_corpus_log=PREEXISTING_LAYER_B_LOG,
    )
    corpus_dir = runtime.work_dir / "stress_corpus"
    corpus_dir.mkdir(parents=True, exist_ok=True)
    (corpus_dir / "mut_new_01").write_bytes(b"mutated-stateful-input")
    result = _tester(runtime, tmp_path).run(OTHER_PATCH)
    assert result.status == "clean_with_preexisting_note"
    assert result.differential.get("layer_b_extra_corpus_added") == 1
    assert any(k.startswith("stress_state_corpus/lb_") for k in runtime.files)


def test_stateful_pristine_bounded_fuzz_witness_releases_exact_match_only(tmp_path: Path) -> None:
    """When -runs=0 does not reproduce a stateful Layer-B crash, an exact signature
    witness on the pristine unpatched binary (distinct from original_signature and
    disjoint from all patched functions) releases as clean_with_preexisting_note;
    mismatching signatures or patched-frame overlap stay strictly rejected."""
    # 1) Exact pristine witness -> clean_with_preexisting_note
    rt_match = _stateful_runtime(
        tmp_path,
        baseline_corpus_rc=0,
        baseline_corpus_log="Done 0 runs",
        patched_corpus_rc=0,
        patched_corpus_log="Done 0 runs",
        baseline_fuzz_rc=1,
        baseline_fuzz_log=PREEXISTING_LAYER_B_LOG,
    )
    res_match = _tester(rt_match, tmp_path).run(OTHER_PATCH)
    assert res_match.status == "clean_with_preexisting_note"
    assert res_match.clean is True
    diff = res_match.differential
    assert diff["attribution"] == "preexisting_stateful_unrelated_bug"
    assert diff["stateful_witness_mode"] == "pristine_bounded_fuzz_signature_match"
    assert diff["pristine_fuzz_witness"]["matched"] is True
    assert Path(diff["pristine_fuzz_witness"]["baseline_fuzz_log"]).is_file()

    # 2) Pristine crashes with a DIFFERENT signature -> strictly rejected
    other_sig_log = PREEXISTING_LAYER_B_LOG.replace("find_own_property", "different_func")
    rt_diff = _stateful_runtime(
        tmp_path / "d2",
        baseline_corpus_rc=0,
        patched_corpus_rc=0,
        baseline_fuzz_rc=1,
        baseline_fuzz_log=other_sig_log,
    )
    res_diff = _tester(rt_diff, tmp_path / "d2").run(OTHER_PATCH)
    assert res_diff.status == "stateful_unverified_regression"
    assert res_diff.clean is False
    assert res_diff.differential["pristine_fuzz_witness"]["matched"] is False

    # 3) Crash stack frame overlaps patched code -> rejected as bandaid_patch_bypassed
    patch_touching_frame = OTHER_PATCH.replace(
        "+    value += 1;", "+    if (find_own_property(ctx)) value += 1;"
    )
    rt_ov = _stateful_runtime(
        tmp_path / "d3",
        baseline_corpus_rc=0,
        patched_corpus_rc=0,
        baseline_fuzz_rc=1,
        baseline_fuzz_log=PREEXISTING_LAYER_B_LOG,
    )
    res_ov = _tester(rt_ov, tmp_path / "d3").run(patch_touching_frame)
    assert res_ov.status == "bandaid_patch_bypassed"
    assert res_ov.clean is False
    assert res_ov.differential["pristine_fuzz_witness"]["attempted"] is False
    assert res_ov.differential["pristine_fuzz_witness"]["reason"] == "layer_b_frame_in_patched_code"

