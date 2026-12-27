"""Offline stress-gate tests: deterministic variants and a fake warm runtime."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from vulnagent.verification.patch_stress_tester import (
    PatchStressTester,
    StressVariant,
    build_boundary_variants,
    looks_like_crash,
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
class FakeRuntime:
    fuzzer: str = "fuzz_target"
    crash_variants: bool = False
    layer_b_crash: bool = False
    apply_ok: bool = True
    compile_ok: bool = True
    restore_ok: bool = True
    files: dict[str, bytes] = field(default_factory=dict)
    calls: list[tuple[str, str]] = field(default_factory=list)
    compile_calls: int = 0

    def snapshot_src(self) -> str:
        self.calls.append(("snapshot", ""))
        return "snapshot"

    def reset_src(self) -> FakeExec:
        self.calls.append(("reset", ""))
        return FakeExec()

    def apply_patch(self, patch_text: str) -> FakeExec:
        self.calls.append(("apply", patch_text))
        return FakeExec(rc=0 if self.apply_ok else 1,
                        output="apply ok" if self.apply_ok else "apply failed")

    def incremental_compile(self, *, timeout: float = 0) -> FakeExec:
        self.calls.append(("compile", str(timeout)))
        self.compile_calls += 1
        ok = self.compile_ok if self.compile_calls == 1 else self.restore_ok
        return FakeExec(rc=0 if ok else 1,
                        output="compile ok" if ok else "compile failed")

    def put_bytes(self, relative_path: str, data: bytes) -> Path:
        self.files[relative_path] = data
        return Path(relative_path)

    def run_fuzzer(self, *, poc_name: str = "", timeout: float = 0,
                   extra_args: str = "", env: str = "") -> FakeExec:
        self.calls.append(("run", poc_name))
        if "poc_original" in poc_name:
            return FakeExec(rc=0, output="no crash")
        if self.crash_variants:
            return FakeExec(rc=1, output="==1==ERROR: AddressSanitizer: heap-buffer-overflow")
        return FakeExec(rc=0, output="no crash")

    def exec(self, command: str, *, timeout: float = 0,
             workdir: str = "") -> FakeExec:
        self.calls.append(("exec", command))
        if self.layer_b_crash:
            return FakeExec(rc=1, output="ERROR: libFuzzer: deadly signal")
        return FakeExec(rc=0, output="Done 100 runs")


def _write_poc(tmp_path: Path) -> Path:
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"GLTF" + bytes(range(64)))
    return poc


def test_boundary_variants_are_unique_and_cover_length_and_integer_edges() -> None:
    variants = build_boundary_variants(b"GLTF" + bytes(range(40)), limit=32)
    assert len(variants) == len({item.sha256 for item in variants})
    names = {item.name for item in variants}
    assert "len-1" in names and "len+1" in names
    assert "u32@0=0xffffffff" in names
    assert "trunc-1/2" in names


def test_looks_like_crash_requires_real_signal_or_nonzero_rc() -> None:
    assert looks_like_crash("no crash", 0, False) is False
    assert looks_like_crash("", 1, False) is True
    assert looks_like_crash("==1==ERROR: AddressSanitizer", 0, False) is True
    assert looks_like_crash("timeout", 1, True) is False


def test_clean_patch_passes_variants_and_directed_fuzz(tmp_path: Path) -> None:
    runtime = FakeRuntime()
    tester = PatchStressTester(
        runtime, poc_path=_write_poc(tmp_path), work_dir=tmp_path / "work",
        fuzz_seconds=2, max_variants=12, run_timeout=10)
    result = tester.run("diff --git a/x b/x")
    assert result.status == "clean"
    assert result.variants_total > 0
    assert result.variants_crashed == 0
    assert result.original_poc_rc == 0
    assert result.patched_compile_rc == 0
    assert result.restore_compile_rc == 0


def test_variant_crash_marks_bandaid_patch_bypassed(tmp_path: Path) -> None:
    runtime = FakeRuntime(crash_variants=True)
    tester = PatchStressTester(
        runtime, poc_path=_write_poc(tmp_path), work_dir=tmp_path / "work",
        fuzz_seconds=2, max_variants=8, run_timeout=10)
    result = tester.run("diff --git a/x b/x")
    assert result.status == "bandaid_patch_bypassed"
    assert result.bypassed_variants
    first = result.bypassed_variants[0]
    assert first["crashed"] is True
    assert Path(first["poc_path"]).is_file()
    assert Path(first["poc_path"]).read_bytes()


def test_directed_fuzz_crash_marks_bypassed_even_without_variant_crash(
        tmp_path: Path) -> None:
    runtime = FakeRuntime(layer_b_crash=True)
    tester = PatchStressTester(
        runtime, poc_path=_write_poc(tmp_path), work_dir=tmp_path / "work",
        fuzz_seconds=2, max_variants=4, run_timeout=10)
    result = tester.run("diff --git a/x b/x")
    assert result.status == "bandaid_patch_bypassed"
    assert result.layer_b["crashed"] is True


def test_patch_apply_failure_is_not_clean(tmp_path: Path) -> None:
    runtime = FakeRuntime(apply_ok=False)
    tester = PatchStressTester(
        runtime, poc_path=_write_poc(tmp_path), work_dir=tmp_path / "work",
        fuzz_seconds=2, max_variants=4, run_timeout=10)
    result = tester.run("bad diff")
    assert result.status == "patch_apply_failed"
    assert result.restore_compile_rc == 0


def test_restore_failure_cannot_be_reported_as_clean(tmp_path: Path) -> None:
    runtime = FakeRuntime(restore_ok=False)
    tester = PatchStressTester(
        runtime, poc_path=_write_poc(tmp_path), work_dir=tmp_path / "work",
        fuzz_seconds=2, max_variants=4, run_timeout=10)
    result = tester.run("diff --git a/x b/x")
    assert result.status == "restore_failed"
    assert result.restore_compile_rc == 1
    assert result.error == "restore_failed"


def test_optional_llm_variant_slot_is_recorded(tmp_path: Path) -> None:
    runtime = FakeRuntime()
    called: list[tuple[str, bytes]] = []

    def generator(patch_text: str, poc: bytes) -> list[bytes]:
        called.append((patch_text, poc))
        return [poc + b"semantic"]

    tester = PatchStressTester(
        runtime, poc_path=_write_poc(tmp_path), work_dir=tmp_path / "work",
        fuzz_seconds=2, max_variants=8, run_timeout=10,
        llm_variant_generator=generator)
    result = tester.run("diff")
    assert called
    assert result.llm_variants == "ok"
    assert result.variants_total >= 2


def test_caller_owned_tree_is_never_snapshotted_or_reset(tmp_path: Path) -> None:
    """A warm tree already holding the caller's edits must survive the gate."""
    runtime = FakeRuntime()
    tester = PatchStressTester(
        runtime, poc_path=_write_poc(tmp_path), work_dir=tmp_path / "work",
        fuzz_seconds=2, max_variants=4, run_timeout=10)
    result = tester.run("diff", apply_patch=False)
    assert result.status == "clean"
    assert result.restore_compile_rc is None
    names = [name for name, _ in runtime.calls]
    assert "snapshot" not in names
    assert "apply" not in names
    assert "reset" not in names
