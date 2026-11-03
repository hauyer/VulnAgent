"""T2: ASan runtime staging fails closed instead of degrading silently."""

from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.sandbox import compiler
from vulnagent.sandbox.native_toolchain import (
    ASAN_DLL_NAME,
    CommandResult,
    NativeToolchainUnavailable,
)


def _clang(tmp_path: Path) -> Path:
    clang = tmp_path / "clang.exe"
    clang.write_bytes(b"fake clang")
    return clang


def test_stage_asan_missing_raises(tmp_path):
    empty_runtime = tmp_path / "runtime"
    empty_runtime.mkdir()

    def runner(argv, timeout):
        return CommandResult(0, str(empty_runtime))

    with pytest.raises(NativeToolchainUnavailable) as excinfo:
        compiler._stage_asan_runtime(
            tmp_path / "build", _clang(tmp_path), command_runner=runner
        )
    assert excinfo.value.code == "asan_runtime_missing"


def test_stage_asan_uses_runtime_dir(tmp_path):
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    (runtime / ASAN_DLL_NAME).write_bytes(b"asan runtime bytes")

    def runner(argv, timeout):
        return CommandResult(0, str(runtime))

    staged = compiler._stage_asan_runtime(
        tmp_path / "build", _clang(tmp_path), command_runner=runner
    )
    assert staged.is_file()
    assert staged.read_bytes() == b"asan runtime bytes"
    assert staged.name == ASAN_DLL_NAME


def _fake_compile_run(argv, **kwargs):
    if "-o" in argv:
        Path(argv[argv.index("-o") + 1]).write_bytes(b"binary")
    return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")


def test_compile_returns_failure_when_runtime_not_staged(tmp_path, monkeypatch):
    source = tmp_path / "target.c"
    source.write_text("int LLVMFuzzerTestOneInput(void){return 0;}\n", encoding="utf-8")
    clang = _clang(tmp_path)

    monkeypatch.setattr(compiler.subprocess, "run", _fake_compile_run)
    monkeypatch.setattr(
        compiler,
        "_stage_or_fail",
        lambda build_dir, resolved_clang: NativeToolchainUnavailable(
            "asan_runtime_missing", "runtime not found", "reinstall LLVM"
        ),
    )

    result = compiler.compile_fuzz_target(
        [source], tmp_path / "out" / "target.exe", clang=clang
    )
    assert result.compiled is False
    assert "asan_runtime" in (result.reason or "")


def test_default_flags_include_O0(tmp_path, monkeypatch):
    source = tmp_path / "target.c"
    source.write_text("int LLVMFuzzerTestOneInput(void){return 0;}\n", encoding="utf-8")
    clang = _clang(tmp_path)
    captured: list[list[str]] = []

    def recording_run(argv, **kwargs):
        captured.append(list(argv))
        return _fake_compile_run(argv, **kwargs)

    monkeypatch.setattr(compiler.subprocess, "run", recording_run)
    monkeypatch.setattr(compiler, "_stage_or_fail", lambda build_dir, c: None)

    result = compiler.compile_fuzz_target(
        [source], tmp_path / "out" / "target.exe", clang=clang
    )
    assert result.compiled is True
    argv = captured[0]
    assert "-O0" in argv
    assert "-fsanitize=fuzzer,address" in argv
    assert "-O1" not in argv


def test_compile_libfuzzer_target_failure_when_runtime_not_staged(
    tmp_path, monkeypatch
):
    source = tmp_path / "target.c"
    source.write_text("int main(void){return 0;}\n", encoding="utf-8")
    clang = _clang(tmp_path)

    monkeypatch.setattr(compiler.subprocess, "run", _fake_compile_run)
    monkeypatch.setattr(
        compiler,
        "_stage_or_fail",
        lambda build_dir, resolved_clang: NativeToolchainUnavailable(
            "asan_runtime_load_failed", "0xC0000135", "copy the DLL"
        ),
    )

    result = compiler.compile_libfuzzer_target(
        source, tmp_path / "out", clang=clang
    )
    assert result.compiled is False
    assert "asan_runtime" in (result.reason or "")
