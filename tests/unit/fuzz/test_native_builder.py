"""T4: native build driver pins absolute clang, per-TU compile and fail-closed link."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.fuzz import native_builder
from vulnagent.fuzz.native_builder import NativeBuildError, build_native_campaign
from vulnagent.fuzz.native_spec import NATIVE_SPEC_SCHEMA, load_native_campaign_spec, snapshot_sources
from vulnagent.sandbox.native_toolchain import ASAN_DLL_NAME, CommandResult, NativeToolchainStatus


def _toolchain(tmp_path: Path, *, dll: Path | None = None) -> NativeToolchainStatus:
    sdk = tmp_path / "sdk"
    (sdk / "Include" / "10.0.26100.0" / "ucrt").mkdir(parents=True)
    (sdk / "Lib" / "10.0.26100.0" / "um" / "x64").mkdir(parents=True)
    dll_path = dll or (tmp_path / "runtime" / ASAN_DLL_NAME)
    if dll is None:
        dll_path.parent.mkdir(parents=True, exist_ok=True)
        dll_path.write_bytes(b"asan runtime")
    return NativeToolchainStatus(
        clang_path="C:/Program Files/LLVM/bin/clang.exe",
        clang_version="clang version 23.1.2",
        target_triple="x86_64-pc-windows-msvc",
        clang_sha256="c" * 64,
        sdk_root=str(sdk),
        sdk_version="10.0.26100.0",
        msvc_toolset="14.44.35207",
        asan_runtime_dir=str(tmp_path / "runtime"),
        asan_dll_path=str(dll_path),
        asan_dll_sha256="d" * 64,
        libfuzzer_supported=True,
        probe_passed=True,
        probe_log_sha256="e" * 64,
        fingerprint="f" * 64,
    )


def _target(tmp_path: Path, *, libarchive: bool) -> Path:
    target = tmp_path / "target"
    (target / "harness").mkdir(parents=True)
    (target / "include").mkdir()
    (target / "include" / "demo.h").write_text("#define DEMO 1\n", encoding="utf-8")
    (target / "lib.c").write_text("int helper(void){return 0;}\n", encoding="utf-8")
    (target / "harness" / "fuzz_target.c").write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long s){return 0;}\n",
        encoding="utf-8",
    )
    if libarchive:
        (target / "archive_platform.h").write_text("#pragma once\n", encoding="utf-8")
    return target


def _raw(*, config_header=None) -> dict:
    raw = {
        "schema": NATIVE_SPEC_SCHEMA,
        "source_root": ".",
        "source_files": ["lib.c"],
        "include_dirs": ["include"],
        "defines": {"DEMO": "1"},
        "compiler_flags": [],
        "harness": {
            "dir": "harness",
            "files": ["fuzz_target.c"],
            "entry": "fuzz_target.c",
            "entry_functions": [
                {
                    "name": "LLVMFuzzerTestOneInput",
                    "signature": "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)",
                    "returns_void": False,
                }
            ],
        },
        "binary_name": "demo_fuzzer.exe",
        "mode": "fixed_runs",
        "runs": 50,
        "seed": 3,
        "workers": 1,
        "format": "demo",
    }
    if config_header:
        raw["config_header"] = config_header
    return raw


def _request(target: Path, raw: dict) -> SimpleNamespace:
    return SimpleNamespace(target_path=str(target), metadata={"native_campaign": raw})


class BuildRunner:
    def __init__(self, fail_on_call: int | None = None) -> None:
        self.calls: list[list[str]] = []
        self.fail_on_call = fail_on_call

    def __call__(self, argv, timeout):
        self.calls.append(list(argv))
        if self.fail_on_call is not None and len(self.calls) == self.fail_on_call:
            return CommandResult(1, "", "synthetic compiler error")
        if "-o" in argv:
            Path(argv[argv.index("-o") + 1]).write_bytes(
                b"__asan_report_load1 fake binary"
            )
        return CommandResult(0, "")


def test_build_uses_absolute_clang_and_asan(tmp_path):
    target = _target(tmp_path, libarchive=False)
    spec = load_native_campaign_spec(_request(target, _raw()))
    snapshot = snapshot_sources(spec, tmp_path / "run")
    toolchain = _toolchain(tmp_path)
    runner = BuildRunner()

    result = build_native_campaign(
        spec, snapshot, tmp_path / "run", toolchain, command_runner=runner
    )
    assert result.compiled is True
    assert result.compiled_units == 2
    assert result.reused_prebuilt is False
    argv = runner.calls[0]
    assert argv[0] == toolchain.clang_path
    assert "-fsanitize=fuzzer,address" in argv
    assert native_builder.DEFAULT_OPT_LEVEL in argv
    assert "-I" in argv and str(snapshot.include_dirs[0]) in argv
    assert Path(result.binary_path).is_file()
    assert (Path(result.binary_path).parent / ASAN_DLL_NAME).is_file()
    assert result.build_log_sha256 == native_builder._file_sha256(
        Path(result.build_log_path)
    )


def test_build_injects_sealed_config_header(tmp_path):
    target = _target(tmp_path, libarchive=True)
    spec = load_native_campaign_spec(_request(target, _raw(config_header="sealed")))
    snapshot = snapshot_sources(spec, tmp_path / "run")
    toolchain = _toolchain(tmp_path)
    runner = BuildRunner()

    build_native_campaign(
        spec, snapshot, tmp_path / "run", toolchain, command_runner=runner
    )
    lib_argv = next(call for call in runner.calls if "lib.c" in " ".join(call))
    config_flag = next(
        arg for arg in lib_argv if arg.startswith("-DPLATFORM_CONFIG_H=")
    )
    # archive_platform.h does ``#include PLATFORM_CONFIG_H``; the macro value
    # must expand to a quoted header name, never a bare path.
    assert config_flag.startswith('-DPLATFORM_CONFIG_H="')
    assert config_flag.endswith('"')
    harness_argv = next(
        call for call in runner.calls if "fuzz_target.c" in " ".join(call)
    )
    assert "-include" in harness_argv


def test_undeclared_snapshot_sources_are_not_compiled(tmp_path):
    target = _target(tmp_path, libarchive=False)
    (target / "include" / "vendor_extra.c").write_text(
        "int vendor_extra(void){return 0;}\n", encoding="utf-8"
    )
    spec = load_native_campaign_spec(_request(target, _raw()))
    snapshot = snapshot_sources(spec, tmp_path / "run")
    runner = BuildRunner()

    result = build_native_campaign(
        spec, snapshot, tmp_path / "run", _toolchain(tmp_path), command_runner=runner
    )
    assert result.compiled_units == 2
    assert not any(
        "vendor_extra.c" in " ".join(call) for call in runner.calls
    )


def test_compile_failure_refuses_partial_build(tmp_path):
    target = _target(tmp_path, libarchive=False)
    spec = load_native_campaign_spec(_request(target, _raw()))
    snapshot = snapshot_sources(spec, tmp_path / "run")
    toolchain = _toolchain(tmp_path)
    runner = BuildRunner(fail_on_call=2)

    with pytest.raises(NativeBuildError) as excinfo:
        build_native_campaign(
            spec, snapshot, tmp_path / "run", toolchain, command_runner=runner
        )
    assert excinfo.value.code == "native_build_failed"
    assert "synthetic compiler error" in excinfo.value.log_tail
    assert not (tmp_path / "run" / "build" / "bin" / spec.binary_name).exists()


def test_link_failure_code(tmp_path):
    target = _target(tmp_path, libarchive=False)
    spec = load_native_campaign_spec(_request(target, _raw()))
    snapshot = snapshot_sources(spec, tmp_path / "run")
    toolchain = _toolchain(tmp_path)
    runner = BuildRunner(fail_on_call=3)

    with pytest.raises(NativeBuildError) as excinfo:
        build_native_campaign(
            spec, snapshot, tmp_path / "run", toolchain, command_runner=runner
        )
    assert excinfo.value.code == "native_build_failed"


def test_prebuilt_binary_skips_build_and_records_sha(tmp_path):
    target = _target(tmp_path, libarchive=False)
    prebuilt = tmp_path / "manual" / "fuzz.exe"
    prebuilt.parent.mkdir()
    prebuilt.write_bytes(b"prebuilt binary")
    spec = load_native_campaign_spec(
        _request(target, _raw() | {"prebuilt_binary": str(prebuilt)})
    )
    runner = BuildRunner()

    result = build_native_campaign(
        spec,
        SimpleNamespace(),
        tmp_path / "run",
        _toolchain(tmp_path),
        command_runner=runner,
    )
    assert runner.calls == []
    assert result.reused_prebuilt is True
    assert result.binary_path == str(prebuilt)
    assert spec.prebuilt_binary_sha256 == native_builder._file_sha256(prebuilt)


def test_build_records_requested_optimization_level(tmp_path):
    target = _target(tmp_path, libarchive=False)
    spec = load_native_campaign_spec(_request(target, _raw()))
    snapshot = snapshot_sources(spec, tmp_path / "run")
    runner = BuildRunner()

    result = build_native_campaign(
        spec,
        snapshot,
        tmp_path / "run",
        _toolchain(tmp_path),
        command_runner=runner,
        optimization_level="-O1",
    )
    assert "-O1" in runner.calls[0]
    assert "-O0" not in runner.calls[0]
    assert result.optimization_level == "-O1"
    assert result.forced_flags == native_builder.forced_flag_text("-O1")


def test_default_optimization_level_is_frozen():
    # Decision 2026-11-04 (clean A/B on the 7z libarchive target): -O1 gained
    # only +8.8% / +5.1% exec/s, below the 20% threshold that would justify
    # diverging from the uniform -O0 instrumentation profile. Do not flip this
    # without re-running the measurement recorded in progress.md.
    assert native_builder.DEFAULT_OPT_LEVEL == "-O0"


def test_stage_runtime_failure_is_explicit(tmp_path):
    target = _target(tmp_path, libarchive=False)
    spec = load_native_campaign_spec(_request(target, _raw()))
    snapshot = snapshot_sources(spec, tmp_path / "run")
    toolchain = _toolchain(tmp_path, dll=tmp_path / "missing_runtime" / ASAN_DLL_NAME)
    runner = BuildRunner()

    with pytest.raises(NativeBuildError) as excinfo:
        build_native_campaign(
            spec, snapshot, tmp_path / "run", toolchain, command_runner=runner
        )
    assert excinfo.value.code == "asan_runtime_missing"
