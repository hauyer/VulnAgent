"""T1: native toolchain preflight is fail-closed and never degrades silently."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.sandbox import native_toolchain
from vulnagent.sandbox.native_toolchain import (
    CommandResult,
    NativeToolchainUnavailable,
    probe_native_toolchain,
)

ASAN_DLL_NAME = native_toolchain.ASAN_DLL_NAME


class FakeRunner:
    """Scripted probe runner that records every command it is asked to run."""

    def __init__(self, responder=None) -> None:
        self.calls: list[list[str]] = []
        self._responder = responder or self._default

    def __call__(self, argv, timeout):
        self.calls.append(list(argv))
        return self._responder(list(argv))

    @staticmethod
    def _default(argv):
        joined = " ".join(argv)
        if "--version" in argv:
            return CommandResult(0, "clang version 23.1.2 (LLVM)")
        if "-print-target-triple" in argv:
            return CommandResult(0, "x86_64-pc-windows-msvc\n")
        return CommandResult(0, "")

    def compile_calls(self) -> list[list[str]]:
        return [call for call in self.calls if "-c" in call or "-o" in call]


def _settings(tmp_path: Path, **overrides) -> SimpleNamespace:
    values = {
        "native_clang_path": "",
        "native_sdk_root": "",
        "native_run_root": str(tmp_path / "run_root"),
        "native_max_seconds": 600,
        "native_max_execs": 0,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _fake_clang(tmp_path: Path) -> Path:
    clang = tmp_path / "clang.exe"
    clang.write_bytes(b"fake clang")
    return clang


def _fake_sdk(tmp_path: Path) -> Path:
    sdk = tmp_path / "sdk"
    (sdk / "Include" / "10.0.26100.0").mkdir(parents=True)
    (sdk / "Lib" / "10.0.26100.0").mkdir(parents=True)
    return sdk


def _fake_runtime(tmp_path: Path) -> Path:
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    (runtime / ASAN_DLL_NAME).write_bytes(b"fake asan dll")
    return runtime


def _monkeypatch_msvc(monkeypatch, toolset: Path | None) -> None:
    monkeypatch.setattr(
        native_toolchain,
        "_discover_msvc_toolset",
        lambda: toolset,
    )


def test_missing_clang_rejected_with_hint(tmp_path):
    runner = FakeRunner()
    with pytest.raises(NativeToolchainUnavailable) as excinfo:
        probe_native_toolchain(
            _settings(tmp_path, native_clang_path=str(tmp_path / "nope.exe")),
            command_runner=runner,
            probe_root=tmp_path / "probe",
            cache_root=tmp_path / "cache",
        )
    assert excinfo.value.code == "clang_missing"
    assert "VULNAGENT_NATIVE_CLANG" in excinfo.value.repair_hint
    assert runner.calls == []


def test_path_min_gw_rejected(tmp_path, monkeypatch):
    clang = _fake_clang(tmp_path)
    sdk = _fake_sdk(tmp_path)
    _monkeypatch_msvc(monkeypatch, tmp_path / "msvc")

    def responder(argv):
        if "--version" in argv:
            return CommandResult(0, "clang version 22.1.8 (LLVM-MinGW)")
        if "-print-target-triple" in argv:
            return CommandResult(0, "x86_64-w64-windows-gnu\n")
        return CommandResult(0, "")

    runner = FakeRunner(responder)
    with pytest.raises(NativeToolchainUnavailable) as excinfo:
        probe_native_toolchain(
            _settings(
                tmp_path,
                native_clang_path=str(clang),
                native_sdk_root=str(sdk),
            ),
            command_runner=runner,
            probe_root=tmp_path / "probe",
            cache_root=tmp_path / "cache",
        )
    assert excinfo.value.code == "clang_target_not_msvc"
    # Only --version and -print-target-triple were consulted; no build/probe ran.
    assert len(runner.calls) == 2
    assert runner.compile_calls() == []


def test_missing_sdk_and_toolset(tmp_path, monkeypatch):
    clang = _fake_clang(tmp_path)
    _monkeypatch_msvc(monkeypatch, tmp_path / "msvc")
    runner = FakeRunner()

    with pytest.raises(NativeToolchainUnavailable) as excinfo:
        probe_native_toolchain(
            _settings(
                tmp_path,
                native_clang_path=str(clang),
                native_sdk_root=str(tmp_path / "no_sdk"),
            ),
            command_runner=runner,
            probe_root=tmp_path / "probe",
            cache_root=tmp_path / "cache",
        )
    assert excinfo.value.code == "sdk_missing"

    _monkeypatch_msvc(monkeypatch, None)
    with pytest.raises(NativeToolchainUnavailable) as excinfo:
        probe_native_toolchain(
            _settings(
                tmp_path,
                native_clang_path=str(clang),
                native_sdk_root=str(_fake_sdk(tmp_path)),
            ),
            command_runner=runner,
            probe_root=tmp_path / "probe2",
            cache_root=tmp_path / "cache2",
        )
    assert excinfo.value.code == "msvc_toolset_missing"
    assert runner.compile_calls() == []


def test_missing_asan_dll(tmp_path, monkeypatch):
    clang = _fake_clang(tmp_path)
    sdk = _fake_sdk(tmp_path)
    _monkeypatch_msvc(monkeypatch, tmp_path / "msvc")
    empty_runtime = tmp_path / "runtime_empty"
    empty_runtime.mkdir()

    def responder(argv):
        if "-print-runtime-dir" in argv:
            return CommandResult(0, str(empty_runtime))
        return FakeRunner._default(argv)

    runner = FakeRunner(responder)
    with pytest.raises(NativeToolchainUnavailable) as excinfo:
        probe_native_toolchain(
            _settings(
                tmp_path,
                native_clang_path=str(clang),
                native_sdk_root=str(sdk),
            ),
            command_runner=runner,
            probe_root=tmp_path / "probe",
            cache_root=tmp_path / "cache",
        )
    assert excinfo.value.code == "asan_runtime_missing"
    assert runner.compile_calls() == []


def _effective_responder(runtime: Path, run_stderr: str, run_code: int):
    def responder(argv):
        if "-print-runtime-dir" in argv:
            return CommandResult(0, str(runtime))
        if argv[:1] and argv[0].endswith("clang.exe") and "--version" in argv:
            return CommandResult(0, "clang version 23.1.2")
        if "-print-target-triple" in argv:
            return CommandResult(0, "x86_64-pc-windows-msvc")
        if "-o" in argv:
            output = Path(argv[argv.index("-o") + 1])
            output.write_bytes(b"probe binary")
            return CommandResult(0, "")
        if argv[0].endswith("asan_probe.exe"):
            return CommandResult(run_code, "", run_stderr)
        if argv[0].endswith("libfuzzer_probe.exe"):
            return CommandResult(0, "")
        return CommandResult(0, "")

    return responder


def test_asan_probe_not_effective_even_with_zero_exit(tmp_path, monkeypatch):
    clang = _fake_clang(tmp_path)
    sdk = _fake_sdk(tmp_path)
    runtime = _fake_runtime(tmp_path)
    _monkeypatch_msvc(monkeypatch, tmp_path / "msvc")
    runner = FakeRunner(_effective_responder(runtime, "probe ran fine", 0))

    with pytest.raises(NativeToolchainUnavailable) as excinfo:
        probe_native_toolchain(
            _settings(
                tmp_path,
                native_clang_path=str(clang),
                native_sdk_root=str(sdk),
            ),
            command_runner=runner,
            probe_root=tmp_path / "probe",
            cache_root=tmp_path / "cache",
        )
    assert excinfo.value.code == "asan_not_effective"


def test_probe_dll_not_found_is_error_not_no_crash(tmp_path, monkeypatch):
    clang = _fake_clang(tmp_path)
    sdk = _fake_sdk(tmp_path)
    runtime = _fake_runtime(tmp_path)
    _monkeypatch_msvc(monkeypatch, tmp_path / "msvc")
    runner = FakeRunner(_effective_responder(runtime, "", 3221225781))

    with pytest.raises(NativeToolchainUnavailable) as excinfo:
        probe_native_toolchain(
            _settings(
                tmp_path,
                native_clang_path=str(clang),
                native_sdk_root=str(sdk),
            ),
            command_runner=runner,
            probe_root=tmp_path / "probe",
            cache_root=tmp_path / "cache",
        )
    assert excinfo.value.code == "asan_runtime_load_failed"


def test_fingerprint_changes_when_clang_or_dll_bytes_change(tmp_path, monkeypatch):
    clang = _fake_clang(tmp_path)
    sdk = _fake_sdk(tmp_path)
    runtime = _fake_runtime(tmp_path)
    _monkeypatch_msvc(monkeypatch, tmp_path / "msvc")
    responder = _effective_responder(
        runtime,
        "ERROR: AddressSanitizer: heap-buffer-overflow\n",
        1,
    )
    kwargs = {
        "command_runner": FakeRunner(responder),
        "probe_root": tmp_path / "probe",
        "cache_root": tmp_path / "cache",
    }
    settings = _settings(
        tmp_path, native_clang_path=str(clang), native_sdk_root=str(sdk)
    )
    first = probe_native_toolchain(settings, **kwargs)

    (runtime / ASAN_DLL_NAME).write_bytes(b"different asan dll bytes")
    second = probe_native_toolchain(settings, **kwargs)
    assert first.fingerprint != second.fingerprint


def test_non_ascii_path_probe_actually_runs_under_unicode_directory(
    tmp_path, monkeypatch
):
    clang = _fake_clang(tmp_path)
    sdk = _fake_sdk(tmp_path)
    runtime = _fake_runtime(tmp_path)
    _monkeypatch_msvc(monkeypatch, tmp_path / "msvc")
    runner = FakeRunner(
        _effective_responder(
            runtime, "ERROR: AddressSanitizer: heap-buffer-overflow\n", 1
        )
    )

    status = probe_native_toolchain(
        _settings(
            tmp_path, native_clang_path=str(clang), native_sdk_root=str(sdk)
        ),
        command_runner=runner,
        probe_root=tmp_path / "probe",
        cache_root=tmp_path / "cache",
    )
    assert status.unicode_path_supported is True
    unicode_calls = [
        call for call in runner.calls if any(_is_non_ascii(arg) for arg in call)
    ]
    assert unicode_calls, "the non-ASCII probe must actually be executed"


def test_non_ascii_path_unusable_is_refused(tmp_path, monkeypatch):
    clang = _fake_clang(tmp_path)
    sdk = _fake_sdk(tmp_path)
    runtime = _fake_runtime(tmp_path)
    _monkeypatch_msvc(monkeypatch, tmp_path / "msvc")

    def responder(argv):
        if "-print-runtime-dir" in argv:
            return CommandResult(0, str(runtime))
        if "--version" in argv:
            return CommandResult(0, "clang version 23.1.2")
        if "-print-target-triple" in argv:
            return CommandResult(0, "x86_64-pc-windows-msvc")
        if "-o" in argv:
            output = argv[argv.index("-o") + 1]
            if _is_non_ascii(output):
                return CommandResult(1, "", "cannot open output file")
            Path(output).write_bytes(b"probe binary")
            return CommandResult(0, "")
        if argv[0].endswith("asan_probe.exe"):
            return CommandResult(
                1, "", "ERROR: AddressSanitizer: heap-buffer-overflow\n"
            )
        return CommandResult(0, "")

    runner = FakeRunner(responder)
    with pytest.raises(NativeToolchainUnavailable) as excinfo:
        probe_native_toolchain(
            _settings(
                tmp_path, native_clang_path=str(clang), native_sdk_root=str(sdk)
            ),
            command_runner=runner,
            probe_root=tmp_path / "probe",
            cache_root=tmp_path / "cache",
        )
    assert excinfo.value.code == "native_build_path_unsupported"
    assert "VULNAGENT_NATIVE_RUN_ROOT" in excinfo.value.repair_hint


def _is_non_ascii(value: str) -> bool:
    return any(ord(char) > 127 for char in value)


def test_libfuzzer_unavailable_is_rejected(tmp_path, monkeypatch):
    clang = _fake_clang(tmp_path)
    sdk = _fake_sdk(tmp_path)
    runtime = _fake_runtime(tmp_path)
    _monkeypatch_msvc(monkeypatch, tmp_path / "msvc")

    def responder(argv):
        if "-print-runtime-dir" in argv:
            return CommandResult(0, str(runtime))
        if "--version" in argv:
            return CommandResult(0, "clang version 23.1.2")
        if "-print-target-triple" in argv:
            return CommandResult(0, "x86_64-pc-windows-msvc")
        if "-o" in argv:
            source = Path(argv[argv.index("-o") + 1]).name
            if "libfuzzer" in source:
                return CommandResult(1, "", "unable to find fuzzer runtime")
            Path(argv[argv.index("-o") + 1]).write_bytes(b"probe binary")
            return CommandResult(0, "")
        if argv[0].endswith("asan_probe.exe"):
            return CommandResult(
                1, "", "ERROR: AddressSanitizer: heap-buffer-overflow\n"
            )
        return CommandResult(0, "")

    runner = FakeRunner(responder)
    with pytest.raises(NativeToolchainUnavailable) as excinfo:
        probe_native_toolchain(
            _settings(
                tmp_path,
                native_clang_path=str(clang),
                native_sdk_root=str(sdk),
            ),
            command_runner=runner,
            probe_root=tmp_path / "probe",
            cache_root=tmp_path / "cache",
        )
    assert excinfo.value.code == "libfuzzer_unavailable"
