"""F03.3: ``-use_value_profile`` gate and only-with-flag crash quarantine."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.contracts import FuzzRequest
from vulnagent.fuzz.engines import native_campaign
from vulnagent.fuzz.engines.native_campaign import (
    _campaign_argv,
    NativeCampaignEngine,
)
from vulnagent.fuzz.native_builder import NativeBuildResult
from vulnagent.fuzz.native_spec import NATIVE_SPEC_SCHEMA, load_native_campaign_spec
from vulnagent.fuzz.value_profile_gate import (
    GATE_BASELINE_MISSING,
    GATE_DISABLED,
    GATE_PROBE_REJECTED,
    VALUE_PROFILE_FLAG,
    value_profile_gate,
)
from vulnagent.sandbox.native_toolchain import (
    CommandResult,
    NativeToolchainStatus,
)

RUN_ID = "a" * 20
BINARY = r"C:\build\demo.exe"


# ---------------------------------------------------------------------------
# Gate unit rules
# ---------------------------------------------------------------------------


def test_gate_is_closed_by_default():
    gate = value_profile_gate(enabled=False)
    assert gate.active is False
    assert gate.reason == GATE_DISABLED
    assert gate.flags() == ()


def test_gate_never_opens_without_probe_or_baseline():
    assert value_profile_gate(
        enabled=True, probe_output="", replay_baseline_ready=True
    ).reason == GATE_PROBE_REJECTED
    assert value_profile_gate(
        enabled=True, probe_output="flag ok", replay_baseline_ready=True
    ).active is True
    assert value_profile_gate(
        enabled=True, probe_output="flag ok", replay_baseline_ready=False
    ).reason == GATE_BASELINE_MISSING


def test_gate_rejects_unrecognized_probe():
    gate = value_profile_gate(
        enabled=True,
        probe_output="ERROR: unrecognized flag: -use_value_profile=1",
        replay_baseline_ready=True,
    )
    assert gate.active is False
    assert gate.reason == GATE_PROBE_REJECTED
    assert gate.flags() == ()


def test_value_profile_flag_absent_from_default_argv(tmp_path):
    target = _target(tmp_path)
    spec = load_native_campaign_spec(_request(target, _raw(workers=1)))
    argv, _ = _campaign_argv(
        BINARY, spec, tmp_path / "corpus", tmp_path / "crashes", _settings(tmp_path)
    )
    assert argv == [
        BINARY,
        "-runs=10",
        "-seed=1",
        f"-artifact_prefix={(tmp_path / 'crashes').as_posix()}/",
        str(tmp_path / "corpus"),
    ]
    assert VALUE_PROFILE_FLAG not in argv


def test_value_profile_flag_only_when_gate_active(tmp_path):
    target = _target(tmp_path)
    spec = load_native_campaign_spec(
        _request(target, _raw(workers=1, use_value_profile=True))
    )
    corpus_dir = tmp_path / "corpus"
    artifact_dir = tmp_path / "crashes"
    active = value_profile_gate(
        enabled=True, probe_output="probe ok", replay_baseline_ready=True
    )
    argv, _ = _campaign_argv(
        BINARY, spec, corpus_dir, artifact_dir, _settings(tmp_path)
    )
    argv_active, _ = _campaign_argv(
        BINARY, spec, corpus_dir, artifact_dir, _settings(tmp_path),
        value_profile_flags=active.flags(),
    )
    assert VALUE_PROFILE_FLAG not in argv
    assert argv_active == [
        BINARY,
        "-runs=10",
        "-seed=1",
        VALUE_PROFILE_FLAG,
        f"-artifact_prefix={artifact_dir.as_posix()}/",
        str(corpus_dir),
    ]


def test_non_bool_use_value_profile_is_rejected(tmp_path):
    with pytest.raises(Exception) as raised:
        load_native_campaign_spec(
            _request(_target(tmp_path), _raw(workers=1, use_value_profile="yes"))
        )
    assert "native_spec_invalid:use_value_profile" in str(raised.value)


# ---------------------------------------------------------------------------
# Engine quarantine: only-with-flag crashes never become candidates
# ---------------------------------------------------------------------------


class ValueProfileRunner:
    """Crash only when the campaign argv carries ``-use_value_profile``."""

    def __init__(self, *, crash_only_with_flag: bool) -> None:
        self.crash_only_with_flag = crash_only_with_flag

    def __call__(self, argv, timeout):
        joined = " ".join(argv)
        if len(argv) == 3 and argv[1] == "-runs=1":
            # Replay argv never carries the flag.
            if self.crash_only_with_flag:
                return CommandResult(0, "#1 DONE cov: 11\n", "")
            return CommandResult(
                0, "#1 DONE cov: 42\n", "ERROR: AddressSanitizer: heap-buffer-overflow\n"
            )
        if "-artifact_prefix=" in joined:
            prefix = next(
                arg.split("=", 1)[1] for arg in argv
                if arg.startswith("-artifact_prefix=")
            )
            artifact = Path(prefix) / "crash-deadbeef"
            artifact.write_bytes(b"crash input bytes")
            if self.crash_only_with_flag and VALUE_PROFILE_FLAG not in argv:
                return CommandResult(0, "#100 DONE cov: 11\n", "")
            return CommandResult(
                0,
                "#100 INITED cov: 42 ft: 7\n"
                "#200 DONE cov: 42 ft: 7\n"
                "exec/s: 10\n"
                f"Test unit written to {artifact}\n",
                "ERROR: AddressSanitizer: heap-buffer-overflow\n",
            )
        return CommandResult(0, "INITED\n", "")


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    (target / "harness").mkdir(parents=True)
    (target / "lib.c").write_text("int helper(void){return 0;}\n", encoding="utf-8")
    (target / "harness" / "fuzz_target.c").write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long s){return 0;}\n",
        encoding="utf-8",
    )
    return target


def _raw(**overrides):
    raw = {
        "schema": NATIVE_SPEC_SCHEMA,
        "source_root": ".",
        "source_files": ["lib.c"],
        "include_dirs": [],
        "defines": {},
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
        "binary_name": "demo.exe",
        "mode": "fixed_runs",
        "runs": 10,
        "seed": 1,
        "format": "demo",
        "task_run_id": RUN_ID,
    }
    raw.update(overrides)
    return raw


def _request(target: Path, raw, **metadata) -> FuzzRequest:
    base = {"native_campaign": raw, "task_run_id": RUN_ID}
    base.update(metadata)
    return FuzzRequest(
        task_id="task-vp",
        target_id="target-vp",
        target_path=str(target),
        authorized=True,
        metadata=base,
    )


def _settings(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(native_run_root=str(tmp_path / "artifacts"))


def _toolchain() -> NativeToolchainStatus:
    return NativeToolchainStatus(
        clang_path="C:/Program Files/LLVM/bin/clang.exe",
        clang_version="clang version 23.1.2",
        target_triple="x86_64-pc-windows-msvc",
        clang_sha256="c" * 64,
        sdk_root="D:/Windows Kits/10",
        sdk_version="10.0.26100.0",
        msvc_toolset="14.44",
        asan_runtime_dir="C:/runtime",
        asan_dll_path="C:/runtime/clang_rt.asan_dynamic-x86_64.dll",
        asan_dll_sha256="d" * 64,
        libfuzzer_supported=True,
        probe_passed=True,
        probe_log_sha256="e" * 64,
        fingerprint="f" * 64,
    )


def _build_with_binary(run_root: Path, toolchain) -> NativeBuildResult:
    binary = Path(run_root) / "build" / "bin" / "demo.exe"
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_bytes(b"campaign binary")
    return NativeBuildResult(
        compiled=True,
        binary_path=str(binary),
        build_command="cmd",
        build_command_sha256="0" * 64,
        build_log_path="",
        build_log_sha256="",
        compiled_units=2,
        reused_prebuilt=False,
        toolchain_fingerprint=toolchain.fingerprint,
    )


def _run_engine(tmp_path, monkeypatch, *, crash_only_with_flag: bool):
    engine = NativeCampaignEngine(
        _settings(tmp_path),
        toolchain_probe=lambda *a, **k: _toolchain(),
        command_runner=ValueProfileRunner(
            crash_only_with_flag=crash_only_with_flag
        ),
    )
    monkeypatch.setattr(
        native_campaign,
        "build_native_campaign",
        lambda spec, snapshot, run_root, toolchain: _build_with_binary(
            Path(run_root), toolchain
        ),
    )
    request = _request(
        _target(tmp_path),
        _raw(workers=1, use_value_profile=True),
        value_profile_probe_output="probe: flag accepted",
        value_profile_replay_baseline_ready=True,
    )
    return asyncio.run(engine.run(request))


def test_only_value_profile_crash_is_quarantined(tmp_path, monkeypatch):
    # Reverse acceptance: quarantine=1 / accepted=0 must hold here.
    result = _run_engine(tmp_path, monkeypatch, crash_only_with_flag=True)

    assert result.executed is True
    assert result.metadata["value_profile"]["active"] is True
    assert result.metadata["value_profile"]["value_profile_only_repro"] is True
    assert result.metadata["value_profile"]["quarantined_crashes"] == 1
    assert result.metadata["crash_candidates"] == []
    quarantine = [
        item for item in result.evidence
        if item.data.get("value_profile_only_repro") is True
    ]
    assert len(quarantine) == 1
    assert quarantine[0].data["reason_code"] == "value_profile_only_repro"


def test_crash_replays_without_flag_is_accepted(tmp_path, monkeypatch):
    result = _run_engine(tmp_path, monkeypatch, crash_only_with_flag=False)

    assert result.executed is True
    assert result.metadata["value_profile"]["active"] is True
    assert result.metadata["value_profile"]["value_profile_only_repro"] is False
    assert result.metadata["value_profile"]["quarantined_crashes"] == 0
    assert result.metadata["crash_candidates"]
    assert not any(
        item.data.get("value_profile_only_repro") is True
        for item in result.evidence
    )
