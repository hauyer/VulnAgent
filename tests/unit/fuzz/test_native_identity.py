"""T8: content-addressed run identity and mode reproducibility disclosure."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

from vulnagent.fuzz import native_builder
from vulnagent.fuzz.native_builder import NativeBuildResult
from vulnagent.fuzz.native_identity import build_run_identity, write_run_identity
from vulnagent.fuzz.native_spec import NATIVE_SPEC_SCHEMA, load_native_campaign_spec, snapshot_sources
from vulnagent.sandbox.native_toolchain import NativeToolchainStatus


def _toolchain() -> NativeToolchainStatus:
    return NativeToolchainStatus(
        clang_path="C:/Program Files/LLVM/bin/clang.exe",
        clang_version="clang version 23.1.2",
        target_triple="x86_64-pc-windows-msvc",
        clang_sha256="c" * 64,
        sdk_root="D:/Windows Kits/10",
        sdk_version="10.0.26100.0",
        msvc_toolset="14.44.35207",
        asan_runtime_dir="C:/Program Files/LLVM/lib/clang/23/lib/windows",
        asan_dll_path="C:/Program Files/LLVM/lib/clang/23/lib/windows/clang_rt.asan_dynamic-x86_64.dll",
        asan_dll_sha256="d" * 64,
        libfuzzer_supported=True,
        probe_passed=True,
        probe_log_sha256="e" * 64,
        fingerprint="f" * 64,
    )


def _setup(tmp_path: Path, *, mode: str = "fixed_runs"):
    target = tmp_path / "target"
    (target / "harness").mkdir(parents=True)
    (target / "lib.c").write_text("int helper(void){return 0;}\n", encoding="utf-8")
    (target / "harness" / "fuzz_target.c").write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long s){return 0;}\n",
        encoding="utf-8",
    )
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
        "seed": 1,
        "workers": 1,
        "format": "demo",
    }
    if mode == "fixed_runs":
        raw.update({"mode": "fixed_runs", "runs": 10})
    else:
        raw.update({"mode": "time_bounded", "max_total_time_s": 30})
    spec = load_native_campaign_spec(
        SimpleNamespace(target_path=str(target), metadata={"native_campaign": raw})
    )
    snapshot = snapshot_sources(spec, tmp_path / "run")
    binary = tmp_path / "run" / "build" / "bin" / "demo.exe"
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_bytes(b"campaign binary")
    build = NativeBuildResult(
        compiled=True,
        binary_path=str(binary),
        build_command="cmd",
        build_command_sha256="0" * 64,
        build_log_path="",
        build_log_sha256="1" * 64,
        compiled_units=2,
        reused_prebuilt=False,
        toolchain_fingerprint="f" * 64,
    )
    return spec, snapshot, build


def _identity(spec, snapshot, build, *, mode_note_runs: int = 10) -> dict:
    return build_run_identity(
        run_id="a" * 20,
        task_id="task",
        target_id="target",
        spec=spec,
        snapshot=snapshot,
        build=build,
        toolchain=_toolchain(),
        executions=mode_note_runs,
        coverage=42,
        execs_per_sec=10,
        crashes=1,
        crash_input_sha256="b" * 64,
        corpus_dir=None,
        campaign_log_sha256="2" * 64,
        smoke_log_sha256="3" * 64,
        gate_verdict="candidate",
    )


def test_identity_records_toolchain_and_build(tmp_path):
    spec, snapshot, build = _setup(tmp_path)
    identity = _identity(spec, snapshot, build)
    assert identity["schema"] == "native-run-identity/1"
    toolchain = identity["toolchain"]
    assert toolchain["target_triple"] == "x86_64-pc-windows-msvc"
    assert toolchain["sdk_version"] == "10.0.26100.0"
    assert toolchain["clang_sha256"] == "c" * 64
    assert identity["asan"]["dll_sha256"] == "d" * 64
    assert identity["build"]["binary_sha256"]
    assert identity["source"]["source_snapshot_id"] == snapshot.snapshot_id
    assert identity["result"]["execs_per_sec"] == 10
    assert identity["inputs"][0]["sha256"] == "b" * 64
    assert identity["config_fingerprint"]
    assert identity["result_fingerprint"]
    assert identity["limitations"]


def test_same_inputs_produce_identical_identity(tmp_path):
    spec, snapshot, build = _setup(tmp_path)
    first = _identity(spec, snapshot, build)
    second = _identity(spec, snapshot, build)
    assert first == second


def test_source_change_changes_identity(tmp_path):
    spec, snapshot, build = _setup(tmp_path)
    first = _identity(spec, snapshot, build)
    (tmp_path / "target" / "lib.c").write_text(
        "int helper(void){return 3;}\n", encoding="utf-8"
    )
    target = tmp_path / "target"
    raw_request = SimpleNamespace(
        target_path=str(target),
        metadata={"native_campaign": _raw_from(spec)},
    )
    new_spec = load_native_campaign_spec(raw_request)
    new_snapshot = snapshot_sources(new_spec, tmp_path / "run2")
    second = _identity(new_spec, new_snapshot, build)
    assert (
        first["source"]["source_snapshot_id"]
        != second["source"]["source_snapshot_id"]
    )


def test_time_bounded_discloses_non_reproducibility(tmp_path):
    spec, snapshot, build = _setup(tmp_path, mode="time_bounded")
    identity = _identity(spec, snapshot, build)
    assert identity["reproducibility"]["per_input_sequence_reproducible"] is False
    assert "not per-input reproducible" in identity["reproducibility"]["note"]


def test_fixed_runs_claims_input_replay_only(tmp_path):
    spec, snapshot, build = _setup(tmp_path)
    identity = _identity(spec, snapshot, build)
    assert identity["reproducibility"]["per_input_sequence_reproducible"] is True
    assert identity["reproducibility"]["crash_replay"] == "same binary and same input"


def test_identity_round_trips_as_json(tmp_path):
    spec, snapshot, build = _setup(tmp_path)
    identity = _identity(spec, snapshot, build)
    path = write_run_identity(tmp_path / "run", identity)
    assert path.name == "native_run_identity.json"
    assert path.is_file()
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert loaded == identity


def test_optimization_level_is_part_of_the_run_identity(tmp_path):
    spec, snapshot, build = _setup(tmp_path)
    build = replace(
        build,
        optimization_level="-O0",
        forced_flags=native_builder.forced_flag_text("-O0"),
    )
    first = _identity(spec, snapshot, build)
    second = _identity(
        spec,
        snapshot,
        replace(
            build,
            optimization_level="-O1",
            forced_flags=native_builder.forced_flag_text("-O1"),
        ),
    )
    assert first["build"]["optimization_level"] == "-O0"
    assert second["build"]["optimization_level"] == "-O1"
    assert first["build"]["forced_flags"].split() == [
        "-fsanitize=fuzzer,address", "-g", "-O0", "-fno-omit-frame-pointer",
    ]
    assert second["build"]["forced_flags"].split() == [
        "-fsanitize=fuzzer,address", "-g", "-O1", "-fno-omit-frame-pointer",
    ]
    # Optimization level is part of the identity, not a cosmetic field.
    assert first["config_fingerprint"] != second["config_fingerprint"]


def _raw_from(spec) -> dict:
    return {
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
        "workers": 1,
        "format": "demo",
    }
