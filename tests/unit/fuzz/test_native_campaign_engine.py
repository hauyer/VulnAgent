"""T5: NativeCampaignEngine lifecycle, authorization and fail-closed refusals."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

from vulnagent.contracts import FuzzRequest
from vulnagent.fuzz import native_builder
from vulnagent.fuzz.engines import native_campaign
from vulnagent.fuzz.engines.native_campaign import NativeCampaignEngine
from vulnagent.fuzz.native_builder import NativeBuildError, NativeBuildResult
from vulnagent.fuzz.native_spec import NATIVE_SPEC_SCHEMA
from vulnagent.sandbox.native_toolchain import (
    CommandResult,
    NativeToolchainUnavailable,
    NativeToolchainStatus,
)

RUN_ID = "a" * 20


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    (target / "harness").mkdir(parents=True)
    (target / "lib.c").write_text("int helper(void){return 0;}\n", encoding="utf-8")
    (target / "harness" / "fuzz_target.c").write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long s){return 0;}\n",
        encoding="utf-8",
    )
    return target


def _metadata(**overrides) -> dict:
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
        "workers": 1,
        "format": "demo",
        "task_run_id": RUN_ID,
    }
    raw.update(overrides)
    return {"native_campaign": raw, "task_run_id": RUN_ID}


def _request(target: Path, metadata: dict, *, authorized: bool = True) -> FuzzRequest:
    return FuzzRequest(
        task_id="task-native",
        target_id="target-native",
        target_path=str(target),
        authorized=authorized,
        metadata=metadata,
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


def test_unauthorized_refuses_before_any_work(tmp_path):
    calls: list[str] = []

    def probe(*args, **kwargs):
        calls.append("probe")
        return _toolchain()

    engine = NativeCampaignEngine(_settings(tmp_path), toolchain_probe=probe)
    result = asyncio.run(
        engine.run(_request(_target(tmp_path), _metadata(), authorized=False))
    )
    assert result.executed is False
    assert result.metadata["failed"] is True
    assert result.metadata["reason"] == "native_authorization_missing"
    assert calls == []


def test_invalid_run_id_refused(tmp_path):
    engine = NativeCampaignEngine(_settings(tmp_path), toolchain_probe=lambda *a, **k: _toolchain())
    metadata = _metadata()
    metadata["task_run_id"] = "not-hex"
    metadata["native_campaign"]["task_run_id"] = "not-hex"
    result = asyncio.run(engine.run(_request(_target(tmp_path), metadata)))
    assert result.metadata["reason"] == "native_run_id_missing"
    assert result.metadata["run_id"] is None


def test_spec_error_is_reported_not_fallen_back(tmp_path):
    engine = NativeCampaignEngine(_settings(tmp_path), toolchain_probe=lambda *a, **k: _toolchain())
    result = asyncio.run(
        engine.run(
            _request(
                _target(tmp_path),
                {"native_campaign": {"schema": "bad"}, "task_run_id": RUN_ID},
            )
        )
    )
    assert result.metadata["reason"] == "native_spec_invalid:schema"
    assert result.metadata["run_id"] == RUN_ID


def test_toolchain_unavailable_refuses_without_docker(tmp_path):
    def probe(*args, **kwargs):
        raise NativeToolchainUnavailable(
            "asan_not_effective", "probe saw no heap-buffer-overflow", "rebuild with clang"
        )

    engine = NativeCampaignEngine(_settings(tmp_path), toolchain_probe=probe)
    result = asyncio.run(engine.run(_request(_target(tmp_path), _metadata())))
    assert result.metadata["failed"] is True
    assert result.metadata["reason"] == "asan_not_effective"
    assert "repair:" in result.metadata["detail"]


def test_build_failure_refuses_without_docker(tmp_path, monkeypatch):
    engine = NativeCampaignEngine(_settings(tmp_path), toolchain_probe=lambda *a, **k: _toolchain())

    def failing_build(*args, **kwargs):
        raise NativeBuildError("native_build_compile_failed", "compile failed")

    monkeypatch.setattr(native_campaign, "build_native_campaign", failing_build)
    result = asyncio.run(engine.run(_request(_target(tmp_path), _metadata())))
    assert result.metadata["reason"] == "native_build_compile_failed"
    assert result.executed is False


def test_run_root_is_task_and_run_scoped(tmp_path, monkeypatch):
    captured: list[Path] = []
    engine = NativeCampaignEngine(_settings(tmp_path), toolchain_probe=lambda *a, **k: _toolchain())

    def fake_build(spec, snapshot, run_root, toolchain):
        captured.append(Path(run_root))
        return NativeBuildResult(
            compiled=True,
            binary_path=str(Path(run_root) / "build" / "bin" / "demo.exe"),
            build_command="cmd",
            build_command_sha256="0" * 64,
            build_log_path="",
            build_log_sha256="",
            compiled_units=2,
            reused_prebuilt=False,
            toolchain_fingerprint=toolchain.fingerprint,
        )

    monkeypatch.setattr(native_campaign, "build_native_campaign", fake_build)
    result = asyncio.run(engine.run(_request(_target(tmp_path), _metadata())))
    assert result.metadata["reason"] == "native_build_no_binary"
    assert result.metadata["run_id"] == RUN_ID
    assert captured == [tmp_path / "artifacts" / RUN_ID]
    assert (captured[0] / "src" / "lib.c").is_file()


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


class CampaignRunner:
    def __init__(self, *, smoke_crash: bool = False, crash: bool = True) -> None:
        self.smoke_crash = smoke_crash
        self.crash = crash

    def __call__(self, argv, timeout):
        joined = " ".join(argv)
        if (
            len(argv) == 3
            and argv[1] == "-runs=1"
            and Path(argv[2]).name.startswith("crash-")
        ):
            return CommandResult(
                0,
                "#1 DONE cov: 42 ft: 7\n",
                "ERROR: AddressSanitizer: heap-buffer-overflow\n",
            )
        if "-artifact_prefix=" in joined:
            if self.crash:
                prefix = next(
                    arg.split("=", 1)[1] for arg in argv if arg.startswith("-artifact_prefix=")
                )
                artifact = Path(prefix) / "crash-deadbeef"
                artifact.write_bytes(b"crash input bytes")
                return CommandResult(
                    0,
                    (
                        "#100 INITED cov: 42 ft: 7\n"
                        "#200 DONE cov: 42 ft: 7\n"
                        "exec/s: 10\n"
                        f"Test unit written to {artifact}\n"
                    ),
                    "ERROR: AddressSanitizer: heap-buffer-overflow\n",
                )
            return CommandResult(0, "#200 DONE cov: 11 corp: 1/1b\n", "")
        if self.smoke_crash:
            return CommandResult(
                1, "INITED\n", "ERROR: AddressSanitizer: heap-buffer-overflow\n"
            )
        return CommandResult(0, "INITED\n", "")


def test_campaign_crash_produces_crash_evidence(tmp_path, monkeypatch):
    engine = NativeCampaignEngine(
        _settings(tmp_path),
        toolchain_probe=lambda *a, **k: _toolchain(),
        command_runner=CampaignRunner(),
    )
    monkeypatch.setattr(
        native_campaign,
        "build_native_campaign",
        lambda spec, snapshot, run_root, toolchain: _build_with_binary(
            Path(run_root), toolchain
        ),
    )
    result = asyncio.run(engine.run(_request(_target(tmp_path), _metadata())))
    assert result.executed is True
    assert result.crashes >= 1
    assert result.coverage == 42.0
    assert result.metadata["executions"] >= 100
    assert result.metadata["execs_per_sec"] >= 10
    assert result.metadata["coverage"] >= 1
    assert result.metadata["gate"]["candidates_allowed"] is True
    types = [item.evidence_type.value for item in result.evidence]
    assert "crash_log" in types
    assert "tool_result" in types
    assert "coverage" in types
    crash = next(
        item for item in result.evidence
        if item.evidence_type.value == "crash_log"
    )
    assert crash.data["input_sha256"]
    assert crash.data["run_id"] == RUN_ID
    assert crash.data["sanitizer"] == "heap-buffer-overflow"
    assert crash.source == "native.fuzz"
    assert crash.data["run_identity"]["run_id"] == RUN_ID


def test_campaign_smoke_crash_blocks_candidate(tmp_path, monkeypatch):
    engine = NativeCampaignEngine(
        _settings(tmp_path),
        toolchain_probe=lambda *a, **k: _toolchain(),
        command_runner=CampaignRunner(smoke_crash=True),
    )
    monkeypatch.setattr(
        native_campaign,
        "build_native_campaign",
        lambda spec, snapshot, run_root, toolchain: _build_with_binary(
            Path(run_root), toolchain
        ),
    )
    result = asyncio.run(engine.run(_request(_target(tmp_path), _metadata())))
    assert result.executed is True
    assert result.metadata["gate"]["verdict"] == "smoke_crash_on_seed"
    assert result.metadata["gate"]["candidates_allowed"] is False
    blocked = [
        item for item in result.evidence
        if item.evidence_type.value == "crash_log"
    ]
    assert len(blocked) == 1
    assert blocked[0].reliability == 0.3
    assert blocked[0].data["harness_validity"]["verdict"] == "smoke_crash_on_seed"


def test_campaign_without_crash_reports_stats(tmp_path, monkeypatch):
    engine = NativeCampaignEngine(
        _settings(tmp_path),
        toolchain_probe=lambda *a, **k: _toolchain(),
        command_runner=CampaignRunner(crash=False),
    )
    monkeypatch.setattr(
        native_campaign,
        "build_native_campaign",
        lambda spec, snapshot, run_root, toolchain: _build_with_binary(
            Path(run_root), toolchain
        ),
    )
    result = asyncio.run(engine.run(_request(_target(tmp_path), _metadata())))
    assert result.executed is True
    assert result.crashes == 0
    assert result.metadata["executions"] == 200
    assert result.metadata["failed"] is False
    assert result.metadata["crash_candidates"] == []
    assert all(
        item.evidence_type.value != "crash_log" for item in result.evidence
    )
    assert {
        item.evidence_type.value for item in result.evidence
    } >= {"tool_result", "runtime_trace", "coverage"}
