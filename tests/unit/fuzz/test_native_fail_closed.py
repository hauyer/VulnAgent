"""T12: every refusal row of spec section 5 is fail-closed and observable."""

from __future__ import annotations

import ast
import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest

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

RUN_ID = "b" * 20
DLL_NOT_FOUND = 3221225781  # 0xC0000135
PATH_FAIL_FAST = 3221226505  # 0xC0000409

REPO_ROOT = Path(__file__).resolve().parents[3]


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    (target / "harness").mkdir(parents=True)
    (target / "lib.c").write_text("int helper(void){return 0;}\n", encoding="utf-8")
    (target / "harness" / "fuzz_target.c").write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long s){return 0;}\n",
        encoding="utf-8",
    )
    return target


def _metadata(run_id: str = RUN_ID) -> dict:
    return {
        "native_campaign": {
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
                        "signature": (
                            "int LLVMFuzzerTestOneInput("
                            "const uint8_t *data, size_t size)"
                        ),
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
        },
        "task_run_id": run_id,
    }


def _settings(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(
        native_run_root=str(tmp_path / "artifacts"),
        native_max_seconds=600,
        native_max_execs=0,
    )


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


def _build_result(run_root: Path, toolchain, *, binary_present: bool) -> NativeBuildResult:
    binary = Path(run_root) / "build" / "bin" / "demo.exe"
    if binary_present:
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_bytes(b"__asan_report_load1 fake binary")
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


class ScriptedRunner:
    """Records every argv and returns scripted smoke/campaign results."""

    def __init__(
        self,
        *,
        smoke: CommandResult | None = None,
        campaign: CommandResult | None = None,
        on_smoke=None,
    ) -> None:
        self.calls: list[list[str]] = []
        self.smoke = smoke or CommandResult(0, "INITED\n", "")
        self.campaign = campaign or CommandResult(0, "", "")
        self.on_smoke = on_smoke

    @property
    def campaign_calls(self) -> list[list[str]]:
        return [argv for argv in self.calls if "-artifact_prefix=" in " ".join(argv)]

    def __call__(self, argv, timeout):
        self.calls.append(list(argv))
        if "-artifact_prefix=" in " ".join(argv):
            return self.campaign
        if self.on_smoke is not None:
            self.on_smoke()
        return self.smoke


def _exercise(
    tmp_path: Path,
    monkeypatch,
    *,
    authorized: bool = True,
    run_id: str = RUN_ID,
    time_budget: int = 1,
    probe_error: str | None = None,
    probe_detail: str = "preflight refused",
    build_error: str | None = None,
    binary_present: bool = True,
    runner: ScriptedRunner | None = None,
):
    """Run one engine exercise and return (result, probe_calls, runner)."""

    probe_calls: list[str] = []

    def probe(*args, **kwargs):
        probe_calls.append("probe")
        if probe_error is not None:
            raise NativeToolchainUnavailable(
                probe_error, probe_detail, "see native-preflight"
            )
        return _toolchain()

    runner = runner or ScriptedRunner()

    def builder(spec, snapshot, run_root, toolchain):
        if build_error is not None:
            raise NativeBuildError(build_error, "synthetic build refusal")
        return _build_result(Path(run_root), toolchain, binary_present=binary_present)

    monkeypatch.setattr(native_campaign, "build_native_campaign", builder)
    engine = NativeCampaignEngine(
        _settings(tmp_path),
        toolchain_probe=probe,
        command_runner=runner,
    )
    request = FuzzRequest(
        task_id="task-native",
        target_id="target-native",
        target_path=str(_target(tmp_path)),
        authorized=authorized,
        time_budget_seconds=time_budget,
        metadata=_metadata(run_id),
    )
    return asyncio.run(engine.run(request)), probe_calls, runner


def _assert_refused(result, reason_code: str) -> None:
    assert result.executed is False
    assert result.metadata["failed"] is True
    assert result.metadata["reason_code"] == reason_code
    assert result.metadata["crash_candidates"] == []
    assert len(result.evidence) >= 1
    assert all(item.source == "native.fuzz" for item in result.evidence)


def test_unauthorized_is_refused_without_work(tmp_path, monkeypatch):
    result, probe_calls, runner = _exercise(
        tmp_path, monkeypatch, authorized=False
    )
    _assert_refused(result, "native_authorization_missing")
    assert probe_calls == []
    assert runner.calls == []


def test_invalid_run_id_is_refused_without_work(tmp_path, monkeypatch):
    result, probe_calls, runner = _exercise(
        tmp_path, monkeypatch, run_id="not-hex"
    )
    _assert_refused(result, "native_run_id_missing")
    assert result.metadata["run_id"] is None
    assert probe_calls == []
    assert runner.calls == []


@pytest.mark.parametrize(
    "code",
    [
        "clang_missing",
        "clang_target_not_msvc",
        "sdk_missing",
        "msvc_toolset_missing",
        "asan_runtime_missing",
        "asan_not_effective",
    ],
)
def test_toolchain_refusal_rows(tmp_path, monkeypatch, code):
    result, probe_calls, runner = _exercise(
        tmp_path, monkeypatch, probe_error=code
    )
    _assert_refused(result, code)
    assert probe_calls == ["probe"]
    assert runner.calls == []
    assert "repair:" in result.metadata["detail"]


def test_asan_runtime_dll_missing_at_launch(tmp_path, monkeypatch):
    runner = ScriptedRunner(smoke=CommandResult(DLL_NOT_FOUND, "", ""))
    result, _, runner = _exercise(tmp_path, monkeypatch, runner=runner)
    _assert_refused(result, "asan_runtime_load_failed")
    assert len(runner.calls) == 1  # only the smoke launch
    assert runner.campaign_calls == []


def test_build_failure_row(tmp_path, monkeypatch):
    result, _, runner = _exercise(
        tmp_path, monkeypatch, build_error="native_build_failed"
    )
    _assert_refused(result, "native_build_failed")
    assert runner.calls == []


def test_build_not_instrumented_row(tmp_path, monkeypatch):
    result, _, runner = _exercise(
        tmp_path, monkeypatch, build_error="native_build_not_instrumented"
    )
    _assert_refused(result, "native_build_not_instrumented")
    assert runner.calls == []


def test_build_path_fail_fast_row(tmp_path, monkeypatch):
    runner = ScriptedRunner(smoke=CommandResult(PATH_FAIL_FAST, "", ""))
    result, _, runner = _exercise(tmp_path, monkeypatch, runner=runner)
    _assert_refused(result, "native_build_path_unsupported")
    assert runner.campaign_calls == []


def test_missing_binary_row(tmp_path, monkeypatch):
    result, _, runner = _exercise(tmp_path, monkeypatch, binary_present=False)
    _assert_refused(result, "native_build_no_binary")
    assert runner.calls == []


def test_smoke_unknown_row(tmp_path, monkeypatch):
    runner = ScriptedRunner(smoke=CommandResult(0, "", ""))
    result, _, runner = _exercise(tmp_path, monkeypatch, runner=runner)
    _assert_refused(result, "native_smoke_unknown")
    assert runner.campaign_calls == []


def test_target_launch_failure_row(tmp_path, monkeypatch):
    runner = ScriptedRunner(smoke=CommandResult(1, "no output\n", ""))
    result, _, runner = _exercise(tmp_path, monkeypatch, runner=runner)
    _assert_refused(result, "target_launch_failed")
    assert runner.campaign_calls == []


def test_metrics_incomplete_row(tmp_path, monkeypatch):
    runner = ScriptedRunner(
        smoke=CommandResult(0, "INITED\n", ""),
        campaign=CommandResult(0, "", ""),
    )
    result, _, runner = _exercise(tmp_path, monkeypatch, runner=runner)
    _assert_refused(result, "native_metrics_incomplete")
    assert len(runner.calls) == 2
    assert result.metadata["failed"] is True


def test_budget_zero_row(tmp_path, monkeypatch):
    result, probe_calls, runner = _exercise(
        tmp_path, monkeypatch, time_budget=0
    )
    _assert_refused(result, "native_budget_exhausted")
    assert probe_calls == []
    assert runner.calls == []


def test_cancellation_row(tmp_path, monkeypatch):
    engine_holder: list[NativeCampaignEngine] = []

    def cancel():
        engine_holder[0].cancel_task("task-native")

    runner = ScriptedRunner(on_smoke=cancel)

    def probe(*args, **kwargs):
        return _toolchain()

    def builder(spec, snapshot, run_root, toolchain):
        return _build_result(Path(run_root), toolchain, binary_present=True)

    monkeypatch.setattr(native_campaign, "build_native_campaign", builder)
    engine = NativeCampaignEngine(
        _settings(tmp_path), toolchain_probe=probe, command_runner=runner
    )
    engine_holder.append(engine)
    request = FuzzRequest(
        task_id="task-native",
        target_id="target-native",
        target_path=str(_target(tmp_path)),
        authorized=True,
        metadata=_metadata(),
    )
    result = asyncio.run(engine.run(request))
    _assert_refused(result, "native_cancelled")
    assert runner.campaign_calls == []


def _silent_exception_handlers(path: Path) -> list[int]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.ExceptHandler)
        and node.body
        and all(isinstance(stmt, ast.Pass) for stmt in node.body)
    ]


@pytest.mark.parametrize(
    "relative",
    [
        "src/vulnagent/fuzz/engines/native_campaign.py",
        "src/vulnagent/sandbox/native_toolchain.py",
    ],
)
def test_no_silent_exception_swallow(relative):
    assert _silent_exception_handlers(REPO_ROOT / relative) == []
