"""T11: native products stay under artifacts and never move code_tree_hash."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

from vulnagent.core.checkpoint import _application_code_tree_hash
from vulnagent.fuzz.engines import native_campaign
from vulnagent.fuzz.engines.native_campaign import NativeCampaignEngine
from vulnagent.fuzz.native_builder import NativeBuildResult
from vulnagent.fuzz.native_spec import (
    NATIVE_SPEC_SCHEMA,
    load_native_campaign_spec,
    snapshot_sources,
)
from vulnagent.research.content_manifest import build_content_manifest
from vulnagent.sandbox.native_toolchain import CommandResult, NativeToolchainStatus

RUN_ID = "b" * 20


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    (target / "harness").mkdir(parents=True)
    (target / "lib.c").write_text("int helper(void){return 0;}\n", encoding="utf-8")
    (target / "harness" / "fuzz_target.c").write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long s){return 0;}\n",
        encoding="utf-8",
    )
    return target


def _request(target: Path, run_id: str) -> object:
    from vulnagent.contracts import FuzzRequest

    return FuzzRequest(
        task_id="task-native",
        target_id="target-native",
        target_path=str(target),
        authorized=True,
        metadata={
            "task_run_id": run_id,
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
            },
        },
    )


def _engine(tmp_path: Path) -> NativeCampaignEngine:
    return NativeCampaignEngine(
        SimpleNamespace(native_run_root=str(tmp_path / "artifacts")),
        toolchain_probe=lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("snapshot must be verified before probing")
        ),
        command_runner=lambda *a, **k: None,
    )


def test_invalid_run_id_is_refused_before_any_output(tmp_path):
    engine = _engine(tmp_path)
    result = asyncio.run(
        engine.run(_request(_target(tmp_path), "not-a-valid-run-id"))
    )
    assert result.executed is False
    assert result.metadata["reason"] == "native_run_id_missing"
    assert list((tmp_path / "artifacts").glob("*")) == []


def test_run_root_is_the_run_id_not_the_task_id(tmp_path):
    engine = _engine(tmp_path)
    assert engine._run_root("task-native", RUN_ID) == (
        tmp_path / "artifacts" / RUN_ID
    )


def test_artifacts_tree_does_not_change_code_tree_hash():
    root = Path("artifacts") / "native_fuzz" / "_tree_hash_probe"
    _application_code_tree_hash.cache_clear()
    before = _application_code_tree_hash()
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "src" / "x.c").write_text("int x;", encoding="utf-8")
    (root / "build").mkdir(exist_ok=True)
    (root / "build" / "demo.exe").write_bytes(b"bin")
    (root / "logs").mkdir(exist_ok=True)
    (root / "logs" / "campaign.log").write_text("log", encoding="utf-8")
    _application_code_tree_hash.cache_clear()
    after = _application_code_tree_hash()
    assert before == after

    for path in sorted(root.rglob("*"), reverse=True):
        if path.is_file():
            path.unlink()
        elif path.is_dir():
            path.rmdir()
    _application_code_tree_hash.cache_clear()
    final = _application_code_tree_hash()
    assert before == final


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


def test_snapshot_leaves_target_tree_unchanged(tmp_path):
    target = _target(tmp_path)
    request = _request(target, RUN_ID)
    before = build_content_manifest(target)["tree_hash"]

    spec = load_native_campaign_spec(request)
    snapshot_sources(spec, tmp_path / "artifacts" / RUN_ID)

    assert build_content_manifest(target)["tree_hash"] == before
    assert not list(target.rglob("build"))

def test_engine_products_stay_inside_the_run_root(tmp_path, monkeypatch):
    runner = NoCrashRunner()
    engine = NativeCampaignEngine(
        SimpleNamespace(native_run_root=str(tmp_path / "artifacts")),
        toolchain_probe=lambda *a, **k: _toolchain(),
        command_runner=runner,
    )

    def fake_build(spec, snapshot, run_root, toolchain):
        binary = Path(run_root) / "build" / "bin" / "demo.exe"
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

    monkeypatch.setattr(native_campaign, "build_native_campaign", fake_build)
    result = asyncio.run(engine.run(_request(_target(tmp_path), RUN_ID)))

    assert result.executed is True
    run_root = tmp_path / "artifacts" / RUN_ID
    for relative in ("build", "corpus", "crashes", "logs"):
        assert (run_root / relative).is_dir()
    assert (run_root / "native_run_identity.json").is_file()
    assert (run_root / "logs" / "smoke.log").is_file()
    assert (run_root / "logs" / "campaign.log").is_file()
    artifacts_root = tmp_path / "artifacts"
    assert all(
        path.resolve().is_relative_to(run_root.resolve())
        for path in artifacts_root.rglob("*")
        if path.is_file()
    )


class NoCrashRunner:
    def __call__(self, argv, timeout):
        if "-artifact_prefix=" in " ".join(argv):
            return CommandResult(0, "#200 DONE cov: 11 corp: 1/1b\n", "")
        return CommandResult(0, "INITED\n", "")


def test_two_tasks_with_distinct_run_ids_never_share_a_corpus(tmp_path):
    first = NativeCampaignEngine(
        SimpleNamespace(native_run_root=str(tmp_path / "artifacts")),
        toolchain_probe=lambda *a, **k: _toolchain(),
        command_runner=NoCrashRunner(),
    )
    second = NativeCampaignEngine(
        SimpleNamespace(native_run_root=str(tmp_path / "artifacts")),
        toolchain_probe=lambda *a, **k: _toolchain(),
        command_runner=NoCrashRunner(),
    )
    first_root = first._run_root("task-one", "1" * 20)
    second_root = second._run_root("task-two", "2" * 20)
    assert first_root != second_root
    first_root.mkdir(parents=True)
    second_root.mkdir(parents=True)
    (first_root / "corpus").mkdir()
    (first_root / "corpus" / "seed_000").write_bytes(b"one")
    assert list((second_root).rglob("*")) == []
