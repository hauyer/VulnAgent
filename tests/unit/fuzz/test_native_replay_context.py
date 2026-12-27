"""T9: native candidates carry a hash-bound replay context and no project_replay."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from types import SimpleNamespace

from vulnagent.contracts import FuzzRequest
from vulnagent.fuzz.engines import native_campaign as campaign_module
from vulnagent.fuzz.engines.native_campaign import NativeCampaignEngine
from vulnagent.fuzz.native_builder import NativeBuildResult
from vulnagent.fuzz.native_spec import NATIVE_SPEC_SCHEMA
from vulnagent.sandbox.native_toolchain import (
    CommandResult,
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
    }
    raw.update(overrides)
    return {"native_campaign": raw, "task_run_id": RUN_ID}


def _request(target: Path) -> FuzzRequest:
    return FuzzRequest(
        task_id="task-native",
        target_id="target-native",
        target_path=str(target),
        authorized=True,
        metadata=_metadata(),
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
    log = Path(run_root) / "build" / "build.log"
    log.write_text("$ clang ...\nexit=0\n", encoding="utf-8")
    return NativeBuildResult(
        compiled=True,
        binary_path=str(binary),
        build_command="clang demo",
        build_command_sha256="0" * 64,
        build_log_path=str(log),
        build_log_sha256=hashlib.sha256(log.read_bytes()).hexdigest(),
        compiled_units=2,
        reused_prebuilt=False,
        toolchain_fingerprint=toolchain.fingerprint,
    )


class CrashRunner:
    def __init__(self, *, smoke_crash: bool = False) -> None:
        self.smoke_crash = smoke_crash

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
            prefix = next(
                arg.split("=", 1)[1]
                for arg in argv
                if arg.startswith("-artifact_prefix=")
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
        if self.smoke_crash:
            return CommandResult(
                1, "INITED\n", "ERROR: AddressSanitizer: heap-buffer-overflow\n"
            )
        return CommandResult(0, "INITED\n", "")


def _run_engine(tmp_path: Path, monkeypatch, runner) -> object:
    engine = NativeCampaignEngine(
        _settings(tmp_path),
        toolchain_probe=lambda *a, **k: _toolchain(),
        command_runner=runner,
    )
    monkeypatch.setattr(
        campaign_module,
        "build_native_campaign",
        lambda spec, snapshot, run_root, toolchain: _build_with_binary(
            Path(run_root), toolchain
        ),
    )
    return asyncio.run(engine.run(_request(_target(tmp_path))))


def test_candidate_carries_hash_bound_replay_context(tmp_path, monkeypatch):
    result = _run_engine(tmp_path, monkeypatch, CrashRunner())

    assert result.metadata["gate"]["candidates_allowed"] is True
    descriptors = result.metadata["crash_candidates"]
    assert isinstance(descriptors, list) and len(descriptors) == 1
    descriptor = descriptors[0]
    context = descriptor["metadata"]["replay_context"]

    required = (
        "replay_job_id",
        "discovery_run_id",
        "vuln_sources",
        "input_path",
        "input_sha256",
        "expected_signature",
        "build_material",
        "build_id",
        "source_snapshot_id",
        "harness_validity",
        "target_effectively_tested",
    )
    for key in required:
        assert key in context, f"replay_context missing {key}"

    artifact = Path(descriptor["metadata"]["crash_artifact"])
    assert artifact.is_file()
    measured = hashlib.sha256(artifact.read_bytes()).hexdigest()
    # ReplayJob records the shared SHA-256 prefix convention; the verifier
    # compares it against the full on-disk digest.
    assert measured.startswith(context["input_sha256"])
    assert context["expected_signature"] == "heap-buffer-overflow"
    assert context["discovery_run_id"] == RUN_ID
    assert context["build_material"]["binary_sha256"]
    assert context["harness_validity"]["validity"] == "valid"
    assert context["target_effectively_tested"] is True

    # Native candidates use the ordinary local ReplayVerifier, never the
    # docker project_replay hand-off.
    crash = next(
        item for item in result.evidence
        if item.evidence_type.value == "crash_log"
    )
    assert "project_replay" not in descriptor["metadata"]
    assert descriptor["evidence_ids"] == [crash.evidence_id]
    assert descriptor["cwe_id"] == "CWE-122"


def test_replay_sources_are_the_snapshot_not_the_live_tree(tmp_path, monkeypatch):
    result = _run_engine(tmp_path, monkeypatch, CrashRunner())
    context = result.metadata["crash_candidates"][0]["metadata"]["replay_context"]

    run_root = tmp_path / "artifacts" / RUN_ID
    for source in context["vuln_sources"]:
        path = Path(source)
        assert path.is_file()
        assert run_root in path.parents, f"{path} is outside the snapshot"


def test_crash_evidence_embeds_replay_context_and_run_identity(tmp_path, monkeypatch):
    result = _run_engine(tmp_path, monkeypatch, CrashRunner())
    crash = next(
        item for item in result.evidence
        if item.evidence_type.value == "crash_log"
    )
    assert crash.data["replay_context"]["replay_job_id"]
    assert crash.data["run_identity"]["run_id"] == RUN_ID
    assert crash.data["run_identity"]["schema"] == "native-run-identity/1"
    assert crash.data["run_identity"]["inputs"][0]["sha256"]


def test_blocked_gate_emits_no_candidates(tmp_path, monkeypatch):
    result = _run_engine(tmp_path, monkeypatch, CrashRunner(smoke_crash=True))
    assert result.metadata["gate"]["candidates_allowed"] is False
    assert result.metadata["crash_candidates"] == []
    blocked = [
        item for item in result.evidence
        if item.evidence_type.value == "crash_log"
    ]
    assert len(blocked) == 1
    assert blocked[0].reliability == 0.3
