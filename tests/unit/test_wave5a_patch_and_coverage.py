"""Wave 5A Stage 1b offline contracts: LSan/coverage feedback and coverage rebuild."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from vulnagent.sandbox.warm_arvo_container import WarmArvoContainer


def _load_loop_module():
    path = Path(__file__).resolve().parents[2] / "experiments" / "run_patch_loop.py"
    name = "run_patch_loop_wave5a_contract"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _write_fake_coverage_outputs(work: Path, *, statuses: list[str]) -> None:
    (work / "coverage_build_mode.txt").write_text(
        "lightweight_coverage", encoding="utf-8")
    (work / "coverage_compile_light.log").write_text(
        "lightweight compile ok\n", encoding="utf-8")
    (work / "coverage_run.log").write_text("corpus run ok\n", encoding="utf-8")
    (work / "run.profraw").write_bytes(b"corpus-profraw")
    payload = {
        "data": [], "type": "llvm.coverage.json.export", "version": "2.0.1",
    }
    (work / "coverage.json").write_text(json.dumps(payload), encoding="utf-8")
    (work / "sigflush.status").write_text("ok", encoding="utf-8")
    for index, status in enumerate(statuses):
        (work / f"poc_{index}.status").write_text(status, encoding="utf-8")
        if status == "ok":
            (work / f"poc_{index}.profraw").write_bytes(b"poc-profraw")
            (work / f"poc_{index}.json").write_text(
                json.dumps(payload), encoding="utf-8")


class _RestoreCoverageDocker:
    """Fake docker that records restore ordering and materialises outputs."""

    def __init__(self, work: Path, statuses: list[str]) -> None:
        self.work = work
        self.statuses = statuses
        self.script = ""
        self.restore_commands: list[str] = []
        self.order: list[str] = []

    def __call__(self, argv, *, timeout):
        if argv[:2] != ["docker", "exec"]:
            return 0, ""
        command = argv[-1] if argv else ""
        if "coverage_build_mode.txt" in command:
            self.script = command
            _write_fake_coverage_outputs(self.work, statuses=self.statuses)
            return 0, "coverage ok\n"
        if "restore_compile.log" in command:
            self.order.append("rebuild_normal")
            return 0, "restore ok\n"
        if "tar -xf /ws/coverage_src_snapshot.tar" in command:
            self.restore_commands.append(command)
            self.order.append("restore_snapshot")
            return 0, "restored\n"
        return 0, ""


def test_collect_llvm_coverage_restores_snapshot_before_plain_rebuild(
        tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    snapshot = work / "coverage_src_snapshot.tar"
    snapshot.write_bytes(b"tar-snapshot")
    docker = _RestoreCoverageDocker(work, ["ok"])
    container = WarmArvoContainer(
        image="n132/arvo:42123-vul", project="tinygltf", fuzzer="fuzz_gltf",
        source_root=source, work_dir=work, corpus_dir=corpus,
        docker="docker", runner=docker)
    container.container_id = "cid"
    result = container.collect_llvm_coverage(poc_names=["poc.bin"])
    container.container_id = ""

    assert result.status == "ok"
    assert result.build_mode == "lightweight_coverage"
    assert result.restored_normal_build is True
    assert result.coverage_source_restored is True
    assert result.sigflush_status == "ok"
    assert docker.restore_commands
    assert docker.order == ["restore_snapshot", "rebuild_normal"]
    # Temporary coverage-only ASan stripping and snapshot restore are present.
    assert "coverage_src_snapshot.tar" in docker.script
    assert "restore_coverage_source" in docker.script
    assert "strip_asan_build_flags" in docker.script
    assert "s/-fsanitize=address,fuzzer/-fsanitize=fuzzer/g" in docker.script
    assert "s/-fsanitize=address//g" in docker.script
    # Do not false-positive on libFuzzer's help text mentioning ASan.
    assert "nm /out/fuzz_gltf 2>/dev/null | grep -q '__asan_init'" in docker.script
    assert "AddressSanitizer:DEADLYSIGNAL" in docker.script
    assert "grep -q 'AddressSanitizer';" not in docker.script
    # Signal fallback compiles a preload shim and runs the PoC through env.
    assert "va_sigflush.c" in docker.script
    assert "__llvm_profile_write_file" in docker.script
    assert "env $SIGFLUSH_ENV $TIMEOUT_CMD" in docker.script


def test_collect_llvm_coverage_marks_restore_failure_honestly(
        tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    (work / "coverage_src_snapshot.tar").write_bytes(b"tar-snapshot")

    class _FailingRestoreDocker(_RestoreCoverageDocker):
        def __call__(self, argv, *, timeout):
            command = argv[-1] if argv else ""
            if ("tar -xf /ws/coverage_src_snapshot.tar" in command
                    and "coverage_build_mode.txt" not in command):
                self.restore_commands.append(command)
                self.order.append("restore_snapshot")
                return 1, "tar failed\n"
            return super().__call__(argv, timeout=timeout)

    docker = _FailingRestoreDocker(work, ["ok"])
    container = WarmArvoContainer(
        image="n132/arvo:42123-vul", project="tinygltf", fuzzer="fuzz_gltf",
        source_root=source, work_dir=work, corpus_dir=corpus,
        docker="docker", runner=docker)
    container.container_id = "cid"
    result = container.collect_llvm_coverage(poc_names=["poc.bin"])
    container.container_id = ""

    assert result.coverage_source_restored is False
    assert result.restored_normal_build is False
    assert docker.order == ["restore_snapshot", "rebuild_normal"]


def test_discover_crash_scope_audit_classifies_library_and_harness(
        tmp_path: Path) -> None:
    loop = _load_loop_module()
    root = tmp_path / "source"
    (root / "src").mkdir(parents=True)
    (root / "fuzz").mkdir()
    (root / "src" / "json_reader.cpp").write_text(
        "void Json::Reader::parse() {}\n", encoding="utf-8")
    (root / "fuzz" / "fuzz_json.cpp").write_text(
        "int LLVMFuzzerTestOneInput() { return 0; }\n", encoding="utf-8")
    (root / "meson.build").write_text("project('jsoncpp')\n", encoding="utf-8")
    (root / "fuzz" / "meson.build").write_text(
        "executable('fuzz_json', 'fuzz_json.cpp')\n", encoding="utf-8")
    log = (
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n"
        "    #0 0x1000 in Json::Reader::parse /src/jsoncpp/src/json_reader.cpp:42\n"
        "    #1 0x2000 in LLVMFuzzerTestOneInput /src/jsoncpp/fuzz/fuzz_json.cpp:9\n"
        "    #2 0x3000 in __libc_start_main /usr/src/glibc/start.c:10\n"
    )

    audit = loop.discover_crash_scope_audit(
        log, root, project="jsoncpp", fuzzer="fuzz_json")
    assert audit["schema"] == "crash-scope-audit/1"
    assert audit["fault_location"] == "library"
    assert audit["fault_in_library"] is True
    assert audit["fault_in_harness"] is False
    assert audit["harness_files_discovered"] == ["fuzz/fuzz_json.cpp"]
    assert audit["investigator_harness_readable"] is True
    assert audit["build_files_discovered"][:2] == [
        "fuzz/meson.build", "meson.build"]
    assert [frame["role"] for frame in audit["frames"]] == [
        "library", "harness", "library"]

    harness_first = (
        "==1==ERROR: AddressSanitizer: SEGV on address 0x0\n"
        "    #0 0x2000 in LLVMFuzzerTestOneInput /src/jsoncpp/fuzz/fuzz_json.cpp:9\n"
        "    #1 0x1000 in Json::Reader::parse /src/jsoncpp/src/json_reader.cpp:42\n"
    )
    audit_harness = loop.discover_crash_scope_audit(
        harness_first, root, project="jsoncpp", fuzzer="fuzz_json")
    assert audit_harness["fault_location"] == "harness"
    assert audit_harness["fault_in_harness"] is True
    assert audit_harness["fault_in_library"] is False

    # Container paths containing build/../ must resolve against the exported
    # source root (jsoncpp's fuzz.cpp lives under build/../src/test_lib_json).
    root_extra = tmp_path / "source_extra"
    (root_extra / "src" / "test_lib_json").mkdir(parents=True)
    (root_extra / "src" / "test_lib_json" / "fuzz.cpp").write_text(
        "int LLVMFuzzerTestOneInput() { return 0; }\n", encoding="utf-8")
    nested = (
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n"
        "    #0 0x1 in skipSpaces /src/jsoncpp/src/lib_json/json_reader.cpp:1282\n"
        "    #1 0x2 in LLVMFuzzerTestOneInput "
        "/src/jsoncpp/build/../src/test_lib_json/fuzz.cpp:44\n"
    )
    audit_nested = loop.discover_crash_scope_audit(
        nested, root_extra, project="jsoncpp", fuzzer="jsoncpp_fuzzer")
    assert audit_nested["harness_files_discovered"] == [
        "src/test_lib_json/fuzz.cpp"]
    assert audit_nested["fault_location"] == "harness"


def test_feedback_for_leak_excerpt_includes_six_frames_and_keep_free_guard(
        tmp_path: Path) -> None:
    loop = _load_loop_module()
    leak_log = tmp_path / "leak_poc.log"
    leak_log.write_text(
        "==1==ERROR: LeakSanitizer: detected memory leaks\n\n"
        "Direct leak of 64 byte(s) in 1 object(s) allocated from:\n"
        + "".join(
            f"    #{i} 0x1000 in alloc_stack_{i} /src/demo/code.c:{10 + i}\n"
            for i in range(9))
        + "SUMMARY: LeakSanitizer: 64 byte(s) leaked\n",
        encoding="utf-8")
    outcome = type("Outcome", (), {
        "reasons": ["leak_detected"],
        "logs": {"leak_poc": str(leak_log)},
        "applied": True, "ft_baseline": 100, "ft_fixed": 100,
    })()
    text = loop.feedback_for(outcome)
    assert "Direct leak of 64 byte(s)" in text
    assert "alloc_stack_5" in text
    assert "alloc_stack_6" not in text
    assert "Keep the crash fix intact" in text
    assert "never delete or weaken an existing free()" in text