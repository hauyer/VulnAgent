"""Warm ARVO container plumbing and no-gdb runtime probes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnagent.sandbox.warm_arvo_container import (
    ExecResult,
    WarmArvoContainer,
    WarmArvoContainerError,
    run_probe_source,
    validate_probe_expressions,
)


class _FakeDocker:
    def __init__(self) -> None:
        self.calls: list[tuple[list[str], float]] = []
        self.removed = False

    def __call__(self, argv, *, timeout):
        self.calls.append((list(argv), float(timeout)))
        if argv[:3] == ["docker", "run", "-d"]:
            return 0, "fake-container-id\n"
        if argv[:3] == ["docker", "rm", "-f"]:
            self.removed = True
            return 0, "fake-container-id\n"
        if argv[:2] == ["docker", "exec"]:
            command = argv[-1]
            if "sha256sum" in command:
                return 0, "a" * 64 + "  /out/fuzzer\n"
            return 0, "ok\n"
        return 0, ""


def test_probe_expression_validation_rejects_writes_and_calls() -> None:
    assert validate_probe_expressions(["len", "buf->len", "data[0] + 1"]) == (
        "len", "buf->len", "data[0] + 1")
    with pytest.raises(WarmArvoContainerError):
        validate_probe_expressions(["len = 1"])
    with pytest.raises(WarmArvoContainerError):
        validate_probe_expressions(["danger(x)"])
    with pytest.raises(WarmArvoContainerError):
        validate_probe_expressions(["x; y"])


def test_probe_source_inserts_one_line_and_preserves_original_line(
        tmp_path: Path) -> None:
    source = "int f(int *p) {\n    return p[10];\n}\n"
    probe = run_probe_source(source, file="x.c", line=2, expressions=["p[10]"])
    assert "#include <stdio.h>" in probe
    assert probe.count("VA_PROBE") == 1
    assert "x.c" in probe
    assert "return p[10];" in probe


def test_warm_container_start_exec_and_cleanup(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "x.c").write_text("int x;\n", encoding="utf-8")
    work = tmp_path / "work"
    docker = _FakeDocker()
    container = WarmArvoContainer(
        image="n132/arvo:1-vul", project="demo", fuzzer="fuzz_demo",
        source_root=source, work_dir=work, docker="docker", runner=docker)
    with container:
        assert container.running
        result = container.exec("true", timeout=5)
        assert result.ok
        assert container.binary_sha256() == "a" * 64
        target = container.put_bytes("poc.bin", b"abc")
        assert target.read_bytes() == b"abc"
    assert not container.running
    assert docker.removed
    run_calls = [argv for argv, _ in docker.calls if argv[:3] == [
        "docker", "run", "-d"]]
    assert run_calls and "--network=none" in run_calls[0]
    assert "--pull=never" in run_calls[0]


def test_warm_container_rejects_unsafe_names(tmp_path: Path) -> None:
    with pytest.raises(WarmArvoContainerError):
        WarmArvoContainer(
            image="x", project="../escape", fuzzer="f",
            source_root=tmp_path, work_dir=tmp_path / "work")


class _FakeRuntime:
    project = "demo"

    def __init__(self, work_dir: Path, output: str) -> None:
        self.work_dir = work_dir
        self.output = output
        self.compiled = 0
        self.put: dict[str, bytes] = {}

    def put_bytes(self, relative_path: str, data: bytes) -> Path:
        self.put[relative_path] = data
        target = self.work_dir / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return target

    def incremental_compile(self, *, timeout: float = 900.0):
        self.compiled += 1
        return ExecResult(0, "compile ok")

    def run_fuzzer(self, *, poc_name: str, extra_args: str = "",
                   timeout: float = 120.0, env: str = ""):
        return ExecResult(1, self.output)


def test_patch_investigator_probe_runs_and_restores_source(tmp_path: Path) -> None:
    from vulnagent.research.code_browser import WorkspaceCodeBrowser
    from vulnagent.verification.patch_investigator import PatchInvestigator

    root = tmp_path / "source"
    root.mkdir()
    original = "int f(int *p) {\n    int n = 10;\n    return p[n];\n}\n"
    (root / "x.c").write_text(original, encoding="utf-8")
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"x")
    runtime = _FakeRuntime(
        tmp_path / "work",
        "VA_PROBE x.c:2:0=n=10|10\n"
        "VA_PROBE x.c:2:1=-1=-1|18446744073709551615\n",
    )
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "investigator",
        runtime=runtime, runtime_poc=poc)
    result = investigator.probe_runtime_values("x.c", 2, ["n", "-1"])
    assert result["status"] == "ok"
    assert [item["signed"] for item in result["values"]] == [10, -1]
    assert (root / "x.c").read_text(encoding="utf-8") == original
    assert runtime.compiled == 2  # instrumented build + restore build


def test_patch_investigator_probe_rejects_write_expression(tmp_path: Path) -> None:
    from vulnagent.research.code_browser import WorkspaceCodeBrowser
    from vulnagent.verification.patch_investigator import PatchInvestigator

    root = tmp_path / "source"
    root.mkdir()
    (root / "x.c").write_text("int x;\n", encoding="utf-8")
    investigator = PatchInvestigator(
        root, WorkspaceCodeBrowser(root), work_dir=tmp_path / "work",
        runtime=_FakeRuntime(tmp_path / "work", ""))
    result = investigator.probe_runtime_values("x.c", 1, ["x = 1"])
    assert result["status"] == "rejected"
    assert (root / "x.c").read_text(encoding="utf-8") == "int x;\n"


class _CoverageDocker:
    """Fake docker exec that materialises coverage artifacts in work_dir."""

    def __init__(self, work_dir: Path, poc_statuses: list[str],
                 build_mode: str = "lightweight_coverage") -> None:
        self.work_dir = work_dir
        self.poc_statuses = poc_statuses
        self.build_mode = build_mode
        self.script = ""
        self.restored_commands: list[str] = []

    def __call__(self, argv, *, timeout):
        command = argv[-1] if argv else ""
        if argv[:2] == ["docker", "exec"]:
            if "restore_compile.log" in command and "coverage_build_mode" not in command:
                self.restored_commands.append(command)
                return 0, "restore ok\n"
            if "coverage_build_mode.txt" in command:
                self.script = command
                (self.work_dir / "coverage_build_mode.txt").write_text(
                    self.build_mode, encoding="utf-8")
                (self.work_dir / "coverage_compile_light.log").write_text(
                    "lightweight compile ok\n", encoding="utf-8")
                (self.work_dir / "coverage_run.log").write_text(
                    "corpus run ok\n", encoding="utf-8")
                (self.work_dir / "run.profraw").write_bytes(b"corpus-profraw")
                payload = {
                    "data": [], "type": "llvm.coverage.json.export",
                    "version": "2.0.1",
                }
                (self.work_dir / "coverage.json").write_text(
                    json.dumps(payload), encoding="utf-8")
                for index, status in enumerate(self.poc_statuses):
                    (self.work_dir / f"poc_{index}.status").write_text(
                        status, encoding="utf-8")
                    if status == "ok":
                        (self.work_dir / f"poc_{index}.profraw").write_bytes(
                            b"poc-profraw")
                        (self.work_dir / f"poc_{index}.json").write_text(
                            json.dumps(payload), encoding="utf-8")
                return 0, "coverage ok\n"
        return 0, ""

    @property
    def run_calls(self) -> list[list[str]]:
        return []


def test_collect_llvm_coverage_prefers_lightweight_and_records_poc_delta(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    docker = _CoverageDocker(work, ["ok", "profraw_missing"])
    container = WarmArvoContainer(
        image="n132/arvo:1-vul", project="demo", fuzzer="fuzz_demo",
        source_root=source, work_dir=work, corpus_dir=corpus,
        docker="docker", runner=docker)
    container.container_id = "cid"
    result = container.collect_llvm_coverage(
        poc_names=["poc.bin", "bad.bin"])
    container.container_id = ""

    assert result.status == "partial"
    assert result.available is False
    assert result.build_mode == "lightweight_coverage"
    assert result.report == {
        "data": [], "type": "llvm.coverage.json.export", "version": "2.0.1",
    }
    assert result.poc_reports["poc.bin"] == result.report
    assert result.poc_report_paths["poc.bin"].endswith("poc_0.json")
    assert result.poc_errors == {"bad.bin": "profraw_missing"}
    assert result.poc_profraw_bytes == {
        "poc.bin": len(b"poc-profraw"), "bad.bin": 0,
    }
    assert result.restored_normal_build is True
    assert docker.restored_commands
    assert "LLVM_PROFILE_FILE=/ws/run.profraw" in docker.script
    assert "LLVM_PROFILE_FILE=/ws/poc_0.profraw" in docker.script
    assert "LLVM_PROFILE_FILE=/ws/poc_1.profraw" in docker.script
    assert 'SANITIZER="${ARVO_LIGHT_SANITIZER:-coverage}"' in docker.script
    assert "/bin/arvo compile > /ws/coverage_compile.log" in docker.script
    assert "test -s /ws/run.profraw" in docker.script
    # A missing profraw is recorded as an error, never exported as zero hits.


def test_collect_llvm_coverage_can_skip_lightweight_attempt(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    docker = _CoverageDocker(work, ["ok"], build_mode="asan_coverage")
    container = WarmArvoContainer(
        image="n132/arvo:1-vul", project="demo", fuzzer="fuzz_demo",
        source_root=source, work_dir=work, corpus_dir=corpus,
        docker="docker", runner=docker)
    container.container_id = "cid"
    result = container.collect_llvm_coverage(
        poc_names=["poc.bin"], prefer_lightweight=False)
    container.container_id = ""

    assert result.status == "ok" and result.available is True
    assert result.build_mode == "asan_coverage"
    assert "ARVO_LIGHT_SANITIZER" not in docker.script
    assert result.poc_reports["poc.bin"] == result.report
    with pytest.raises(WarmArvoContainerError):
        container.collect_llvm_coverage(poc_names=["../escape.bin"])


def test_overlay_build_mounts_host_src_readonly_and_preserves_workdir(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    work = tmp_path / "work"
    commands: list[list[str]] = []

    def _fake_runner(argv, *, timeout):
        commands.append(list(argv))
        if argv[1] == "run":
            return 0, "cid-overlay-123\n"
        return 0, "ok\n"

    container = WarmArvoContainer(
        image="n132/arvo:22244-vul",
        project="ndpi",
        fuzzer="fuzz_ndpi_reader",
        source_root=source,
        work_dir=work,
        docker="docker",
        runner=_fake_runner,
        overlay_build=True,
    )
    container.start()
    try:
        # 1. docker run must mount host source read-only at /host_src/ndpi:ro,
        # NOT over /src/ndpi, keeping /src/ndpi on container-native ext4.
        run_cmd = " ".join(commands[0])
        assert ":/host_src/ndpi:ro" in run_cmd
        assert ":/src/ndpi" not in run_cmd
        # 2. start() must immediately sync /host_src/ndpi into /src/ndpi.
        sync_cmd = commands[1][-1]
        assert "/host_src/ndpi" in sync_cmd and "/src/ndpi" in sync_cmd
        # 3. incremental_compile must preserve image WORKDIR (no forced cd /src/...)
        # and inject optional hardening flags when requested.
        res = container.incremental_compile(
            extra_cflags="-fstack-protector-strong",
            extra_ldflags="-Wl,-z,relro,-z,now",
            sync_source=True,
        )
        assert res.ok
        compile_cmd = commands[-1][-1]
        assert not compile_cmd.startswith("cd /src/ndpi")
        assert "-fstack-protector-strong" in compile_cmd
        assert "-Wl,-z,relro,-z,now" in compile_cmd
        assert "/bin/arvo compile" in compile_cmd
    finally:
        container.close()

