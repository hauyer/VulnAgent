"""Warm ARVO container plumbing and no-gdb runtime probes."""

from __future__ import annotations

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
