"""Offline tests for deterministic coverage diagnostics and probes."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from textwrap import dedent

import pytest

from vulnagent.sandbox.coverage_tracer import (
    CoverageDiagnosticResult,
    CoverageDiagnosticTracer,
    CoverageTracerError,
    LocalCoverageTarget,
    summarize_coverage_report,
)
from vulnagent.sandbox.warm_arvo_container import ExecResult, LLVMCovResult


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(text).lstrip("\n"), encoding="utf-8", newline="\n")


def _report(root: Path, *, probe: bool = False) -> dict:
    main = str(root / "src" / "main.c")
    segments = [[1, 1, 1, True], [4, 1, 0, True]]
    branches = [[3, 1, 3, 4, 1, 0], [5, 1, 5, 6, 0, 0]]
    if probe:
        segments = [[1, 1, 1, True], [2, 1, 1, True], [4, 1, 0, True]]
        branches = [
            [3, 1, 3, 4, 1, 0],
            [5, 1, 5, 6, 0, 0],
            [7, 1, 8, 9, 1, 0],
        ]
    return {"data": [{"files": [{
        "filename": main,
        "segments": segments,
        "branches": branches,
    }]}]}


def _write_local_project(root: Path) -> None:
    _write(root / "meson.build", "project('demo', 'c', c_args: ['-fsanitize=address,fuzzer'])\n")
    _write(root / "src" / "main.c", "int main(void) { return 0; }\n")
    _write(root / "tools" / "fake_build.py", """
        import json, os, pathlib, sys
        root = pathlib.Path.cwd()
        meson = (root / 'meson.build').read_text(encoding='utf-8')
        obs = {
            'asan_present': '-fsanitize=address' in meson,
            'cflags': os.environ.get('CFLAGS', ''),
            'cxxflags': os.environ.get('CXXFLAGS', ''),
        }
        out = root / 'build'
        out.mkdir(exist_ok=True)
        (out / 'fake_fuzzer.py').write_text("print('fake')", encoding='utf-8')
        (root / 'build_observation.json').write_text(json.dumps(obs), encoding='utf-8')
        print('BUILD_OK', json.dumps(obs))
    """)
    _write(root / "tools" / "fake_run.py", """
        import os, pathlib, sys
        if os.environ.get('FAKE_WRITE_PROFRAW', '1') == '1':
            target = os.environ.get('LLVM_PROFILE_FILE')
            if target:
                pathlib.Path(target).write_bytes(b'FAKE_PROFRAW_DATA')
        print('RUN_OK')
    """)
    _write(root / "tools" / "fake_profdata.py", """
        import pathlib, sys
        args = sys.argv[1:]
        if '-o' not in args:
            sys.exit(2)
        pathlib.Path(args[args.index('-o') + 1]).write_bytes(b'FAKE_PROFDATA')
    """)
    _write(root / "tools" / "fake_cov.py", """
        import json, os, pathlib, sys
        binary = pathlib.Path(sys.argv[2]).resolve()
        root = binary.parent.parent
        mode = os.environ.get('FAKE_COVERAGE_MODE', 'baseline')
        segments = [[1, 1, 1, True], [4, 1, 0, True]]
        branches = [[3, 1, 3, 4, 1, 0], [5, 1, 5, 6, 0, 0]]
        if mode == 'probe':
            segments = [[1, 1, 1, True], [2, 1, 1, True], [4, 1, 0, True]]
            branches = [
                [3, 1, 3, 4, 1, 0],
                [5, 1, 5, 6, 0, 0],
                [7, 1, 8, 9, 1, 0],
            ]
        payload = {'data': [{'files': [{
            'filename': str(root / 'src' / 'main.c'),
            'segments': segments,
            'branches': branches,
        }]}]}
        print(json.dumps(payload))
    """)


def _local_target(root: Path, **overrides) -> LocalCoverageTarget:
    params = {
        "source_root": root,
        "build_command": (sys.executable, "tools/fake_build.py"),
        "binary": "build/fake_fuzzer.py",
        "run_command": (sys.executable, "tools/fake_run.py", "{binary}"),
        "profdata_command": (sys.executable, str(root / "tools" / "fake_profdata.py")),
        "cov_command": (sys.executable, str(root / "tools" / "fake_cov.py")),
    }
    params.update(overrides)
    return LocalCoverageTarget(**params)


def _write_probe_project(root: Path) -> None:
    _write(root / "src" / "target.c", """
        #include <stdio.h>
        int run(int argc) {
            return argc;
        }
    """)
    _write(root / "tools" / "probe_build.py", """
        import pathlib, sys
        root = pathlib.Path.cwd()
        text = (root / 'src' / 'target.c').read_text(encoding='utf-8')
        if 'VACHECK' not in text:
            print('missing probe')
            sys.exit(2)
        out = root / 'build'
        out.mkdir(exist_ok=True)
        (out / 'fake_bin.py').write_text("print('fake bin')", encoding='utf-8')
        print('PROBE_BUILD_OK')
    """)
    _write(root / "tools" / "probe_run.py", """
        import os, pathlib, sys
        text = (pathlib.Path.cwd() / 'src' / 'target.c').read_text(encoding='utf-8')
        if 'VACHECK' in text and os.environ.get('FAKE_PROBE_MODE', 'reached') == 'reached':
            print('VACHECK src/target.c:3:0=argc=1')
        else:
            print('NO_MARKER')
    """)


def _probe_target(root: Path, mode: str = "reached") -> LocalCoverageTarget:
    return LocalCoverageTarget(
        source_root=root,
        build_command=(sys.executable, "tools/probe_build.py"),
        binary="build/fake_bin.py",
        run_command=(sys.executable, "tools/probe_run.py", "{binary}"),
        env={"FAKE_PROBE_MODE": mode},
    )


class FakeWarmContainer:
    def __init__(self, source_root: Path, work_dir: Path, coverage: LLVMCovResult) -> None:
        self.source_root = source_root
        self.work_dir = work_dir
        self.fuzzer = "fuzzer"
        self._coverage = coverage
        self.coverage_kwargs: dict = {}
        self.compile_calls: list[float] = []
        self.rebuild_saw_clean = False

    def collect_llvm_coverage(self, **kwargs):
        self.coverage_kwargs = dict(kwargs)
        return self._coverage

    def incremental_compile(self, *, timeout: float | None = None):
        self.compile_calls.append(float(timeout or 0.0))
        target = self.source_root / "src" / "target.c"
        text = target.read_text(encoding="utf-8")
        if "VACHECK" not in text:
            return ExecResult(rc=2, output="missing probe")
        target.write_text(text + "\n// mutated by compile\n", encoding="utf-8")
        (self.source_root / "stray.txt").write_text("stray", encoding="utf-8")
        return ExecResult(rc=0, output="probe build ok")

    def run_fuzzer(self, *, poc_name: str = "", extra_args: str = "", timeout: float | None = None):
        text = (self.source_root / "src" / "target.c").read_text(encoding="utf-8")
        if "VACHECK" in text:
            return ExecResult(rc=0, output="VACHECK src/target.c:3:0=argc=1\n")
        return ExecResult(rc=0, output="NO_MARKER\n")

    def _rebuild_normal(self, *, timeout: float | None = None):
        text = (self.source_root / "src" / "target.c").read_text(encoding="utf-8")
        self.rebuild_saw_clean = (
            "VACHECK" not in text
            and not (self.source_root / "stray.txt").exists()
        )
        return ExecResult(rc=0, output="normal build ok")


def test_container_delegation_reports_lightweight_coverage(tmp_path: Path) -> None:
    source = tmp_path / "source"
    _write_probe_project(source)
    work = tmp_path / "container_work"
    work.mkdir()
    raw = _report(source)
    cov = LLVMCovResult(
        status="ok",
        report=raw,
        report_path=str(work / "coverage.json"),
        profraw_bytes=16,
        build_mode="lightweight_coverage",
        restored_normal_build=True,
        coverage_source_restored=True,
        sigflush_status="ok",
        poc_errors={},
    )
    container = FakeWarmContainer(source, work, cov)
    tracer = CoverageDiagnosticTracer(timeout=30)
    result = tracer.diagnose(container, run_args="-runs=1", poc_names=["a.bin"])

    assert result.status == "ok"
    assert result.mode == "container"
    assert result.build_mode == "lightweight_coverage"
    assert result.pure_coverage is True
    assert result.available is True
    assert result.covered_lines == 1
    assert result.branch_records == 2
    assert result.reached_branch_sites == 1
    assert result.one_side_missing_frontiers == 1
    assert result.source_restored is True
    assert result.restored_normal_build is True
    assert container.coverage_kwargs["timeout"] == 30.0
    assert container.coverage_kwargs["run_args"] == "-runs=1"
    assert container.coverage_kwargs["poc_names"] == ("a.bin",)
    assert container.coverage_kwargs["prefer_lightweight"] is True


def test_container_delegation_keeps_asan_fallback_honest(tmp_path: Path) -> None:
    source = tmp_path / "source"
    _write_probe_project(source)
    work = tmp_path / "container_work"
    work.mkdir()
    cov = LLVMCovResult(
        status="ok",
        report=_report(source),
        report_path=str(work / "coverage.json"),
        profraw_bytes=8,
        build_mode="asan_coverage",
        restored_normal_build=True,
        coverage_source_restored=True,
        sigflush_status="asan_fallback",
    )
    result = CoverageDiagnosticTracer(timeout=10).diagnose(
        FakeWarmContainer(source, work, cov), prefer_lightweight=False,
    )
    assert result.status == "ok"
    assert result.build_mode == "asan_coverage"
    assert result.pure_coverage is False
    assert result.available is True

    no_report = LLVMCovResult(
        status="profraw_missing",
        report=None,
        report_path="",
        profraw_bytes=0,
        build_mode="lightweight_coverage",
        restored_normal_build=True,
        coverage_source_restored=True,
        error="no profraw",
    )
    failed = CoverageDiagnosticTracer(timeout=10).diagnose(
        FakeWarmContainer(source, work, no_report),
    )
    assert failed.status == "profraw_missing"
    assert failed.pure_coverage is False
    assert failed.available is False
    assert failed.report is None
    assert failed.covered_lines == 0
    frontiers = CoverageDiagnosticTracer(timeout=10).uncovered_frontiers(failed, source)
    assert frontiers["available"] is False
    assert frontiers["reason"] == "coverage_report_missing"


def test_local_coverage_build_strips_asan_only_in_copy(tmp_path: Path) -> None:
    source = tmp_path / "source"
    _write_local_project(source)
    before = {
        path.relative_to(source).as_posix(): path.read_bytes()
        for path in source.rglob("*") if path.is_file()
    }
    work = tmp_path / "work"
    result = CoverageDiagnosticTracer(timeout=30).diagnose_local(
        _local_target(source), work_dir=work,
    )

    assert result.status == "ok", result.error + "\n" + result.compile_log_tail
    assert result.mode == "local"
    assert result.build_mode == "local_coverage"
    assert result.pure_coverage is True
    assert result.available is True
    assert result.source_restored is True
    assert result.stripped_files == ("meson.build",)
    assert result.profraw_bytes > 0
    assert result.covered_lines == 1
    assert result.branch_records == 2
    assert result.reached_branch_sites == 1
    assert result.one_side_missing_frontiers == 1
    assert not (work / "coverage_source_copy").exists()
    assert (work / "coverage.json").is_file()
    assert '"asan_present": false' in result.compile_log_tail
    assert "fprofile-instr-generate" in result.compile_log_tail
    after = {
        path.relative_to(source).as_posix(): path.read_bytes()
        for path in source.rglob("*") if path.is_file()
    }
    assert after == before
    assert "-fsanitize=address,fuzzer" in (source / "meson.build").read_text(encoding="utf-8")

    frontiers = CoverageDiagnosticTracer(timeout=30).uncovered_frontiers(result, source)
    assert frontiers["available"] is True
    assert frontiers["unreached_branch_count"] == 1
    assert frontiers["unreached_branch_sites"][0]["line"] == 5


def test_local_coverage_delta_uses_matching_reports(tmp_path: Path) -> None:
    source = tmp_path / "source"
    _write_local_project(source)
    tracer = CoverageDiagnosticTracer(timeout=30)
    base = tracer.diagnose_local(_local_target(source), work_dir=tmp_path / "base_work")
    probe = tracer.diagnose_local(
        _local_target(source, env={"FAKE_COVERAGE_MODE": "probe"}),
        work_dir=tmp_path / "probe_work",
    )
    assert base.status == "ok" and probe.status == "ok"

    delta = tracer.coverage_delta(base, probe, source_root=source)
    assert delta["available"] is True
    assert delta["baseline_covered_lines"] == 1
    assert delta["probe_covered_lines"] == 2
    assert delta["lines_only_in_probe_count"] == 1
    assert delta["lines_only_in_probe_sample"] == ["src/main.c:2"]
    assert delta["branches_reached_only_in_probe_count"] == 1
    assert delta["frontiers_only_in_probe_count"] == 1

    missing = tracer.coverage_delta(
        CoverageDiagnosticResult(status="profraw_missing", mode="local"),
        probe,
        source_root=source,
    )
    assert missing == {"available": False, "reason": "coverage_report_missing"}


def test_local_profraw_missing_is_unavailable_not_zero_delta(tmp_path: Path) -> None:
    source = tmp_path / "source"
    _write_local_project(source)
    tracer = CoverageDiagnosticTracer(timeout=30)
    result = tracer.diagnose_local(
        _local_target(source, env={"FAKE_WRITE_PROFRAW": "0"}),
        work_dir=tmp_path / "work",
    )
    assert result.status == "profraw_missing"
    assert result.available is False
    assert result.report is None
    assert result.profraw_bytes == 0
    assert result.source_restored is True
    assert not (tmp_path / "work" / "coverage_source_copy").exists()
    assert tracer.uncovered_frontiers(result, source)["available"] is False


def test_local_probe_reaches_without_touching_source(tmp_path: Path) -> None:
    source = tmp_path / "source"
    _write_probe_project(source)
    original = (source / "src" / "target.c").read_text(encoding="utf-8")
    tracer = CoverageDiagnosticTracer(timeout=30)
    result = tracer.probe_local(
        _probe_target(source),
        work_dir=tmp_path / "probe_reached",
        file="src/target.c",
        line=3,
        expressions=("argc",),
        tag="VACHECK",
    )
    assert result.status == "reached"
    assert result.mode == "local"
    assert result.reached is True
    assert result.source_restored is True
    assert result.build_rc == 0
    assert result.run_rc == 0
    assert any("VACHECK" in line for line in result.probe_lines)
    assert (source / "src" / "target.c").read_text(encoding="utf-8") == original
    assert not (tmp_path / "probe_reached" / "coverage_source_copy").exists()

    not_reached = tracer.probe_local(
        _probe_target(source, mode="not_reached"),
        work_dir=tmp_path / "probe_not_reached",
        file="src/target.c",
        line=3,
        expressions=("argc",),
        tag="VACHECK",
    )
    assert not_reached.status == "not_reached"
    assert not_reached.reached is False
    assert not_reached.source_restored is True
    assert (source / "src" / "target.c").read_text(encoding="utf-8") == original


def test_local_probe_rejects_expression_and_keeps_source(tmp_path: Path) -> None:
    source = tmp_path / "source"
    _write_probe_project(source)
    before = (source / "src" / "target.c").read_text(encoding="utf-8")
    result = CoverageDiagnosticTracer(timeout=30).probe_local(
        _probe_target(source),
        work_dir=tmp_path / "probe_invalid",
        file="src/target.c",
        line=3,
        expressions=("argc; system('x')",),
        tag="VACHECK",
    )
    assert result.status == "invalid_target"
    assert result.reached is False
    assert result.source_restored is True
    assert (source / "src" / "target.c").read_text(encoding="utf-8") == before


def test_container_probe_snapshots_restores_and_rebuilds(tmp_path: Path) -> None:
    source = tmp_path / "source"
    _write_probe_project(source)
    original = (source / "src" / "target.c").read_text(encoding="utf-8")
    work = tmp_path / "container_work"
    container = FakeWarmContainer(
        source, work,
        LLVMCovResult(status="ok", report=_report(source)),
    )
    result = CoverageDiagnosticTracer(timeout=30).probe_container(
        container,
        file="src/target.c",
        line=3,
        expressions=("argc",),
        tag="VACHECK",
        poc_name="poc.bin",
    )
    assert result.status == "reached"
    assert result.mode == "container"
    assert result.reached is True
    assert result.source_restored is True
    assert result.restored_normal_build is True
    assert result.build_rc == 0
    assert result.run_rc == 0
    assert container.compile_calls == [30.0]
    assert container.rebuild_saw_clean is True
    assert (source / "src" / "target.c").read_text(encoding="utf-8") == original
    assert not (source / "stray.txt").exists()
    assert (work / "probe_src_snapshot.tar").is_file()


def test_local_workdir_inside_source_is_rejected(tmp_path: Path) -> None:
    source = tmp_path / "source"
    _write_local_project(source)
    with pytest.raises(CoverageTracerError):
        CoverageDiagnosticTracer(timeout=30).diagnose_local(
            _local_target(source), work_dir=source / "inside",
        )


def test_summarize_coverage_report_handles_missing_payload() -> None:
    summary = summarize_coverage_report(None, "/tmp/src")
    assert summary == {
        "covered_lines": 0,
        "branch_records": 0,
        "reached_branch_sites": 0,
        "one_side_missing_frontiers": 0,
    }