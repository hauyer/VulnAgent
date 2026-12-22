"""Deterministic coverage diagnostics and read-only reachability probes.

The tracer exposes two levels of evidence:

1. Pure-coverage builds: a local source tree is copied into a private working
   directory (or delegated to an existing :class:`WarmArvoContainer`), hard-coded
   ``-fsanitize=address`` build tokens are stripped only inside that private
   copy, and a real ``llvm-profdata``/``llvm-cov export`` report is produced.
   The original source tree is never modified; hashes are verified before and
   after the run.  Container restores are performed by the warm container and
   are reported truthfully, including any fallback to ASan coverage.
2. Source reachability checkpoints: a read-only ``fprintf`` probe is inserted in
   a private copy of the source and the build/run output is checked for the
   emitted marker.  Container probes snapshot the mounted source tree to tar
   and restore it in ``finally`` before rebuilding the plain binary.

No coverage count or delta is invented: missing profraw, failed export or
invalid JSON produce an explicit unavailable/error status.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tarfile
from typing import Any, Mapping, Sequence

from vulnagent.sandbox.warm_arvo_container import (
    LLVMCovResult,
    WarmArvoContainer,
    WarmArvoContainerError,
    run_probe_source,
    validate_probe_expressions,
)

__all__ = [
    "CoverageDiagnosticTracer",
    "CoverageDiagnosticResult",
    "CoverageTracerError",
    "LocalCoverageTarget",
    "SourceProbeResult",
    "summarize_coverage_report",
]

_ASAN_TOKEN_RE = re.compile(r"-fsanitize=address(?:,([A-Za-z0-9_=+-]+))?")
_ASAN_BUILD_FILE_RE = re.compile(
    r"(?:^|/)(?:meson\.build|CMakeLists\.txt|Makefile|makefile|GNUmakefile|"
    r"configure|build\.sh|build\.py|.*\.(?:mk|cmake|sh|bazel|bzl))$"
)
_PROFILE_FLAGS = "-fprofile-instr-generate -fcoverage-mapping"
_BUILD_FILE_MAX_BYTES = 2 * 1024 * 1024
_LOG_TAIL_CHARS = 3000
_SNIPPET_CHARS = 1500


class CoverageTracerError(RuntimeError):
    """Coverage diagnostics could not be started due to invalid inputs/plumbing."""


@dataclass(frozen=True, slots=True)
class LocalCoverageTarget:
    """Description of a local (non-container) coverage-capable target."""

    source_root: str | Path
    build_command: str | Sequence[str]
    binary: str
    run_command: str | Sequence[str] | None = None
    corpus_dir: str | Path | None = None
    run_args: tuple[str, ...] = ("-runs=0",)
    env: Mapping[str, str] = field(default_factory=dict)
    inject_coverage_flags: bool = True
    profdata_command: tuple[str, ...] = ("llvm-profdata",)
    cov_command: tuple[str, ...] = ("llvm-cov",)


@dataclass(frozen=True, slots=True)
class CoverageDiagnosticResult:
    """Observed coverage build/export outcome; never a synthesized delta."""

    status: str
    mode: str
    build_mode: str = ""
    pure_coverage: bool = False
    report: dict[str, Any] | None = None
    report_path: str = ""
    report_source_root: str = ""
    profraw_bytes: int = 0
    covered_lines: int = 0
    branch_records: int = 0
    reached_branch_sites: int = 0
    one_side_missing_frontiers: int = 0
    compile_log_tail: str = ""
    run_log_tail: str = ""
    error: str = ""
    source_restored: bool = False
    restored_normal_build: bool | None = None
    stripped_files: tuple[str, ...] = ()
    sigflush_status: str = ""
    poc_errors: dict[str, str] = field(default_factory=dict)
    source_root: str = ""
    work_dir: str = ""

    @property
    def available(self) -> bool:
        return (
            self.report is not None
            and self.status in {"ok", "partial"}
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "mode": self.mode,
            "build_mode": self.build_mode,
            "pure_coverage": self.pure_coverage,
            "available": self.available,
            "report_path": self.report_path,
            "report_source_root": self.report_source_root,
            "profraw_bytes": self.profraw_bytes,
            "covered_lines": self.covered_lines,
            "branch_records": self.branch_records,
            "reached_branch_sites": self.reached_branch_sites,
            "one_side_missing_frontiers": self.one_side_missing_frontiers,
            "compile_log_tail": self.compile_log_tail,
            "run_log_tail": self.run_log_tail,
            "error": self.error,
            "source_restored": self.source_restored,
            "restored_normal_build": self.restored_normal_build,
            "stripped_files": list(self.stripped_files),
            "sigflush_status": self.sigflush_status,
            "poc_errors": dict(self.poc_errors),
            "source_root": self.source_root,
            "work_dir": self.work_dir,
        }


@dataclass(frozen=True, slots=True)
class SourceProbeResult:
    """Observed outcome of a read-only source checkpoint probe."""

    status: str
    mode: str
    file: str
    line: int
    tag: str
    expressions: tuple[str, ...] = ()
    reached: bool = False
    probe_lines: tuple[str, ...] = ()
    build_rc: int | None = None
    run_rc: int | None = None
    output_tail: str = ""
    error: str = ""
    source_restored: bool = False
    restored_normal_build: bool | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "mode": self.mode,
            "file": self.file,
            "line": self.line,
            "tag": self.tag,
            "expressions": list(self.expressions),
            "reached": self.reached,
            "probe_lines": list(self.probe_lines),
            "build_rc": self.build_rc,
            "run_rc": self.run_rc,
            "output_tail": self.output_tail,
            "error": self.error,
            "source_restored": self.source_restored,
            "restored_normal_build": self.restored_normal_build,
        }


@dataclass(frozen=True, slots=True)
class _CommandResult:
    rc: int | None
    output: str
    timed_out: bool = False
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.rc == 0 and not self.timed_out and not self.error

    @property
    def tail(self) -> str:
        return self.output[-_LOG_TAIL_CHARS:]


def _safe_relpath(value: str | Path, *, label: str) -> str:
    text = str(value or "").replace("\\", "/").strip()
    if not text:
        raise CoverageTracerError(f"{label} is empty")
    pure = PurePosixPath(text)
    if pure.is_absolute() or ".." in pure.parts:
        raise CoverageTracerError(f"unsafe {label}: {text!r}")
    return pure.as_posix()


def _tree_digest(root: Path) -> dict[str, str]:
    digest: dict[str, str] = {}
    if not root.is_dir():
        return digest
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(item for item in dirs if item != ".git")
        for filename in sorted(files):
            path = Path(base) / filename
            if path.name == ".git":
                continue
            try:
                if path.is_symlink():
                    resolved = path.resolve()
                    if not resolved.is_relative_to(root):
                        continue
                if not path.is_file():
                    continue
                rel = path.relative_to(root).as_posix()
                digest[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                continue
    return digest


def _strip_asan_text(text: str) -> tuple[str, bool]:
    if "-fsanitize=address" not in text:
        return text, False

    def _replace(match: re.Match[str]) -> str:
        rest = match.group(1)
        if not rest:
            return ""
        parts = [part for part in rest.split(",") if part and part != "address"]
        if not parts:
            return ""
        return "-fsanitize=" + ",".join(parts)

    cleaned = _ASAN_TOKEN_RE.sub(_replace, text)
    return cleaned, cleaned != text


def _strip_asan_in_tree(root: Path) -> tuple[str, ...]:
    stripped: list[str] = []
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(item for item in dirs if item != ".git")
        for filename in sorted(files):
            path = Path(base) / filename
            rel = path.relative_to(root).as_posix()
            if not _ASAN_BUILD_FILE_RE.search(rel):
                continue
            try:
                if path.stat().st_size > _BUILD_FILE_MAX_BYTES:
                    continue
                original = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            cleaned, changed = _strip_asan_text(original)
            if not changed:
                continue
            path.write_text(cleaned, encoding="utf-8", newline="\n")
            stripped.append(rel)
    return tuple(sorted(stripped))


def _copy_tree(source_root: Path, destination: Path) -> None:
    if destination.exists():
        shutil.rmtree(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        source_root,
        destination,
        ignore=shutil.ignore_patterns(".git", "__pycache__"),
    )


def _snapshot_tree(source_root: Path, tar_path: Path) -> dict[str, str]:
    digest = _tree_digest(source_root)
    tar_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_path, "w") as archive:
        for rel in sorted(digest):
            archive.add(source_root / rel, arcname=rel, recursive=False)
    return digest


def _restore_tree(source_root: Path, tar_path: Path) -> bool:
    if not tar_path.is_file():
        return False
    for entry in list(source_root.iterdir()):
        if entry.name == ".git":
            continue
        try:
            if entry.is_dir() and not entry.is_symlink():
                shutil.rmtree(entry)
            else:
                entry.unlink()
        except OSError:
            return False
    try:
        with tarfile.open(tar_path, "r") as archive:
            try:
                archive.extractall(path=source_root, filter="data")
            except TypeError:  # Python < 3.12 fallback
                archive.extractall(path=source_root)
    except (OSError, tarfile.TarError):
        return False
    return True


def _replace_placeholders(
    command: str | Sequence[str],
    values: Mapping[str, str],
) -> tuple[str | Sequence[str], bool]:
    if isinstance(command, str):
        text = command
        for key, value in values.items():
            text = text.replace("{" + key + "}", value)
        text, _ = _strip_asan_text(text)
        return text, True
    if isinstance(command, (str, bytes)):
        command = (str(command),)
    result: list[str] = []
    for item in command:
        text = str(item)
        for key, value in values.items():
            text = text.replace("{" + key + "}", value)
        text, _ = _strip_asan_text(text)
        result.append(text)
    return result, False


def _normalize_cov_filename(filename: str, source_root: str | Path) -> str:
    text = str(filename or "").replace("\\", "/")
    text = os.path.normpath(text) if text else text
    text = text.replace("\\", "/")
    root = Path(source_root).resolve().as_posix().rstrip("/") if source_root else ""
    if root and text.startswith(root + "/"):
        return text[len(root) + 1:]
    marker = "/src/"
    if marker in text:
        tail = text.split(marker, 1)[1]
        parts = tail.split("/", 1)
        if len(parts) == 2:
            return parts[1]
    return text.lstrip("/")


def _normalize_report_payload(
    payload: Mapping[str, Any],
    source_root: str | Path,
) -> dict[str, Any]:
    normalized = dict(payload)
    data = payload.get("data")
    if not isinstance(data, list):
        return normalized
    new_data: list[Any] = []
    for item in data:
        if not isinstance(item, Mapping):
            new_data.append(item)
            continue
        new_item = dict(item)
        files = item.get("files")
        if isinstance(files, list):
            new_files: list[Any] = []
            for entry in files:
                if not isinstance(entry, Mapping):
                    new_files.append(entry)
                    continue
                new_entry = dict(entry)
                filename = entry.get("filename")
                if isinstance(filename, str) and filename:
                    new_entry["filename"] = _normalize_cov_filename(filename, source_root)
                new_files.append(new_entry)
            new_item["files"] = new_files
        new_data.append(new_item)
    normalized["data"] = new_data
    return normalized


def summarize_coverage_report(
    report: Mapping[str, Any] | None,
    source_root: str | Path,
) -> dict[str, int]:
    """Return real line/branch counts from an ``llvm-cov export`` payload."""
    if not isinstance(report, Mapping):
        return {
            "covered_lines": 0,
            "branch_records": 0,
            "reached_branch_sites": 0,
            "one_side_missing_frontiers": 0,
        }
    from vulnagent.research.coverage_frontier import parse_llvm_cov_export

    branches, line_hits = parse_llvm_cov_export(report, source_root)
    reached_keys = {
        (
            branch.file, branch.line, branch.column,
            branch.end_line, branch.end_column,
        )
        for branch in branches
        if branch.reached
    }
    frontier_keys = {
        (branch.file, branch.line, branch.end_line)
        for branch in branches
        if branch.one_side_missing
    }
    return {
        "covered_lines": len(line_hits),
        "branch_records": len(branches),
        "reached_branch_sites": len(reached_keys),
        "one_side_missing_frontiers": len(frontier_keys),
    }


class CoverageDiagnosticTracer:
    """Run pure-coverage builds and read-only source checkpoint probes."""

    def __init__(self, *, timeout: float = 900.0) -> None:
        self.timeout = max(1.0, float(timeout))

    # -- basic result helpers --------------------------------------------
    @staticmethod
    def _result_from_report(
        *,
        status: str,
        mode: str,
        build_mode: str,
        pure_coverage: bool,
        report: dict[str, Any] | None,
        report_path: str,
        report_source_root: str,
        profraw_bytes: int,
        compile_tail: str,
        run_tail: str,
        error: str,
        source_restored: bool,
        restored_normal_build: bool | None,
        stripped_files: Sequence[str] = (),
        sigflush_status: str = "",
        poc_errors: Mapping[str, str] | None = None,
        source_root: str = "",
        work_dir: str = "",
    ) -> CoverageDiagnosticResult:
        summary = summarize_coverage_report(report, report_source_root) if report is not None else {
            "covered_lines": 0,
            "branch_records": 0,
            "reached_branch_sites": 0,
            "one_side_missing_frontiers": 0,
        }
        return CoverageDiagnosticResult(
            status=status,
            mode=mode,
            build_mode=build_mode,
            pure_coverage=pure_coverage,
            report=report,
            report_path=report_path,
            report_source_root=report_source_root,
            profraw_bytes=profraw_bytes,
            covered_lines=summary["covered_lines"],
            branch_records=summary["branch_records"],
            reached_branch_sites=summary["reached_branch_sites"],
            one_side_missing_frontiers=summary["one_side_missing_frontiers"],
            compile_log_tail=compile_tail[-_LOG_TAIL_CHARS:],
            run_log_tail=run_tail[-_LOG_TAIL_CHARS:],
            error=error,
            source_restored=source_restored,
            restored_normal_build=restored_normal_build,
            stripped_files=tuple(stripped_files),
            sigflush_status=sigflush_status,
            poc_errors=dict(poc_errors or {}),
            source_root=source_root,
            work_dir=work_dir,
        )

    def _run_local(
        self,
        command: str | Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        timeout: float,
    ) -> _CommandResult:
        shell = isinstance(command, str)
        try:
            proc = subprocess.run(
                command,
                cwd=str(cwd),
                env=dict(env),
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
                shell=shell,
            )
        except subprocess.TimeoutExpired as exc:
            output = exc.stdout or exc.stderr or ""
            if isinstance(output, bytes):
                output = output.decode("utf-8", errors="replace")
            return _CommandResult(None, str(output), timed_out=True, error="timeout")
        except OSError as exc:
            return _CommandResult(127, "", error=f"{type(exc).__name__}: {exc}")
        return _CommandResult(
            int(proc.returncode),
            (proc.stdout or "") + (proc.stderr or ""),
        )

    # -- container delegation --------------------------------------------
    def diagnose_container(
        self,
        container: WarmArvoContainer,
        *,
        timeout: float | None = None,
        run_args: str = "",
        run_flags: str = "",
        poc_names: Sequence[str] = (),
        prefer_lightweight: bool = True,
    ) -> CoverageDiagnosticResult:
        """Delegate to :meth:`WarmArvoContainer.collect_llvm_coverage`."""
        source_root = str(getattr(container, "source_root", "") or "")
        work_dir = str(getattr(container, "work_dir", "") or "")
        try:
            cov: LLVMCovResult = container.collect_llvm_coverage(
                timeout=float(timeout if timeout is not None else self.timeout),
                run_args=run_args,
                run_flags=run_flags,
                poc_names=tuple(poc_names),
                prefer_lightweight=bool(prefer_lightweight),
            )
        except Exception as exc:  # noqa: BLE001 - container plumbing failure
            return CoverageDiagnosticResult(
                status="error",
                mode="container",
                error=f"{type(exc).__name__}: {exc}",
                source_root=source_root,
                work_dir=work_dir,
            )
        build_mode = str(getattr(cov, "build_mode", "") or "")
        status = str(getattr(cov, "status", "") or "failed")
        report = cov.report if isinstance(getattr(cov, "report", None), dict) else None
        report_path = str(getattr(cov, "report_path", "") or "")
        profraw_bytes = int(getattr(cov, "profraw_bytes", 0) or 0)
        pure_coverage = bool(
            build_mode == "lightweight_coverage"
            and status in {"ok", "partial"}
            and report is not None
        )
        restored_normal = bool(getattr(cov, "restored_normal_build", False))
        source_restored = bool(getattr(cov, "coverage_source_restored", False))
        compile_tail = str(getattr(cov, "compile_log_tail", "") or "")
        run_tail = str(getattr(cov, "run_log_tail", "") or "")
        error = str(getattr(cov, "error", "") or "")
        return self._result_from_report(
            status=status,
            mode="container",
            build_mode=build_mode,
            pure_coverage=pure_coverage,
            report=report,
            report_path=report_path,
            report_source_root=source_root,
            profraw_bytes=profraw_bytes,
            compile_tail=compile_tail,
            run_tail=run_tail,
            error=error,
            source_restored=source_restored,
            restored_normal_build=restored_normal,
            sigflush_status=str(getattr(cov, "sigflush_status", "") or ""),
            poc_errors=getattr(cov, "poc_errors", {}) or {},
            source_root=source_root,
            work_dir=work_dir,
        )

    # -- local pure coverage build ---------------------------------------
    def diagnose_local(
        self,
        target: LocalCoverageTarget,
        *,
        work_dir: str | Path,
        timeout: float | None = None,
    ) -> CoverageDiagnosticResult:
        source_root = Path(target.source_root).resolve()
        if not source_root.is_dir():
            raise CoverageTracerError(f"source_root is not a directory: {source_root}")
        work = Path(work_dir).resolve()
        if work == source_root or work.is_relative_to(source_root):
            raise CoverageTracerError("work_dir must be outside source_root")
        binary_rel = _safe_relpath(target.binary, label="binary")
        work.mkdir(parents=True, exist_ok=True)
        copy_root = work / "coverage_source_copy"
        profraw = work / "run.profraw"
        profdata = work / "run.profdata"
        report_path = work / "coverage.json"
        before_digest = _tree_digest(source_root)
        timeout_value = float(timeout if timeout is not None else self.timeout)
        stripped: tuple[str, ...] = ()
        result: CoverageDiagnosticResult | None = None

        def _finish(res: CoverageDiagnosticResult) -> CoverageDiagnosticResult:
            try:
                if copy_root.exists():
                    shutil.rmtree(copy_root)
            except OSError:
                pass
            restored = before_digest == _tree_digest(source_root)
            return replace(res, source_restored=restored)

        try:
            _copy_tree(source_root, copy_root)
            stripped = _strip_asan_in_tree(copy_root)
            build_command, _ = _replace_placeholders(
                target.build_command,
                {
                    "source": str(copy_root),
                    "root": str(copy_root),
                    "workdir": str(work),
                    "binary": str(copy_root / binary_rel),
                },
            )
            build_env = os.environ.copy()
            build_env.update({str(k): str(v) for k, v in target.env.items()})
            if target.inject_coverage_flags:
                for key in ("CFLAGS", "CXXFLAGS", "LDFLAGS"):
                    current = build_env.get(key, "")
                    if _PROFILE_FLAGS not in current:
                        build_env[key] = f"{current} {_PROFILE_FLAGS}".strip()
                build_env["COVERAGE_FLAGS_coverage"] = _PROFILE_FLAGS
            build = self._run_local(
                build_command, cwd=copy_root, env=build_env, timeout=timeout_value,
            )
            if build.timed_out:
                result = self._result_from_report(
                    status="timeout", mode="local", build_mode="local_coverage",
                    pure_coverage=False, report=None, report_path="",
                    report_source_root=str(copy_root), profraw_bytes=0,
                    compile_tail=build.tail, run_tail="", error=build.error or "build timeout",
                    source_restored=False, restored_normal_build=None,
                    stripped_files=stripped, source_root=str(source_root),
                    work_dir=str(work),
                )
                return _finish(result)
            if not build.ok:
                result = self._result_from_report(
                    status="build_failed", mode="local", build_mode="local_coverage",
                    pure_coverage=False, report=None, report_path="",
                    report_source_root=str(copy_root), profraw_bytes=0,
                    compile_tail=build.tail, run_tail="",
                    error=build.error or f"build rc={build.rc}",
                    source_restored=False, restored_normal_build=None,
                    stripped_files=stripped, source_root=str(source_root),
                    work_dir=str(work),
                )
                return _finish(result)
            binary_path = (copy_root / binary_rel).resolve()
            if not binary_path.is_relative_to(copy_root) or not binary_path.is_file():
                result = self._result_from_report(
                    status="build_failed", mode="local", build_mode="local_coverage",
                    pure_coverage=False, report=None, report_path="",
                    report_source_root=str(copy_root), profraw_bytes=0,
                    compile_tail=build.tail, run_tail="",
                    error=f"coverage binary not produced: {binary_rel}",
                    source_restored=False, restored_normal_build=None,
                    stripped_files=stripped, source_root=str(source_root),
                    work_dir=str(work),
                )
                return _finish(result)

            for stale in (profraw, profdata, report_path):
                try:
                    stale.unlink()
                except FileNotFoundError:
                    pass
                except OSError:
                    pass
            corpus = (
                str(Path(target.corpus_dir).resolve())
                if target.corpus_dir is not None else ""
            )
            run_env = build_env.copy()
            run_env["LLVM_PROFILE_FILE"] = str(profraw)
            if target.run_command is not None:
                run_command, _ = _replace_placeholders(
                    target.run_command,
                    {
                        "binary": str(binary_path),
                        "corpus": corpus,
                        "profraw": str(profraw),
                        "workdir": str(work),
                        "source": str(copy_root),
                    },
                )
            else:
                run_command = [str(binary_path), *[str(item) for item in target.run_args]]
                if corpus:
                    run_command.append(corpus)
            run = self._run_local(
                run_command, cwd=copy_root, env=run_env, timeout=timeout_value,
            )
            if run.timed_out:
                result = self._result_from_report(
                    status="timeout", mode="local", build_mode="local_coverage",
                    pure_coverage=False, report=None, report_path="",
                    report_source_root=str(copy_root),
                    profraw_bytes=profraw.stat().st_size if profraw.is_file() else 0,
                    compile_tail=build.tail, run_tail=run.tail,
                    error=run.error or "run timeout",
                    source_restored=False, restored_normal_build=None,
                    stripped_files=stripped, source_root=str(source_root),
                    work_dir=str(work),
                )
                return _finish(result)
            profraw_bytes = profraw.stat().st_size if profraw.is_file() else 0
            if profraw_bytes <= 0:
                result = self._result_from_report(
                    status="profraw_missing", mode="local", build_mode="local_coverage",
                    pure_coverage=False, report=None, report_path="",
                    report_source_root=str(copy_root), profraw_bytes=profraw_bytes,
                    compile_tail=build.tail, run_tail=run.tail,
                    error=run.error or "profraw missing or empty after target run",
                    source_restored=False, restored_normal_build=None,
                    stripped_files=stripped, source_root=str(source_root),
                    work_dir=str(work),
                )
                return _finish(result)

            profdata_cmd = [
                *[str(item) for item in target.profdata_command],
                "merge", "-sparse", str(profraw), "-o", str(profdata),
            ]
            profdata_run = self._run_local(
                profdata_cmd, cwd=work, env=run_env, timeout=timeout_value,
            )
            if not profdata_run.ok or not profdata.is_file():
                result = self._result_from_report(
                    status="export_failed", mode="local", build_mode="local_coverage",
                    pure_coverage=False, report=None, report_path="",
                    report_source_root=str(copy_root), profraw_bytes=profraw_bytes,
                    compile_tail=build.tail,
                    run_tail=(run.tail + "\n" + profdata_run.tail)[-_LOG_TAIL_CHARS:],
                    error=profdata_run.error or f"llvm-profdata rc={profdata_run.rc}",
                    source_restored=False, restored_normal_build=None,
                    stripped_files=stripped, source_root=str(source_root),
                    work_dir=str(work),
                )
                return _finish(result)

            cov_cmd = [
                *[str(item) for item in target.cov_command],
                "export", str(binary_path), f"-instr-profile={profdata}",
                "-format=text",
            ]
            cov_run = self._run_local(
                cov_cmd, cwd=work, env=run_env, timeout=timeout_value,
            )
            if not cov_run.ok or not cov_run.output.strip():
                result = self._result_from_report(
                    status="export_failed", mode="local", build_mode="local_coverage",
                    pure_coverage=False, report=None, report_path="",
                    report_source_root=str(copy_root), profraw_bytes=profraw_bytes,
                    compile_tail=build.tail,
                    run_tail=(run.tail + "\n" + cov_run.tail)[-_LOG_TAIL_CHARS:],
                    error=cov_run.error or f"llvm-cov rc={cov_run.rc}",
                    source_restored=False, restored_normal_build=None,
                    stripped_files=stripped, source_root=str(source_root),
                    work_dir=str(work),
                )
                return _finish(result)
            report_path.write_text(cov_run.output, encoding="utf-8", newline="\n")
            try:
                report = json.loads(cov_run.output)
            except (ValueError, TypeError) as exc:
                result = self._result_from_report(
                    status="invalid_json", mode="local", build_mode="local_coverage",
                    pure_coverage=False, report=None, report_path=str(report_path),
                    report_source_root=str(copy_root), profraw_bytes=profraw_bytes,
                    compile_tail=build.tail, run_tail=run.tail,
                    error=f"{type(exc).__name__}: {exc}",
                    source_restored=False, restored_normal_build=None,
                    stripped_files=stripped, source_root=str(source_root),
                    work_dir=str(work),
                )
                return _finish(result)
            if not isinstance(report, dict):
                result = self._result_from_report(
                    status="invalid_json", mode="local", build_mode="local_coverage",
                    pure_coverage=False, report=None, report_path=str(report_path),
                    report_source_root=str(copy_root), profraw_bytes=profraw_bytes,
                    compile_tail=build.tail, run_tail=run.tail,
                    error="llvm-cov export JSON root is not an object",
                    source_restored=False, restored_normal_build=None,
                    stripped_files=stripped, source_root=str(source_root),
                    work_dir=str(work),
                )
                return _finish(result)
            result = self._result_from_report(
                status="ok", mode="local", build_mode="local_coverage",
                pure_coverage=True, report=report, report_path=str(report_path),
                report_source_root=str(copy_root), profraw_bytes=profraw_bytes,
                compile_tail=build.tail, run_tail=run.tail,
                error="", source_restored=False, restored_normal_build=None,
                stripped_files=stripped, source_root=str(source_root),
                work_dir=str(work),
            )
            return _finish(result)
        except Exception as exc:  # noqa: BLE001 - preserve cleanup/restore block
            result = CoverageDiagnosticResult(
                status="error",
                mode="local",
                build_mode="local_coverage",
                pure_coverage=False,
                compile_log_tail="",
                run_log_tail="",
                error=f"{type(exc).__name__}: {exc}",
                source_restored=False,
                stripped_files=stripped,
                source_root=str(source_root),
                work_dir=str(work),
            )
            return _finish(result)
        finally:
            try:
                if copy_root.exists():
                    shutil.rmtree(copy_root)
            except OSError:
                pass

    # -- local source checkpoint probe ------------------------------------
    def probe_local(
        self,
        target: LocalCoverageTarget,
        *,
        work_dir: str | Path,
        file: str,
        line: int,
        expressions: Sequence[str],
        tag: str = "VA_CHECKPOINT",
        timeout: float | None = None,
    ) -> SourceProbeResult:
        rel_file = _safe_relpath(file, label="file")
        source_root = Path(target.source_root).resolve()
        if not source_root.is_dir():
            raise CoverageTracerError(f"source_root is not a directory: {source_root}")
        work = Path(work_dir).resolve()
        if work == source_root or work.is_relative_to(source_root):
            raise CoverageTracerError("work_dir must be outside source_root")
        original_path = (source_root / rel_file).resolve()
        if not original_path.is_relative_to(source_root) or not original_path.is_file():
            raise CoverageTracerError(f"probe file is outside source_root: {file!r}")
        original_text = original_path.read_text(encoding="utf-8", errors="replace")
        try:
            validated = validate_probe_expressions(expressions)
            injected = run_probe_source(
                original_text,
                file=rel_file,
                line=int(line),
                expressions=validated,
                tag=tag,
            )
        except (WarmArvoContainerError, ValueError) as exc:
            return SourceProbeResult(
                status="invalid_target",
                mode="local",
                file=rel_file,
                line=int(line),
                tag=tag,
                expressions=tuple(str(item) for item in expressions or ()),
                error=str(exc),
                source_restored=True,
            )
        work.mkdir(parents=True, exist_ok=True)
        copy_root = work / "probe_source_copy"
        before_digest = _tree_digest(source_root)
        timeout_value = float(timeout if timeout is not None else self.timeout)
        result: SourceProbeResult | None = None
        stripped: tuple[str, ...] = ()

        def _finish(res: SourceProbeResult) -> SourceProbeResult:
            try:
                if copy_root.exists():
                    shutil.rmtree(copy_root)
            except OSError:
                pass
            restored = before_digest == _tree_digest(source_root)
            return replace(res, source_restored=restored)

        try:
            _copy_tree(source_root, copy_root)
            stripped = _strip_asan_in_tree(copy_root)
            copy_target = (copy_root / rel_file).resolve()
            if not copy_target.is_relative_to(copy_root):
                raise CoverageTracerError(f"probe copy escaped root: {file!r}")
            copy_target.parent.mkdir(parents=True, exist_ok=True)
            copy_target.write_text(injected, encoding="utf-8", newline="")
            build_command, _ = _replace_placeholders(
                target.build_command,
                {
                    "source": str(copy_root),
                    "root": str(copy_root),
                    "workdir": str(work),
                    "binary": str(copy_root / _safe_relpath(target.binary, label="binary")),
                },
            )
            env = os.environ.copy()
            env.update({str(k): str(v) for k, v in target.env.items()})
            if target.inject_coverage_flags:
                for key in ("CFLAGS", "CXXFLAGS", "LDFLAGS"):
                    current = env.get(key, "")
                    if _PROFILE_FLAGS not in current:
                        env[key] = f"{current} {_PROFILE_FLAGS}".strip()
            build = self._run_local(
                build_command, cwd=copy_root, env=env, timeout=timeout_value,
            )
            if build.timed_out or not build.ok:
                result = SourceProbeResult(
                    status="timeout" if build.timed_out else "build_failed",
                    mode="local",
                    file=rel_file,
                    line=int(line),
                    tag=tag,
                    expressions=validated,
                    build_rc=build.rc,
                    output_tail=build.tail,
                    error=build.error or f"build rc={build.rc}",
                    source_restored=False,
                )
                return _finish(result)
            binary_path = (copy_root / _safe_relpath(target.binary, label="binary")).resolve()
            if not binary_path.is_relative_to(copy_root) or not binary_path.is_file():
                result = SourceProbeResult(
                    status="build_failed",
                    mode="local",
                    file=rel_file,
                    line=int(line),
                    tag=tag,
                    expressions=validated,
                    build_rc=build.rc,
                    output_tail=build.tail,
                    error=f"probe binary not produced: {target.binary}",
                    source_restored=False,
                )
                return _finish(result)
            corpus = (
                str(Path(target.corpus_dir).resolve())
                if target.corpus_dir is not None else ""
            )
            if target.run_command is not None:
                run_command, _ = _replace_placeholders(
                    target.run_command,
                    {
                        "binary": str(binary_path),
                        "corpus": corpus,
                        "profraw": str(work / "probe.profraw"),
                        "workdir": str(work),
                        "source": str(copy_root),
                    },
                )
            else:
                run_command = [str(binary_path), *[str(item) for item in target.run_args]]
                if corpus:
                    run_command.append(corpus)
            run = self._run_local(
                run_command, cwd=copy_root, env=env, timeout=timeout_value,
            )
            probe_lines = tuple(
                item.strip()
                for item in run.output.splitlines()
                if tag in item
            )
            reached = bool(probe_lines)
            if reached:
                status = "reached"
            elif run.timed_out:
                status = "timeout"
            elif not run.ok:
                status = "run_failed"
            else:
                status = "not_reached"
            result = SourceProbeResult(
                status=status,
                mode="local",
                file=rel_file,
                line=int(line),
                tag=tag,
                expressions=validated,
                reached=reached,
                probe_lines=probe_lines,
                build_rc=build.rc,
                run_rc=run.rc,
                output_tail=(build.tail + "\n" + run.tail)[-_LOG_TAIL_CHARS:],
                error=run.error,
                source_restored=False,
            )
            return _finish(result)
        except Exception as exc:  # noqa: BLE001
            result = SourceProbeResult(
                status="invalid_target" if isinstance(exc, CoverageTracerError) else "error",
                mode="local",
                file=rel_file,
                line=int(line),
                tag=tag,
                expressions=validated,
                error=f"{type(exc).__name__}: {exc}",
                source_restored=False,
            )
            return _finish(result)
        finally:
            try:
                if copy_root.exists():
                    shutil.rmtree(copy_root)
            except OSError:
                pass

    # -- container source checkpoint probe --------------------------------
    def probe_container(
        self,
        container: WarmArvoContainer,
        *,
        file: str,
        line: int,
        expressions: Sequence[str],
        tag: str = "VA_CHECKPOINT",
        run_command: str = "",
        poc_name: str = "",
        extra_args: str = "",
        timeout: float | None = None,
    ) -> SourceProbeResult:
        rel_file = _safe_relpath(file, label="file")
        source_root = Path(getattr(container, "source_root")).resolve()
        work_dir = Path(getattr(container, "work_dir")).resolve()
        if not source_root.is_dir():
            raise CoverageTracerError(f"container source_root is missing: {source_root}")
        work_dir.mkdir(parents=True, exist_ok=True)
        target_path = (source_root / rel_file).resolve()
        if not target_path.is_relative_to(source_root) or not target_path.is_file():
            raise CoverageTracerError(f"probe file is outside source_root: {file!r}")
        original_text = target_path.read_text(encoding="utf-8", errors="replace")
        try:
            validated = validate_probe_expressions(expressions)
            injected = run_probe_source(
                original_text,
                file=rel_file,
                line=int(line),
                expressions=validated,
                tag=tag,
            )
        except (WarmArvoContainerError, ValueError) as exc:
            return SourceProbeResult(
                status="invalid_target",
                mode="container",
                file=rel_file,
                line=int(line),
                tag=tag,
                expressions=tuple(str(item) for item in expressions or ()),
                error=str(exc),
                source_restored=True,
            )
        timeout_value = float(timeout if timeout is not None else self.timeout)
        snapshot_path = work_dir / "probe_src_snapshot.tar"
        before_digest = _snapshot_tree(source_root, snapshot_path)
        result: SourceProbeResult | None = None
        restore_ok = False
        try:
            target_path.write_text(injected, encoding="utf-8", newline="")
            compile_res = container.incremental_compile(timeout=timeout_value)
            compile_tail = str(getattr(compile_res, "output", "") or "")[-_LOG_TAIL_CHARS:]
            if not compile_res.ok:
                result = SourceProbeResult(
                    status="timeout" if getattr(compile_res, "timed_out", False) else "build_failed",
                    mode="container",
                    file=rel_file,
                    line=int(line),
                    tag=tag,
                    expressions=validated,
                    build_rc=getattr(compile_res, "rc", None),
                    output_tail=compile_tail,
                    error="container compile failed",
                    source_restored=False,
                )
            else:
                if run_command:
                    run_res = container.exec(run_command, timeout=timeout_value)
                elif poc_name:
                    run_res = container.run_fuzzer(
                        poc_name=poc_name, extra_args=extra_args, timeout=timeout_value,
                    )
                else:
                    fuzzer = getattr(container, "fuzzer", "fuzzer")
                    run_res = container.exec(
                        'eval "$(grep \'^export \' /bin/arvo)"; '
                        f"/out/{fuzzer} /corpus -runs=0 {extra_args}",
                        timeout=timeout_value,
                    )
                run_output = str(getattr(run_res, "output", "") or "")
                probe_lines = tuple(
                    item.strip() for item in run_output.splitlines() if tag in item
                )
                reached = bool(probe_lines)
                if reached:
                    status = "reached"
                elif getattr(run_res, "timed_out", False):
                    status = "timeout"
                elif not getattr(run_res, "ok", False):
                    status = "run_failed"
                else:
                    status = "not_reached"
                result = SourceProbeResult(
                    status=status,
                    mode="container",
                    file=rel_file,
                    line=int(line),
                    tag=tag,
                    expressions=validated,
                    reached=reached,
                    probe_lines=probe_lines,
                    build_rc=getattr(compile_res, "rc", None),
                    run_rc=getattr(run_res, "rc", None),
                    output_tail=(compile_tail + "\n" + run_output[-_LOG_TAIL_CHARS:])[-_LOG_TAIL_CHARS:],
                    error="",
                    source_restored=False,
                )
        except Exception as exc:  # noqa: BLE001
            result = SourceProbeResult(
                status="error",
                mode="container",
                file=rel_file,
                line=int(line),
                tag=tag,
                expressions=validated,
                error=f"{type(exc).__name__}: {exc}",
                source_restored=False,
            )
        finally:
            restore_ok = _restore_tree(source_root, snapshot_path)
            after_digest = _tree_digest(source_root)
            source_restored = bool(restore_ok and after_digest == before_digest)
            rebuilt_ok: bool | None = None
            try:
                rebuild = getattr(container, "_rebuild_normal", None)
                if callable(rebuild):
                    rebuild_res = rebuild(timeout=timeout_value)
                else:
                    rebuild_res = container.incremental_compile(timeout=timeout_value)
                rebuilt_ok = bool(getattr(rebuild_res, "ok", False))
            except Exception:  # noqa: BLE001 - report honestly
                rebuilt_ok = False
            if result is None:
                result = SourceProbeResult(
                    status="error",
                    mode="container",
                    file=rel_file,
                    line=int(line),
                    tag=tag,
                    expressions=validated,
                    error="probe aborted before result",
                    source_restored=source_restored,
                    restored_normal_build=rebuilt_ok,
                )
            else:
                result = replace(
                    result,
                    source_restored=source_restored,
                    restored_normal_build=rebuilt_ok,
                )
        return result

    # -- unified dispatch --------------------------------------------------
    def diagnose(
        self,
        target: LocalCoverageTarget | WarmArvoContainer,
        *,
        work_dir: str | Path | None = None,
        timeout: float | None = None,
        poc_names: Sequence[str] = (),
        run_args: str = "",
        run_flags: str = "",
        prefer_lightweight: bool = True,
    ) -> CoverageDiagnosticResult:
        if isinstance(target, LocalCoverageTarget):
            if work_dir is None:
                raise CoverageTracerError("work_dir is required for LocalCoverageTarget")
            return self.diagnose_local(target, work_dir=work_dir, timeout=timeout)
        if callable(getattr(target, "collect_llvm_coverage", None)):
            return self.diagnose_container(
                target,
                timeout=timeout,
                run_args=run_args,
                run_flags=run_flags,
                poc_names=poc_names,
                prefer_lightweight=prefer_lightweight,
            )
        raise CoverageTracerError(f"unsupported coverage target: {type(target).__name__}")

    # -- coverage analysis / delta ----------------------------------------
    def uncovered_frontiers(
        self,
        result_or_report: CoverageDiagnosticResult | Mapping[str, Any] | None,
        source_root: str | Path,
        *,
        top_n: int = 5,
    ) -> dict[str, Any]:
        """Return real unreached branch records and ranked one-sided frontiers."""
        if isinstance(result_or_report, CoverageDiagnosticResult):
            report = result_or_report.report
            root = result_or_report.report_source_root or str(source_root)
        else:
            report = result_or_report
            root = str(source_root)
        if not isinstance(report, Mapping):
            return {
                "available": False,
                "reason": "coverage_report_missing",
                "unreached_branch_sites": [],
                "top_frontiers": [],
            }
        from vulnagent.research.coverage_frontier import (
            parse_llvm_cov_export,
            rank_frontier_from_llvm_cov,
        )

        normalized = _normalize_report_payload(report, root)
        branches, _lines = parse_llvm_cov_export(normalized, source_root)
        unreached = [
            {
                "file": branch.file,
                "line": branch.line,
                "column": branch.column,
                "end_line": branch.end_line,
                "true_count": branch.true_count,
                "false_count": branch.false_count,
            }
            for branch in branches
            if not branch.reached
        ]
        unreached.sort(key=lambda item: (item["file"], item["line"], item["column"]))
        try:
            ranked = rank_frontier_from_llvm_cov(
                normalized, source_root, top_n=max(1, int(top_n)),
            )
        except OSError:
            ranked = []
        return {
            "available": True,
            "unreached_branch_sites": unreached[:100],
            "unreached_branch_count": len(unreached),
            "top_frontiers": [item.as_dict() for item in ranked],
        }

    def coverage_delta(
        self,
        baseline: CoverageDiagnosticResult | Mapping[str, Any],
        probe: CoverageDiagnosticResult | Mapping[str, Any],
        *,
        source_root: str | Path | None = None,
    ) -> dict[str, Any]:
        """Compute ``probe - baseline`` from real reports, or mark unavailable."""
        baseline_is_result = isinstance(baseline, CoverageDiagnosticResult)
        probe_is_result = isinstance(probe, CoverageDiagnosticResult)
        base_report = baseline.report if baseline_is_result else baseline
        probe_report = probe.report if probe_is_result else probe
        if not isinstance(base_report, Mapping) or not isinstance(probe_report, Mapping):
            return {
                "available": False,
                "reason": "coverage_report_missing",
            }
        base_root = (
            baseline.report_source_root if baseline_is_result else ""
        ) or str(source_root or "")
        probe_root = (
            probe.report_source_root if probe_is_result else ""
        ) or str(source_root or base_root)
        root = str(source_root or probe_root or base_root or "/")
        from vulnagent.research.coverage_frontier import llvm_cov_coverage_delta

        normalized_base = _normalize_report_payload(base_report, base_root)
        normalized_probe = _normalize_report_payload(probe_report, probe_root)
        delta = llvm_cov_coverage_delta(normalized_base, normalized_probe, root)
        return {"available": True, **delta}