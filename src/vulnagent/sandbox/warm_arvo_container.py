"""Warm, network-isolated ARVO containers for bounded real experiments.

The existing validators start one ``docker run --rm`` per step.  That is honest
but slow: a compile + replay + probe sequence pays container startup three
times.  This module keeps one container alive for the duration of a bounded
investigation, executes commands through ``docker exec``, and always removes
the container on context exit or interpreter shutdown.

Hard boundaries:

* the container runs with ``--network=none`` and ``--pull=never``;
* the vulnerable image is never modified: the exported source tree is mounted
  over ``/src/<project>`` and all writes land in the host workspace;
* a source snapshot can be restored byte-for-byte without ``git``;
* every API returns observed exit codes and output; a timeout is reported as a
  timeout, never as success.
"""

from __future__ import annotations

import atexit
import hashlib
import json
import logging
import re
import shlex
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

__all__ = [
    "WarmArvoContainer",
    "WarmArvoContainerError",
    "ExecResult",
    "LLVMCovResult",
    "validate_probe_expressions",
    "run_probe_source",
]

LOGGER = logging.getLogger(__name__)

_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_SHA_RE = re.compile(r"^SHA256=([0-9a-f]{64})$", re.MULTILINE)
_PROBE_EXPR_RE = re.compile(r"^[A-Za-z0-9_\s.\[\]()+\-*/%<>&|^~!?:>]+$")
_PROBE_CALL_RE = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z_]\w*)\s*\(")
_PROBE_CAST_NAMES = frozenset({
    "sizeof", "alignof", "decltype",
    "char", "short", "int", "long", "float", "double", "void",
    "signed", "unsigned", "size_t", "ssize_t", "ptrdiff_t", "uintptr_t",
    "int8_t", "int16_t", "int32_t", "int64_t",
    "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    # Read-only container accessors: no mutation and no allocation.
    "size", "length", "empty", "capacity",
})


def validate_probe_expressions(expressions: Sequence[str]) -> tuple[str, ...]:
    """Validate read-only C/C++ expressions before source injection.

    This is deliberately conservative.  It rejects assignments, statement
    separators, string/character literals, preprocessor text and arbitrary
    function calls.  Casts and arithmetic/member/array access are allowed.
    """
    if isinstance(expressions, (str, bytes)):
        expressions = (str(expressions),)
    result: list[str] = []
    for raw in expressions or ():
        text = str(raw or "").strip()
        if not text:
            raise WarmArvoContainerError("empty probe expression")
        if len(text) > 200:
            raise WarmArvoContainerError(
                f"probe expression too long: {len(text)} > 200")
        if any(ch in text for ch in (";", "{", "}", '"', "'", ",", "\n", "\r", "#")):
            raise WarmArvoContainerError(
                f"probe expression contains a forbidden character: {text!r}")
        if "=" in text or "++" in text or "--" in text:
            raise WarmArvoContainerError(
                f"probe expression is not read-only: {text!r}")
        if not _PROBE_EXPR_RE.match(text):
            raise WarmArvoContainerError(
                f"probe expression contains an unsupported token: {text!r}")
        for match in _PROBE_CALL_RE.finditer(text):
            name = match.group(1)
            if name not in _PROBE_CAST_NAMES:
                raise WarmArvoContainerError(
                    f"probe expression calls a function: {name!r}")
        result.append(text)
    if not result:
        raise WarmArvoContainerError("at least one probe expression is required")
    if len(result) > 8:
        raise WarmArvoContainerError(
            f"too many probe expressions: {len(result)} > 8")
    return tuple(result)



class WarmArvoContainerError(RuntimeError):
    """Container startup/plumbing failed; no experiment verdict was produced."""


@dataclass(frozen=True, slots=True)
class ExecResult:
    rc: int | None
    output: str
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.rc == 0 and not self.timed_out

    def as_dict(self) -> dict[str, Any]:
        return {
            "rc": self.rc,
            "timed_out": self.timed_out,
            "output_chars": len(self.output),
            "output_tail": self.output[-4000:],
        }


@dataclass(frozen=True, slots=True)
class LLVMCovResult:
    """Real line/branch coverage exported by ``llvm-cov export``."""

    status: str
    report: dict[str, Any] | None = None
    report_path: str = ""
    profraw_bytes: int = 0
    compile_log_tail: str = ""
    run_log_tail: str = ""
    error: str = ""
    restored_normal_build: bool = False

    @property
    def available(self) -> bool:
        return self.status == "ok" and isinstance(self.report, dict)


def _posix(value: str | Path) -> str:
    return str(value).replace("\\", "/")


def _safe_name(value: str, *, label: str) -> str:
    text = str(value or "").strip()
    if not _SAFE_NAME_RE.match(text):
        raise WarmArvoContainerError(f"unsafe {label}: {text!r}")
    return text


def run_probe_source(
    source: str,
    *,
    file: str,
    line: int,
    expressions: Sequence[str],
    tag: str = "VA_PROBE",
) -> str:
    """Return ``source`` with one temporary ``fprintf`` probe inserted.

    The caller owns restoration.  Expressions are validated by
    :func:`validate_probe_expressions` before this function is called.
    """
    lines = str(source).replace("\r\n", "\n").replace("\r", "\n").splitlines(
        keepends=True)
    expressions = validate_probe_expressions(expressions)
    tag = _safe_name(tag, label="tag")
    if line < 1 or line > len(lines) + 1:
        raise WarmArvoContainerError(f"probe line outside file: {line}")
    if not any("stdio.h" in item or "cstdio" in item for item in lines[:40]):
        lines.insert(0, "#include <stdio.h>\n")
        line += 1
    rendered = []
    normal_file = str(file).replace("\\", "/")
    for index, expression in enumerate(expressions):
        pretty = str(expression).strip()
        # The expression is embedded as C/C++ source.  It has already passed
        # the conservative validator; quote only the diagnostic strings.
        rendered.append(
            f'fprintf(stderr, "{tag} %s:%s:%s=%s=%lld|%llu\\n", '
            f'{json.dumps(normal_file)}, {json.dumps(str(line))}, '
            f'{json.dumps(str(index))}, {json.dumps(pretty)}, '
            f'(long long)({pretty}), (unsigned long long)({pretty}));\n'
        )
    insert_at = max(0, line - 1)
    lines[insert_at:insert_at] = rendered
    return "".join(lines)


class WarmArvoContainer:
    """One long-lived, network-isolated ARVO container.

    Parameters
    ----------
    image:
        Local ``n132/arvo:<id>-vul`` image.  It is never pulled.
    project, fuzzer:
        ``/src/<project>`` and ``/out/<fuzzer>`` inside the image.
    source_root:
        Host path to an exported copy of ``/src/<project>``.  It is mounted
        over the container path, so edits made by an investigator are visible
        to the image's own compiler without touching the image.
    work_dir:
        Host scratch directory mounted at ``/ws``.  Must be under the project
        ``artifacts/`` tree by convention.
    corpus_dir:
        Optional host corpus mounted read-only at ``/corpus``.
    """

    def __init__(
        self,
        *,
        image: str,
        project: str,
        fuzzer: str,
        source_root: str | Path,
        work_dir: str | Path,
        corpus_dir: str | Path | None = None,
        docker: str = "docker",
        runner: Callable[..., tuple[int, str]] | None = None,
        startup_timeout: float = 120.0,
        name: str = "",
    ) -> None:
        self.image = str(image)
        self.project = _safe_name(project, label="project")
        self.fuzzer = _safe_name(fuzzer, label="fuzzer")
        self.source_root = Path(source_root).resolve()
        self.work_dir = Path(work_dir).resolve()
        self.corpus_dir = Path(corpus_dir).resolve() if corpus_dir else None
        self.docker = docker
        self.runner = runner or self._subprocess_runner
        self.startup_timeout = max(10.0, float(startup_timeout))
        self.name = name or f"va-warm-{uuid.uuid4().hex[:10]}"
        self.container_id = ""
        self._closed = False
        self._snapshot_name = "src_snapshot.tar"

    # -- plumbing ---------------------------------------------------------
    @staticmethod
    def _subprocess_runner(argv: Sequence[str], *, timeout: float) -> tuple[int, str]:
        LOGGER.info("exec: %s", shlex.join(argv))
        proc = subprocess.run(
            list(argv), capture_output=True, text=True, errors="replace",
            timeout=timeout,
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")

    def _run(self, argv: Sequence[str], *, timeout: float) -> ExecResult:
        try:
            rc, out = self.runner(list(argv), timeout=timeout)
        except subprocess.TimeoutExpired:
            return ExecResult(None, "", timed_out=True)
        except Exception as exc:  # noqa: BLE001 - reported as plumbing failure
            return ExecResult(None, f"{type(exc).__name__}: {exc}")
        return ExecResult(int(rc), str(out or ""))

    @property
    def running(self) -> bool:
        return bool(self.container_id) and not self._closed

    def __enter__(self) -> "WarmArvoContainer":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def start(self) -> "WarmArvoContainer":
        if self.running:
            return self
        if not self.source_root.is_dir():
            raise WarmArvoContainerError(
                f"source_root is not a directory: {self.source_root}")
        self.work_dir.mkdir(parents=True, exist_ok=True)
        mounts = [
            "-v", f"{_posix(self.work_dir)}:/ws",
            "-v", f"{_posix(self.source_root)}:/src/{self.project}",
        ]
        if self.corpus_dir is not None:
            if not self.corpus_dir.is_dir():
                raise WarmArvoContainerError(
                    f"corpus_dir is not a directory: {self.corpus_dir}")
            mounts.extend(["-v", f"{_posix(self.corpus_dir)}:/corpus:ro"])
        argv = [
            self.docker, "run", "-d", "--rm", "--pull=never",
            "--network=none", "--init", "--name", self.name,
            *mounts, self.image, "/bin/bash", "-c", "sleep infinity",
        ]
        try:
            rc, out = self.runner(argv, timeout=self.startup_timeout)
        except Exception as exc:  # noqa: BLE001 - startup is a hard failure
            raise WarmArvoContainerError(
                f"docker run failed: {type(exc).__name__}: {exc}") from exc
        if rc != 0:
            raise WarmArvoContainerError(
                f"docker run failed rc={rc}: {str(out)[:500]}")
        self.container_id = str(out).strip().splitlines()[-1].strip()
        if not self.container_id:
            raise WarmArvoContainerError("docker run returned no container id")
        atexit.register(self.close)
        return self

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        name = self.container_id or self.name
        if name:
            try:
                self.runner([self.docker, "rm", "-f", name], timeout=20.0)
            except Exception as exc:  # noqa: BLE001 - best-effort cleanup
                LOGGER.warning("docker rm -f %s failed: %s", name, exc)
        self.container_id = ""

    # -- command execution ------------------------------------------------
    def exec(self, command: str, *, timeout: float = 120.0,
             workdir: str = "") -> ExecResult:
        if not self.running:
            raise WarmArvoContainerError("warm container is not running")
        prefix = f"cd {shlex.quote(workdir)} && " if workdir else ""
        argv = [
            self.docker, "exec", self.container_id,
            "/bin/bash", "-c", prefix + str(command),
        ]
        return self._run(argv, timeout=timeout)

    def put_bytes(self, relative_path: str, data: bytes) -> Path:
        rel = str(relative_path or "").replace("\\", "/").strip("/")
        if not rel or ".." in rel.split("/"):
            raise WarmArvoContainerError(f"unsafe work path: {relative_path!r}")
        target = (self.work_dir / rel).resolve()
        if not target.is_relative_to(self.work_dir):
            raise WarmArvoContainerError(f"work path escape: {relative_path!r}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return target

    def read_work_text(self, relative_path: str) -> str:
        rel = str(relative_path or "").replace("\\", "/").strip("/")
        target = (self.work_dir / rel).resolve()
        if not target.is_relative_to(self.work_dir) or not target.is_file():
            return ""
        return target.read_text(encoding="utf-8", errors="replace")

    def run_fuzzer(
        self,
        *,
        poc_name: str = "poc.bin",
        extra_args: str = "",
        timeout: float = 120.0,
        env: str = "",
    ) -> ExecResult:
        poc = _safe_name(poc_name, label="poc_name")
        args = str(extra_args or "")
        command = (
            'eval "$(grep \'^export \' /bin/arvo)"; '
            f"{env + ' ' if env else ''}/out/{self.fuzzer} /ws/{poc} {args}"
        )
        return self.exec(command, timeout=timeout)

    # -- source lifecycle -------------------------------------------------
    def snapshot_src(self) -> Path:
        """Tar the exported tree (excluding ``.git``) into ``/ws``."""
        result = self.exec(
            f"cd /src/{self.project} && tar --exclude=.git -cf /ws/"
            f"{self._snapshot_name} .", timeout=300.0)
        if not result.ok:
            raise WarmArvoContainerError(
                f"source snapshot failed rc={result.rc}: {result.output[-500:]}")
        return self.work_dir / self._snapshot_name

    def reset_src(self) -> ExecResult:
        """Restore the last snapshot; build products are removed as well."""
        if not (self.work_dir / self._snapshot_name).is_file():
            raise WarmArvoContainerError("no source snapshot to restore")
        command = (
            f"cd /src/{self.project} && "
            "find . -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} + && "
            f"tar -xf /ws/{self._snapshot_name}"
        )
        return self.exec(command, timeout=300.0)

    def incremental_compile(self, *, timeout: float = 900.0) -> ExecResult:
        return self.exec(
            f'cd /src/{self.project} && eval "$(grep \'^export \' /bin/arvo)" '
            "&& /bin/arvo compile",
            timeout=timeout,
        )

    def binary_sha256(self, *, timeout: float = 60.0) -> str:
        result = self.exec(f"sha256sum /out/{self.fuzzer}", timeout=timeout)
        match = re.search(r"^([0-9a-f]{64})\s", result.output, re.MULTILINE)
        return match.group(1) if match else ""

    def apply_patch(self, patch_text: str, *, timeout: float = 120.0) -> ExecResult:
        patch_path = self.put_bytes("warm.patch.diff", str(patch_text).encode("utf-8"))
        return self.exec(
            f"cd /src/{self.project} && patch -p1 --forward < /ws/"
            f"{patch_path.name}",
            timeout=timeout,
        )

    def _rebuild_normal(self, *, timeout: float = 900.0) -> ExecResult:
        """Drop profile-instrumented objects and rebuild the plain target."""
        return self.exec(
            f"cd /src/{self.project} && "
            "find . -type f \\( -name 'build.ninja' -o -name 'CMakeCache.txt' \\) "
            "-printf '%h\\n' | sort -u | xargs -r rm -rf && "
            "find . -type f \\( -name '*.o' -o -name '*.obj' \\) -delete && "
            'eval "$(grep \'^export \' /bin/arvo)" && '
            "/bin/arvo compile > /ws/restore_compile.log 2>&1",
            timeout=timeout,
        )

    def collect_llvm_coverage(
        self,
        *,
        timeout: float = 900.0,
        run_args: str = "",
        run_flags: str = "",
    ) -> LLVMCovResult:
        """Build with source coverage, run the corpus once, export JSON.

        The image's own compile entrypoint is used with
        ``COVERAGE_FLAGS_address`` so the build still carries ASan and the
        libFuzzer driver.  The normal binary is rebuilt afterwards; a caller
        must not mistake the coverage build for the patched validation build.
        """
        if self.corpus_dir is None:
            return LLVMCovResult(
                status="unavailable", error="corpus_mount_missing")
        script = "\n".join([
            "set -e",
            'export COVERAGE_FLAGS_address="-fprofile-instr-generate -fcoverage-mapping"',
            f"cd /src/{self.project}",
            # A warm container reuses the source tree, including Meson/CMake
            # build directories configured with the *old* flags.  Wipe only
            # directories that carry a generated build manifest; source is
            # untouched.
            "find . -type f \\( -name 'build.ninja' -o -name 'CMakeCache.txt' \\) "
            "-printf '%h\\n' | sort -u | xargs -r rm -rf",
            "find . -type f \\( -name '*.o' -o -name '*.obj' \\) -delete",
            'eval "$(grep \'^export \' /bin/arvo)"',
            "/bin/arvo compile > /ws/coverage_compile.log 2>&1",
            "rm -f /ws/run.profraw /ws/run.profdata /ws/coverage.json",
            f"LLVM_PROFILE_FILE=/ws/run.profraw /out/{self.fuzzer} "
            f"-runs=0 {str(run_flags or '')} /corpus {str(run_args or '')} "
            "> /ws/coverage_run.log 2>&1 || true",
            "test -s /ws/run.profraw",
            "llvm-profdata merge -sparse /ws/run.profraw -o /ws/run.profdata",
            f"llvm-cov export /out/{self.fuzzer} "
            "-instr-profile=/ws/run.profdata -format=text > /ws/coverage.json",
            "test -s /ws/coverage.json",
        ])
        result = self.exec(script, timeout=timeout)
        compile_tail = self.read_work_text("coverage_compile.log")[-3000:]
        run_tail = self.read_work_text("coverage_run.log")[-3000:]
        # Always restore the plain build; a coverage binary must never become
        # the binary a later PoC replay or T0-T4 validation uses.
        restored = self._rebuild_normal(timeout=timeout)
        if not result.ok:
            return LLVMCovResult(
                status="timeout" if result.timed_out else "failed",
                compile_log_tail=compile_tail,
                run_log_tail=run_tail,
                error=result.output[-1500:],
                restored_normal_build=restored.ok,
            )
        report_path = self.work_dir / "coverage.json"
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return LLVMCovResult(
                status="invalid_json", report_path=str(report_path),
                compile_log_tail=compile_tail, run_log_tail=run_tail,
                error=f"{type(exc).__name__}: {exc}",
                restored_normal_build=restored.ok,
            )
        profraw = self.work_dir / "run.profraw"
        return LLVMCovResult(
            status="ok",
            report=report,
            report_path=str(report_path),
            profraw_bytes=profraw.stat().st_size if profraw.is_file() else 0,
            compile_log_tail=compile_tail,
            run_log_tail=run_tail,
            restored_normal_build=restored.ok,
        )
