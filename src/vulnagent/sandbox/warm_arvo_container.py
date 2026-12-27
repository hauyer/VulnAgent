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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

__all__ = [
    "WarmArvoContainer",
    "WarmArvoContainerError",
    "ExecResult",
    "LLVMCovResult",
    "DETERMINISTIC_FUZZER_ARGS",
    "DETERMINISTIC_BUILD_ENV",
    "DETERMINISTIC_BUILD_ENV_EXPORT",
    "summarize_ft_samples",
    "parse_inited_samples",
    "validate_probe_expressions",
    "run_probe_source",
]

LOGGER = logging.getLogger(__name__)

DETERMINISTIC_FUZZER_ARGS = "-seed=1 -jobs=1 -runs=0"
# Shared by the warm build and the throw-away validator container so their
# patched artifacts are byte-for-byte reproducible regardless of wall clock,
# host locale or timezone.  Keep these project-agnostic: no project-specific
# paths or identifiers belong here.
DETERMINISTIC_BUILD_ENV: tuple[str, ...] = (
    "SOURCE_DATE_EPOCH=1700000000",
    "ZERO_AR_DATE=1",
    "LC_ALL=C",
    "LANG=C",
    "TZ=UTC",
)
DETERMINISTIC_BUILD_ENV_EXPORT = "export " + " ".join(DETERMINISTIC_BUILD_ENV)
_INITED_LINE_RE = re.compile(r"INITED\s+cov:\s*(\d+)\s+ft:\s*(\d+)")
_SYNTAX_CHECK_RC_UNAVAILABLE = (4, 127)
_SYNTAX_CHECK_SCRIPT = r"""#!/usr/bin/env bash
set -u
eval "$(grep '^export ' /bin/arvo 2>/dev/null || true)"
rel="$1"
root="/src/__PROJECT__"
cd "$root" || exit 3
case "$rel" in
  *.cc|*.cpp|*.cxx|*.c++|*.hpp|*.hh|*.hxx) lang="c++" ;;
  *) lang="c" ;;
esac
if command -v python3 >/dev/null 2>&1; then
  python3 - "$root" "$rel" "$lang" <<'PY'
import json
import os
import shlex
import subprocess
import sys

root, rel, lang = sys.argv[1], sys.argv[2], sys.argv[3]
source = os.path.normpath(os.path.join(root, rel))
candidates = []
for base, dirs, files in os.walk(root):
    depth = base[len(root):].count(os.sep)
    if depth > 3:
        dirs[:] = []
        continue
    dirs[:] = [d for d in dirs if d not in {".git", "node_modules"}]
    if "compile_commands.json" in files:
        candidates.append(os.path.join(base, "compile_commands.json"))
for cc in candidates:
    try:
        with open(cc, encoding="utf-8", errors="replace") as handle:
            entries = json.load(handle)
    except Exception:
        continue
    if not isinstance(entries, list):
        continue
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("file"), str):
            continue
        target = entry["file"]
        if os.path.normpath(target) != source and not os.path.normpath(target).endswith("/" + rel):
            continue
        raw_args = entry.get("arguments")
        if isinstance(raw_args, list):
            argv = [str(item) for item in raw_args]
        elif isinstance(entry.get("command"), str):
            argv = shlex.split(entry["command"])
        else:
            continue
        cleaned = []
        skip_next = False
        replaced = False
        for item in argv:
            if skip_next:
                skip_next = False
                continue
            if item == "-o":
                skip_next = True
                continue
            if item in {"-c", "/c", "-fsyntax-only"}:
                continue
            candidate = os.path.normpath(item)
            if candidate == source or (item.endswith(rel) and not item.startswith("-")):
                cleaned.append(rel)
                replaced = True
                continue
            cleaned.append(item)
        if not replaced:
            cleaned.append(rel)
        cleaned.append("-fsyntax-only")
        try:
            proc = subprocess.run(
                cleaned, cwd=entry.get("directory") or root,
                capture_output=True, text=True, errors="replace")
        except Exception as exc:
            sys.stderr.write("syntax_check_exec_error: %s\n" % type(exc).__name__)
            sys.exit(4)
        sys.stdout.write(proc.stdout or "")
        sys.stderr.write(proc.stderr or "")
        sys.exit(proc.returncode)
compiler = os.environ.get("CXX" if lang == "c++" else "CC") or (
    "clang++" if lang == "c++" else "clang")
includes = []
for base, dirs, files in os.walk(root):
    depth = base[len(root):].count(os.sep)
    if depth > 4:
        dirs[:] = []
        continue
    dirs[:] = [d for d in dirs if d not in {".git", "node_modules"}]
    if os.path.basename(base) == "include":
        includes.append("-I" + os.path.relpath(base, root))
argv = [compiler, "-fsyntax-only", "-x", lang, "-I.", *includes, rel]
try:
    proc = subprocess.run(
        argv, cwd=root, capture_output=True, text=True, errors="replace")
except FileNotFoundError:
    sys.stderr.write("syntax_check_tool_missing\n")
    sys.exit(127)
sys.stdout.write(proc.stdout or "")
sys.stderr.write(proc.stderr or "")
sys.exit(proc.returncode)
PY
  exit $?
fi
compiler="${CXX:-clang++}"
[ "$lang" = "c" ] && compiler="${CC:-clang}"
# shellcheck disable=SC2046
"$compiler" -fsyntax-only -x "$lang" -I. $(find . -maxdepth 4 -type d -name include -printf '-I%p ' 2>/dev/null) "$rel"
"""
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




def parse_driver_mode(probe_output: str) -> str:
    """Return ``libfuzzer`` only when the probe proves ``-runs=`` support."""
    text = str(probe_output or "")
    if "-runs=" in text or "LLVMFuzzerRunDriver" in text:
        return "libfuzzer"
    return "per_file_afl"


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
    build_mode: str = ""
    poc_reports: dict[str, dict[str, Any]] = field(default_factory=dict)
    poc_report_paths: dict[str, str] = field(default_factory=dict)
    poc_profraw_bytes: dict[str, int] = field(default_factory=dict)
    poc_errors: dict[str, str] = field(default_factory=dict)
    poc_log_tails: dict[str, str] = field(default_factory=dict)
    coverage_source_restored: bool = False
    sigflush_status: str = ""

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


def parse_inited_samples(output: str) -> list[dict[str, int]]:
    """Return every libFuzzer ``INITED`` ``(cov, ft)`` reading in order."""
    return [
        {"cov": int(match.group(1)), "ft": int(match.group(2))}
        for match in _INITED_LINE_RE.finditer(str(output or ""))
    ]


def summarize_ft_samples(samples: Sequence[int]) -> tuple[int | None, list[int], dict[str, Any]]:
    """Normalise repeated ``ft`` readings and report micro-drift honestly.

    The gate baseline remains the first measured ``ft`` (never silently lowered
    to the minimum across runs), and the drift record exposes any difference so
    a noisy sample can be diagnosed instead of being mistaken for coverage loss.
    """
    clean = [int(item) for item in samples if item is not None]
    if not clean:
        return None, [], {
            "samples": [], "max_delta": 0, "relative": 0.0,
            "within_10pct": True, "detected": False,
        }
    low, high = min(clean), max(clean)
    delta = high - low
    relative = (delta / high) if high > 0 else 0.0
    drift = {
        "samples": list(clean),
        "max_delta": delta,
        "relative": round(relative, 6),
        "within_10pct": relative <= 0.10,
        "detected": delta > 0,
    }
    return clean[0], list(clean), drift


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
    has_stdio = any("stdio.h" in item or "cstdio" in item for item in lines[:200])
    if not has_stdio:
        # Insert after the last top-of-file #include (especially after config.h)
        # so feature-test macros and Autotools config headers stay first.
        inc_pos = 0
        for idx, item in enumerate(lines[:100]):
            if re.match(r"^\s*#\s*include\b", item):
                inc_pos = idx + 1
        lines.insert(inc_pos, "#include <stdio.h>\n")
        if inc_pos < line:
            line += 1
    insert_at = max(0, line - 1)
    # Do not split a brace-less single-statement control header (if/else/for/while)
    # from its body: walk up above the control header so syntax stays valid.
    braceless_re = re.compile(
        r"^\s*(?:(?:else\s+)?if\s*\(.*\)|else|for\s*\(.*\)|while\s*\(.*\))\s*(?://.*|/\*.*\*/)?$"
    )
    while insert_at > 0:
        prev_idx = insert_at - 1
        while prev_idx >= 0 and (
            not lines[prev_idx].strip()
            or lines[prev_idx].strip().startswith(("//", "/*", "*"))
        ):
            prev_idx -= 1
        if prev_idx < 0:
            break
        prev_txt = lines[prev_idx].strip()
        if not prev_txt.endswith(("{", ";", "}", "\\", ":")) and braceless_re.match(prev_txt):
            insert_at = prev_idx
            continue
        break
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
        overlay_build: bool = False,
        sync_on_start: bool = True,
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
        self.overlay_build = bool(overlay_build)
        self.sync_on_start = bool(sync_on_start)
        self._src_dirty = False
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
        if self.overlay_build:
            # Mount host source read-only at /host_src/<project> and keep
            # /src/<project> on container-native ext4 to avoid Windows Docker
            # bind-mount cross-device rename() errors in autotools/autoheader
            # and ~20x ./configure I/O slowdowns.
            mounts = [
                "-v", f"{_posix(self.work_dir)}:/ws",
                "-v", f"{_posix(self.source_root)}:/host_src/{self.project}:ro",
            ]
        else:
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
        if self.overlay_build and self.sync_on_start:
            sync = self.sync_host_source(clean=False)
            if not sync.ok:
                self.close()
                raise WarmArvoContainerError(
                    f"overlay source sync failed rc={sync.rc}: {sync.output[-400:]}"
                )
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

    def detect_driver_mode(self, *, timeout: float = 30.0) -> str:
        """Deterministically detect libFuzzer vs per-file AFL/standalone driver.

        Checks ``-help=1`` output for ``-runs=`` and the binary symbol table for
        ``LLVMFuzzerRunDriver``.  Any probe error fails closed to ``per_file_afl``
        so a missing libFuzzer harness is never assumed to support ``-runs=0``.
        """
        command = (
            'eval "$(grep \'^export \' /bin/arvo)"; '
            f"(/out/{self.fuzzer} -help=1 2>&1 | head -80 || true); "
            f"(nm -D /out/{self.fuzzer} 2>/dev/null | grep -m1 LLVMFuzzerRunDriver || true); "
            f"(nm /out/{self.fuzzer} 2>/dev/null | grep -m1 LLVMFuzzerRunDriver || true)"
        )
        try:
            result = self.exec(command, timeout=timeout)
            mode = parse_driver_mode(result.output)
        except Exception:  # noqa: BLE001 - probe failure fails closed
            mode = "per_file_afl"
        self.driver_mode = mode
        return mode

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
        """Restore the pristine source tree without reordering unchanged entries.

        When ``overlay_build=True`` and ``sync_on_start=False`` the container
        started directly from the image's pristine read-only lowerdir.
        Compiling a candidate mutates overlayfs upperdir directories (creating
        ``.o``/``.a`` build artifacts), which changes directory entry order for
        ``$(wildcard ...)`` in subsequent rounds and breaks bit-for-bit
        ``BehaviorReceipt`` parity with fresh validation containers.  Recreating
        the container (~1.5s) restores the exact pristine image lowerdir cleanly.
        """
        if self.overlay_build and not self.sync_on_start:
            if self.running:
                self.close()
            self._closed = False
            self.name = f"va-warm-{uuid.uuid4().hex[:10]}"
            try:
                self.start()
            except WarmArvoContainerError as exc:
                return ExecResult(1, str(exc))
            self._src_dirty = False
            return ExecResult(0, f"recreated pristine overlay container {self.name}")
        if not (self.work_dir / self._snapshot_name).is_file():
            raise WarmArvoContainerError("no source snapshot to restore")
        snapshot = f"/ws/{shlex.quote(self._snapshot_name)}"
        command = (
            f"cd /src/{self.project} && "
            f"tar -tf {snapshot} | sed 's#^\\./##; s#/$##' | "
            "grep -v '^\\.$' | grep -v '^$' | sort -u > /tmp/va_snapshot_paths.txt && "
            "find . -mindepth 1 -not -path './.git' -not -path './.git/*' | "
            "sed 's#^\\./##' | sort > /tmp/va_current_paths.txt && "
            "comm -23 /tmp/va_current_paths.txt /tmp/va_snapshot_paths.txt | "
            "sort -r > /tmp/va_extra_paths.txt && "
            "while IFS= read -r rel; do [ -n \"$rel\" ] && rm -rf -- \"./$rel\"; done "
            "< /tmp/va_extra_paths.txt && "
            f"(tar -xf {snapshot} --overwrite --no-overwrite-dir 2>/dev/null "
            f"|| tar -xf {snapshot} --no-overwrite-dir)"
        )
        res = self.exec(command, timeout=300.0)
        if res.ok:
            self._src_dirty = False
        return res

    def sync_host_source(self, *, clean: bool = False, timeout: float = 180.0) -> ExecResult:
        """Mirror read-only ``/host_src/<project>`` into container-native ``/src/<project>``.

        Only active when ``overlay_build=True``.  Preserves ``.git`` inside the
        image tree unless ``clean=True`` wipes stale build objects first.
        """
        if not self.overlay_build:
            return ExecResult(0, "overlay_build=False; direct bind mount active")
        clean_part = (
            "find . -type f \\( -name 'build.ninja' -o -name 'CMakeCache.txt' \\) "
            "-printf '%h\\n' | sort -u | xargs -r rm -rf && "
            "find . -type f \\( -name '*.o' -o -name '*.obj' \\) -delete && "
            if clean
            else ""
        )
        cmd = (
            f"(mkdir -p /src/{self.project} && cd /src/{self.project} && "
            f"{clean_part}"
            f"tar --exclude=.git -cf - -C /host_src/{self.project} . | tar -xf -)"
        )
        res = self.exec(cmd, timeout=timeout)
        self._src_dirty = True
        return res

    def incremental_compile(
        self,
        *,
        timeout: float = 900.0,
        extra_cflags: str = "",
        extra_ldflags: str = "",
        sync_source: bool = False,
    ) -> ExecResult:
        if self.overlay_build and sync_source:
            sync = self.sync_host_source(clean=True, timeout=min(timeout, 180.0))
            if not sync.ok:
                return sync
        env_parts: list[str] = [
            'eval "$(grep \'^export \' /bin/arvo)"',
            DETERMINISTIC_BUILD_ENV_EXPORT,
        ]
        cf = str(extra_cflags or "").strip()
        lf = str(extra_ldflags or "").strip()
        if cf or lf:
            merged_c = " ".join(p for p in (cf, lf) if p)
            env_parts.append(f'export CFLAGS="${{CFLAGS:-}} {merged_c}"')
            env_parts.append(f'export CXXFLAGS="${{CXXFLAGS:-}} {merged_c}"')
        if lf:
            env_parts.append(f'export LDFLAGS="${{LDFLAGS:-}} {lf}"')
        env_cmd = " && ".join(env_parts)
        if self.overlay_build:
            # Preserve the image's default WORKDIR so autotools compile scripts
            # invoking relative helpers (e.g. ./build/autogen.sh) keep working.
            return self.exec(
                f"{env_cmd} && /bin/arvo compile",
                timeout=timeout,
            )
        return self.exec(
            f"cd /src/{self.project} && {env_cmd} && /bin/arvo compile",
            timeout=timeout,
        )

    def syntax_check_file(
        self, relative_path: str, *, timeout: float = 120.0,
    ) -> ExecResult:
        """Run a fast compiler-only syntax check inside the warm container.

        Prefers the project's own ``compile_commands.json`` entry and rewrites
        it to ``-fsyntax-only`` before falling back to a bounded ``clang``
        invocation over local ``include`` directories.  Exit codes 4/127 mean
        the helper itself was unavailable; callers must treat those as
        "unknown" rather than as a source syntax failure.
        """
        rel = str(relative_path or "").replace("\\", "/").strip()
        if not rel or rel.startswith("/") or ".." in rel.split("/"):
            raise WarmArvoContainerError(f"unsafe source path: {relative_path!r}")
        script = _SYNTAX_CHECK_SCRIPT.replace("__PROJECT__", self.project)
        self.put_bytes("va_syntax_check.sh", script.encode("utf-8"))
        return self.exec(
            f"bash /ws/va_syntax_check.sh {shlex.quote(rel)}", timeout=timeout)

    def sample_corpus_ft(
        self, *, samples: int = 2, timeout: float = 120.0,
    ) -> dict[str, Any]:
        """Read deterministic ``ft`` evidence for the mounted clean corpus.

        Uses fixed libFuzzer flags (``-seed=1 -jobs=1 -runs=0``) for every
        sample so repeated readings differ only by real build/corpus drift.
        """
        count = max(1, min(int(samples), 4))
        script = (
            'eval "$(grep \'^export \' /bin/arvo)"; '
            f"for i in $(seq 1 {count}); do "
            f"/out/{self.fuzzer} /corpus {DETERMINISTIC_FUZZER_ARGS} "
            "2>&1 | grep -m1 'INITED' || true; done"
        )
        result = self.exec(script, timeout=timeout)
        readings = parse_inited_samples(result.output)
        ft_values = [item["ft"] for item in readings]
        cov_values = [item["cov"] for item in readings]
        ft_baseline, ft_samples, drift = summarize_ft_samples(ft_values)
        return {
            "status": "ok" if result.ok and ft_samples else (
                "timeout" if result.timed_out else "unavailable"),
            "rc": result.rc,
            "args": DETERMINISTIC_FUZZER_ARGS,
            "ft_baseline": ft_baseline,
            "ft_baseline_samples": ft_samples,
            "cov_baseline_samples": cov_values,
            "ft_drift": drift,
            "log_tail": result.output[-1500:],
        }

    def binary_sha256(self, *, timeout: float = 60.0) -> str:
        result = self.exec(f"sha256sum /out/{self.fuzzer}", timeout=timeout)
        match = re.search(r"^([0-9a-f]{64})\s", result.output, re.MULTILINE)
        return match.group(1) if match else ""

    def apply_patch(self, patch_text: str, *, timeout: float = 120.0) -> ExecResult:
        patch_path = self.put_bytes("warm.patch.diff", str(patch_text).encode("utf-8"))
        self._src_dirty = True
        name = patch_path.name
        # First try GNU patch --dry-run; if it fails solely due to CRLF vs LF
        # target files (e.g. IBM decNumber.c), fall back cleanly to
        # `git apply --ignore-space-change` so valid diffs apply cleanly without
        # leaving half-applied hunks.
        cmd = (
            f"cd /src/{self.project} && ("
            f"if patch -p1 --forward --dry-run < /ws/{name} > /tmp/va_warm_apply_chk.log 2>&1; then "
            f"patch -p1 --forward < /ws/{name}; "
            f"elif grep -qi 'different line endings' /tmp/va_warm_apply_chk.log "
            f"&& git apply --ignore-space-change --check /ws/{name} >> /tmp/va_warm_apply_chk.log 2>&1; then "
            f"git apply --ignore-space-change /ws/{name}; "
            f"else cat /tmp/va_warm_apply_chk.log; exit 1; fi)"
        )
        return self.exec(cmd, timeout=timeout)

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
        poc_names: Sequence[str] = (),
        prefer_lightweight: bool = True,
    ) -> LLVMCovResult:
        """Build with source coverage, run corpus + optional PoCs, export JSON.

        Crash inputs previously died in ASan ``ABORT`` before the profile
        runtime's ``atexit`` flush, leaving an empty ``.profraw``.  With
        ``prefer_lightweight`` the collector first tries a non-ASan coverage
        build through the image's own ``compile`` entrypoint (when available),
        so an out-of-bounds read can finish and flush coverage normally; if
        that fails it rebuilds with the historical ASan+coverage path.  Every
        run uses an explicit ``LLVM_PROFILE_FILE``.  A PoC that still produces
        no/empty profraw is recorded honestly as a per-input error rather than
        reported as zero coverage.

        The normal binary is rebuilt afterwards; a caller must never mistake
        the coverage build for the patched validation build.
        """
        if self.corpus_dir is None:
            return LLVMCovResult(
                status="unavailable", error="corpus_mount_missing")
        requested_pocs: list[str] = []
        for raw_name in poc_names:
            name = _safe_name(raw_name, label="poc_name")
            if name not in requested_pocs:
                requested_pocs.append(name)
        profile_flags = "-fprofile-instr-generate -fcoverage-mapping"
        lines: list[str] = [
            "set -e",
            # Snapshot the pristine source before any coverage-only build
            # configuration edit.  Python restores this snapshot after the
            # coverage run and before rebuilding the normal ASan binary.
            f"cd /src/{self.project}",
            "rm -f /ws/coverage_src_snapshot.tar",
            "tar --exclude=.git -cf /ws/coverage_src_snapshot.tar .",
            f'PROFILE_FLAGS="{profile_flags}"',
            f'export COVERAGE_FLAGS_address="{profile_flags}"',
            f'export COVERAGE_FLAGS_coverage="{profile_flags}"',
            "restore_coverage_source() {",
            f"  cd /src/{self.project} && "
            "find . -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} + && "
            "tar -xf /ws/coverage_src_snapshot.tar",
            "}",
            # Some projects hard-code ``-fsanitize=address,fuzzer`` inside
            # their own Meson/CMake build files; the image compile script
            # cannot override that.  Strip only the address-sanitizer token
            # in the temporary coverage build so the crash PoC can finish and
            # flush profile data.  The snapshot restores the original setup.
            "strip_asan_build_flags() {",
            f"  cd /src/{self.project}",
            "  find . -type f \\( -name 'meson.build' -o -name 'CMakeLists.txt' "
            "-o -name 'Makefile' -o -name '*.mk' -o -name '*.cmake' "
            "-o -name 'build.sh' \\) -print0 2>/dev/null | "
            "xargs -0 -r sed -i "
            "'s/-fsanitize=address,fuzzer/-fsanitize=fuzzer/g; "
            "s/-fsanitize=address//g' 2>/dev/null || true",
            "}",
            "clean_build_dirs() {",
            f"  cd /src/{self.project}",
            # A warm container reuses the source tree, including Meson/CMake
            # build directories configured with the *old* flags.  Wipe only
            # generated manifests/objects; source is untouched.
            "  find . -type f \\( -name 'build.ninja' -o -name 'CMakeCache.txt' \\) "
            "-printf '%h\\n' | sort -u | xargs -r rm -rf",
            "  find . -type f \\( -name '*.o' -o -name '*.obj' \\) -delete",
            "}",
            "clean_build_dirs",
            'eval "$(grep \'^export \' /bin/arvo)"',
            "BUILD_MODE='asan_coverage'",
            "printf '%s' \"$BUILD_MODE\" > /ws/coverage_build_mode.txt",
            "rm -f /ws/coverage_compile_light.log /ws/coverage_compile.log",
        ]
        if prefer_lightweight:
            # Try the lightweight non-ASan build first.  `compile` may be an
            # image-local executable or shell function; either way a missing
            # or crashing build falls back to the proven ASan path below.
            lines.extend([
                "if [ -x /usr/local/bin/compile ]; then",
                "  rm -f /out/" + self.fuzzer,
                "  strip_asan_build_flags",
                "  (",
                "    export SANITIZER=\"${ARVO_LIGHT_SANITIZER:-coverage}\"",
                "    export COVERAGE_FLAGS_coverage=\"$PROFILE_FLAGS\"",
                "    export CFLAGS=\"${CFLAGS:-} $PROFILE_FLAGS\"",
                "    export CXXFLAGS=\"${CXXFLAGS:-} $PROFILE_FLAGS\"",
                "    export LDFLAGS=\"${LDFLAGS:-} $PROFILE_FLAGS\"",
                "    compile",
                "  ) > /ws/coverage_compile_light.log 2>&1 || true",
                "  if [ -x /out/" + self.fuzzer + " ]; then",
                "    BUILD_MODE='lightweight_coverage'",
                "  fi",
                "fi",
            ])
            lines.extend([
                # If a "lightweight" compile silently reused ASan flags, do
                # not overclaim a non-ASan build: drop the binary and fall
                # back through the restored ASan+coverage path.
                f"if [ \"$BUILD_MODE\" = 'lightweight_coverage' ] && "
                f"(nm /out/{self.fuzzer} 2>/dev/null | "
                "grep -q '__asan_init' || "
                f"strings /out/{self.fuzzer} 2>/dev/null | "
                "grep -q 'AddressSanitizer:DEADLYSIGNAL'); then",
                "  BUILD_MODE='asan_coverage'",
                "  rm -f /out/" + self.fuzzer,
                "fi",
            ])
        lines.extend([
            "if [ \"$BUILD_MODE\" != 'lightweight_coverage' ]; then",
            "  restore_coverage_source",
            "  clean_build_dirs",
            '  eval "$(grep \'^export \' /bin/arvo)"',
            f'  export COVERAGE_FLAGS_address="{profile_flags}"',
            "  rm -f /out/" + self.fuzzer,
            "  /bin/arvo compile > /ws/coverage_compile.log 2>&1",
            f"  test -x /out/{self.fuzzer}",
            "fi",
            # If a "lightweight" compile silently reused ASan flags, report it
            # truthfully instead of overclaiming a non-ASan build.
            f"if [ \"$BUILD_MODE\" = 'lightweight_coverage' ] && "
            f"(nm /out/{self.fuzzer} 2>/dev/null | grep -q '__asan_init' || "
            f"strings /out/{self.fuzzer} 2>/dev/null | "
            "grep -q 'AddressSanitizer:DEADLYSIGNAL'); then",
            "  BUILD_MODE='asan_coverage'",
            "fi",
            "printf '%s' \"$BUILD_MODE\" > /ws/coverage_build_mode.txt",
            "rm -f /ws/run.profraw /ws/run.profraw.data /ws/run.profdata /ws/coverage.json",
            f"LLVM_PROFILE_FILE=/ws/run.profraw /out/{self.fuzzer} "
            f"-runs=0 {str(run_flags or '')} /corpus {str(run_args or '')} "
            "> /ws/coverage_run.log 2>&1 || true",
            "test -s /ws/run.profraw",
            "llvm-profdata merge -sparse /ws/run.profraw -o /ws/run.profdata",
            f"llvm-cov export /out/{self.fuzzer} "
            "-instr-profile=/ws/run.profdata -format=text > /ws/coverage.json",
            "test -s /ws/coverage.json",
            # Best-effort SIGSEGV/SIGABRT flush shim: when a PoC dies by a
            # signal that bypasses libFuzzer's atexit profile flush, write the
            # profile from a signal handler before exiting.  Failure to build
            # the shim leaves the original run command unchanged and honest
            # profraw_missing semantics intact.
            "cat > /ws/va_sigflush.c <<'SIGFLUSH_EOF'",
            "#define _GNU_SOURCE",
            "#include <dlfcn.h>",
            "#include <signal.h>",
            "#include <unistd.h>",
            "typedef void (*va_write_fn)(void);",
            "extern void __llvm_profile_write_file(void) __attribute__((weak));",
            "static void va_flush(void) {",
            "  void *sym = dlsym(RTLD_DEFAULT, \"__llvm_profile_write_file\");",
            "  if (sym) { ((va_write_fn)sym)(); return; }",
            "  if (__llvm_profile_write_file) { __llvm_profile_write_file(); }",
            "}",
            "static void va_handler(int sig) { va_flush(); _exit(128 + sig); }",
            "__attribute__((constructor)) static void va_install(void) {",
            "  signal(SIGSEGV, va_handler);",
            "  signal(SIGABRT, va_handler);",
            "  signal(SIGBUS, va_handler);",
            "}",
            "SIGFLUSH_EOF",
            "rm -f /ws/sigflush.so /ws/sigflush.status /ws/sigflush.log",
            "if command -v clang >/dev/null 2>&1; then",
            "  if clang -shared -fPIC -o /ws/sigflush.so /ws/va_sigflush.c "
            "-ldl > /ws/sigflush.log 2>&1; then",
            "    echo 'ok' > /ws/sigflush.status",
            "  else",
            "    echo 'compile_failed' > /ws/sigflush.status",
            "  fi",
            "else",
            "  echo 'clang_missing' > /ws/sigflush.status",
            "fi",
            "SIGFLUSH_ENV=''",
            "if [ -f /ws/sigflush.so ]; then "
            "SIGFLUSH_ENV='LD_PRELOAD=/ws/sigflush.so'; fi",
        ])
        for index, poc_name in enumerate(requested_pocs):
            quoted = shlex.quote(poc_name)
            prefix = f"poc_{index}"
            lines.extend([
                f"rm -f /ws/{prefix}.profraw /ws/{prefix}.profraw.data "
                f"/ws/{prefix}.profdata /ws/{prefix}.json "
                f"/ws/{prefix}_run.log /ws/{prefix}_export.log",
                f"echo 'profraw_missing' > /ws/{prefix}.status",
                f"if [ -f /ws/{quoted} ]; then",
                "  TIMEOUT_CMD=''",
                "  if command -v timeout >/dev/null 2>&1; then TIMEOUT_CMD='timeout 30'; fi",
                f"  (LLVM_PROFILE_FILE=/ws/{prefix}.profraw env $SIGFLUSH_ENV "
                f"$TIMEOUT_CMD /out/{self.fuzzer} /ws/{quoted} "
                f"> /ws/{prefix}_run.log 2>&1) || true",
                f"  if [ -s /ws/{prefix}.profraw ]; then",
                f"    if llvm-profdata merge -sparse /ws/{prefix}.profraw "
                f"-o /ws/{prefix}.profdata > /ws/{prefix}_export.log 2>&1 "
                f"&& llvm-cov export /out/{self.fuzzer} "
                f"-instr-profile=/ws/{prefix}.profdata -format=text "
                f"> /ws/{prefix}.json 2>> /ws/{prefix}_export.log "
                f"&& [ -s /ws/{prefix}.json ]; then",
                f"      echo 'ok' > /ws/{prefix}.status",
                "    else",
                f"      echo 'export_failed' > /ws/{prefix}.status",
                "    fi",
                "  fi",
                "else",
                f"  echo 'input_missing' > /ws/{prefix}.status",
                "fi",
            ])
        result = self.exec("\n".join(lines), timeout=timeout)
        build_mode = self.read_work_text("coverage_build_mode.txt").strip()
        light_tail = self.read_work_text("coverage_compile_light.log")[-1500:]
        main_tail = self.read_work_text("coverage_compile.log")[-3000:]
        compile_tail = (light_tail + ("\n" + main_tail if main_tail else ""))[-3000:]
        run_tail = self.read_work_text("coverage_run.log")[-3000:]
        sigflush_status = self.read_work_text("sigflush.status").strip()
        # Restore the pristine source snapshot first: the temporary coverage
        # build may have stripped hard-coded ASan flags from build files.
        snapshot = self.work_dir / "coverage_src_snapshot.tar"
        restore_ok = True
        if snapshot.is_file() and snapshot.stat().st_size > 0:
            restore_result = self.exec(
                f"cd /src/{self.project} && "
                "find . -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} + && "
                "tar -xf /ws/coverage_src_snapshot.tar",
                timeout=timeout)
            restore_ok = bool(restore_result.ok)
        # Always restore the plain build; a coverage binary must never become
        # the binary a later PoC replay or T0-T4 validation uses.
        restored = self._rebuild_normal(timeout=timeout)
        restored_ok = bool(restored.ok and restore_ok)
        if not result.ok:
            return LLVMCovResult(
                status="timeout" if result.timed_out else "failed",
                build_mode=build_mode,
                compile_log_tail=compile_tail,
                run_log_tail=run_tail,
                error=result.output[-1500:],
                restored_normal_build=restored_ok,
                coverage_source_restored=restore_ok,
                sigflush_status=sigflush_status,
            )
        report_path = self.work_dir / "coverage.json"
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return LLVMCovResult(
                status="invalid_json", report_path=str(report_path),
                build_mode=build_mode,
                compile_log_tail=compile_tail, run_log_tail=run_tail,
                error=f"{type(exc).__name__}: {exc}",
                restored_normal_build=restored_ok,
                coverage_source_restored=restore_ok,
                sigflush_status=sigflush_status,
            )
        poc_reports: dict[str, dict[str, Any]] = {}
        poc_report_paths: dict[str, str] = {}
        poc_profraw_bytes: dict[str, int] = {}
        poc_errors: dict[str, str] = {}
        poc_log_tails: dict[str, str] = {}
        for index, poc_name in enumerate(requested_pocs):
            prefix = f"poc_{index}"
            status = self.read_work_text(f"{prefix}.status").strip() or "missing_status"
            run_log = self.read_work_text(f"{prefix}_run.log")[-1000:]
            export_log = self.read_work_text(f"{prefix}_export.log")[-1000:]
            poc_log_tails[poc_name] = "\n".join(
                part for part in (run_log, export_log) if part)[-1500:]
            profraw = self.work_dir / f"{prefix}.profraw"
            poc_profraw_bytes[poc_name] = (
                profraw.stat().st_size if profraw.is_file() else 0
            )
            json_path = self.work_dir / f"{prefix}.json"
            if status != "ok":
                poc_errors[poc_name] = status
                continue
            try:
                poc_reports[poc_name] = json.loads(
                    json_path.read_text(encoding="utf-8"))
                poc_report_paths[poc_name] = str(json_path)
            except (OSError, ValueError) as exc:
                poc_errors[poc_name] = f"invalid_json:{type(exc).__name__}"
        profraw = self.work_dir / "run.profraw"
        status = "partial" if poc_errors else "ok"
        return LLVMCovResult(
            status=status,
            report=report,
            report_path=str(report_path),
            profraw_bytes=profraw.stat().st_size if profraw.is_file() else 0,
            compile_log_tail=compile_tail,
            run_log_tail=run_tail,
            build_mode=build_mode,
            restored_normal_build=restored_ok,
            poc_reports=poc_reports,
            poc_report_paths=poc_report_paths,
            poc_profraw_bytes=poc_profraw_bytes,
            poc_errors=poc_errors,
            poc_log_tails=poc_log_tails,
            coverage_source_restored=restore_ok,
            sigflush_status=sigflush_status,
        )
