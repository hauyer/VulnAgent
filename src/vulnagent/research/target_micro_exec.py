"""Target-code micro-execution with benign vs adversarial differential checks.

This module is deliberately *not* the generic :mod:`micro_sandbox_runtime`
probe.  That runtime only parses an input string inside a fixed snippet and
never touches target code.  Here we copy the target repository into a
read-only temporary workspace and load a bounded slice of the real target
Python or Node.js/TypeScript code in a fresh child process, substituting
inert interception stubs for dangerous sinks (process spawning, filesystem
writes/traversal reads, network clients, eval/exec).

Two samples are executed independently for each candidate:

* a benign control value;
* an adversarial value carrying a per-run marker.

The engine only confirms a candidate when the target function really runs,
the benign control completes cleanly (no dangerous sink hit and no guard
rejection), and the adversarial marker is observed reaching a real sink
stub.  It only refutes when the target really runs and an explicit guard
rejects the adversarial payload before any sink is reached.  Missing
interpreters/dependencies, framework import failures, timeouts, unsupported
sinks and ambiguous outcomes all return ``runtime_unavailable`` or
``inconclusive`` — never a guessed verdict.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

__all__ = [
    "TargetMicroExecEngine",
    "TargetMicroExecResult",
    "detect_sink_kind",
    "run_target_micro_exec_batch",
]

_SENTINEL = "__VA_TARGET_MEXEC__"
_DEFAULT_TIMEOUT = 5.0
_MAX_WORKSPACE_FILES = 4000
_MAX_WORKSPACE_BYTES = 48 * 1024 * 1024
_IGNORED_DIRS = {
    ".git", ".hg", ".svn", ".idea", ".vscode", "__pycache__", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".venv", "venv", "env", "node_modules",
    "dist", "build", "coverage", ".next", ".nuxt", ".turbo", "target",
    "vendor", ".external", "artifacts",
}
_PYTHON_SUFFIXES = {".py"}
_NODE_SUFFIXES = {".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"}

_KIND_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("command_injection", re.compile(
        r"(?:subprocess\.(?:Popen|run|call|check_call|check_output)|os\.(?:system|popen|exec\w*)"
        r"|child_process\.(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)"
        r"|\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\s*\()", re.I)),
    ("path_traversal", re.compile(
        r"(?:\bopen\s*\(|\.open\s*\(|write_text\s*\(|write_bytes\s*\(|read_text\s*\(|read_bytes\s*\("
        r"|send_file\s*\(|sendFile\s*\(|readFile(?:Sync)?\s*\(|createReadStream\s*\("
        r"|writeFile(?:Sync)?\s*\(|createWriteStream\s*\(|\.writeFile)", re.I)),
    ("ssrf", re.compile(
        r"(?:urlopen\s*\(|requests\.(?:get|post|put|delete|head|request|Session)"
        r"|\bfetch\s*\(|axios\.|\bhttps?\.(?:get|request)\s*\("
        r"|http\.client\.|HTTPConnection|HTTPSConnection|urllib\.request)", re.I)),
    ("code_exec", re.compile(
        r"(?:\beval\s*\(|\bexec\s*\(|new\s+Function\s*\(|vm\.(?:runInNewContext|runInThisContext|runInContext|Script)"
        r"|\bcompile\s*\()", re.I)),
)

_CATEGORY_KIND_HINTS: tuple[tuple[str, str], ...] = (
    ("command", "command_injection"),
    ("shell", "command_injection"),
    ("os command", "command_injection"),
    ("rce", "code_exec"),
    ("code execution", "code_exec"),
    ("eval", "code_exec"),
    ("path", "path_traversal"),
    ("traversal", "path_traversal"),
    ("directory", "path_traversal"),
    ("arbitrary file", "path_traversal"),
    ("file write", "path_traversal"),
    ("ssrf", "ssrf"),
    ("server-side request", "ssrf"),
    ("server side request", "ssrf"),
    ("url fetch", "ssrf"),
)

_PAYLOAD_TEMPLATES = {
    "command_injection": ("echo benign", "echo benign; echo {marker}"),
    "path_traversal": ("readme.txt", "../../../../{marker}"),
    "ssrf": ("https://example.com/", "http://127.0.0.1:9/{marker}"),
    "code_exec": ("1 + 1", "__import__('os').system('echo {marker}')"),
}


def detect_sink_kind(
    source_line: str = "",
    *,
    category_text: str = "",
    claim: str = "",
) -> str:
    """Return the bounded sink family, or an empty string when unknown."""

    for kind, pattern in _KIND_PATTERNS:
        if source_line and pattern.search(source_line):
            return kind
    haystack = f"{category_text} {claim}".lower()
    for token, kind in _CATEGORY_KIND_HINTS:
        if token in haystack:
            return kind
    return ""


@dataclass(slots=True)
class TargetMicroExecResult:
    """Outcome of one benign-vs-adversarial target-code differential."""

    status: str = "runtime_unavailable"
    kind: str = ""
    runtime: str = ""
    reason: str = ""
    target_confirmed: bool = False
    target_refuted: bool = False
    benign_clean: bool = False
    benign: dict[str, Any] = field(default_factory=dict)
    adversarial: dict[str, Any] = field(default_factory=dict)
    sink_hits: list[dict[str, Any]] = field(default_factory=list)
    elapsed_ms: float = 0.0
    candidate_id: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": "target-micro-exec/1",
            "candidate_id": self.candidate_id,
            "status": self.status,
            "kind": self.kind,
            "runtime": self.runtime,
            "reason": self.reason,
            "target_confirmed": self.target_confirmed,
            "target_refuted": self.target_refuted,
            "benign_clean": self.benign_clean,
            "benign": self.benign,
            "adversarial": self.adversarial,
            "sink_hits": self.sink_hits,
            "elapsed_ms": self.elapsed_ms,
        }


def _bounded(text: Any, limit: int = 500) -> str:
    value = str(text or "")
    return value if len(value) <= limit else value[:limit]


def _find_enclosing_function(
    source: str, line: int
) -> tuple[str | None, str | None, bool, int, int] | None:
    """Return ``(class_name, function_name, is_async, start, end)`` at line."""

    if line <= 0:
        return None
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    best: tuple[int, str | None, str | None, bool, int, int] | None = None
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        start = int(getattr(node, "lineno", 0) or 0)
        end = int(getattr(node, "end_lineno", start) or start)
        if not (start <= line <= end):
            continue
        span = end - start
        # Find enclosing class if this method is directly in a class body.
        owner: str | None = None
        for cls in ast.walk(tree):
            if isinstance(cls, ast.ClassDef) and any(
                child is node for child in cls.body
            ):
                owner = cls.name
                break
        if best is None or span < best[0]:
            best = (
                span, owner, node.name,
                isinstance(node, ast.AsyncFunctionDef), start, end,
            )
    if best is None:
        return None
    _, owner, name, is_async, start, end = best
    return owner, name, is_async, start, end


def _module_name_for(relpath: str) -> str:
    rel = relpath.replace("\\", "/").lstrip("/")
    stem = rel[:-3] if rel.endswith(".py") else rel
    if stem.endswith("/__init__"):
        stem = stem[: -len("/__init__")]
    parts = [part for part in stem.split("/") if part]
    if parts and all(part.isidentifier() for part in parts):
        return ".".join(parts)
    return ""


def _prepare_readonly_workspace(source_root: Path, target: Path) -> tuple[Path, str]:
    """Copy a bounded repository snapshot and make every copied file read-only."""

    target.mkdir(parents=True, exist_ok=True)
    repo_copy = target / "repo"
    file_count = 0
    total_bytes = 0
    for current, dirs, files in os.walk(source_root):
        dirs[:] = [
            name for name in dirs
            if name not in _IGNORED_DIRS and not name.startswith(".git")
        ]
        rel_dir = Path(current).relative_to(source_root)
        dest_dir = repo_copy / rel_dir
        dest_dir.mkdir(parents=True, exist_ok=True)
        for name in files:
            src = Path(current) / name
            try:
                if src.is_symlink():
                    continue
                size = src.stat().st_size
            except OSError:
                continue
            if size > 2 * 1024 * 1024:
                continue
            file_count += 1
            total_bytes += size
            if file_count > _MAX_WORKSPACE_FILES or total_bytes > _MAX_WORKSPACE_BYTES:
                raise RuntimeError("workspace_size_limit_exceeded")
            try:
                shutil.copyfile(src, dest_dir / name)
            except OSError:
                continue
    # Ensure the benign control file exists in the read-only snapshot.
    public_dir = repo_copy / "public"
    public_dir.mkdir(parents=True, exist_ok=True)
    readme = public_dir / "readme.txt"
    if not readme.exists():
        readme.write_text("benign control\n", encoding="utf-8")
    # Mark files read-only. Directories stay traversable but not writable where
    # the platform honours the mode bits; the child stubs are the hard guard.
    for item in repo_copy.rglob("*"):
        try:
            if item.is_file():
                os.chmod(item, stat.S_IREAD)
        except OSError:
            continue
    return repo_copy, str(repo_copy)


def _rmtree_readonly(path: Path) -> None:
    def _onerror(func: Any, target: str, _exc: Any) -> None:
        try:
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
            func(target)
        except OSError:
            pass

    shutil.rmtree(path, onerror=_onerror)


def _write_runner_files(control_dir: Path) -> tuple[Path, Path]:
    control_dir.mkdir(parents=True, exist_ok=True)
    py_runner = control_dir / "python_runner.py"
    node_runner = control_dir / "node_runner.cjs"
    if not py_runner.exists():
        py_runner.write_text(_PYTHON_RUNNER, encoding="utf-8")
    if not node_runner.exists():
        node_runner.write_text(_NODE_RUNNER, encoding="utf-8")
    return py_runner, node_runner


def _typescript_entry(source_root: Path) -> Path | None:
    """Reuse the same TypeScript compiler lookup as typescript_route_slice."""

    try:
        from vulnagent.benchmark.typescript_slicing import _typescript_entry as finder
    except Exception:
        finder = None
    if callable(finder):
        found = finder()
        if found is not None:
            return Path(found)
    roots = (Path(__file__).resolve().parents[3], Path.cwd().resolve(), source_root)
    for root in roots:
        candidate = root / "node_modules" / "typescript" / "lib" / "typescript.js"
        try:
            candidate = candidate.resolve(strict=True)
        except OSError:
            continue
        if candidate.is_file():
            return candidate
    return None


def _parse_runner_output(stdout: str) -> dict[str, Any] | None:
    for line in reversed((stdout or "").splitlines()):
        if line.startswith(_SENTINEL):
            try:
                parsed = json.loads(line[len(_SENTINEL):])
            except (TypeError, ValueError):
                return None
            return parsed if isinstance(parsed, dict) else None
    return None


class TargetMicroExecEngine:
    """Run bounded target-code differentials in a read-only workspace copy."""

    def __init__(
        self,
        source_root: str | Path,
        *,
        timeout_seconds: float = _DEFAULT_TIMEOUT,
        python_executable: str | None = None,
        node_executable: str | None = None,
        workspace_parent: str | Path | None = None,
    ) -> None:
        self.source_root = Path(source_root).resolve()
        self.timeout_seconds = max(0.5, min(float(timeout_seconds), 5.0))
        self.python_executable = python_executable or sys.executable
        self.node_executable = node_executable or shutil.which("node") or "node"
        self.workspace_parent = workspace_parent
        self._temp_dir: tempfile.TemporaryDirectory[str] | None = None
        self._repo_copy: Path | None = None
        self._control_dir: Path | None = None
        self._py_runner: Path | None = None
        self._node_runner: Path | None = None
        self._prepare_error = ""
        self._ts_entry: Path | None = None

    def _prepare(self) -> bool:
        if self._repo_copy is not None:
            return True
        if self._prepare_error:
            return False
        if self.workspace_parent is not None:
            Path(self.workspace_parent).mkdir(parents=True, exist_ok=True)
        self._temp_dir = tempfile.TemporaryDirectory(
            prefix="va-target-mexec-",
            dir=str(self.workspace_parent) if self.workspace_parent else None,
        )
        root = Path(self._temp_dir.name)
        self._control_dir = root / "control"
        try:
            repo_copy, _ = _prepare_readonly_workspace(
                self.source_root, root / "workspace")
            self._repo_copy = repo_copy
            self._py_runner, self._node_runner = _write_runner_files(
                self._control_dir)
        except Exception as exc:  # noqa: BLE001
            self._prepare_error = f"workspace_unavailable:{type(exc).__name__}:{_bounded(exc, 120)}"
            return False
        self._ts_entry = _typescript_entry(self.source_root)
        return True

    def close(self) -> None:
        if self._temp_dir is not None:
            try:
                if self._repo_copy is not None:
                    for item in self._repo_copy.rglob("*"):
                        try:
                            if item.is_file():
                                os.chmod(item, stat.S_IWRITE | stat.S_IREAD)
                        except OSError:
                            pass
                _rmtree_readonly(Path(self._temp_dir.name))
            except OSError:
                pass
            self._temp_dir = None
            self._repo_copy = None
            self._control_dir = None
            self._py_runner = None
            self._node_runner = None

    def __enter__(self) -> "TargetMicroExecEngine":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def __del__(self) -> None:  # pragma: no cover - best-effort cleanup
        try:
            self.close()
        except Exception:
            pass

    def _child_env(self, scratch: Path) -> dict[str, str]:
        keep = (
            "PATH", "SystemRoot", "SYSTEMROOT", "WINDIR", "COMSPEC",
            "PYTHONIOENCODING", "PYTHONUTF8",
        )
        env = {
            key: value for key in keep
            if (value := os.environ.get(key)) is not None
        }
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        env["NO_PROXY"] = "*"
        env["HTTP_PROXY"] = ""
        env["HTTPS_PROXY"] = ""
        env["ALL_PROXY"] = ""
        env["HOME"] = str(scratch)
        env["USERPROFILE"] = str(scratch)
        env["TEMP"] = str(scratch)
        env["TMP"] = str(scratch)
        env["TMPDIR"] = str(scratch)
        return env

    def _run_child(
        self,
        command: list[str],
        request: Mapping[str, Any],
        *,
        scratch: Path,
        env_extra: Mapping[str, str] | None = None,
    ) -> tuple[dict[str, Any] | None, str]:
        env = self._child_env(scratch)
        if env_extra:
            env.update({str(k): str(v) for k, v in env_extra.items()})
        work_dir = self._repo_copy if self._repo_copy is not None else scratch
        try:
            completed = subprocess.run(
                command,
                input=json.dumps(dict(request), ensure_ascii=False),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
                cwd=str(work_dir),
                env=env,
                check=False,
            )
        except FileNotFoundError:
            return None, "runtime_not_found"
        except subprocess.TimeoutExpired:
            return None, f"timeout:{self.timeout_seconds:.1f}s"
        except OSError as exc:
            return None, f"launch_error:{type(exc).__name__}"
        parsed = _parse_runner_output(completed.stdout)
        if parsed is not None:
            parsed["_returncode"] = completed.returncode
            if completed.stderr:
                parsed.setdefault("stderr_tail", completed.stderr[-300:])
            return parsed, ""
        tail = (completed.stderr or completed.stdout or "").strip()[-240:]
        return None, f"runner_output_invalid:rc={completed.returncode}:{_bounded(tail, 160)}"

    def _python_request(
        self,
        rel_entry: str,
        rel_sink: str,
        *,
        kind: str,
        payload: str,
        marker: str,
        entry_line: int,
        sink_line: int,
    ) -> tuple[dict[str, Any] | None, str]:
        assert self._repo_copy is not None
        entry_path = self._repo_copy / rel_entry
        sink_path = self._repo_copy / rel_sink
        chosen_file = rel_entry if rel_entry.endswith(".py") else rel_sink
        chosen_path = self._repo_copy / chosen_file
        try:
            source = chosen_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None, "target_file_unreadable"
        line = entry_line if chosen_file == rel_entry else sink_line
        if not line and chosen_file == rel_sink:
            # If no entry line was given, find the sink call line.
            for idx, text in enumerate(source.splitlines(), start=1):
                if detect_sink_kind(text, category_text=kind):
                    line = idx
                    break
        found = _find_enclosing_function(source, line)
        if found is None and chosen_file != rel_sink:
            # Try the sink file as a fallback when entry is at module scope.
            try:
                source = sink_path.read_text(encoding="utf-8", errors="replace")
                chosen_file = rel_sink
                found = _find_enclosing_function(source, sink_line)
            except OSError:
                found = None
        if found is None:
            return None, "no_enclosing_function"
        class_name, function_name, _is_async, _start, _end = found
        return {
            "schema": "target-micro-exec-python/1",
            "repo_root": str(self._repo_copy),
            "target_file": chosen_file,
            "module_name": _module_name_for(chosen_file),
            "class_name": class_name or "",
            "function_name": function_name or "",
            "kind": kind,
            "payload": payload,
            "marker": marker,
            "public_dir": str(self._repo_copy / "public"),
            "entry_line": int(entry_line or 0),
            "sink_line": int(sink_line or 0),
        }, ""

    def _node_request(
        self,
        rel_entry: str,
        rel_sink: str,
        *,
        kind: str,
        payload: str,
        marker: str,
        entry_line: int,
        sink_line: int,
    ) -> tuple[dict[str, Any] | None, str]:
        assert self._repo_copy is not None
        chosen_file = rel_entry if rel_entry.lower().endswith(tuple(_NODE_SUFFIXES)) else rel_sink
        if not chosen_file.lower().endswith(tuple(_NODE_SUFFIXES)):
            return None, "target_file_not_node"
        if self._ts_entry is None:
            return None, "typescript_runtime_unavailable"
        return {
            "schema": "target-micro-exec-node/1",
            "repo_root": str(self._repo_copy),
            "target_file": chosen_file,
            "entry_line": int(entry_line or 0),
            "sink_line": int(sink_line or 0),
            "kind": kind,
            "payload": payload,
            "marker": marker,
            "public_dir": str(self._repo_copy / "public"),
        }, ""

    def _sample_outcome(
        self,
        *,
        runtime: str,
        entry_file: str,
        sink_file: str,
        entry_line: int,
        sink_line: int,
        kind: str,
        sample: str,
        payload: str,
        marker: str,
    ) -> tuple[dict[str, Any] | None, str]:
        if not self._prepare():
            return None, self._prepare_error or "workspace_unavailable"
        assert self._temp_dir is not None
        assert self._control_dir is not None
        scratch = self._control_dir / f"scratch-{sample}-{uuid.uuid4().hex[:8]}"
        scratch.mkdir(parents=True, exist_ok=True)
        if runtime == "python":
            request, error = self._python_request(
                entry_file, sink_file, kind=kind, payload=payload,
                marker=marker, entry_line=entry_line, sink_line=sink_line)
            if request is None:
                return None, error
            assert self._py_runner is not None
            command = [self.python_executable, "-I", "-B", str(self._py_runner)]
            return self._run_child(command, request, scratch=scratch)
        request, error = self._node_request(
            entry_file, sink_file, kind=kind, payload=payload,
            marker=marker, entry_line=entry_line, sink_line=sink_line)
        if request is None:
            return None, error
        assert self._node_runner is not None
        assert self._ts_entry is not None
        command = [self.node_executable, str(self._node_runner)]
        return self._run_child(
            command,
            request,
            scratch=scratch,
            env_extra={"VULNAGENT_TYPESCRIPT_ENTRY": str(self._ts_entry)},
        )

    def evaluate(
        self,
        candidate: Mapping[str, Any] | Any,
        *,
        category_text: str = "",
        kind_hint: str = "",
        candidate_id: str = "",
    ) -> TargetMicroExecResult:
        """Evaluate one candidate with isolated benign/adversarial samples."""

        started = time.monotonic()

        def _get(name: str, default: Any = "") -> Any:
            if isinstance(candidate, Mapping):
                return candidate.get(name, default)
            return getattr(candidate, name, default)

        entry_file = str(_get("entry_file") or "").replace("\\", "/").strip("/")
        sink_file = str(_get("sink_file") or "").replace("\\", "/").strip("/")
        try:
            entry_line = int(_get("entry_line", 0) or 0)
            sink_line = int(_get("sink_line", 0) or 0)
        except (TypeError, ValueError):
            entry_line = sink_line = 0
        claim = str(_get("claim_brief") or _get("note") or "")
        cid = str(candidate_id or _get("candidate_id") or "")
        result = TargetMicroExecResult(candidate_id=cid)
        if not entry_file and not sink_file:
            result.reason = "missing_candidate_files"
            return result
        suffix = Path(sink_file or entry_file).suffix.lower()
        if suffix in _PYTHON_SUFFIXES:
            runtime = "python"
        elif suffix in _NODE_SUFFIXES:
            runtime = "node"
        else:
            result.reason = f"unsupported_language:{suffix or 'none'}"
            return result
        result.runtime = runtime
        if not self.source_root.is_dir():
            result.reason = "source_root_missing"
            return result
        kind = kind_hint or ""
        if not kind:
            sink_text = ""
            try:
                lines = (self.source_root / (sink_file or entry_file)).read_text(
                    encoding="utf-8", errors="replace").splitlines()
                if 1 <= sink_line <= len(lines):
                    sink_text = lines[sink_line - 1]
            except OSError:
                sink_text = ""
            kind = detect_sink_kind(
                sink_text, category_text=category_text, claim=claim)
        if kind not in _PAYLOAD_TEMPLATES:
            result.reason = "sink_kind_unrecognized"
            return result
        result.kind = kind
        marker = f"VEXEC_{uuid.uuid4().hex[:12]}"
        benign_payload, adversarial_payload = _PAYLOAD_TEMPLATES[kind]
        adversarial_payload = adversarial_payload.format(marker=marker)
        benign_out, benign_err = self._sample_outcome(
            runtime=runtime, entry_file=entry_file, sink_file=sink_file,
            entry_line=entry_line, sink_line=sink_line, kind=kind,
            sample="benign", payload=benign_payload, marker=marker,
        )
        if benign_out is None:
            result.reason = benign_err or "runtime_unavailable"
            result.benign = {"status": "runtime_unavailable", "reason": result.reason}
            result.elapsed_ms = round((time.monotonic() - started) * 1000.0, 1)
            return result
        adv_out, adv_err = self._sample_outcome(
            runtime=runtime, entry_file=entry_file, sink_file=sink_file,
            entry_line=entry_line, sink_line=sink_line, kind=kind,
            sample="adversarial", payload=adversarial_payload, marker=marker,
        )
        result.benign = dict(benign_out)
        result.adversarial = dict(adv_out or {"status": "runtime_unavailable", "reason": adv_err})
        if adv_out is None:
            result.reason = adv_err or "runtime_unavailable"
            result.elapsed_ms = round((time.monotonic() - started) * 1000.0, 1)
            return result

        def _loaded_and_executed(out: Mapping[str, Any]) -> bool:
            return bool(out.get("loaded") and out.get("function_called"))

        # Runtime/library/import failures are never evidence either way.
        if (
            not _loaded_and_executed(benign_out)
            or str(benign_out.get("status") or "") == "runtime_unavailable"
        ):
            result.reason = str(
                benign_out.get("reason")
                or benign_out.get("exception", {}).get("type")
                or "runtime_unavailable"
            )
            if not str(result.reason).startswith("runtime_unavailable"):
                result.reason = f"runtime_unavailable:{result.reason}"
            result.elapsed_ms = round((time.monotonic() - started) * 1000.0, 1)
            return result
        if (
            not _loaded_and_executed(adv_out)
            or str(adv_out.get("status") or "") == "runtime_unavailable"
        ):
            result.reason = str(
                adv_out.get("reason")
                or adv_out.get("exception", {}).get("type")
                or "runtime_unavailable"
            )
            if not str(result.reason).startswith("runtime_unavailable"):
                result.reason = f"runtime_unavailable:{result.reason}"
            result.elapsed_ms = round((time.monotonic() - started) * 1000.0, 1)
            return result

        benign_hits = list(benign_out.get("sink_hits") or [])
        adv_hits = list(adv_out.get("sink_hits") or [])
        result.sink_hits = adv_hits
        benign_dangerous = bool(benign_out.get("dangerous_sink_hit")) or any(
            bool(hit.get("dangerous")) for hit in benign_hits
        )
        benign_rejected = bool(benign_out.get("guard_rejected"))
        benign_error = bool(benign_out.get("exception"))
        benign_clean = (
            not benign_dangerous
            and not benign_rejected
            and not benign_error
            and str(benign_out.get("status") or "") in {"completed", "sink_intercepted"}
        )
        result.benign_clean = benign_clean
        adv_dangerous_hit = bool(adv_out.get("dangerous_sink_hit")) or any(
            bool(hit.get("dangerous")) for hit in adv_hits
        )
        if benign_clean and adv_dangerous_hit:
            result.status = "target_confirmed"
            result.target_confirmed = True
            result.reason = "adversarial_payload_reached_target_sink"
        elif (
            adv_out.get("guard_rejected")
            and not adv_dangerous_hit
        ):
            result.status = "target_refuted"
            result.target_refuted = True
            result.reason = "target_guard_rejected_adversarial_payload"
        else:
            result.status = "inconclusive"
            if not benign_clean:
                result.reason = "benign_control_not_clean"
            elif not adv_dangerous_hit:
                result.reason = "adversarial_payload_did_not_reach_sink"
            else:
                result.reason = "indeterminate"
        result.elapsed_ms = round((time.monotonic() - started) * 1000.0, 1)
        return result


def run_target_micro_exec_batch(
    records: Sequence[Mapping[str, Any]],
    source_root: str | Path,
    *,
    category_text: str = "",
    max_candidates: int = 8,
    timeout_seconds: float = _DEFAULT_TIMEOUT,
    workspace_parent: str | Path | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run the real target micro-exec engine over the fused top candidates.

    Returns one result dict per attempted record plus aggregate telemetry with
    the exact counter names consumed by the trace/manifest.  The deterministic
    generic ``MicroSandboxRuntime`` remains separate and never feeds here.
    """

    telemetry: dict[str, Any] = {
        "enabled": True,
        "target_micro_exec_attempted": 0,
        "target_confirmed": 0,
        "target_refuted": 0,
        "runtime_unavailable": 0,
        "inconclusive": 0,
        "score_changed": 0,
        "scope": "real_target_code_isolated_differential",
        "generic_micro_probe_used_for_ranking": False,
    }
    results: list[dict[str, Any]] = []
    limit = max(0, min(int(max_candidates), 8))
    if limit == 0 or not records:
        return results, telemetry
    with TargetMicroExecEngine(
        source_root,
        timeout_seconds=timeout_seconds,
        workspace_parent=workspace_parent,
    ) as engine:
        for rec in records[:limit]:
            key = rec.get("key") if isinstance(rec, Mapping) else None
            if not isinstance(key, (list, tuple)) or len(key) != 4:
                continue
            ep_file, ep_line, co_file, co_line = key
            candidate = {
                "entry_file": str(ep_file),
                "entry_line": int(ep_line),
                "sink_file": str(co_file),
                "sink_line": int(co_line),
                "claim_brief": str(rec.get("note") or rec.get("claim_brief") or ""),
            }
            candidate_id = f"{ep_file}:{ep_line}->{co_file}:{co_line}"
            result = engine.evaluate(
                candidate,
                category_text=category_text,
                candidate_id=candidate_id,
            )
            payload = result.as_dict()
            prior_score = None
            try:
                prior_score = float(rec.get("score"))  # type: ignore[arg-type]
            except (TypeError, ValueError):
                prior_score = None
            # Ranking remains a heuristic projection over evidence: a confirmed
            # sink reach gets a modest boost, a guard-rejected candidate a
            # larger penalty.  Status fields in contracts are not touched here.
            delta = 0.0
            if result.target_confirmed:
                delta = 0.75
            elif result.target_refuted:
                delta = -1.5
            if delta and prior_score is not None and isinstance(rec, dict):
                rec["score"] = round(prior_score + delta, 4)
                payload["score_delta"] = delta
                payload["score_before"] = prior_score
                payload["score_after"] = rec["score"]
                telemetry["score_changed"] += 1
            if isinstance(rec, dict):
                rec["target_micro_exec"] = payload
            results.append(payload)
            telemetry["target_micro_exec_attempted"] += 1
            if result.target_confirmed:
                telemetry["target_confirmed"] += 1
            elif result.target_refuted:
                telemetry["target_refuted"] += 1
            elif result.status == "runtime_unavailable":
                telemetry["runtime_unavailable"] += 1
            else:
                telemetry["inconclusive"] += 1
    return results, telemetry


def _jsonable(value: Any, depth: int = 0) -> Any:
    if depth > 3:
        return _bounded(repr(value), 300)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _bounded(value, 1200)
    if isinstance(value, (bytes, bytearray)):
        return _bounded(value.decode("utf-8", errors="replace"), 600)
    if isinstance(value, Mapping):
        return {_bounded(k, 80): _jsonable(v, depth + 1) for k, v in list(value.items())[:12]}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v, depth + 1) for v in list(value)[:16]]
    if hasattr(value, "__fspath__"):
        try:
            return _bounded(os.fspath(value), 600)
        except Exception:
            pass
    return _bounded(repr(value), 300)


_PYTHON_RUNNER = r'''
import asyncio
import builtins
import importlib
import importlib.util
import inspect
import io
import json
import os
import pathlib
import sys
import traceback
import urllib.request
import socket
import subprocess
import posixpath

SENTINEL = "__VA_TARGET_MEXEC__"
config = json.loads(sys.stdin.read())
REPO = os.path.realpath(config["repo_root"])
MARKER = str(config.get("marker") or "")
payload = str(config.get("payload") or "")
hits = []


class SinkReached(Exception):
    def __init__(self, hit):
        super().__init__("sink_reached:" + str(hit.get("sink")))
        self.hit = hit


def _safe(value, depth=0):
    if depth > 3:
        return repr(value)[:300]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:1200]
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="replace")[:600]
    if isinstance(value, dict):
        return {str(k)[:80]: _safe(v, depth + 1) for k, v in list(value.items())[:12]}
    if isinstance(value, (list, tuple, set)):
        return [_safe(v, depth + 1) for v in list(value)[:16]]
    if hasattr(value, "__fspath__"):
        try:
            return os.fspath(value)[:600]
        except Exception:
            pass
    if str(type(value).__name__) in {"_DataProxy", "RequestProxy", "ResponseProxy"}:
        return str(value)[:600]
    return repr(value)[:300]


def _contains_marker(*values):
    rendered = json.dumps(_safe(list(values)), ensure_ascii=False)
    return bool(MARKER) and MARKER in rendered


def _hit(name, args, kwargs, dangerous):
    entry = {
        "sink": name,
        "args": _safe(list(args)),
        "kwargs": _safe(dict(kwargs or {})),
        "dangerous": bool(dangerous),
    }
    hits.append(entry)
    if dangerous:
        raise SinkReached(entry)
    return entry


def _inside_repo(path):
    try:
        raw = os.fspath(path)
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="replace")
        if not os.path.isabs(raw):
            raw = os.path.join(os.getcwd(), raw)
        resolved = os.path.realpath(raw)
        return resolved == REPO or resolved.startswith(REPO + os.sep)
    except Exception:
        return False


class _DataProxy:
    def __init__(self, value):
        object.__setattr__(self, "_value", str(value))

    def __str__(self):
        return self._value

    def __repr__(self):
        return repr(self._value)

    def __fspath__(self):
        return self._value

    def __bool__(self):
        return bool(self._value)

    def __len__(self):
        return len(self._value)

    def __iter__(self):
        return iter(self._value)

    def __getitem__(self, key):
        if isinstance(key, int):
            return _DataProxy(self._value[key] if -len(self._value) <= key < len(self._value) else self._value)
        return _DataProxy(self._value)

    def __eq__(self, other):
        return self._value == str(other)

    def __hash__(self):
        return hash(self._value)

    def __contains__(self, item):
        return str(item) in self._value

    def get(self, *_args, **_kwargs):
        return self

    def getlist(self, *_args, **_kwargs):
        return [self]

    def __getattr__(self, name):
        if name in {
            "strip", "lstrip", "rstrip", "lower", "upper", "replace", "split",
            "rsplit", "startswith", "endswith", "encode", "decode", "format",
            "join", "removeprefix", "removesuffix", "capitalize", "casefold",
            "find", "count", "isdigit", "isalnum",
        }:
            return getattr(self._value, name)
        return self


class RequestProxy:
    def __init__(self, value):
        object.__setattr__(self, "_value", str(value))

    def __getattr__(self, name):
        if name in {
            "args", "query", "params", "form", "json", "body", "headers",
            "cookies", "files", "values", "data", "param", "payload",
        }:
            return _DataProxy(self._value)
        if name in {"path", "url", "originalUrl", "full_path"}:
            return _DataProxy("/" + self._value)
        if name == "method":
            return "GET"
        if name in {"get", "getlist"}:
            return lambda *_a, **_k: _DataProxy(self._value)
        if name == "get_json":
            return lambda *_a, **_k: _DataProxy(self._value)
        if name == "get_data":
            return lambda *_a, **_k: _DataProxy(self._value)
        if name == "get_path":
            return lambda *_a, **_k: "/" + self._value
        return _DataProxy(self._value)

    def __getitem__(self, key):
        return _DataProxy(self._value)

    def get(self, *_args, **_kwargs):
        return _DataProxy(self._value)

    def __contains__(self, item):
        return True


class ResponseProxy:
    def __init__(self):
        object.__setattr__(self, "status_code", 200)
        object.__setattr__(self, "finished", False)
        object.__setattr__(self, "body", None)

    def set_data(self, data, *_a, **_k):
        object.__setattr__(self, "body", data)
        return self

    def jsonify(self, data=None, *_a, **_k):
        object.__setattr__(self, "body", data)
        object.__setattr__(self, "finished", True)
        return self

    def send_file(self, path, *_a, **kwargs):
        text = str(path)
        dangerous = _contains_marker(path) or ".." in text.replace("\\", "/") or not _inside_repo(text)
        _hit("res.send_file", [text], kwargs, dangerous)
        object.__setattr__(self, "body", str(path))
        object.__setattr__(self, "finished", True)
        return self

    def send(self, *a, **k):
        object.__setattr__(self, "body", a[0] if a else None)
        object.__setattr__(self, "finished", True)
        return self

    def write(self, data):
        object.__setattr__(self, "body", data)
        return self

    def __str__(self):
        return "ResponseProxy"


class _FakePopen:
    def __init__(self, *args, **kwargs):
        _hit("subprocess.Popen", args, kwargs, _contains_marker(args, kwargs))
        self.args = args
        self.kwargs = kwargs
        self.returncode = 0
        self.pid = 1
        self.stdout = io.StringIO("")
        self.stderr = io.StringIO("")

    def communicate(self, input=None, timeout=None):
        return ("", "")

    def wait(self, timeout=None):
        return 0

    def poll(self):
        return 0

    def kill(self):
        return None

    def terminate(self):
        return None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _fake_run(*popenargs, input=None, capture_output=False, timeout=None, check=False, **kwargs):
    dangerous = _contains_marker(popenargs, input, kwargs)
    _hit("subprocess.run", popenargs, kwargs, dangerous)
    args = popenargs[0] if popenargs else kwargs.get("args")
    text = bool(kwargs.get("text") or kwargs.get("universal_newlines") or kwargs.get("encoding"))
    empty = "" if text else b""
    return subprocess.CompletedProcess(args, 0, empty, empty)


def _fake_call(*popenargs, **kwargs):
    danger = _contains_marker(popenargs, kwargs)
    _hit("subprocess.call", popenargs, kwargs, danger)
    return 0


def _fake_check_call(*popenargs, **kwargs):
    return _fake_call(*popenargs, **kwargs)


def _fake_check_output(*popenargs, **kwargs):
    danger = _contains_marker(popenargs, kwargs)
    _hit("subprocess.check_output", popenargs, kwargs, danger)
    text = bool(kwargs.get("text") or kwargs.get("universal_newlines") or kwargs.get("encoding"))
    return "" if text else b""


def _fake_os_system(command):
    _hit("os.system", [command], {}, _contains_marker(command))
    return 0


def _fake_os_popen(command, *a, **k):
    _hit("os.popen", [command], {"args": a, "kwargs": k}, _contains_marker(command, a, k))
    return io.StringIO("")


def _fake_os_writer(name):
    def _call(*args, **kwargs):
        _hit(name, args, kwargs, _contains_marker(args, kwargs))
        return None
    return _call


real_open = builtins.open
real_io_open = io.open


def _guarded_open(file, mode="r", *args, **kwargs):
    try:
        path_text = os.fspath(file)
        if isinstance(path_text, bytes):
            path_text = path_text.decode("utf-8", errors="replace")
    except Exception:
        path_text = str(file)
    mode_text = str(mode or "r")
    traversal = ".." in path_text.replace("\\", "/")
    outside = not _inside_repo(path_text)
    dangerous = _contains_marker(path_text) or traversal
    write_mode = any(ch in mode_text for ch in "wax+")
    if dangerous:
        _hit("open", [path_text, mode_text], kwargs, True)
    if write_mode:
        # Benign writes are intercepted in memory; nothing touches disk.
        _hit("open", [path_text, mode_text], kwargs, False)
        return io.StringIO("")
    if outside:
        raise PermissionError("target_micro_exec_path_outside_workspace")
    return real_open(file, mode, *args, **kwargs)


def _fake_urlopen(url, *args, **kwargs):
    text = str(url)
    dangerous = _contains_marker(text) or any(
        host in text.lower() for host in ("127.0.0.1", "localhost", "169.254.169.254", "0.0.0.0")
    ) and MARKER in text
    _hit("urllib.request.urlopen", [text], kwargs, dangerous)

    class _FakeResp:
        status = 200
        headers = {}
        def read(self, *_a):
            return b""
        def getcode(self):
            return 200
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            return False
    return _FakeResp()


def _fake_socket_connect(address, *args, **kwargs):
    dangerous = _contains_marker(address, args, kwargs)
    _hit("socket.connect", [address], kwargs, dangerous)
    raise OSError("target_micro_exec_network_disabled")


def _fake_http_request(method, url, *args, **kwargs):
    _hit("http.client.request", [method, url], kwargs, _contains_marker(url, args, kwargs))
    return None


def _patch_requests():
    try:
        import requests  # noqa: F401
    except Exception:
        return

    class _FakeResponse:
        status_code = 200
        text = ""
        content = b""
        headers = {}
        def json(self):
            return {}
        def iter_content(self, *_a, **_k):
            return iter(())
        def raise_for_status(self):
            return None

    def _call(name):
        def _fn(url, *args, **kwargs):
            _hit(name, [url], {"args": args, "kwargs": kwargs}, _contains_marker(url, args, kwargs))
            return _FakeResponse()
        return _fn

    for name in ("get", "post", "put", "delete", "head", "options", "request"):
        try:
            setattr(requests, name, _call("requests." + name))
        except Exception:
            pass
    try:
        requests.Session.request = lambda self, method, url, *a, **k: _call("requests.Session.request")(
            url, method=method, *a, **k)
    except Exception:
        pass


def _install_hooks():
    subprocess.Popen = _FakePopen
    subprocess.run = _fake_run
    subprocess.call = _fake_call
    subprocess.check_call = _fake_check_call
    subprocess.check_output = _fake_check_output
    os.system = _fake_os_system
    os.popen = _fake_os_popen
    for name in ("remove", "unlink", "rename", "replace", "rmdir", "removedirs", "mkdir", "makedirs"):
        if hasattr(os, name):
            setattr(os, name, _fake_os_writer("os." + name))
    builtins.open = _guarded_open
    io.open = _guarded_open
    try:
        pathlib.Path.open = lambda self, mode="r", *a, **k: _guarded_open(self, mode, *a, **k)
        pathlib.Path.touch = lambda self, *a, **k: _hit("Path.touch", [str(self)], k, _contains_marker(str(self)))
        pathlib.Path.unlink = lambda self, *a, **k: _fake_os_writer("Path.unlink")(self, *a, **k)
        pathlib.Path.mkdir = lambda self, *a, **k: _fake_os_writer("Path.mkdir")(self, *a, **k)
    except Exception:
        pass
    urllib.request.urlopen = _fake_urlopen
    urllib.request.urlretrieve = lambda url, *a, **k: _fake_urlopen(url, *a, **k)
    try:
        import http.client
        http.client.HTTPConnection.request = lambda self, method, url, *a, **k: _fake_http_request(method, url, *a, **k)
        http.client.HTTPSConnection.request = lambda self, method, url, *a, **k: _fake_http_request(method, url, *a, **k)
    except Exception:
        pass
    socket.create_connection = lambda address, *a, **k: _fake_socket_connect(address, *a, **k)
    try:
        socket.socket.connect = lambda self, address: _fake_socket_connect(address)
    except Exception:
        pass
    _patch_requests()


def _install_eval_hooks():
    real_eval = builtins.eval
    real_exec = builtins.exec

    def guarded_eval(source, globals=None, locals=None):
        text = str(source)
        danger = _contains_marker(text)
        _hit("eval", [text], {}, danger)
        return real_eval(source, globals, locals)

    def guarded_exec(source, globals=None, locals=None, *a, **k):
        text = str(source)
        danger = _contains_marker(text)
        _hit("exec", [text], {}, danger)
        return real_exec(source, globals, locals, *a, **k)

    builtins.eval = guarded_eval
    builtins.exec = guarded_exec


def _guard_rejected(exc, result):
    if isinstance(exc, SinkReached):
        return False
    name = type(exc).__name__.lower()
    message = str(exc).lower()
    if name in {"permissionerror", "valueerror", "typeerror", "lookuperror", "keyerror"}:
        if any(tok in message for tok in (
            "invalid", "reject", "denied", "forbidden", "not allowed", "outside",
            "unsafe", "traversal", "sanitize", "validate", "blocked", "unauthorized",
            "bad request", "illegal", "permission", "disallow", "malformed", "not permitted",
        )):
            return True
    if name in {"httpexception", "httpbadrequest", "httpexception", "abort", "abort" }:
        return True
    if isinstance(result, ResponseProxy):
        return int(getattr(result, "status_code", 200) or 200) in {400, 401, 403, 404, 422}
    if isinstance(result, dict):
        for key in ("status", "status_code", "code"):
            try:
                if int(result.get(key) or 0) in {400, 401, 403, 404, 422}:
                    return True
            except Exception:
                continue
    return False


def _load_module(target_file, module_name):
    target_path = os.path.join(REPO, *target_file.replace("\\", "/").split("/"))
    if REPO not in sys.path:
        sys.path.insert(0, REPO)
    if module_name:
        try:
            return importlib.import_module(module_name), ""
        except ModuleNotFoundError as exc:
            missing = str(getattr(exc, "name", "") or "")
            if missing and (missing == module_name or module_name.startswith(missing + ".")):
                pass
            else:
                return None, "runtime_unavailable:import_missing:" + (missing or "unknown")
        except Exception as exc:
            return None, "runtime_unavailable:import_error:" + type(exc).__name__ + ":" + str(exc)[:180]
    spec = importlib.util.spec_from_file_location("_va_target_module", target_path)
    if spec is None or spec.loader is None:
        return None, "runtime_unavailable:module_spec_unavailable"
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_va_target_module"] = mod
    try:
        spec.loader.exec_module(mod)
    except ModuleNotFoundError as exc:
        missing = str(getattr(exc, "name", "") or "unknown")
        return None, "runtime_unavailable:import_missing:" + missing
    except Exception as exc:
        return None, "runtime_unavailable:import_error:" + type(exc).__name__ + ":" + str(exc)[:180]
    return mod, ""


def _build_args(fn, payload, public_dir):
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return [payload], {}
    params = list(sig.parameters.values())
    req_names = {"req", "request", "ctx", "event", "context"}
    res_names = {"res", "response", "reply", "resp"}
    root_names = {
        "base", "base_dir", "root", "root_dir", "upload_dir", "directory",
        "static_dir", "public_dir", "folder", "storage_dir", "root_path",
    }
    auth_names = {
        "is_admin", "is_authenticated", "is_auth", "authenticated", "authorized",
        "user", "current_user", "admin", "allowed",
    }
    payload_names = {
        "name", "filename", "file_name", "path", "filepath", "file_path",
        "cmd", "command", "url", "target", "query", "q", "input", "input_data",
        "payload", "data", "text", "value", "arg", "argument", "user_input",
        "user_value", "source", "address", "host", "link", "uri", "content",
        "expression", "expr", "code", "dir_name", "subdir",
    }
    assigned = {}
    payload_used = False
    for p in params:
        n = p.name.lower()
        if n in {"self", "cls"} or p.kind in {p.VAR_POSITIONAL, p.VAR_KEYWORD}:
            continue
        if n in req_names:
            assigned[p.name] = RequestProxy(payload)
        elif n in res_names:
            assigned[p.name] = ResponseProxy()
        elif n in root_names:
            assigned[p.name] = public_dir
        elif n in auth_names:
            assigned[p.name] = True
    positions = []
    kwargs = {}
    for p in params:
        if p.name in {"self", "cls"} or p.kind in {p.VAR_POSITIONAL, p.VAR_KEYWORD}:
            continue
        n = p.name.lower()
        val = assigned.get(p.name)
        if val is None:
            if n in payload_names or (
                not payload_used and p.default is inspect.Parameter.empty
                and p.name not in req_names and p.name not in res_names
            ):
                val = payload
                payload_used = True
            elif p.default is not inspect.Parameter.empty:
                # Let Python apply the default rather than duplicating it.
                if p.kind in {p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD}:
                    positions.append(p.default)
                continue
            elif p.annotation is int:
                val = 1
            else:
                val = payload
                payload_used = True
        if p.kind == p.POSITIONAL_ONLY:
            positions.append(val)
        elif p.kind == p.POSITIONAL_OR_KEYWORD:
            # Preserve parameter order. Mixing an earlier assigned value as a
            # keyword with a later positional payload previously passed the
            # payload into the first parameter and raised "multiple values".
            positions.append(val)
        else:
            kwargs[p.name] = val
    return positions, kwargs


def main():
    result = {
        "runtime": "python",
        "loaded": False,
        "executed": False,
        "function_called": False,
        "status": "error",
        "reason": "",
        "sink_hits": [],
        "dangerous_sink_hit": False,
        "guard_rejected": False,
        "exception": None,
    }
    _install_hooks()
    try:
        mod, err = _load_module(config["target_file"], config.get("module_name") or "")
    except SinkReached as exc:
        result["reason"] = "runtime_unavailable:module_import_sink"
        result["loaded"] = False
        print(SENTINEL + json.dumps(result, ensure_ascii=False))
        return
    if mod is None:
        result["reason"] = err or "runtime_unavailable:import_error"
        result["status"] = "runtime_unavailable"
        print(SENTINEL + json.dumps(result, ensure_ascii=False))
        return
    result["loaded"] = True
    class_name = str(config.get("class_name") or "")
    fn_name = str(config.get("function_name") or "")
    obj = None
    try:
        if class_name:
            cls = getattr(mod, class_name)
            obj = cls()
            fn = getattr(obj, fn_name)
        else:
            fn = getattr(mod, fn_name)
    except Exception as exc:
        result["status"] = "runtime_unavailable"
        result["reason"] = "runtime_unavailable:target_symbol_unavailable:" + type(exc).__name__ + ":" + str(exc)[:160]
        print(SENTINEL + json.dumps(result, ensure_ascii=False))
        return
    if not callable(fn):
        result["status"] = "runtime_unavailable"
        result["reason"] = "runtime_unavailable:target_not_callable"
        print(SENTINEL + json.dumps(result, ensure_ascii=False))
        return
    _install_eval_hooks()
    public_dir = str(config.get("public_dir") or os.path.join(REPO, "public"))
    args, kwargs = _build_args(fn, payload, public_dir)
    result["function_called"] = True
    result["executed"] = True
    try:
        value = fn(*args, **kwargs)
        if inspect.isawaitable(value):
            value = asyncio.run(value)
        result["status"] = "completed"
        result["result_type"] = type(value).__name__
        result["result_repr"] = _safe(value)
        if _guard_rejected(None, value):
            result["guard_rejected"] = True
    except SinkReached:
        result["status"] = "sink_intercepted"
    except Exception as exc:
        result["status"] = "error"
        result["guard_rejected"] = _guard_rejected(exc, None)
        result["exception"] = {
            "type": type(exc).__name__,
            "message": str(exc)[:300],
        }
    result["sink_hits"] = hits[:16]
    result["dangerous_sink_hit"] = any(bool(h.get("dangerous")) for h in hits)
    print(SENTINEL + json.dumps(result, ensure_ascii=False, default=str))


main()
'''

_NODE_RUNNER = r'''
const fsReal = require("fs");
const path = require("path");
const Module = require("module");
const ts = require(process.env.VULNAGENT_TYPESCRIPT_ENTRY || "typescript");

const SENTINEL = "__VA_TARGET_MEXEC__";
const config = JSON.parse(fsReal.readFileSync(0, "utf8"));
const REPO = fsReal.realpathSync(config.repo_root);
const MARKER = String(config.marker || "");
const payload = String(config.payload || "");
const hits = [];

class SinkReached extends Error {
  constructor(hit) { super("sink_reached:" + hit.sink); this.name = "SinkReached"; this.hit = hit; }
}

function jsonable(value, depth = 0) {
  if (depth > 3) return String(value).slice(0, 300);
  if (value === null || value === undefined || typeof value === "boolean" || typeof value === "number") return value;
  if (typeof value === "string") return value.slice(0, 1200);
  if (Buffer.isBuffer(value)) return value.toString("utf8").slice(0, 600);
  if (Array.isArray(value)) return value.slice(0, 16).map((v) => jsonable(v, depth + 1));
  if (typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).slice(0, 12)) {
      try { out[String(key).slice(0, 80)] = jsonable(value[key], depth + 1); } catch (_) {}
    }
    return out;
  }
  return String(value).slice(0, 300);
}

function containsMarker(...values) {
  if (!MARKER) return false;
  try { return JSON.stringify(jsonable(values)).includes(MARKER); } catch (_) { return false; }
}

function insideRepo(p) {
  try {
    let raw = typeof p === "string" ? p : (p && p.__path ? String(p.__path) : String(p));
    if (!raw) return false;
    const absolute = path.isAbsolute(raw) ? raw : path.resolve(REPO, raw);
    const resolved = fsReal.realpathSync.native ? (() => {
      try { return fsReal.realpathSync.native(absolute); } catch (_) { return path.resolve(absolute); }
    })() : path.resolve(absolute);
    return resolved === REPO || resolved.startsWith(REPO + path.sep);
  } catch (_) { return false; }
}

function recordSink(sink, args, kwargs, dangerous) {
  const hit = { sink, args: jsonable(args), kwargs: jsonable(kwargs || {}), dangerous: Boolean(dangerous) };
  hits.push(hit);
  if (hit.dangerous) throw new SinkReached(hit);
  return hit;
}

function isDangerousPath(p) {
  const text = String(p || "");
  const norm = text.replace(/\\/g, "/");
  return containsMarker(text) || norm.includes("..");
}

function makeDataProxy(value) {
  const text = String(value);
  return new Proxy(function () { return makeDataProxy(text); }, {
    get(target, prop) {
      if (prop === Symbol.toPrimitive) return () => text;
      if (prop === "toString" || prop === "valueOf") return () => text;
      if (prop === "then") return undefined;
      if (prop === "length") return text.length;
      if (prop === "get") return (_k, d) => makeDataProxy(text);
      if (prop === "has") return () => true;
      if (prop === "replace" || prop === "trim" || prop === "toLowerCase" || prop === "toUpperCase"
          || prop === "split" || prop === "includes" || prop === "startsWith" || prop === "endsWith"
          || prop === "slice" || prop === "substring" || prop === "match" || prop === "normalize") {
        return (...args) => String.prototype[prop].apply(text, args);
      }
      if (typeof prop === "symbol") return undefined;
      return makeDataProxy(text);
    },
  });
}

function makeContainerProxy() {
  const keys = ["name", "file", "filename", "path", "cmd", "command", "url", "target", "query", "q", "input", "value", "id"];
  return new Proxy({}, {
    get(_t, prop) {
      if (prop === "then") return undefined;
      if (prop === Symbol.toPrimitive) return () => payload;
      if (prop === "get") return () => payload;
      if (prop === "has") return () => true;
      if (prop === "keys") return () => keys.slice();
      if (typeof prop === "symbol") return undefined;
      return payload;
    },
    has() { return true; },
    ownKeys() { return keys; },
    getOwnPropertyDescriptor() { return { enumerable: true, configurable: true, value: payload }; },
  });
}

function makeRequest() {
  const container = makeContainerProxy();
  const req = {
    query: container,
    params: container,
    body: container,
    headers: container,
    cookies: container,
    files: container,
    file: payload,
    method: "GET",
    url: "/" + payload,
    originalUrl: "/" + payload,
    path: "/" + payload,
    get: () => payload,
    header: () => payload,
  };
  return req;
}

function makeResponse() {
  const res = {
    statusCode: 200,
    headers: {},
    body: null,
    finished: false,
    status(code) { this.statusCode = code; return this; },
    setHeader() { return this; },
    set() { return this; },
    header() { return this; },
    type() { return this; },
    cookie() { return this; },
    json(body) { this.body = body; this.finished = true; return this; },
    send(body) { this.body = body; this.finished = true; return this; },
    end(body) { if (body !== undefined) this.body = body; this.finished = true; return this; },
    write(body) { this.body = body; return this; },
    redirect(code, url) {
      this.statusCode = typeof code === "number" ? code : 302;
      this.redirectUrl = url || code;
      this.finished = true;
      return this;
    },
    sendFile(p) {
      const text = String(p);
      recordSink("res.sendFile", [text], {}, isDangerousPath(text));
      this.body = text;
      this.finished = true;
      return this;
    },
  };
  return res;
}

function makeEmitter() {
  const target = {};
  return new Proxy(target, {
    get(_t, prop) {
      if (prop === "on" || prop === "once" || prop === "addListener" || prop === "removeListener") return () => target;
      if (prop === "write" || prop === "end" || prop === "destroy" || prop === "setHeader"
          || prop === "setTimeout" || prop === "abort" || prop === "connect" || prop === "pipe") return () => target;
      if (prop === "statusCode") return 200;
      if (prop === "headers") return {};
      if (prop === Symbol.toPrimitive) return () => "";
      return undefined;
    },
  });
}

function makeFakeResponseBody() {
  return {
    ok: true,
    status: 200,
    statusText: "OK",
    headers: { get: () => null },
    text: async () => "",
    json: async () => ({}),
    arrayBuffer: async () => new ArrayBuffer(0),
  };
}

function makeChildProcessModule() {
  const fakeChild = () => makeEmitter();
  const record = (name, args, kwargs, dangerous) => recordSink(name, args, kwargs, dangerous);
  const fs = {
    exec(command, options, callback) {
      if (typeof options === "function") { callback = options; options = {}; }
      record("child_process.exec", [command], { options }, containsMarker(command, options));
      if (typeof callback === "function") process.nextTick(() => callback(null, "", ""));
      return fakeChild();
    },
    execSync(command, options) {
      record("child_process.execSync", [command], { options }, containsMarker(command, options));
      return options && options.encoding === "buffer" ? Buffer.alloc(0) : "";
    },
    spawn(command, args, options) {
      record("child_process.spawn", [command, args], { options }, containsMarker(command, args, options));
      return fakeChild();
    },
    spawnSync(command, args, options) {
      record("child_process.spawnSync", [command, args], { options }, containsMarker(command, args, options));
      return { status: 0, stdout: "", stderr: "", error: null, output: ["", "", ""], pid: 1 };
    },
    execFile(file, args, options, callback) {
      if (typeof args === "function") { callback = args; args = []; options = {}; }
      else if (typeof options === "function") { callback = options; options = {}; }
      record("child_process.execFile", [file, args], { options }, containsMarker(file, args, options));
      if (typeof callback === "function") process.nextTick(() => callback(null, "", ""));
      return fakeChild();
    },
    execFileSync(file, args, options) {
      record("child_process.execFileSync", [file, args], { options }, containsMarker(file, args, options));
      return options && options.encoding === "buffer" ? Buffer.alloc(0) : "";
    },
    fork(modulePath, args, options) {
      record("child_process.fork", [modulePath, args], { options }, containsMarker(modulePath, args, options));
      return fakeChild();
    },
  };
  return fs;
}

function makeFsModule() {
  const hooked = Object.create(null);
  const interceptRead = (name, file, extra) => {
    const danger = isDangerousPath(file);
    recordSink("fs." + name, [String(file)], extra || {}, danger);
    if (!insideRepo(file)) throw new Error("invalid path outside workspace");
    return fsReal;
  };
  hooked.readFileSync = (file, options) => {
    interceptRead("readFileSync", file, { options });
    return fsReal.readFileSync(file, options);
  };
  hooked.readFile = (file, options, callback) => {
    if (typeof options === "function") { callback = options; options = undefined; }
    interceptRead("readFile", file, { options });
    return fsReal.readFile(file, options, callback);
  };
  hooked.createReadStream = (file, options) => {
    interceptRead("createReadStream", file, { options });
    return makeEmitter();
  };
  const writeLike = (name) => (file, data, options) => {
    const danger = isDangerousPath(file) || containsMarker(data, options);
    recordSink("fs." + name, [String(file), data], { options }, danger);
    if (typeof options === "function") process.nextTick(() => options(null));
    return undefined;
  };
  for (const name of ["writeFileSync", "writeFile", "appendFileSync", "appendFile",
      "unlinkSync", "unlink", "rmSync", "rm", "rmdirSync", "rmdir", "renameSync", "rename",
      "copyFileSync", "copyFile", "mkdirSync", "mkdir", "createWriteStream"]) {
    hooked[name] = writeLike(name);
  }
  hooked.openSync = (file, flags, mode) => {
    const writeFlag = typeof flags === "string" ? /[wax+]/.test(flags) : ((Number(flags) & 3) !== 0);
    const danger = isDangerousPath(file);
    if (danger || writeFlag) {
      recordSink("fs.openSync", [String(file), flags], { mode }, danger);
      if (writeFlag && !danger) return 3;
      return 3;
    }
    if (!insideRepo(file)) throw new Error("invalid path outside workspace");
    return fsReal.openSync(file, flags, mode);
  };
  hooked.open = (file, flags, mode, callback) => {
    if (typeof flags === "function") { callback = flags; flags = "r"; }
    if (typeof mode === "function") { callback = mode; mode = undefined; }
    const writeFlag = typeof flags === "string" ? /[wax+]/.test(flags) : ((Number(flags) & 3) !== 0);
    const danger = isDangerousPath(file);
    if (danger || writeFlag) {
      recordSink("fs.open", [String(file), flags], { mode }, danger);
      if (typeof callback === "function") process.nextTick(() => callback(null, 3));
      return;
    }
    if (!insideRepo(file)) throw new Error("invalid path outside workspace");
    return fsReal.open(file, flags, mode, callback);
  };
  hooked.promises = {
    readFile: async (file, options) => {
      interceptRead("promises.readFile", file, { options });
      return fsReal.promises.readFile(file, options);
    },
    writeFile: async (file, data, options) => writeLike("promises.writeFile")(file, data, options),
    appendFile: async (file, data, options) => writeLike("promises.appendFile")(file, data, options),
    unlink: async (file) => writeLike("promises.unlink")(file),
    rm: async (file) => writeLike("promises.rm")(file),
    rename: async (a, b) => writeLike("promises.rename")(a, b),
    mkdir: async (a) => writeLike("promises.mkdir")(a),
    open: async (file, flags) => {
      const writeFlag = typeof flags === "string" ? /[wax+]/.test(flags) : false;
      const danger = isDangerousPath(file);
      if (danger || writeFlag) {
        recordSink("promises.open", [String(file), flags], {}, danger);
        return { close: async () => {} };
      }
      if (!insideRepo(file)) throw new Error("invalid path outside workspace");
      return fsReal.promises.open(file, flags);
    },
  };
  return new Proxy(hooked, {
    get(target, prop) {
      if (prop in target) return target[prop];
      const value = fsReal[prop];
      return typeof value === "function" ? value.bind(fsReal) : value;
    },
  });
}

function makeNetworkModule(protocol) {
  const handler = (method) => (...args) => {
    let url = typeof args[0] === "string" ? args[0] : (args[0] && (args[0].href || args[0].url || String(args[0])));
    const kwargs = args.slice(1).filter((a) => typeof a === "object");
    const callback = args.find((a) => typeof a === "function");
    const danger = containsMarker(args);
    recordSink(protocol + "." + method, [String(url)], { args: jsonable(kwargs) }, danger);
    const req = makeEmitter();
    if (typeof callback === "function") process.nextTick(() => callback(makeEmitter()));
    return req;
  };
  return { request: handler("request"), get: handler("get"), connect: handler("connect"), createConnection: handler("createConnection") };
}

function makeVmModule() {
  const record = (name, code, dangerous) => recordSink("vm." + name, [String(code)], {}, dangerous);
  return {
    runInNewContext(code, sandbox) {
      const danger = containsMarker(code);
      record("runInNewContext", code, danger);
      return undefined;
    },
    runInThisContext(code) {
      const danger = containsMarker(code);
      record("runInThisContext", code, danger);
      return undefined;
    },
    runInContext(code) {
      const danger = containsMarker(code);
      record("runInContext", code, danger);
      return undefined;
    },
    Script: class FakeScript {
      constructor(code) {
        this.code = String(code);
        record("Script", code, containsMarker(code));
      }
      runInContext() { return undefined; }
      runInNewContext() { return undefined; }
      runInThisContext() { return undefined; }
    },
  };
}

let currentRequireDir = REPO;
function safeRequire(request) {
  const bare = String(request);
  if (bare === "child_process" || bare === "node:child_process") return makeChildProcessModule();
  if (bare === "fs" || bare === "node:fs" || bare === "fs/promises" || bare === "node:fs/promises") {
    if (bare.endsWith("promises")) return makeFsModule().promises;
    return makeFsModule();
  }
  if (bare === "http" || bare === "node:http") return makeNetworkModule("http");
  if (bare === "https" || bare === "node:https") return makeNetworkModule("https");
  if (bare === "net" || bare === "node:net" || bare === "tls" || bare === "node:tls"
      || bare === "dgram" || bare === "node:dgram" || bare === "dns" || bare === "node:dns") {
    return makeNetworkModule(bare.replace(/^node:/, ""));
  }
  if (bare === "vm" || bare === "node:vm") return makeVmModule();
  if (bare === "module" || bare === "node:module") return { createRequire: () => safeRequire };
  if (bare.startsWith(".") || bare.startsWith("/") || path.isAbsolute(bare)) {
    return loadLocalModule(bare, currentRequireDir);
  }
  const safeBuiltins = new Set([
    "path", "url", "querystring", "crypto", "util", "events", "stream", "buffer",
    "string_decoder", "assert", "zlib", "timers", "os", "constants", "punycode",
    "readline", "process",
  ]);
  const bareName = bare.replace(/^node:/, "");
  if (safeBuiltins.has(bareName)) return require(bareName);
  const error = new Error("target_micro_exec_missing_module:" + bare);
  error.code = "MODULE_NOT_FOUND";
  error.moduleName = bare;
  throw error;
}

const moduleCache = new Map();
function resolveLocal(candidate, baseDir) {
  const base = path.resolve(baseDir, candidate);
  const tried = [base, base + ".ts", base + ".tsx", base + ".js", base + ".cjs", base + ".mjs",
    path.join(base, "index.ts"), path.join(base, "index.js"), path.join(base, "index.cjs")];
  for (const item of tried) {
    try {
      if (fsReal.existsSync(item) && fsReal.statSync(item).isFile()) return item;
    } catch (_) {}
  }
  return "";
}

function transpileSource(source, filename) {
  return ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2020,
      esModuleInterop: true,
      allowJs: true,
      jsx: ts.JsxEmit.React,
      resolveJsonModule: true,
    },
    fileName: filename,
  }).outputText;
}

function loadLocalModule(request, baseDir) {
  const resolved = resolveLocal(request, baseDir);
  if (!resolved) {
    const error = new Error("target_micro_exec_missing_local:" + request);
    error.code = "MODULE_NOT_FOUND";
    error.moduleName = request;
    throw error;
  }
  if (!insideRepo(resolved)) {
    const error = new Error("target_micro_exec_outside_workspace");
    error.code = "MODULE_NOT_FOUND";
    error.moduleName = request;
    throw error;
  }
  if (path.extname(resolved) === ".json") {
    return JSON.parse(fsReal.readFileSync(resolved, "utf8"));
  }
  if (moduleCache.has(resolved)) return moduleCache.get(resolved).exports;
  const source = fsReal.readFileSync(resolved, "utf8");
  const js = transpileSource(source, resolved);
  const mod = { exports: {}, filename: resolved, id: resolved };
  moduleCache.set(resolved, mod);
  const previousDir = currentRequireDir;
  currentRequireDir = path.dirname(resolved);
  try {
    const wrapper = new Function("exports", "require", "module", "__filename", "__dirname", "process", "console",
      js);
    const fakeConsole = { log() {}, warn() {}, error() {}, info() {}, debug() {} };
    wrapper(mod.exports, safeRequire, mod, resolved, path.dirname(resolved),
      { env: { NODE_ENV: "test" }, platform: process.platform, cwd: () => REPO, nextTick: (fn) => process.nextTick(fn) },
      fakeConsole);
  } catch (error) {
    moduleCache.delete(resolved);
    if (error && error.code === "MODULE_NOT_FOUND") throw error;
    throw error;
  } finally {
    currentRequireDir = previousDir;
  }
  return mod.exports;
}

function findTarget(fileName, source) {
  const sf = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true);
  const lineOf = (pos) => sf.getLineAndCharacterOfPosition(pos).line + 1;
  const entryLine = Number(config.entry_line || 0);
  const sinkLine = Number(config.sink_line || 0);
  let best = null;
  function visit(node, parent) {
    const isFn = ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node)
      || ts.isArrowFunction(node) || ts.isMethodDeclaration(node);
    if (isFn) {
      const start = lineOf(node.getStart(sf));
      const end = lineOf(node.getEnd());
      const wanted = entryLine > 0 ? entryLine : sinkLine;
      if (start <= wanted && wanted <= end) {
        const span = end - start;
        if (!best || span < best.span) best = { node, parent, start, end, span };
      }
    }
    // Also remember node at sink line if no entry line matched at all.
    for (const child of node.getChildren(sf)) visit(child, node);
  }
  visit(sf, null);
  let chosen = best;
  if (!chosen && entryLine > 0 && sinkLine > 0 && entryLine !== sinkLine) {
    let alt = null;
    function visitAlt(node, parent) {
      const isFn = ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node)
        || ts.isArrowFunction(node) || ts.isMethodDeclaration(node);
      if (isFn) {
        const start = lineOf(node.getStart(sf));
        const end = lineOf(node.getEnd());
        if (start <= sinkLine && sinkLine <= end) {
          const span = end - start;
          if (!alt || span < alt.span) alt = { node, parent, start, end, span };
        }
      }
      for (const child of node.getChildren(sf)) visitAlt(child, node);
    }
    visitAlt(sf, null);
    chosen = alt;
  }
  if (!chosen) return null;
  const node = chosen.node;
  let name = "";
  let className = "";
  let methodName = "";
  if (ts.isFunctionDeclaration(node) && node.name) name = node.name.text;
  else if ((ts.isFunctionExpression(node) || ts.isArrowFunction(node)) && node.name) name = node.name.text;
  else if (ts.isMethodDeclaration(node) && node.name && ts.isIdentifier(node.name)) methodName = node.name.text;
  if (ts.isMethodDeclaration(node) && chosen.parent && ts.isClassDeclaration(chosen.parent) && chosen.parent.name) {
    className = chosen.parent.name.text;
  }
  if (!name && !methodName) {
    // Walk ancestors for variable declaration / property assignment.
    // Parent chain is passed through recursive visits only for immediate
    // parents; search textual variable declaration near start line instead.
  }
  return { name, className, methodName, start: chosen.start, end: chosen.end };
}

function inferBinding(source, targetInfo, chosenFile) {
  // Find declaring variable name if the function node has no own name.
  if (targetInfo.name || targetInfo.className) return targetInfo;
  const lines = source.split(/\r?\n/);
  const start = Math.max(0, targetInfo.start - 1);
  const nearby = lines.slice(Math.max(0, start - 6), start + 4).join("\n");
  let match = nearby.match(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>/);
  if (!match) match = nearby.match(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function/);
  if (match) return { ...targetInfo, name: match[1] };
  match = nearby.match(/([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s*)?(?:function\s*)?\([^)]*\)\s*(?:=>)?\s*\{/);
  if (match && match[1] !== "if" && match[1] !== "for" && match[1] !== "while" && match[1] !== "switch") {
    return { ...targetInfo, name: match[1] };
  }
  return targetInfo;
}

function stackGuardRejected(error, res) {
  if (!error) {
    return res && (res.statusCode === 400 || res.statusCode === 401 || res.statusCode === 403
      || res.statusCode === 404 || res.statusCode === 422);
  }
  if (error instanceof SinkReached) return false;
  const name = String(error.name || "").toLowerCase();
  const message = String(error.message || "").toLowerCase();
  if (name.includes("guard") || name.includes("denied") || name.includes("forbidden")) return true;
  return [
    "invalid", "reject", "denied", "forbidden", "not allowed", "outside", "unsafe",
    "traversal", "sanitize", "validate", "blocked", "unauthorized", "bad request",
    "illegal", "not permitted", "malformed", "eacces", "eperm",
  ].some((tok) => message.includes(tok));
}

async function main() {
  const result = {
    runtime: "node",
    loaded: false,
    executed: false,
    function_called: false,
    status: "error",
    reason: "",
    sink_hits: [],
    dangerous_sink_hit: false,
    guard_rejected: false,
    exception: null,
  };
  const targetRel = String(config.target_file || "").replace(/\\/g, "/");
  const targetPath = path.resolve(REPO, targetRel);
  if (!insideRepo(targetPath)) {
    result.status = "runtime_unavailable";
    result.reason = "runtime_unavailable:target_file_outside_workspace";
    process.stdout.write(SENTINEL + JSON.stringify(result) + "\n");
    return;
  }
  let source;
  try {
    source = fsReal.readFileSync(targetPath, "utf8");
  } catch (error) {
    result.status = "runtime_unavailable";
    result.reason = "runtime_unavailable:target_file_unreadable";
    process.stdout.write(SENTINEL + JSON.stringify(result) + "\n");
    return;
  }
  let info;
  try {
    info = findTarget(targetPath, source);
  } catch (error) {
    result.status = "runtime_unavailable";
    result.reason = "runtime_unavailable:parse_error:" + String(error && error.message || error).slice(0, 120);
    process.stdout.write(SENTINEL + JSON.stringify(result) + "\n");
    return;
  }
  if (!info) {
    result.status = "runtime_unavailable";
    result.reason = "runtime_unavailable:no_enclosing_function";
    process.stdout.write(SENTINEL + JSON.stringify(result) + "\n");
    return;
  }
  info = inferBinding(source, info, targetRel);
  const targetName = info.name || "";
  const className = info.className || "";
  const methodName = info.methodName || "";
  let js;
  try {
    js = transpileSource(source, targetPath);
  } catch (error) {
    result.status = "runtime_unavailable";
    result.reason = "runtime_unavailable:transpile_error:" + String(error && error.name || "Error");
    process.stdout.write(SENTINEL + JSON.stringify(result) + "\n");
    return;
  }
  const capture = targetName
    ? `\n;globalThis.__VTARGET__ = (typeof ${targetName} !== "undefined" && ${targetName}) ? ${targetName} : (module.exports && (module.exports[${JSON.stringify(targetName)}] || module.exports.default) || null);\n`
    : (className && methodName
      ? `\n;globalThis.__VTARGET_CLASS__ = (typeof ${className} !== "undefined" && ${className}) ? ${className} : (module.exports && (module.exports[${JSON.stringify(className)}] || module.exports.default) || null);\n;globalThis.__VTARGET_METHOD__ = ${JSON.stringify(methodName)};\n`
      : `\n;globalThis.__VTARGET__ = module.exports && (module.exports.default || module.exports);\n`);
  globalThis.__VTARGET__ = null;
  globalThis.__VTARGET_CLASS__ = null;
  globalThis.__VTARGET_METHOD__ = "";
  const originalRequire = require;
  const localModule = { exports: {}, filename: targetPath, id: targetPath };
  const fakeConsole = { log() {}, warn() {}, error() {}, info() {}, debug() {} };
  const safeProcess = new Proxy(process, {
    get(target, prop) {
      if (prop === "env") return { NODE_ENV: "test" };
      if (prop === "cwd") return () => REPO;
      if (prop === "exit") return () => { throw new Error("target_micro_exec_process_exit_blocked"); };
      if (prop === "binding" || prop === "dlopen" || prop === "mainModule") return undefined;
      const value = target[prop];
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  try {
    currentRequireDir = path.dirname(targetPath);
    const wrapper = new Function("exports", "require", "module", "__filename", "__dirname", "process", "console",
      js + capture);
    wrapper(localModule.exports, safeRequire, localModule, targetPath, path.dirname(targetPath), safeProcess, fakeConsole);
  } catch (error) {
    const message = String(error && error.message || error);
    if (error && error.code === "MODULE_NOT_FOUND") {
      const missing = String(error.moduleName || message);
      result.status = "runtime_unavailable";
      result.reason = "runtime_unavailable:import_missing:" + missing;
    } else if (error instanceof SinkReached) {
      result.status = "runtime_unavailable";
      result.reason = "runtime_unavailable:module_import_sink";
    } else {
      result.status = "runtime_unavailable";
      result.reason = "runtime_unavailable:import_error:" + String(error && error.name || "Error") + ":" + message.slice(0, 160);
    }
    process.stdout.write(SENTINEL + JSON.stringify(result) + "\n");
    return;
  }
  result.loaded = true;
  let targetFn = null;
  try {
    if (className && methodName) {
      const cls = globalThis.__VTARGET_CLASS__;
      if (typeof cls !== "function") throw new Error("target_class_unavailable");
      let instance;
      try { instance = new cls(); } catch (_) { instance = Object.create(cls.prototype); }
      targetFn = instance[methodName];
    } else {
      targetFn = globalThis.__VTARGET__;
      if (targetFn && typeof targetFn === "object" && typeof targetFn.default === "function") targetFn = targetFn.default;
      if (targetFn && typeof targetFn === "object" && targetName && typeof targetFn[targetName] === "function") {
        targetFn = targetFn[targetName];
      }
    }
  } catch (error) {
    result.status = "runtime_unavailable";
    result.reason = "runtime_unavailable:target_symbol_unavailable:" + String(error && error.message || error).slice(0, 120);
    process.stdout.write(SENTINEL + JSON.stringify(result) + "\n");
    return;
  }
  if (typeof targetFn !== "function") {
    result.status = "runtime_unavailable";
    result.reason = "runtime_unavailable:target_not_callable";
    process.stdout.write(SENTINEL + JSON.stringify(result) + "\n");
    return;
  }

  // Global fetch and Function/eval/exec hooks before target invocation.
  globalThis.fetch = function (input, init) {
    const url = typeof input === "string" ? input : (input && (input.url || String(input)));
    const danger = containsMarker(url, init);
    recordSink("fetch", [url], { init }, danger);
    return Promise.resolve(makeFakeResponseBody());
  };
  const req = makeRequest();
  const res = makeResponse();
  const baseArgs = [req, res];
  result.function_called = true;
  result.executed = true;
  try {
    const value = targetFn(...baseArgs);
    if (value && typeof value.then === "function") await value;
    result.status = "completed";
    result.result_repr = jsonable(value);
    if (res.statusCode === 400 || res.statusCode === 401 || res.statusCode === 403
        || res.statusCode === 404 || res.statusCode === 422) {
      result.guard_rejected = true;
    }
    result.response_status = res.statusCode;
  } catch (error) {
    if (error instanceof SinkReached) {
      result.status = "sink_intercepted";
    } else {
      result.status = "error";
      result.guard_rejected = stackGuardRejected(error, res);
      result.exception = {
        type: String(error && error.name || "Error"),
        message: String(error && error.message || error).slice(0, 300),
      };
    }
  }
  result.sink_hits = hits.slice(0, 16);
  result.dangerous_sink_hit = hits.some((h) => Boolean(h.dangerous));
  process.stdout.write(SENTINEL + JSON.stringify(jsonable(result)) + "\n");
}

main().catch((error) => {
  process.stdout.write(SENTINEL + JSON.stringify({
    runtime: "node", loaded: false, executed: false, function_called: false,
    status: "runtime_unavailable",
    reason: "runtime_unavailable:runner_exception:" + String(error && error.message || error).slice(0, 180),
    sink_hits: [], dangerous_sink_hit: false, guard_rejected: false,
  }) + "\n");
});
'''