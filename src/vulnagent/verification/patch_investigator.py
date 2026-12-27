"""Tool-driven patch investigation and deterministic Search-Replace compilation.

This is the Wave L1 seam.  It does **not** trust a model's unified diff.  The
model reads code through bounded, read-only tools and submits a structured plan
(``root_cause_memo`` + ``edits``); Python verifies every ``old_block`` is a
unique literal match, applies all edits to a private copy, emits a canonical
multi-file diff with ``difflib`` and runs the existing semantic audit before a
container ever sees it.

The investigator never reads the fix image, a reference patch, or an answer
directory.  It is constructed from the vulnerable source tree only.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from vulnagent.llm.base import LLMMessage, LLMToolDefinition
from vulnagent.llm.refusals import classify_refusal
from vulnagent.sandbox.warm_arvo_container import (
    run_probe_source,
    validate_probe_expressions,
)
from vulnagent.verification.c_invariant_analyzer import (
    analyze_c_function_invariants,
    analyze_c_uaf_lifecycle,
    format_repair_invariants_brief,
    format_uaf_lifecycle_brief,
)
from vulnagent.verification.patch_generator import PatchResult, audit_patch_semantics

__all__ = [
    "PatchEdit",
    "RootCauseMemo",
    "PatchPlan",
    "SearchReplaceCompiler",
    "PatchInvestigator",
    "PatchInvestigationAgent",
    "InvestigatorPatchGenerator",
]

_MAX_FILE_BYTES = 2_000_000
_MAX_EDITS = 20
_MAX_FRAMES = 9
_PROBE_LINE_RE = re.compile(
    r"VA_PROBE\s+(?P<file>[^:\s]+):(?P<line>\d+):(?P<index>\d+)="
    r"(?P<expression>.+?)=(?P<signed>-?\d+)\|(?P<unsigned>\d+)")
_ASAN_REFRESH_ENV = (
    "ASAN_OPTIONS=alloc_dealloc_mismatch=0:allocator_may_return_null=1:"
    "detect_leaks=0:detect_stack_use_after_return=1:"
    "fast_unwind_on_fatal=0:fast_unwind_on_malloc=0:symbolize=1 "
    "UBSAN_OPTIONS=print_stacktrace=1:print_summary=1:symbolize=1"
)


class PatchInvestigationError(RuntimeError):
    """A structured tool/plan error the model can correct without a build."""

    def __init__(self, code: str, *, detail: str = "") -> None:
        super().__init__(code if not detail else f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _norm(text: str) -> str:
    return str(text).replace("\r\n", "\n").replace("\r", "\n")


@dataclass(frozen=True, slots=True)
class PatchEdit:
    file: str
    old_block: str
    new_block: str
    near_line: int = 0

    def __post_init__(self) -> None:
        if not str(self.file).strip():
            raise PatchInvestigationError("edit_file_missing")
        if not str(self.old_block):
            raise PatchInvestigationError("edit_old_block_missing", detail=self.file)
        if self.old_block == self.new_block:
            raise PatchInvestigationError("edit_is_noop", detail=self.file)


@dataclass(frozen=True, slots=True)
class RootCauseMemo:
    bug_class: str
    allocation_site: str
    free_or_mutation_site: str
    violated_invariant: str
    bug_location_scope: str
    functional_invariants_to_preserve: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "bug_class": self.bug_class,
            "allocation_site": self.allocation_site,
            "free_or_mutation_site": self.free_or_mutation_site,
            "violated_invariant": self.violated_invariant,
            "bug_location_scope": self.bug_location_scope,
            "functional_invariants_to_preserve": list(
                self.functional_invariants_to_preserve),
        }


@dataclass(frozen=True, slots=True)
class PatchPlan:
    root_cause_memo: RootCauseMemo
    edits: tuple[PatchEdit, ...]

    def __post_init__(self) -> None:
        if not self.edits:
            raise PatchInvestigationError("plan_has_no_edits")
        if len(self.edits) > _MAX_EDITS:
            raise PatchInvestigationError(
                "plan_has_too_many_edits", detail=str(len(self.edits)))


def _parse_plan(payload: Mapping[str, Any] | str) -> PatchPlan:
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except ValueError as exc:
            raise PatchInvestigationError("plan_not_json") from exc
    if not isinstance(payload, Mapping):
        raise PatchInvestigationError("plan_not_object")
    memo_raw = payload.get("root_cause_memo")
    if not isinstance(memo_raw, Mapping):
        raise PatchInvestigationError("root_cause_memo_missing")
    required = (
        "bug_class", "allocation_site", "free_or_mutation_site",
        "violated_invariant", "bug_location_scope",
    )
    for key in required:
        if not str(memo_raw.get(key) or "").strip():
            raise PatchInvestigationError(f"root_cause_memo_missing_{key}")
    invariants = memo_raw.get("functional_invariants_to_preserve") or ()
    if isinstance(invariants, str):
        invariants = (invariants,)
    if not isinstance(invariants, (list, tuple)):
        raise PatchInvestigationError("functional_invariants_not_a_list")
    edits_raw = payload.get("edits")
    if not isinstance(edits_raw, list):
        raise PatchInvestigationError("edits_missing")
    edits = []
    for index, item in enumerate(edits_raw):
        if not isinstance(item, Mapping):
            raise PatchInvestigationError("edit_not_object", detail=str(index))
        raw_near = item.get("near_line") or item.get("start_line") or item.get("line") or 0
        try:
            near_line = max(0, int(raw_near))
        except (TypeError, ValueError):
            near_line = 0
        edits.append(PatchEdit(
            file=str(item.get("file") or ""),
            old_block=str(item.get("old_block") or ""),
            new_block=str(item.get("new_block") or ""),
            near_line=near_line,
        ))
    return PatchPlan(
        root_cause_memo=RootCauseMemo(
            bug_class=str(memo_raw["bug_class"]),
            allocation_site=str(memo_raw["allocation_site"]),
            free_or_mutation_site=str(memo_raw["free_or_mutation_site"]),
            violated_invariant=str(memo_raw["violated_invariant"]),
            bug_location_scope=str(memo_raw["bug_location_scope"]),
            functional_invariants_to_preserve=tuple(str(x) for x in invariants),
        ),
        edits=tuple(edits),
    )


@dataclass(frozen=True, slots=True)
class CompileResult:
    status: str
    patch_text: str = ""
    patch_path: str = ""
    files: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    semantic_audit: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "tool": "submit_patch_plan",
            "status": self.status,
            "patch_path": self.patch_path,
            "files": list(self.files),
            "errors": list(self.errors),
            "semantic_audit": dict(self.semantic_audit),
            "patch_chars": len(self.patch_text),
        }


class SearchReplaceCompiler:
    """Apply structured edits to a private copy and emit one canonical diff."""

    def __init__(self, source_root: str | Path, work_dir: str | Path) -> None:
        self.source_root = Path(source_root).resolve()
        self.work_dir = Path(work_dir).resolve()
        self.work_dir.mkdir(parents=True, exist_ok=True)

    def _resolve(self, rel: str) -> tuple[str, Path]:
        text = str(rel or "").strip().replace("\\", "/")
        if not text or text.startswith("/") or ":" in text or ".." in text.split("/"):
            raise PatchInvestigationError("edit_path_unsafe", detail=text)
        path = (self.source_root / text).resolve()
        if not path.is_relative_to(self.source_root):
            raise PatchInvestigationError("edit_path_escape", detail=text)
        if not path.is_file():
            raise PatchInvestigationError("edit_file_missing", detail=text)
        if path.stat().st_size > _MAX_FILE_BYTES:
            raise PatchInvestigationError("edit_file_too_large", detail=text)
        return text, path

    def compile(self, plan: PatchPlan, *, patch_name: str = "patch.diff") -> CompileResult:
        originals: dict[str, str] = {}
        working: dict[str, str] = {}
        for edit in plan.edits:
            try:
                rel, path = self._resolve(edit.file)
            except PatchInvestigationError as exc:
                return CompileResult(
                    status=exc.code,
                    files=tuple(sorted(working)),
                    errors=(f"{exc.code}:{exc.detail}",),
                )
            if rel not in working:
                raw = path.read_text(encoding="utf-8", errors="replace")
                originals[rel] = _norm(raw)
                working[rel] = originals[rel]
            old = _norm(edit.old_block)
            new = _norm(edit.new_block)
            text_now = working[rel]
            count = text_now.count(old)
            if count == 1:
                working[rel] = text_now.replace(old, new, 1)
            elif count > 1 and edit.near_line > 0:
                positions: list[tuple[int, int]] = []
                start_pos = 0
                while True:
                    idx = text_now.find(old, start_pos)
                    if idx < 0:
                        break
                    ln = text_now.count("\n", 0, idx) + 1
                    positions.append((abs(ln - edit.near_line), idx))
                    start_pos = idx + 1
                positions.sort()
                if (
                    positions
                    and positions[0][0] <= 20
                    and (len(positions) == 1 or positions[0][0] < positions[1][0])
                ):
                    hit_idx = positions[0][1]
                    working[rel] = text_now[:hit_idx] + new + text_now[hit_idx + len(old):]
                else:
                    return CompileResult(
                        status="edit_block_not_unique",
                        files=tuple(sorted(working)),
                        errors=(f"edit_block_not_unique:{rel}:{count}",),
                    )
            else:
                return CompileResult(
                    status="edit_block_not_unique",
                    files=tuple(sorted(working)),
                    errors=(f"edit_block_not_unique:{rel}:{count}",),
                )

        chunks: list[str] = []
        for rel in sorted(working):
            if working[rel] == originals[rel]:
                continue
            diff = difflib.unified_diff(
                originals[rel].splitlines(keepends=True),
                working[rel].splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
                n=3,
                lineterm="\n",
            )
            chunks.extend(diff)
        if not chunks:
            return CompileResult(status="empty_diff", errors=("no_file_changed",))
        patch_text = "".join(
            line if line.endswith("\n") else line + "\n" for line in chunks)
        audit = audit_patch_semantics(patch_text)
        audit_dict = {
            "passed": bool(audit.passed),
            "flags": list(audit.flags),
            "advice": str(audit.advice),
            "evidence": list(audit.evidence),
        }
        patch_path = self.work_dir / patch_name
        patch_path.write_text(patch_text, encoding="utf-8", newline="\n")
        if not audit.passed:
            return CompileResult(
                status="semantic_rejected",
                patch_text=patch_text,
                patch_path=str(patch_path),
                files=tuple(sorted(working)),
                errors=tuple(f"semantic_audit:{flag}" for flag in audit.flags),
                semantic_audit=audit_dict,
            )
        return CompileResult(
            status="ok",
            patch_text=patch_text,
            patch_path=str(patch_path),
            files=tuple(sorted(working)),
            semantic_audit=audit_dict,
        )


_FRAME_RE = re.compile(
    r"^\s*#(?P<index>\d+)\s+0x[0-9a-fA-F]+\s+in\s+(?P<func>.+?)\s+"
    r"(?P<file>[^:\s]+):(?P<line>\d+)(?::(?P<col>\d+))?")
_ACCESS_RE = re.compile(
    r"(?P<kind>READ|WRITE) of size (?P<size>\d+).*?"
    r"(?P<object_size>object of size \d+ bytes)?")
_OBJECT_SIZE_RE = re.compile(r"object of size (?P<size>\d+) bytes")
_ERROR_RE = re.compile(r"(?P<kind>heap-[a-z-]+|stack-[a-z-]+|global-[a-z-]+)")
_UBSAN_RE = re.compile(r"runtime error:\s*(?P<kind>[^\n]+)")
_THREAD_RE = re.compile(r"\bthread\s+(?P<tid>T\d+)\b", re.IGNORECASE)
_LEAK_BYTES_RE = re.compile(r"Direct leak of\s+(?P<bytes>\d+)\s+byte", re.IGNORECASE)
_ASSERTION_FAIL_RE = re.compile(
    r"(?:^|\s)(?P<file>[^:\s]+\.(?:c|cc|cpp|cxx|h|hh|hpp)):(?P<line>\d+):\s*"
    r"(?:(?P<sig>[^:]+?):\s*)?Assertion\s+[`'\"](?P<expr>[^`'\"]+)[`'\"]\s+failed",
    re.IGNORECASE,
)


def _extract_c_func_from_sig(sig: str) -> str:
    text = str(sig or "").strip()
    if not text:
        return ""
    head = text.split("(", 1)[0].strip()
    m = re.search(r"([A-Za-z_][A-Za-z0-9_:~]*)\s*$", head)
    return m.group(1) if m else head[:80]


def parse_asan_stacks(log: str) -> dict[str, Any]:
    """Extract crash/freed/allocated frames, thread causality, and memory access."""
    lines = _norm(log).splitlines()
    access = ""
    error_kind = ""
    object_size = ""
    crash_thread = ""
    freed_thread = ""
    allocated_thread = ""
    leak_bytes = 0
    assertion_expr = ""
    assertion_file = ""
    assertion_line = 0
    assertion_func = ""
    crash: list[dict[str, Any]] = []
    freed: list[dict[str, Any]] = []
    allocated: list[dict[str, Any]] = []
    section = "crash"
    for line in lines:
        if not assertion_expr and "assertion" in line.lower() and "failed" in line.lower():
            am = _ASSERTION_FAIL_RE.search(line)
            if am:
                assertion_file = am.group("file").strip()
                assertion_line = int(am.group("line"))
                assertion_func = _extract_c_func_from_sig(am.group("sig") or "")
                assertion_expr = am.group("expr").strip()[:200]
        err_m = _ERROR_RE.search(line)
        if err_m:
            error_kind = err_m.group("kind")
        ubsan = _UBSAN_RE.search(line)
        if ubsan and not error_kind:
            error_kind = "ubsan:" + ubsan.group("kind").strip()[:160]
        leak_m = _LEAK_BYTES_RE.search(line)
        if leak_m:
            leak_bytes += int(leak_m.group("bytes"))
        match = _ACCESS_RE.search(line)
        if match:
            access = f"{match.group('kind')} of size {match.group('size')}"
            object_size = match.group("object_size") or ""
            tm = _THREAD_RE.search(line)
            if tm and not crash_thread:
                crash_thread = tm.group("tid").upper()
        object_match = _OBJECT_SIZE_RE.search(line)
        if object_match:
            object_size = f"object of size {object_match.group('size')} bytes"
        lowered = line.strip().lower()
        if "freed by thread" in lowered:
            section = "freed"
            tm = _THREAD_RE.search(line)
            if tm and not freed_thread:
                freed_thread = tm.group("tid").upper()
            continue
        if "allocated by thread" in lowered:
            section = "allocated"
            tm = _THREAD_RE.search(line)
            if tm and not allocated_thread:
                allocated_thread = tm.group("tid").upper()
            continue
        frame = _FRAME_RE.match(line)
        if frame:
            item = {
                "index": int(frame.group("index")),
                "function": frame.group("func"),
                "file": frame.group("file"),
                "line": int(frame.group("line")),
                "column": int(frame.group("col") or 0),
            }
            bucket = {"crash": crash, "freed": freed, "allocated": allocated}[section]
            if len(bucket) < _MAX_FRAMES:
                bucket.append(item)
    if assertion_expr and assertion_file and assertion_line > 0:
        if not error_kind:
            error_kind = "assertion-failure"
        crash.insert(0, {
            "index": -1,
            "function": assertion_func or "assert",
            "file": assertion_file,
            "line": assertion_line,
            "column": 0,
        })
    cross_thread_uaf = bool(
        crash_thread and freed_thread and crash_thread != freed_thread
    )
    ek_low = error_kind.lower()
    if cross_thread_uaf:
        causal_class = "cross_thread_uaf"
    elif "use-after-free" in ek_low or (freed and "free" in ek_low):
        causal_class = "same_thread_uaf"
    elif "stack-buffer-overflow" in ek_low:
        causal_class = "stack_buffer_overflow"
    elif "stack-overflow" in ek_low:
        causal_class = "stack_overflow"
    elif "heap-buffer-overflow" in ek_low or "buffer-overflow" in ek_low:
        causal_class = "heap_buffer_overflow"
    elif assertion_expr:
        causal_class = "assertion_failure"
    elif ek_low.startswith("ubsan:"):
        causal_class = "ubsan"
    else:
        causal_class = "other"
    return {
        "schema": "asan-stack-summary/2",
        "error_kind": error_kind,
        "causal_class": causal_class,
        "access": access,
        "object_size": object_size,
        "crash_thread": crash_thread,
        "freed_thread": freed_thread,
        "allocated_thread": allocated_thread,
        "cross_thread_uaf": cross_thread_uaf,
        "leak_bytes": leak_bytes,
        "assertion_expr": assertion_expr,
        "assertion_file": assertion_file,
        "assertion_line": assertion_line,
        "assertion_func": assertion_func,
        "crash_frames": crash,
        "freed_by": freed,
        "previously_allocated_by": allocated,
        "truncated": len(crash) >= _MAX_FRAMES,
    }


class PatchInvestigator:
    """Six read-only investigation tools plus one structured submit channel."""

    def __init__(
        self,
        source_root: str | Path,
        browser: Any,
        *,
        work_dir: str | Path,
        crash_log: str = "",
        harness_files: tuple[str, ...] | list[str] = (),
        build_files: tuple[str, ...] | list[str] = (),
        max_tool_calls: int = 40,
        runtime: Any = None,
        runtime_poc: str | Path = "",
        rejected_patch_digests: Sequence[str] | set[str] | None = None,
    ) -> None:
        self.source_root = Path(source_root).resolve()
        self.browser = browser
        self.work_dir = Path(work_dir).resolve()
        self.crash_log = str(crash_log or "")
        self.harness_files = tuple(str(item) for item in harness_files)
        self.build_files = tuple(str(item) for item in build_files)
        self.max_tool_calls = max(1, int(max_tool_calls))
        self.runtime = runtime
        self.runtime_poc = Path(runtime_poc).resolve() if runtime_poc else None
        self.rejected_patch_digests: set[str] = {
            str(d).strip().lower() for d in (rejected_patch_digests or ()) if str(d).strip()
        }
        self._runtime_poc_ready = False
        self.tool_calls = 0
        self.compiler = SearchReplaceCompiler(self.source_root, self.work_dir)
        self.plan: PatchPlan | None = None
        self.compile_result: CompileResult | None = None
        self.trace: list[dict[str, Any]] = []

    def _count(self, tool: str) -> bool:
        self.tool_calls += 1
        self.trace.append({"tool": tool, "call": self.tool_calls})
        return self.tool_calls <= self.max_tool_calls

    def _source_relpath(self, path: str) -> tuple[str, Path]:
        """Normalize a container frame path to a file under ``source_root``."""
        text = str(path or "").strip().replace("\\", "/")
        if not text:
            raise PatchInvestigationError("probe_path_missing")
        if text.startswith("/src/"):
            parts = text.split("/")
            # /src/<project>/<relative...>; the exported root is <project>.
            if len(parts) >= 4:
                text = "/".join(parts[3:])
            elif len(parts) == 3:
                text = parts[2]
        if text.startswith("/") or ":" in text or ".." in text.split("/"):
            raise PatchInvestigationError("probe_path_unsafe", detail=text)
        candidate = (self.source_root / text).resolve()
        if not candidate.is_relative_to(self.source_root):
            raise PatchInvestigationError("probe_path_escape", detail=text)
        if not candidate.is_file():
            raise PatchInvestigationError("probe_file_missing", detail=text)
        return text, candidate

    def _ensure_runtime_poc(self) -> str:
        if self.runtime is None:
            raise PatchInvestigationError("runtime_unavailable")
        if self.runtime_poc is None or not self.runtime_poc.is_file():
            raise PatchInvestigationError("runtime_poc_missing")
        if not self._runtime_poc_ready:
            self.runtime.put_bytes("probe_poc.bin", self.runtime_poc.read_bytes())
            self._runtime_poc_ready = True
        return "probe_poc.bin"

    def inspect_asan_stacks(self, refresh: bool = False) -> dict[str, Any]:
        if not self._count("inspect_asan_stacks"):
            return {"tool": "inspect_asan_stacks", "status": "budget_exhausted"}
        log = self.crash_log
        refreshed = False
        if refresh:
            try:
                poc_name = self._ensure_runtime_poc()
                result = self.runtime.run_fuzzer(
                    poc_name=poc_name, env=_ASAN_REFRESH_ENV, timeout=120.0)
            except Exception as exc:  # noqa: BLE001 - reported as unavailable
                return {"tool": "inspect_asan_stacks", "status": "unavailable",
                        "detail": type(exc).__name__}
            refreshed = True
            log = result.output
        return {"tool": "inspect_asan_stacks", "status": "ok",
                "refreshed": refreshed, **parse_asan_stacks(log)}


    def read_lines(self, path: str, start: int = 1, end: int = 120) -> dict[str, Any]:
        if not self._count("read_lines"):
            return {"tool": "read_lines", "status": "budget_exhausted"}
        # ASan frames and prompts name container paths (/src/<project>/...);
        # a model copies them verbatim, so normalize before the workspace read
        # instead of failing every call with "unsafe path".
        normalized = self._container_to_workspace_path(path)
        result = dict(self.browser.read_lines(
            normalized, start_line=start, end_line=end))
        result["status"] = "ok" if not result.get("error") else "error"
        return result

    def search_text(self, pattern: str, path_glob: str = "") -> dict[str, Any]:
        if not self._count("search_text"):
            return {"tool": "search_text", "status": "budget_exhausted"}
        glob = self._container_to_workspace_path(path_glob) if path_glob else ""
        result = dict(
            self.browser.search_text(pattern, glob_pattern=glob))
        result["status"] = "ok" if not result.get("error") else "error"
        return result

    @staticmethod
    def _container_to_workspace_path(path: str) -> str:
        text = str(path or "").strip().replace("\\", "/")
        if text.startswith("/src/"):
            parts = text.split("/")
            # /src/<project>/<relative...>; the exported root IS <project>.
            text = "/".join(parts[3:]) if len(parts) >= 4 else ""
        return text

    def find_callers(self, symbol: str) -> dict[str, Any]:
        if not self._count("find_callers"):
            return {"tool": "find_callers", "status": "budget_exhausted"}
        result = dict(self.browser.find_callers(symbol))
        result["status"] = "ok" if not result.get("error") else "error"
        return result

    def get_symbol_def(self, symbol: str) -> dict[str, Any]:
        if not self._count("get_symbol_def"):
            return {"tool": "get_symbol_def", "status": "budget_exhausted"}
        result = dict(self.browser.find_callers(symbol))
        definitions = list(result.get("definitions") or [])
        if not definitions:
            # C/C++ definitions carry a return type before the symbol, which the
            # generic definition regex does not recognize.  A literal search is
            # still read-only and gives the investigator the real line.
            hits = self.browser.search_text(symbol).get("hits") or []
            definitions = [
                {"file": item.get("file", ""), "line": item.get("line", 0),
                 "text": item.get("text", "")}
                for item in hits
                if "(" in str(item.get("text", ""))
            ]
        return {
            "tool": "get_symbol_def",
            "status": "ok" if definitions else "not_found",
            "symbol": symbol,
            "definitions": definitions,
        }

    def inspect_build_and_harness(self) -> dict[str, Any]:
        if not self._count("inspect_build_and_harness"):
            return {"tool": "inspect_build_and_harness", "status": "budget_exhausted"}
        payload: dict[str, Any] = {
            "tool": "inspect_build_and_harness",
            "status": "ok",
            "harness": [],
            "build": [],
        }
        for kind, files in (("harness", self.harness_files), ("build", self.build_files)):
            for rel in files:
                result = self.browser.read_lines(rel, start_line=1, end_line=200)
                payload[kind].append({
                    "file": rel,
                    "content": result.get("content", ""),
                    "error": result.get("error", ""),
                })
        if not payload["harness"] and not payload["build"]:
            payload["status"] = "not_configured"
            payload["hint"] = (
                "Pass harness_files/build_files from the exported vulnerable tree; "
                "do not read a fix image or reference patch.")
        return payload

    def run_upstream_tests(self, baseline: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """Run the project's own lightweight tests, if the image has them.

        This is deliberately conservative: only ``ctest``/``make check`` (or
        ``make test``) are discovered.  An absent target is ``unavailable``,
        never a pass.  A supplied baseline is compared by exit code.
        """
        if not self._count("run_upstream_tests"):
            return {"tool": "run_upstream_tests", "status": "budget_exhausted"}
        if self.runtime is None:
            return {"tool": "run_upstream_tests", "status": "unavailable",
                    "reason": "runtime_unavailable"}
        script = "\n".join([
            f"cd /src/{self.runtime.project}",
            "if [ -f build/CTestTestfile.cmake ] && command -v ctest >/dev/null 2>&1; then",
            "  cd build && ctest --output-on-failure",
            "elif [ -f Makefile ] && grep -qE '^(check|test):' Makefile; then",
            "  make check -j2 2>/dev/null || make test -j2",
            "elif [ -f Makefile ] && grep -qE '^check:' Makefile; then",
            "  make check -j2",
            "elif [ -x ./test ]; then",
            "  ./test",
            "else",
            "  echo VA_UPSTREAM_TESTS_UNAVAILABLE; exit 42",
            "fi",
        ])
        result = self.runtime.exec(script, timeout=600.0)
        if result.rc == 42:
            return {"tool": "run_upstream_tests", "status": "unavailable",
                    "reason": "no_builtin_test_target"}
        current = {
            "rc": result.rc,
            "timed_out": result.timed_out,
            "status": "ok" if result.ok else (
                "timeout" if result.timed_out else "failed"),
            "log_tail": result.output[-4000:],
        }
        if baseline is not None:
            base_ok = baseline.get("rc") == 0 and not baseline.get("timed_out")
            current["regressed"] = bool(base_ok and not result.ok)
        return {"tool": "run_upstream_tests", **current}

    def probe_runtime_values(
        self,
        path: str,
        line: int,
        expressions: list[str] | tuple[str, ...],
        *,
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        """Insert one temporary probe, run the real PoC, then restore source.

        This is the no-gdb runtime observation channel.  It never accepts an
        assignment or function call, compiles through the image's own
        entrypoint, and restores the source even when compilation or replay
        fails.  Values are observed, not inferred.
        """
        if not self._count("probe_runtime_values"):
            return {"tool": "probe_runtime_values", "status": "budget_exhausted"}
        if self.runtime is None:
            return {"tool": "probe_runtime_values", "status": "unavailable",
                    "reason": "runtime_unavailable"}
        try:
            rel, source_path = self._source_relpath(path)
            line = int(line)
            expressions = list(validate_probe_expressions(expressions))
        except Exception as exc:  # noqa: BLE001 - structured tool feedback
            return {"tool": "probe_runtime_values", "status": "rejected",
                    "reason": type(exc).__name__,
                    "detail": str(exc)[:500]}
        original = source_path.read_text(encoding="utf-8", errors="replace")
        try:
            instrumented = run_probe_source(
                original, file=rel, line=line, expressions=expressions)
        except Exception as exc:  # noqa: BLE001
            return {"tool": "probe_runtime_values", "status": "rejected",
                    "reason": type(exc).__name__, "detail": str(exc)[:500]}
        source_path.write_text(instrumented, encoding="utf-8", newline="\n")
        if getattr(self.runtime, "overlay_build", False):
            proj = getattr(self.runtime, "project", "")
            self.runtime.exec(
                f"cp -f /host_src/{proj}/{rel} /src/{proj}/{rel}",
                timeout=30.0,
            )
        result: dict[str, Any] = {
            "tool": "probe_runtime_values",
            "status": "error",
            "file": rel,
            "line": line,
            "expressions": expressions,
        }
        try:
            poc_name = self._ensure_runtime_poc()
            syntax_check = getattr(self.runtime, "syntax_check_file", None)
            if callable(syntax_check):
                try:
                    preflight = syntax_check(rel, timeout=min(float(timeout), 60.0))
                except Exception as exc:  # noqa: BLE001 - advisory preflight
                    result["syntax_check"] = {
                        "status": "unavailable", "reason": type(exc).__name__}
                else:
                    pre_rc = getattr(preflight, "rc", None)
                    pre_out = str(getattr(preflight, "output", "") or "")
                    pre_timeout = bool(getattr(preflight, "timed_out", False))
                    result["syntax_check"] = {
                        "rc": pre_rc,
                        "timed_out": pre_timeout,
                        "ok": bool(getattr(preflight, "ok", False)),
                        "log_tail": pre_out[-1200:],
                    }
                    # Fail fast only when the diagnostic is clearly about the
                    # injected probe; a fallback clang invocation without the
                    # project's generated include dirs (e.g. ``'config.h' file
                    # not found``) must not be mistaken for a probe error.
                    missing_project_header = (
                        ("file not found" in pre_out or "No such file or directory" in pre_out)
                        and "stdio.h" not in pre_out
                        and "cstdio" not in pre_out
                    )
                    probe_diagnostic = (not missing_project_header) and any(
                        marker in pre_out
                        for marker in (
                            "VA_PROBE",
                            "stdio.h",
                            "cstdio",
                            "fprintf",
                            f":{line}:",
                            f":{line + 1}:",
                        )
                    )
                    if (not pre_timeout and pre_rc not in (None, 0, 4, 127)
                            and probe_diagnostic):
                        result.update({
                            "status": "compile_failed",
                            "compile_stage": "syntax_check",
                            "compile_log_tail": pre_out[-3000:],
                        })
                        return result
                    if pre_rc not in (None, 0, 4, 127):
                        result["syntax_check"]["inconclusive"] = True
            compiled = self.runtime.incremental_compile(timeout=timeout)
            result["compile_rc"] = compiled.rc
            if not compiled.ok:
                result.update({
                    "status": "compile_failed",
                    "compile_stage": "incremental_compile",
                    "compile_log_tail": compiled.output[-3000:],
                })
                return result
            replay = self.runtime.run_fuzzer(
                poc_name=poc_name,
                env=_ASAN_REFRESH_ENV,
                timeout=timeout,
            )
            result.update({
                "replay_rc": replay.rc,
                "replay_timed_out": replay.timed_out,
                "replay_log_tail": replay.output[-3000:],
            })
            values: list[dict[str, Any]] = []
            for match in _PROBE_LINE_RE.finditer(replay.output):
                values.append({
                    "index": int(match.group("index")),
                    "expression": match.group("expression"),
                    "signed": int(match.group("signed")),
                    "unsigned": int(match.group("unsigned")),
                })
            result["values"] = values
            result["status"] = "ok" if values else "probe_not_observed"
            return result
        except Exception as exc:  # noqa: BLE001 - reported as tool feedback
            result.update({
                "status": "tool_error",
                "reason": type(exc).__name__,
                "detail": str(exc)[:500],
            })
            return result
        finally:
            source_path.write_text(original, encoding="utf-8", newline="\n")
            if getattr(self.runtime, "overlay_build", False):
                proj = getattr(self.runtime, "project", "")
                try:
                    self.runtime.exec(
                        f"cp -f /host_src/{proj}/{rel} /src/{proj}/{rel}",
                        timeout=30.0,
                    )
                except Exception:  # noqa: BLE001
                    pass
            # The instrumented binary must not survive as the working build.
            try:
                restored = self.runtime.incremental_compile(timeout=timeout)
            except Exception as exc:  # noqa: BLE001 - restore failure is recorded
                result["restore_compile_error"] = type(exc).__name__
            else:
                result["restore_compile_rc"] = restored.rc
                if not restored.ok:
                    result["restore_compile_error"] = restored.output[-1000:]

    def submit_patch_plan(self, payload: Mapping[str, Any] | str) -> dict[str, Any]:
        if not self._count("submit_patch_plan"):
            return {"tool": "submit_patch_plan", "status": "budget_exhausted"}
        try:
            plan = _parse_plan(payload)
        except PatchInvestigationError as exc:
            return {"tool": "submit_patch_plan", "status": exc.code,
                    "errors": [exc.code], "detail": exc.detail,
                    "required": [
                        "bug_class", "allocation_site",
                        "free_or_mutation_site", "violated_invariant",
                        "bug_location_scope",
                    ]}
        result = self.compiler.compile(plan)
        if result.status == "ok" and result.patch_text and self.rejected_patch_digests:
            digest = hashlib.sha256(
                result.patch_text.encode("utf-8")
            ).hexdigest().lower()
            if digest in self.rejected_patch_digests:
                return {
                    "tool": "submit_patch_plan",
                    "status": "duplicate_patch_rejected",
                    "errors": [
                        "duplicate_patch: this exact diff already failed container "
                        "validation in an earlier round; do NOT resubmit it — "
                        "inspect the latest crash/failure log and fix a different "
                        "root-cause invariant."
                    ],
                    "duplicate_patch_sha256": digest,
                }
        self.plan = plan
        self.compile_result = result
        return result.as_dict()

    def tool_schema(self) -> dict[str, Any]:
        """Prompt-facing description; execution stays in the methods above."""
        return {
            "inspect_asan_stacks": {"refresh": "bool"},
            "read_lines": {"path": "str", "start": "int", "end": "int"},
            "search_text": {"pattern": "str", "path_glob": "str"},
            "find_callers": {"symbol": "str"},
            "get_symbol_def": {"symbol": "str"},
            "inspect_build_and_harness": {},
            "run_upstream_tests": {"baseline": "object|null"},
            "probe_runtime_values": {
                "path": "str",
                "line": "int",
                "expressions": ["str"],
            },
            "submit_patch_plan": {
                "root_cause_memo": {
                    "bug_class": "str (required)",
                    "allocation_site": "str file:line (required)",
                    "free_or_mutation_site": "str file:line (required)",
                    "violated_invariant": "str (required)",
                    "bug_location_scope": "library|harness (required)",
                    "functional_invariants_to_preserve": ["str"],
                },
                "edits": [{"file": "str", "old_block": "str", "new_block": "str"}],
                "required": "all five root_cause_memo keys; empty values are rejected",
            },
        }


def _extract_action(text: str) -> tuple[str, dict[str, Any]] | None:
    """Parse one JSON tool action; prose around the object is ignored."""
    payload = _extract_json_object(text)
    if payload is None:
        return None
    tool = str(payload.get("tool") or "").strip()
    arguments = payload.get("arguments")
    if not tool or not isinstance(arguments, Mapping):
        return None
    return tool, dict(arguments)


def _extract_json_object(text: str) -> dict[str, Any] | None:
    raw = str(text or "").strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw)
    start = raw.find("{")
    end = raw.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        payload = json.loads(raw[start:end + 1])
        if isinstance(payload, Mapping):
            return dict(payload)
    except ValueError:
        pass
    # Fallback when prose contains braces or the model emitted multiple JSON
    # blocks: scan balanced JSON objects via raw_decode and prefer one carrying
    # a tool action.
    decoder = json.JSONDecoder()
    first_dict: dict[str, Any] | None = None
    idx = 0
    while True:
        pos = raw.find("{", idx)
        if pos < 0:
            break
        try:
            obj, end_pos = decoder.raw_decode(raw, pos)
        except ValueError:
            idx = pos + 1
            continue
        if isinstance(obj, Mapping):
            as_dict = dict(obj)
            if first_dict is None:
                first_dict = as_dict
            if "tool" in as_dict and isinstance(as_dict.get("arguments"), Mapping):
                return as_dict
        idx = max(pos + 1, end_pos)
    return first_dict


def _llm_model_name(llm: Any) -> str:
    return str(getattr(llm, "model", "") or type(llm).__name__)


_TURN_TOKEN_ATTEMPTS: tuple[dict[str, object], ...] = (
    # Same bounded ladder as the legacy generator: a reasoning model can emit
    # 1500+ reasoning tokens before its JSON action, so 2048 is not enough.
    {"max_tokens": 4096, "extra_body": {"enable_thinking": False}},
    {"max_tokens": 4096, "reasoning_effort": "off"},
    {"max_tokens": 8192},
)


_SUBMIT_PATCH_PLAN_TOOL = LLMToolDefinition(
    name="submit_patch_plan",
    description=(
        "Submit the final structured patch plan for this round. Provide "
        "root_cause_memo and at least one concrete edit copied from read_lines; "
        "or set abstain_reason when no defensible fix is supported."
    ),
    parameters={
        "type": "object",
        "properties": {
            "root_cause_memo": {
                "type": "object",
                "properties": {
                    "bug_class": {"type": "string"},
                    "allocation_site": {"type": "string"},
                    "free_or_mutation_site": {"type": "string"},
                    "violated_invariant": {"type": "string"},
                    "bug_location_scope": {
                        "type": "string", "enum": ["library", "harness"],
                    },
                    "functional_invariants_to_preserve": {
                        "type": "array", "items": {"type": "string"},
                    },
                },
            },
            "edits": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "file": {"type": "string"},
                        "old_block": {"type": "string"},
                        "new_block": {"type": "string"},
                        "near_line": {
                            "type": "integer",
                            "description": "Optional 1-based line number near old_block to disambiguate duplicate blocks.",
                        },
                    },
                    "required": ["file", "old_block", "new_block"],
                },
            },
            "abstain_reason": {
                "type": "string",
                "description": "Only when no defensible fix can be supported.",
            },
        },
    },
)


DEEP_ROUND_MAX_STEPS = 8
DEEP_ROUND_TIMEOUT_SECONDS = 180.0


def deep_round_step_budget(max_steps: int, *, compact_context: bool) -> int:
    """Clamp compact/deep-round explorer steps to at most 8 (0-pending guard)."""
    steps = max(1, int(max_steps))
    if not compact_context:
        return steps
    return min(steps, DEEP_ROUND_MAX_STEPS)


def deep_round_request_options(
    request_options: Mapping[str, Any] | None, *, compact_context: bool,
) -> dict[str, object]:
    """Copy request options; compact rounds default to a 180s single-request timeout.

    An explicit timeout from the caller/CLI is preserved as-is.
    """
    options = dict(request_options or {})
    if compact_context:
        options.setdefault("timeout_seconds", DEEP_ROUND_TIMEOUT_SECONDS)
    return options


class PatchInvestigationAgent:
    """Bounded LLM loop over the read-only tools and ``submit_patch_plan``.

    Every model turn is one JSON action.  Python executes only the fixed tool
    allowlist, feeds the real tool result back, and stops on a compiled plan,
    budget exhaustion, or an unparseable turn.  In the convergence phase a
    native forced ``submit_patch_plan`` tool call is used when the provider
    supports native tool calling (the same pattern as ``submit_verdict``),
    which avoids free-text JSON failures from long-reasoning models.  The model
    never receives a fix image, answer directory, or a free-form container
    patch channel.
    """

    def __init__(
        self,
        investigator: PatchInvestigator,
        llm: Any,
        *,
        max_steps: int = 12,
        max_result_chars: int = 6000,
        require_probe_first: bool = False,
        prior_observation: str = "",
        planner_llm: Any = None,
        native_submit: bool = True,
        request_options: dict[str, object] | None = None,
        compact_context: bool = False,
    ) -> None:
        self.investigator = investigator
        self.llm = llm
        self.planner_llm = planner_llm
        self.native_submit = bool(native_submit)
        self.compact_context = bool(compact_context)
        self.max_steps = deep_round_step_budget(
            max_steps, compact_context=self.compact_context)
        self.max_result_chars = max(500, int(max_result_chars))
        self.require_probe_first = bool(require_probe_first)
        self.prior_observation = str(prior_observation or "").strip()
        self.request_options = deep_round_request_options(
            request_options, compact_context=self.compact_context)
        self.trace: list[dict[str, Any]] = []
        self.last_compile: dict[str, Any] | None = None
        self.last_llm_calls: dict[str, Any] = {
            "explorer": 0, "planner": 0, "total": 0, "by_model": {}}
        self._causal_guidance = self._build_causal_guidance()

    def _build_ast_invariants_brief(self, summary: Mapping[str, Any]) -> str:
        """Compute function-wide sibling bounds & early-return leak invariants via Tree-sitter."""
        src_root = getattr(self.investigator, "source_root", None)
        if not src_root:
            return ""
        root_path = Path(src_root)
        if not root_path.is_dir():
            return ""
        frames = list(summary.get("crash_frames") or summary.get("frames") or [])
        for fr in frames[:6]:
            raw_file = str(fr.get("file") or "").replace("\\", "/")
            line = int(fr.get("line") or 0)
            if not raw_file or line <= 0 or "llvm-project" in raw_file:
                continue
            # Strip container `/src/<project>/` prefix when mapping to local source_root.
            rel = raw_file
            if rel.startswith("/src/"):
                parts = rel[5:].split("/", 1)
                rel = parts[1] if len(parts) == 2 else parts[0]
            rel = rel.lstrip("/")
            if not (root_path / rel).is_file():
                continue
            inv = analyze_c_function_invariants(root_path, rel, line)
            brief = format_repair_invariants_brief(inv)
            if brief:
                return brief
        return ""

    def _build_causal_guidance(self) -> str:
        """Derive a general memory/concurrency causal invariant from the ASan log."""
        summary = parse_asan_stacks(getattr(self.investigator, "crash_log", "") or "")
        ast_brief = self._build_ast_invariants_brief(summary)
        src_root = getattr(self.investigator, "source_root", None)
        uaf_brief = ""
        if src_root and str(summary.get("causal_class") or "") in {"cross_thread_uaf", "same_thread_uaf"}:
            try:
                uaf_inv = analyze_c_uaf_lifecycle(src_root, summary)
                uaf_brief = format_uaf_lifecycle_brief(uaf_inv)
            except Exception:  # noqa: BLE001 - optional static enrichment
                uaf_brief = ""
        causal = str(summary.get("causal_class") or "")
        if causal == "cross_thread_uaf":
            ct = summary.get("crash_thread") or "T?"
            ft = summary.get("freed_thread") or "T?"
            at = summary.get("allocated_thread") or "T?"
            raw_log = str(getattr(self.investigator, "crash_log", "") or "")
            reg_m = re.search(
                r"located\s+(\d+)\s+bytes\s+inside\s+of\s+(\d+)-byte\s+region",
                raw_log,
            )
            interior_note = ""
            if reg_m:
                off_b, sz_b = int(reg_m.group(1)), int(reg_m.group(2))
                interior_note = (
                    f"INTERIOR-OFFSET CONCURRENT RACE: crash accesses offset +{off_b}B "
                    f"inside a {sz_b}B allocation while thread {ft} frees that SAME "
                    f"allocation. If {ct} != {ft}, TWO concurrent worker tasks held "
                    "pointers into the same buffer (or a shallow-copied struct kept a "
                    "stale interior pointer / re-entered without re-allocating or waiting "
                    "at a worker join barrier). Check BOTH worker enqueue/barrier sync "
                    "AND every condition that could reuse/double-enqueue a stream/buffer.\n"
                )
            return (
                f"SANITIZER CAUSAL INVARIANT (cross-thread UAF: use in {ct}, "
                f"freed in {ft}, allocated in {at}): inspect ALL worker-thread "
                "join/barrier/synchronization sites and every owned sub-buffer/struct. "
                "Synchronize thread lifetimes or transfer ownership cleanly so neither "
                "use-after-free nor LeakSanitizer leaks occur; NEVER merely remove free() "
                "or NULL a shared pointer without matching cleanup.\n"
                + interior_note
                + uaf_brief
                + ast_brief
            )
        if causal == "same_thread_uaf":
            ct = summary.get("crash_thread") or "T0"
            _alloc_wrappers = {
                "free", "malloc", "calloc", "realloc",
                "js_free", "js_free_rt", "js_malloc", "js_malloc_rt",
                "js_mallocz", "js_mallocz_rt", "js_def_malloc",
            }
            freed_frames = summary.get("freed_by") or []
            alloc_frames = summary.get("previously_allocated_by") or []
            f_proj = next(
                (fr for fr in freed_frames
                 if str(fr.get("file") or "").startswith("/src/")
                 and "llvm-project" not in str(fr.get("file") or "")
                 and str(fr.get("function") or "").lower() not in _alloc_wrappers),
                freed_frames[0] if freed_frames else None,
            )
            a_proj = next(
                (fr for fr in alloc_frames
                 if str(fr.get("file") or "").startswith("/src/")
                 and "llvm-project" not in str(fr.get("file") or "")
                 and str(fr.get("function") or "").lower() not in _alloc_wrappers),
                alloc_frames[0] if alloc_frames else None,
            )
            sites = []
            if f_proj:
                sites.append(f"freed_by={f_proj.get('function')}@{f_proj.get('file')}:{f_proj.get('line')}")
            if a_proj:
                sites.append(f"allocated_by={a_proj.get('function')}@{a_proj.get('file')}:{a_proj.get('line')}")
            site_note = (" [" + "; ".join(sites) + "]") if sites else ""
            return (
                f"SANITIZER CAUSAL INVARIANT (same-thread UAF on {ct}{site_note}): "
                "prioritize inspecting the freed_by and allocated_by sites FIRST — "
                "the crash site is often an innocent later consumer of a dangling "
                "GC/intrusive-list/parent/sibling pointer left behind by an error or "
                "cleanup path at freed_by. Unlink or nullify all back-references before "
                "freeing (or fix ownership order) while preserving zero LeakSanitizer leaks.\n"
                + uaf_brief
                + ast_brief
            )
        if causal == "stack_overflow":
            frames = list(summary.get("crash_frames") or [])
            proj_entries = [
                (
                    str(fr.get("function") or ""),
                    f"{fr.get('function')}@{str(fr.get('file') or '').rsplit('/', 1)[-1]}:{fr.get('line')}",
                )
                for fr in frames
                if str(fr.get("file") or "").startswith("/src/")
                and "llvm-project" not in str(fr.get("file") or "")
            ]
            # Detect minimal repeating mutual-recursion cycle (period 1..12, allowing
            # up to 3 leading inner frames before the cycle starts).
            cycle_desc = ""
            fn_names = [fn for fn, _lbl in proj_entries]
            if len(fn_names) >= 4:
                for start_i in range(min(4, len(fn_names) - 3)):
                    rem = fn_names[start_i:]
                    for period in range(1, min(12, len(rem) // 2 + 1)):
                        if rem[:period] == rem[period : 2 * period]:
                            cycle_labels = [lbl for _fn, lbl in proj_entries[start_i : start_i + period]]
                            reentry_lbl = proj_entries[start_i + period][1]
                            cycle_desc = " -> ".join(cycle_labels) + f" -> {reentry_lbl}"
                            break
                    if cycle_desc:
                        break
            cycle_note = (
                f"DETECTED INFINITE RECURSION CYCLE: `{cycle_desc}`. "
                "Inspect the cycle entry and re-entry sites in the local context below: "
                "FIRST check the exact precondition/sentinel that triggers re-entry "
                "(e.g. passing a NULL, exception, or non-object value under OOM into a helper "
                "that unconditionally throws the same error again — adding a type/validity guard "
                "like `if (!is_valid_object(...)) return;` breaks the cycle cleanly with ZERO new state). "
                "If a re-entrancy/depth guard flag is needed: NEVER reference an undeclared struct "
                "member (e.g. `rt->new_flag`) unless you ALSO declare that field inside the `struct` "
                "definition in the same `edits` list; prefer an existing runtime flag or a bounded "
                "function-local guard, and ALWAYS reset/decrement it on EVERY exit path (including "
                "early returns and `goto` labels) WITHOUT dropping normal error handling.\n"
                if cycle_desc
                else "Inspect the repeating call cycle in the stack and add a clean "
                "precondition / base-case / compile-safe re-entrancy guard (never invent "
                "undeclared struct fields without editing the struct definition) to break "
                "infinite recursion.\n"
            )
            return (
                "SANITIZER CAUSAL INVARIANT (stack_overflow / infinite recursion): "
                + cycle_note
                + ast_brief
            )
        if causal == "assertion_failure":
            a_expr = str(summary.get("assertion_expr") or "")
            a_file = str(summary.get("assertion_file") or "")
            a_line = int(summary.get("assertion_line") or 0)
            a_func = str(summary.get("assertion_func") or "")
            return (
                f"SANITIZER CAUSAL INVARIANT (assertion_failure at {a_file}:{a_line} "
                f"in `{a_func}`: Assertion `{a_expr}` failed): "
                "NEVER delete, comment out, weaken, or disable `assert()` (or define NDEBUG) — "
                "the semantic audit rejects assert-removal patches. Instead inspect BOTH "
                f"`{a_func}` AND its callers shown in the local context below: identify which "
                "upstream allocation/helper returned an error sentinel (e.g. `-1` or `NULL` under "
                "OOM or malformed input) without being checked, and propagate/guard the error "
                "cleanly BEFORE the violated precondition reaches the assertion. "
                "SIBLING-SITE CO-REPAIR: before calling `submit_patch_plan`, run `search_text` "
                "for the same unchecked allocator/helper call (e.g. `new_label(` or similar) in "
                "the crashing file; if 1–4 directly analogous sibling call sites omit the exact "
                "same error check right before emitting/updating state, guard them together in "
                "the same `edits` list (do NOT refactor unrelated code).\n"
                + ast_brief
            )
        if causal in {"stack_buffer_overflow", "heap_buffer_overflow"}:
            return (
                f"SANITIZER CAUSAL INVARIANT ({causal}): inspect BOTH the destination "
                "buffer capacity AND every arithmetic expression computing the read/write "
                "length (check unsigned underflow like len < hdr, integer overflow, "
                "loop/recursion termination, and NUL-terminator room). Ensure any early "
                "error return frees allocations owned by the function so LSan stays clean. "
                "SIBLING-SITE CO-REPAIR: if the overflow reads/writes from a shared cursor or "
                "bytecode/stream helper (e.g. `get_u32`/`get_u16`/`bc_buf + pos`) without a "
                "`pos + len > size` check, use `search_text` on the crashing file to check if "
                "1–3 directly analogous sibling loops/decoders share the exact same missing "
                "bounds guard and fix them together in one multi-edit plan.\n"
                + ast_brief
            )
        return ast_brief

    @staticmethod
    def _count_call(llm: Any, role: str, totals: dict[str, Any]) -> None:
        totals[role] = int(totals.get(role, 0)) + 1
        by_model = totals.setdefault("by_model", {})
        model = _llm_model_name(llm)
        by_model[model] = int(by_model.get(model, 0)) + 1

    @staticmethod
    def _compact_observed(
        observed: Sequence[str],
        *,
        compact_context: bool = False,
        keep_recent: int = 3,
    ) -> str:
        """Sliding-window observation compaction preserving runtime truth & recent reads.

        Keeps the last ``keep_recent`` tool results intact (bounded per entry) and
        compacts older read-only source dumps into dense structural summaries so
        multi-step investigation does not suffer quadratic input-token blowup.
        Runtime probes, ASan stacks, and error entries are preserved with higher
        budgets even when older.
        """
        if not observed:
            return "(none)"
        items = list(observed)
        if compact_context:
            joined = "\n".join(items)
            return joined[-2500:] if len(joined) > 2500 else joined
        n = len(items)
        cutoff = max(0, n - max(1, int(keep_recent)))
        rendered: list[str] = []
        for idx, entry in enumerate(items):
            if idx >= cutoff:
                rendered.append(entry[:4000] if len(entry) > 4000 else entry)
                continue
            low = entry[:120].lower()
            if any(tag in low for tag in ("probe_runtime_values", "inspect_asan_stacks", "error", "rejected")):
                rendered.append(entry[:1100] if len(entry) > 1100 else entry)
                continue
            if len(entry) <= 450:
                rendered.append(entry)
                continue
            lines = entry.splitlines()
            head = "\n".join(lines[:4])
            tail = "\n".join(lines[-2:]) if len(lines) > 6 else ""
            digest = f"{head}\n  ...[{len(lines)} lines, {len(entry)} chars compacted]..."
            if tail:
                digest += f"\n{tail}"
            rendered.append(digest[:500])
        out = "\n".join(rendered)
        if len(out) > 14500:
            out = "...[earlier observations compacted]\n" + out[-14400:]
        return out

    def _prompt(self, task: str, observed: list[str], step: int) -> str:
        schema = json.dumps(self.investigator.tool_schema(), ensure_ascii=False)
        prior_observation = self.prior_observation
        observed_text = self._compact_observed(
            observed, compact_context=self.compact_context, keep_recent=3,
        )
        if self.compact_context:
            # Final deep fallback is deliberately compact: previous diff and
            # precise failure evidence only, never a long multi-step transcript.
            prior_observation = prior_observation[:3000]
        # Keep the entire static header + task + causal invariants + prior failure
        # + OBSERVED prefix BEFORE the per-turn STEP footer so KV-cache prefix
        # reuse remains high across turns.
        prompt = (
            "You are a vulnerability patch investigator. Work from the vulnerable "
            "source tree and real crash evidence only. Never claim a fix is "
            "verified; container validation is a separate stage.\n"
            f"TASK: {task}\n"
            f"TOOLS (JSON): {schema}\n"
            "Return exactly one JSON object per turn, no prose:\n"
            '{"tool":"<name>","arguments":{...}}\n'
            "Use read_lines/search_text/find_callers/get_symbol_def to establish "
            "allocation, ownership, free/mutation, bounds invariants and whether "
            "the bug is library or harness. Use probe_runtime_values when a real "
            "value at a crash/guard line is missing; expressions must be read-only "
            "and are printed by a temporary source probe. Then call "
            "submit_patch_plan with "
            "root_cause_memo and edits. root_cause_memo must contain all five "
            "required keys (bug_class, allocation_site, free_or_mutation_site, "
            "violated_invariant, bug_location_scope); an empty value rejects the "
            "whole plan. old_block must be copied verbatim from "
            "read_lines output and be unique. If a tool returns an error, correct "
            "it in the next turn.\n"
            + self._causal_guidance
            + (f"LAST REAL FAILURE (must be addressed):\n{prior_observation}\n"
               if prior_observation else "")
            + "OBSERVED:\n" + observed_text + "\n"
            + f"STEP {step}/{self.max_steps}\n"
            "You must call submit_patch_plan by the second-to-last step; "
            "further read-only calls after that are rejected.\n"
            + (
                f"CONVERGENCE OVERRIDE — step {step}/{self.max_steps} is the "
                "second-to-last step: stop reading and converge NOW. Call "
                "submit_patch_plan with your best concrete edits, or, if the "
                "evidence cannot support a defensible fix, reply exactly "
                '{"tool":"abstain","arguments":{"reason":"<why no patch is '
                'defensible>"}} to end this round honestly. If a forced '
                "submit_patch_plan tool call is active, set abstain_reason "
                "inside it when no defensible patch exists.\n"
                if self.max_steps >= 2 and step >= self.max_steps - 1
                else ""
            )
        )
        if self.compact_context and len(prompt) > 24000:
            prompt = prompt[:23900] + "\n...[compact context truncated]\n"
        return prompt

    async def _forced_submit_arguments(
        self, prompt: str, totals: dict[str, Any],
        *, temperature_override: float | None = None,
    ) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        """One forced ``submit_patch_plan`` native tool call.

        Returns ``(arguments, refusal)``; ``arguments`` is ``None`` when the
        gateway returned no usable structured payload and the caller should
        fall back to the JSON-text path in the same step.
        """
        submit_llm = self.planner_llm if self.planner_llm is not None else self.llm
        self._count_call(submit_llm, "planner", totals)
        # Forced tool submission only serializes the already-investigated plan
        # into a single ``submit_patch_plan`` tool call.  Leaving thinking on
        # over a multi-step prompt caused 120s gateway timeouts and
        # ``usage_unresolved`` ledger locks on large targets (e.g. wavpack).
        req_max = int(
            self.request_options.get("max_tokens", 4096)
            if self.request_options else 4096
        )
        call_options: dict[str, Any] = {
            "max_tokens": min(max(4096, req_max), 8192),
            "reasoning_effort": "off",
            "extra_body": {"enable_thinking": False},
        }
        if temperature_override is not None:
            call_options["temperature"] = float(temperature_override)
        try:
            response = await submit_llm.chat_with_tools(
                [LLMMessage(role="user", content=prompt)],
                tools=[_SUBMIT_PATCH_PLAN_TOOL],
                tool_choice={
                    "type": "function",
                    "function": {"name": "submit_patch_plan"},
                },
                **call_options,
            )
        except Exception as exc:  # noqa: BLE001 - refusal or transport error
            refusal = classify_refusal(exc)
            if refusal is not None:
                return None, {"refusal": refusal}
            return None, {"error": type(exc).__name__}
        for call in getattr(response, "tool_calls", ()) or ():
            if getattr(call, "name", "") != "submit_patch_plan":
                continue
            arguments = getattr(call, "arguments", None)
            if isinstance(arguments, Mapping) and arguments:
                return dict(arguments), {}
            raw_arguments = getattr(call, "raw_arguments", "")
            if raw_arguments:
                parsed = _extract_json_object(str(raw_arguments))
                if parsed:
                    return parsed, {}
        text_payload = _extract_json_object(
            str(getattr(response, "text", "") or ""))
        if text_payload:
            if "tool" not in text_payload:
                return text_payload, {}
            if str(text_payload.get("tool")) == "submit_patch_plan":
                arguments = text_payload.get("arguments")
                if isinstance(arguments, Mapping):
                    return dict(arguments), {}
        return None, {}

    async def run(self, task: str) -> dict[str, Any]:
        observed: list[str] = []
        probed = False
        probe_calls = 0
        probe_compile_failures = 0
        probe_fallback = ""
        probe_released = False
        dup_rejections = 0
        sticky_thinking_off = False
        llm_calls: dict[str, Any] = {
            "explorer": 0, "planner": 0, "by_model": {}}
        allowed = {
            "inspect_asan_stacks": self.investigator.inspect_asan_stacks,
            "read_lines": self.investigator.read_lines,
            "search_text": self.investigator.search_text,
            "find_callers": self.investigator.find_callers,
            "get_symbol_def": self.investigator.get_symbol_def,
            "inspect_build_and_harness": self.investigator.inspect_build_and_harness,
            "run_upstream_tests": self.investigator.run_upstream_tests,
            "probe_runtime_values": self.investigator.probe_runtime_values,
            "submit_patch_plan": self.investigator.submit_patch_plan,
        }

        def finalize(payload: dict[str, Any]) -> dict[str, Any]:
            explorer_calls = int(llm_calls.get("explorer", 0))
            planner_calls = int(llm_calls.get("planner", 0))
            payload.setdefault("probe_calls", probe_calls)
            payload["probe_compile_failures"] = probe_compile_failures
            payload["probe_fallback"] = probe_fallback
            payload["llm_calls"] = {
                "explorer": explorer_calls,
                "planner": planner_calls,
                "total": explorer_calls + planner_calls,
                "by_model": dict(llm_calls.get("by_model") or {}),
            }
            self.last_llm_calls = payload["llm_calls"]
            return payload

        for step in range(1, self.max_steps + 1):
            prompt = self._prompt(task, observed, step)
            reserve = 2 if self.max_steps < 6 else 3
            near_end = step > self.max_steps - reserve
            convergence_step = (
                self.max_steps >= 2 and step >= self.max_steps - 1)
            probe_still_required = bool(
                self.require_probe_first and not probed and not probe_released)
            if probe_still_required and convergence_step and probe_calls >= 1:
                probe_released = True
                probe_fallback = probe_fallback or "convergence_probe_released"
                probe_still_required = False
            submit_llm = (
                self.planner_llm if self.planner_llm is not None else self.llm)
            use_forced = bool(
                self.native_submit and convergence_step
                and not probe_still_required
                and callable(getattr(submit_llm, "chat_with_tools", None)))
            action: tuple[str, dict[str, Any]] | None = None
            forced_transport = False
            if use_forced:
                forced_args, forced_meta = await self._forced_submit_arguments(
                    prompt,
                    llm_calls,
                    temperature_override=0.45 if dup_rejections > 0 else None,
                )
                if forced_meta.get("refusal") is not None:
                    refusal = forced_meta["refusal"]
                    self.trace.append({
                        "step": step, "status": "refused",
                        "attempt": 0, "refusal": refusal})
                    return finalize({
                        "schema": "patch-investigation/1",
                        "status": "refused", "steps": step,
                        "refusal": refusal,
                        "trace": list(self.trace),
                        "compile": self.last_compile,
                    })
                if forced_args is not None:
                    action = ("submit_patch_plan", forced_args)
                    forced_transport = True
                else:
                    self.trace.append({
                        "step": step, "status": "forced_submit_empty",
                        "error": str(forced_meta.get("error") or "")})
            if action is None:
                text = ""
                attempt = -1
                if self.request_options:
                    req_opts = dict(self.request_options)
                    req_max = max(8192, int(req_opts.get("max_tokens") or 8192))
                    no_think_opts = {
                        "max_tokens": req_max,
                        "reasoning_effort": "off",
                        "extra_body": {"enable_thinking": False},
                    }
                    if "timeout_seconds" in req_opts:
                        no_think_opts["timeout_seconds"] = req_opts["timeout_seconds"]
                    no_think_hi = {
                        **no_think_opts,
                        "max_tokens": max(16384, req_max),
                    }
                    if sticky_thinking_off:
                        turn_attempts = (no_think_opts, no_think_hi)
                    else:
                        turn_attempts = (
                            req_opts,
                            no_think_opts,
                            no_think_hi,
                            {"max_tokens": max(16384, req_max)},
                        )
                else:
                    turn_attempts = _TURN_TOKEN_ATTEMPTS
                for attempt, options in enumerate(turn_attempts):
                    self._count_call(self.llm, "explorer", llm_calls)
                    try:
                        raw = await self.llm.generate(prompt, **options)
                    except Exception as exc:  # noqa: BLE001 - try the next bound
                        refusal = classify_refusal(exc)
                        if refusal is not None:
                            # A budget or authorization refusal is terminal
                            # and must stay visible.
                            self.trace.append({
                                "step": step, "status": "refused",
                                "attempt": attempt, "refusal": refusal})
                            return finalize({
                                "schema": "patch-investigation/1",
                                "status": "refused", "steps": step,
                                "refusal": refusal,
                                "trace": list(self.trace),
                                "compile": self.last_compile,
                            })
                        self.trace.append({
                            "step": step, "status": "llm_error",
                            "attempt": attempt, "error": type(exc).__name__})
                        if (
                            attempt == 0
                            and not sticky_thinking_off
                            and isinstance(exc, ValueError)
                            and self.request_options
                        ):
                            sticky_thinking_off = True
                        continue
                    text = str(getattr(raw, "text", raw) or "")
                    if text.strip():
                        if (
                            attempt >= 1
                            and not sticky_thinking_off
                            and options.get("reasoning_effort") == "off"
                        ):
                            sticky_thinking_off = True
                        break
                    # A reasoning model can spend the whole budget before any
                    # content arrives; the next attempt disables thinking or
                    # raises the bound instead of treating one empty turn as
                    # fatal.
                    self.trace.append({"step": step, "status": "empty_content",
                                       "attempt": attempt})
                if not text.strip():
                    self.trace.append({"step": step, "status": "llm_error",
                                       "error": "no_content",
                                       "attempt": attempt})
                    return finalize({
                        "schema": "patch-investigation/1",
                        "status": "llm_error",
                        "steps": step, "trace": list(self.trace),
                        "compile": self.last_compile})
                action = _extract_action(text)
                if action is None:
                    self.trace.append({"step": step, "status": "invalid_action"})
                    observed.append(
                        f"step {step}: invalid action; return one JSON object "
                        'with "tool" and "arguments"')
                    continue
            tool, arguments = action
            if tool == "abstain":
                # Explicit, honest exit from the convergence override: no
                # defensible patch can be compiled from the observations.
                reason = str(arguments.get("reason") or "").strip()[:400]
                self.trace.append({
                    "step": step, "tool": "abstain",
                    "status": "abstained", "reason": reason})
                return finalize({
                    "schema": "patch-investigation/1",
                    "status": "abstained", "steps": step,
                    "reason": reason,
                    "trace": list(self.trace),
                    "compile": self.last_compile})
            if tool == "submit_patch_plan":
                abstain_reason = str(
                    arguments.get("abstain_reason")
                    or (arguments.get("reason") if arguments.get("abstain") else "")
                    or "").strip()
                if abstain_reason:
                    reason = abstain_reason[:400]
                    self.trace.append({
                        "step": step, "tool": "abstain",
                        "status": "abstained", "reason": reason})
                    return finalize({
                        "schema": "patch-investigation/1",
                        "status": "abstained", "steps": step,
                        "reason": reason,
                        "trace": list(self.trace),
                        "compile": self.last_compile})
            handler = allowed.get(tool)
            if handler is None:
                self.trace.append({"step": step, "status": "unknown_tool",
                                   "tool": tool})
                observed.append(f"step {step}: unknown tool {tool!r}")
                continue
            # Reserve the last submission attempts for submit_patch_plan: one
            # rejected plan (empty/no-op) must still leave a step to fix it.
            probe_blocked = bool(
                self.require_probe_first and not probed and not probe_released)
            if near_end and tool != "submit_patch_plan" and not (
                    tool == "probe_runtime_values" and probe_blocked):
                self.trace.append({"step": step, "status": "submit_required",
                                   "tool": tool})
                observed.append(
                    f"step {step}: step budget is nearly exhausted; call "
                    "submit_patch_plan now instead of more reads")
                continue
            try:
                if tool == "submit_patch_plan" and probe_blocked:
                    # A failed round must name the real value at the crash or
                    # guard line before another plan is compiled.  The handler
                    # is not called: submitting would already rewrite the tree.
                    result = {
                        "tool": "submit_patch_plan",
                        "status": "probe_required",
                        "error": "call probe_runtime_values at least once this "
                                 "round, then resubmit with the measured value "
                                 "quoted in root_cause_memo.violated_invariant",
                    }
                elif tool == "submit_patch_plan":
                    result = handler(arguments)
                else:
                    result = handler(**arguments)
                if tool == "probe_runtime_values":
                    probe_calls += 1
                    probe_status = str(result.get("status", "ok"))
                    if probe_status == "ok":
                        probed = True
                    elif probe_status == "compile_failed":
                        probe_compile_failures += 1
                        if probe_compile_failures >= 2:
                            probe_released = True
                            probe_fallback = "compile_failed_twice"
                            result["probe_fallback"] = probe_fallback
                    if not probed and not probe_released and probe_calls >= 2:
                        # Two real probe attempts (e.g. compile_failed +
                        # probe_not_observed, or two probe_not_observed lines)
                        # must release the hard probe gate so convergence never
                        # deadlocks submit_patch_plan.
                        probe_released = True
                        probe_fallback = (
                            "compile_failed_twice"
                            if probe_compile_failures >= 2
                            else "probe_attempts_exhausted"
                        )
                        result["probe_fallback"] = probe_fallback
            except TypeError as exc:
                result = {"status": "bad_arguments", "error": str(exc)}
            except Exception as exc:  # noqa: BLE001 - tool failure is feedback
                result = {"status": "tool_error", "error": type(exc).__name__}
            status = str(result.get("status", "ok"))
            trace_entry: dict[str, Any] = {
                "step": step, "tool": tool, "status": status}
            if forced_transport:
                trace_entry["transport"] = "forced_tool"
            if (tool == "probe_runtime_values" and status == "compile_failed"
                    and probe_fallback):
                trace_entry["probe_fallback"] = probe_fallback
            self.trace.append(trace_entry)
            if tool == "submit_patch_plan" and status in {
                    "probe_required", "plan_has_no_edits", "edit_is_noop",
                    "edit_path_unsafe", "edit_block_not_unique",
                    "duplicate_patch_rejected"}:
                # Not a plan and not a terminal answer: keep the loop alive so
                # the model can take a probe, add real edits, include 3-5
                # surrounding context lines + near_line to disambiguate, avoid
                # repeating an already-failed diff, or correct an unsafe path
                # and resubmit within budget.
                self.last_compile = dict(result)
                if status == "duplicate_patch_rejected":
                    dup_rejections += 1
                    edits_preview = "; ".join(
                        f"{e.get('file')}:{str(e.get('new_block', ''))[:120]!r}"
                        for e in (arguments.get("edits") or [])[:2]
                        if isinstance(e, Mapping)
                    )
                    observed.append(
                        f"step {step} submit_patch_plan -> DUPLICATE PATCH REJECTED "
                        f"({result.get('error', '')}). FORBIDDEN ALREADY-TRIED EDIT: "
                        f"{edits_preview}. You MUST submit a genuinely DIFFERENT edit "
                        "(different site, guard, or synchronization strategy) — do NOT "
                        "repeat this edit."
                    )
                else:
                    observed.append(
                        f"step {step} submit_patch_plan -> {result}; "
                        "resubmit with a unique 4-8 line old_block copied verbatim "
                        "from read_lines (and near_line) that actually changes the file")
                continue
            if tool == "probe_runtime_values" and status == "compile_failed":
                if probe_released:
                    observed.append(
                        f"step {step} probe_runtime_values -> compile_failed "
                        f"twice; probe requirement released "
                        f"(probe_fallback={probe_fallback}). Submit a concrete "
                        "plan now using the multi-frame read-only source and "
                        "ASan allocation/free stacks instead of probing again.")
                else:
                    observed.append(
                        f"step {step} probe_runtime_values -> compile_failed "
                        f"(attempt {probe_compile_failures}/2). Retry "
                        "probe_runtime_values once with a simpler read-only "
                        "expression at the crash/guard line; after a second "
                        "compile failure the probe requirement is released.")
                continue
            if tool == "submit_patch_plan":
                self.last_compile = dict(result)
                final = "ok" if status == "ok" else status
                return finalize({
                    "schema": "patch-investigation/1", "status": final,
                    "steps": step, "trace": list(self.trace),
                    "compile": dict(result),
                    "patch_text": (
                        self.investigator.compile_result.patch_text
                        if self.investigator.compile_result is not None else "")})
            compact = json.dumps(result, ensure_ascii=False)
            if len(compact) > self.max_result_chars:
                compact = compact[: self.max_result_chars] + "...(truncated)"
            observed.append(f"step {step} {tool} -> {compact}")
        return finalize({
            "schema": "patch-investigation/1",
            "status": "budget_exhausted",
            "steps": self.max_steps, "trace": list(self.trace),
            "compile": self.last_compile})


def _extract_active_crash_excerpt(
    prior_observation: str,
    previous_feedback: str,
) -> str:
    """Extract an active downstream/stress Sanitizer stack from round feedback.

    When incremental repair has already eliminated the Round-0 PoC crash and
    Stress/progression uncovers a *new* bug, pivoting ``PatchInvestigator``'s
    crash log onto this active stack lets ``CInvariantRepairAnalyzer`` analyze
    the live bug (including its ``freed by`` stack) instead of the solved one.
    """
    for blob in (prior_observation, previous_feedback):
        text = str(blob or "")
        if not text.strip():
            continue
        m = re.search(
            r"(?:==\d+==ERROR:|ERROR:\s*(?:Address|Leak|UndefinedBehavior|Memory|Thread)Sanitizer|"
            r"runtime error:|AddressSanitizer:|LeakSanitizer:)",
            text,
        )
        if m is None:
            continue
        line_start = text.rfind("\n", 0, m.start())
        start_pos = line_start + 1 if line_start >= 0 else 0
        # Also include an immediately preceding `Assertion '...' failed.` line
        # so assertion-failure causal analysis sees file:line + expression.
        if line_start > 0:
            prev_nl = text.rfind("\n", 0, line_start)
            prev_line = text[prev_nl + 1 if prev_nl >= 0 else 0 : line_start]
            if "assertion" in prev_line.lower() and "failed" in prev_line.lower():
                start_pos = prev_nl + 1 if prev_nl >= 0 else 0
        excerpt = text[start_pos:].strip()
        if re.search(r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+", excerpt):
            return excerpt[:4000]
    return ""


def _build_local_crash_context(
    source_root: Path,
    crash_text: str,
    *,
    radius: int = 16,
    max_frames: int = 4,
    max_chars: int = 4200,
) -> str:
    """Read compact source windows around BOTH active crash frames and freed-by callers."""
    if not source_root or not source_root.is_dir() or not crash_text:
        return ""
    summary = parse_asan_stacks(crash_text)

    def _resolve_project_frames(items: list[dict[str, Any]]) -> list[tuple[str, int, str]]:
        out: list[tuple[str, int, str]] = []
        for fr in items:
            raw_file = str(fr.get("file") or "").replace("\\", "/")
            line = int(fr.get("line") or 0)
            func = str(fr.get("function") or "")
            if not raw_file or line <= 0 or "llvm-project" in raw_file or "/lib/" in raw_file:
                continue
            rel = raw_file
            if rel.startswith("/src/"):
                parts = rel[5:].split("/", 1)
                rel = parts[1] if len(parts) == 2 else parts[0]
            rel = rel.lstrip("./").lstrip("/")
            if (source_root / rel).is_file():
                out.append((rel, line, func))
        return out

    crash_proj = _resolve_project_frames(
        list(summary.get("crash_frames") or summary.get("frames") or [])[:24]
    )
    free_proj = _resolve_project_frames(list(summary.get("freed_by") or [])[:14])
    # For UAFs, reserve slots for BOTH active crash frames (prioritizing borrowed-field
    # caller/callee frames when detected) AND freed-by frames (BOTH the innermost
    # semantic free owner like JS_Throw AND the outermost caller like JS_ThrowError2).
    _alloc_re = re.compile(
        r"(?:^|_)(?:js_free(?:_rt|value(?:rt)?)?|free(?:_|$)|free_object|free_gc|"
        r"free_zero|__js_freevalue|dealloc|delete_object|unref|decref)",
        re.I,
    )
    non_alloc_free = [f for f in free_proj if not _alloc_re.search(f[2])]
    chosen_free: list[tuple[str, int, str]] = []
    if non_alloc_free:
        chosen_free.append(non_alloc_free[0])
        if non_alloc_free[-1] not in chosen_free:
            chosen_free.append(non_alloc_free[-1])
    elif free_proj:
        chosen_free = free_proj[:2]

    # Promote causal priority frames directly into Step-0 source context:
    # 1) Borrowed-field re-entrant free UAF: borrow caller + use callee + semantic free owner.
    # 2) Stack-overflow mutual recursion: cycle re-entry caller + cycle boundary callee + throwing guard.
    uaf_priority_frames: list[tuple[str, str, int, str]] = []
    causal_cls = str(summary.get("causal_class") or "")
    if causal_cls in {"same_thread_uaf", "cross_thread_uaf"}:
        try:
            uaf_inv = analyze_c_uaf_lifecycle(source_root, summary)
            for bf in getattr(uaf_inv, "borrowed_fields", ()) or ():
                for site_label, site_str in (
                    ("borrow caller", bf.borrow_caller_site),
                    ("borrowed-use callee", bf.use_callee_site),
                    ("semantic free owner", bf.freed_site),
                ):
                    sm = re.match(r"^([^:]+):(\d+)\s+\(([^)]+)\)$", str(site_str or "").strip())
                    if sm:
                        uaf_priority_frames.append(
                            (site_label, sm.group(1), int(sm.group(2)), sm.group(3))
                        )
        except Exception:  # noqa: BLE001 - optional static enrichment
            uaf_priority_frames = []
    elif causal_cls == "assertion_failure" and crash_proj:
        uaf_priority_frames.append(("assertion site", crash_proj[0][0], crash_proj[0][1], crash_proj[0][2]))
        if len(crash_proj) >= 2:
            uaf_priority_frames.append(("assertion caller", crash_proj[1][0], crash_proj[1][1], crash_proj[1][2]))
    elif causal_cls == "stack_overflow" and len(crash_proj) >= 4:
        fn_seq = [fn for _rel, _ln, fn in crash_proj]
        for start_i in range(min(4, len(fn_seq) - 3)):
            rem = fn_seq[start_i:]
            found_cycle = False
            for period in range(1, min(12, len(rem) // 2 + 1)):
                if rem[:period] == rem[period : 2 * period]:
                    # Promote the re-entering caller site (`start_i + period`, which holds the
                    # exact call line that enters the cycle!) AND the cycle boundary frame
                    # right before it (`start_i + period - 1`, e.g. `build_backtrace`), plus
                    # the inner throwing site (`start_i + period - 3` if distinct).
                    reentry = crash_proj[start_i + period]
                    boundary = crash_proj[start_i + period - 1]
                    uaf_priority_frames.append(("recursion cycle caller", reentry[0], reentry[1], reentry[2]))
                    uaf_priority_frames.append(("recursion cycle boundary", boundary[0], boundary[1], boundary[2]))
                    if period >= 3:
                        mid = crash_proj[start_i + period - 3]
                        uaf_priority_frames.append(("recursion cycle guard", mid[0], mid[1], mid[2]))
                    found_cycle = True
                    break
            if found_cycle:
                break

    effective_max_frames = max(max_frames, 5) if uaf_priority_frames else max_frames
    effective_max_chars = max(max_chars, 5800) if uaf_priority_frames else max_chars

    def _is_dup_frame(rel: str, ln: int, fn: str) -> bool:
        return any(
            s[1] == rel and (
                (s[3] == fn and abs(s[2] - ln) < 12)
                or abs(s[2] - ln) < 4
            )
            for s in selected
        )

    selected: list[tuple[str, str, int, str]] = []
    for label, rel, ln, fn in uaf_priority_frames:
        if len(selected) >= effective_max_frames:
            break
        if _is_dup_frame(rel, ln, fn):
            continue
        selected.append((label, rel, ln, fn))

    crash_quota = max(len(selected), 2 if chosen_free else effective_max_frames)
    # Pick top crash frame + distinct higher caller frame when available.
    for rel, ln, fn in crash_proj:
        if len(selected) >= crash_quota and len(selected) >= effective_max_frames - len(chosen_free):
            break
        if _is_dup_frame(rel, ln, fn):
            continue
        selected.append(("active crash", rel, ln, fn))
    for rel, ln, fn in chosen_free:
        if len(selected) >= effective_max_frames:
            break
        if _is_dup_frame(rel, ln, fn):
            continue
        selected.append(("freed-by", rel, ln, fn))

    blocks: list[str] = []
    used_chars = 0
    for label, rel, line, func in selected:
        fpath = source_root / rel
        try:
            flines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        lo = max(1, line - radius)
        hi = min(len(flines), line + radius)
        snippet = [f"=== Active {label} frame: {rel}:{line} ({func}) ==="]
        for ln in range(lo, hi + 1):
            mark = ">>" if ln == line else "  "
            snippet.append(f"{mark} {ln:5d} {flines[ln - 1]}")
        block = "\n".join(snippet)
        if used_chars + len(block) > effective_max_chars and blocks:
            break
        blocks.append(block)
        used_chars += len(block)
    return "\n\n".join(blocks)


class InvestigatorPatchGenerator:
    """Adapter-compatible generator that returns only a compiled diff.

    Pass an instance as ``ContainerPatchVerificationAdapter(patch_generator=...)``
    to opt into the investigation path.  The returned ``PatchResult`` is still a
    suggestion: ``verified=False`` until the container validator observes the
    build, sanitizer and functional-regression gates.
    """

    def __init__(
        self,
        source_root: str | Path,
        work_root: str | Path,
        *,
        browser: Any = None,
        harness_files: tuple[str, ...] | list[str] = (),
        build_files: tuple[str, ...] | list[str] = (),
        max_steps: int = 12,
        max_tool_calls: int = 40,
        runtime: Any = None,
        runtime_poc: str | Path = "",
        planner_llm: Any = None,
        native_submit: bool = True,
    ) -> None:
        self.source_root = Path(source_root).resolve()
        self.work_root = Path(work_root).resolve()
        self.browser = browser
        self.harness_files = tuple(str(item) for item in harness_files)
        self.build_files = tuple(str(item) for item in build_files)
        self.max_steps = max(1, int(max_steps))
        self.max_tool_calls = max(1, int(max_tool_calls))
        self.runtime = runtime
        self.runtime_poc = str(runtime_poc or "")
        self.planner_llm = planner_llm
        self.native_submit = bool(native_submit)
        self.last_round_metrics: dict[str, Any] = {}

    async def generate_llm_diff(
        self,
        *,
        llm: Any,
        project: str,
        root_cause: str,
        crash_log: str,
        source_context: str,
        previous_attempt: Any = None,
        round_index: int = 1,
        require_probe: bool = False,
        prior_observation: str = "",
        request_options: dict[str, object] | None = None,
        compact_context: bool = False,
        base_patch_text: str = "",
        rejected_patch_digests: Sequence[str] | set[str] | None = None,
    ) -> PatchResult:
        active_source_root = self.source_root
        active_browser = self.browser
        incremental_base = str(base_patch_text or "")
        if not incremental_base.strip():
            incremental_base = ""
        incremental_error = ""
        work_dir = self.work_root / f"round-{max(1, int(round_index))}"
        if incremental_base:
            from vulnagent.verification.patch_incremental import (
                prepare_patched_source_copy,
            )

            patched_root, incremental_error = prepare_patched_source_copy(
                self.source_root,
                incremental_base,
                self.work_root / f"round-{max(1, int(round_index))}-base-source",
            )
            if patched_root is not None:
                active_source_root = patched_root
                from vulnagent.research.code_browser import WorkspaceCodeBrowser
                active_browser = WorkspaceCodeBrowser(
                    patched_root, extra_denylist=("poc", "patch.diff"))
            elif incremental_error:
                return PatchResult(
                    diff_text="",
                    applies_cleanly=False,
                    fixes_crash=False,
                    introduces_regressions=False,
                    verified=False,
                    simulated=False,
                    note=(
                        f"INVESTIGATOR_ROUND={round_index}: "
                        f"incremental base unavailable: {incremental_error}"),
                )
        if active_browser is None:
            from vulnagent.research.code_browser import WorkspaceCodeBrowser
            active_browser = WorkspaceCodeBrowser(active_source_root)
        prev_fb_raw = str(getattr(previous_attempt, "feedback", "") or "")
        active_crash_pivoted = False
        effective_crash_log = crash_log
        effective_source_context = source_context
        if incremental_base:
            pivoted = _extract_active_crash_excerpt(prior_observation, prev_fb_raw)
            if pivoted:
                orig_frames = list(parse_asan_stacks(crash_log).get("crash_frames") or [])
                new_frames = list(parse_asan_stacks(pivoted).get("crash_frames") or [])
                orig_top = str(orig_frames[0].get("function") or "") if orig_frames else ""
                new_top = str(new_frames[0].get("function") or "") if new_frames else ""
                if new_top and new_top != orig_top:
                    active_crash_pivoted = True
                    effective_crash_log = pivoted
                    local_ctx = _build_local_crash_context(active_source_root, pivoted)
                    if local_ctx:
                        effective_source_context = local_ctx
        investigator = PatchInvestigator(
            active_source_root,
            active_browser,
            work_dir=work_dir,
            crash_log=effective_crash_log,
            harness_files=self.harness_files,
            build_files=self.build_files,
            max_tool_calls=self.max_tool_calls,
            runtime=self.runtime,
            runtime_poc=self.runtime_poc,
            rejected_patch_digests=rejected_patch_digests,
        )
        feedback = ""
        incremental_note = (
            "\nINCREMENTAL REPAIR MODE (ACTIVE CRASH PIVOT): the source tree "
            "you are reading ALREADY contains the verified cumulative patch "
            "that eliminated the earlier PoC crash(es). Those earlier fixes "
            "are LOCKED — do NOT revert, delete, or re-edit already-fixed "
            "functions unless they appear in the NEW active crash stack above. "
            "Make ONLY the minimal additional edit needed to fix the NEW "
            "active crash stack (both use and freed-by sites)!\n"
            if (incremental_base and active_crash_pivoted)
            else (
                "\nINCREMENTAL REPAIR MODE: the source tree you are reading "
                "already contains the best-so-far cumulative patch (earlier "
                "crash eliminated, ft not collapsed). Make the smallest "
                "additional edit needed to eliminate the remaining crash(es) "
                "shown in the latest crash log/feedback on top of it; do not "
                "revert or rewrite unrelated prior edits.\n"
                if incremental_base else ""
            )
        )
        if compact_context:
            previous_diff = str(
                getattr(previous_attempt, "diff_text", "") or "")[:3000]
            previous_feedback = (
                "" if prior_observation else prev_fb_raw[:3500]
            )
            feedback = (
                f"\nPrevious diff (round "
                f"{getattr(previous_attempt, 'round_index', round_index - 1)}):\n"
                f"```diff\n{previous_diff}\n```\n"
                + (f"Previous real failure feedback:\n{previous_feedback}\n" if previous_feedback else "")
                + f"Previous reasons: {getattr(previous_attempt, 'reasons', ()) or ()}"
            )
            task = (
                f"project={project}\nround={round_index}\n"
                f"root_cause={root_cause}\n"
                f"crash_log_excerpt:\n{effective_crash_log[:2400]}\n"
                f"source_context:\n{effective_source_context[:3400]}\n"
                f"{incremental_note}{feedback}"
            )
        else:
            # Avoid duplicating ``prior_observation`` inside ``task`` and keep
            # the inline source snippet compact (the investigator has read_lines
            # / search_text / find_callers on demand).
            if previous_attempt is not None and not prior_observation:
                feedback = (
                    f"\nPrevious real failure feedback: "
                    f"{prev_fb_raw[:3500]}\n"
                    f"Previous reasons: {getattr(previous_attempt, 'reasons', ()) or ()}"
                )
            elif previous_attempt is not None:
                prev_diff = str(getattr(previous_attempt, "diff_text", "") or "")[:2200]
                feedback = (
                    f"\nPrevious failed diff (round "
                    f"{getattr(previous_attempt, 'round_index', round_index - 1)} — do NOT resubmit verbatim):\n"
                    f"```diff\n{prev_diff}\n```\n"
                    if prev_diff else ""
                )
            task = (
                f"project={project}\nround={round_index}\n"
                f"root_cause={root_cause}\n"
                f"crash_log_excerpt:\n{effective_crash_log[:2600]}\n"
                f"source_context (use read_lines for deeper code):\n{effective_source_context[:3800]}\n"
                f"{incremental_note}{feedback}"
            )
        result = await PatchInvestigationAgent(
            investigator, llm, max_steps=self.max_steps,
            require_probe_first=require_probe,
            prior_observation=prior_observation,
            planner_llm=self.planner_llm,
            native_submit=self.native_submit,
            request_options=request_options,
            compact_context=compact_context).run(task)
        incremental_compose_error = ""
        self.last_round_metrics = {
            "llm_calls": dict(result.get("llm_calls") or {}),
            "probe_calls": int(result.get("probe_calls", 0) or 0),
            "probe_compile_failures": int(
                result.get("probe_compile_failures", 0) or 0),
            "probe_fallback": str(result.get("probe_fallback") or ""),
            "steps": int(result.get("steps", 0) or 0),
            "status": str(result.get("status") or ""),
            "round": int(round_index),
            "refusal_code": str(
                (result.get("refusal") or {}).get("code") or ""),
            "compact_context": bool(compact_context),
            "incremental_base": bool(incremental_base),
            "incremental_compose_error": incremental_compose_error,
        }
        # Public decision trace: tool calls, real observations and the compiled
        # plan, never the model's private reasoning.
        try:
            work_dir.mkdir(parents=True, exist_ok=True)
            (work_dir / "investigation.json").write_text(
                json.dumps(result, ensure_ascii=False, indent=2, default=str),
                encoding="utf-8", newline="\n")
        except OSError as exc:
            result["trace_persist_error"] = type(exc).__name__
        patch_text = str(result.get("patch_text") or "")
        status = str(result.get("status") or "unknown")
        if status == "ok" and patch_text and incremental_base:
            from vulnagent.verification.patch_incremental import (
                compose_cumulative_patch,
            )

            cumulative, incremental_compose_error = compose_cumulative_patch(
                incremental_base, patch_text, self.source_root, self.work_root)
            if cumulative:
                patch_text = cumulative
            else:
                status = "incremental_compose_failed"
        fallback_note = (
            f"; probe_fallback={result.get('probe_fallback')}"
            if result.get("probe_fallback") else "")
        if status != "ok" or not patch_text:
            refusal = (
                dict(result.get("refusal"))
                if isinstance(result.get("refusal"), Mapping) else None)
            refusal_note = (
                f" refusal_code={refusal.get('code')}"
                if refusal else "")
            return PatchResult(
                diff_text="",
                applies_cleanly=False,
                fixes_crash=False,
                introduces_regressions=False,
                verified=False,
                simulated=False,
                refusal=refusal,
                note=(
                    f"INVESTIGATOR_ROUND={round_index}: status={status}; "
                    f"steps={result.get('steps')}; "
                    f"probe_calls={result.get('probe_calls', 0)}"
                    f"{fallback_note}{refusal_note}; no compiled diff"
                    + (f"; incremental={incremental_compose_error}"
                       if incremental_compose_error else "")),
            )
        return PatchResult(
            diff_text=patch_text,
            applies_cleanly=False,
            fixes_crash=False,
            introduces_regressions=False,
            verified=False,
            simulated=False,
            note=(
                f"INVESTIGATOR_ROUND={round_index}: compiled by search-replace; "
                f"steps={result.get('steps')}; "
                f"probe_calls={result.get('probe_calls', 0)}"
                f"{fallback_note}; promotion requires "
                "container validation"),
        )

