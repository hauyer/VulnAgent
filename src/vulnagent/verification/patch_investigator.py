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
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from vulnagent.verification.patch_generator import audit_patch_semantics

__all__ = [
    "PatchEdit",
    "RootCauseMemo",
    "PatchPlan",
    "SearchReplaceCompiler",
    "PatchInvestigator",
]

_MAX_FILE_BYTES = 2_000_000
_MAX_EDITS = 20
_MAX_FRAMES = 9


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
        edits.append(PatchEdit(
            file=str(item.get("file") or ""),
            old_block=str(item.get("old_block") or ""),
            new_block=str(item.get("new_block") or ""),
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
            count = working[rel].count(old)
            if count != 1:
                return CompileResult(
                    status="edit_block_not_unique",
                    files=tuple(sorted(working)),
                    errors=(f"edit_block_not_unique:{rel}:{count}",),
                )
            working[rel] = working[rel].replace(old, new, 1)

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
    r"^\s*#(?P<index>\d+)\s+0x[0-9a-fA-F]+\s+in\s+(?P<func>\S+)\s+"
    r"(?P<file>[^:\s]+):(?P<line>\d+)(?::(?P<col>\d+))?")
_ACCESS_RE = re.compile(
    r"(?P<kind>READ|WRITE) of size (?P<size>\d+).*?"
    r"(?P<object_size>object of size \d+ bytes)?")
_ERROR_RE = re.compile(r"(?P<kind>heap-[a-z-]+|stack-[a-z-]+|global-[a-z-]+)")


def parse_asan_stacks(log: str) -> dict[str, Any]:
    """Extract crash/freed/allocated frames and the memory access descriptor."""
    lines = _norm(log).splitlines()
    access = ""
    error_kind = ""
    object_size = ""
    crash: list[dict[str, Any]] = []
    freed: list[dict[str, Any]] = []
    allocated: list[dict[str, Any]] = []
    section = "crash"
    for line in lines:
        if _ERROR_RE.search(line):
            error_kind = _ERROR_RE.search(line).group("kind")  # type: ignore[union-attr]
        match = _ACCESS_RE.search(line)
        if match:
            access = f"{match.group('kind')} of size {match.group('size')}"
            object_size = match.group("object_size") or ""
        lowered = line.strip().lower()
        if lowered.startswith("freed by"):
            section = "freed"
            continue
        if lowered.startswith("previously allocated by"):
            section = "allocated"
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
    return {
        "schema": "asan-stack-summary/1",
        "error_kind": error_kind,
        "access": access,
        "object_size": object_size,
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
    ) -> None:
        self.source_root = Path(source_root).resolve()
        self.browser = browser
        self.work_dir = Path(work_dir).resolve()
        self.crash_log = str(crash_log or "")
        self.harness_files = tuple(str(item) for item in harness_files)
        self.build_files = tuple(str(item) for item in build_files)
        self.max_tool_calls = max(1, int(max_tool_calls))
        self.tool_calls = 0
        self.compiler = SearchReplaceCompiler(self.source_root, self.work_dir)
        self.plan: PatchPlan | None = None
        self.compile_result: CompileResult | None = None
        self.trace: list[dict[str, Any]] = []

    def _count(self, tool: str) -> bool:
        self.tool_calls += 1
        self.trace.append({"tool": tool, "call": self.tool_calls})
        return self.tool_calls <= self.max_tool_calls

    def inspect_asan_stacks(self) -> dict[str, Any]:
        if not self._count("inspect_asan_stacks"):
            return {"tool": "inspect_asan_stacks", "status": "budget_exhausted"}
        return {"tool": "inspect_asan_stacks", "status": "ok",
                **parse_asan_stacks(self.crash_log)}

    def read_lines(self, path: str, start: int = 1, end: int = 120) -> dict[str, Any]:
        if not self._count("read_lines"):
            return {"tool": "read_lines", "status": "budget_exhausted"}
        result = dict(self.browser.read_lines(path, start_line=start, end_line=end))
        result["status"] = "ok" if not result.get("error") else "error"
        return result

    def search_text(self, pattern: str, path_glob: str = "") -> dict[str, Any]:
        if not self._count("search_text"):
            return {"tool": "search_text", "status": "budget_exhausted"}
        result = dict(self.browser.search_text(pattern, glob_pattern=path_glob))
        result["status"] = "ok" if not result.get("error") else "error"
        return result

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

    def submit_patch_plan(self, payload: Mapping[str, Any] | str) -> dict[str, Any]:
        if not self._count("submit_patch_plan"):
            return {"tool": "submit_patch_plan", "status": "budget_exhausted"}
        try:
            plan = _parse_plan(payload)
        except PatchInvestigationError as exc:
            return {"tool": "submit_patch_plan", "status": exc.code,
                    "errors": [exc.code], "detail": exc.detail}
        result = self.compiler.compile(plan)
        self.plan = plan
        self.compile_result = result
        return result.as_dict()

    def tool_schema(self) -> dict[str, Any]:
        """Prompt-facing description; execution stays in the methods above."""
        return {
            "inspect_asan_stacks": {},
            "read_lines": {"path": "str", "start": "int", "end": "int"},
            "search_text": {"pattern": "str", "path_glob": "str"},
            "find_callers": {"symbol": "str"},
            "get_symbol_def": {"symbol": "str"},
            "inspect_build_and_harness": {},
            "submit_patch_plan": {
                "root_cause_memo": "object",
                "edits": [{"file": "str", "old_block": "str", "new_block": "str"}],
            },
        }
