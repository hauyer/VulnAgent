"""Stage 6 driver: real Discover → Patch → Differential regress loop.

For one real ``n132/arvo`` target this script

1. reads the crash report and the crash frame's source context from the
   vulnerable image (read-only ``sed`` in a throw-away container),
2. asks a real model for a unified diff (bounded to ``--max-rounds``, each
   round conditioned on the *observed* failure text of the previous one),
3. hands the diff to :class:`ContainerPatchValidator`, which applies it inside
   the image, rebuilds with the image's own ``compile``, replays the exact PoC
   and runs the corpus regression gate,
4. writes ``summary.json`` next to the per-round logs.

Nothing is assumed: a round that fails compile or still crashes the PoC is
recorded as such and the patch never becomes "verified".

Usage (PowerShell):

    $env:PYTHONPATH='src;.'
    .\\.venv\\Scripts\\python.exe experiments\\run_patch_loop.py `
        --task arvo:395207094 --project wavpack `
        --image n132/arvo:395207094-vul --fuzzer fuzz_wavpack `
        --poc artifacts/course_delivery/CASE-17-.../evidence/poc.bin `
        --corpus artifacts/final_seal_2026-12-10/arvo_fix1/arvo-395207094/container_ws/corpus `
        --crash-log artifacts/.../reproduce.log `
        --crash-frame /src/wavpack/src/read_words.c:416 `
        --root-cause "wavpack::heap-use-after-free::get_words_lossless"
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import posixpath
import re
import subprocess
import sys
import uuid
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace

from vulnagent.settings import get_settings
from vulnagent.llm.call_context import agent_scope, run_scope, task_spend_scopes
from vulnagent.llm.refusals import classify_refusal
from vulnagent.contracts.patch_verification import PatchVerificationRequest
from vulnagent.verification.patch_port import ContainerPatchVerificationAdapter
from vulnagent.verification.patch_generator import (
    PatchDiffAttempt,
    PatchGenerator,
    build_patch_prompt,
    diff_target_path,
    reanchor_unified_diff,
)
from vulnagent.verification.patch_beam import (
    PatchBeamCandidate,
    PatchBeamEvaluation,
    StrategyBranch,
    classify_root_cause_scope,
)
from vulnagent.verification.multi_round_patch_runner import (
    MultiRoundPatchRunner,
    classify_failure_kind,
    downstream_line_progression,
    extract_crash_signature,
    ft_not_collapsed,
    is_distinct_crash_progression,
    is_ft_collapsed,
    stress_crashed_count,
    stress_is_clean,
)


def _posix(value: str) -> str:
    return str(value).replace("\\", "/")


def safe_receipt_candidate_id(task: str) -> str:
    """Normalise a CLI ``--task`` (e.g. ``arvo:1972``) into a filesystem-safe receipt ID."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", str(task or "").strip()).strip("-")
    return cleaned or "candidate"


_PLANNER_MODEL_ALIASES = {
    "fast": "deepseek-v4-flash",
    "deep": "deepseek-v4.1-flash",
}
_DEEP_PROMPT_CHAR_BUDGET = 24000
_DEEP_REQUEST_OPTIONS = {"max_tokens": 6144, "reasoning_effort": "low", "timeout_seconds": 180.0}








_DEDUP_TOKEN_RE = re.compile(r"^\s*DEDUP_TOKEN:\s*(\S+)", re.MULTILINE)










def load_diagnosis_context(
    diagnosis_path: str | Path,
    *,
    target_id: str,
) -> dict[str, object]:
    """Load and validate an AnswersDenylist-clean Stage 3 RootCauseDiagnosis."""
    from vulnagent.benchmark.leak_guard import AnswersDenylist

    path = Path(diagnosis_path).resolve()
    AnswersDenylist(()).assert_allowed(path)
    if not path.is_file():
        raise FileNotFoundError(f"diagnosis JSON not found: {path}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("diagnosis JSON root must be an object")
    entry: dict[str, object] | None = None
    if "target_id" in raw and "status" in raw:
        entry = raw
    else:
        keys = [
            target_id,
            target_id.replace(":", "_"),
            target_id.replace("_", ":"),
        ]
        for key in keys:
            candidate = raw.get(key)
            if isinstance(candidate, dict):
                entry = candidate
                break
    if entry is None:
        raise ValueError(f"target {target_id!r} not found in diagnosis JSON {path}")
    if entry.get("answers_denylist_clean") is not True:
        raise ValueError(
            f"diagnosis for {target_id!r} failed answers_denylist_clean gate"
        )
    return {
        "source_path": str(path),
        "target_id": str(entry.get("target_id") or target_id),
        "status": str(entry.get("status") or ""),
        "fuzzer_name": str(entry.get("fuzzer_name") or ""),
        "harness_file": str(entry.get("harness_file") or ""),
        "harness_symbol": str(entry.get("harness_symbol") or ""),
        "target_file": str(entry.get("target_file") or ""),
        "target_symbol": str(entry.get("target_symbol") or ""),
        "call_path": list(entry.get("call_path") or []),
        "cwe": str(entry.get("cwe") or ""),
        "failed_invariant": str(entry.get("failed_invariant") or ""),
        "affected_data": list(entry.get("affected_data") or []),
        "repair_preconditions": list(entry.get("repair_preconditions") or []),
        "answers_denylist_clean": True,
    }


def format_diagnosis_note(diagnosis: dict[str, object] | None) -> str:
    """Format a compact, factual Stage 3 diagnosis note for Round 1."""
    if not isinstance(diagnosis, dict) or not diagnosis:
        return ""
    lines = [
        "UPSTREAM ROOT-CAUSE DIAGNOSIS (AnswersDenylist-clean static callgraph):",
        f"- target={diagnosis.get('target_id')} status={diagnosis.get('status')} cwe={diagnosis.get('cwe')}",
        f"- harness={diagnosis.get('harness_file')}:{diagnosis.get('harness_symbol')}",
        f"- target_function={diagnosis.get('target_file')}:{diagnosis.get('target_symbol')}",
    ]
    call_path = diagnosis.get("call_path") or []
    if call_path:
        lines.append("- call_path=" + " -> ".join(str(x) for x in call_path[:12]))
    if diagnosis.get("failed_invariant"):
        lines.append(f"- failed_invariant={diagnosis.get('failed_invariant')}")
    affected = diagnosis.get("affected_data") or []
    if affected:
        lines.append("- affected_data=" + ", ".join(str(x) for x in affected[:10]))
    for pre in (diagnosis.get("repair_preconditions") or [])[:3]:
        lines.append(f"- precondition: {pre}")
    return "\n".join(lines) + "\n"


def resolve_model_alias(value: str) -> str:
    """Resolve a routing tier alias to the concrete gateway model name."""
    text = str(value or "").strip()
    if not text:
        return ""
    return _PLANNER_MODEL_ALIASES.get(text.lower(), text)


class _RoundLLMCounter:
    """Count model invocations for one loop round without changing behavior."""

    def __init__(self, llm: object) -> None:
        self._llm = llm
        self.calls = 0
        self.by_method: dict[str, int] = {}

    def __getattr__(self, name: str) -> object:
        return getattr(self._llm, name)

    async def generate(self, *args: object, **kwargs: object) -> object:
        self.calls += 1
        self.by_method["generate"] = self.by_method.get("generate", 0) + 1
        return await self._llm.generate(*args, **kwargs)

    async def chat_with_tools(self, *args: object, **kwargs: object) -> object:
        self.calls += 1
        self.by_method["chat_with_tools"] = (
            self.by_method.get("chat_with_tools", 0) + 1)
        return await self._llm.chat_with_tools(*args, **kwargs)


def normalize_frame_path(frame: str) -> str:
    """Collapse ``..`` inside a frame path so it can be opened for real.

    tinygltf is compiled from ``tests/fuzzer/build/../..``, so its ASan frames
    carry that prefix and plain ``awk`` fails on a directory that does not exist
    in the image even though the file does.
    """
    path, _, line = frame.rpartition(":")
    if not path:
        return frame
    return f"{posixpath.normpath(path)}:{line}"




def read_source_context(image: str, frame: str, *, radius: int = 80) -> str:
    """Return ``path:line`` ± radius from the image, crash line marked ``>>``."""
    frame = normalize_frame_path(frame)
    path, _, line_text = frame.rpartition(":")
    line = int(line_text)
    start = max(1, line - radius)
    end = line + radius
    script = (
        f"awk 'NR>={start} && NR<={end} "
        f"{{ if (NR=={line}) printf \">> %5d %s\\n\", NR, $0; "
        "else printf \"   %5d %s\\n\", NR, $0 }' "
        f"{path}"
    )
    proc = subprocess.run(
        ["docker", "run", "--pull=never", "--rm", "--network", "none",
         image, "/bin/bash", "-c", script],
        capture_output=True, text=True, errors="replace", timeout=180,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"source context extraction failed for {frame}: {proc.stderr[:400]}")
    return f"file: {path}\n{proc.stdout}"


def read_symbol_context(image: str, project: str, rel_path: str, symbol: str,
                        *, span: int = 60, line: int = 0) -> str:
    """Return the body region of ``symbol`` from the image (read-only).

    ``line`` pins the excerpt to a known offset instead of the first textual
    match: ``grep ... | head -1`` lands on the forward declaration for most C
    helpers, so the model saw a prototype while the bug sat 400 lines below and
    invented its own context lines. Every line is printed with its number, which
    is what lets a model copy the surrounding text verbatim into a hunk.
    """
    if line > 0:
        start = max(1, line - 3)
        end = line + span
        script = (
            f"cd /src/{project} 2>/dev/null || cd /src; "
            f"awk 'NR>={start} && NR<={end} "
            f"{{ if (NR=={line}) printf \">> %5d %s\\n\", NR, $0; "
            "else printf \"   %5d %s\\n\", NR, $0 }' "
            f"{rel_path}"
        )
    else:
        script = (
            f"cd /src/{project} 2>/dev/null || cd /src; "
            f"n=$(grep -n '{symbol}' {rel_path} | head -1 | cut -d: -f1); "
            f"if [ -n \"$n\" ]; then "
            f"awk -v s=\"$((n-3))\" -v e=\"$((n+{span}))\" -v t=\"$n\" "
            "'NR>=s && NR<=e { if (NR==t) printf \">> %5d %s\\n\", NR, $0; "
            "else printf \"   %5d %s\\n\", NR, $0 }' "
            f"{rel_path}; fi"
        )
    proc = subprocess.run(
        ["docker", "run", "--pull=never", "--rm", "--network", "none",
         image, "/bin/bash", "-c", script],
        capture_output=True, text=True, errors="replace", timeout=180,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return ""
    return f"file: {rel_path} (around {symbol})\n{proc.stdout}"


_FRAME_SITE_RE = re.compile(r"(/src/[^\s:()]+?\.(?:c|cc|cpp|cxx|h|hpp|go|py|rs|js|ts)):(\d+)")
_RUNTIME_MARKERS = (
    "/usr/", "/lib/", "/lib64/", "/opt/", "/src/llvm-project/",
    "compiler-rt", "libfuzzer", "libfuzzer", "sanitizer_common",
)


def extract_project_frames(
    crash_log: str,
    *,
    max_frames: int = 5,
    include_secondary_stacks: bool = True,
) -> list[str]:
    """Return ``path:line`` for crash-site callers, freed-by frames, and harness.

    A single ``#0`` frame cannot explain a buffer contract or a UAF lifecycle:
    ``jsoncpp``'s ``skipSpaces`` reads past ``end_``, and only the caller/harness
    that built that pointer pair shows where the length came from; ``wavpack``'s
    UAF requires seeing both the use frame and the ``freed by`` frame. Runtime
    frames carry no project code and are dropped before the limit is applied.
    """
    primary: list[str] = []
    secondary: list[str] = []
    harness: list[str] = []
    seen_sites: set[str] = set()
    section = "use"
    for raw in crash_log.splitlines():
        stripped = raw.strip()
        lowered_line = stripped.lower()
        if lowered_line.startswith("freed by thread"):
            section = "free"
            continue
        if lowered_line.startswith("previously allocated by thread"):
            section = "alloc"
            continue
        if not stripped.startswith("#") or " in " not in stripped:
            continue
        if any(marker in lowered_line for marker in _RUNTIME_MARKERS):
            continue
        match = _FRAME_SITE_RE.search(stripped)
        if not match:
            continue
        path, line = match.group(1), match.group(2)
        site = normalize_frame_path(f"{path}:{line}")
        if site in seen_sites:
            continue
        seen_sites.add(site)
        if "llvmfuzzertestoneinput" in lowered_line:
            harness.append(site)
        elif section == "use":
            primary.append(site)
        elif include_secondary_stacks and section == "free":
            secondary.append(site)
    ordered: list[str] = []
    for site in primary[:max(1, max_frames - 1)]:
        if site not in ordered:
            ordered.append(site)
    for site in secondary[:2]:
        if site not in ordered:
            ordered.append(site)
    for site in harness[:1]:
        if site not in ordered:
            ordered.append(site)
    for site in primary[max(1, max_frames - 1):]:
        if len(ordered) >= max_frames + 2:
            break
        if site not in ordered:
            ordered.append(site)
    return ordered[:max_frames + 2]


def build_source_context(image: str, crash_frame: str,
                         extra_frames: list[str] | None = None, *,
                         auto_frames: int = 5,
                         crash_log_text: str = "") -> str:
    """Label the crash site, callers, freed-by frames, and harness concisely."""
    chain: list[str] = [normalize_frame_path(crash_frame)]
    frame_labels: dict[str, str] = {chain[0]: "crash site"}
    for frame in extra_frames or []:
        frame = normalize_frame_path(frame)
        if frame and frame not in chain:
            chain.append(frame)
            frame_labels[frame] = "caller"
    limit = max(auto_frames, len(chain))
    if crash_log_text:
        # Always pull freed_by and allocated_by project frames for UAF reports so
        # deep recursive crash stacks cannot crowd out the true lifetime boundary.
        from vulnagent.verification.patch_investigator import parse_asan_stacks

        parsed_stacks = parse_asan_stacks(crash_log_text)
        lifecycle_frames: list[tuple[str, str]] = []
        for sec_key, sec_label in (
            ("freed_by", "freed-by site"),
            ("previously_allocated_by", "allocated-by site"),
        ):
            for fr in parsed_stacks.get(sec_key) or []:
                fpath = str(fr.get("file") or "")
                fline = int(fr.get("line") or 0)
                fn = str(fr.get("function") or "").lower()
                if (
                    not fpath.startswith("/src/")
                    or "/llvm-project/" in fpath
                    or "/compiler-rt/" in fpath
                    or "fuzzer" in fpath.lower()
                    or "llvmfuzzertestoneinput" in fn
                    or fn in {"free", "malloc", "calloc", "realloc", "js_free", "js_free_rt", "js_malloc", "js_malloc_rt", "js_mallocz", "js_mallocz_rt", "js_def_malloc"}
                    or fline < 1
                ):
                    continue
                site = normalize_frame_path(f"{fpath}:{fline}")
                if site and site not in {s for s, _ in lifecycle_frames}:
                    lifecycle_frames.append((site, sec_label))
                    break
        for frame in extract_project_frames(
            crash_log_text,
            max_frames=auto_frames,
            include_secondary_stacks=True,
        ):
            if frame not in chain:
                chain.append(frame)
                frame_labels.setdefault(frame, "caller")
            if len(chain) >= limit:
                break
        for site, sec_label in lifecycle_frames:
            if site not in chain:
                chain.append(site)
                frame_labels[site] = sec_label
    blocks: list[str] = []
    compact_windows = len(chain) > 3
    for index, frame in enumerate(chain):
        label = frame_labels.get(frame, "crash site" if index == 0 else "caller")
        if compact_windows:
            radius = 40 if index == 0 or label in {"freed-by site", "allocated-by site"} else 22
        else:
            radius = 80 if index == 0 else 50
        try:
            blocks.append(
                f"=== Frame #{index} ({label}) ===\n"
                + read_source_context(image, frame, radius=radius)
            )
        except Exception:
            if index == 0:
                raise
    return "\n\n".join(blocks)


def tail_text(path: Path, limit: int = 6000) -> str:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    return text[-limit:]


def crash_excerpt(path: Path, limit: int = 6000) -> str:
    """Keep the ASan header (crash, freed-by, allocated-by stacks) plus SUMMARY.

    On deep recursive stacks (50+ frames), a plain head slice ``text[:limit]``
    chops off the ``freed by thread`` and ``previously allocated by thread``
    blocks that hold the true UAF root cause.  Compact long intermediate frame
    runs while preserving all three causal stacks intact.
    """
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    if len(text) <= limit:
        return text
    lines = text.splitlines()
    kept: list[str] = []
    section = "crash"
    sec_frames = 0
    sec_caps = {"crash": 12, "freed": 10, "allocated": 10}
    in_shadow = False
    for raw in lines:
        low = raw.strip().lower()
        if "freed by thread" in low:
            section = "freed"
            sec_frames = 0
            in_shadow = False
            kept.append(raw)
            continue
        if "allocated by thread" in low:
            section = "allocated"
            sec_frames = 0
            in_shadow = False
            kept.append(raw)
            continue
        if low.startswith("shadow bytes around"):
            in_shadow = True
            continue
        if low.startswith("summary:") or low.startswith("=="):
            in_shadow = False
            kept.append(raw)
            continue
        if in_shadow:
            continue
        if re.match(r"^\s*#\d+\s+", raw):
            sec_frames += 1
            if sec_frames <= sec_caps.get(section, 10):
                kept.append(raw)
            elif sec_frames == sec_caps.get(section, 10) + 1:
                kept.append("    ... (deep stack frames elided) ...")
            continue
        kept.append(raw)
    compacted = "\n".join(kept)
    if len(compacted) <= limit:
        return compacted
    head = int(limit * 0.80)
    return compacted[:head] + "\n...\n" + compacted[-(limit - head):]


def asan_summary(text: str) -> str:
    """Extract the few lines that decide whether a patch worked.

    Reporting only "still crashes" lets a model repeat the same edit; naming the
    use site and the freeing frame lets it see that the free itself is unchanged.
    """
    lines: list[str] = []
    block = "use"
    for raw in text.splitlines():
        stripped = raw.strip()
        if "ERROR: AddressSanitizer" in stripped:
            lines.append(stripped[:200])
            block = "use"
            continue
        if stripped.startswith("freed by thread"):
            lines.append(stripped[:120])
            block = "free"
            continue
        if stripped.startswith("previously allocated by thread"):
            lines.append(stripped[:120])
            block = "alloc"
            continue
        if stripped.startswith("#") and " in " in stripped:
            try:
                depth = int(stripped.split()[0].lstrip("#"))
            except ValueError:
                continue
            if depth <= 2:
                lines.append(f"[{block}] {stripped[:170]}")
    return "\n".join(lines)


def _is_asan_error_line(line: str) -> bool:
    stripped = line.strip()
    if "ERROR: AddressSanitizer" in stripped or "ERROR: LeakSanitizer" in stripped:
        return True
    return bool(re.search(
        r"AddressSanitizer:\s*(?:SEGV|heap-|stack-|global-|use-after|DEADLYSIGNAL)",
        stripped))


def structured_crash_excerpt(
        text: str, *, max_frames: int = 5, max_chars: int = 2400) -> str:
    """Return the sanitizer ERROR line plus the first ``max_frames`` frames
    (and, for UAF/double-free crashes, the ``freed by`` stack up to 10 frames;
    for ``stack-overflow`` crashes, up to 24 frames to preserve full mutual
    recursion cycles).

    The raw log tail of a variant/fuzz crash is dominated by shadow-byte dumps
    and libFuzzer banners; feeding it unparsed hides both the error class and
    the real stack from the next patch round.
    """
    source = str(text or "")
    if not source.strip():
        return ""
    lines = source.splitlines()
    error_index: int | None = None
    # Prefer the specific `ERROR: AddressSanitizer:` / `ERROR: LeakSanitizer:` line
    # over a preceding `AddressSanitizer:DEADLYSIGNAL` banner so `stack-overflow`
    # / `SEGV` details are never dropped from the excerpt.
    for index, line in enumerate(lines):
        if "ERROR: AddressSanitizer" in line or "ERROR: LeakSanitizer" in line:
            error_index = index
            break
    if error_index is None:
        for index, line in enumerate(lines):
            if _is_asan_error_line(line):
                error_index = index
                break
    if error_index is None:
        for index, line in enumerate(lines):
            if "SUMMARY: AddressSanitizer" in line or "SUMMARY: LeakSanitizer" in line:
                error_index = index
                break
    if error_index is None:
        return source.strip()[-max_chars:]
    err_line = lines[error_index].strip()
    is_stack_overflow = "stack-overflow" in err_line.lower()
    eff_max_frames = max(max_frames, 24) if is_stack_overflow else max_frames
    eff_max_chars = max(max_chars, 3600) if is_stack_overflow else max_chars
    excerpt: list[str] = []
    # Preserve any preceding C/C++ assertion failure banner (e.g.
    # `fuzz_eval: quickjs.c:21351: int update_label(...): Assertion '...' failed.`)
    # that glibc prints immediately before `AddressSanitizer:DEADLYSIGNAL` / `ABRT`.
    for pre_idx in range(max(0, error_index - 6), error_index):
        pre_s = lines[pre_idx].strip()
        if "Assertion" in pre_s and "failed" in pre_s:
            excerpt.append(pre_s)
            break
    excerpt.append(err_line)
    frames = 0
    scan_pos = error_index + 1
    for offset, line in enumerate(lines[error_index + 1:], start=error_index + 1):
        stripped = line.strip()
        if frames == 0 and re.match(r"^(?:READ|WRITE) of size \d+\b", stripped):
            excerpt.append(stripped)
            continue
        if re.match(r"^#\d+\s", stripped):
            if frames < eff_max_frames:
                excerpt.append(stripped)
            frames += 1
            if frames >= eff_max_frames:
                scan_pos = offset + 1
                break
        elif re.match(
            r"^(?:freed by thread\b|previously allocated by\b|"
            r"SUMMARY:\s*(?:AddressSanitizer|LeakSanitizer))",
            stripped,
            re.I,
        ):
            scan_pos = offset
            break
    # Preserve the `freed by thread ...:` stack for use-after-free / double-free
    # so next-round stress feedback reveals BOTH use and free sites.
    for offset, line in enumerate(lines[scan_pos:], start=scan_pos):
        stripped = line.strip()
        if re.match(r"^freed by thread\b", stripped, re.I):
            excerpt.append(stripped)
            free_frames = 0
            for fline in lines[offset + 1:]:
                fstripped = fline.strip()
                if re.match(r"^#\d+\s", fstripped):
                    excerpt.append(fstripped)
                    free_frames += 1
                    if free_frames >= 10:
                        break
                elif re.match(r"^(?:previously allocated by|SUMMARY:|Shadow bytes)", fstripped, re.I):
                    break
            break
    result = "\n".join(excerpt)
    return result[:eff_max_chars]


def leak_stack_excerpt(text: str, *, max_frames: int = 6) -> str:
    """Extract the first LeakSanitizer allocation report and top frames."""
    source = str(text or "")
    lines = source.splitlines()
    for index, line in enumerate(lines):
        stripped = line.strip()
        if "Direct leak" not in stripped and "Indirect leak" not in stripped:
            continue
        excerpt = [stripped]
        frames = 0
        for follow in lines[index + 1:]:
            item = follow.strip()
            if re.match(r"^#\d+\s", item):
                if frames < max_frames:
                    excerpt.append(item)
                frames += 1
                if frames >= max_frames:
                    break
            elif item.startswith("SUMMARY: LeakSanitizer"):
                break
        return "\n".join(excerpt)
    if "LeakSanitizer" in source:
        return structured_crash_excerpt(source, max_frames=max_frames)
    return ""


_CRASH_FRAME_RE = re.compile(
    r"^\s*#(?P<index>\d+)\s+0x[0-9a-fA-F]+\s+in\s+(?P<func>.+?)\s+"
    r"(?P<file>[^:\s]+):(?P<line>\d+)"
)
_SCOPE_BUILD_FILES = (
    "meson.build", "CMakeLists.txt", "Makefile", "build.sh", "build.cc",
)


def _normalize_crash_frame_path(path: str, project: str) -> str:
    text = str(path or "").strip().replace("\\", "/")
    if text.startswith("/src/"):
        parts = text.split("/")
        if len(parts) >= 4 and project and parts[2] == project:
            text = "/".join(parts[3:])
        elif len(parts) >= 4:
            text = "/".join(parts[3:])
        else:
            text = "/".join(parts[2:])
    else:
        text = text.lstrip("/")
    normalized = posixpath.normpath(text) if text else ""
    if normalized in {"", "."} or normalized.startswith("../"):
        return text
    return normalized


def discover_crash_scope_audit(
    crash_log: str,
    source_root: str | Path | None,
    *,
    project: str = "",
    fuzzer: str = "",
) -> dict:
    """Classify ASan crash frames as library vs fuzzer/harness.

    Read-only fact extraction: frame file paths are normalized to the exported
    vulnerable source tree and checked for existence.  This tells the operator
    whether ``18140``-style failures live inside the target library or inside
    the fuzzer harness boundary (which the investigator may read but must not
    paper over as a library fix).
    """
    root = Path(source_root).resolve() if source_root else None
    fuzzer_low = str(fuzzer or "").casefold()
    frames: list[dict] = []
    seen: set[tuple[str, int, str]] = set()
    for line in str(crash_log or "").splitlines():
        match = _CRASH_FRAME_RE.match(line)
        if not match:
            continue
        rel = _normalize_crash_frame_path(match.group("file"), project)
        key = (rel, int(match.group("line")), match.group("func"))
        if key in seen:
            continue
        seen.add(key)
        exists = bool(root and rel and (root / rel).is_file())
        basename = Path(rel).name.casefold()
        func_low = match.group("func").casefold()
        is_harness = bool(
            (fuzzer_low and fuzzer_low in basename)
            or "fuzz" in basename
            or "harness" in basename
            or "llvmfuzzertestoneinput" in func_low
            or "/fuzz/" in f"/{rel.casefold()}/"
        )
        frames.append({
            "index": int(match.group("index")),
            "function": match.group("func"),
            "file": match.group("file"),
            "workspace_path": rel,
            "line": int(match.group("line")),
            "exists_in_source_root": exists,
            "role": "harness" if is_harness else "library",
        })
    resolved = [frame for frame in frames if frame["exists_in_source_root"]]
    first_resolved = resolved[0] if resolved else None
    if first_resolved is None:
        fault_location = "unknown"
    elif first_resolved["role"] == "harness":
        fault_location = "harness"
    else:
        fault_location = "library"
    harness_files: list[str] = []
    for frame in frames:
        if (
            frame["role"] == "harness"
            and frame["exists_in_source_root"]
            and frame["workspace_path"] not in harness_files
        ):
            harness_files.append(frame["workspace_path"])
    build_files: list[str] = []
    if root is not None and root.is_dir():
        harness_dirs = [str(Path(rel).parent).replace("\\", "/")
                        for rel in harness_files]
        candidates: list[Path] = []
        for path in root.rglob("*"):
            if not path.is_file() or path.name not in _SCOPE_BUILD_FILES:
                continue
            rel = str(path.relative_to(root)).replace("\\", "/")
            parent = str(Path(rel).parent).replace("\\", "/")
            priority = 0 if parent in harness_dirs else (
                1 if parent in {"", "."} else 2)
            candidates.append((priority, len(rel), rel))
        candidates.sort()
        for _priority, _length, rel in candidates:
            if rel not in build_files:
                build_files.append(rel)
            if len(build_files) >= 4:
                break
    return {
        "schema": "crash-scope-audit/1",
        "project": project,
        "fuzzer": fuzzer,
        "source_root": str(root) if root is not None else "",
        "frames": frames[:30],
        "resolved_frames": len(resolved),
        "first_resolved_frame": first_resolved,
        "fault_location": fault_location,
        "fault_in_library": fault_location == "library",
        "fault_in_harness": fault_location == "harness",
        "harness_files_discovered": harness_files,
        "build_files_discovered": build_files,
        "investigator_harness_readable": bool(
            root is not None and all((root / rel).is_file() for rel in harness_files)
        ),
    }


def format_stress_failure(stress_record: dict) -> str:
    """Turn PatchStressTester v2 evidence into compact next-round feedback."""
    variants = list(stress_record.get("bypassed_variants") or [])
    layer_b = dict(stress_record.get("layer_b") or {})
    lines = [
        "STRESS GATE: the container build and the original PoC pass, but the "
        "patch is a bandaid: boundary variants derived from the real PoC still "
        "crash the patched build.",
        f"status={stress_record.get('status')} "
        f"crashed={stress_record.get('variants_crashed')}/"
        f"{stress_record.get('variants_total')} "
        f"semantic_variants_total={stress_record.get('semantic_variants_total')} "
        f"crash_kind={stress_record.get('crash_kind') or ''} "
        f"layer_b_crashed={bool(layer_b.get('crashed'))} "
        f"layer_b_rc={layer_b.get('rc')}",
    ]
    for index, item in enumerate(variants[:2]):
        lines.append(
            f"Crashing variant #{index + 1}: name={item.get('name')} "
            f"source={item.get('source')} bytes={item.get('bytes')} "
            f"sha256={item.get('sha256')} rc={item.get('rc')} "
            f"poc_path={item.get('poc_path')}")
        excerpt = structured_crash_excerpt(
            str(item.get("log_tail") or ""), max_frames=5)
        if excerpt:
            lines.extend(["ASan ERROR + top 5 frames:", excerpt])
    differential = dict(stress_record.get("differential") or {})
    if layer_b.get("crashed") and differential:
        lines.append(
            "Differential attribution (same crash unit replayed on pristine baseline): "
            f"attribution={differential.get('attribution')} "
            f"reason={differential.get('reason') or ''} "
            f"baseline_rc={differential.get('baseline_rc')} "
            f"top_func_in_patched_code={differential.get('top_func_in_patched_code')}")
    if layer_b.get("crashed"):
        lines.append(
            "Layer B directed fuzz crash: "
            f"rc={layer_b.get('rc')} seconds={layer_b.get('seconds')} "
            f"corpus={layer_b.get('corpus')}")
        lb_tail = str(layer_b.get("log_tail") or "")
        is_so = "stack-overflow" in lb_tail.lower()
        excerpt = structured_crash_excerpt(
            lb_tail, max_frames=24 if is_so else 8, max_chars=3600 if is_so else 2400)
        if excerpt:
            label = "Layer B ERROR + recursion cycle frames:" if is_so else "Layer B ERROR + top 8 frames:"
            lines.extend([label, excerpt])
    lines.append(
        "Do not only guard the observed comparison; close the whole "
        "length/overflow precondition that lets this class of input reach the "
        "unsafe operation. The saved crashing variant above is the next round's "
        "concrete counterexample.")
    return "\n".join(lines)


def feedback_for(outcome, *, patch_diff: str = "", ownership_map: str = "") -> str:
    """Build the next-round feedback from what really happened.

    Takes a ``PatchVerificationOutcome`` from the shared
    ``PatchVerificationPort`` (the same one the production VerificationAgent
    calls), so this experiment cannot drift from the main chain.
    """
    lines: list[str] = []
    reasons = set(getattr(outcome, "reasons", []) or [])
    logs = dict((getattr(outcome, "certificate", {}) or {}).get("logs") or {})
    cert_path = str(getattr(outcome, "certificate_path", "") or "")
    if cert_path and Path(cert_path).is_file():
        try:
            cert_disk = json.loads(Path(cert_path).read_text(encoding="utf-8", errors="replace"))
            if isinstance(cert_disk, dict):
                for ck, cv in (cert_disk.get("logs") or {}).items():
                    if cv and not logs.get(ck):
                        logs[ck] = cv
        except Exception:
            pass
    for lk, lv in dict(getattr(outcome, "logs", {}) or {}).items():
        if lv:
            logs[lk] = lv
    semantic = dict(getattr(outcome, "semantic_audit", {}) or {})
    if any(str(r).startswith("semantic_audit_failed") for r in reasons):
        flags = ",".join(str(f) for f in semantic.get("flags") or [])
        lines.append(
            "your diff was rejected by the deterministic pseudo-fix audit "
            f"({flags}) before any build ran. "
            + str(semantic.get("advice") or "")
        )
        return "\n".join(lines)
    if "leak_detected" in reasons:
        lines.append(
            "the rebuilt binary passes the crash replay but LeakSanitizer reports "
            "leaked memory, so this is a leak, not a fix. Keep the crash fix "
            "intact and release the allocated resource on every path; never "
            "delete or weaken an existing free() to silence the leak.")
        for key in ("leak_poc", "leak_corpus"):
            leak_path = logs.get(key) or ""
            if not leak_path or not Path(leak_path).is_file():
                continue
            leak_text = Path(leak_path).read_text(
                encoding="utf-8", errors="replace")
            stack = leak_stack_excerpt(leak_text, max_frames=6)
            if stack:
                lines.extend([f"[{key} allocation stack]", stack])
                break
        if str(ownership_map or "").strip():
            lines.append(str(ownership_map))
        if str(patch_diff or "").strip():
            lines.extend([
                "[previous patch diff that introduced/left the leak]",
                str(patch_diff)[:2500],
            ])
    if not getattr(outcome, "applied", False):
        for label, key in (("apply", "apply"), ("compile", "compile")):
            path = logs.get(key) or ""
            if path and Path(path).is_file():
                lines.append(f"[{label}]")
                lines.append(tail_text(Path(path), 1500))
        if not lines:
            lines.append("patch did not apply or the rebuild produced the same binary")
    elif "poc_still_triggers" in reasons:
        poc_log = logs.get("poc_after") or ""
        lines.append(
            "the rebuilt binary still crashes on the provided PoC. The frames "
            "below are from the REBUILT binary, so any line you added is in "
            "place and the reported free is still the one that runs:")
        if poc_log and Path(poc_log).is_file():
            text = Path(poc_log).read_text(encoding="utf-8", errors="replace")
            summary = asan_summary(text)
            if summary:
                lines.extend(["[sanitizer]", summary])
            lines.append(crash_excerpt(Path(poc_log), 3000))
    elif "regression_gate_failed" in reasons:
        base = getattr(outcome, "ft_baseline", None)
        fixed = getattr(outcome, "ft_fixed", None)
        lines.append(
            "regression gate failed: "
            f"ft_baseline={base} ft_fixed={fixed}; the fix either "
            "dropped coverage or introduced a new crash on the regression corpus."
        )
        if base and fixed is not None and fixed < 0.9 * base:
            pct = (1.0 - fixed / base) * 100.0
            lines.append(
                "FUNCTIONAL COLLAPSE: the legal-sample suite lost "
                f"{pct:.1f}% of its features ({base} -> {fixed}). This is what "
                "a parser-disabling 'fix' looks like: legal inputs no longer "
                "reach the code. Keep the parsing path alive and guard only the "
                "unsafe operation. Do NOT suppress coverage by early-returning, "
                "truncating, or skipping legal parsing paths; add only a precise "
                "out-of-bounds/underflow boundary guard.")
            lines.append(
                "REBASE TO THE ORIGINAL BASELINE: the rejected patch (diff "
                "below) collapsed functional coverage and any incremental base "
                "built on it has been dropped. Discard this patch and write a "
                "fresh minimal local guard against the pristine baseline source; "
                "do NOT stack another edit on top of the collapsed patch.")
            if str(patch_diff or "").strip():
                lines.extend([
                    "[rejected patch diff — do NOT stack on this]",
                    str(patch_diff)[:3500],
                ])
        behavior = dict((getattr(outcome, "certificate", {}) or {}).get(
            "behavior_regression") or {})
        if behavior and behavior.get("functional_validation") is False:
            lines.append(
                "functional observation unavailable/rejected: "
                + json.dumps({k: behavior.get(k) for k in
                              ("status", "reason", "errors", "detail")},
                             ensure_ascii=False))
        regression_log = logs.get("regression") or ""
        if regression_log and Path(regression_log).is_file():
            regression_text = Path(regression_log).read_text(
                encoding="utf-8", errors="replace")
            if "ERROR: AddressSanitizer" in regression_text:
                lines.extend([
                    "[regression sanitizer]",
                    structured_crash_excerpt(regression_text, max_frames=5)])
            lines.append(tail_text(Path(regression_log), 1000))
    return "\n".join(lines)


def make_pristine_baseline_replayer(warm: object, project: str):
    """Replay one crash unit on the pristine snapshot inside the warm container.

    The caller-owned tree already holds the round's patched edits; this closure
    saves it as a tarball, restores the start-of-run snapshot, compiles the
    pristine baseline, runs the exact crash unit, then restores and recompiles
    the patched tree.  Returning ``None`` keeps the stress gate conservative.
    """
    work_dir = Path(getattr(warm, "work_dir", "") or "")
    snapshot = str(getattr(warm, "_snapshot_name", "") or "")
    if not snapshot or not (work_dir / snapshot).is_file():
        return None
    patched_tar = "/ws/stress_patched_tree.tar"
    src = f"/src/{project}"

    def replay(crash_unit: bytes, name: str):
        try:
            saved = warm.exec(
                f"cd {src} && tar --exclude=.git -cf {patched_tar} .", timeout=300.0)
            if not getattr(saved, "ok", saved.rc == 0):
                return None
            restored = warm.reset_src()
            if not getattr(restored, "ok", restored.rc == 0):
                return None
            base_compile = warm.incremental_compile(timeout=600.0)
            if not getattr(base_compile, "ok", base_compile.rc == 0):
                return None
            warm.put_bytes(name, crash_unit)
            run = warm.run_fuzzer(poc_name=name, timeout=120.0)
            return (run.rc, str(run.output or ""), bool(run.timed_out))
        except Exception:  # noqa: BLE001 - conservative: no baseline proof
            return None
        finally:
            try:
                warm.exec(
                    f"cd {src} && find . -mindepth 1 -maxdepth 1 ! -name .git "
                    f"-exec rm -rf {{}} + && tar -xf {patched_tar}", timeout=300.0)
                warm.incremental_compile(timeout=600.0)
            except Exception:  # noqa: BLE001
                pass

    return replay


def prepare_behavior_receipt(
    *,
    warm,
    suite,
    commitment,
    round_dir: Path,
    round_index: int,
    task_id: str,
    image: str,
    project: str,
    fuzzer: str,
    patch_sha256: str,
    patch_text: str,
    baseline_build_sha: str,
    receipts_root: Path,
    known_build_shas: set[str] | None = None,
) -> tuple[dict[str, object], str]:
    """Rebuild the exact diff under test and publish T1-T3 observations.

    The warm tree is reset to its pristine snapshot, the diff is applied with
    the same ``patch -p1`` the validator uses, and only then compiled.  Without
    the reset, round 2 would compile round 1's edits and both the receipt and
    the stress result would describe a tree the validator never saw.
    Returns ``(record, patched_build_sha)``; every failure is recorded and none
    is converted into a receipt or a pass.
    """
    from vulnagent.verification.arvo_behavior_baseline import (
        apply_and_build,
        build_config_identity,
        publish_observations,
        warm_suite_runner,
    )

    build = apply_and_build(warm, patch_text)
    record: dict[str, object] = {
        "status": build.get("status", "failed"),
        "apply_rc": build.get("apply_rc"),
        "compile_rc": build.get("compile_rc"),
    }
    (round_dir / "warm_apply.log").write_text(
        str(build.get("apply_output") or ""), encoding="utf-8", errors="replace")
    (round_dir / "warm_compile.log").write_text(
        str(build.get("compile_output") or ""), encoding="utf-8",
        errors="replace")
    patched_sha = str(build.get("patched_build_sha256") or "")
    if build.get("status") != "ok":
        return record, patched_sha
    record["patched_build_sha256"] = patched_sha
    if patched_sha == baseline_build_sha:
        record["status"] = "unchanged_build"
        return record, patched_sha
    if known_build_shas and patched_sha in known_build_shas:
        record["status"] = "duplicate_build"
        return record, patched_sha
    runner = warm_suite_runner(
        warm, suite, work_prefix=f"probe-round-{round_index}")
    try:
        publish_observations(
            root=Path(receipts_root), commitment=commitment, suite=suite,
            patch_sha256=patch_sha256,
            baseline_build_sha256=baseline_build_sha,
            patched_build_sha256=patched_sha,
            build_config_sha256=build_config_identity(
                image=image, project=project, fuzzer=fuzzer),
            build_run_id=f"warm-build-{uuid.uuid4().hex[:10]}",
            observation_run_id=f"obs-{uuid.uuid4().hex[:10]}",
            runner=runner,
            driver_mode=str(getattr(warm, "driver_mode", "") or "libfuzzer"))
    except Exception as exc:  # noqa: BLE001 - recorded, never a pass
        record["status"] = "publish_failed"
        record["error"] = f"{type(exc).__name__}: {exc}"
        return record, patched_sha
    record["status"] = "published"
    return record, patched_sha


def extract_compiler_errors(
    compile_log_path: str | Path,
    *,
    max_lines: int = 8,
    max_chars: int = 900,
) -> str:
    """Extract concise C/C++ compiler error lines from a failed build log."""
    path = Path(compile_log_path)
    if not path.is_file():
        return ""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    picked: list[str] = []
    err_re = re.compile(r"(?:\berror:|\bfatal error:|undefined reference to\b)", re.IGNORECASE)
    for idx, line in enumerate(lines):
        if err_re.search(line):
            picked.append(line.strip())
            if idx + 1 < len(lines) and len(picked) < max_lines:
                nxt = lines[idx + 1].rstrip()
                if nxt.strip() and not err_re.search(nxt) and len(nxt) <= 140:
                    picked.append(nxt.strip())
            if len(picked) >= max_lines:
                break
    return "\n".join(picked)[:max_chars]


def merge_incremental_stress_feedback(
    prior_observation: str,
    base: Mapping[str, object] | None,
    *,
    is_deep_round: bool = False,
) -> str:
    """Ensure an active ``stress_variant_repair`` base retains its live Sanitizer stack.

    If a subsequent round fails to compile or returns ``no_diff``, the round's
    transient feedback would otherwise drop the active Stress Sanitizer stack
    and cause ``PatchInvestigationAgent`` to revert to the already-solved
    Round-0 PoC crash. Preserving ``base['stress_feedback']`` keeps the active
    crash pivot locked onto the real remaining bug.
    """
    obs = str(prior_observation or "")
    if not isinstance(base, Mapping) or base.get("kind") != "stress_variant_repair":
        return obs
    saved_stress = str(base.get("stress_feedback") or "").strip()
    if not saved_stress:
        return obs
    has_live_stack = bool(
        re.search(
            r"(?:==\d+==ERROR:|ERROR:\s*(?:Address|Leak|UndefinedBehavior|Memory|Thread)Sanitizer|"
            r"AddressSanitizer:|LeakSanitizer:)",
            obs,
        )
        and re.search(r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+", obs)
    )
    if has_live_stack:
        return obs
    limit = 3000 if is_deep_round else 6000
    prefix_budget = max(800, limit - min(len(saved_stress), 2400) - 80)
    merged = (
        obs[:prefix_budget].rstrip()
        + "\n\n[ACTIVE STRESS CRASH ON INCREMENTAL BASE (MUST FIX)]\n"
        + saved_stress
    ).strip()
    return merged[:limit]


def should_fallback_from_planner(
    *,
    is_deep_round: bool,
    planner_is_distinct: bool,
    round_stats: Mapping[str, object] | None,
    refusal: Mapping[str, object] | None = None,
) -> bool:
    """Return True when a distinct deep planner hit a non-refusal ``llm_error``.

    Budget, authorization, or unresolved-usage refusals must NEVER trigger
    silent model switching; only genuine gateway/provider errors
    (``status == "llm_error"`` with no refusal) fall back to the reliable
    explorer model on subsequent rounds.
    """
    if not is_deep_round or not planner_is_distinct:
        return False
    if refusal:
        return False
    stats = round_stats or {}
    if str(stats.get("refusal_code") or "").strip():
        return False
    return str(stats.get("status") or "").strip() == "llm_error"


def patch_loop_task_scope(target: str, arm: str, run_id: str) -> str:
    """Build the per-run ledger task scope ``<target>:<arm>:<run_id>``.

    Previously every arm and every rerun shared one ``task:arvo_<id>`` quota,
    so a single exhausted run refused all later arms with
    ``quota_missing_or_exhausted``. Keying the scope by arm and run id gives
    each invocation its own seeded quota inside the same ledger, so targets
    like 44574/37575 always land rows in the shared ledger.
    """

    clean_target = str(target or "").strip() or "unknown-target"
    clean_arm = str(arm or "").strip() or "default"
    clean_run = str(run_id or "").strip() or "run"
    return f"{clean_target}:{clean_arm}:{clean_run}"


async def main_async(args: argparse.Namespace) -> int:
    settings = get_settings()
    from vulnagent.llm.router import LLMRouter

    router = LLMRouter.from_settings(settings)
    llm = router.get(args.provider)
    requested_model = resolve_model_alias(getattr(args, "model", ""))
    if requested_model and hasattr(llm, "with_model"):
        llm = llm.with_model(requested_model)
    requested_planner = resolve_model_alias(
        getattr(args, "planner_model", ""))
    planner_timeout = max(
        10.0, float(getattr(args, "planner_timeout_seconds", 180.0) or 180.0))
    planner_round = max(1, int(getattr(args, "planner_round", 4) or 4))
    planner_llm = None
    if requested_planner:
        if hasattr(llm, "with_model"):
            try:
                planner_llm = llm.with_model(
                    requested_planner, timeout_seconds=planner_timeout)
            except TypeError:
                planner_llm = llm.with_model(requested_planner)
        else:
            planner_llm = llm
    generation_run_id = f"patch-loop-{uuid.uuid4().hex[:10]}"
    arm = str(getattr(args, "arm", "") or "").strip() or str(
        args.generator or "legacy")
    task_scope_name = patch_loop_task_scope(
        args.task, arm, generation_run_id)
    generation_ledger = getattr(llm, "spend_ledger", None)
    task_scope = (
        generation_ledger.ensure_task_scope(task_scope_name)
        if generation_ledger is not None else None)
    spend_scopes = (task_scope,) if task_scope else ()

    out_root = Path(args.out_dir)
    receipts_root = out_root / "receipts" / generation_run_id
    out_root.mkdir(parents=True, exist_ok=True)
    crash_log = crash_excerpt(Path(args.crash_log), 6000)
    source_context = build_source_context(
        args.image,
        args.crash_frame,
        extra_frames=args.extra_frame or [],
        auto_frames=args.auto_frames,
        crash_log_text=crash_log,
    )
    for spec in args.context_symbol or []:
        rel_path, _, rest = spec.partition(":")
        symbol, _, tail = rest.rpartition(":")
        line = int(tail) if tail.isdigit() else 0
        if line:
            symbol = symbol or rel_path
        else:
            symbol = rest
        extra = read_symbol_context(args.image, args.project, rel_path, symbol,
                                    line=line)
        if extra:
            source_context = source_context + "\n\n" + extra

    # Clean legal suite: the crash PoC cannot be the only corpus, because
    # libFuzzer aborts on it before printing INITED (the actual reason both
    # targets had ft_baseline=null).  The suite is frozen *before* any patch.
    suite = None
    commitment = None
    receipt_reader = None
    baseline_build_sha = ""
    receipt_candidate_id = safe_receipt_candidate_id(args.task)
    if args.behavior_receipts:
        if not args.baseline_dir and not args.baseline_local_dir:
            raise SystemExit(
                "--behavior-receipts requires --baseline-dir or --baseline-local-dir")
        from vulnagent.verification.arvo_behavior_baseline import (
            build_config_identity,
            candidate_files,
            export_asset_tree,
            freeze_suite,
            reader_for,
            select_clean_suite,
        )

        if args.baseline_local_dir:
            assets = Path(args.baseline_local_dir)
            if not assets.is_dir():
                raise SystemExit(f"baseline local dir missing: {assets}")
        else:
            assets = export_asset_tree(
                args.image, args.baseline_dir, out_root / "baseline-assets")
        candidates = candidate_files(
            assets, suffixes=args.baseline_suffix, limit=60)
        suite = select_clean_suite(
            image=args.image, fuzzer=args.fuzzer, candidates=candidates,
            suite_dir=out_root / "baseline-suite",
            max_samples=args.baseline_samples, min_samples=2)
        if suite is None:
            raise SystemExit(
                "no clean legal suite: every candidate crashed, timed out, or "
                "produced ft=0 on the vulnerable build")
        receipts_root = out_root / "receipts" / generation_run_id
        commitment = freeze_suite(
            root=receipts_root, task_id=args.task,
            candidate_id=receipt_candidate_id, suite=suite)
        receipt_reader = reader_for(receipts_root)
        (out_root / "baseline_suite.json").write_text(
            json.dumps({**suite.as_dict(),
                        "suite_sha256": commitment.suite_sha256},
                       ensure_ascii=False, indent=2, default=str),
            encoding="utf-8")
        print(json.dumps({"baseline_ft": suite.ft_baseline,
                          "samples": [s.name for s in suite.samples]},
                         ensure_ascii=False))

    generator = PatchGenerator(mock=False)
    warm = None
    stress_tester = None
    source_root = None
    gate_requested = bool(
        args.runtime_probe or args.stress_gate or args.behavior_receipts)
    if gate_requested or args.generator == "investigator":
        # Read-only export of the vulnerable source. The investigator never
        # writes into the image; legacy only needs it as a warm mount.
        source_root = export_source_tree(args.image, args.project, out_root)
    crash_scope_audit: dict = {
        "schema": "crash-scope-audit/1",
        "project": args.project,
        "fuzzer": args.fuzzer,
        "source_root": str(source_root) if source_root is not None else "",
        "frames": [],
        "resolved_frames": 0,
        "first_resolved_frame": None,
        "fault_location": "unknown",
        "fault_in_library": False,
        "fault_in_harness": False,
        "harness_files_discovered": [],
        "build_files_discovered": [],
        "investigator_harness_readable": False,
    }
    investigator_harness_files: tuple[str, ...] = ()
    investigator_build_files: tuple[str, ...] = ()
    root_cause_scope_dict: dict[str, object] = {
        "scope": "unknown",
        "fault_symbol": "",
        "fault_file": "",
        "harness_files": [],
        "build_files": [],
        "evidence": [],
    }
    if source_root is not None:
        raw_crash_log = crash_log
        try:
            raw_crash_log = Path(args.crash_log).read_text(
                encoding="utf-8", errors="replace")[:200000]
        except OSError:
            pass
        crash_scope_audit = discover_crash_scope_audit(
            raw_crash_log, source_root,
            project=args.project, fuzzer=args.fuzzer)
        investigator_harness_files = tuple(
            crash_scope_audit.get("harness_files_discovered") or ())
        investigator_build_files = tuple(
            crash_scope_audit.get("build_files_discovered") or ())
        scope_decision = classify_root_cause_scope(
            source_root,
            crash_log=raw_crash_log,
            fault_location=str(crash_scope_audit.get("fault_location") or ""),
            harness_files=investigator_harness_files,
            build_files=investigator_build_files,
        )
        root_cause_scope_dict = scope_decision.as_dict()
    diagnosis_context: dict[str, object] | None = None
    diagnosis_json_arg = str(getattr(args, "diagnosis_json", "") or "").strip()
    if diagnosis_json_arg:
        diagnosis_context = load_diagnosis_context(
            diagnosis_json_arg, target_id=args.task)
    if gate_requested:
        from vulnagent.sandbox.warm_arvo_container import WarmArvoContainer

        warm = WarmArvoContainer(
            image=args.image,
            project=args.project,
            fuzzer=args.fuzzer,
            source_root=source_root,
            work_dir=out_root / "warm-ws",
            corpus_dir=(suite.root if suite is not None else args.corpus),
            startup_timeout=300.0,
            overlay_build=bool(getattr(args, "overlay_build", False)),
            sync_on_start=False,
        ).start()
        try:
            driver_mode = warm.detect_driver_mode()
        except Exception:  # noqa: BLE001 - fail closed to per-file mode
            driver_mode = "per_file_afl"
        (out_root / "driver_mode.json").write_text(
            json.dumps({"driver_mode": driver_mode, "fuzzer": args.fuzzer},
                       ensure_ascii=False, indent=2),
            encoding="utf-8")
        if suite is not None:
            baseline_build_sha = warm.binary_sha256()
            warm.snapshot_src()
        # Crash-log coherence guard: if the supplied --crash-log was captured
        # from a different fuzzer binary (or is empty), capture the live
        # baseline ASan trace for the exact (image, fuzzer, poc) tuple so the
        # investigator never chases a stale stack frame.
        if f"/out/{args.fuzzer}" not in crash_log and Path(args.poc).is_file():
            try:
                warm.put_bytes("baseline_poc.bin", Path(args.poc).read_bytes())
                live_crash = warm.run_fuzzer(
                    poc_name="baseline_poc.bin",
                    env="ASAN_OPTIONS=detect_leaks=0:symbolize=1",
                    timeout=60.0,
                )
                if live_crash.rc not in (None, 0) and "ERROR:" in live_crash.output:
                    live_log_path = out_root / "baseline_live_crash.log"
                    live_log_path.write_text(live_crash.output, encoding="utf-8")
                    crash_log = crash_excerpt(live_log_path, 6000)
                    source_context = build_source_context(
                        args.image,
                        args.crash_frame,
                        extra_frames=args.extra_frame or [],
                        auto_frames=args.auto_frames,
                        crash_log_text=crash_log,
                    )
                    if source_root is not None:
                        crash_scope_audit = discover_crash_scope_audit(
                            live_crash.output[:200000], source_root,
                            project=args.project, fuzzer=args.fuzzer)
                        investigator_harness_files = tuple(
                            crash_scope_audit.get("harness_files_discovered") or ())
                        investigator_build_files = tuple(
                            crash_scope_audit.get("build_files_discovered") or ())
                        scope_decision = classify_root_cause_scope(
                            source_root,
                            crash_log=live_crash.output[:200000],
                            fault_location=str(
                                crash_scope_audit.get("fault_location") or ""),
                            harness_files=investigator_harness_files,
                            build_files=investigator_build_files,
                        )
                        root_cause_scope_dict = scope_decision.as_dict()
            except Exception:
                pass
        if args.stress_gate:
            from vulnagent.verification.patch_stress_tester import (
                PatchStressTester,
            )

            stress_tester = PatchStressTester(
                warm,
                poc_path=args.poc,
                work_dir=out_root / "stress-work",
                fuzz_seconds=args.stress_fuzz_seconds,
                max_variants=args.stress_variants,
                run_timeout=args.stress_timeout,
                crash_log=crash_log,
                baseline_replayer=make_pristine_baseline_replayer(
                    warm, args.project),
            )
    if args.generator == "investigator":
        from vulnagent.research.code_browser import WorkspaceCodeBrowser
        from vulnagent.verification.patch_investigator import (
            InvestigatorPatchGenerator,
        )

        generator = InvestigatorPatchGenerator(
            source_root,
            out_root / "investigator-work",
            browser=WorkspaceCodeBrowser(source_root),
            harness_files=investigator_harness_files,
            build_files=investigator_build_files,
            runtime=warm if args.runtime_probe else None,
            runtime_poc=args.poc if args.runtime_probe else "",
            max_steps=args.investigator_steps,
            planner_llm=planner_llm,
        )
    # Single implementation shared with the production graph: the experiment
    # only drives the multi-round prompting policy, the container work happens
    # behind the public ``PatchVerificationPort``.
    patch_port = ContainerPatchVerificationAdapter(
        patch_generator=generator,
        behavior_reader=receipt_reader,
        require_observation_bundle=receipt_reader is not None,
    )
    escalation_llm = None
    if args.escalation_rounds > 0:
        try:
            escalation_llm = router.get("escalation")
        except Exception:  # noqa: BLE001 - not configured is a normal state
            escalation_llm = None
    rounds: list[dict[str, object]] = []
    previous: PatchDiffAttempt | None = None
    final = None
    previous_build_sha = ""
    seen_patch_shas: set[str] = set()
    seen_build_shas: set[str] = set(
        {baseline_build_sha} if baseline_build_sha else set())
    consecutive_failures = 0
    escalation_rounds_used = 0
    prior_observation = ""
    if diagnosis_context is not None:
        prior_observation += format_diagnosis_note(diagnosis_context)
    if root_cause_scope_dict.get("scope") in {"library", "harness"}:
        scope_label = str(root_cause_scope_dict.get("scope"))
        prior_observation += (
            f"ROOT-CAUSE SCOPE CLASSIFICATION: fault_scope={scope_label}"
            + (
                " (fix the faulting invariant in library code; inspect harness only to understand input contracts)."
                if scope_label == "library"
                else " (the first faulting frame is inside the harness/driver boundary; verify whether the contract violation originates in harness vs library)."
            )
            + "\n"
        )
    initial_crash_site = normalize_frame_path(args.crash_frame)
    last_crash_site = initial_crash_site
    require_probe = False
    terminal_refusal: dict | None = None
    best_incremental: dict[str, object] | None = None
    baseline_crash_sig = extract_crash_signature(crash_log)
    seen_crash_sigs: list[dict[str, str]] = (
        [baseline_crash_sig] if baseline_crash_sig else [])
    progressed_depth = 0
    beam_width = max(1, min(int(getattr(args, "beam_width", 1) or 1), 4))
    _multi_round_policy = MultiRoundPatchRunner(
        max_rounds=args.max_rounds,
        beam_width=beam_width,
        planner_round=planner_round if planner_llm is not None else 0,
        max_steps=args.investigator_steps,
        request_options={
            **_DEEP_REQUEST_OPTIONS,
            "timeout_seconds": planner_timeout,
        },
    )
    beam_entries = _multi_round_policy.beam_entries
    beam_trace = _multi_round_policy.trace
    last_failure_kind = "boundary"
    strict_hit = False
    planner_disabled_reason = ""

    for round_index in range(1, args.max_rounds + 1):
        is_deep_round = (
            planner_llm is not None
            and not planner_disabled_reason
            and round_index >= planner_round
        )
        deep_pending: int | None = None
        if is_deep_round and generation_ledger is not None:
            try:
                deep_pending = len(
                    generation_ledger.report_snapshot().get("unresolved") or [])
            except Exception:  # noqa: BLE001 - unknown is not zero
                deep_pending = None
        deep_decision = _multi_round_policy.deep_round(
            round_index, pending_attempts=deep_pending)
        if is_deep_round and not deep_decision.allowed:
            terminal_refusal = {
                "code": "usage_unresolved",
                "reason": "deep_round_pending_usage",
                "scope": task_scope_name,
                "sent": False,
            }
            record = {
                "round": round_index,
                "status": "refused",
                "refusal_code": "usage_unresolved",
                "refusal": terminal_refusal,
                "pending_attempts": deep_pending,
            }
            rounds.append(record)
            print(json.dumps(record, ensure_ascii=False))
            break
        round_branches: list[StrategyBranch | None] = _multi_round_policy.branches(
            round_index,
            failure_kind=last_failure_kind,
            has_incremental_base=(
                bool(getattr(args, "incremental_best_patch", False))
                and best_incremental is not None
                and last_failure_kind != "coverage_collapsed"
            ),
            deep_round=is_deep_round,
        )

        round_branch_results: list[tuple[PatchBeamEvaluation, dict[str, object], str, str, object, dict[str, object] | None]] = []
        for branch_idx, branch in enumerate(round_branches):
            # The prompt is part of the audit trail: a round can only be explained
            # if the exact evidence the model saw is kept next to its diff.
            round_dir = (
                out_root / f"round-{round_index}"
                if branch_idx == 0
                else out_root / f"round-{round_index}-b{branch_idx}"
            )
            round_dir.mkdir(parents=True, exist_ok=True)
            if suite is not None:
                warm.reset_src()
            round_incremental_base = _multi_round_policy.incremental_base(
                best_incremental,
                enabled=bool(getattr(args, "incremental_best_patch", False)),
                failure_kind=last_failure_kind,
            )
            round_crash_log = crash_log
            round_source_context = source_context
            round_previous = previous
            round_prior_observation = prior_observation
            if branch is not None:
                branch_note = (
                    f"BEAM STRATEGY #{branch_idx + 1} ({branch.name}): "
                    f"{branch.prompt}\n"
                )
                round_prior_observation = (branch_note + round_prior_observation)[:6000]
                if round_previous is not None:
                    round_previous = PatchDiffAttempt(
                        round_index=round_previous.round_index,
                        diff_text=round_previous.diff_text,
                        feedback=(branch_note + (round_previous.feedback or ""))[:6000],
                        applies_cleanly=round_previous.applies_cleanly,
                        compile_ok=round_previous.compile_ok,
                        crash_cleared=round_previous.crash_cleared,
                        note=round_previous.note,
                    )
            if round_incremental_base is not None:
                if round_incremental_base.get("kind") == "leak_cleanup_on_crash_free_base":
                    inc_note = (
                        "CRASH-FREE LEAK-CLEANUP BASE (round "
                        f"{round_incremental_base.get('round')}): the source "
                        "snapshot ALREADY contains your compiled patch that "
                        "eliminated the crash (poc_after=0) but LeakSanitizer "
                        "still reports a leak. Keep the crash fix intact and add "
                        "only the missing thread synchronisation / ownership "
                        "cleanup on the existing free paths to eliminate the "
                        "leak; do NOT revert the crash fix and do NOT delete "
                        "existing free() calls.\n")
                elif round_incremental_base.get("kind") == "crash_signature_progressed":
                    round_crash_log = str(
                        round_incremental_base.get("progressed_crash_log")
                        or crash_log)
                    round_source_context = str(
                        round_incremental_base.get("progressed_source_context")
                        or source_context)
                    inc_note = (
                        "MULTI-BUG PROGRESSIVE BASE (round "
                        f"{round_incremental_base.get('round')}, depth "
                        f"{round_incremental_base.get('progression_depth', 1)}): "
                        "the source snapshot ALREADY contains your compiled, "
                        "non-collapsing fix that eliminated the earlier crash "
                        f"({round_incremental_base.get('eliminated_sig', '')}). "
                        "The same PoC now exposes a distinct downstream bug "
                        f"({round_incremental_base.get('new_sig', '')}) shown in "
                        "crash_log_excerpt. Make ONLY the minimal additional edit "
                        "on top of the current tree to fix this NEW downstream "
                        "bug; do NOT revert or rewrite the earlier fix.\n")
                else:
                    inc_note = (
                        "INCREMENTAL BEST-SO-FAR BASE (round "
                        f"{round_incremental_base.get('round')}, stress crashes "
                        f"{round_incremental_base.get('variant_crashes')}): the "
                        "source snapshot already contains this best cumulative patch. "
                        "Return only the minimal ADDITIONAL edits on top of it to fix "
                        "the remaining crash(es); do not revert prior edits or "
                        "reintroduce skipped parsing paths.\n")
                if is_deep_round:
                    round_prior_observation = (
                        inc_note[:600] + round_prior_observation[:2400])[:3000]
                else:
                    round_prior_observation = (
                        inc_note + round_prior_observation)[:6000]
                round_prior_observation = merge_incremental_stress_feedback(
                    round_prior_observation,
                    round_incremental_base,
                    is_deep_round=is_deep_round,
                )
            request_options: dict[str, object] | None = None
            compact_context = False
            if is_deep_round:
                # Final bounded deep fallback: previous diff + precise failure
                # summary + a tightly trimmed crash/source header only.
                compact_context = True
                request_options = dict(deep_decision.request_options)
                round_crash_log = round_crash_log[:2200]
                round_source_context = round_source_context[:3000]
                round_prior_observation = round_prior_observation[:3000]
                if previous is not None:
                    round_previous = PatchDiffAttempt(
                        round_index=previous.round_index,
                        diff_text=previous.diff_text[:3500],
                        feedback=previous.feedback[:4500],
                        applies_cleanly=previous.applies_cleanly,
                        compile_ok=previous.compile_ok,
                        crash_cleared=previous.crash_cleared,
                        note=previous.note,
                    )
            prompt = build_patch_prompt(
                project=args.project,
                root_cause=args.root_cause,
                crash_log=round_crash_log,
                source_context=round_source_context,
                previous_attempt=round_previous,
            )
            if is_deep_round and len(prompt) > _DEEP_PROMPT_CHAR_BUDGET:
                excess = len(prompt) - _DEEP_PROMPT_CHAR_BUDGET
                trimmed_source = round_source_context[
                    :max(0, len(round_source_context) - excess - 64)]
                prompt = build_patch_prompt(
                    project=args.project,
                    root_cause=args.root_cause,
                    crash_log=round_crash_log,
                    source_context=trimmed_source,
                    previous_attempt=round_previous,
                )
                if len(prompt) > _DEEP_PROMPT_CHAR_BUDGET:
                    prompt = prompt[:_DEEP_PROMPT_CHAR_BUDGET]
            round_prompt_chars = len(prompt)
            (round_dir / "prompt.txt").write_text(
                prompt, encoding="utf-8", newline="\n")
            round_llm = planner_llm if is_deep_round else llm
            round_model_role = "planner_repair" if is_deep_round else "explorer"
            if args.generator == "investigator" and hasattr(generator, "planner_llm"):
                # In fast rounds the forced submit must also stay on the stable
                # explorer model; only the final deep round may use the planner.
                generator.planner_llm = planner_llm if is_deep_round else None
            escalated = False
            if (escalation_llm is not None
                    and consecutive_failures >= 2
                    and escalation_rounds_used < args.escalation_rounds):
                round_llm = escalation_llm
                round_model_role = "escalation"
                escalation_rounds_used += 1
                escalated = True
            if escalated:
                print(f"[round {round_index}] escalated to "
                      f"{getattr(escalation_llm, 'model', 'escalation')}")
            elif round_model_role == "planner_repair":
                print(f"[round {round_index}] compact deep repair with "
                      f"{getattr(round_llm, 'model', 'planner')}")
            call_llm = (
                round_llm if args.generator == "investigator"
                else _RoundLLMCounter(round_llm))
            call_kwargs: dict[str, object] = {
                "llm": call_llm,
                "project": args.project,
                "root_cause": args.root_cause,
                "crash_log": round_crash_log,
                "source_context": round_source_context,
                "previous_attempt": round_previous,
                "round_index": round_index,
            }
            if request_options is not None:
                call_kwargs["request_options"] = dict(request_options)
            if args.generator == "investigator":
                call_kwargs["require_probe"] = bool(require_probe)
                call_kwargs["prior_observation"] = round_prior_observation
                call_kwargs["compact_context"] = compact_context
                call_kwargs["rejected_patch_digests"] = set(seen_patch_shas)
                if round_incremental_base is not None:
                    call_kwargs["base_patch_text"] = str(
                        round_incremental_base.get("patch_text") or "")
            generation_error: Exception | None = None
            suggestion = None
            branch_spend_scopes = spend_scopes
            if generation_ledger is not None:
                sub_scope_name = f"{task_scope_name}:r{round_index}b{branch_idx}"
                sub_scope = generation_ledger.ensure_task_scope(sub_scope_name)
                if sub_scope:
                    branch_spend_scopes = (sub_scope,)
            try:
                with task_spend_scopes(branch_spend_scopes), agent_scope(
                        "PatchInvestigationAgent"), run_scope(generation_run_id):
                    suggestion = await generator.generate_llm_diff(**call_kwargs)
            except Exception as exc:  # refusal classification happens below
                generation_error = exc
            round_metrics = getattr(generator, "last_round_metrics", None)
            if (args.generator == "investigator"
                    and isinstance(round_metrics, dict)
                    and round_metrics.get("llm_calls")):
                round_stats = dict(round_metrics)
            else:
                counter = (
                    call_llm if isinstance(call_llm, _RoundLLMCounter) else None)
                model_name = str(getattr(round_llm, "model", "") or "")
                total_calls = counter.calls if counter is not None else 0
                round_stats = {
                    "llm_calls": {
                        "explorer": total_calls,
                        "planner": 0,
                        "total": total_calls,
                        "by_model": (
                            {model_name: total_calls} if model_name else {}),
                    },
                }
                if counter is not None:
                    round_stats["by_method"] = dict(counter.by_method)

            def annotate_round(record: dict[str, object]) -> dict[str, object]:
                record.setdefault(
                    "round_model", str(getattr(round_llm, "model", "") or ""))
                record.setdefault("round_model_role", round_model_role)
                record.setdefault(
                    "planner_model",
                    str(getattr(planner_llm, "model", "") or "")
                    if planner_llm is not None else "")
                record.setdefault("llm_calls", dict(round_stats.get("llm_calls") or {}))
                record.setdefault("round_metrics", dict(round_stats))
                record.setdefault(
                    "context_mode", "compact_deep" if is_deep_round else "full")
                record.setdefault("request_options", dict(request_options or {}))
                record.setdefault("deep_pending_attempts", deep_pending)
                record.setdefault("prompt_chars", round_prompt_chars)
                if branch is not None:
                    record.setdefault("beam_branch", branch_idx)
                    record.setdefault("beam_strategy", branch.name)
                if round_incremental_base is not None:
                    record.setdefault(
                        "incremental_base_round",
                        round_incremental_base.get("round"))
                    record.setdefault(
                        "incremental_base_sha256",
                        hashlib.sha256(
                            str(round_incremental_base.get("patch_text") or "")
                            .encode("utf-8")).hexdigest())
                record.setdefault(
                    "incremental_best_patch_enabled",
                    bool(getattr(args, "incremental_best_patch", False)))
                if planner_disabled_reason:
                    record.setdefault(
                        "planner_fallback_reason", planner_disabled_reason)
                return record

            if generation_error is not None:
                refusal = classify_refusal(generation_error)
                if refusal is not None:
                    record = annotate_round({
                        "round": round_index, "status": "refused",
                        "refusal_code": refusal.get("code", ""),
                        "refusal": refusal,
                        "model": str(getattr(round_llm, "model", "") or ""),
                        "note": f"{type(generation_error).__name__}: "
                                f"{generation_error}"[:600],
                    })
                    rounds.append(record)
                    print(json.dumps(record, ensure_ascii=False))
                    branch_tag = f":r{round_index}b{branch_idx}"
                    refusal_scope = str(refusal.get("scope") or "")
                    if (
                        str(refusal.get("code") or "") == "usage_unresolved"
                        and generation_ledger is not None
                        and refusal_scope.endswith(branch_tag)
                    ):
                        continue
                    terminal_refusal = refusal
                    break
                raise generation_error
            if suggestion is None:
                continue
            suggestion_refusal = getattr(suggestion, "refusal", None)
            if isinstance(suggestion_refusal, dict) and suggestion_refusal:
                record = annotate_round({
                    "round": round_index, "status": "refused",
                    "refusal_code": suggestion_refusal.get("code", ""),
                    "refusal": suggestion_refusal,
                    "model": str(getattr(round_llm, "model", "") or ""),
                    "note": str(getattr(suggestion, "note", "") or "")[:600],
                })
                rounds.append(record)
                print(json.dumps(record, ensure_ascii=False))
                branch_tag = f":r{round_index}b{branch_idx}"
                refusal_scope = str(suggestion_refusal.get("scope") or "")
                if (
                    str(suggestion_refusal.get("code") or "") == "usage_unresolved"
                    and generation_ledger is not None
                    and refusal_scope.endswith(branch_tag)
                ):
                    continue
                terminal_refusal = dict(suggestion_refusal)
                break
            if not suggestion.diff_text:
                is_llm_err = (
                    str(round_stats.get("status") or "").strip() == "llm_error"
                )
                triggered_fallback = should_fallback_from_planner(
                    is_deep_round=is_deep_round,
                    planner_is_distinct=(
                        planner_llm is not None and planner_llm is not llm
                    ),
                    round_stats=round_stats,
                    refusal=(
                        suggestion_refusal
                        if isinstance(suggestion_refusal, Mapping) else None
                    ),
                )
                if triggered_fallback and not planner_disabled_reason:
                    planner_disabled_reason = (
                        f"planner_llm_error_round_{round_index}"
                    )
                    print(
                        f"[round {round_index}] deep planner failed with "
                        "llm_error; falling back to explorer model "
                        f"({getattr(llm, 'model', 'explorer')}) for "
                        "subsequent rounds"
                    )
                rec = annotate_round({
                    "round": round_index,
                    "status": "llm_error" if is_llm_err else "no_diff",
                    "model": str(getattr(round_llm, "model", "") or ""),
                    "note": suggestion.note,
                })
                if triggered_fallback:
                    rec["planner_fallback_triggered"] = True
                    rec["planner_fallback_reason"] = planner_disabled_reason
                rounds.append(rec)
                print(
                    f"[round {round_index}] model returned no unified diff"
                    + (" (llm_error)" if is_llm_err else "")
                )
                if len(round_branches) == 1:
                    prev_runtime_fb = str(
                        prior_observation
                        or getattr(previous, "feedback", "")
                        or ""
                    ).strip()
                    if is_llm_err:
                        rejection_msg = (
                            (suggestion.note or "")
                            + "\nPrevious round hit a transient LLM/gateway "
                            "error; no patch was produced. Address the active "
                            "runtime failure below."
                        )
                    else:
                        rejection_msg = (
                            (suggestion.note or "")
                            + "\nYour previous attempt produced no usable diff "
                            "(semantic audit rejected or unparsable). Do NOT repeat "
                            "that edit; address the active runtime crash below."
                        )
                    preserved_fb = (
                        f"{rejection_msg}\n\n[ACTIVE RUNTIME FAILURE PRESERVED]\n"
                        f"{prev_runtime_fb}"
                        if prev_runtime_fb else rejection_msg
                    )
                    previous = PatchDiffAttempt(
                        round_index=round_index,
                        diff_text=str(getattr(previous, "diff_text", "") or ""),
                        feedback=preserved_fb[:4000],
                    )
                    consecutive_failures += 1
                    require_probe = False
                    prior_observation = preserved_fb[:3600]
                continue
            print(f"[round {round_index}] running container validation ...")
            raw_diff = suggestion.diff_text
            (round_dir / "patch.raw.diff").write_text(raw_diff, encoding="utf-8")
            anchored = anchor_diff(raw_diff, args.image, args.project)
            if anchored != raw_diff:
                (round_dir / "patch.reanchored.diff").write_text(
                    anchored, encoding="utf-8")
            patch_sha = hashlib.sha256(anchored.encode("utf-8")).hexdigest()
            if patch_sha in seen_patch_shas:
                record = annotate_round({
                    "round": round_index, "status": "duplicate_patch",
                    "patch_sha256": patch_sha,
                    "note": "byte-identical to an earlier round; no container run",
                    "escalated": escalated,
                    "model": str(getattr(round_llm, "model", "") or ""),
                })
                rounds.append(record)
                print(json.dumps(record, ensure_ascii=False))
                if len(round_branches) == 1:
                    consecutive_failures += 1
                    require_probe = False
                    prior_observation = (
                        "You resubmitted a byte-identical diff. It cannot change the "
                        "build. Edit the statement that performs the unsafe operation, "
                        "or take a runtime probe first.\n"
                        + (previous.feedback if previous is not None else ""))
                    previous = PatchDiffAttempt(
                        round_index=round_index, diff_text=anchored,
                        feedback=prior_observation)
                continue
            seen_patch_shas.add(patch_sha)
            receipt_prep: dict[str, object] = {"status": "disabled"}
            warm_build_sha = ""
            if suite is not None:
                receipt_prep, warm_build_sha = prepare_behavior_receipt(
                    warm=warm, suite=suite, commitment=commitment,
                    round_dir=round_dir, round_index=round_index,
                    task_id=args.task, image=args.image, project=args.project,
                    fuzzer=args.fuzzer, patch_sha256=patch_sha,
                    patch_text=anchored,
                    baseline_build_sha=baseline_build_sha,
                    receipts_root=receipts_root,
                    known_build_shas=seen_build_shas)
            print(json.dumps({"receipt": receipt_prep}, ensure_ascii=False))
            if warm_build_sha and warm_build_sha in seen_build_shas:
                record = annotate_round({
                    "round": round_index,
                    "status": "duplicate_build",
                    "escalated": escalated,
                    "model": str(getattr(round_llm, "model", "") or ""),
                    "patch_sha256": patch_sha,
                    "patched_build_sha256": warm_build_sha,
                    "note": (
                        "the rebuilt binary is byte-identical to an earlier round "
                        "or the vulnerable baseline; the container validator was "
                        "not run"),
                })
                rounds.append(record)
                print(json.dumps(record, ensure_ascii=False))
                if suite is not None:
                    warm.reset_src()
                if len(round_branches) == 1:
                    consecutive_failures += 1
                    require_probe = False
                    prior_observation = (
                        "Your edit rebuilt to a binary identical to an earlier round "
                        "or the vulnerable baseline, so it has no observable effect. "
                        "Change the statement that performs the unsafe operation, not "
                        "comments, whitespace, or equivalent arithmetic.\n"
                        + (previous.feedback if previous is not None else ""))[:2500]
                    previous = PatchDiffAttempt(
                        round_index=round_index, diff_text=anchored,
                        feedback=prior_observation)
                continue
            if warm_build_sha:
                seen_build_shas.add(warm_build_sha)
            outcome = await patch_port.verify_and_patch(
                PatchVerificationRequest(
                    candidate_id=receipt_candidate_id,
                    project=args.project,
                    image=args.image,
                    fuzzer=args.fuzzer,
                    poc_path=str(args.poc),
                    corpus_dir=str(suite.root if suite is not None else args.corpus),
                    crash_log=crash_log,
                    crash_frame=args.crash_frame,
                    root_cause=args.root_cause,
                    patch_text=anchored,
                    out_dir=str(round_dir),
                    max_rounds=1,
                    source_context=source_context,
                ),
                context=SimpleNamespace(task=SimpleNamespace(task_id=args.task)),
            )
            record = annotate_round({
                "round": round_index,
                "escalated": escalated,
                "model": str(getattr(round_llm, "model", "") or ""),
                "patch_sha256": patch_sha,
                "applies_cleanly": outcome.applied,
                "patched_build_sha256": outcome.patched_build_sha256,
                "vuln_build_sha256": outcome.vuln_build_sha256,
                "poc_exit_code_after": outcome.poc_exit_code_after,
                "ft_baseline": outcome.ft_baseline,
                "ft_fixed": outcome.ft_fixed,
                "fix_validated": outcome.fix_validated,
                "verified": outcome.verified,
                "leak_check_status": outcome.leak_check_status,
                "semantic_audit": dict(outcome.semantic_audit),
                "reasons": list(outcome.reasons),
                "notes": outcome.notes,
                "behavior_receipt": receipt_prep,
                "receipt_build_match": bool(
                    warm_build_sha
                    and warm_build_sha == outcome.patched_build_sha256),
            })
            rounds.append(record)
            print(json.dumps(record, ensure_ascii=False))
            final = (round_index, outcome)
            stress_record: dict[str, object] | None = None
            poc_clear = bool(
                outcome.applied and outcome.poc_exit_code_after == 0
                and "poc_still_triggers" not in set(outcome.reasons))
            if (stress_tester is not None and poc_clear
                    and outcome.leak_check_status == "clean"):
                stress = stress_tester.run(anchored, apply_patch=False)
                stress_record = stress.as_dict()
                (round_dir / "stress.json").write_text(
                    json.dumps(stress_record, ensure_ascii=False, indent=2),
                    encoding="utf-8")
                record["stress"] = stress_record
                print(json.dumps({"stress_status": stress_record.get("status")},
                                 ensure_ascii=False))
            if suite is not None:
                reset_after = warm.reset_src()
                record["reset_after_rc"] = getattr(reset_after, "rc", None)
            stress_clean = (stress_record is None
                            or stress_is_clean(stress_record))
            ft_collapsed_flag = is_ft_collapsed(outcome)
            variant_crashes = stress_crashed_count(stress_record)
            beam_candidate = PatchBeamCandidate(
                diff_text=anchored,
                strategy=(branch.name if branch is not None else f"round_{round_index}"),
                parent_sha256=(
                    hashlib.sha256(
                        str(round_incremental_base.get("patch_text") or "").encode("utf-8")
                    ).hexdigest()
                    if round_incremental_base is not None else ""
                ),
                round_index=round_index,
            )
            beam_eval = PatchBeamEvaluation(
                applied=bool(outcome.applied),
                verified=bool(outcome.verified),
                strict_verified=bool(outcome.verified and stress_clean),
                poc_cleared=poc_clear,
                leak_clean=(str(outcome.leak_check_status or "") == "clean"),
                stress_clean=bool(stress_record is not None and stress_is_clean(stress_record)),
                ft_collapsed=ft_collapsed_flag,
                variant_crashes=variant_crashes,
                ft_baseline=outcome.ft_baseline,
                ft_fixed=outcome.ft_fixed,
                build_sha256=str(outcome.patched_build_sha256 or ""),
                reasons=tuple(str(r) for r in (outcome.reasons or [])),
            )
            _multi_round_policy.record(
                beam_candidate, beam_eval, record, branch_index=branch_idx)
            if bool(getattr(args, "incremental_best_patch", False)):
                ft_ok = ft_not_collapsed(outcome)
                _per_file_receipt_ok = (
                    str(driver_mode or "") == "per_file_afl"
                    and record.get("receipt_build_match") is True
                    and not is_ft_collapsed(outcome)
                )
                stress_status = (
                    str(stress_record.get("status") or "")
                    if isinstance(stress_record, dict) else "")
                if not ft_ok and not _per_file_receipt_ok:
                    if (
                        len(round_branches) == 1
                        and best_incremental is not None
                        and is_ft_collapsed(outcome)
                    ):
                        record["incremental_fallback"] = (
                            "ft_collapsed_to_original_baseline")
                        best_incremental = None
                elif (
                    poc_clear
                    and outcome.leak_check_status == "clean"
                    and stress_status in {
                        "bandaid_patch_bypassed",
                        "stateful_unverified_regression",
                        "introduced_regression",
                    }
                ):
                    record["incremental_variant_crashes"] = variant_crashes
                    best_crashes = (
                        int(best_incremental.get("variant_crashes", 0))
                        if best_incremental is not None
                        and best_incremental.get("kind") != "crash_signature_progressed"
                        else None)
                    if _multi_round_policy.accepts_incremental(
                        best_incremental,
                        "stress_variant_repair",
                        variant_crashes=variant_crashes,
                    ):
                        best_incremental = {
                            "kind": "stress_variant_repair",
                            "round": round_index,
                            "patch_text": anchored,
                            "variant_crashes": variant_crashes,
                            "ft_baseline": outcome.ft_baseline,
                            "ft_fixed": outcome.ft_fixed,
                            "patch_sha256": patch_sha,
                            "stress_feedback": format_stress_failure(stress_record),
                        }
                        record["incremental_best_retained"] = True
                        record["incremental_kind"] = "stress_variant_repair"
                        (out_root / "incremental_best_patch.diff").write_text(
                            anchored, encoding="utf-8", newline="\n")
                    else:
                        record["incremental_best_rejected"] = (
                            f"variant_crashes {variant_crashes} > best "
                            f"{best_crashes}; keeping prior best")
                elif (
                    outcome.applied
                    and poc_clear
                    and outcome.leak_check_status != "clean"
                    and _multi_round_policy.accepts_incremental(
                        best_incremental,
                        "leak_cleanup_on_crash_free_base",
                    )
                ):
                    best_incremental = {
                        "kind": "leak_cleanup_on_crash_free_base",
                        "round": round_index,
                        "patch_text": anchored,
                        "variant_crashes": 0,
                        "ft_baseline": outcome.ft_baseline,
                        "ft_fixed": outcome.ft_fixed,
                        "patch_sha256": patch_sha,
                    }
                    record["incremental_best_retained"] = True
                    record["incremental_kind"] = (
                        "leak_cleanup_on_crash_free_base")
                    (out_root / "incremental_best_patch.diff").write_text(
                        anchored, encoding="utf-8", newline="\n")
                elif (
                    outcome.applied
                    and not poc_clear
                    and "poc_still_triggers" in set(outcome.reasons or ())
                    and bool((outcome.semantic_audit or {}).get("passed", True))
                    and outcome.patched_build_sha256
                    and outcome.patched_build_sha256 != outcome.vuln_build_sha256
                    and _multi_round_policy.accepts_incremental(
                        best_incremental,
                        "crash_signature_progressed",
                    )
                    and progressed_depth < 3
                ):
                    outcome_logs = dict(getattr(outcome, "logs", {}) or {})
                    poc_after_path = outcome_logs.get("poc_after") or ""
                    if poc_after_path and Path(poc_after_path).is_file():
                        poc_after_text = Path(poc_after_path).read_text(
                            encoding="utf-8", errors="replace")
                        new_sig = extract_crash_signature(poc_after_text)
                        if is_distinct_crash_progression(new_sig, seen_crash_sigs):
                            prev_sig_label = (
                                seen_crash_sigs[-1].get("canonical", "")
                                if seen_crash_sigs else "")
                            seen_crash_sigs.append(new_sig)
                            progressed_depth += 1
                            prog_crash_log = crash_excerpt(
                                Path(poc_after_path), 6000)
                            new_frames = extract_project_frames(
                                poc_after_text,
                                max_frames=max(4, int(args.auto_frames or 4)),
                                include_secondary_stacks=True,
                            )
                            prog_crash_frame = (
                                new_frames[0] if new_frames else args.crash_frame)
                            try:
                                prog_source_context = build_source_context(
                                    args.image,
                                    prog_crash_frame,
                                    extra_frames=new_frames[1:4],
                                    auto_frames=args.auto_frames,
                                    crash_log_text=prog_crash_log,
                                )
                            except Exception:
                                prog_source_context = source_context
                            best_incremental = {
                                "kind": "crash_signature_progressed",
                                "round": round_index,
                                "patch_text": anchored,
                                "variant_crashes": 0,
                                "ft_baseline": outcome.ft_baseline,
                                "ft_fixed": outcome.ft_fixed,
                                "patch_sha256": patch_sha,
                                "progression_depth": progressed_depth,
                                "eliminated_sig": prev_sig_label,
                                "new_sig": new_sig.get("canonical", ""),
                                "progressed_crash_log": prog_crash_log,
                                "progressed_source_context": prog_source_context,
                            }
                            record["incremental_best_retained"] = True
                            record["incremental_kind"] = "crash_signature_progressed"
                            record["crash_signature_progressed"] = {
                                "eliminated_sig": prev_sig_label,
                                "new_sig": new_sig,
                                "progression_depth": progressed_depth,
                            }
                            (out_root / "incremental_best_patch.diff").write_text(
                                anchored, encoding="utf-8", newline="\n")
                            print(json.dumps({
                                "crash_signature_progressed": record["crash_signature_progressed"],
                            }, ensure_ascii=False))
                elif (best_incremental is not None
                      and round_incremental_base is not None):
                    record["incremental_best_kept"] = True
            round_branch_results.append(
                (beam_eval, record, anchored, suggestion.diff_text, outcome, stress_record)
            )
            if outcome.verified and stress_clean:
                strict_hit = True
                break

        if terminal_refusal is not None or strict_hit:
            break
        if not round_branch_results:
            if len(round_branches) > 1:
                consecutive_failures += 1
            continue
        round_branch_results.sort(key=lambda item: item[0].rank_key(), reverse=True)
        _best_eval, _best_rec, best_anchored, best_raw, best_outcome, best_stress = round_branch_results[0]
        final = (round_index, best_outcome)
        last_failure_kind = classify_failure_kind(best_outcome, best_stress)
        if best_stress is None or stress_is_clean(best_stress):
            best_stress_clean = True
        else:
            best_stress_clean = False
        leak_ownership_map = ""
        if ("leak_detected" in set(getattr(best_outcome, "reasons", []) or [])
                and source_root is not None):
            try:
                from vulnagent.research.code_browser import WorkspaceCodeBrowser
                from vulnagent.verification.leak_ownership import (
                    LeakOwnershipContextBuilder,
                )
                _leak_logs = dict(getattr(best_outcome, "logs", {}) or {})
                _leak_text = ""
                for _key in ("leak_poc", "leak_corpus"):
                    _leak_path = _leak_logs.get(_key) or ""
                    if _leak_path and Path(_leak_path).is_file():
                        _leak_text = Path(_leak_path).read_text(
                            encoding="utf-8", errors="replace")
                        break
                if _leak_text:
                    _browser = WorkspaceCodeBrowser(source_root)
                    leak_ownership_map = LeakOwnershipContextBuilder(
                        source_root).build(
                        _leak_text,
                        lambda query: _browser.search_text(query, max_hits=20))
            except Exception:  # noqa: BLE001 - feedback stays valid without map
                leak_ownership_map = ""
        feedback = feedback_for(
            best_outcome, patch_diff=best_anchored,
            ownership_map=leak_ownership_map)
        if not best_outcome.applied:
            _best_round_dir = out_root / f"round-{round_index}"
            _comp_err = extract_compiler_errors(_best_round_dir / "warm_compile.log")
            if not _comp_err:
                _comp_err = extract_compiler_errors(_best_round_dir / "compile.log")
            if _comp_err:
                feedback = (
                    "[COMPILER ERROR ON PREVIOUS EDIT — FIX THIS BEFORE SUBMITTING]\n"
                    f"{_comp_err}\n\n"
                    + feedback
                )
        if best_stress is not None and not best_stress_clean:
            feedback = format_stress_failure(best_stress) + "\n" + feedback
        if best_outcome.patched_build_sha256 and (
                best_outcome.patched_build_sha256 == previous_build_sha):
            feedback = (
                "the rebuild is byte-identical to your previous attempt "
                f"(build sha {best_outcome.patched_build_sha256[:12]}), so this edit "
                "has no observable effect. Change the statement that performs "
                "the unsafe operation itself.\n" + feedback)
        if best_outcome.patched_build_sha256:
            previous_build_sha = best_outcome.patched_build_sha256
        consecutive_failures += 1
        same_site_repeat = False
        progressed_info = _best_rec.get("crash_signature_progressed")
        if isinstance(progressed_info, dict) and progressed_info:
            new_sig_obj = progressed_info.get("new_sig") or {}
            feedback = (
                "MULTI-BUG PROGRESSION CONFIRMED: your patch cleanly eliminated "
                f"the previous bug ({progressed_info.get('eliminated_sig', '')}) "
                "with functional coverage preserved, and has been RETAINED as "
                "the incremental base for the next round. The same PoC now "
                "reaches a distinct downstream bug "
                f"({new_sig_obj.get('canonical', '')}) shown below. Add ONLY "
                "the minimal fix for this new bug on top of the current tree.\n"
                + feedback
            )
            new_top_file = str(new_sig_obj.get("top_file") or "")
            if new_top_file:
                last_crash_site = f"{new_top_file}:{new_sig_obj.get('top_func') or ''}"
        elif (
            best_outcome.applied
            and "poc_still_triggers" in set(best_outcome.reasons or ())
        ):
            outcome_logs = dict(getattr(best_outcome, "logs", {}) or {})
            poc_after_path = outcome_logs.get("poc_after") or ""
            if poc_after_path and Path(poc_after_path).is_file():
                after_frames = extract_project_frames(
                    Path(poc_after_path).read_text(encoding="utf-8", errors="replace"),
                    max_frames=3,
                    include_secondary_stacks=False,
                )
                current_site = after_frames[0] if after_frames else ""
                progression = (
                    downstream_line_progression(
                        last_crash_site, current_site, best_outcome)
                    if current_site else None
                )
                if progression is not None:
                    _best_rec[str(progression["kind"])] = {
                        key: value for key, value in progression.items()
                        if key != "feedback"
                    }
                    # Promote a verified same-function downstream line progression
                    # into ``best_incremental`` so the next round builds directly on
                    # top of the working upstream fix instead of regenerating from an
                    # unpatched tree and regressing back to the original crash line.
                    _prog_behavior_ok = (
                        not is_ft_collapsed(best_outcome)
                        and (
                            ft_not_collapsed(best_outcome)
                            or (
                                str(driver_mode or "") == "per_file_afl"
                                and _best_rec.get("receipt_build_match") is True
                            )
                        )
                    )
                    if (
                        str(progression.get("kind") or "") == "downstream_line_progression"
                        and bool(getattr(args, "incremental_best_patch", False))
                        and best_outcome.applied
                        and bool((best_outcome.semantic_audit or {}).get("passed", True))
                        and best_outcome.patched_build_sha256
                        and best_outcome.patched_build_sha256 != best_outcome.vuln_build_sha256
                        and _prog_behavior_ok
                        and progressed_depth < 3
                        and _multi_round_policy.accepts_incremental(
                            best_incremental, "crash_signature_progressed",
                        )
                    ):
                        progressed_depth += 1
                        _prog_log = crash_excerpt(Path(poc_after_path), 6000)
                        _prog_frames = extract_project_frames(
                            Path(poc_after_path).read_text(encoding="utf-8", errors="replace"),
                            max_frames=max(4, int(args.auto_frames or 4)),
                            include_secondary_stacks=True,
                        )
                        _prog_frame = _prog_frames[0] if _prog_frames else current_site
                        try:
                            _prog_ctx = build_source_context(
                                args.image,
                                _prog_frame,
                                extra_frames=_prog_frames[1:4],
                                auto_frames=args.auto_frames,
                                crash_log_text=_prog_log,
                            )
                        except Exception:
                            _prog_ctx = source_context
                        best_incremental = {
                            "kind": "crash_signature_progressed",
                            "round": round_index,
                            "patch_text": best_anchored,
                            "variant_crashes": 0,
                            "ft_baseline": best_outcome.ft_baseline,
                            "ft_fixed": best_outcome.ft_fixed,
                            "patch_sha256": str(_best_rec.get("patch_sha256") or ""),
                            "progression_depth": progressed_depth,
                            "eliminated_sig": str(progression.get("old_site") or ""),
                            "new_sig": str(progression.get("new_site") or current_site),
                            "progressed_crash_log": _prog_log,
                            "progressed_source_context": _prog_ctx,
                        }
                        _best_rec["incremental_best_retained"] = True
                        _best_rec["incremental_kind"] = "crash_signature_progressed"
                        (out_root / "incremental_best_patch.diff").write_text(
                            best_anchored, encoding="utf-8", newline="\n")
                        print(json.dumps({
                            "downstream_line_progression_retained": {
                                "old_site": progression.get("old_site"),
                                "new_site": progression.get("new_site"),
                                "progression_depth": progressed_depth,
                            },
                        }, ensure_ascii=False))
                    feedback = (
                        str(progression["feedback"]) + "\n"
                        "[PREVIOUS COMPILED CUMULATIVE PATCH — preserve its "
                        "valid fix and add the next guard]\n"
                        + best_anchored + "\n" + feedback
                    )
                elif current_site and (
                    current_site == last_crash_site
                    or current_site.partition(":")[0] == initial_crash_site.partition(":")[0]
                ):
                    same_site_repeat = True
                    feedback = (
                        f"SAME-SITE REPEAT CRASH ESCALATION ({current_site}): your rebuilt "
                        "binary changed build SHA yet STILL crashes in the same location. "
                        "Do NOT guess another small tweak on the exact same line. "
                        "1) Call probe_runtime_values with simple read-only printf expressions "
                        "(lengths, offsets, pointers, sizes) just before the crash line so you "
                        "see real runtime values on poc.bin. "
                        "2) Inspect caller frames #1..#4, the harness LLVMFuzzerTestOneInput, "
                        "and (for UAF) the freed-by stack to fix the true upstream invariant.\n"
                        + feedback
                    )
                if current_site:
                    last_crash_site = current_site
        previous = PatchDiffAttempt(
            round_index=round_index,
            diff_text=best_raw,
            feedback=feedback,
            applies_cleanly=best_outcome.applied,
            compile_ok=best_outcome.applied,
            crash_cleared="poc_still_triggers" not in set(best_outcome.reasons),
        )
        require_probe = bool(
            getattr(args, "runtime_probe", False)
            and same_site_repeat
            and round_index == 1
        )
        prior_observation = feedback[:6000]

    last_stress = next(
        (item.get("stress") for item in reversed(rounds) if item.get("stress")),
        None,
    )
    strict_verified = bool(
        final
        and final[1].verified
        and (not last_stress or stress_is_clean(last_stress))
    )
    summary = {
        "task": args.task,
        "project": args.project,
        "image": args.image,
        "fuzzer": args.fuzzer,
        "poc": str(Path(args.poc).resolve()),
        "corpus": str(Path(args.corpus).resolve()),
        "crash_frame": args.crash_frame,
        "root_cause": args.root_cause,
        "status": (
            "refused" if terminal_refusal is not None
            else ("strict_verified" if strict_verified else "completed")),
        "refusal_code": (
            str(terminal_refusal.get("code") or "")
            if terminal_refusal is not None else ""),
        "refusal": dict(terminal_refusal or {}),
        "model": getattr(llm, "model", ""),
        "explorer_model": getattr(llm, "model", ""),
        "planner_model": (
            getattr(planner_llm, "model", "") if planner_llm is not None else ""),
        "planner_round": planner_round,
        "planner_request_options": {
            "reasoning_effort": "low",
            "max_tokens": 6144,
            "timeout_seconds": planner_timeout,
            "prompt_char_budget": _DEEP_PROMPT_CHAR_BUDGET,
        },
        "model_routing": {
            "explorer": getattr(llm, "model", ""),
            "planner": (
                getattr(planner_llm, "model", "")
                if planner_llm is not None else ""),
            "fast_rounds": (
                f"1-{planner_round - 1}" if planner_round > 1 else ""),
            "deep_rounds": (
                f"{planner_round}+" if planner_llm is not None else ""),
            "deep_context": "compact_6k" if planner_llm is not None else "",
            "round2_repair": (
                "planner"
                if planner_llm is not None and planner_round <= 2
                else "explorer"),
        },
        "generator": args.generator,
        "arm": arm,
        "run_id": generation_run_id,
        "task_scope": task_scope or "",
        "runtime_probe": bool(args.runtime_probe),
        "overlay_build": bool(getattr(args, "overlay_build", False)),
        "stress_gate": bool(args.stress_gate),
        "behavior_receipts": bool(suite is not None),
        "incremental_best_patch": bool(
            getattr(args, "incremental_best_patch", False)),
        "incremental_best_round": (
            best_incremental.get("round") if best_incremental else None),
        "incremental_best_kind": (
            best_incremental.get("kind") if best_incremental else None),
        "incremental_best_variant_crashes": (
            best_incremental.get("variant_crashes")
            if best_incremental else None),
        "crash_signature_progressions": [
            r.get("crash_signature_progressed")
            for r in rounds
            if r.get("crash_signature_progressed")
        ],
        "driver_mode": driver_mode if warm is not None else "",
        "baseline_suite": (suite.as_dict() if suite is not None else None),
        "baseline_suite_sha256": (
            commitment.suite_sha256 if commitment is not None else ""),
        "baseline_build_sha256": baseline_build_sha,
        "crash_scope_audit": crash_scope_audit,
        "root_cause_scope": root_cause_scope_dict,
        "diagnosis_context": diagnosis_context,
        "beam_width": beam_width,
        "beam_trace": beam_trace,
        "beam_best": (
            {
                "strategy": beam_entries[0][0].strategy,
                "round_index": beam_entries[0][0].round_index,
                "patch_sha256": beam_entries[0][0].digest,
                "evaluation": beam_entries[0][1].as_dict(),
            }
            if beam_entries else None
        ),
        "investigator_harness_files": list(investigator_harness_files),
        "investigator_build_files": list(investigator_build_files),
        "escalation_rounds_used": escalation_rounds_used,
        "stress_status": (last_stress or {}).get("status", ""),
        "rounds": rounds,
        "verified": bool(final and final[1].verified),
        "strict_verified": strict_verified,
        "final_certificate": (
            final[1].certificate_path if final else ""
        ),
    }
    (out_root / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"verified": summary["verified"],
                      "strict_verified": strict_verified,
                      "rounds": len(rounds)}, ensure_ascii=False))
    return 0 if strict_verified else 2


def read_file_from_image(image: str, project: str, rel_path: str) -> str:
    """Return one repository file from the image (read-only, no network)."""
    script = (
        f"cd /src/{project} 2>/dev/null || cd /src; "
        f"if [ -f {rel_path} ]; then cat {rel_path}; fi"
    )
    proc = subprocess.run(
        ["docker", "run", "--pull=never", "--rm", "--network", "none",
         image, "/bin/bash", "-c", script],
        capture_output=True, text=True, errors="replace", timeout=180,
    )
    return proc.stdout if proc.returncode == 0 else ""


def export_source_tree(image: str, project: str, out_root: Path) -> Path:
    """Copy ``/src/<project>`` out of the vulnerable image once, read-only."""
    target = out_root / "source" / project
    complete_marker = out_root / "source" / f".{project}.export-complete"
    if complete_marker.is_file():
        return target
    target.parent.mkdir(parents=True, exist_ok=True)
    created = subprocess.run(
        ["docker", "create", "--pull=never", image],
        capture_output=True, text=True, timeout=120,
    )
    if created.returncode != 0:
        raise RuntimeError(f"docker create failed: {created.stderr[:300]}")
    container = created.stdout.strip()

    def remove_partial_copy() -> None:
        """Remove only this export's partial copy, including read-only files."""
        if not target.exists():
            return
        import shutil
        import stat

        def force_write(func, path, _exc_info) -> None:
            Path(path).chmod(stat.S_IWRITE)
            func(path)

        shutil.rmtree(target, onerror=force_write)

    try:
        # An unmarked directory may be a partial copy left by an earlier
        # interrupted export; never mistake it for a complete source tree.
        remove_partial_copy()
        proc = subprocess.run(
            ["docker", "cp", f"{container}:/src/{project}", str(target)],
            capture_output=True, text=True, timeout=300,
        )
        if proc.returncode != 0:
            # ``docker cp`` on Windows cannot materialise Linux symlinks without
            # SeCreateSymbolicLinkPrivilege (e.g. ndpi/packages/debian/ubuntu).
            # Its partial output can contain read-only Git pack files, so clean
            # this task's copy before streaming a complete tar instead.
            remove_partial_copy()
            # Stream a tar of just /src/<project> and extract regular files and
            # directories; symlinks are recorded as small text placeholders so
            # the read-only source browser can still resolve real source files.
            import io
            import tarfile

            streamed = subprocess.run(
                ["docker", "run", "--pull=never", "--rm", "--network", "none",
                 image, "/bin/bash", "-c",
                 f"tar -cf - -C /src {project}"],
                capture_output=True, timeout=300,
            )
            if streamed.returncode != 0:
                raise RuntimeError(
                    f"docker cp failed: {proc.stderr[:300]}; "
                    f"tar export failed: {streamed.stderr[:200]}")
            target.mkdir(parents=True, exist_ok=True)
            prefix = f"{project}/"
            extracted = 0
            with tarfile.open(fileobj=io.BytesIO(streamed.stdout), mode="r:") as tf:
                for member in tf.getmembers():
                    name = member.name.lstrip("./")
                    if not name.startswith(prefix):
                        continue
                    member.name = name[len(prefix):]
                    if not member.name:
                        continue
                    dest = (target / member.name).resolve()
                    if not str(dest).startswith(str(target.resolve())):
                        continue
                    if member.isreg():
                        with tf.extractfile(member) as fh:
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            dest.write_bytes(fh.read())
                        extracted += 1
                    elif member.isdir():
                        dest.mkdir(parents=True, exist_ok=True)
                    elif member.issym() or member.islnk():
                        # Windows cannot create symlinks without elevation;
                        # skip link-only packaging metadata rather than fail.
                        continue
            if extracted == 0:
                raise RuntimeError(
                    f"tar export contained no regular files under /src/{project}")
        complete_marker.write_text(
            "source export completed\n", encoding="utf-8")
    finally:
        subprocess.run(["docker", "rm", container], capture_output=True, timeout=60)
    return target


def anchor_diff(diff: str, image: str, project: str) -> str:
    """Recompute hunk positions from the real files before the container runs."""
    paths: list[str] = []
    for line in diff.splitlines():
        if line.startswith("+++ "):
            rel = diff_target_path(line)
            if rel and rel not in paths:
                paths.append(rel)
    sources = {path: read_file_from_image(image, project, path) for path in paths}
    return reanchor_unified_diff(diff, sources)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--fuzzer", required=True)
    parser.add_argument("--poc", required=True)
    parser.add_argument("--corpus", required=True)
    parser.add_argument("--crash-log", required=True)
    parser.add_argument("--crash-frame", required=True,
                        help="container path:line of the top project frame")
    parser.add_argument("--root-cause", required=True)
    parser.add_argument("--extra-frame", action="append", default=[],
                        help="extra caller context: 'container/path.c:123'")
    parser.add_argument("--auto-frames", type=int, default=3,
                        help="how many project frames of the ASan stack to embed")
    parser.add_argument("--context-symbol", action="append", default=[],
                        help="extra context: 'src/file.c:function_name' or "
                             "'src/file.c:anything:LINE' to pin the excerpt")
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--max-rounds", type=int, default=3)
    parser.add_argument("--generator", choices=("legacy", "investigator"),
                        default="legacy",
                        help="legacy = one-shot diff prompt; investigator = bounded read-only tool loop")
    parser.add_argument("--arm", default="",
                        help="optional arm label for the per-run ledger task scope "
                             "task:<target>:<arm>:<run_id> (defaults to --generator)")
    parser.add_argument("--provider", default="deepseek")
    parser.add_argument("--model", default="")
    parser.add_argument(
        "--planner-model", default="",
        help=(
            "optional deep planner model for the final compact repair round; "
            "accepts 'fast' (deepseek-v4-flash), 'deep' "
            "(deepseek-v4.1-flash) or a literal model name"
        ),
    )
    parser.add_argument(
        "--planner-round", type=int, default=4,
        help="first round (1-based) allowed to use the deep planner model",
    )
    parser.add_argument(
        "--planner-timeout-seconds", type=float, default=180.0,
        help="per-request timeout for the deep planner client",
    )
    parser.add_argument(
        "--runtime-probe", action="store_true",
        help="give the investigator a warm container to read real runtime values",
    )
    parser.add_argument(
        "--overlay-build", action="store_true",
        help="mount /src/<project> as container-native ext4 overlay in WarmArvoContainer "
             "(avoids Windows bind-mount autotools/symlink failures)",
    )
    parser.add_argument(
        "--stress-gate", action="store_true",
        help="attack each verified patch with boundary variants before accepting it",
    )
    parser.add_argument("--stress-fuzz-seconds", type=int, default=30)
    parser.add_argument("--stress-variants", type=int, default=24)
    parser.add_argument("--stress-timeout", type=int, default=300)
    parser.add_argument(
        "--behavior-receipts", action="store_true",
        help="build a clean legal suite from the image, freeze it, and publish "
             "T0-T3 behavior receipts read by the patch gate",
    )
    parser.add_argument(
        "--incremental-best-patch", action="store_true",
        help="opt-in: keep the best stress-bypassed partial patch (PoC clear, "
             "LSan clean, ft not collapsed) as the next round's incremental base",
    )
    parser.add_argument(
        "--beam-width", type=int, default=2,
        help="Top-K orthogonal beam width on repair rounds (1=single branch, 2=Top-2 orthogonal strategies)",
    )
    parser.add_argument(
        "--diagnosis-json", default="",
        help="optional AnswersDenylist-clean Stage 3 RootCauseDiagnosis JSON to seed Round 1",
    )
    parser.add_argument(
        "--baseline-dir", default="",
        help="container directory of legitimate assets, e.g. /src/exif-samples/jpg",
    )
    parser.add_argument(
        "--baseline-local-dir", default="",
        help="host directory already holding legitimate samples (skips docker cp)",
    )
    parser.add_argument(
        "--baseline-suffix", action="append", default=[],
        help="asset suffix to consider (repeatable), e.g. .jpg",
    )
    parser.add_argument("--baseline-samples", type=int, default=5)
    parser.add_argument("--investigator-steps", type=int, default=10)
    parser.add_argument(
        "--escalation-rounds", type=int, default=3,
        help="max rounds handed to ESCALATION_MODEL after repeated failures",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return asyncio.run(main_async(args))


if __name__ == "__main__":
    sys.exit(main())
