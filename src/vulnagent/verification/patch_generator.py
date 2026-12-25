"""Automated patch generator.

Generates fix patches based on RCA results. ``generate`` is always a
*suggestion* producer: it never claims ``applies_cleanly`` / ``fixes_crash`` /
``verified`` by itself. In mock mode the result is additionally tagged
``simulated=True`` because no process ran at all. In real mode the result is
explicitly NOT VERIFIED until a real apply + compile + replay + regression
pipeline has run and its outcome is promoted through :meth:`apply_validation`.
Mock/non-mock configuration is never by itself evidence of a verified fix.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from vulnagent.llm.refusals import classify_refusal

__all__ = [
    "PatchDiffAttempt",
    "PatchResult",
    "PatchValidation",
    "PatchGenerator",
    "SemanticAudit",
    "audit_patch_semantics",
    "build_patch_prompt",
    "diff_has_real_change",
    "diff_target_path",
    "normalize_unified_diff",
    "reanchor_unified_diff",
    "strip_diff_fences",
]

_DIFF_FENCE_RE = re.compile(r"```(?:diff|patch)?\s*(.*?)```", re.DOTALL)
_DIFF_START_RE = re.compile(r"^(?:---|\+\+\+|diff --git)", re.MULTILINE)
_HUNK_HEADER_RE = re.compile(
    r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$")

#: Deallocation call spellings. ``free``/``delete`` plus the allocator-suffixed
#: family (``g_free``, ``xmlFree``, ``av_freep``, ``BN_free`` …). Removing one of
#: these without adding any is the classic pseudo-fix: the crash disappears
#: because the memory is never released, not because the lifetime is fixed.
_DEALLOC_RE = re.compile(
    r"\b(?:free|cfree)\s*\("
    r"|\b[A-Za-z_][A-Za-z0-9_]*(?:free|Free|FREEP?)\s*\("
    r"|\bdelete\s*(?:\[\s*\])?"
)
#: Synchronisation / ownership constructs that make a moved free legitimate.
_SYNC_RE = re.compile(
    r"pthread_mutex_(?:lock|unlock|trylock)"
    r"|\bmtx_(?:lock|unlock)"
    r"|\b(?:Enter|Leave)CriticalSection"
    r"|\bg_mutex_(?:lock|unlock)"
    r"|\b(?:std::)?(?:lock_guard|unique_lock|scoped_lock)\b"
    r"|\bstd::atomic\b|\batomic_[a-z]+\s*\("
    r"|\bref(?:count|_count|cnt)\b"
    r"|\bmutex\b|\bsem_(?:wait|post)\b|\bspin_lock\b"
    r"|\b__sync_[a-z_]+|\b__atomic_[a-z_]+"
    r"|\bInterlocked(?:Increment|Exchange|CompareExchange)"
    r"|\b[A-Za-z_]*Mutex(?:Lock|Unlock)\s*\(",
    re.IGNORECASE,
)
_RETURN_STMT_RE = re.compile(r"^\+\s*return\b[^;]*;")
_SIGNATURE_RE = re.compile(r"\)\s*\{\s*$")
_NOT_SIGNATURE_RE = re.compile(r"^\s*(?:if|for|while|switch|else|do)\b|\b(?:if|for|while)\s*\(")
_GUARD_PREFIX_RE = re.compile(
    r"^\s*(?:(?:else\s+)?if\b|else\b|for\b|while\b|switch\b|case\b|default\s*:|do\b)"
)
_FUNC_DECL_HEAD_RE = re.compile(
    r"^(?:[A-Za-z_][A-Za-z0-9_:*&<>\s]*\s+)?[A-Za-z_~][A-Za-z0-9_:~]*\s*\("
)
_BOOLEAN_EXPR_OP_RE = re.compile(r"(?:&&|\|\||==|!=|<=|>=|\?|\!)")


@dataclass(frozen=True, slots=True)
class SemanticAudit:
    """Deterministic verdict on what a unified diff *actually* changes.

    This exists because a model can make a crash disappear without fixing the
    defect: delete the only ``free`` (memory is never released — a leak), or
    ``return`` at the top of the parser (the bug is unreachable — a stub). Both
    are rejected before a container minute is spent, and the exact reason is fed
    back to the next round.
    """

    passed: bool
    flags: tuple[str, ...] = ()
    evidence: tuple[str, ...] = ()
    advice: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "passed": self.passed,
            "flags": list(self.flags),
            "evidence": list(self.evidence),
            "advice": self.advice,
        }


_ADVICE = {
    "removed_deallocation_only": (
        "Your diff deletes the deallocation (free/delete) without adding a "
        "symmetrical release or lock synchronisation. That leaks the memory "
        "instead of fixing the use-after-free. Keep the free and make it run "
        "only after every reader finished (mutex/refcount/lifetime ordering)."
    ),
    "early_return_stub": (
        "Your diff returns early at the top of the function, which skips the "
        "parser instead of fixing it. Remove the early return and repair the "
        "bounds/lifetime check at the operation that crashed."
    ),
    "hardcoded_poc_guard": (
        "Your diff special-cases the proof-of-concept size/bytes instead of the "
        "actual invariant. A different input with the same defect would still "
        "crash. Replace the literal comparison with the real bounds or state "
        "check that the parser must enforce."
    ),
    "assert_removed_or_disabled": (
        "Your diff removes or disables an assertion that documents the "
        "invariant. Deleting the check hides the defect; keep the assertion "
        "and fix the state that violates it."
    ),
    "dangling_branch_insertion": (
        "Your diff inserts statements directly beneath a brace-less if/else/for/while "
        "header while leaving the original single-statement body (or following else) "
        "outside braces, which silently alters control flow or causes a syntax error. "
        "Place the guard BEFORE the if/else chain or wrap the branch body in { ... }."
    ),
}

_HARDCODED_EQ_RE = re.compile(
    r"(?P<lhs>[A-Za-z_][A-Za-z0-9_.>\[\]\-]*)\s*(?:==|!=)\s*(?P<num>\d{3,})\b"
    r"|\b(?P<num2>\d{3,})\s*(?:==|!=)\s*(?P<rhs>[A-Za-z_][A-Za-z0-9_.>\[\]\-]*)"
)
_SIZE_LIKE_IDENT_RE = re.compile(
    r"(?:^|_)(?:size|sz|len|length|count|cnt|num|bytes|nbytes|buf|data|input|"
    r"payload|offset|ofs|idx|index|pos|cap|capacity|width|height|dim|cb|avail|"
    r"remain|remaining|total|chunk)(?:$|_)|\[[^\]]+\]",
    re.IGNORECASE,
)
_NON_SIZE_PROTOCOL_IDENT_RE = re.compile(
    r"(?:^|_)(?:port|sport|dport|usport|udport|hdr|header|proto|protocol|"
    r"type|tag|code|status|err|error|errno|cmd|op|opcode|flag|flags|version|"
    r"ver|magic|family|af|ethertype|state|mode|kind|class|id|"
    r"ovpn|openvpn|tls|ssl|quic|dns|http|smb|ssh|sip|rtp|rtcp|bgp|gre|icmp|tcp|udp|vlan)(?:$|_)",
    re.IGNORECASE,
)
_COMMON_SAFE_LITERALS = frozenset({
    100, 200, 204, 300, 301, 302, 304, 400, 401, 403, 404, 443, 500, 502, 503,
    1000, 10000, 100000,
})
_CONTROL_TRANSFER_RE = re.compile(r"\b(?:return|goto|break|continue)\b")
_NDEBUG_RE = re.compile(r"^\s*#\s*define\s+NDEBUG\b")
_ASSERT_RE = re.compile(r"\b(?:assert|_Static_assert)\s*\(")
_BRACELESS_CTRL_RE = re.compile(
    r"^\s*(?:(?:else\s+)?if\s*\(.*\)|else|for\s*\(.*\)|while\s*\(.*\))\s*(?://.*|/\*.*\*/)?$"
)


def _is_standard_boundary_literal(value: int) -> bool:
    if value in _COMMON_SAFE_LITERALS:
        return True
    if value > 0 and (value & (value - 1)) == 0:
        return True
    if value > 0 and ((value + 1) & value) == 0:
        return True
    return False


def _is_suspicious_hardcoded_literal_guard(line: str) -> bool:
    """Flag PoC-size special-casing while ignoring protocol/port/power-of-2 constants."""
    for match in _HARDCODED_EQ_RE.finditer(line):
        num_str = match.group("num") or match.group("num2") or ""
        ident = (match.group("lhs") or match.group("rhs") or "").strip()
        try:
            value = int(num_str)
        except ValueError:
            continue
        if _is_standard_boundary_literal(value):
            continue
        if _NON_SIZE_PROTOCOL_IDENT_RE.search(ident):
            continue
        if _SIZE_LIKE_IDENT_RE.search(ident):
            return True
    return False


def _looks_like_function_header(hunk: list[str], idx: int, text: str) -> bool:
    """Return True only when ``text`` is an actual function header, not a multiline ``if``."""
    if _NOT_SIGNATURE_RE.search(text):
        return False
    # Multiline condition/call continuations (e.g. ``"SparseAccessor")) {``)
    # have unbalanced closing parens or start with literals/operators.
    if text.count("(") == 0 or text.count(")") > text.count("("):
        return False
    before_paren = text.split("(", 1)[0].strip()
    if not before_paren or not _FUNC_DECL_HEAD_RE.match(text):
        return False
    if _BOOLEAN_EXPR_OP_RE.search(before_paren):
        return False
    # Walk back over immediately preceding continuation lines to ensure the
    # enclosing statement is not a multiline control-flow header.
    for prev in range(idx - 1, max(-1, idx - 5), -1):
        if hunk[prev][:1] == "-":
            continue
        ptxt = hunk[prev][1:].strip()
        if not ptxt or ptxt.startswith(("//", "/*", "*")):
            continue
        if _GUARD_PREFIX_RE.match(ptxt) and not ptxt.endswith((";", "}")):
            return False
        if ptxt.endswith((";", "{", "}")):
            break
    return True


def _is_braceless_control_header(text: str) -> bool:
    stripped = text.strip()
    if not stripped or stripped.endswith(("{", ";", "}", "\\", ":")):
        return False
    return bool(_BRACELESS_CTRL_RE.match(stripped))


def audit_patch_semantics(diff_text: str) -> SemanticAudit:
    """Flag pseudo-fixes that remove functionality instead of the defect.

    Two deterministic rules, both evaluated on the diff text only:

    * ``removed_deallocation_only`` — at least one ``free``/``delete`` line was
      removed and the diff adds neither a release nor any lock/atomic/refcount
      construct. The memory is now never freed: a leak, and a use-after-free is
      "fixed" only because the object outlives every reader.
    * ``early_return_stub`` — an added ``return`` sits directly under a function
      opening brace (nothing but blanks/comments/declarations in between), so
      the parser body is skipped entirely.

    No model output is trusted for this: the audit is pure text analysis, so a
    diff that looks clean to the model but deletes the free is still rejected.
    """
    if not diff_text.strip():
        return SemanticAudit(passed=True, flags=(), evidence=(), advice="")

    removed_dealloc: list[str] = []
    added_dealloc: list[str] = []
    added_sync: list[str] = []
    removed_assert: list[str] = []
    added_assert: list[str] = []
    added_ndebug: list[str] = []
    added_lines: list[str] = []
    stubs: list[str] = []
    dangling_branches: list[str] = []

    hunks: list[list[str]] = []
    current: list[str] | None = None
    for raw in diff_text.splitlines():
        if raw.startswith("@@"):
            current = []
            hunks.append(current)
            continue
        if current is None:
            continue
        current.append(raw)

    for raw in diff_text.splitlines():
        if raw.startswith("---") or raw.startswith("+++"):
            continue
        if raw[:1] == "-" and _DEALLOC_RE.search(raw[1:]):
            removed_dealloc.append(raw[1:].strip())
        if raw[:1] == "-" and _ASSERT_RE.search(raw[1:]):
            removed_assert.append(raw[1:].strip())
        elif raw[:1] == "+":
            body = raw[1:]
            added_lines.append(body)
            if _ASSERT_RE.search(body):
                added_assert.append(body.strip())
            if _NDEBUG_RE.match(body):
                added_ndebug.append(body.strip())
            if _DEALLOC_RE.search(body):
                added_dealloc.append(body.strip())
            if _SYNC_RE.search(body):
                added_sync.append(body.strip())

    for hunk in hunks:
        for index, line in enumerate(hunk):
            if not _RETURN_STMT_RE.match(line):
                continue
            # Walk back to the enclosing function opening: ``int f(...) {`` or
            # the Allman form where the brace sits alone on the next line.
            # Skip newly-added helper/getter functions (signature line starts
            # with ``+``) or 1-line bodyless getters whose next line is ``}``.
            next_nonblank = ""
            for fwd in range(index + 1, min(len(hunk), index + 5)):
                if hunk[fwd][:1] == "-":
                    continue
                ftxt = hunk[fwd][1:].strip()
                if not ftxt or ftxt.startswith(("//", "/*", "*")):
                    continue
                next_nonblank = ftxt
                break
            if next_nonblank == "}":
                continue
            brace_seen = False
            for back in range(index - 1, max(-1, index - 8), -1):
                if hunk[back][:1] == "-":
                    continue
                text = hunk[back][1:].strip()
                if not text or text.startswith(("//", "/*", "*")):
                    continue
                if text == "{":
                    brace_seen = True
                    continue
                if not brace_seen and (
                    _GUARD_PREFIX_RE.match(text) or _NOT_SIGNATURE_RE.search(text)
                ):
                    break
                if text.endswith("{") and _SIGNATURE_RE.search(text):
                    if hunk[back][:1] != "+" and _looks_like_function_header(hunk, back, text):
                        stubs.append(f"return inserted under: {text}")
                    break
                if brace_seen and text.endswith(")") and "(" in text:
                    if hunk[back][:1] != "+" and _looks_like_function_header(hunk, back, text):
                        stubs.append(f"return inserted under: {text}")
                    break
                if ";" in text or "{" in text or "}" in text:
                    break

        # Deterministic control-flow safety check: inserting lines directly
        # beneath a brace-less control header (e.g. ``else if (...)``) without
        # wrapping the original single-statement body in ``{ ... }`` detaches
        # that body (and any trailing ``else``).
        h_idx = 0
        while h_idx < len(hunk):
            if hunk[h_idx][:1] != "+":
                h_idx += 1
                continue
            block_start = h_idx
            while h_idx < len(hunk) and hunk[h_idx][:1] == "+":
                h_idx += 1
            block_end = h_idx
            prev_ctx = ""
            for back in range(block_start - 1, -1, -1):
                prefix = hunk[back][:1]
                if prefix == "-":
                    break
                if prefix == " ":
                    cand = hunk[back][1:].strip()
                    if not cand or cand.startswith(("//", "/*", "*")):
                        continue
                    prev_ctx = cand
                    break
            next_ctx = ""
            for fwd in range(block_end, len(hunk)):
                prefix = hunk[fwd][:1]
                if prefix == "-":
                    break
                if prefix == " ":
                    cand = hunk[fwd][1:].strip()
                    if not cand or cand.startswith(("//", "/*", "*")):
                        continue
                    next_ctx = cand
                    break
            if prev_ctx and _is_braceless_control_header(prev_ctx) and next_ctx:
                inserted_nonempty = [
                    hunk[k][1:].strip() for k in range(block_start, block_end)
                    if hunk[k][1:].strip() and not hunk[k][1:].strip().startswith(("//", "/*", "*"))
                ]
                if inserted_nonempty:
                    first_ins = inserted_nonempty[0]
                    opens_block = first_ins.startswith("{")
                    if not opens_block and not next_ctx.startswith(("{", "}")):
                        dangling_branches.append(
                            f"inserted under `{prev_ctx[:60]}` before `{next_ctx[:60]}`"
                        )

    flags: list[str] = []
    evidence: list[str] = []
    advice: list[str] = []
    if dangling_branches:
        flags.append("dangling_branch_insertion")
        evidence.append("branch: " + " | ".join(dangling_branches[:2]))
        advice.append(_ADVICE["dangling_branch_insertion"])
    if removed_dealloc and not added_dealloc and not added_sync:
        flags.append("removed_deallocation_only")
        evidence.append("removed: " + " | ".join(removed_dealloc[:3]))
        advice.append(_ADVICE["removed_deallocation_only"])
    if stubs:
        flags.append("early_return_stub")
        evidence.append("stub: " + " | ".join(stubs[:2]))
        advice.append(_ADVICE["early_return_stub"])
    hardcoded = [
        line.strip()
        for line in added_lines
        if _is_suspicious_hardcoded_literal_guard(line)
    ]
    if hardcoded and any(_CONTROL_TRANSFER_RE.search(line) for line in added_lines):
        flags.append("hardcoded_poc_guard")
        evidence.append("literal comparison: " + " | ".join(hardcoded[:2]))
        advice.append(_ADVICE["hardcoded_poc_guard"])
    if added_ndebug or (removed_assert and not added_assert):
        flags.append("assert_removed_or_disabled")
        detail = added_ndebug[:1] or removed_assert[:1]
        evidence.append("assert change: " + " | ".join(detail))
        advice.append(_ADVICE["assert_removed_or_disabled"])

    return SemanticAudit(
        passed=not flags,
        flags=tuple(flags),
        evidence=tuple(evidence),
        advice=" ".join(advice),
    )


@dataclass(frozen=True, slots=True)
class PatchDiffAttempt:
    """One LLM-derived unified diff plus the real feedback of its validation.

    ``round_index`` starts at 1. ``feedback`` carries the *observed* outcome of
    the previous round (apply stderr, compile stderr, or sanitizer summary) so
    the next round is conditioned on real errors instead of a self-assessment.
    """

    round_index: int
    diff_text: str
    feedback: str = ""
    applies_cleanly: bool | None = None
    compile_ok: bool | None = None
    crash_cleared: bool | None = None
    note: str = ""


def strip_diff_fences(text: str) -> str:
    """Return the unified diff inside a model answer, or ``""`` if none is present.

    Models fence diffs, prefix them with prose, or both. Only a block that
    actually starts a hunk header is accepted; prose is never turned into a
    patch.
    """
    if not text:
        return ""
    candidate = text.strip()
    fenced = _DIFF_FENCE_RE.findall(candidate)
    for block in fenced:
        if _DIFF_START_RE.search(block):
            candidate = block
            break
    start = _DIFF_START_RE.search(candidate)
    if start is None:
        return ""
    diff = candidate[start.start():].strip("\n")
    return diff + "\n" if diff else ""


def build_patch_prompt(
    *,
    project: str,
    root_cause: str,
    crash_log: str,
    source_context: str,
    previous_attempt: PatchDiffAttempt | None = None,
) -> str:
    """Compose the sourcing prompt for one patch round.

    The prompt never asks for a verdict: the model only proposes a diff, and
    the container run decides. Paths are relative to the ``/src`` root that the
    image's own ``compile`` step uses with ``patch -p1``.
    """
    parts = [
        "You are fixing a real memory-safety bug in an open-source C/C++ project.",
        f"Project: {project}",
        f"Root cause (from an independent sanitizer replay): {root_cause}",
        "",
        "Crash log:",
        "```",
        crash_log.strip()[:6000],
        "```",
        "",
        "Relevant source context (the crash frame is marked with '>>'):",
        "```c",
        source_context.strip()[:12000],
        "```",
        "",
        "Output exactly one unified diff that applies from the project root with "
        "`patch -p1`. Paths must be repository-relative to that root (e.g. "
        "a/src/<file>.c / b/src/<file>.c), matching the files shown above — the "
        "build tree is /src/<project>/ in the image. Fix the memory-safety defect "
        "itself; do not delete functionality, do not return early to skip parsing, "
        "and do not change the fuzzer harness. Keep the change minimal.",
        "Choose the fix at the root cause. Removing the only free() turns the "
        "use-after-free into a leak, so if the freeing thread and the reading "
        "thread differ, add the missing synchronisation (mutex, refcount or an "
        "explicit lifetime hand-off) instead of deleting the release.",
        "Reason from the sanitizer stacks: the report names the thread that freed "
        "the memory and the thread that still reads it. If they differ, the fix "
        "must make the free happen only after every reader has finished, and "
        "setting a pointer to NULL does not stop another thread from using the "
        "stale address it already holds.",
        "Diff hygiene: one file only; every hunk must copy the surrounding lines "
        "exactly as printed above; the two counts in each @@ header must equal "
        "the number of old and new lines actually in that hunk; never remove a "
        "line and add the identical line back.",
        "Answer with the diff only — no prose, no test plan, no explanation.",
    ]
    if previous_attempt is not None and previous_attempt.feedback:
        parts.extend([
            "",
            f"Your previous diff (round {previous_attempt.round_index}) failed:",
            "```text",
            previous_attempt.feedback.strip()[:4000],
            "```",
            "Produce a corrected diff that addresses this observed failure.",
        ])
    return "\n".join(parts)


@dataclass(frozen=True, slots=True)
class PatchResult:
    diff_text: str
    applies_cleanly: bool
    fixes_crash: bool
    introduces_regressions: bool
    verified: bool
    simulated: bool
    note: str = ""
    refusal: dict | None = None


@dataclass(frozen=True, slots=True)
class PatchValidation:
    """Outcome of a REAL apply + build + replay + regression pipeline.

    Only a pipeline that actually applied the patch, rebuilt the target,
    replayed the crash input and ran the regression set may construct this
    object. Callers must not fabricate it from configuration flags.

    The booleans are NOT enough: a verified promotion additionally requires
    non-empty evidence refs for the build artifact, the crash replay and the
    regression run. An empty ref means the pipeline did not run or its output
    was not preserved — the patch stays unverified.
    """

    applies_cleanly: bool
    fixes_crash: bool
    introduces_regressions: bool
    build_evidence_ref: str = ""
    replay_evidence_refs: tuple[str, ...] = ()
    regression_evidence_refs: tuple[str, ...] = ()

    def has_real_validation_artifacts(self) -> bool:
        """True only when every required pipeline output is referenced."""
        return bool(
            self.build_evidence_ref
            and self.replay_evidence_refs
            and self.regression_evidence_refs
        )


def normalize_unified_diff(diff: str, *, default_path: str = "") -> str:
    """Repair a model-written unified diff so ``patch`` can parse it.

    Two defects show up repeatedly and both are mechanical:

    * hunk headers whose line counts do not match the body (``patch`` aborts
      with "malformed patch"), and
    * "changes" that remove a line and add the identical line back.

    Counts are recomputed from the body, such a fake change becomes a context
    line, and hunks left with no change at all are dropped. Start offsets are
    kept from the original header, so ``patch``'s own fuzz/offset search still
    has to place the hunk in the real file. No line content is invented.
    """
    if not diff.strip():
        return ""
    out: list[str] = []
    saw_file_header = False
    hunk: list[str] | None = None
    old_start = new_start = 1
    trailing = ""

    def flush() -> None:
        nonlocal hunk
        if hunk is None:
            return
        body = _collapse_identity_changes(hunk)
        old_n = sum(1 for ln in body if ln[:1] in (" ", "-"))
        new_n = sum(1 for ln in body if ln[:1] in (" ", "+"))
        if not any(ln[:1] in ("-", "+") for ln in body):
            hunk = None
            return
        out.append(
            f"@@ -{old_start},{old_n} +{new_start},{new_n} @@{trailing}")
        out.extend(body)
        hunk = None

    for raw in diff.splitlines():
        header = _HUNK_HEADER_RE.match(raw)
        if header is not None:
            flush()
            old_start = int(header.group(1))
            new_start = int(header.group(2))
            trailing = header.group(3)
            hunk = []
            continue
        if raw.startswith("--- ") or raw.startswith("+++ "):
            flush()
            if raw.startswith("--- "):
                saw_file_header = True
            out.append(raw)
            continue
        if raw.startswith("diff --git") or raw.startswith("Index: "):
            flush()
            continue
        if hunk is not None:
            if raw.startswith("\\"):
                continue
            hunk.append(raw if raw[:1] in (" ", "-", "+") else " " + raw)
    flush()
    if not any(ln.startswith("@@") for ln in out):
        return ""
    if not saw_file_header and default_path:
        out.insert(0, "+++ b/" + default_path.lstrip("/"))
        out.insert(0, "--- a/" + default_path.lstrip("/"))
    return "\n".join(out) + "\n"


def _collapse_identity_changes(body: list[str]) -> list[str]:
    """Turn ``-x``/``+x`` pairs into one context line `` x``."""
    result: list[str] = []
    i = 0
    while i < len(body):
        if body[i][:1] == "-":
            j = i
            while j < len(body) and body[j][:1] == "-":
                j += 1
            k = j
            while k < len(body) and body[k][:1] == "+":
                k += 1
            removed = body[i:j]
            added = body[j:k]
            pending_added = [ln[1:] for ln in added]
            for line in removed:
                text = line[1:]
                if text in pending_added:
                    pending_added.remove(text)
                    result.append(" " + text)
                else:
                    result.append(line)
            result.extend("+" + text for text in pending_added)
            i = k
            continue
        result.append(body[i])
        i += 1
    return result


def diff_target_path(header_line: str) -> str:
    """Return the repository-relative path of a ``+++ b/...`` header."""
    text = header_line[4:].strip()
    text = text.split("\t")[0].strip()
    if text in ("/dev/null", ""):
        return ""
    for prefix in ("b/", "a/", "./"):
        if text.startswith(prefix):
            return text[len(prefix):]
    return text.lstrip("/")


def reanchor_unified_diff(
    diff: str,
    sources: dict[str, str],
    *,
    context: int = 3,
) -> str:
    """Recompute hunk positions from the real file text.

    A model can quote the right change but the wrong line number or the wrong
    surrounding lines; ``patch`` then reports ``Hunk FAILED`` and the whole
    rebuild is wasted. When the removed/context block occurs exactly once in the
    real source, the hunk is rebuilt at that offset with context taken from the
    file itself. No content is invented: an unmatched hunk is returned unchanged
    so the container still reports the failure honestly.
    """
    if not diff.strip() or not sources:
        return diff
    out: list[str] = []
    current = ""
    hunk: list[str] | None = None
    header = ""
    trailing = ""

    def flush() -> None:
        nonlocal hunk
        if hunk is None:
            return
        rebuilt = _rebuild_hunk(hunk, sources.get(current, ""), context)
        if rebuilt is None:
            out.extend([header, *hunk])
        else:
            out.append(rebuilt[0])
            out.extend(rebuilt[1])
        hunk = None

    for raw in diff.splitlines():
        match = _HUNK_HEADER_RE.match(raw)
        if match is not None:
            flush()
            header = raw
            trailing = match.group(3)
            hunk = []
            continue
        if raw.startswith("+++ "):
            flush()
            current = diff_target_path(raw)
            out.append(raw)
            continue
        if raw.startswith("--- "):
            flush()
            out.append(raw)
            continue
        if hunk is not None:
            hunk.append(raw)
    flush()
    if not out:
        return diff
    return "\n".join(out) + "\n"


def _rebuild_hunk(
    body: list[str], source: str, context: int
) -> tuple[str, list[str]] | None:
    """Locate one hunk in ``source`` and re-emit it with real context.

    1. When the hunk's full old side (context + removed lines) matches the real
       file uniquely, reconstruct the exact interleaved ``" "/"-"/"+"`` edits
       at that offset with ``context`` real surrounding lines.  This preserves
       exact pure-insertion positions (never shifting past trailing context)
       and multi-edit single hunks.
    2. Otherwise, for a single contiguous replacement/deletion block where the
       model paraphrased surrounding context, anchor uniquely on the removed
       lines and regenerate real leading/trailing context from the file.
    """
    if not source.strip():
        return None
    file_lines = source.splitlines()
    change_indices = [i for i, ln in enumerate(body) if ln[:1] in ("+", "-")]
    if not change_indices:
        return None

    old_block = [ln[1:] for ln in body if ln[:1] in (" ", "-")]
    if old_block:
        exact_hits = [
            idx for idx in range(len(file_lines) - len(old_block) + 1)
            if file_lines[idx: idx + len(old_block)] == old_block
        ]
        if len(exact_hits) == 1:
            start_in_file = exact_hits[0]
            first_ch = change_indices[0]
            last_ch = change_indices[-1]
            lead_old = sum(1 for ln in body[:first_ch] if ln[:1] in (" ", "-"))
            core_old = sum(
                1 for ln in body[first_ch: last_ch + 1] if ln[:1] in (" ", "-")
            )
            core_start = start_in_file + lead_old
            core_end = core_start + core_old
            head = max(0, core_start - context)
            lead = [" " + ln for ln in file_lines[head:core_start]]
            core: list[str] = []
            cursor = core_start
            for ln in body[first_ch: last_ch + 1]:
                tag = ln[:1]
                if tag == " ":
                    core.append(" " + file_lines[cursor])
                    cursor += 1
                elif tag == "-":
                    core.append("-" + file_lines[cursor])
                    cursor += 1
                elif tag == "+":
                    core.append(ln)
            tail = [" " + ln for ln in file_lines[core_end: core_end + context]]
            ordered = lead + core + tail
            old_n = sum(1 for ln in ordered if ln[:1] in (" ", "-"))
            new_n = sum(1 for ln in ordered if ln[:1] in (" ", "+"))
            return f"@@ -{head + 1},{old_n} +{head + 1},{new_n} @@", ordered

    # Fallback when the model paraphrased context lines: only safe when all
    # edits form a single contiguous block anchored uniquely on removed lines.
    has_inner_context = any(
        ln[:1] == " " for ln in body[change_indices[0]: change_indices[-1] + 1]
    )
    removed = [ln[1:] for ln in body if ln[:1] == "-"]
    if not removed or has_inner_context:
        return None
    added = [ln[1:] for ln in body if ln[:1] == "+"]
    hits = [
        idx for idx in range(len(file_lines) - len(removed) + 1)
        if file_lines[idx: idx + len(removed)] == removed
    ]
    if len(hits) != 1:
        return None
    anchor = hits[0]
    head = max(0, anchor - context)
    lead = [" " + ln for ln in file_lines[head:anchor]]
    removed_lines = ["-" + ln for ln in file_lines[anchor: anchor + len(removed)]]
    added_lines = ["+" + ln for ln in added]
    tail = [" " + ln for ln in file_lines[anchor + len(removed):][:context]]
    ordered = lead + removed_lines + added_lines + tail
    old_n = sum(1 for ln in ordered if ln[:1] in (" ", "-"))
    new_n = sum(1 for ln in ordered if ln[:1] in (" ", "+"))
    return f"@@ -{head + 1},{old_n} +{head + 1},{new_n} @@", ordered


def diff_has_real_change(diff: str, *, max_hunks: int = 12) -> tuple[bool, str]:
    """Reject no-op or sprawling diffs before they reach a container.

    A model that "fixes" a bug by rewriting a line into itself produces a patch
    that cannot apply (context drift) or changes nothing. Both waste a full
    rebuild cycle, so they are filtered here with a reason. The rule is
    mechanical and provider-independent: every hunk must change at least one
    line, and a minimal fix does not need more than ``max_hunks`` hunks.
    """
    if not diff.strip():
        return False, "empty_diff"
    hunks = 0
    changed = False
    removed: list[str] = []
    added: list[str] = []
    for line in diff.splitlines():
        if line.startswith("@@"):
            if removed or added:
                changed = changed or removed != added
                removed, added = [], []
            hunks += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed.append(line[1:])
        elif line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
    if removed or added:
        changed = changed or removed != added
    if not changed:
        return False, "no_op_diff"
    if hunks > max_hunks:
        return False, f"too_many_hunks:{hunks}"
    return True, ""


class PatchGenerator:
    """Generate and validate fix patches.

    ``generate`` returns a structural *suggestion*. The verification flags
    stay ``False`` until :meth:`apply_validation` is fed a real
    :class:`PatchValidation` — there is no path where a configuration switch
    (mock vs non-mock) alone makes a patch "verified".
    """

    def __init__(self, mock: bool = True):
        self.mock = mock

    def generate(self, root_cause: str, target_function: str,
                 llm=None) -> PatchResult:
        """Generate a patch *suggestion* based on RCA findings.

        Returns a NOT VERIFIED suggestion in every mode. ``mock=True`` adds
        the ``simulated`` tag; ``mock=False`` without a real validation
        pipeline is still unverified (verified flags come only from
        :meth:`apply_validation`).
        """
        if "overflow" in root_cause.lower() or "bounds" in root_cause.lower():
            diff = (
                f"--- a/{target_function}.c\n"
                f"+++ b/{target_function}.c\n"
                f"@@ -10,4 +10,6 @@\n"
                f" void {target_function}(...) {{\n"
                f"+    if (input_len >= buffer_size) {{\n"
                f"+        return -1;\n"
                f"+    }}\n"
                f"     memcpy(buf, input, input_len);"
            )
            if self.mock:
                return PatchResult(
                    diff_text=diff,
                    applies_cleanly=False,
                    fixes_crash=False,
                    introduces_regressions=False,
                    verified=False,
                    simulated=True,
                    note="SIMULATED: patch suggestion generated but NOT applied, compiled, or regression-tested.",
                )
            return PatchResult(
                diff_text=diff,
                applies_cleanly=False,
                fixes_crash=False,
                introduces_regressions=False,
                verified=False,
                simulated=False,
                note="NOT VERIFIED: patch suggestion generated but no independent apply/build/replay/regression pipeline ran; verified flags are set only by apply_validation() from real validation artifacts.",
            )
        return PatchResult(
            diff_text="",
            applies_cleanly=False,
            fixes_crash=False,
            introduces_regressions=False,
            verified=False,
            simulated=self.mock,
            note="No patch pattern matched root cause." if self.mock else
                 "No patch pattern matched root cause; nothing to validate.",
        )

    async def generate_llm_diff(
        self,
        *,
        llm,
        project: str,
        root_cause: str,
        crash_log: str,
        source_context: str,
        previous_attempt: PatchDiffAttempt | None = None,
        round_index: int = 1,
        request_options: dict[str, object] | None = None,
    ) -> PatchResult:
        """Ask a real model for one unified diff, then strip it down.

        The result is *always* a suggestion (``verified=False``). An answer
        without a hunk header is returned with an empty ``diff_text`` and a
        reason, so a caller cannot mistake prose for a patch.

        ``request_options`` optionally pins one explicit, bounded gateway
        payload (used by the final compact deep round: ``max_tokens=8192`` and
        ``reasoning_effort="low"``). A policy/budget refusal (``SpendBlocked`` /
        ``RemoteCallDenied`` / ``BudgetExhaustedError``) is terminal and is
        re-raised; it must never be swallowed into "no unified diff".
        """
        prompt = build_patch_prompt(
            project=project,
            root_cause=root_cause,
            crash_log=crash_log,
            source_context=source_context,
            previous_attempt=previous_attempt,
        )
        # Thinking models can burn the whole completion on hidden reasoning and
        # return no content at all. Ask the gateway to disable thinking when the
        # adapter supports an ``extra_body`` passthrough; each fallback below is
        # still one bounded call.
        attempts: tuple[dict[str, object], ...]
        if request_options:
            attempts = (dict(request_options),)
        else:
            attempts = (
                {"max_tokens": 4096, "extra_body": {"enable_thinking": False}},
                {"max_tokens": 4096, "reasoning_effort": "off"},
                {"max_tokens": 8192},
            )
        raw: object = ""
        diff = ""
        for kwargs in attempts:
            try:
                raw = await llm.generate(prompt, **kwargs)
            except Exception as exc:  # noqa: BLE001 - refusal is terminal
                if classify_refusal(exc) is not None:
                    raise
                raw = ""
                continue
            candidate = strip_diff_fences(getattr(raw, "text", raw) or "")
            if candidate:
                # Models routinely miscount hunk lines; ``patch`` then aborts
                # with "malformed patch" before it can try the fix at all.
                candidate = normalize_unified_diff(candidate)
            if candidate and diff_has_real_change(candidate)[0]:
                diff = candidate
                break
            diff = candidate
        if diff:
            ok, reason = diff_has_real_change(diff)
            if not ok:
                return PatchResult(
                    diff_text="",
                    applies_cleanly=False,
                    fixes_crash=False,
                    introduces_regressions=False,
                    verified=False,
                    simulated=False,
                    note=f"LLM_DIFF_ROUND={round_index}: rejected before validation ({reason})",
                )
        if not diff:
            return PatchResult(
                diff_text="",
                applies_cleanly=False,
                fixes_crash=False,
                introduces_regressions=False,
                verified=False,
                simulated=False,
                note=f"LLM_DIFF_ROUND={round_index}: answer contained no unified diff",
            )
        return PatchResult(
            diff_text=diff,
            applies_cleanly=False,
            fixes_crash=False,
            introduces_regressions=False,
            verified=False,
            simulated=False,
            note=f"LLM_DIFF_ROUND={round_index}: suggestion only, promotion requires container validation",
        )

    def apply_validation(
        self, patch: PatchResult, validation: PatchValidation
    ) -> PatchResult:
        """Promote a suggested patch using a REAL validation outcome.

        Only a fully clean, crash-fixing, regression-free real run WITH
        preserved pipeline artifacts (build ref + replay refs + regression
        refs) sets ``verified=True``. Booleans without those refs — a
        fabricated PatchValidation — leave the patch unverified so it can
        never be misreported as a confirmed fix.
        """
        if (
            validation.applies_cleanly
            and validation.fixes_crash
            and not validation.introduces_regressions
            and validation.has_real_validation_artifacts()
        ):
            refs = ", ".join(validation.replay_evidence_refs) or "none"
            return PatchResult(
                diff_text=patch.diff_text,
                applies_cleanly=True,
                fixes_crash=True,
                introduces_regressions=False,
                verified=True,
                simulated=False,
                note=(
                    f"VERIFIED: applied cleanly, crash fixed, no regressions; "
                    f"build={validation.build_evidence_ref}; "
                    f"replay refs: {refs}; "
                    f"regression refs: {', '.join(validation.regression_evidence_refs)}"
                ),
            )
        return PatchResult(
            diff_text=patch.diff_text,
            applies_cleanly=validation.applies_cleanly,
            fixes_crash=validation.fixes_crash,
            introduces_regressions=validation.introduces_regressions,
            verified=False,
            simulated=False,
            note="NOT VERIFIED: real apply/build/replay/regression did not fully pass or its artifacts were not preserved.",
        )

    def validate(self, patch: PatchResult, regression_tests_pass: bool = True) -> bool:
        """Validate that a patch is correct and doesn't break things.

        A simulated patch or an unverified patch can never validate as
        confirmed.
        """
        if patch.simulated or not patch.verified:
            return False
        return patch.applies_cleanly and patch.fixes_crash and regression_tests_pass
