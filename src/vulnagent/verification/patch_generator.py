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

__all__ = [
    "PatchDiffAttempt",
    "PatchResult",
    "PatchValidation",
    "PatchGenerator",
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

    Anchoring is tried on the removed line(s) first, because a model reliably
    quotes the line it deletes but often paraphrases the surrounding context.
    A pure-insertion hunk (no removed line) can only be re-anchored when its
    whole old side matches the file exactly.
    """
    if not source.strip():
        return None
    file_lines = source.splitlines()
    removed = [ln[1:] for ln in body if ln[:1] == "-"]
    added: list[str] = []
    for idx, line in enumerate(body):
        if line[:1] == "+":
            added.append(line[1:])

    anchor: int | None = None
    if removed:
        hits = [
            idx for idx in range(len(file_lines) - len(removed) + 1)
            if file_lines[idx: idx + len(removed)] == removed
        ]
        if len(hits) != 1:
            return None
        anchor = hits[0]
    else:
        old_block = [ln[1:] for ln in body if ln[:1] in (" ", "-")]
        hits = [
            idx for idx in range(len(file_lines) - len(old_block) + 1)
            if file_lines[idx: idx + len(old_block)] == old_block
        ]
        if len(hits) != 1:
            return None
        anchor = hits[0] + len(old_block)  # insertion point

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
    ) -> PatchResult:
        """Ask a real model for one unified diff, then strip it down.

        The result is *always* a suggestion (``verified=False``). An answer
        without a hunk header is returned with an empty ``diff_text`` and a
        reason, so a caller cannot mistake prose for a patch.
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
        attempts: tuple[dict[str, object], ...] = (
            {"max_tokens": 4096, "extra_body": {"enable_thinking": False}},
            {"max_tokens": 4096, "reasoning_effort": "off"},
            {"max_tokens": 8192},
        )
        raw: object = ""
        diff = ""
        for kwargs in attempts:
            try:
                raw = await llm.generate(prompt, **kwargs)
            except Exception:  # noqa: BLE001 - try the next bounded variant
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
