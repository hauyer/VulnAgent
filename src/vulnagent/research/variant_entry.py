"""Variant-analysis entry: turn a fix-patch diff into candidate entry points.

When a security advisory or a recent commit fixes a bug in a component, the
*same bug class* very often exists in sibling public entry functions that were
not patched. This module turns one such fix diff into a :class:`VariantHint`:

* which file / function was patched (extracted cheaply from the diff itself);
* a one-sentence description of the bug class ("pattern");
* the CWE of the fix, if identifiable;
* a list of public entry functions on HEAD that look like likely variants.

Two layers, never a hard failure:

1. With an injected ``llm_generate`` callable, we paste the diff tail and the
   HEAD entry-function list and ask for a strict JSON object. The reply is
   parsed with :func:`json.loads`; ``candidate_functions`` is whitelisted
   against the real HEAD list so a hallucinated symbol never leaks into the
   fuzz plan.
2. Without an LLM (or when the LLM reply is unparseable), we extract
   ``patched_file`` / ``patched_function`` straight from the git diff headers
   and leave ``candidate_functions`` empty.

The LLM is injected as ``Callable[[str], str] | None``; this module never
imports ollama, never opens a socket, and never raises out of
:func:`analyze_fix_patch`.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from typing import Callable

__all__ = ["VariantHint", "analyze_fix_patch"]

logger = logging.getLogger(__name__)

_CWE_RE = re.compile(r"CWE-\d+")
_DIFF_TAIL_CHARS = 6000
_MAX_LISTED_ENTRIES = 30

_PLUS_FILE_RE = re.compile(r"^\+\+\+ b/(?P<file>.+?)\s*$", re.M)
#: git hunk header: ``@@ -l,s +l,s @@ optional enclosing-context line``.
_HUNK_RE = re.compile(
    r"^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@[ \t]*(?P<ctx>[^\n]*?)[ \t]*$",
    re.M,
)


@dataclass(frozen=True, slots=True)
class VariantHint:
    """One fix-patch turned into a variant-hunting plan.

    Attributes:
        patched_file: path inside the repo that the diff touches.
        patched_function: enclosing function name from the hunk context.
        pattern: one-sentence summary of the bug class the patch fixes.
        cwe_id: ``"CWE-xxx"`` if the LLM identified one, else ``None``.
        candidate_functions: public entry functions on HEAD that may share the
            bug class. Whitelisted against the real HEAD list.
        source: ``"llm"`` when the LLM produced a valid answer, else
            ``"rule_fallback"``.
    """

    patched_file: str
    patched_function: str
    pattern: str
    cwe_id: str | None
    candidate_functions: tuple[str, ...]
    source: str  # "llm" | "rule_fallback"


def _rule_extract(diff_text: str) -> VariantHint:
    m = _PLUS_FILE_RE.search(diff_text)
    patched_file = m.group("file").strip() if m else ""
    patched_function = ""
    for hm in _HUNK_RE.finditer(diff_text):
        ctx = hm.group("ctx").strip()
        if ctx:
            # git puts the nearest enclosing declaration here, often ending
            # with a trailing "{" or a return type; keep it verbatim.
            patched_function = ctx.rstrip("{").strip()
            break
    return VariantHint(
        patched_file=patched_file,
        patched_function=patched_function,
        pattern="",
        cwe_id=None,
        candidate_functions=(),
        source="rule_fallback",
    )


def _build_prompt(diff_text: str, head_entries: list[str]) -> str:
    tail = diff_text[-_DIFF_TAIL_CHARS:] if len(diff_text) > _DIFF_TAIL_CHARS else diff_text
    listing = "\n".join(f"- {name}" for name in head_entries[:_MAX_LISTED_ENTRIES])
    return (
        "Below is a commit diff that patched a security bug in a C/C++ project. "
        "Identify the vulnerability pattern and the public entry functions on the "
        "current HEAD that are MOST LIKELY to share the same bug class.\n"
        "Output ONLY a single JSON object, no prose, exactly this shape:\n"
        '{"cwe_id":"CWE-xxx" or "", "patched_file":"path/in/diff", '
        '"patched_function":"function name", '
        '"pattern":"one sentence on the bug class", '
        '"candidate_functions":["name1","name2"]}\n'
        "Rules: cwe_id looks like CWE-120 / CWE-416 / CWE-190 or is empty; "
        "candidate_functions MUST be picked verbatim from the public entry list below "
        "(do not invent names).\n"
        f"=== public entry functions (HEAD) ===\n{listing}\n"
        f"=== fix diff ===\n{tail}\n"
    )


def _coerce_cwe(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    s = value.strip()
    return s if _CWE_RE.fullmatch(s) else None


def _parse_llm_reply(raw: str, head_entries: list[str]) -> VariantHint | None:
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    patched_file = data.get("patched_file")
    patched_function = data.get("patched_function")
    pattern = data.get("pattern")
    cands = data.get("candidate_functions")
    if not isinstance(patched_file, str):
        return None
    if not isinstance(patched_function, str):
        return None
    if not isinstance(pattern, str):
        return None
    if not isinstance(cands, list):
        return None
    whitelist = set(head_entries)
    filtered = tuple(
        name for name in cands
        if isinstance(name, str) and name in whitelist
    )
    return VariantHint(
        patched_file=patched_file.strip(),
        patched_function=patched_function.strip(),
        pattern=pattern.strip(),
        cwe_id=_coerce_cwe(data.get("cwe_id")),
        candidate_functions=filtered,
        source="llm",
    )


def analyze_fix_patch(
    *,
    llm_generate: Callable[[str], str] | None,
    diff_text: str,
    head_entry_functions: list[str],
) -> VariantHint:
    """Turn a fix-patch diff into a variant-hunting hint.

    Args:
        llm_generate: injected sync LLM callable; ``None`` uses the pure
            rule-based extraction.
        diff_text: the unified-diff text of the fix commit.
        head_entry_functions: public entry-function names discovered on HEAD.

    Never raises. On LLM error / unparseable reply it falls back to the rule
    extraction.
    """
    if llm_generate is None:
        return _rule_extract(diff_text)
    head_entries = list(head_entry_functions)
    prompt = _build_prompt(diff_text, head_entries)
    try:
        raw = llm_generate(prompt)
    except Exception as exc:  # noqa: BLE001
        logger.warning("variant llm call failed (%s); using rule fallback", exc)
        return _rule_extract(diff_text)
    parsed = _parse_llm_reply(raw, head_entries)
    if parsed is None:
        logger.info("variant llm reply unparseable; using rule fallback")
        return _rule_extract(diff_text)
    return parsed
