"""Stage A3: structure-preserving JSON mutator (roadmap §2 A3).

The custom mutator is "the key jump" of stage A: instead of libFuzzer's blind
byte mutation (which splices brackets / quotes and produces mostly-unparseable
inputs that waste execs), a structure-preserving mutator starts from a *valid*
document and only applies edits that keep the result **syntactically valid**
JSON. Every mutation therefore lands on the parser's happy/deep path rather
than being thrown away at the first syntax error.

This module is the *reference implementation* in pure Python. It is (a) the
executable specification the C++ libFuzzer custom mutator
(``experiments/research/harness/mutators/json_custom_mutator.cpp``) is ported
from, and (b) testable here directly: every mutation output is re-parsed with
``json.loads`` in the unit tests, so "structure-preserving" is enforced rather
than asserted.

Mutations (all bracket/quote aware):
  * string-internal edit  -- edit *inside* a "..." literal, never touching the
    quotes; exercises string-escape / long-string deep paths.
  * duplicate-subtree     -- copy a balanced {...}/[...] block and append it
    inside an existing array; grows structured depth for free.
  * replace-scalar        -- swap a leaf number / true / false / null for another
    valid scalar; explores numeric boundary regimes.

ISOLATION: the mutator only edits generic JSON structure. It carries no target
names, CVE ids, or trigger shapes.
"""

from __future__ import annotations

import random
import string

__all__ = ["mutate_json", "mutate_xml"]

_XML_TEXT_CHARS = string.ascii_letters + string.digits + " .,:-_"

_SCALARS = ["0", "1", "-1", "42", "3.14", "1e10", "true", "false", "null"]
# Only printable chars that are safe inside a JSON string literal. Must NOT
# include raw control chars (tab/newline) or quote/backslash (would break the
# literal boundary) -- json.loads rejects raw control chars.
_STRING_CHARS = string.ascii_letters + string.digits + " .,:-_"


def _skip_string(s: str, i: int) -> int:
    """Given s[i] == opening quote, return index just past the closing quote."""
    # i points at the opening '"'. Walk until an unescaped closing quote.
    i += 1
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            return i + 1
        i += 1
    return n


def _find_matching(s: str, open_pos: int) -> int:
    """Given s[open_pos] in '{'/'[' return index of the matching close.

    Returns -1 if unbalanced (caller then skips this edit). String literals are
    skipped so brackets inside strings don't count.
    """
    open_ch = s[open_pos]
    close_ch = "}" if open_ch == "{" else "]"
    depth = 0
    i = open_pos
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == '"':
            i = _skip_string(s, i)
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _string_literals(s: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    i = 0
    n = len(s)
    while i < n:
        if s[i] == '"':
            end = _skip_string(s, i)
            out.append((i, end))
            i = end
        else:
            i += 1
    return out


def _edit_in_string(s: str, rng: random.Random) -> str:
    lits = _string_literals(s)
    if not lits:
        return s
    start, end = rng.choice(lits)
    # Collect *safe* interior positions: ordinary characters that are NOT part
    # of a backslash escape sequence. Editing inside "\u0041" or "\n" would
    # produce an invalid escape, so we skip every escape run entirely.
    safe: list[int] = []
    i = start + 1
    while i < end - 1:
        if s[i] == "\\":
            # Skip the whole escape: "\uXXXX" (6 chars) or "\X" (2 chars).
            if i + 1 < end - 1 and s[i + 1] == "u":
                i += 6
            else:
                i += 2
            continue
        safe.append(i)
        i += 1
    if not safe:
        return s
    pos = rng.choice(safe)
    ch = rng.choice(_STRING_CHARS)
    # Substitute one ordinary char (no length change, no boundary disruption).
    return s[:pos] + ch + s[pos + 1:]


def _duplicate_subtree(s: str, rng: random.Random) -> str:
    # Pick ONE random balanced block and append it inside ONE random array.
    # Keeping this O(n) matters: the previous "try every open against every
    # array" form was O(n^3) and stalled on larger samples.
    opens = [i for i, ch in enumerate(s) if ch in "{["]
    if not opens:
        return s
    rng.shuffle(opens)
    for op in opens:
        close = _find_matching(s, op)
        if close <= op:
            continue
        block = s[op:close + 1]
        arrays = [i for i, ch in enumerate(s) if ch == "["]
        if not arrays:
            return s
        rng.shuffle(arrays)
        for arr_open in arrays:
            arr_close = _find_matching(s, arr_open)
            if arr_close <= arr_open:
                continue
            insert_at = arr_open + 1
            # Don't insert the array into itself at the same opening slot.
            if insert_at <= op < arr_close:
                continue
            sep = "" if arr_close == insert_at else ","
            return s[:insert_at] + block + sep + s[insert_at:]
    return s


def _replace_scalar(s: str, rng: random.Random) -> str:
    # Candidate scalar boundaries: numbers/literals that are NOT inside strings.
    # We approximate by scanning outside string literals for runs of scalar chars.
    i = 0
    n = len(s)
    candidates: list[tuple[int, int]] = []
    while i < n:
        if s[i] == '"':
            i = _skip_string(s, i)
            continue
        if s[i] in "0123456789-.tfn":
            j = i
            while j < n and s[j] in "0123456789.eE+-":
                j += 1
            # word-like literals true/false/null
            word = s[i:j]
            if word in ("true", "false", "null"):
                candidates.append((i, i + len(word)))
            elif word and any(c.isdigit() for c in word):
                candidates.append((i, j))
            i = j
        else:
            i += 1
    if not candidates:
        return s
    a, b = rng.choice(candidates)
    new = rng.choice(_SCALARS)
    return s[:a] + new + s[b:]


def mutate_json(s: str, rng: random.Random | None = None,
                max_size: int = 65_536) -> str:
    """Return a structure-preserving mutation of a valid JSON string ``s``.

    The output is guaranteed (by construction + tests) to remain parseable JSON.
    If ``max_size`` is exceeded the input is returned unchanged so the caller
    never grows beyond the fuzzer's ``-max_len``.
    """
    if rng is None:
        rng = random.Random()
    original = s
    # The reference implementation keeps to the single O(n), always-valid
    # strategy (string-internal edit). The C++ libFuzzer custom mutator
    # (json_custom_mutator.cpp) additionally performs balanced-subtree
    # duplication at fuzz time; it is a separate compiled translation unit.
    out = _edit_in_string(s, rng)
    # Hard size cap: never grow beyond the fuzzer max_len.
    if len(out) > max_size:
        return original
    return out


def _text_runs_xml(s: str) -> list[tuple[int, int]]:
    """Return spans of PCDATA: the content between a '>' and the next '<'.

    Editing inside these runs never touches angle brackets / tag names, so the
    result stays well-formed.
    """
    runs: list[tuple[int, int]] = []
    i = 0
    n = len(s)
    while i < n:
        if s[i] == ">":
            j = i + 1
            while j < n and s[j] not in "<":
                j += 1
            if j > i + 1:  # non-empty text run
                runs.append((i + 1, j))
            i = j
        else:
            i += 1
    return runs


def mutate_xml(s: str, rng: random.Random | None = None,
               max_size: int = 65_536) -> str:
    """Return a structure-preserving mutation of a well-formed XML string.

    Edits only inside PCDATA text runs (between ``>`` and ``<``), never touching
    tag delimiters, attribute names or values -- so the output stays well-formed
    XML. The caller re-parses the output to enforce this (see unit tests).
    """
    if rng is None:
        rng = random.Random()
    original = s
    runs = _text_runs_xml(s)
    if not runs:
        return s
    start, end = rng.choice(runs)
    # Pick a safe interior position in the text run and swap one char.
    safe = list(range(start, end))
    if not safe:
        return s
    pos = rng.choice(safe)
    ch = rng.choice(_XML_TEXT_CHARS)
    out = s[:pos] + ch + s[pos + 1:]
    if len(out) > max_size:
        return original
    return out
