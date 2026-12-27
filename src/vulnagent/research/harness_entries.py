"""P1-2: harness entry extraction from REAL call expressions.

The old approach matched symbol names against the harness *source text* with
``re.search`` — a name inside a comment or a string literal was treated as a
call. This module parses the harness with the native Tree-sitter parser and
collects only actual ``call_expression`` nodes, so only APIs the harness truly
invokes can become entries.

Honesty boundary: when the harness cannot be parsed, or no matched call is
found, the outcome is ``unknown`` with the concrete reason preserved — never a
silent "no entries means unreachable" and never a fallback to text regex.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vulnagent.analyzers.source.parser.languages import detect_language
from vulnagent.analyzers.source.parser.native_parser import (
    NativeSourceParseError,
    NativeSourceParser,
)

__all__ = ["HarnessEntryExtraction", "extract_harness_entries"]


@dataclass(frozen=True, slots=True)
class HarnessEntryExtraction:
    """Result of parsing one harness for real call-expression entries.

    Attributes:
        matched: public-API names actually called by the harness AND present
            in the program symbol set, sorted.
        unmatched: called names that are not function symbols and are not
            simple indirect references (e.g. a qualified helper that was not
            found in the symbol set).
        ambiguous: names that resolve to more than one program symbol.
        indirect_calls: calls through a simple identifier that is not a
            function symbol (a function pointer / callback target).
        syntax_error: whether the parsed harness tree reported errors.
        call_names: every distinct callee name found in harness call
            expressions (context for the caller / triage).
        callsites: callee name -> (file, line, column) of the first real call
            expression, when locatable.
        status: "ok" when entries were located; "unknown" otherwise.
        reason: empty on ok; otherwise the concrete failure/truncation cause.
    """

    matched: tuple[str, ...]
    call_names: tuple[str, ...]
    callsites: dict[str, tuple[str, int, int | None]]
    status: str
    reason: str
    unmatched: tuple[str, ...] = ()
    ambiguous: tuple[str, ...] = ()
    indirect_calls: tuple[str, ...] = ()
    has_syntax_error: bool = False


def extract_harness_entries(
    harness_path: Path,
    symbol_names: set[str],
    *,
    symbol_occurrences: dict[str, int] | None = None,
) -> HarnessEntryExtraction:
    """Extract entry APIs from a harness by parsing its call expressions.

    Only call expressions are considered: a name in a comment, string or
    macro is never a call. When the language is not structurally parsed or the
    parse fails, the status is ``unknown`` with the reason preserved.

    Every called name is classified into exactly one of: matched (a unique
    function symbol), ambiguous (more than one symbol), indirect_call (a
    simple identifier that is not a function symbol -- a function pointer),
    or unmatched (qualified/other name not found).
    """
    occurrences = symbol_occurrences or {}
    if not harness_path.is_file():
        return HarnessEntryExtraction((), (), {}, "unknown", "harness file missing")
    language = detect_language(harness_path)
    if language is None:
        return HarnessEntryExtraction(
            (), (), {}, "unknown", "harness language not recognized"
        )
    if not language.structurally_parsed:
        return HarnessEntryExtraction(
            (), (), {}, "unknown",
            f"harness language {language.identifier} is not structurally parsed",
        )

    parser = NativeSourceParser()
    try:
        analysis = parser.parse_file(
            harness_path, harness_path.name, language.identifier
        )
    except NativeSourceParseError as exc:
        return HarnessEntryExtraction(
            (), (), {}, "unknown", f"harness parse failed: {exc}"
        )

    called: dict[str, tuple[str, int, int | None]] = {}
    for fn in analysis.functions:
        for fact in fn.facts:
            if fact.get("kind") != "call":
                continue
            callee = _base_name(str(fact.get("callee", "")))
            if not callee:
                continue
            line = int(fact.get("line") or 0)
            column = fact.get("column")
            col = int(column) if isinstance(column, int) else None
            if callee not in called:
                called[callee] = (analysis.file_path, line, col)

    call_names = tuple(sorted(called))
    matched: list[str] = []
    unmatched: list[str] = []
    ambiguous: list[str] = []
    indirect: list[str] = []
    for name in sorted(called):
        if name in symbol_names:
            if occurrences.get(name, 1) > 1:
                ambiguous.append(name)
            else:
                matched.append(name)
        elif _is_simple_identifier(name):
            # A bare identifier that is not a function symbol is a function
            # pointer / callback -- the real target is resolved at runtime.
            indirect.append(name)
        else:
            unmatched.append(name)
    if not matched:
        return HarnessEntryExtraction(
            tuple(matched), call_names, called, "unknown",
            "no called API matched the program symbol set",
            unmatched=tuple(unmatched), ambiguous=tuple(ambiguous),
            indirect_calls=tuple(indirect),
            has_syntax_error=analysis.has_syntax_error,
        )
    return HarnessEntryExtraction(
        tuple(matched), call_names, called, "ok", "",
        unmatched=tuple(unmatched), ambiguous=tuple(ambiguous),
        indirect_calls=tuple(indirect),
        has_syntax_error=analysis.has_syntax_error,
    )


def _is_simple_identifier(name: str) -> bool:
    """A bare C identifier (no qualifier / call / member access)."""
    return bool(name) and all(
        ch.isalnum() or ch == "_" for ch in name
    ) and (name[0].isalpha() or name[0] == "_")


def _base_name(callee: str) -> str:
    """Strip qualifiers / pointer decorations from a callee expression."""
    name = callee.strip().lstrip("*&").strip()
    name = name.split("(")[0].strip()  # function-pointer casts
    return name.rsplit(".", 1)[-1].strip()
