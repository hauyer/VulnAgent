"""AUD-23: static capacity / allocation facts over the frozen taint leads.

Read-only annotation only: a lead classified ``capacity_proven_bounded`` keeps
its path, its rank and its place in the lead view.  Nothing here suppresses,
deletes, reorders or re-scores a lead.

Every fact is a pure function of the source bytes (spec
`.trae/specs/AUD-23-capacity-facts/spec.md`):

* **F1 array capacity** -- ``array_declarator`` sizes (including struct fields
  and multi-dimensional declarations), evaluated by a small deterministic
  integer evaluator that only knows integer literals, ``+ - * / % << >> & | ^
  ~``, parentheses, casts, and ``#define NAME <integer>``.  ``sizeof`` is
  resolved only for an array whose dimension and scalar element size are both
  exact.  Anything else stays ``expr`` + ``unresolved`` -- never guessed.
* **F2 heap capacity** -- ``malloc/calloc/realloc`` assignment sites, their
  target object, argument text, and the single capacity symbol when the size
  argument is one identifier or member path.
* **F3 index constraints** -- exact integer widths (only ``(u)int8/16/32/64_t``
  and ``_Bool``: ``int``/``long``/``size_t`` have a platform minimum, not an
  exact width, so they never yield an upper bound) plus same-function ``if``
  comparisons: ``v < C`` enclosing (region ``inside``) or ``v >= C`` escaping
  (region ``after``).
* **F4 producer guards** -- for a member used as an index, the same-file
  assignments to that member, their guard and their value kind.  A negative
  sentinel assignment immediately followed by ``continue``/``return`` is
  recorded as ``sentinel_exit`` and counted separately.

Fail-closed: a missing/unreadable source file, a parse failure, or an
ambiguous declaration yields ``capacity_unresolved`` with a stated reason.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

import tree_sitter_c
from tree_sitter import Language, Node, Parser

__all__ = [
    "STATE_BOUNDED",
    "STATE_UNRESOLVED",
    "STATE_VIOLATIBLE",
    "EVIDENCE_DECLARATION",
    "EVIDENCE_HEAP",
    "EVIDENCE_WIDTH",
    "EVIDENCE_COMPARISON",
    "EVIDENCE_NOT_INDEX",
    "EVIDENCE_NONE",
    "INDEX_SUBTYPES",
    "CapacityVerdict",
    "CapacityFactIndex",
    "build_capacity_facts",
]

STATE_BOUNDED = "capacity_proven_bounded"
STATE_UNRESOLVED = "capacity_unresolved"
STATE_VIOLATIBLE = "capacity_violatible"

EVIDENCE_DECLARATION = "declaration_capacity"
EVIDENCE_HEAP = "heap_capacity"
EVIDENCE_WIDTH = "width_bound"
EVIDENCE_COMPARISON = "explicit_comparison"
EVIDENCE_NOT_INDEX = "not_index_sink"
EVIDENCE_NONE = "none"

INDEX_SUBTYPES = frozenset({"array_index_read", "array_index_write"})
COPY_SUBTYPES = frozenset({"memcpy_dst", "str_write"})
_COPY_CALLEES = frozenset({"memcpy", "memmove", "strcpy", "strncpy"})

#: Bounded resource limits (spec §4).
MAX_CAPACITY_FILES = 64
MAX_NODES_PER_FILE = 40000
MAX_FACTS_PER_FILE = 8192
MAX_FIELD_DEPTH = 3
#: AUD-25 T3: maximum plain ``=`` binding hops used for object identity.
MAX_ALIAS_HOPS = 3

#: Exact-width integer typedefs -> (bits, max value).  Anything not listed is
#: deliberately absent: a claimed bound must be exact, not platform-typical.
_EXACT_TYPES: dict[str, tuple[int, int]] = {
    "uint8_t": (8, 255),
    "int8_t": (8, 127),
    "uint16_t": (16, 65535),
    "int16_t": (16, 32767),
    "uint32_t": (32, 4294967295),
    "int32_t": (32, 2147483647),
    "uint64_t": (64, (1 << 64) - 1),
    "int64_t": (64, (1 << 63) - 1),
    "_Bool": (1, 1),
}

#: Scalar byte sizes used only for ``sizeof(array)``.  ``char`` is 1 byte by
#: definition; exact-width typedefs give the rest.  Pointers are excluded.
_ELEMENT_BYTES: dict[str, int] = {
    "char": 1, "signed char": 1, "unsigned char": 1,
    "uint8_t": 1, "int8_t": 1,
    "uint16_t": 2, "int16_t": 2,
    "uint32_t": 4, "int32_t": 4,
    "uint64_t": 8, "int64_t": 8,
}

_ESCAPE_KINDS = frozenset({"return", "break", "continue", "goto", "exception"})
_UNBOUNDED_ESCAPE_CALLS = frozenset({"setjmp", "longjmp", "_longjmp", "abort", "exit", "_exit"})
#: AUD-25 T1: fixed reasons why a condition was *inspected but not registered*
#: (spec §2.1).  Downstream must never read a missing guard as "no constraint"
#: without checking this bucket.
UNREGISTERED_DISJUNCTION = "disjunction"
UNREGISTERED_GOTO = "goto_escape"
UNREGISTERED_EXCEPTION = "exception_path"
UNREGISTERED_COMPLEX = "complex_condition"
UNREGISTERED_ELSE = "else_branch"
UNREGISTERED_COMPARISON = "unresolved_comparison"
UNREGISTERED_SCOPE = "unscoped_escape"
_UNREGISTERED_REASONS = frozenset({
    UNREGISTERED_DISJUNCTION, UNREGISTERED_GOTO, UNREGISTERED_EXCEPTION,
    UNREGISTERED_COMPLEX, UNREGISTERED_ELSE, UNREGISTERED_COMPARISON,
    UNREGISTERED_SCOPE,
})
_FUNCTION_TYPES = frozenset({"function_definition"})
_LOOP_TYPES = frozenset({"for_statement", "while_statement", "do_statement"})
_COMPARISON_OPS = frozenset({"<", "<=", ">", ">="})
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_CAST_RE = re.compile(
    r"^\(\s*(?:const\s+)?(?:unsigned(?:\s+char|\s+short|\s+int|\s+long(?:\s+long)?)?"
    r"|signed(?:\s+char|\s+short|\s+int|\s+long(?:\s+long)?)?"
    r"|short|int|long(?:\s+long)?|char"
    r"|[A-Za-z_][A-Za-z0-9_]*_t|_Bool|size_t|ssize_t"
    r"|struct\s+[A-Za-z_][A-Za-z0-9_]*"
    r")\s*\*?\s*\)"
)
_STRUCT_CAST_RE = re.compile(r"^\(\s*struct\s+[A-Za-z_][A-Za-z0-9_]*\s*\*?\s*\)")
_DEFINE_RE = re.compile(
    r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\s+([^/\n]+)", re.MULTILINE
)


# ---------------------------------------------------------------------------
# tree-sitter helpers (same keepalive discipline as native_parser: no Node is
# collected while the pass is still running).
# -------------------------------------------------------------------
_tls = threading.local()


def _keepalive() -> list[Node]:
    nodes = getattr(_tls, "nodes", None)
    if nodes is None:
        nodes = []
        _tls.nodes = nodes
    return nodes


def _clear_keepalive() -> None:
    _tls.nodes = []


def _walk(node: Node) -> Iterable[Node]:
    keep = _keepalive()
    stack = [node]
    while stack:
        current = stack.pop()
        keep.append(current)
        yield current
        stack.extend(reversed(current.named_children))


@lru_cache(maxsize=1)
def _parser() -> Parser:
    return Parser(Language(tree_sitter_c.language()))


def _text(node: Node | None, source: bytes, *, limit: int = 240) -> str:
    if node is None:
        return ""
    value = source[node.start_byte: node.end_byte].decode("utf-8", errors="replace")
    return " ".join(value.split())[:limit]


def _compact(text: str) -> str:
    return "".join(str(text or "").split())


def _strip_outer_parens(text: str) -> str:
    value = text.strip()
    while value.startswith("(") and value.endswith(")"):
        depth = 0
        balanced = True
        for index, char in enumerate(value):
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0 and index != len(value) - 1:
                    balanced = False
                    break
        if not balanced:
            break
        value = value[1:-1].strip()
    return value


def _norm_expr(text: str) -> str:
    """Comparable expression text: no whitespace, no leading casts/``&``/``*``."""
    value = _compact(text)
    while True:
        match = _CAST_RE.match(value)
        if not match:
            break
        value = value[match.end():]
    return value.lstrip("&*")


def _value_expr(text: str) -> str:
    """Strip casts, ``&``/``*`` and outer parentheses from an expression."""
    value = _strip_outer_parens(str(text or ""))
    for _ in range(4):
        stripped = _strip_outer_parens(value.lstrip("&*").strip())
        if stripped == value:
            break
        value = stripped
    return value


def _split_root(norm: str) -> tuple[str, str]:
    """Split ``a->b.c[i]`` into root ``a`` and the remaining suffix."""
    match = _IDENT_RE.match(norm or "")
    if not match:
        return "", norm or ""
    return match.group(0), norm[match.end():]


def _remove_subscripts(text: str) -> str:
    out: list[str] = []
    depth = 0
    for char in text:
        if char == "[":
            depth += 1
            continue
        if char == "]":
            depth = max(0, depth - 1)
            continue
        if depth == 0:
            out.append(char)
    return "".join(out)


def _member_parts(text: str) -> list[str]:
    value = _remove_subscripts(_norm_expr(text))
    return [part for part in re.split(r"->|\.", value) if part]


def _last_member(text: str) -> str:
    parts = _member_parts(text)
    return parts[-1] if parts else ""


def _is_member_path(text: str) -> bool:
    value = _remove_subscripts(_norm_expr(text))
    return "->" in value or "." in value


def _is_bare_name(text: str) -> bool:
    return bool(_IDENT_RE.fullmatch(_compact(text)))


def _split_subscript(text: str) -> tuple[str, str] | None:
    """Split ``base[index]`` when the whole expression is one subscript."""
    value = text.strip()
    depth = 0
    start = -1
    end = -1
    for index, char in enumerate(value):
        if char == "[":
            if depth == 0 and start < 0:
                start = index
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                end = index
    if start < 1 or end != len(value) - 1:
        return None
    return value[:start].strip(), value[start + 1:end].strip()


def _ternary_parts(text: str) -> tuple[str, str, str] | None:
    """Split a top-level ``cond ? a : b`` into its three parts."""
    value = _strip_outer_parens(text)
    depth = 0
    question = -1
    for index, char in enumerate(value):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "?" and depth == 0 and not (
            value[index - 1:index] in {"?", ":"}
        ):
            question = index
            break
    if question < 0:
        return None
    depth = 0
    nested = 0
    for index in range(question + 1, len(value)):
        char = value[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif depth == 0 and char == "?":
            nested += 1
        elif depth == 0 and char == ":":
            if nested:
                nested -= 1
                continue
            return (
                value[:question].strip(),
                value[question + 1:index].strip(),
                value[index + 1:].strip(),
            )
    return None


def _split_address_offset(text: str) -> tuple[str, str | None]:
    """``base`` + optional offset for an actual pointer argument."""
    value = _strip_outer_parens(text)
    split = _split_top_operator(value, ("+", "-"))
    if split is None:
        return value, None
    base, operator, offset = split
    return base, (offset if operator == "+" else f"-{offset}")


def _literal_value(text: str) -> int | None:
    value = _strip_outer_parens(text).strip()
    if not value:
        return None
    sign = 1
    while value[:1] in {"+", "-"}:
        if value[0] == "-":
            sign = -sign
        value = value[1:].lstrip()
    try:
        return sign * int(value, 0)
    except ValueError:
        return None


def _expr_delta(left: str, right: str) -> int | None:
    """Return ``k`` when ``left == right + k``, else ``None``."""
    left_norm = _norm_expr(left)
    right_norm = _norm_expr(right)
    if left_norm == right_norm:
        return 0
    split = _split_top_operator(_strip_outer_parens(left), ("+", "-"))
    if split is None:
        return None
    base, operator, offset = split
    if _norm_expr(base) != right_norm:
        return None
    constant = _literal_value(offset)
    if constant is None:
        return None
    return constant if operator == "+" else -constant


def _join_suffix(path: str, suffix: str, bound_value: str) -> str:
    """Append a member suffix to a substituted path, normalizing ``->``/``.``.

    ``ci = &o->ci`` turns ``ci->n`` into ``o.ci.n``: the dereference becomes a
    member access because the substituted expression is already an object.
    """
    extra = suffix
    if _value_expr(bound_value).startswith("&") and extra.startswith("->"):
        extra = "." + extra[2:]
    return (path + extra).replace("->", ".")


def _split_top_operator(text: str, operators: tuple[str, ...]) -> tuple[str, str, str] | None:
    """Split the rightmost top-level binary operator out of ``text``."""
    value = text.strip()
    depth = 0
    found: tuple[int, str] | None = None
    for index, char in enumerate(value):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif depth == 0:
            for operator in operators:
                if value.startswith(operator, index):
                    if operator in {"+", "-"} and index == 0:
                        continue
                    # ``->`` contains ``-`` and ``++``/``--`` contain ``+``/``-``:
                    # those are member access or update, never a binary operator.
                    if operator in {"+", "-"} and (
                        value[index - 1:index] in {"+", "-", ">"}
                        or value[index + 1:index + 2] in {"+", "-", ">"}
                    ):
                        continue
                    found = (index, operator)
    if found is None:
        return None
    index, operator = found
    return value[:index].strip(), operator, value[index + len(operator):].strip()


# ---------------------------------------------------------------------------
# Deterministic integer evaluator
# ---------------------------------------------------------------
class _EvalError(Exception):
    pass


def _tokenize(expression: str) -> list[str]:
    tokens: list[str] = []
    index = 0
    length = len(expression)
    while index < length:
        char = expression[index]
        if char.isspace():
            index += 1
            continue
        if char.isdigit():
            cursor = index
            if expression[index:index + 2].lower() == "0x":
                cursor = index + 2
                while cursor < length and expression[cursor] in "0123456789abcdefABCDEF":
                    cursor += 1
            else:
                while cursor < length and expression[cursor].isdigit():
                    cursor += 1
            while cursor < length and expression[cursor] in "uUlL":
                cursor += 1
            tokens.append(expression[index:cursor])
            index = cursor
            continue
        if char.isalpha() or char == "_":
            cursor = index
            while cursor < length and (expression[cursor].isalnum() or expression[cursor] == "_"):
                cursor += 1
            tokens.append(expression[index:cursor])
            index = cursor
            continue
        if expression[index:index + 2] in {"<<", ">>"}:
            tokens.append(expression[index:index + 2])
            index += 2
            continue
        if char in "+-*/%&|^~()":
            tokens.append(char)
            index += 1
            continue
        raise _EvalError("unsupported character")
    return tokens


def _literal_value(token: str) -> int:
    raw = token.rstrip("uUlL")
    if raw.lower().startswith("0x"):
        return int(raw, 16)
    if raw.startswith("0") and len(raw) > 1:
        return int(raw, 8)
    return int(raw, 10)


class _ExpressionParser:
    def __init__(self, tokens: list[str], env: dict[str, int]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.env = env
        self.steps = 0

    def _advance(self) -> str:
        if self.pos >= len(self.tokens):
            raise _EvalError("unexpected end")
        token = self.tokens[self.pos]
        self.pos += 1
        self.steps += 1
        if self.steps > 96:
            raise _EvalError("expression too deep")
        return token

    def _peek(self) -> str:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else ""

    def parse(self) -> int:
        value = self._bit_or()
        if self.pos != len(self.tokens):
            raise _EvalError("trailing tokens")
        return value

    def _bit_or(self) -> int:
        value = self._bit_xor()
        while self._peek() == "|":
            self._advance()
            value |= self._bit_xor()
        return value

    def _bit_xor(self) -> int:
        value = self._bit_and()
        while self._peek() == "^":
            self._advance()
            value ^= self._bit_and()
        return value

    def _bit_and(self) -> int:
        value = self._shift()
        while self._peek() == "&":
            self._advance()
            value &= self._shift()
        return value

    def _shift(self) -> int:
        value = self._additive()
        while self._peek() in {"<<", ">>"}:
            operator = self._advance()
            other = self._additive()
            if other < 0 or other > 63:
                raise _EvalError("shift out of range")
            value = value << other if operator == "<<" else value >> other
        return value

    def _additive(self) -> int:
        value = self._multiplicative()
        while self._peek() in {"+", "-"}:
            operator = self._advance()
            other = self._multiplicative()
            value = value + other if operator == "+" else value - other
        return value

    def _multiplicative(self) -> int:
        value = self._unary()
        while self._peek() in {"*", "/", "%"}:
            operator = self._advance()
            other = self._unary()
            if operator == "*":
                value *= other
            elif other == 0:
                raise _EvalError("division by zero")
            elif operator == "/":
                value //= other
            else:
                value %= other
        return value

    def _unary(self) -> int:
        token = self._peek()
        if token == "-":
            self._advance()
            return -self._unary()
        if token == "+":
            self._advance()
            return self._unary()
        if token == "~":
            self._advance()
            return ~self._unary()
        return self._primary()

    def _primary(self) -> int:
        token = self._advance()
        if token == "(":
            value = self._bit_or()
            if self._advance() != ")":
                raise _EvalError("unbalanced")
            return value
        if token and token[0].isdigit():
            return _literal_value(token)
        if token in self.env:
            return self.env[token]
        raise _EvalError("unknown symbol")


def _eval_int(expression: str, env: dict[str, int]) -> int | None:
    value = _strip_outer_parens(expression)
    while True:
        match = _CAST_RE.match(value)
        if not match:
            break
        value = value[match.end():].strip()
    try:
        tokens = _tokenize(value)
        if not tokens:
            return None
        return _ExpressionParser(tokens, env).parse()
    except (_EvalError, ValueError, IndexError):
        return None


def _ternary_domain(expression: str, env: dict[str, int]) -> tuple[int, ...] | None:
    """Constant domain of ``cond ? a : b`` when both branches are constants."""
    value = _strip_outer_parens(expression)
    question = value.find("?")
    colon = value.rfind(":")
    if question < 0 or colon <= question:
        return None
    left = _eval_int(value[question + 1:colon], env)
    right = _eval_int(value[colon + 1:], env)
    if left is None or right is None:
        return None
    return (left, right)


# -------------------------------------------------------------------
# Fact records
# -------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class _Dim:
    expr: str
    value: int | None


@dataclass(frozen=True, slots=True)
class _ArrayDecl:
    name: str
    dims: tuple[_Dim, ...]
    line: int
    function: str
    struct: str
    type_name: str
    element_bytes: int | None


@dataclass(frozen=True, slots=True)
class _HeapAlloc:
    target: str
    callee: str
    args: tuple[str, ...]
    line: int
    function: str
    capacity_expr: str
    capacity_value: int | None
    capacity_symbol: str
    element_expr: str


@dataclass(frozen=True, slots=True)
class _Cap:
    """A resolved capacity plus the function/line that established it."""

    origin: str
    expr: str
    value: int | None
    symbol: str
    element_bytes: int | None
    function: str
    line: int


@dataclass(frozen=True, slots=True)
class _Width:
    name: str
    bits: int
    max_value: int
    line: int
    function: str
    struct: str
    kind: str


@dataclass(frozen=True, slots=True)
class _Assign:
    target: str
    value: str
    line: int
    function: str
    values: tuple[int, ...] | None
    kind: str
    #: ``=`` for a plain assignment, ``+=``/``-=``/... for a compound one.
    #: ``kind == "inc"`` keeps ``++``/``--``.  AUD-24 invariants need to tell a
    #: re-binding (``=``, chain breaking) from a paired update (``-= k``).
    op: str = "="


@dataclass(frozen=True, slots=True)
class _Guard:
    var: str
    operator: str
    bound_text: str
    bound_value: int | None
    upper: int | None
    line: int
    end_line: int
    function: str
    region: str
    loop_start: int
    loop_end: int
    #: ``upper`` guards bound the variable from above; ``lower`` guards only
    #: give a lower bound (used by the AUD-24 min-branch rule).
    kind: str = "upper"
    lower: int | None = None
    #: Line range of the *consequence* only, so a bound can be attributed to
    #: the guarded branch instead of the whole ``if`` statement.
    branch_start: int = 0
    branch_end: int = 0
    #: AUD-25 T1 condition facts (structured, not inferred downstream).
    polarity: str = ""
    source: str = ""
    conjunct_index: int = 0
    conjunct_total: int = 0
    #: AUD-25 T2 dominance approximation: ``branch`` / ``function`` / ``loop``.
    dominance_scope: str = ""


@dataclass(frozen=True, slots=True)
class _Unregistered:
    """AUD-25 T1: a condition that was inspected but deliberately not registered."""

    reason: str
    function: str
    line: int
    detail: str


@dataclass(frozen=True, slots=True)
class _Loop:
    start_line: int
    end_line: int
    function: str


@dataclass(frozen=True, slots=True)
class _Call:
    callee: str
    args: tuple[str, ...]
    line: int
    function: str


@dataclass(frozen=True, slots=True)
class _Param:
    name: str
    type_name: str
    pointer: bool
    function: str
    index: int = 0


@dataclass(frozen=True, slots=True)
class _Producer:
    target: str
    value: str
    line: int
    function: str
    values: tuple[int, ...] | None
    sentinel_exit: bool


@dataclass(slots=True)
class _FileFacts:
    rel: str
    defines: dict[str, int] = field(default_factory=dict)
    arrays: list[_ArrayDecl] = field(default_factory=list)
    heaps: list[_HeapAlloc] = field(default_factory=list)
    widths: list[_Width] = field(default_factory=list)
    assigns: list[_Assign] = field(default_factory=list)
    guards: list[_Guard] = field(default_factory=list)
    calls: list[_Call] = field(default_factory=list)
    params: list[_Param] = field(default_factory=list)
    loops: list[_Loop] = field(default_factory=list)
    unregistered: list[_Unregistered] = field(default_factory=list)
    structs: dict[str, list[str]] = field(default_factory=dict)
    truncated: bool = False
    status: str = "built"
    reason: str = ""

    # -- evaluation -------------------------------------------------
    def env(self, extra: dict[str, int] | None = None) -> dict[str, int]:
        merged = dict(self.defines)
        if extra:
            merged.update(extra)
        return merged

    def eval_expr(
        self, expression: str, function: str, extra: dict[str, int] | None = None,
    ) -> int | None:
        value = _strip_outer_parens(expression)
        sizeof = self._sizeof_value(value, function)
        if sizeof is not None:
            return sizeof
        return _eval_int(value, self.env(extra))

    def _sizeof_value(self, expression: str, function: str) -> int | None:
        value = _strip_outer_parens(expression)
        while True:
            match = _STRUCT_CAST_RE.match(value)
            if not match:
                break
            value = value[match.end():].strip()
        if not value.startswith("sizeof"):
            return None
        inner = _strip_outer_parens(value[len("sizeof"):])
        return self.array_sizeof(inner, function)

    def array_sizeof(self, inner: str, function: str) -> int | None:
        name = _last_member(inner)
        decl = self.find_array(name, function, line=None)
        if decl is None or decl.element_bytes is None:
            return None
        dim = decl.dims[0]
        if dim.value is None:
            return None
        return dim.value * decl.element_bytes

    def find_array(self, name: str, function: str, *, line: int | None) -> _ArrayDecl | None:
        candidates = [item for item in self.arrays if item.name == name]
        if not candidates:
            return None
        local = [
            item for item in candidates
            if item.function == function and item.struct == ""
            and (line is None or item.line <= line)
        ]
        if local:
            return max(local, key=lambda item: (item.line, item.function))
        fields = [item for item in candidates if item.struct]
        if fields:
            if len({item.dims[0].value for item in fields}) > 1:
                return None
            return fields[0]
        globals_ = [item for item in candidates if item.struct == "" and item.function == ""]
        if len({item.dims[0].value for item in globals_}) > 1:
            return None
        return globals_[0] if globals_ else None

    def find_width(self, name: str, function: str, *, line: int | None) -> _Width | None:
        candidates = [item for item in self.widths if item.name == name]
        if not candidates:
            return None
        local = [
            item for item in candidates
            if item.function == function and item.kind != "field"
            and (line is None or item.line <= line)
        ]
        if local:
            return max(local, key=lambda item: item.line)
        field_items = [item for item in candidates if item.kind == "field"]
        if field_items:
            if len({item.bits for item in field_items}) > 1:
                return None
            return field_items[0]
        params = [item for item in candidates if item.kind == "param"]
        if params:
            return params[0]
        globals_ = [item for item in candidates if item.kind == "global"]
        return globals_[0] if globals_ else None

    def find_param(self, name: str, function: str) -> _Param | None:
        for item in self.params:
            if item.name == name and item.function == function:
                return item
        return None

    def find_heap(self, container: str, function: str, *, line: int) -> _HeapAlloc | None:
        candidates = [
            item for item in self.heaps if _last_member(item.target) == container
        ]
        if not candidates:
            return None
        earlier = [item for item in candidates if item.line <= line]
        if earlier:
            candidates = earlier
        local = [item for item in candidates if item.function == function]
        chosen = max(local, key=lambda item: item.line) if local else candidates[-1]
        same = [
            item for item in candidates
            if item.capacity_expr == chosen.capacity_expr
            and item.capacity_symbol == chosen.capacity_symbol
        ]
        return same[-1] if same else chosen

    def guard_bound(
        self, var: str, function: str, *, line: int,
    ) -> tuple[_Guard, int | None] | None:
        key = _norm_expr(var)
        candidates = [
            item for item in self.guards
            if item.function == function and item.kind == "upper"
            and _norm_expr(item.var) == key
        ]
        if not candidates:
            return None
        ordered = sorted(candidates, key=lambda item: (item.line, item.end_line), reverse=True)
        for guard in ordered[:8]:
            if guard.region == "inside":
                # AUD-25 T2: an inside-the-branch guard is valid only in the
                # consequence/body range.  AUD-24 used the whole ``if`` extent,
                # which leaked into the ``else`` arm.
                if guard.branch_start and guard.branch_end:
                    if not (guard.branch_start <= line <= guard.branch_end):
                        continue
                elif not (guard.line <= line <= guard.end_line):
                    continue
            else:
                if not (guard.line < line <= guard.end_line):
                    continue
            if self._guard_write_blocked(guard, key, line):
                continue
            return guard, guard.upper
        return None

    def lower_guard(
        self, var: str, function: str, *, line: int, branch_line: int | None = None,
    ) -> _Guard | None:
        """AUD-24: numeric lower bound valid at ``line`` (branch attribution)."""
        key = _norm_expr(var)
        for guard in self.guards:
            if guard.function != function or guard.kind != "lower":
                continue
            if _norm_expr(guard.var) != key or guard.lower is None:
                continue
            if guard.region != "inside" or not (guard.line <= line <= guard.end_line):
                continue
            if guard.branch_start and guard.branch_end and not (
                guard.branch_start <= line <= guard.branch_end
            ):
                continue
            if branch_line is not None and not (
                guard.branch_start <= branch_line <= guard.branch_end
            ):
                continue
            return guard
        return None

    def loop_at(self, function: str, line: int) -> _Loop | None:
        matches = [
            item for item in self.loops
            if item.function == function and item.start_line <= line <= item.end_line
        ]
        if not matches:
            return None
        return min(matches, key=lambda item: item.end_line - item.start_line)

    def _guard_write_blocked(self, guard: _Guard, key: str, line: int) -> bool:
        lower = guard.line
        writes = [
            item for item in self.assigns
            if item.kind in {"assign", "inc"}
            and _norm_expr(_last_member(item.target)) == _last_member(key)
            and lower < item.line < line
        ]
        for item in writes:
            if guard.loop_start and guard.loop_end:
                if guard.loop_start <= item.line <= guard.loop_end:
                    continue
            return True
        return False

    def producers(self, field_name: str) -> list[_Producer]:
        rows: list[_Producer] = []
        for item in self.assigns:
            if item.kind != "assign" or not _is_member_path(item.target):
                continue
            if _last_member(item.target) != field_name:
                continue
            rows.append(
                _Producer(
                    target=item.target, value=item.value, line=item.line,
                    function=item.function, values=item.values,
                    sentinel_exit=self._sentinel_exit(item),
                )
            )
        return rows

    def _sentinel_exit(self, item: _Assign) -> bool:
        if not item.values or not any(value < 0 for value in item.values):
            return False
        for other in self.assigns:
            if other.kind == "exit_continue" and other.line == item.line + 1:
                return True
            if (
                other.kind == "exit_return" and other.line == item.line + 1
                and other.function == item.function
            ):
                return True
        return False

    def call_at(self, function: str, line: int, callees: frozenset[str]) -> _Call | None:
        for item in self.calls:
            if item.function == function and item.line == line and item.callee in callees:
                return item
        return None


# -------------------------------------------------------------------
# Parsing pass
# -------------------------------------------------------------------
def _function_name(node: Node, source: bytes) -> str:
    declarator = node.child_by_field_name("declarator")
    while declarator is not None:
        if declarator.type == "function_declarator":
            inner = declarator.child_by_field_name("declarator")
            if inner is not None and inner.type == "identifier":
                return _text(inner, source, limit=80)
            declarator = inner
            continue
        if declarator.type in {"pointer_declarator", "parenthesized_declarator"}:
            declarator = declarator.child_by_field_name("declarator")
            continue
        if declarator.type == "identifier":
            return _text(declarator, source, limit=80)
        break
    return ""


def _base_identifier(node: Node | None) -> Node | None:
    current = node
    while current is not None:
        if current.type in {"identifier", "field_identifier"}:
            return current
        if current.type in {"pointer_declarator", "parenthesized_declarator", "array_declarator"}:
            current = current.child_by_field_name("declarator")
            continue
        return None
    return None


def _declarator_dims(node: Node | None) -> list[Node]:
    dims: list[Node] = []
    current = node
    while current is not None:
        if current.type == "array_declarator":
            size = current.child_by_field_name("size")
            if size is not None:
                dims.append(size)
            current = current.child_by_field_name("declarator")
            continue
        if current.type in {"pointer_declarator", "parenthesized_declarator"}:
            current = current.child_by_field_name("declarator")
            continue
        break
    return dims


def _declarator_nodes(node: Node) -> list[tuple[Node, Node | None]]:
    pairs: list[tuple[Node, Node | None]] = []
    for child in node.named_children:
        if child.type == "init_declarator":
            pairs.append(
                (child.child_by_field_name("declarator") or child, child.child_by_field_name("value"))
            )
        elif child.type in {
            "array_declarator", "pointer_declarator", "parenthesized_declarator",
            "identifier", "field_identifier",
        }:
            pairs.append((child, None))
    return pairs


def _escape_kind(node: Node | None) -> str:
    """AUD-25 T1/T2: how a consequence leaves its block (``""`` = falls through)."""
    if node is None:
        return ""
    if node.type == "return_statement":
        return "return"
    if node.type == "break_statement":
        return "break"
    if node.type == "continue_statement":
        return "continue"
    if node.type == "goto_statement":
        return "goto"
    if node.type == "compound_statement":
        children = node.named_children
        if any(
            child.type in {"if_statement", "for_statement", "while_statement", "switch_statement"}
            for child in children
        ):
            return ""
        if not children:
            return ""
        return _escape_kind(children[-1])
    return ""


def _has_unbounded_escape(node: Node | None, source: bytes) -> bool:
    """``setjmp``/``longjmp``/``abort`` paths cannot be bounded statically."""
    if node is None:
        return False
    for item in _walk(node):
        if item.type != "call_expression":
            continue
        callee = _text(item.child_by_field_name("function"), source, limit=80)
        if callee.rsplit(".", 1)[-1] in _UNBOUNDED_ESCAPE_CALLS:
            return True
    return False


def _has_disjunction(node: Node | None) -> bool:
    if node is None:
        return False
    for item in _walk(node):
        if item.type != "binary_expression":
            continue
        if any(
            child.type == "||" for child in item.children if not child.is_named
        ):
            return True
    return False


def _has_complex_condition(node: Node | None) -> bool:
    """Calls/assignments/comma expressions inside a condition are not a fact."""
    if node is None:
        return False
    for item in _walk(node):
        if item.type in {
            "call_expression", "assignment_expression", "comma_expression",
            "update_expression",
        }:
            return True
    return False


def _function_end_line(node: Node) -> int:
    current = node.parent
    while current is not None:
        if current.type in _FUNCTION_TYPES:
            body = current.child_by_field_name("body")
            return (body or current).end_point.row + 1
        current = current.parent
    root = node
    while root.parent is not None:
        root = root.parent
    return root.end_point.row + 1


def _note_unregistered(
    facts: _FileFacts, reason: str, node: Node, function: str, source: bytes,
    detail: str = "",
) -> None:
    if reason not in _UNREGISTERED_REASONS:
        raise ValueError(f"unknown unregistered reason: {reason}")
    facts.unregistered.append(
        _Unregistered(
            reason=reason, function=function, line=node.start_point.row + 1,
            detail=detail or _text(node, source, limit=120),
        )
    )


def _enclosing_loop(node: Node) -> Node | None:
    current = node.parent
    while current is not None:
        if current.type in _LOOP_TYPES:
            return current
        if current.type in _FUNCTION_TYPES:
            return None
        current = current.parent
    return None


def _build_file_facts(rel: str, path: Path) -> _FileFacts:
    facts = _FileFacts(rel=rel)
    try:
        if path.stat().st_size > 2_000_000:
            facts.status = "unavailable"
            facts.reason = "file_too_large"
            return facts
        source = path.read_bytes()
    except OSError:
        facts.status = "unavailable"
        facts.reason = "source_file_missing"
        return facts
    for match in _DEFINE_RE.finditer(source.decode("utf-8", errors="replace")):
        value = _eval_int(match.group(2), {})
        if value is not None:
            facts.defines.setdefault(match.group(1), value)
    try:
        tree = _parser().parse(source)
    except Exception as exc:  # pragma: no cover - grammar failure is environment
        facts.status = "unavailable"
        facts.reason = f"parse_error:{type(exc).__name__}"
        return facts

    state = {"nodes": 0}

    def visit(node: Node, function: str, struct: str, depth: int) -> None:
        state["nodes"] += 1
        if state["nodes"] > MAX_NODES_PER_FILE or depth > 64:
            facts.truncated = True
            return
        if node.type in _FUNCTION_TYPES:
            name = _function_name(node, source)
            _record_params(facts, node, name, source)
            body = node.child_by_field_name("body")
            if body is not None:
                for child in body.named_children:
                    visit(child, name, struct, depth + 1)
            return
        if node.type == "struct_specifier":
            name = _text(node.child_by_field_name("name"), source, limit=80)
            body = node.child_by_field_name("body")
            if body is not None and name:
                fields: list[str] = []
                for child in body.named_children:
                    if child.type == "field_declaration":
                        for declarator, _value in _declarator_nodes(child):
                            base = _base_identifier(declarator)
                            if base is not None:
                                fields.append(_text(base, source, limit=80))
                    visit(child, function, name, depth + 1)
                facts.structs.setdefault(name, fields)
            return
        if node.type in {"declaration", "field_declaration"}:
            _record_declaration(facts, node, function, struct, source)
        elif node.type == "assignment_expression":
            _record_assignment(facts, node, function, source)
        elif node.type == "update_expression":
            _record_update(facts, node, function, source)
        elif node.type == "continue_statement":
            facts.assigns.append(
                _Assign(target="", value="", line=node.start_point.row + 1,
                        function=function, values=None, kind="exit_continue")
            )
        elif node.type == "return_statement":
            facts.assigns.append(
                _Assign(target="", value="", line=node.start_point.row + 1,
                        function=function, values=None, kind="exit_return")
            )
        elif node.type == "if_statement":
            _record_guard(facts, node, function, source)
        elif node.type in _LOOP_TYPES:
            facts.loops.append(
                _Loop(start_line=node.start_point.row + 1,
                      end_line=node.end_point.row + 1, function=function)
            )
            _record_loop_guard(facts, node, function, source)
        elif node.type == "call_expression":
            _record_call(facts, node, function, source)
        for child in node.named_children:
            visit(child, function, struct, depth + 1)

    visit(tree.root_node, "", "", 0)
    _clear_keepalive()
    if (
        len(facts.arrays) + len(facts.heaps) + len(facts.guards) + len(facts.assigns)
        > MAX_FACTS_PER_FILE
    ):
        facts.truncated = True
        facts.arrays = facts.arrays[:MAX_FACTS_PER_FILE]
        facts.heaps = facts.heaps[:MAX_FACTS_PER_FILE]
        facts.assigns = facts.assigns[:MAX_FACTS_PER_FILE]
        facts.guards = facts.guards[:MAX_FACTS_PER_FILE]
        facts.unregistered = facts.unregistered[:MAX_FACTS_PER_FILE]
    return facts


def _record_params(facts: _FileFacts, node: Node, function: str, source: bytes) -> None:
    declarator = node.child_by_field_name("declarator")
    while declarator is not None and declarator.type == "pointer_declarator":
        declarator = declarator.child_by_field_name("declarator")
    if declarator is None or declarator.type != "function_declarator":
        return
    params_node = declarator.child_by_field_name("parameters")
    if params_node is None:
        return
    index = 0
    for child in params_node.named_children:
        if child.type != "parameter_declaration":
            continue
        type_node = child.child_by_field_name("type")
        declarator_node = child.child_by_field_name("declarator")
        base = _base_identifier(declarator_node)
        if base is None:
            continue
        name = _text(base, source, limit=80)
        type_name = _text(type_node, source, limit=120)
        pointer = bool(declarator_node is not None and "pointer" in declarator_node.type)
        exact = _EXACT_TYPES.get(type_name)
        if exact is not None:
            facts.widths.append(
                _Width(name=name, bits=exact[0], max_value=exact[1],
                       line=child.start_point.row + 1, function=function,
                       struct="", kind="param")
            )
        facts.params.append(
            _Param(name=name, type_name=type_name, pointer=pointer, function=function,
                   index=index)
        )
        index += 1


def _record_declaration(
    facts: _FileFacts, node: Node, function: str, struct: str, source: bytes,
) -> None:
    type_text_node = node.child_by_field_name("type")
    type_text = _text(type_text_node, source, limit=120)
    for declarator, value in _declarator_nodes(node):
        if declarator is None:
            continue
        base = _base_identifier(declarator)
        if base is None:
            continue
        name = _text(base, source, limit=80)
        dims_nodes = _declarator_dims(declarator)
        line = declarator.start_point.row + 1
        if dims_nodes:
            dims: list[_Dim] = []
            for size_node in dims_nodes:
                expr = _text(size_node, source, limit=120)
                dims.append(_Dim(expr=expr, value=facts.eval_expr(expr, function)))
            facts.arrays.append(
                _ArrayDecl(
                    name=name, dims=tuple(dims), line=line, function=function,
                    struct=struct, type_name=type_text,
                    element_bytes=_ELEMENT_BYTES.get(type_text),
                )
            )
        exact = _EXACT_TYPES.get(type_text)
        if exact is not None:
            kind = "field" if struct else ("local" if function else "global")
            facts.widths.append(
                _Width(name=name, bits=exact[0], max_value=exact[1], line=line,
                       function=function, struct=struct, kind=kind)
            )
        if value is not None:
            facts.assigns.append(
                _Assign(target=name, value=_text(value, source, limit=180), line=line,
                        function=function, values=_value_domain(facts, value, function, source),
                        kind="assign")
            )


def _value_domain(
    facts: _FileFacts, node: Node, function: str, source: bytes,
) -> tuple[int, ...] | None:
    text = _text(node, source, limit=180)
    single = facts.eval_expr(text, function)
    if single is not None:
        return (single,)
    return _ternary_domain(text, facts.env())


def _record_assignment(facts: _FileFacts, node: Node, function: str, source: bytes) -> None:
    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")
    if left is None or right is None:
        return
    between = source[left.end_byte:right.start_byte].decode("utf-8", errors="replace")
    operator = "".join(between.split()) or "="
    facts.assigns.append(
        _Assign(
            target=_text(left, source, limit=180),
            value=_text(right, source, limit=180),
            line=node.start_point.row + 1,
            function=function,
            values=_value_domain(facts, right, function, source),
            kind="assign",
            op=operator,
        )
    )


def _record_update(facts: _FileFacts, node: Node, function: str, source: bytes) -> None:
    text = _text(node, source, limit=180)
    if "++" in text:
        target = text.replace("++", "").strip()
        delta = "+1"
    elif "--" in text:
        target = text.replace("--", "").strip()
        delta = "-1"
    else:
        return
    facts.assigns.append(
        _Assign(target=target, value=delta, line=node.start_point.row + 1,
                function=function, values=None, kind="inc")
    )


def _record_guard(facts: _FileFacts, node: Node, function: str, source: bytes) -> None:
    """Record an ``if`` comparison with its AUD-25 polarity and scope."""
    condition = node.child_by_field_name("condition")
    consequence = node.child_by_field_name("consequence")
    if condition is None or consequence is None:
        return
    if node.child_by_field_name("alternative") is not None:
        # The ``else`` path is the negation; AUD-25 does not register negated
        # upper bounds, and must say so instead of leaving a silent gap.
        _note_unregistered(facts, UNREGISTERED_ELSE, node, function, source)
    kind = _escape_kind(consequence)
    if kind == "goto":
        _note_unregistered(facts, UNREGISTERED_GOTO, node, function, source)
        return
    if kind in {"return", "break", "continue"} and _has_unbounded_escape(consequence, source):
        _note_unregistered(facts, UNREGISTERED_EXCEPTION, node, function, source)
        return
    if kind == "return":
        region, scope = "after", "function"
        end_line = _function_end_line(node)
        # A guard that is the first statement of a loop body is re-checked at
        # every iteration head, so an in-loop write before the next check does
        # not invalidate it (AUD-24 semantics, kept by AUD-25).
        loop = _recheck_loop(node)
        loop_start = loop.start_point.row + 1 if loop is not None else 0
        loop_end = loop.end_point.row + 1 if loop is not None else 0
    elif kind in {"break", "continue"}:
        loop = _enclosing_loop(node)
        if loop is None:
            _note_unregistered(facts, UNREGISTERED_SCOPE, node, function, source)
            return
        region, scope = "after", "loop"
        end_line = loop.end_point.row + 1
        loop_start, loop_end = loop.start_point.row + 1, end_line
    else:
        region, scope = "inside", "branch"
        end_line = node.end_point.row + 1
        loop = _recheck_loop(node)
        loop_start = loop.start_point.row + 1 if loop is not None else 0
        loop_end = loop.end_point.row + 1 if loop is not None else 0
    _record_condition(
        facts, condition, function, source, region=region, source_kind="if",
        end_line=end_line, loop_start=loop_start, loop_end=loop_end,
        branch_start=consequence.start_point.row + 1,
        branch_end=consequence.end_point.row + 1,
        dominance_scope=scope,
    )


def _record_loop_guard(facts: _FileFacts, node: Node, function: str, source: bytes) -> None:
    """A ``for``/``while`` condition holds inside the loop body at every use."""
    if node.type == "do_statement":
        return
    condition = node.child_by_field_name("condition")
    body = node.child_by_field_name("body")
    if condition is None or body is None:
        return
    _record_condition(
        facts, condition, function, source, region="inside", source_kind="loop",
        end_line=body.end_point.row + 1,
        loop_start=node.start_point.row + 1, loop_end=node.end_point.row + 1,
        branch_start=body.start_point.row + 1, branch_end=body.end_point.row + 1,
        dominance_scope="branch",
    )


def _recheck_loop(node: Node) -> Node | None:
    """The loop whose head re-checks this guard on every iteration.

    ``for (;;) { if (v >= C) return; ... }``: the guard is the first statement
    of the loop body, so a write inside the loop is followed by a fresh check
    before the next exit. That makes the bound survive in-loop updates.
    """
    parent = node.parent
    if parent is None or parent.type != "compound_statement":
        return None
    first = parent.named_children[0] if parent.named_children else None
    if first is None or first.start_byte != node.start_byte:
        return None
    loop = parent.parent
    if loop is None or loop.type not in _LOOP_TYPES:
        return None
    return loop


def _conjunctive_comparisons(node: Node | None) -> list[Node]:
    """Comparisons that all hold for an ``&&`` chain (``||`` yields none)."""
    if node is None:
        return []
    if node.type == "parenthesized_expression":
        inner = node.named_children[0] if node.named_children else None
        return _conjunctive_comparisons(inner)
    if node.type != "binary_expression":
        return []
    operators = [child.type for child in node.children if not child.is_named]
    if len([item for item in operators if item in _COMPARISON_OPS]) == 1:
        return [node]
    if "&&" in operators:
        return (
            _conjunctive_comparisons(node.child_by_field_name("left"))
            + _conjunctive_comparisons(node.child_by_field_name("right"))
        )
    return []


def _record_condition(
    facts: _FileFacts, condition: Node, function: str, source: bytes, *,
    region: str, end_line: int, loop_start: int, loop_end: int,
    branch_start: int = 0, branch_end: int = 0, source_kind: str = "if",
    dominance_scope: str = "",
) -> None:
    """Register the conditions that are mechanically decidable, and record why not."""
    if _has_disjunction(condition):
        # ``||``: either arm may hold, so no unconditional upper bound exists.
        _note_unregistered(facts, UNREGISTERED_DISJUNCTION, condition, function, source)
        return
    if _has_complex_condition(condition):
        _note_unregistered(facts, UNREGISTERED_COMPLEX, condition, function, source)
        return
    comparisons = _conjunctive_comparisons(condition)
    if not comparisons:
        _note_unregistered(facts, UNREGISTERED_COMPARISON, condition, function, source)
        return
    polarity = "escape" if region == "after" else (
        "loop_head" if source_kind == "loop" else "inside_branch"
    )
    before = len(facts.guards)
    for index, comparison in enumerate(comparisons, start=1):
        _record_comparison(
            facts, comparison, function, source, region=region,
            end_line=end_line, loop_start=loop_start, loop_end=loop_end,
            branch_start=branch_start, branch_end=branch_end,
            polarity=polarity, source_kind=source_kind,
            conjunct_index=index, conjunct_total=len(comparisons),
            dominance_scope=dominance_scope,
        )
    if len(facts.guards) == before:
        _note_unregistered(facts, UNREGISTERED_COMPARISON, condition, function, source)


def _record_comparison(
    facts: _FileFacts, candidate: Node, function: str, source: bytes, *,
    region: str, end_line: int, loop_start: int, loop_end: int,
    branch_start: int = 0, branch_end: int = 0,
    polarity: str = "", source_kind: str = "", conjunct_index: int = 0,
    conjunct_total: int = 0, dominance_scope: str = "",
) -> None:
    left = candidate.child_by_field_name("left")
    right = candidate.child_by_field_name("right")
    if left is None or right is None:
        return
    operators = [
        child.type for child in candidate.children
        if not child.is_named and child.type in _COMPARISON_OPS
    ]
    operator = operators[0]
    left_text = _text(left, source, limit=180)
    right_text = _text(right, source, limit=180)
    left_const = facts.eval_expr(left_text, function)
    right_const = facts.eval_expr(right_text, function)
    if left_const is not None and right_const is None:
        var_text, bound_text, bound_value = right_text, left_text, left_const
        operator = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}.get(operator, operator)
    else:
        var_text, bound_text, bound_value = left_text, right_text, right_const
    if not (
        _IDENT_RE.fullmatch(_norm_expr(var_text))
        or _is_member_path(var_text)
        # ``offset + length`` sums are kept: a copy bound may be written as a
        # single comparison over both terms (``offset + len > capacity``).
        or _split_top_operator(_norm_expr(var_text), ("+",)) is not None
    ):
        return

    kind = "upper"
    upper: int | None = None
    lower: int | None = None
    if region == "after":
        if operator not in {">=", ">"}:
            return
        # ``if (v >= C) return;`` leaves ``v <= C - 1``; ``> C`` leaves ``v <= C``.
        upper = None if bound_value is None else (
            bound_value - 1 if operator == ">=" else bound_value
        )
    elif operator in {"<", "<="}:
        # ``if (v < C)`` gives ``v <= C - 1``; ``v <= C`` gives ``v <= C``.
        upper = None if bound_value is None else (
            bound_value - 1 if operator == "<" else bound_value
        )
    elif operator in {">", ">="}:
        # AUD-24 min-branch rule: ``if (r > C) b = C;`` needs ``r >= C + 1``.
        if bound_value is None:
            return
        kind = "lower"
        lower = bound_value + 1 if operator == ">" else bound_value
    else:
        return
    # A symbolic bound (``bound_value is None``) is still a usable fact: the
    # symbol can match the allocation size, so the guard is kept.
    facts.guards.append(
        _Guard(
            var=_norm_expr(var_text), operator=operator, bound_text=_norm_expr(bound_text),
            bound_value=bound_value, upper=upper,
            line=candidate.start_point.row + 1, end_line=end_line,
            function=function, region=region,
            loop_start=loop_start, loop_end=loop_end,
            kind=kind, lower=lower,
            branch_start=branch_start, branch_end=branch_end,
            polarity=polarity, source=source_kind,
            conjunct_index=conjunct_index, conjunct_total=conjunct_total,
            dominance_scope=dominance_scope,
        )
    )


def _record_call(facts: _FileFacts, node: Node, function: str, source: bytes) -> None:
    function_node = node.child_by_field_name("function")
    arguments = node.child_by_field_name("arguments")
    callee = _text(function_node, source, limit=120).rsplit(".", 1)[-1]
    args_nodes = list(arguments.named_children) if arguments is not None else []
    args = tuple(_text(item, source, limit=180) for item in args_nodes)
    line = node.start_point.row + 1
    facts.calls.append(_Call(callee=callee, args=args, line=line, function=function))
    if callee not in {"malloc", "calloc", "realloc"}:
        return
    parent = node.parent
    target = ""
    if parent is not None and parent.type in {"assignment_expression", "init_declarator"}:
        left = parent.child_by_field_name("left") or parent.child_by_field_name("declarator")
        target = _text(left, source, limit=180)
    if not target:
        return
    capacity_expr = ""
    capacity_value: int | None = None
    capacity_symbol = ""
    element_expr = ""
    if callee == "calloc" and len(args) >= 2:
        element_expr = args[1]
        count_value = facts.eval_expr(args[0], function)
        count_symbol = ""
        if _IDENT_RE.fullmatch(_compact(args[0])) or _is_member_path(args[0]):
            count_symbol = _compact(args[0])
        element_bytes = facts.eval_expr(args[1], function)
        if count_value is not None and element_bytes is not None:
            capacity_value = count_value * element_bytes
            capacity_expr = f"{args[0]} * {args[1]}"
        else:
            capacity_expr = f"{args[0]} * {args[1]}"
            capacity_value = count_value if element_bytes is not None else None
            capacity_symbol = count_symbol
    elif args:
        capacity_expr = args[0]
        capacity_value = facts.eval_expr(args[0], function)
        if _IDENT_RE.fullmatch(_compact(args[0])) or _is_member_path(args[0]):
            capacity_symbol = _compact(args[0])
    facts.heaps.append(
        _HeapAlloc(
            target=target, callee=callee, args=args, line=line, function=function,
            capacity_expr=capacity_expr, capacity_value=capacity_value,
            capacity_symbol=capacity_symbol, element_expr=element_expr,
        )
    )


# -------------------------------------------------------------------
# Public verdict + index
# -------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class CapacityVerdict:
    state: str
    evidence: str
    object: str
    capacity_expr: str
    capacity_value: int | None
    note: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "evidence": self.evidence,
            "object": self.object,
            "capacity_expr": self.capacity_expr,
            "capacity_value": self.capacity_value,
            "note": self.note,
        }


@dataclass(frozen=True, slots=True)
class _Bound:
    value: int | None
    evidence: str
    detail: str
    proven: bool
    state: str = ""


def _unresolved(reason: str, *, object_name: str = "", capacity: str = "") -> CapacityVerdict:
    return CapacityVerdict(
        state=STATE_UNRESOLVED, evidence=EVIDENCE_NONE, object=object_name,
        capacity_expr=capacity, capacity_value=None, note=reason,
    )


def _function_from_qualified(field_function: str | None) -> str:
    text = str(field_function or "")
    return text.rsplit(".", 1)[-1] if text else ""


def _normalize_rel(value: str) -> str:
    text = str(value or "").replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text


class CapacityFactIndex:
    """Per-file capacity facts plus the three-state classifier."""

    def __init__(
        self, *, status: str, reason: str, files: dict[str, _FileFacts],
        digest: str, sentinel_exit_count: int,
    ) -> None:
        self.status = status
        self.reason = reason
        self.files = files
        self.digest = digest
        self.sentinel_exit_count = sentinel_exit_count

    # -- metrics ----------------------------------------------------
    def counts(self) -> dict[str, int]:
        arrays = sum(len(item.arrays) for item in self.files.values())
        resolved_arrays = sum(
            1 for item in self.files.values() for decl in item.arrays
            if decl.dims[0].value is not None
        )
        heaps = sum(len(item.heaps) for item in self.files.values())
        resolved_heaps = sum(
            1 for item in self.files.values() for alloc in item.heaps
            if alloc.capacity_value is not None or alloc.capacity_symbol
        )
        widths = sum(len(item.widths) for item in self.files.values())
        guards = sum(len(item.guards) for item in self.files.values())
        polarities: dict[str, int] = {}
        reasons: dict[str, int] = {}
        for item in self.files.values():
            for guard in item.guards:
                key = guard.polarity or "unknown"
                polarities[key] = polarities.get(key, 0) + 1
            for row in item.unregistered:
                reasons[row.reason] = reasons.get(row.reason, 0) + 1
        return {
            "files": len(self.files),
            "array_declarations": arrays,
            "array_capacity_resolved": resolved_arrays,
            "heap_allocations": heaps,
            "heap_capacity_resolved": resolved_heaps,
            "width_facts": widths,
            "guard_facts": guards,
            "condition_facts": dict(sorted(polarities.items())),
            "unregistered_conditions": dict(sorted(reasons.items())),
            "sentinel_exit_excluded": self.sentinel_exit_count,
        }

    # -- classification ---------------------------------------------
    def classify_sink(
        self, *, file: str, line: int, subtype: str, field: str, function: str = "",
    ) -> CapacityVerdict:
        rel = _normalize_rel(file)
        facts = self.files.get(rel)
        if facts is None:
            return _unresolved("no_source_file_fact")
        if facts.status != "built":
            return _unresolved(f"file_{facts.status or 'unavailable'}")
        if facts.truncated:
            return _unresolved("file_fact_truncated")
        fn = _function_from_qualified(function)
        if subtype in INDEX_SUBTYPES:
            return self._classify_index(facts, line=line, field=field, function=fn)
        if subtype in COPY_SUBTYPES:
            return self._classify_copy(facts, line=line, function=fn, field=field)
        return _unresolved("not_index_sink")

    def _classify_index(
        self, facts: _FileFacts, *, line: int, field: str, function: str,
    ) -> CapacityVerdict:
        split = _split_subscript(field)
        if split is None:
            return _unresolved("field_is_not_single_subscript")
        container_text, index_text = split
        container = _last_member(container_text)
        index = _strip_outer_parens(index_text)
        resolved = self._resolve_capacity(facts, container, function, line)
        if resolved is None:
            return _unresolved(
                f"no_capacity_fact_for_container:{container}", object_name=container,
            )
        cap, alias_note = resolved
        bound = self._index_bound(facts, index, function, line, cap)
        if bound.state == STATE_VIOLATIBLE:
            return CapacityVerdict(
                STATE_VIOLATIBLE, bound.evidence, container, cap.expr, cap.value, bound.detail,
            )
        if bound.proven:
            note = bound.detail + (f"; {alias_note}" if alias_note else "")
            return CapacityVerdict(
                STATE_BOUNDED, bound.evidence, container, cap.expr, cap.value, note,
            )
        return _unresolved(
            f"index_unbounded:{bound.detail}", object_name=container, capacity=cap.expr,
        )

    def _capacity_for(
        self, facts: _FileFacts, container: str, function: str, line: int,
    ) -> _Cap | None:
        decl = facts.find_array(container, function, line=line)
        if decl is not None:
            dimension = decl.dims[0]
            return _Cap("array", dimension.expr, dimension.value, "",
                        decl.element_bytes, decl.function, decl.line)
        alloc = facts.find_heap(container, function, line=line)
        if alloc is not None:
            return _Cap("heap", alloc.capacity_expr, alloc.capacity_value,
                        alloc.capacity_symbol, None, alloc.function, alloc.line)
        return None

    # -- AUD-24 A: same-object alias proof --------------------------
    def _local_binding(
        self, facts: _FileFacts, name: str, function: str, line: int,
    ) -> _Assign | None:
        """The single plain ``=`` binding of ``name`` before ``line``."""
        key = _norm_expr(name)
        writes = [
            item for item in facts.assigns
            if item.function == function and item.kind == "assign"
            and item.op == "=" and _norm_expr(item.target) == key and item.line < line
        ]
        mutated = [
            item for item in facts.assigns
            if item.function == function and item.kind in {"inc", "assign"}
            and _norm_expr(item.target) == key and item.line < line
            and not (item.kind == "assign" and item.op == "=")
        ]
        if mutated or len(writes) != 1:
            return None
        return writes[0]

    def _canonical(
        self, facts: _FileFacts, text: str, function: str, line: int, *,
        depth: int = 0,
    ) -> tuple[str, str, int] | None:
        """(function context, canonical path, proof level) or ``None``.

        L0 = literal, L1 = one same-function local binding, L2 = one formal
        bound to a call-site actual that all same-file call sites agree on.
        """
        norm = _norm_expr(_strip_outer_parens(_value_expr(text)))
        if not norm:
            return None
        root, suffix = _split_root(norm)
        if not root:
            return function, norm.replace("->", "."), 0
        if depth >= 3:
            return function, norm.replace("->", "."), 0
        param = facts.find_param(root, function) if function else None
        if param is not None and depth == 0:
            sites = [
                item for item in facts.calls
                if item.callee == function and len(item.args) > param.index
            ]
            if not sites:
                # A formal with no same-file call site is opaque, but still
                # comparable with another expression in its own function.
                return function, norm.replace("->", "."), 0
            resolved: set[tuple[str, str]] = set()
            for site in sites:
                inner = self._canonical(
                    facts, site.args[param.index], site.function, site.line, depth=depth + 1,
                )
                if inner is None:
                    return None
                resolved.add((inner[0], inner[1]))
            if len(resolved) != 1:
                return None
            context, path = next(iter(resolved))
            return context, _join_suffix(path, suffix, site.args[param.index]), 2
        binding = self._local_binding(facts, root, function, line)
        if binding is not None:
            inner = self._canonical(
                facts, binding.value, function, binding.line, depth=depth + 1,
            )
            if inner is None:
                return None
            return inner[0], _join_suffix(inner[1], suffix, binding.value), max(inner[2], 1)
        return function, norm.replace("->", "."), 0

    def _object_identity(
        self, facts: _FileFacts, text: str, function: str, line: int, *,
        depth: int = 0,
    ) -> tuple[str, int, str, str] | None:
        """AUD-25 T3: mechanically decidable object identity, or ``None``.

        Accepted evidence only (spec §4.1):

        * ``array`` -- a function-scoped array declaration (same decl line);
        * ``heap``  -- the exact target of one ``malloc/calloc/realloc``;
        * a chain of at most :data:`MAX_ALIAS_HOPS` plain ``=`` local bindings
          ending in one of the above;
        * a formal whose *every* same-file call site yields the same identity.

        Struct-field paths without an object identity are deliberately absent:
        the trailing member name alone is never an alias proof.
        """
        norm = _norm_expr(_value_expr(text))
        if not norm or depth > MAX_ALIAS_HOPS:
            return None
        root, suffix = _split_root(norm)
        if not root:
            return None
        alloc = facts.find_heap(_last_member(norm), function, line=line)
        if alloc is not None and _norm_expr(alloc.target) == norm:
            return ("heap", alloc.line, _last_member(alloc.target), suffix)
        decl = facts.find_array(_last_member(norm), function, line=line)
        if (
            decl is not None and decl.function == function and decl.struct == ""
            and _is_bare_name(norm) and _norm_expr(decl.name) == norm
        ):
            return ("array", decl.line, decl.name, "")
        param = facts.find_param(root, function) if function else None
        if param is not None:
            sites = [
                item for item in facts.calls
                if item.callee == function and len(item.args) > param.index
            ]
            if not sites:
                return None
            identities = {
                self._object_identity(
                    facts, site.args[param.index], site.function, site.line,
                    depth=depth + 1,
                )
                for site in sites
            }
            if len(identities) != 1:
                return None
            identity = next(iter(identities))
            if identity is None:
                return None
            return (identity[0], identity[1], identity[2], identity[3] + suffix.replace("->", "."))
        binding = self._local_binding(facts, root, function, line) if depth < MAX_ALIAS_HOPS else None
        if binding is not None:
            inner = _norm_expr(_value_expr(binding.value))
            joined = _join_suffix(inner, suffix, binding.value)
            return self._object_identity(facts, joined, function, binding.line, depth=depth + 1)
        return None

    def _alias_matches(
        self, facts: _FileFacts, left_text: str, left_function: str, left_line: int,
        right_text: str, right_function: str, right_line: int,
    ) -> tuple[bool, str]:
        if (
            left_function == right_function
            and _norm_expr(left_text) == _norm_expr(right_text)
        ):
            return True, "alias:L0"
        left = self._canonical(facts, left_text, left_function, left_line)
        right = self._canonical(facts, right_text, right_function, right_line)
        if left is not None and right is not None:
            if left[0] == right[0] and left[1] == right[1]:
                return True, f"alias:L{max(left[2], right[2])}"
        left_object = self._object_identity(facts, left_text, left_function, left_line)
        right_object = self._object_identity(facts, right_text, right_function, right_line)
        if left_object is not None and right_object is not None:
            if left_object == right_object:
                return True, f"alias:L3({left_object[0]}@{left_object[1]})"
        if left is None or right is None:
            return False, "alias_absent:unresolved_binding"
        left_member = _last_member(left[1])
        right_member = _last_member(right[1])
        if left_member and left_member == right_member:
            return False, "alias_absent:member_name_only"
        return False, "alias_absent:distinct_objects"

    def _resolve_capacity(
        self, facts: _FileFacts, container: str, function: str, line: int, *,
        depth: int = 0,
    ) -> tuple[_Cap, str] | None:
        """Direct capacity, then bounded AUD-25 plain-binding alias hops."""
        direct = self._capacity_for(facts, container, function, line)
        if direct is not None:
            return direct, ""
        if depth >= MAX_ALIAS_HOPS:
            return None
        binding = self._local_binding(facts, container, function, line)
        if binding is None:
            return None
        value = _value_expr(binding.value)
        base = _last_member(value)
        if not base or not (_is_member_path(value) or _IDENT_RE.fullmatch(_compact(value))):
            return None
        alias = self._capacity_for(facts, base, function, binding.line)
        if alias is not None:
            level = "L1" if depth == 0 else f"L3(depth={depth + 1})"
            return alias, f"alias:{level}({container}={_compact(value)})"
        deeper = self._resolve_capacity(
            facts, base, function, binding.line, depth=depth + 1,
        )
        if deeper is None:
            return None
        return deeper[0], (
            f"alias:L3(depth={depth + 1};{container}={_compact(value)});{deeper[1]}"
        )

    # -- AUD-24 B: accumulators / paired counters --------------------
    def _write_region(self, facts: _FileFacts, function: str, line: int) -> _Loop | None:
        return facts.loop_at(function, line)

    def _in_region(self, item: _Assign, function: str, line: int, loop: _Loop | None) -> bool:
        if item.function != function:
            return False
        if item.line <= line:
            return True
        return loop is not None and loop.start_line <= item.line <= loop.end_line

    def _single_value(
        self, facts: _FileFacts, name: str, function: str, line: int,
    ) -> str | None:
        """The sole plain ``=`` right-hand side of ``name`` before ``line``."""
        key = _norm_expr(name)
        writes = [
            item for item in facts.assigns
            if item.function == function and _norm_expr(item.target) == key
            and item.line < line
        ]
        if len(writes) != 1 or writes[0].kind != "assign" or writes[0].op != "=":
            return None
        return writes[0].value

    def _monotone_remaining(
        self, facts: _FileFacts, function: str, name: str, line: int,
        cap: _Cap,
    ) -> bool:
        """B1: ``r = CAP`` then only ``r -= k`` (numeric) keeps ``r <= CAP``."""
        key = _norm_expr(name)
        plain = [
            item for item in facts.assigns
            if item.function == function and _norm_expr(item.target) == key
            and item.line < line
        ]
        if not plain:
            return False
        inits = [item for item in plain if item.kind == "assign" and item.op == "="]
        if len(inits) != 1:
            return False
        ok, _level = self._alias_matches(
            facts, inits[0].value, function, inits[0].line,
            cap.symbol or cap.expr, cap.function, cap.line,
        )
        if not ok:
            return False
        rest = [item for item in plain if item is not inits[0]]
        return all(
            item.kind == "assign" and item.op == "-=" for item in rest
        )

    def _lockstep_remaining(
        self, facts: _FileFacts, function: str, cursor: str, line: int, cap: _Cap,
    ) -> str | None:
        """B2: ``p = base`` / ``r = CAP`` with paired ``p += k`` / ``r -= k``."""
        init = self._local_binding(facts, cursor, function, line)
        if init is None:
            return None
        base = _last_member(_value_expr(init.value))
        if not base:
            return None
        base_cap = self._capacity_for(facts, base, function, init.line)
        if base_cap is None:
            return None
        loop = self._write_region(facts, function, line)
        key = _norm_expr(_value_expr(init.value))
        cursor_writes = [
            item for item in facts.assigns
            if item.function == function and item.kind in {"assign", "inc"}
            and _norm_expr(item.target) == _norm_expr(cursor)
            and self._in_region(item, function, line, loop)
        ]
        if len(cursor_writes) < 2:
            return None
        plain = [item for item in cursor_writes if item.kind == "assign" and item.op == "="]
        if len(plain) != 1 or plain[0] is not init:
            return None
        updates = [item for item in cursor_writes if item is not init]
        if not all(item.kind == "assign" and item.op == "+=" for item in updates):
            return None
        pairs = {_norm_expr(item.value) for item in updates}
        if len(pairs) != len(updates):
            return None
        for remaining in self._remaining_candidates(facts, function, line, cap, loop):
            writes = [
                item for item in facts.assigns
                if item.function == function and _norm_expr(item.target) == _norm_expr(remaining)
                and self._in_region(item, function, line, loop)
            ]
            inits = [item for item in writes if item.kind == "assign" and item.op == "="]
            drops = [item for item in writes if item.kind == "assign" and item.op == "-="]
            if len(inits) != 1 or len(drops) != len(updates):
                continue
            ok, _level = self._alias_matches(
                facts, inits[0].value, function, inits[0].line,
                cap.symbol or cap.expr, cap.function, cap.line,
            )
            if not ok:
                continue
            if {_norm_expr(item.value) for item in drops} != pairs:
                continue
            return remaining
        return None

    def _remaining_candidates(
        self, facts: _FileFacts, function: str, line: int, cap: _Cap, loop: _Loop | None,
    ) -> list[str]:
        symbol = _last_member(cap.symbol) if cap.symbol else ""
        names: list[str] = []
        for item in facts.assigns:
            if item.function != function or item.kind != "assign" or item.op != "=":
                continue
            if not self._in_region(item, function, line, loop):
                continue
            value = _compact(_value_expr(item.value))
            if value == _compact(cap.expr) or (symbol and value == symbol):
                target = _norm_expr(item.target)
                if _IDENT_RE.fullmatch(target) and target not in names:
                    names.append(target)
        return names

    def _min_branch_length(
        self, facts: _FileFacts, function: str, name: str, remaining: str, line: int,
    ) -> bool:
        """``b = C`` inside ``if (r > C)`` and ``b = r`` elsewhere: ``b <= r``."""
        rows = [
            item for item in facts.assigns
            if item.function == function and item.kind == "assign" and item.op == "="
            and _norm_expr(item.target) == _norm_expr(name) and item.line < line
        ]
        if not rows:
            return False
        for item in rows:
            if _norm_expr(_value_expr(item.value)) == _norm_expr(remaining):
                continue
            if item.values is None or len(item.values) != 1:
                return False
            constant = item.values[0]
            guard = facts.lower_guard(remaining, function, line=item.line,
                                      branch_line=item.line)
            if guard is None or guard.lower is None or constant >= guard.lower:
                return False
        return True

    def _length_le_remaining(
        self, facts: _FileFacts, function: str, length_text: str, remaining: str, line: int,
    ) -> bool:
        text = _value_expr(length_text)
        if _norm_expr(text) == _norm_expr(remaining):
            return True
        ternary = _ternary_parts(text)
        if ternary is not None:
            _, then_text, else_text = ternary
            if (_norm_expr(_value_expr(then_text)) == _norm_expr(remaining)
                    or _norm_expr(_value_expr(else_text)) == _norm_expr(remaining)):
                return True
        name = _compact(text)
        if _IDENT_RE.fullmatch(name):
            return self._min_branch_length(facts, function, name, remaining, line)
        return False

    # -- AUD-24 C: one-level formal capacity summary ----------------
    def _param_capacity(
        self, facts: _FileFacts, param: _Param, sink_line: int,
    ) -> tuple[_Cap | None, str, str]:
        """AUD-25 T4 summary: ``(cap, note, reason)``; ``cap is None`` is fail-closed."""
        sites = [item for item in facts.calls if item.callee == param.function]
        if not sites:
            return None, "", "unavailable:needs_call_graph_and_all_callsites"
        results: list[_Cap] = []
        labels: list[str] = []
        for site in sites:
            if len(site.args) <= param.index:
                return None, "", "unavailable:missing_callsite_argument"
            actual = _value_expr(site.args[param.index])
            base, offset = _split_address_offset(actual)
            offset_value: int | None = None
            if offset is not None:
                offset_value = facts.eval_expr(offset, site.function)
                if offset_value is None:
                    return None, "", "unavailable:offset_not_constant"
            capacity = self._capacity_for(facts, _last_member(base), site.function, site.line)
            if capacity is None:
                binding = self._local_binding(facts, _last_member(base), site.function, site.line)
                if binding is None:
                    return None, "", "unavailable:unresolved_callsite"
                alias = self._capacity_for(
                    facts, _last_member(_value_expr(binding.value)), site.function, binding.line,
                )
                if alias is None:
                    return None, "", "unavailable:unresolved_callsite"
                capacity = alias
            size = capacity.value
            if size is not None and capacity.element_bytes:
                size *= capacity.element_bytes
            if offset_value is not None:
                if size is None:
                    return None, "", "unavailable:symbolic_capacity_with_offset"
                size -= offset_value
            results.append(
                _Cap(
                    "param", capacity.expr, size,
                    "" if offset_value is not None else capacity.symbol,
                    capacity.element_bytes, capacity.function, capacity.line,
                )
            )
            labels.append(_compact(base))
        if not results:
            return None, "", "unavailable:no_callsite"
        values = {item.value for item in results}
        symbols = {item.symbol for item in results}
        numeric = all(value is not None for value in values)
        label_text = ",".join(sorted(set(labels)))
        if numeric:
            minimum = min(value for value in values if value is not None)
            level = "C1" if len(values) == 1 else "C1min"
            note = (
                f"param_summary:{level}({len(sites)} call:{label_text};"
                f"values={','.join(str(value) for value in sorted(value for value in values if value is not None))})"
            )
            if len(values) == 1:
                return results[0], note, ""
            chosen = results[0]
            return (
                _Cap("param", chosen.expr, minimum, "", None, chosen.function, chosen.line),
                note, "",
            )
        if any(value is not None for value in values):
            # A numeric site and a non-numeric (symbolic or opaque) site have no
            # proven ordering; taking either bound silently ignores the other
            # site (spec §5.2).
            return None, "", "conflict:mixed_symbol_and_value"
        if len(symbols) != 1 or not next(iter(symbols)):
            return None, "", "conflict:distinct_symbols"
        return results[0], (
            f"param_summary:C1({len(sites)} call:{label_text};symbol={next(iter(symbols))})"
        ), ""

    def _arg_difference_value(
        self, facts: _FileFacts, function: str, length_text: str,
    ) -> int | None:
        """``end - start`` with ``end = start + k`` at every call site -> k."""
        text = _strip_outer_parens(_norm_expr(length_text))
        split = _split_top_operator(text, ("-",))
        if split is None:
            return None
        left, _operator, right = split
        left_key = _compact(left)
        right_key = _compact(right)
        if not (_IDENT_RE.fullmatch(left_key) and _IDENT_RE.fullmatch(right_key)):
            return None
        left_param = facts.find_param(left_key, function)
        right_param = facts.find_param(right_key, function)
        if left_param is None or right_param is None:
            return None
        sites = [item for item in facts.calls if item.callee == function]
        if not sites:
            return None
        deltas: set[int | None] = set()
        for site in sites:
            if len(site.args) <= max(left_param.index, right_param.index):
                return None
            deltas.add(_expr_delta(_value_expr(site.args[left_param.index]),
                                   _value_expr(site.args[right_param.index])))
        if len(deltas) != 1:
            return None
        return deltas.pop()


    def _index_bound(
        self, facts: _FileFacts, index: str, function: str, line: int, cap: _Cap,
    ) -> _Bound:
        value = facts.eval_expr(index, function)
        if value is not None:
            return self._constant_bound(value, cap.value)

        identifier = _compact(index) if _IDENT_RE.fullmatch(_compact(index)) else ""
        if identifier:
            constant = self._constant_write_value(facts, identifier, function, line)
            if constant is not None:
                return self._constant_bound(constant, cap.value)
            bound, evidence, detail = self._identifier_bound(facts, identifier, function, line)
            guard = facts.guard_bound(identifier, function, line=line)
            if guard is not None:
                guard_row, upper = guard
                symbol_ok, alias_note = self._alias_matches(
                    facts, guard_row.bound_text, guard_row.function, guard_row.line,
                    cap.symbol or cap.expr, cap.function, cap.line,
                )
                if symbol_ok:
                    return _Bound(
                        upper, EVIDENCE_COMPARISON,
                        f"guard {guard_row.var} {guard_row.operator} {guard_row.bound_text}"
                        f" at line {guard_row.line}; {alias_note}",
                        True,
                    )
                if cap.value is not None and upper is not None and upper <= cap.value:
                    return _Bound(
                        upper, EVIDENCE_COMPARISON,
                        f"guard {guard_row.var} {guard_row.operator} {guard_row.bound_text}"
                        f" at line {guard_row.line}",
                        True,
                    )
            if (
                bound is not None and cap.value is not None and bound < cap.value
            ):
                # The declaration width is weaker than the guard but still exact;
                # it proves the bound when the guard is absent or inconclusive.
                return _Bound(bound, evidence, detail, True)
            if bound is not None:
                alias_suffix = (
                    f"; guard {guard_row.bound_text} {alias_note}" if guard is not None else ""
                )
                return _Bound(
                    bound, evidence,
                    detail + "; capacity symbol unresolved" + alias_suffix, False,
                )
            return _Bound(None, EVIDENCE_NONE, "identifier_without_bound", False)

        if _is_member_path(index):
            upper, evidence, detail, proven = self._field_bound(
                facts, index, function, line, cap, depth=0,
            )
            if proven:
                return _Bound(upper, evidence, detail, True)
            return _Bound(None, EVIDENCE_NONE, detail, False)

        split = _split_top_operator(index, ("+", "-"))
        if split is not None:
            base_text, operator, offset_text = split
            offset = facts.eval_expr(offset_text, function)
            if offset is not None:
                inner = self._index_bound(facts, base_text, function, line, cap)
                if inner.proven and inner.value is not None:
                    signed = offset if operator == "+" else -offset
                    total = inner.value + signed
                    if cap.value is not None:
                        return _Bound(
                            total, inner.evidence, f"{inner.detail} {operator} {offset}",
                            total < cap.value,
                            "" if total < cap.value else STATE_VIOLATIBLE,
                        )
                    return _Bound(total, inner.evidence, f"{inner.detail} {operator} {offset}",
                                  inner.proven)
        return _Bound(None, EVIDENCE_NONE, "expression_without_bound", False)

    def _constant_bound(self, value: int, cap_value: int | None) -> _Bound:
        if cap_value is None:
            return _Bound(value, EVIDENCE_DECLARATION, "constant index", False)
        if 0 <= value < cap_value:
            return _Bound(
                value, EVIDENCE_DECLARATION,
                f"constant index {value} < capacity {cap_value}", True,
            )
        return _Bound(
            value, EVIDENCE_DECLARATION,
            f"constant index {value} not below capacity {cap_value}", False,
            STATE_VIOLATIBLE,
        )

    def _last_write(self, facts: _FileFacts, name: str, function: str, line: int) -> _Assign | None:
        writes = [
            item for item in facts.assigns
            if item.kind == "assign" and _norm_expr(item.target) == name
            and item.function == function and item.line < line
        ]
        return max(writes, key=lambda item: item.line) if writes else None

    def _constant_write_value(
        self, facts: _FileFacts, name: str, function: str, line: int,
    ) -> int | None:
        """Constant value of ``name`` at ``line`` only when it never changes.

        A loop counter has an ``i++`` write; its ``for`` initializer is not a
        constant for later uses, so any increment rejects the constant route.
        """
        writes = [
            item for item in facts.assigns
            if _norm_expr(item.target) == name and item.function == function
        ]
        if any(item.kind == "inc" for item in writes):
            return None
        before = [item for item in writes if item.kind == "assign" and item.line < line]
        if not before:
            return None
        last = max(before, key=lambda item: item.line)
        if last.values is not None and len(last.values) == 1:
            return last.values[0]
        return None

    def _identifier_bound(
        self, facts: _FileFacts, name: str, function: str, line: int,
    ) -> tuple[int | None, str, str]:
        last = self._last_write(facts, name, function, line)
        if last is not None:
            shift = _split_top_operator(last.value, (">>",))
            if shift is not None:
                base_text, _operator, shift_text = shift
                base_name = _last_member(base_text)
                width = facts.find_width(base_name, function, line=last.line)
                shift_values = self._shift_domain(facts, shift_text, function, last.line)
                if width is not None and shift_values is not None:
                    minimum = min(shift_values)
                    if 0 <= minimum < width.bits:
                        cap = width.bits - minimum
                        upper = (1 << cap) - 1
                        return upper, EVIDENCE_WIDTH, (
                            f"{name} = {base_name} >> {_compact(shift_text)} at line"
                            f" {last.line}; {base_name} width={width.bits},"
                            f" min shift={minimum}"
                        )
            masked = _split_top_operator(last.value, ("&",))
            if masked is not None:
                left_text, _operator, right_text = masked
                mask = facts.eval_expr(right_text, function)
                if mask is None:
                    mask = facts.eval_expr(left_text, function)
                if mask is not None and mask >= 0:
                    return mask, EVIDENCE_WIDTH, (
                        f"{name} = ... & {mask} at line {last.line}"
                    )
            modulo = _split_top_operator(last.value, ("%",))
            if modulo is not None:
                _left_text, _operator, right_text = modulo
                modulus = facts.eval_expr(right_text, function)
                if modulus is not None and modulus > 1:
                    return modulus - 1, EVIDENCE_WIDTH, (
                        f"{name} = ... % {modulus} at line {last.line}"
                    )
        width = facts.find_width(name, function, line=line)
        if width is not None and width.bits < 64:
            return width.max_value, EVIDENCE_WIDTH, (
                f"{name} declared with exact width {width.bits} (max {width.max_value})"
            )
        return None, EVIDENCE_NONE, "no_defining_expression_or_exact_width"

    def _shift_domain(
        self, facts: _FileFacts, expression: str, function: str, line: int,
    ) -> tuple[int, ...] | None:
        text = _strip_outer_parens(expression)
        split = _split_top_operator(text, ("-", "+"))
        if split is not None:
            left_text, operator, right_text = split
            left = facts.eval_expr(left_text, function)
            right_domain = self._symbol_domain(facts, right_text, function, line)
            if left is None or right_domain is None:
                return None
            if operator == "-":
                return tuple(left - item for item in right_domain)
            return tuple(left + item for item in right_domain)
        value = facts.eval_expr(text, function)
        if value is not None:
            return (value,)
        return self._symbol_domain(facts, text, function, line)

    def _symbol_domain(
        self, facts: _FileFacts, expression: str, function: str, line: int,
    ) -> tuple[int, ...] | None:
        key = _norm_expr(expression)
        rows = [
            item for item in facts.assigns
            if item.kind == "assign" and _norm_expr(item.target) == key and item.line <= line
        ]
        if not rows:
            return None
        values: list[int] = []
        for item in rows:
            if item.values is None:
                return None
            values.extend(item.values)
        return tuple(sorted(set(values)))

    def _field_bound(
        self, facts: _FileFacts, path: str, function: str, line: int,
        cap: _Cap, *, depth: int,
    ) -> tuple[int | None, str, str, bool]:
        if depth > MAX_FIELD_DEPTH:
            return None, EVIDENCE_NONE, "field_depth_exceeded", False
        field_name = _last_member(path)
        producers = facts.producers(field_name)
        if not producers:
            return None, EVIDENCE_NONE, f"no_producer_for_field:{field_name}", False
        upper: int | None = None
        symbolic = False
        details: list[str] = []
        exempt = 0
        for item in producers:
            if item.sentinel_exit:
                exempt += 1
                details.append(f"line {item.line} sentinel_exit")
                continue
            if item.values is not None and len(item.values) == 1:
                value = item.values[0]
                if value < 0:
                    return None, EVIDENCE_NONE, f"unguarded negative producer line {item.line}", False
                details.append(f"line {item.line} constant {value}")
                upper = value if upper is None else max(upper, value)
                continue
            value_text = _strip_outer_parens(item.value)
            if _IDENT_RE.fullmatch(_compact(value_text)):
                guard = facts.guard_bound(_compact(value_text), item.function, line=item.line)
                if guard is None:
                    return None, EVIDENCE_NONE, f"unguarded producer line {item.line}", False
                guard_row, guard_upper = guard
                symbol_ok, alias_note = self._alias_matches(
                    facts, guard_row.bound_text, guard_row.function, guard_row.line,
                    cap.symbol or cap.expr, cap.function, cap.line,
                )
                numeric_ok = (
                    cap.value is not None and guard_upper is not None and guard_upper <= cap.value
                )
                if not symbol_ok and not numeric_ok:
                    return None, EVIDENCE_NONE, (
                        f"producer line {item.line} guard {guard_row.bound_text} does not"
                        f" match capacity {cap.symbol or cap.value} ({alias_note})"
                    ), False
                details.append(
                    f"line {item.line} via {_compact(value_text)} guard {guard_row.var}"
                    f" {guard_row.operator} {guard_row.bound_text} @{guard_row.line}"
                    + (f" {alias_note}" if symbol_ok else "")
                )
                if guard_upper is not None:
                    upper = guard_upper if upper is None else min(upper, guard_upper)
                else:
                    symbolic = True
                continue
            if _is_member_path(value_text):
                inner, _evidence, detail, inner_proven = self._field_bound(
                    facts, value_text, item.function, item.line, cap,
                    depth=depth + 1,
                )
                if not inner_proven:
                    return None, EVIDENCE_NONE, (
                        f"transitive producer line {item.line} unresolved: {detail}"
                    ), False
                details.append(f"line {item.line} transitive {detail}")
                if inner is not None:
                    upper = inner if upper is None else min(upper, inner)
                else:
                    symbolic = True
                continue
            return None, EVIDENCE_NONE, f"producer line {item.line} value not bounded", False
        note = "; ".join(details)
        if exempt:
            note += f"; excluded {exempt} sentinel"
        if upper is None and not symbolic:
            return None, EVIDENCE_NONE, note or "no numeric producer bound", False
        return upper, EVIDENCE_COMPARISON, note, True

    def _classify_copy(
        self, facts: _FileFacts, *, line: int, function: str, field: str,
    ) -> CapacityVerdict:
        call = facts.call_at(function, line, _COPY_CALLEES)
        if call is None:
            return _unresolved("copy_call_not_located")
        if len(call.args) < 2:
            return _unresolved("copy_call_missing_arguments")
        destination_text = _strip_outer_parens(call.args[0])
        source_text = _strip_outer_parens(call.args[1])
        length_text = _strip_outer_parens(call.args[2]) if len(call.args) >= 3 else ""
        sink_text = _strip_outer_parens(field)
        role = "destination"
        if _norm_expr(sink_text) == _norm_expr(source_text):
            role = "source"
        elif length_text and _norm_expr(sink_text) == _norm_expr(length_text):
            role = "length"
        target_text = source_text if role == "source" else destination_text
        container, offset = self._copy_container(target_text)
        if not container:
            return _unresolved("destination_not_resolved")

        resolved = self._resolve_capacity(facts, container, function, line)
        if resolved is None:
            param = facts.find_param(container, function)
            if param is not None and param.pointer and length_text.startswith("sizeof"):
                inner = _strip_outer_parens(length_text[len("sizeof"):])
                if inner.replace("struct ", "") == param.type_name.replace("struct ", ""):
                    return CapacityVerdict(
                        STATE_BOUNDED, EVIDENCE_DECLARATION, container,
                        f"sizeof({param.type_name})", None,
                        f"length sizeof({param.type_name}) equals one destination object",
                    )
            if param is not None and param.pointer:
                cap_summary, summary_note, summary_reason = self._param_capacity(
                    facts, param, line,
                )
                if cap_summary is None:
                    return _unresolved(
                        f"param_summary_{summary_reason}", object_name=container,
                    )
                resolved = cap_summary, summary_note
            else:
                return _unresolved(
                    f"no_capacity_fact_for_container:{container}", object_name=container,
                )
        cap, alias_note = resolved
        if cap.origin == "array" and cap.element_bytes is None:
            return _unresolved(
                f"copy_object_is_pointer_array:{container}", object_name=container,
                capacity=cap.expr,
            )
        if call.callee in {"strcpy", "strncpy"} or not length_text:
            return _unresolved(
                "copy_length_not_available", object_name=container, capacity=cap.expr,
            )
        if offset:
            guard = self._offset_copy_bound(
                facts, function=function, line=line, offset=offset,
                length=_strip_outer_parens(length_text), cap=cap,
            )
            if guard is not None:
                return CapacityVerdict(
                    STATE_BOUNDED, EVIDENCE_COMPARISON, container, cap.expr, cap.value,
                    f"guard {guard.var} {guard.operator} {guard.bound_text} at line"
                    f" {guard.line} covers offset {_compact(offset)} + length"
                    f" {_compact(length_text)}",
                )
            lockstep = self._lockstep_remaining(facts, function, container, line, cap)
            if lockstep is not None and self._length_le_remaining(
                facts, function, length_text, lockstep, line,
            ):
                return CapacityVerdict(
                    STATE_BOUNDED, EVIDENCE_COMPARISON, container, cap.expr, cap.value,
                    f"invariant:B2(lockstep {container}/{lockstep}<={cap.expr});"
                    f" length {_compact(length_text)}<={lockstep}"
                    + (f"; {alias_note}" if alias_note else ""),
                )
            return _unresolved(
                f"copy_destination_has_offset:{_compact(offset)}", object_name=container,
                capacity=cap.expr,
            )
        length_value = facts.eval_expr(length_text, function)
        if length_value is None and _IDENT_RE.fullmatch(_compact(length_text)):
            length_value = self._constant_write_value(
                facts, _compact(length_text), function, line,
            )
        single = self._single_value(facts, _compact(_value_expr(length_text)), function, line)
        if length_value is None and single is not None:
            length_value = self._arg_difference_value(facts, function, single)
        if length_value is None:
            length_value = self._arg_difference_value(facts, function, length_text)
        if length_value is not None and cap.value is not None:
            if 0 <= length_value <= cap.value:
                return CapacityVerdict(
                    STATE_BOUNDED, EVIDENCE_DECLARATION, container, cap.expr, cap.value,
                    f"length {length_value} <= capacity {cap.value}"
                    + (f"; {alias_note}" if alias_note else ""),
                )
            return CapacityVerdict(
                STATE_VIOLATIBLE, EVIDENCE_DECLARATION, container, cap.expr, cap.value,
                f"length {length_value} > capacity {cap.value}"
                + (f"; {alias_note}" if alias_note else ""),
            )
        if cap.symbol and (
            _norm_expr(length_text) == _norm_expr(cap.symbol)
            or (_is_member_path(length_text)
                and _last_member(length_text) == _last_member(cap.symbol))
        ):
            return CapacityVerdict(
                STATE_BOUNDED, EVIDENCE_HEAP, container, cap.expr, cap.value,
                f"length {_compact(length_text)} is the allocation size symbol"
                f" {_compact(cap.symbol)}",
            )
        length_name = _compact(_value_expr(length_text))
        if _IDENT_RE.fullmatch(length_name) and self._monotone_remaining(
            facts, function, length_name, line, cap,
        ):
            return CapacityVerdict(
                STATE_BOUNDED, EVIDENCE_COMPARISON, container, cap.expr, cap.value,
                f"invariant:B1({length_name}=CAP then only -=);"
                f" length {length_name}<=capacity"
                + (f"; {alias_note}" if alias_note else ""),
            )
        lockstep = self._lockstep_remaining(facts, function, container, line, cap)
        if lockstep is not None and self._length_le_remaining(
            facts, function, length_text, lockstep, line,
        ):
            return CapacityVerdict(
                STATE_BOUNDED, EVIDENCE_COMPARISON, container, cap.expr, cap.value,
                f"invariant:B2(lockstep {container}/{lockstep}<={cap.expr});"
                f" length {_compact(length_text)}<={lockstep}"
                + (f"; {alias_note}" if alias_note else ""),
            )
        if _IDENT_RE.fullmatch(_compact(length_text)) or _is_member_path(length_text):
            guard = facts.guard_bound(_compact(length_text), function, line=line)
            if guard is not None:
                guard_row, upper = guard
                # A copy length may equal the capacity: ``length <= cap``.
                numeric_ok = (
                    cap.value is not None and upper is not None and upper <= cap.value
                )
                symbol_ok, alias_detail = self._alias_matches(
                    facts, guard_row.bound_text, guard_row.function, guard_row.line,
                    cap.symbol or cap.expr, cap.function, cap.line,
                )
                if symbol_ok or numeric_ok:
                    return CapacityVerdict(
                        STATE_BOUNDED, EVIDENCE_COMPARISON, container, cap.expr, cap.value,
                        f"guard {_compact(length_text)} {guard_row.operator}"
                        f" {guard_row.bound_text} at line {guard_row.line}"
                        + (f"; {alias_detail}" if symbol_ok else ""),
                    )
        return _unresolved(
            f"copy_length_not_bounded:{_compact(length_text)}", object_name=container,
            capacity=cap.expr,
        )

    def _offset_copy_bound(
        self, facts: _FileFacts, *, function: str, line: int, offset: str,
        length: str, cap: _Cap,
    ) -> _Guard | None:
        """A ``offset + length <= capacity`` guard covering this copy."""
        offset_key = _norm_expr(offset)
        length_key = _norm_expr(length)
        if not offset_key or not length_key:
            return None
        for guard in facts.guards:
            if guard.function != function or guard.kind != "upper":
                continue
            if guard.region == "after":
                if not (guard.line < line <= guard.end_line):
                    continue
            else:
                if guard.branch_start and guard.branch_end:
                    if not (guard.branch_start <= line <= guard.branch_end):
                        continue
                elif not (guard.line <= line <= guard.end_line):
                    continue
            split = _split_top_operator(_strip_outer_parens(guard.var), ("+",))
            if split is None:
                continue
            left, _operator, right = split
            if {_norm_expr(left), _norm_expr(right)} != {offset_key, length_key}:
                continue
            if not self._capacity_bound_matches(facts, guard, cap):
                continue
            writes = [
                item for item in facts.assigns
                if item.kind in {"assign", "inc"} and item.function == function
                and _norm_expr(item.target) in {offset_key, length_key}
                and guard.line < item.line < line
            ]
            if writes:
                continue
            return guard
        return None

    def _capacity_bound_matches(self, facts: _FileFacts, guard: _Guard, cap: _Cap) -> bool:
        symbol_ok, _note = self._alias_matches(
            facts, guard.bound_text, guard.function, guard.line,
            cap.symbol or cap.expr, cap.function, cap.line,
        )
        if symbol_ok:
            return True
        if (
            cap.value is not None and guard.upper is not None
            and guard.upper <= cap.value
        ):
            return True
        # ``malloc(n + k)``: a guard bounding by ``n`` is still a valid bound
        # for the object that holds ``n + k`` bytes.
        split = _split_top_operator(_strip_outer_parens(cap.expr), ("+",))
        if split is not None:
            left, _operator, _right = split
            ok, _level = self._alias_matches(
                facts, guard.bound_text, guard.function, guard.line,
                _compact(left), cap.function, cap.line,
            )
            if ok:
                return True
        return False

    @staticmethod
    def _copy_container(text: str) -> tuple[str, str]:
        """Return ``(container, offset)`` for a copy destination expression."""
        value = _strip_outer_parens(text).lstrip("&")
        split = _split_top_operator(value, ("+", "-"))
        if split is not None:
            base, _operator, offset = split
            return _last_member(base), offset
        subscript = _split_subscript(value)
        if subscript is not None:
            return _last_member(subscript[0]), subscript[1]
        return _last_member(value), ""


def build_capacity_facts(
    source_dir: Path | str, files: Iterable[str],
) -> CapacityFactIndex:
    """Build the read-only capacity facts for the given lead file list."""
    root = Path(source_dir)
    wanted = sorted({_normalize_rel(item) for item in files if str(item or "").strip()})
    if len(wanted) > MAX_CAPACITY_FILES:
        wanted = wanted[:MAX_CAPACITY_FILES]
    facts: dict[str, _FileFacts] = {}
    sentinel = 0
    reasons: list[str] = []
    for rel in wanted:
        path = root / rel
        try:
            resolved = path.resolve()
            inside = str(resolved).lower().startswith(str(root.resolve()).lower())
        except OSError:
            inside = False
        if not inside or not path.is_file():
            facts[rel] = _FileFacts(rel=rel, status="unavailable", reason="source_file_missing")
            reasons.append("source_file_missing")
            continue
        row = _build_file_facts(rel, path)
        sentinel += sum(
            1 for item in row.assigns
            if item.kind == "assign" and _is_member_path(item.target)
            and row._sentinel_exit(item)  # noqa: SLF001 - same-module fact assembly
        )
        if row.status != "built":
            reasons.append(row.reason)
        facts[rel] = row
    payload = {
        rel: {
            "arrays": [
                (item.name, [dim.value for dim in item.dims], item.line, item.function, item.struct)
                for item in row.arrays
            ],
            "heaps": [
                (item.target, item.capacity_expr, item.capacity_value, item.line, item.function)
                for item in row.heaps
            ],
            "widths": [(item.name, item.bits, item.line, item.function) for item in row.widths],
            "guards": [
                (item.var, item.operator, item.bound_text, item.upper, item.line, item.end_line,
                 item.region, item.polarity, item.dominance_scope)
                for item in row.guards
            ],
            "unregistered": [
                (item.reason, item.line, item.function) for item in row.unregistered
            ],
        }
        for rel, row in sorted(facts.items())
    }
    digest = hashlib.sha256(
        json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    status = "built" if not reasons else ("partial" if facts else "unavailable")
    return CapacityFactIndex(
        status=status, reason=";".join(sorted(set(reasons)))[:200], files=facts,
        digest=digest, sentinel_exit_count=sentinel,
    )
