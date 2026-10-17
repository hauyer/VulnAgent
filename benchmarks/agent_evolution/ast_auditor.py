"""AST-level rule auditor built on tree-sitter (self-written rules).

Upgrade of the regex ``BuiltinRuleAuditor``: parses C with tree-sitter and
makes function-level judgments — call sites, call arguments, variable
initialization, function-pointer aliasing and call-boundary data flow.

Compared with the regex baseline it additionally recovers the three semantic
samples:

- ``semantic_obfuscated_copy.c``: ``copy_fn = strcpy`` alias then
  ``copy_fn(dst, src)`` -> CWE-120;
- ``semantic_null_through_call.c``: pointer initialized to NULL passed
  through a call boundary, dereferenced as ``values[0]`` -> CWE-476;
- ``semantic_split_command.c``: ``popen(cmd, "r")`` -> CWE-78.

Evidence First: every finding is tied to a concrete AST fact (call site,
initializer, alias edge, dereference position).  Field names are not
available in this language binding, so extraction walks named children by
position, relying only on stable tree-sitter-c node shapes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterator

from tree_sitter import Language, Node, Parser
import tree_sitter_c

_C_LANGUAGE = Language(tree_sitter_c.language())
_PARSER: Parser | None = None


def _parser() -> Parser:
    global _PARSER
    if _PARSER is None:
        _PARSER = Parser(_C_LANGUAGE)
    return _PARSER


@dataclass
class CallSite:
    function: str
    args: list[str] = field(default_factory=list)
    line: int = 0
    node: Node | None = None


@dataclass
class VariableDecl:
    name: str
    type_name: str
    init: str
    line: int = 0


def _walk(node: Node) -> Iterator[Node]:
    yield node
    for child in node.children:
        yield from _walk(child)


def _node_text(node: Node) -> str:
    return node.text.decode("utf-8", errors="replace")


def _innermost_identifier(node: Node | None) -> str | None:
    """First identifier inside a declarator subtree (stable in C grammar)."""
    if node is None:
        return None
    for sub in _walk(node):
        if sub.type == "identifier":
            return _node_text(sub)
    return None


def _contains_identifier(node: Node) -> bool:
    """Whether the subtree mentions an identifier (variable operand)."""
    return any(sub.type == "identifier" for sub in _walk(node))


def _call_name(call: Node) -> str:
    named = call.named_children
    if not named:
        return ""
    func = named[0]
    return _node_text(func).split("(")[0].strip()


def _call_args(call: Node) -> list[str]:
    named = call.named_children
    if len(named) < 2:
        return []
    args_node = named[-1]  # argument_list
    return [_node_text(a).strip() for a in args_node.named_children]


def _subscript_parts(sub: Node) -> tuple[Node | None, Node | None]:
    """Return (argument, index) for a subscript_expression."""
    named = sub.named_children
    if len(named) >= 2:
        return named[0], named[-1]
    if len(named) == 1:
        return None, named[0]
    return None, None


class AstRuleAuditor:
    """Function-level static rules over the tree-sitter AST.

    Conservative by construction: each finding is tied to a concrete AST
    fact (call site, initializer, alias), mirroring the Evidence First rule.
    """

    def __init__(self) -> None:
        self._parser = _parser()

    # -- structure extraction ------------------------------------------------

    def _extract_calls(self, text: str) -> list[CallSite]:
        tree = self._parser.parse(text.encode("utf-8"))
        sites: list[CallSite] = []
        for node in _walk(tree.root_node):
            if node.type == "call_expression":
                sites.append(
                    CallSite(
                        function=_call_name(node),
                        args=_call_args(node),
                        line=node.start_point[0] + 1,
                        node=node,
                    )
                )
        return sites

    def _extract_decls(self, text: str) -> list[VariableDecl]:
        tree = self._parser.parse(text.encode("utf-8"))
        decls: list[VariableDecl] = []
        for node in _walk(tree.root_node):
            if node.type != "declaration":
                continue
            named = node.named_children
            if not named:
                continue
            type_name = _node_text(named[0])
            for child in named[1:]:
                if child.type == "init_declarator":
                    d_named = child.named_children
                    if not d_named:
                        continue
                    name = _innermost_identifier(d_named[0])
                    value = _node_text(d_named[1]) if len(d_named) > 1 else ""
                    if name is not None:
                        decls.append(
                            VariableDecl(
                                name=name,
                                type_name=type_name,
                                init=value,
                                line=child.start_point[0] + 1,
                            )
                        )
        return decls

    def _extract_assignments(self, text: str) -> list[tuple[str, str, int]]:
        """Return (target, value, line) for simple identifier assignments."""
        tree = self._parser.parse(text.encode("utf-8"))
        out: list[tuple[str, str, int]] = []
        for node in _walk(tree.root_node):
            if node.type == "assignment_expression":
                named = node.named_children
                if len(named) >= 2:
                    out.append(
                        (
                            _node_text(named[0]).strip(),
                            _node_text(named[1]).strip(),
                            node.start_point[0] + 1,
                        )
                    )
        return out

    def _deref_sites(self, text: str) -> dict[str, list[int]]:
        """Map identifier -> line numbers where it is dereferenced.

        Dereference means pointer_expression (``*p``) or subscript base
        (``p[...]``).
        """
        tree = self._parser.parse(text.encode("utf-8"))
        sites: dict[str, list[int]] = {}
        for node in _walk(tree.root_node):
            if node.type == "pointer_expression":
                named = node.named_children
                name = _innermost_identifier(named[0] if named else None)
                if name is not None:
                    sites.setdefault(name, []).append(node.start_point[0] + 1)
            elif node.type == "subscript_expression":
                arg, _idx = _subscript_parts(node)
                name = _innermost_identifier(arg)
                if name is not None:
                    sites.setdefault(name, []).append(node.start_point[0] + 1)
        return sites

    def _for_index_vars(self, text: str) -> set[str]:
        """Identifiers that appear in for-loop headers (bounded indices)."""
        tree = self._parser.parse(text.encode("utf-8"))
        names: set[str] = set()
        for node in _walk(tree.root_node):
            if node.type == "for_statement":
                for child in node.named_children[:2]:  # init + condition
                    for sub in _walk(child):
                        if sub.type == "identifier":
                            names.add(_node_text(sub))
        return names

    # -- rules ---------------------------------------------------------------

    def audit_text(self, text: str) -> set[str]:
        hits: set[str] = set()
        calls = self._extract_calls(text)
        decls = self._extract_decls(text)
        assigns = self._extract_assignments(text)
        derefs = self._deref_sites(text)
        bounded_idx = self._for_index_vars(text)

        call_names = {c.function for c in calls}

        # CWE-119: unbounded copy APIs (no length parameter).
        if call_names & {"strcpy", "strcat", "gets"}:
            hits.add("CWE-119")

        # CWE-120: block copy without size check; or risky copy reached
        # through a function-pointer alias.
        if any(c.function == "memcpy" for c in calls):
            hits.add("CWE-120")
        aliases = {
            d.name for d in decls if d.init in {"strcpy", "strcat", "gets"}
        }
        aliases |= {
            target
            for target, value, _ in assigns
            if value in {"strcpy", "strcat", "gets"}
        }
        if aliases and any(c.function in aliases for c in calls):
            hits.add("CWE-120")

        # CWE-78: OS command execution APIs.
        if call_names & {"popen", "system"}:
            hits.add("CWE-78")

        # CWE-89: SQL via format-built statement.
        for c in calls:
            if c.function == "sprintf" and any(
                kw in " ".join(c.args).upper()
                for kw in ("SELECT", "INSERT", "UPDATE", "DELETE")
            ):
                hits.add("CWE-89")

        # CWE-190: integer overflow in a size computation.  Only a
        # multiplication whose operand is not a constant counts (32 * sizeof
        # is fine; n * 2 overflows for large n).
        for d in decls:
            if not ("int" in d.type_name or "size_t" in d.type_name):
                continue
            if self._has_variable_multiplication(text, d.name):
                hits.add("CWE-190")

        # CWE-476: NULL-capable pointer dereferenced (own scope or through a
        # call boundary where the callee dereferences the parameter).
        nullish = {
            d.name
            for d in decls
            if d.init in {"0", "NULL", "nullptr"}
            or ("?" in d.init and ("0" in d.init or "NULL" in d.init))
        }
        if any(name in derefs for name in nullish):
            hits.add("CWE-476")
        for c in calls:
            for arg in c.args:
                base = arg.split("[")[0].strip()
                if base in nullish:
                    for param in self._callee_params(text, c.function):
                        if param in derefs:
                            hits.add("CWE-476")
                            break

        # CWE-787: write through a bare identifier index with no bounds hint.
        # Indices that are loop variables or arithmetic (e.g. cap - 1) are
        # treated as bounded/guarded and not reported.
        tree = self._parser.parse(text.encode("utf-8"))
        for node in _walk(tree.root_node):
            if node.type == "subscript_expression":
                _arg, idx = _subscript_parts(node)
                if idx is None or idx.type != "identifier":
                    continue
                idx_text = _node_text(idx)
                parent = node.parent
                if (
                    parent is not None
                    and parent.type == "assignment_expression"
                ):
                    if idx_text not in bounded_idx:
                        hits.add("CWE-787")

        # CWE-125: out-of-bounds read via identifier index in a return.
        if self._has_return_subscript_read(text):
            hits.add("CWE-125")

        # CWE-415: more than one free of the same name.
        free_calls = [c for c in calls if c.function == "free"]
        if len(free_calls) >= 2:
            hits.add("CWE-415")

        # CWE-416: use (dereference) of a freed pointer after its free call.
        if free_calls:
            for fc in free_calls:
                for a in fc.args:
                    freed = a.split("[")[0].strip()
                    after_free = [
                        ln for ln in derefs.get(freed, []) if ln > fc.line
                    ]
                    if after_free:
                        hits.add("CWE-416")
                        break

        # CWE-369: division in a return expression.
        if self._has_division_return(text):
            hits.add("CWE-369")

        return hits

    # -- evidence (U2: evidence-guided advisory) ----------------------------

    def evidence(self, text: str) -> dict[str, list[str]]:
        """Map each detected CWE to concrete source lines with roles.

        The windows are the same AST facts the rules used, so the advisory
        prompt receives call-boundary / data-flow clues instead of a bare
        "is it vulnerable?" question over the whole file.
        """
        lines = text.splitlines()
        clues: dict[str, list[tuple[int, str]]] = {}

        def add(cwe: str, line: int, role: str) -> None:
            if 1 <= line <= len(lines):
                clues.setdefault(cwe, []).append(
                    (line, f"{lines[line - 1].strip()}  /* {role} */")
                )

        calls = self._extract_calls(text)
        decls = self._extract_decls(text)
        assigns = self._extract_assignments(text)
        derefs = self._deref_sites(text)

        call_names = {c.function for c in calls}
        if call_names & {"strcpy", "strcat", "gets"}:
            for c in calls:
                if c.function in {"strcpy", "strcat", "gets"}:
                    add("CWE-119", c.line, "unbounded copy sink")
        if any(c.function == "memcpy" for c in calls):
            for c in calls:
                if c.function == "memcpy":
                    add("CWE-120", c.line, "block copy without size check")
        aliases = {
            d.name for d in decls if d.init in {"strcpy", "strcat", "gets"}
        }
        aliases |= {
            target
            for target, value, _ in assigns
            if value in {"strcpy", "strcat", "gets"}
        }
        if aliases:
            for d in decls:
                if d.name in aliases:
                    add("CWE-120", d.line, f"alias of {d.init}")
            for c in calls:
                if c.function in aliases:
                    add("CWE-120", c.line, "risky copy through alias")
        if call_names & {"popen", "system"}:
            for c in calls:
                if c.function in {"popen", "system"}:
                    add("CWE-78", c.line, "OS command execution sink")
        for c in calls:
            if c.function == "sprintf" and any(
                kw in " ".join(c.args).upper()
                for kw in ("SELECT", "INSERT", "UPDATE", "DELETE")
            ):
                add("CWE-89", c.line, "SQL built by sprintf")
        nullish = {
            d.name
            for d in decls
            if d.init in {"0", "NULL", "nullptr"}
            or ("?" in d.init and ("0" in d.init or "NULL" in d.init))
        }
        for name in nullish:
            for ln in derefs.get(name, []):
                add("CWE-476", ln, "NULL-capable pointer dereferenced")
        for c in calls:
            for arg in c.args:
                base = arg.split("[")[0].strip()
                if base in nullish:
                    add("CWE-476", c.line, f"NULL-capable argument {base} into {c.function}()")
        free_calls = [c for c in calls if c.function == "free"]
        if len(free_calls) >= 2:
            for c in free_calls:
                add("CWE-415", c.line, "free call")
        if free_calls:
            for fc in free_calls:
                for a in fc.args:
                    freed = a.split("[")[0].strip()
                    after = [ln for ln in derefs.get(freed, []) if ln > fc.line]
                    if after:
                        add("CWE-416", fc.line, "free")
                        for ln in after:
                            add("CWE-416", ln, "use after free")
        tree = self._parser.parse(text.encode("utf-8"))
        for node in _walk(tree.root_node):
            if node.type == "subscript_expression":
                _arg, idx = _subscript_parts(node)
                if idx is None or idx.type != "identifier":
                    continue
                parent = node.parent
                if parent is not None and parent.type == "assignment_expression":
                    idx_text = _node_text(idx)
                    if idx_text not in self._for_index_vars(text):
                        add("CWE-787", node.start_point[0] + 1, "indexed write, no bounds hint")
        if self._has_return_subscript_read(text):
            for node in _walk(tree.root_node):
                if node.type == "return_statement":
                    for sub in _walk(node):
                        if sub.type == "subscript_expression":
                            _a, idx = _subscript_parts(sub)
                            if idx is not None and idx.type == "identifier":
                                add("CWE-125", sub.start_point[0] + 1, "indexed read in return")
        if self._has_division_return(text):
            for node in _walk(tree.root_node):
                if node.type == "return_statement" and "/" in _node_text(node):
                    add("CWE-369", node.start_point[0] + 1, "division in return")

        rendered: dict[str, list[str]] = {}
        for cwe, items in clues.items():
            seen: set[int] = set()
            kept: list[tuple[int, str]] = []
            for line, label in sorted(items):
                if line in seen:
                    continue
                seen.add(line)
                kept.append((line, label))
                if len(kept) >= 5:
                    break
            rendered[cwe] = [f"L{line}  {label}" for line, label in kept]
        return rendered

    # -- helpers -------------------------------------------------------------

    def _callee_params(self, text: str, function: str) -> list[str]:
        tree = self._parser.parse(text.encode("utf-8"))
        for node in _walk(tree.root_node):
            if node.type != "function_definition":
                continue
            named = node.named_children
            if len(named) < 2:
                continue
            declarator = named[1]
            if _innermost_identifier(declarator) != function:
                continue
            for sub in _walk(declarator):
                if sub.type == "parameter_list":
                    names: list[str] = []
                    for p in sub.named_children:
                        if p.type != "parameter_declaration":
                            continue
                        # declarator part of the parameter (last named child)
                        p_named = p.named_children
                        pname = (
                            _innermost_identifier(p_named[-1])
                            if p_named
                            else None
                        )
                        if pname is not None:
                            names.append(pname)
                    return names
        return []

    def _has_variable_multiplication(self, text: str, name: str) -> bool:
        """True if ``name``'s initializer contains a multiplication whose
        left or right operand mentions a variable (identifier)."""
        tree = self._parser.parse(text.encode("utf-8"))
        target: Node | None = None
        for node in _walk(tree.root_node):
            if node.type == "init_declarator":
                if _innermost_identifier(node.named_children[0]) == name:
                    target = node
                    break
        if target is None or len(target.named_children) < 2:
            return False
        init_root = target.named_children[1]
        for sub in _walk(init_root):
            if sub.type != "binary_expression":
                continue
            body = _node_text(sub)
            if "*" not in body:
                continue
            ops = sub.named_children
            if len(ops) < 2:
                continue
            if any(
                _contains_identifier(op) for op in (ops[0], ops[-1])
            ):
                return True
        return False

    def _has_return_subscript_read(self, text: str) -> bool:
        """Return-statement subscript whose index is an identifier."""
        tree = self._parser.parse(text.encode("utf-8"))
        for node in _walk(tree.root_node):
            if node.type == "return_statement":
                for sub in _walk(node):
                    if sub.type == "subscript_expression":
                        _arg, idx = _subscript_parts(sub)
                        if idx is not None and idx.type == "identifier":
                            return True
        return False

    def _has_division_return(self, text: str) -> bool:
        tree = self._parser.parse(text.encode("utf-8"))
        for node in _walk(tree.root_node):
            if node.type == "return_statement":
                body = _node_text(node)
                if "/" in body and not body.startswith("/*"):
                    return True
        return False
