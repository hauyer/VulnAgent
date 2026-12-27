"""Offline Tree-sitter parser and normalized AST/CFG extractor.

Only local source bytes are read.  The parser does not invoke a compiler,
execute project code, resolve remote modules, or perform vulnerability
judgement.  C, C++ and Go grammars are installed as local Python wheels so
runtime parsing never downloads a grammar.
"""

from __future__ import annotations

import importlib
import re
import threading
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from tree_sitter import Language, Node, Parser

from .native_models import (
    ControlFlowEdge,
    ControlFlowNode,
    NativeFileAnalysis,
    NativeFunctionIR,
    NormalizedAstNode,
)

_GRAMMAR_MODULES = {
    "c": "tree_sitter_c",
    "cpp": "tree_sitter_cpp",
    "go": "tree_sitter_go",
}
_FUNCTION_TYPES = {
    "c": frozenset({"function_definition"}),
    "cpp": frozenset({"function_definition"}),
    "go": frozenset({"function_declaration", "method_declaration"}),
}
_CONDITION_TYPES = frozenset(
    {"if_statement", "while_statement", "for_statement", "switch_statement"}
)
_LOOP_TYPES = frozenset({"while_statement", "for_statement", "range_clause"})
_ASSIGNMENT_TYPES = frozenset(
    {
        "assignment_expression",
        "init_declarator",
        "short_var_declaration",
        "assignment_statement",
        "var_spec",
    }
)
_INDEX_TYPES = frozenset({"subscript_expression", "index_expression"})
#: Locally declared type nodes that can name a class (``std::string``,
#: ``Obj``, ``std::vector<int>``). A primitive return type (``void``/``int``)
#: marks an in-body prototype instead.
_NAMED_TYPE_NODES = frozenset(
    {"type_identifier", "qualified_identifier", "template_type"}
)
_IDENTIFIER_TYPES = frozenset(
    {"identifier", "field_identifier", "package_identifier", "type_identifier"}
)
_MAX_AST_NODES = 6_000
_MAX_NODE_TEXT = 240
_MAX_CFG_NODES = 256
_MAX_CFG_EDGES = 512
_MAX_CONDITION_AST_NODES = 256
_MAX_CONDITION_COMPARISONS = 8
_MAX_WRITE_TARGETS = 8
_COMPARISON_OPERATORS = frozenset({"<", "<=", ">", ">=", "==", "!="})


class NativeSourceParseError(RuntimeError):
    """Raised when a configured local grammar cannot parse a source file."""


@lru_cache(maxsize=len(_GRAMMAR_MODULES))
def _parser_for(language: str) -> Parser:
    module_name = _GRAMMAR_MODULES.get(language)
    if module_name is None:
        raise NativeSourceParseError(f"unsupported native language: {language}")
    try:
        grammar = importlib.import_module(module_name)
        return Parser(Language(grammar.language()))
    except (ImportError, AttributeError, TypeError, ValueError) as exc:
        raise NativeSourceParseError(
            f"local Tree-sitter grammar unavailable for {language}"
        ) from exc


def _text(node: Node | None, source: bytes, *, limit: int = _MAX_NODE_TEXT) -> str:
    if node is None:
        return ""
    value = source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")
    compact = " ".join(value.split())
    return compact[:limit]


# ---------------------------------------------------------------------------
# Node keepalive (WP1, tree-sitter binding stability fix)
#
# py-tree-sitter 0.25/0.26 segfaults on Windows/CPython 3.13 when a Node's
# refcount drops to zero mid-pass (dealloc reads freed C memory). The
# fix: pin EVERY Node the walker yields into a thread-local keepalive
# until the whole parse_file pass finishes, so no Node is collected while
# other tree-sitter objects are still being accessed. Thread-local keeps
# concurrent parses in different threads isolated.
# ---------------------------------------------------------------------------
_tls = threading.local()


def _keepalive() -> list[Node]:
    nodes = getattr(_tls, "nodes", None)
    if nodes is None:
        nodes = []
        _tls.nodes = nodes
    return nodes


def _walk(node: Node) -> Iterable[Node]:
    keep = _keepalive()
    stack = [node]
    while stack:
        current = stack.pop()
        keep.append(current)
        yield current
        stack.extend(reversed(current.named_children))


def _first_descendant(node: Node | None, types: set[str] | frozenset[str]) -> Node | None:
    if node is None:
        return None
    return next((item for item in _walk(node) if item.type in types), None)


def _identifier_names(node: Node | None, source: bytes) -> list[str]:
    if node is None:
        return []
    names: list[str] = []
    for item in _walk(node):
        if item.type not in _IDENTIFIER_TYPES:
            continue
        value = _text(item, source, limit=120)
        if value and value not in names:
            names.append(value)
    return names


def _comparison_facts(
    node: Node | None, source: bytes,
) -> tuple[list[dict[str, Any]], bool]:
    """Extract bounded direct comparison expressions from a condition AST.

    This records syntax only. It does not infer branch polarity, dominance,
    value ranges, or whether either operand is externally controlled.
    """
    if node is None:
        return [], False
    comparisons: list[dict[str, Any]] = []
    visited_nodes = 0
    truncated = False
    for expression in _walk(node):
        if visited_nodes >= _MAX_CONDITION_AST_NODES:
            truncated = True
            break
        visited_nodes += 1
        if expression.type != "binary_expression":
            continue
        left = expression.child_by_field_name("left")
        right = expression.child_by_field_name("right")
        if left is None or right is None:
            continue
        operators = [
            child.type for child in expression.children
            if not child.is_named and child.type in _COMPARISON_OPERATORS
        ]
        if len(operators) != 1:
            continue
        operator = operators[0]
        if len(comparisons) >= _MAX_CONDITION_COMPARISONS:
            truncated = True
            break
        comparisons.append({
            "operator": operator,
            "left": _text(left, source, limit=120),
            "right": _text(right, source, limit=120),
            "left_identifiers": _identifier_names(left, source)[:12],
            "right_identifiers": _identifier_names(right, source)[:12],
            "node_type": expression.type,
        })
    return comparisons, truncated


def _indexed_expressions(
    node: Node | None, source: bytes,
) -> tuple[list[dict[str, Any]], bool]:
    """Extract bounded array/pointer index expressions from an AST subtree."""
    if node is None:
        return [], False
    indexes: list[dict[str, Any]] = []
    visited_nodes = 0
    truncated = False
    for expression in _walk(node):
        if visited_nodes >= _MAX_CONDITION_AST_NODES:
            truncated = True
            break
        visited_nodes += 1
        if expression.type not in _INDEX_TYPES:
            continue
        container = (
            expression.child_by_field_name("argument")
            or expression.child_by_field_name("operand")
        )
        index = expression.child_by_field_name("index")
        if container is None or index is None:
            continue
        if len(indexes) >= 8:
            truncated = True
            break
        indexes.append({
            "container": _text(container, source, limit=120),
            "index": _text(index, source, limit=120),
            "container_identifiers": _identifier_names(container, source)[:12],
            "index_identifiers": _identifier_names(index, source)[:12],
            "node_type": expression.type,
        })
    return indexes, truncated


def _unwrap_target(node: Node | None) -> Node | None:
    """Strip parenthesized wrappers around an assignment LHS."""
    current = node
    while current is not None and current.type == "parenthesized_expression":
        if not current.named_children:
            return None
        current = current.named_children[0]
    return current


def _index_role(node: Node, body: Node | None) -> str:
    """Syntactic role of one subscript node: ``store`` (assignment LHS) or ``load``.

    Walks ancestors up to the function body; only the first enclosing
    assignment decides, and only when this node lies inside its left subtree.
    This records shape only -- it never resolves aliases, types or bounds.
    """
    parent = node.parent
    while parent is not None and parent != body:
        if parent.type in _ASSIGNMENT_TYPES:
            left = (
                parent.child_by_field_name("left")
                or parent.child_by_field_name("declarator")
            )
            if (
                left is not None
                and left.start_byte <= node.start_byte
                and node.end_byte <= left.end_byte
            ):
                return "store"
            return "load"
        parent = parent.parent
    return "load"


def _write_targets(node: Node | None, source: bytes) -> list[dict[str, Any]]:
    """Structured backing-store write targets for one assignment LHS.

    This is an *additive* companion to ``targets`` (which stays a flat list of
    identifier names for backward compatibility). It records the syntactic
    shape of the destination so a later taint stage can tell a plain scalar
    write (``x = tainted``) from an array index write (``buf[i] = tainted``),
    a struct field write (``s->f = tainted``) or a pointer dereference write
    (``*p = tainted``). It is bounded syntax evidence only: it does not resolve
    aliases, types or bounds.
    """
    target = _unwrap_target(node)
    if target is None:
        return []
    shape = target.type
    if shape == "identifier":
        text = _text(target, source, limit=120)
        return [{
            "kind": "name",
            "base": text,
            "field_path": [],
            "index": None,
            "text": _text(target, source),
        }]
    if shape == "field_expression":
        argument = target.child_by_field_name("argument")
        field = target.child_by_field_name("field")
        return [{
            "kind": "field",
            "base": _text(argument, source, limit=120),
            "field_path": [_text(field, source, limit=120)] if field is not None else [],
            "index": None,
            "text": _text(target, source),
        }]
    if shape in _INDEX_TYPES:
        container = (
            target.child_by_field_name("argument")
            or target.child_by_field_name("operand")
        )
        index = target.child_by_field_name("index")
        base = _text(container, source, limit=120)
        field_path: list[str] = []
        if container is not None and container.type == "field_expression":
            argument = container.child_by_field_name("argument")
            field = container.child_by_field_name("field")
            base = _text(argument, source, limit=120)
            if field is not None:
                field_path = [_text(field, source, limit=120)]
        return [{
            "kind": "index",
            "base": base,
            "field_path": field_path,
            "index": _text(index, source, limit=120) if index is not None else None,
            "text": _text(target, source),
        }]
    if shape == "pointer_expression":
        argument = target.child_by_field_name("argument")
        return [{
            "kind": "deref",
            "base": _text(argument, source, limit=120),
            "field_path": [],
            "index": None,
            "text": _text(target, source),
        }]
    if shape == "array_declarator":
        declarator = target.child_by_field_name("declarator")
        return [{
            "kind": "name",
            "base": _declarator_name(declarator, source),
            "field_path": [],
            "index": None,
            "text": _text(target, source),
        }]
    return []


def _return_fact(node: Node, source: bytes) -> dict[str, Any]:
    """Bounded ``return`` expressions (syntax only; no taint claim)."""
    values = list(node.named_children)[:_MAX_WRITE_TARGETS]
    expression = ", ".join(_text(value, source) for value in values)[:_MAX_NODE_TEXT]
    identifiers: list[str] = []
    for value in values:
        for name in _identifier_names(value, source):
            if name not in identifiers:
                identifiers.append(name)
    return {
        "kind": "return",
        "expression": expression,
        "expression_identifiers": identifiers,
        "text": _text(node, source),
    }


def _declarator_name(node: Node | None, source: bytes) -> str:
    if node is None:
        return "<anonymous>"
    candidate = _first_descendant(
        node,
        frozenset({"identifier", "field_identifier", "qualified_identifier"}),
    )
    return _text(candidate, source, limit=160) or "<anonymous>"


def _module_name(displayed_path: str) -> str:
    return Path(displayed_path).with_suffix("").as_posix().replace("/", ".")


class _CfgLimitReached(RuntimeError):
    """Stop CFG construction at its hard per-function node/edge bound."""


class _CfgBuilder:
    """Build a compact statement-level CFG for one function body."""

    def __init__(self, function_name: str, source: bytes) -> None:
        self.function_name = function_name
        self.source = source
        self.nodes: list[ControlFlowNode] = []
        self.edges: list[ControlFlowEdge] = []
        self._counter = 0
        self._return_nodes: list[str] = []
        self.truncated = False
        self.unsupported_node_types: set[str] = set()

    def build(
        self, function: Node, body: Node,
    ) -> tuple[list[ControlFlowNode], list[ControlFlowEdge], bool, tuple[str, ...]]:
        try:
            entry = self._add("entry", function, self.function_name)
            exits = self._sequence(self._statements(body), [entry])
            exit_node = self._add("exit", function, self.function_name)
            for item in exits:
                self._edge(item, exit_node)
            for item in self._return_nodes:
                self._edge(item, exit_node, "return")
        except _CfgLimitReached:
            self.truncated = True
        return (
            self.nodes, self.edges, self.truncated,
            tuple(sorted(self.unsupported_node_types)),
        )

    def _add(self, kind: str, node: Node, text: str | None = None) -> str:
        if len(self.nodes) >= _MAX_CFG_NODES:
            self.truncated = True
            raise _CfgLimitReached
        self._counter += 1
        node_id = f"cfg-{self._counter}"
        self.nodes.append(
            ControlFlowNode(
                node_id=node_id,
                node_type=kind,
                text=(text if text is not None else _text(node, self.source)),
                line=node.start_point.row + 1,
            )
        )
        return node_id

    def _edge(self, source: str, target: str, kind: str = "next") -> None:
        edge = ControlFlowEdge(source=source, target=target, kind=kind)
        if edge in self.edges:
            return
        if len(self.edges) >= _MAX_CFG_EDGES:
            self.truncated = True
            raise _CfgLimitReached
        self.edges.append(edge)

    @staticmethod
    def _statements(node: Node | None) -> list[Node]:
        if node is None:
            return []
        if node.type == "block" and len(node.named_children) == 1:
            only = node.named_children[0]
            if only.type == "statement_list":
                return list(only.named_children)
        if node.type in {"compound_statement", "statement_list", "block"}:
            return list(node.named_children)
        return [node]

    def _sequence(self, statements: list[Node], incoming: list[str]) -> list[str]:
        exits = list(incoming)
        for statement in statements:
            exits = self._statement(statement, exits)
            if not exits:
                break
        return exits

    def _statement(self, statement: Node, incoming: list[str]) -> list[str]:
        if statement.type in {
            "switch_statement", "break_statement", "continue_statement",
            "goto_statement", "labeled_statement", "do_statement",
            "throw_statement", "try_statement", "catch_clause",
        }:
            self.unsupported_node_types.add(statement.type)
        if statement.type == "if_statement":
            condition = statement.child_by_field_name("condition") or statement
            decision = self._add("condition", condition)
            for item in incoming:
                self._edge(item, decision)
            consequence = statement.child_by_field_name("consequence")
            alternative = statement.child_by_field_name("alternative")
            if alternative is not None and alternative.type == "else_clause":
                # Tree-sitter's C/C++ grammars wrap the actual else body in an
                # else_clause node. Treating that wrapper as an ordinary
                # statement creates a false fall-through path after returns.
                # Unwrap only the single-body shape; ambiguous wrappers stay
                # explicitly unsupported in the manifest.
                else_bodies = [
                    child for child in alternative.named_children
                    if child.type != "comment"
                ]
                if len(else_bodies) == 1:
                    alternative = else_bodies[0]
                else:
                    self.unsupported_node_types.add("else_clause")
            true_start = len(self.nodes)
            true_exits = self._sequence(self._statements(consequence), [decision])
            if len(self.nodes) > true_start:
                self._replace_edge_kind(decision, self.nodes[true_start].node_id, "true")
            false_start = len(self.nodes)
            false_exits = self._sequence(self._statements(alternative), [decision])
            if len(self.nodes) > false_start:
                self._replace_edge_kind(decision, self.nodes[false_start].node_id, "false")
            join = self._add("join", statement, "if-join")
            if consequence is None:
                true_exits = [decision]
            if alternative is None:
                false_exits = [decision]
            for item in [*true_exits, *false_exits]:
                self._edge(item, join, "false" if item == decision else "next")
            return [join]

        if statement.type in _LOOP_TYPES:
            condition = statement.child_by_field_name("condition") or statement
            decision = self._add("loop_condition", condition)
            for item in incoming:
                self._edge(item, decision)
            body = statement.child_by_field_name("body")
            body_start = len(self.nodes)
            body_exits = self._sequence(self._statements(body), [decision])
            if len(self.nodes) > body_start:
                self._replace_edge_kind(decision, self.nodes[body_start].node_id, "true")
            for item in body_exits:
                self._edge(item, decision, "back")
            join = self._add("join", statement, "loop-exit")
            self._edge(decision, join, "false")
            return [join]

        if statement.type in {"compound_statement", "statement_list", "block"}:
            return self._sequence(self._statements(statement), incoming)

        current = self._add(statement.type, statement)
        for item in incoming:
            self._edge(item, current)
        if statement.type == "return_statement":
            self._return_nodes.append(current)
            return []
        return [current]

    def _replace_edge_kind(self, source: str, target: str, kind: str) -> None:
        self.edges = [
            ControlFlowEdge(source=item.source, target=item.target, kind=kind)
            if item.source == source and item.target == target
            else item
            for item in self.edges
        ]


class NativeSourceParser:
    """Parse one C/C++/Go file into bounded normalized AST, CFG and facts."""

    supported_languages = frozenset(_GRAMMAR_MODULES)

    def parse_file(
        self,
        path: Path,
        displayed_path: str,
        language: str,
    ) -> NativeFileAnalysis:
        """Read and parse a local inventory file without executing it."""

        if language not in self.supported_languages:
            raise NativeSourceParseError(f"unsupported native language: {language}")
        try:
            source = path.read_bytes()
            tree = _parser_for(language).parse(source)
        except OSError as exc:
            raise NativeSourceParseError(f"unable to read {displayed_path}") from exc
        if tree is None:
            raise NativeSourceParseError(f"parser returned no tree for {displayed_path}")

        # NOTE: py-tree-sitter's Node dealloc segfaults when a Node's
        # refcount drops to zero mid-walk on Windows/CPython 3.13 (binding
        # bug; observed on tree-sitter 0.25/0.26). Materializing ALL nodes
        # first keeps every Node alive until processing finishes, so the
        # walk is stable on large / error-laden files (e.g. cJSON.c).
        _keepalive().clear()  # start of this parse session on this thread
        items = list(_walk(tree.root_node))
        ast_nodes, truncated = self._ast_from_items(items, source)
        functions = [
            self._function(item, source, displayed_path, language)
            for item in items
            if item.type in _FUNCTION_TYPES[language]
        ]
        functions.sort(key=lambda item: (item.line_start, item.qualified_name))
        return NativeFileAnalysis(
            file_path=displayed_path,
            language=language,
            ast_nodes=ast_nodes,
            functions=functions,
            dependencies=self._dependencies(tree.root_node, source, language),
            has_syntax_error=bool(tree.root_node.has_error),
            ast_truncated=truncated,
        )

    @staticmethod
    def _ast_from_items(
        items: list[Node], source: bytes
    ) -> tuple[list[NormalizedAstNode], bool]:
        """Bounded AST records from a pre-materialized node list.

        Two-phase variant of the old ``_ast``: ``items`` pins every tree-
        sitter Node for the whole pass, so no Node's refcount drops to zero
        mid-walk (avoids the binding's dealloc segfault on Windows/CPython
        3.13). Parent linkage is rebuilt with a bounded stack over the same
        pre-collected nodes.
        """
        stack: list[tuple[Node, str | None]] = (
            [(items[0], None)] if items else []
        )
        pairs: list[tuple[Node, str | None]] = []
        while stack:
            node, parent_id = stack.pop()
            pairs.append((node, parent_id))
            node_id = f"ast-{len(pairs)}"
            stack.extend(
                (child, node_id) for child in reversed(node.named_children)
            )
        records: list[NormalizedAstNode] = []
        for idx, (node, parent_id) in enumerate(pairs):
            if len(records) >= _MAX_AST_NODES:
                break
            records.append(
                NormalizedAstNode(
                    node_id=f"ast-{idx + 1}",
                    node_type=node.type,
                    text=_text(node, source),
                    line_start=node.start_point.row + 1,
                    line_end=node.end_point.row + 1,
                    column=node.start_point.column,
                    parent_id=parent_id,
                )
            )
        return records, len(pairs) > len(records)

    def _function(
        self,
        node: Node,
        source: bytes,
        displayed_path: str,
        language: str,
    ) -> NativeFunctionIR:
        if language == "go":
            name = _text(node.child_by_field_name("name"), source, limit=160)
        else:
            name = _declarator_name(node.child_by_field_name("declarator"), source)
        name = name or "<anonymous>"
        body = node.child_by_field_name("body")
        signature_end = body.start_byte if body is not None else node.end_byte
        signature = source[node.start_byte:signature_end].decode(
            "utf-8", errors="replace",
        ).strip()
        signature = re.sub(r"/\*.*?\*/|//[^\n]*", " ", signature, flags=re.S)
        signature = " ".join(signature.split())
        return_type = (
            signature.split(name, 1)[0].strip()
            if name != "<anonymous>" and name in signature else ""
        )
        is_static = bool(re.search(r"\bstatic\b", return_type))
        qualified_name = f"{_module_name(displayed_path)}.{name}"
        parameters = self._parameters(node, source, language)
        facts = self._facts(body, source, qualified_name, language)
        cfg_nodes: list[ControlFlowNode] = []
        cfg_edges: list[ControlFlowEdge] = []
        cfg_truncated = False
        cfg_unsupported_node_types: tuple[str, ...] = ()
        if body is not None:
            (
                cfg_nodes, cfg_edges, cfg_truncated, cfg_unsupported_node_types,
            ) = _CfgBuilder(qualified_name, source).build(node, body)
        callees = list(
            dict.fromkeys(
                str(item["callee"])
                for item in facts
                if item.get("kind") == "call" and item.get("callee")
            )
        )
        return NativeFunctionIR(
            name=name,
            qualified_name=qualified_name,
            kind="method" if node.type == "method_declaration" else "function",
            line_start=node.start_point.row + 1,
            line_end=node.end_point.row + 1,
            column=node.start_point.column,
            signature=signature,
            return_type=return_type,
            is_static=is_static,
            parameters=parameters,
            cfg_nodes=cfg_nodes,
            cfg_edges=cfg_edges,
            cfg_truncated=cfg_truncated,
            cfg_unsupported_node_types=cfg_unsupported_node_types,
            facts=facts,
            callees=callees,
        )

    @staticmethod
    def _parameters(node: Node, source: bytes, language: str) -> list[dict[str, Any]]:
        parameters = node.child_by_field_name("parameters")
        if parameters is None:
            declarator = node.child_by_field_name("declarator")
            parameters = _first_descendant(declarator, frozenset({"parameter_list"}))
        output: list[dict[str, Any]] = []
        if parameters is None:
            return output
        for item in parameters.named_children:
            if "parameter" not in item.type:
                continue
            name_node = item.child_by_field_name("name")
            declarator = item.child_by_field_name("declarator")
            name = _text(name_node, source, limit=120) or _declarator_name(declarator, source)
            if not name or name == "<anonymous>":
                identifiers = _identifier_names(item, source)
                name = identifiers[0] if identifiers else "<anonymous>"
            type_node = item.child_by_field_name("type")
            declarator_text = _text(declarator, source, limit=160)
            output.append(
                {
                    "name": name,
                    "type": _text(type_node, source, limit=160),
                    # Keep pointer/array shape separately from the base type.
                    # ProgramIndex uses this only as bounded syntax evidence;
                    # it is not a resolved C type or proof of caller control.
                    "declarator": declarator_text,
                    "line": item.start_point.row + 1,
                    "source_kind": "api_parameter",
                    "language": language,
                }
            )
        return output

    def _facts(
        self,
        body: Node | None,
        source: bytes,
        function_name: str,
        language: str,
    ) -> list[dict[str, Any]]:
        if body is None:
            return []
        facts: list[dict[str, Any]] = []
        for node in _walk(body):
            base = {
                "line": node.start_point.row + 1,
                "end_line": node.end_point.row + 1,
                "column": node.start_point.column,
                "function": function_name,
                "language": language,
            }
            if node.type == "call_expression":
                function = node.child_by_field_name("function")
                arguments = node.child_by_field_name("arguments")
                argument_nodes = list(arguments.named_children) if arguments is not None else []
                facts.append(
                    {
                        **base,
                        "kind": "call",
                        "callee": _text(function, source, limit=180),
                        "arguments": [_text(item, source) for item in argument_nodes],
                        "argument_identifiers": [
                            _identifier_names(item, source) for item in argument_nodes
                        ],
                        "assigned_to": self._assigned_targets(node, source, body),
                        "text": _text(node, source),
                    }
                )
            elif node.type in _ASSIGNMENT_TYPES:
                assignment = self._assignment(node, source)
                if assignment is not None:
                    facts.append({**base, "kind": "assignment", **assignment})
            elif language == "cpp" and node.type == "declaration":
                # Direct-initialisation (``std::string s(data, n);``): the
                # constructor arguments are recorded in the same *assignment*
                # shape so taint can follow "argument tainted => object
                # contents tainted" without a second fact vocabulary.
                construction = self._construction(node, source)
                if construction is not None:
                    facts.append({**base, "kind": "assignment", **construction})
            elif node.type == "return_statement":
                facts.append({**base, **_return_fact(node, source)})
            elif node.type in _CONDITION_TYPES:
                condition = node.child_by_field_name("condition")
                if condition is not None:
                    comparisons, comparisons_truncated = _comparison_facts(
                        condition, source,
                    )
                    facts.append(
                        {
                            **base,
                            "kind": "condition",
                            "expression": _text(condition, source),
                            "identifiers": _identifier_names(condition, source),
                            "comparisons": comparisons,
                            "comparisons_truncated": comparisons_truncated,
                        }
                    )
            elif node.type in _INDEX_TYPES:
                container = (
                    node.child_by_field_name("argument")
                    or node.child_by_field_name("operand")
                )
                index = node.child_by_field_name("index")
                facts.append(
                    {
                        **base,
                        "kind": "index",
                        "role": _index_role(node, body),
                        "container": _text(container, source),
                        "index": _text(index, source),
                        "index_identifiers": _identifier_names(index, source),
                        "text": _text(node, source),
                    }
                )
            elif node.type in {"pointer_expression", "unary_expression", "field_expression"}:
                expression = _text(node, source)
                if expression.lstrip().startswith("*") or "->" in expression:
                    facts.append(
                        {
                            **base,
                            "kind": "pointer_dereference",
                            "expression": expression,
                            "identifiers": _identifier_names(node, source),
                            "text": expression,
                        }
                    )
            if language in {"c", "cpp"} and node.type == "array_declarator":
                declarator = node.child_by_field_name("declarator")
                size = node.child_by_field_name("size")
                facts.append(
                    {
                        **base,
                        "kind": "array_declaration",
                        "name": _declarator_name(declarator, source),
                        "size": _text(size, source, limit=120),
                        "size_identifiers": _identifier_names(size, source),
                        "text": _text(node, source),
                    }
                )
        priority = {
            "condition": 0,
            "array_declaration": 1,
            "return": 2,
            "call": 2,
            "assignment": 3,
            "index": 4,
            "pointer_dereference": 5,
        }
        unique: dict[tuple[Any, ...], dict[str, Any]] = {}
        for fact in facts:
            key = (
                fact.get("kind"),
                fact.get("line"),
                fact.get("column"),
                fact.get("callee"),
                fact.get("text") or fact.get("expression"),
            )
            unique.setdefault(key, fact)
        return sorted(
            unique.values(),
            key=lambda item: (
                int(item.get("line", 0)),
                priority.get(str(item.get("kind")), 9),
                int(item.get("column", 0)),
            ),
        )

    @staticmethod
    def _construction(node: Node, source: bytes) -> dict[str, Any] | None:
        """C++ direct-initialisation declaration: ``T name(arg, ...)``.

        Tree-sitter resolves this ambiguity by argument shape:

        * arguments with real expression syntax (literals, calls, field access,
          operators) become ``init_declarator`` + ``argument_list`` and are
          already emitted by the ordinary assignment path;
        * an argument list of *bare identifiers only* is parsed as a function
          declarator whose "parameters" are ``parameter_declaration`` nodes
          (``std::string s(data, n)`` looks like ``void s(data n)``). This
          helper is for that second shape only.

        A bare-identifier parameter is accepted as a constructor argument when
        it carries no declarator and its whole text is one ``type_identifier``
        *and* the declared type is a class-like name (``std::string``,
        ``Obj``, ``std::vector<int>``). Arguments that tree-sitter reads as
        abstract declarators (``reinterpret_cast<...>(data)``) are accepted the
        same way. A named prototype parameter (``Obj f(MyType a)``) has a plain
        identifier declarator and a primitive-typed parameter (``int a``) is a
        prototype too, so both are rejected. This is bounded syntax evidence
        ("argument tainted => object contents tainted"); it resolves no types,
        aliases or overloads.
        """

        declared_type = node.child_by_field_name("type")
        if declared_type is None or declared_type.type not in _NAMED_TYPE_NODES:
            return None
        declarator = node.child_by_field_name("declarator")
        if declarator is None or declarator.type != "function_declarator":
            return None
        parameters = declarator.child_by_field_name("parameters")
        if parameters is None:
            return None
        arguments = list(parameters.named_children)
        if not arguments:
            return None
        for item in arguments:
            if item.type != "parameter_declaration":
                return None
            type_node = item.child_by_field_name("type")
            if type_node is None or type_node.type not in _NAMED_TYPE_NODES:
                return None
            argument_declarator = item.child_by_field_name("declarator")
            if (
                argument_declarator is not None
                and argument_declarator.type != "abstract_function_declarator"
            ):
                return None
        target = declarator.child_by_field_name("declarator")
        targets = _identifier_names(target, source)
        if not targets:
            return None
        return {
            "targets": targets,
            "write_targets": _write_targets(target, source)[:_MAX_WRITE_TARGETS],
            "expression": _text(parameters, source),
            "expression_identifiers": [
                name
                for item in arguments
                for name in _identifier_names(item, source)
            ],
            "index_expressions": [],
            "index_expressions_truncated": False,
            "text": _text(node, source),
            "declaration_kind": "constructor",
        }

    @staticmethod
    def _assignment(node: Node, source: bytes) -> dict[str, Any] | None:
        left = node.child_by_field_name("left") or node.child_by_field_name("declarator")
        right = node.child_by_field_name("right") or node.child_by_field_name("value")
        if left is None and node.type == "var_spec" and node.named_children:
            left = node.named_children[0]
            right = node.named_children[-1] if len(node.named_children) > 1 else None
        if left is None or right is None:
            return None
        targets = _identifier_names(left, source)
        index_expressions, index_expressions_truncated = _indexed_expressions(
            right, source,
        )
        return {
            "targets": targets,
            "write_targets": _write_targets(left, source)[:_MAX_WRITE_TARGETS],
            "expression": _text(right, source),
            "expression_identifiers": _identifier_names(right, source),
            "index_expressions": index_expressions,
            "index_expressions_truncated": index_expressions_truncated,
            "text": _text(node, source),
        }

    @staticmethod
    def _assigned_targets(call: Node, source: bytes, body: Node) -> list[str]:
        current = call.parent
        while current is not None and current != body:
            if current.type in _ASSIGNMENT_TYPES:
                assignment = NativeSourceParser._assignment(current, source)
                return list(assignment.get("targets", [])) if assignment else []
            if current.type in {"expression_statement", "return_statement"}:
                break
            current = current.parent
        return []

    @staticmethod
    def _dependencies(root: Node, source: bytes, language: str) -> list[str]:
        values: list[str] = []
        target_types = (
            frozenset({"preproc_include"})
            if language in {"c", "cpp"}
            else frozenset({"import_spec"})
        )
        for node in _walk(root):
            if node.type not in target_types:
                continue
            if language in {"c", "cpp"}:
                path = node.child_by_field_name("path")
                raw = _text(path, source, limit=200) or _text(node, source, limit=200)
                value = re.sub(r"^#\s*include\s*", "", raw).strip('<>"')
            else:
                path = node.child_by_field_name("path")
                raw = _text(path, source, limit=200) or _text(node, source, limit=200)
                value = raw.strip('"`')
            if value and value not in values:
                values.append(value)
        return sorted(values)


__all__ = ["NativeSourceParseError", "NativeSourceParser"]
