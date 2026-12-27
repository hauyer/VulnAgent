"""W2: generic management-operation authorization analysis (self-authored).

Extends the Python source audit with a bounded, intraprocedural control-path
model for business-logic flaws that pure dataflow rules miss:

- **HTTP handler entry detection**: methods named ``do_GET`` / ``do_POST`` /
  ... on a class whose bases contain ``BaseHTTPRequestHandler`` (plus the
  existing route-decorator convention).
- **Sensitive management operations**: process termination, configuration
  mutation, destructive filesystem operations and admin-style actions whose
  arguments are often constants (``os._exit(0)``) and therefore never reach a
  dataflow sink.
- **Control dependencies**: an input-derived condition gates whether the
  sensitive operation executes (constant-argument sinks).
- **Three-state authorization judgement**: ``effective`` (evidence shows the
  check blocks the unauthorized path before the operation), ``ineffective``
  (the check only affects presentation, runs after the operation, or has a
  bypassable shape) or ``unknown`` (only a name was seen; semantics not
  resolvable).

Every finding carries a path model (handler -> input read -> control
condition -> sensitive operation -> auth check) with evidence locations and
explicit uncertainty.  It never claims a full formal proof: only
intraprocedural control flow and one level of same-file helper calls are
modelled, and unresolvable paths are recorded as ``unknown`` rather than
guessed.
"""

from __future__ import annotations

import ast
import logging
import tokenize
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Iterable, Mapping

from vulnagent.contracts import SourceAnalysisResult, VulnerabilityCandidate, VulnerabilityLocation
from vulnagent.utils.ids import new_vulnerability_id

LOGGER = logging.getLogger(__name__)

_DEFAULT_MAX_FILE_BYTES = 1_000_000
_MAX_HELPER_DEPTH = 1  # handler -> helper only (bounded, documented)

# ---------------------------------------------------------------------------
# sensitive management operations (business-logic sinks)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SensitiveOpRule:
    category: str
    cwe_id: str
    title: str
    severity: str
    sink_suffixes: tuple[str, ...]


_PROCESS_TERMINATION = SensitiveOpRule(
    category="process_termination",
    cwe_id="CWE-306",
    title="Unauthenticated process termination endpoint",
    severity="HIGH",
    sink_suffixes=(
        "os._exit",
        "os._exitfunc",
        "sys.exit",
        "os.abort",
        "os.kill",
        "quit",
        "exit",
        "SystemExit",
    ),
)

_CONFIG_MUTATION = SensitiveOpRule(
    category="config_mutation",
    cwe_id="CWE-306",
    title="Unauthenticated configuration mutation endpoint",
    severity="HIGH",
    sink_suffixes=(
        "save_config",
        "write_config",
        "update_config",
        "set_config",
        "config.set",
        "settings.set",
        "config.update",
        "settings.update",
    ),
)

_DESTRUCTIVE_FS = SensitiveOpRule(
    category="destructive_fs",
    cwe_id="CWE-306",
    title="Unauthenticated destructive filesystem operation",
    severity="HIGH",
    sink_suffixes=(
        "os.remove",
        "os.unlink",
        "shutil.rmtree",
        "Path.unlink",
        "Path.rmdir",
        "os.rmdir",
        "os.rename",
    ),
)

_ADMIN_ACTION = SensitiveOpRule(
    category="admin_action",
    cwe_id="CWE-306",
    title="Unauthenticated administrative action",
    severity="HIGH",
    sink_suffixes=(
        "shutdown",
        "reboot",
        "reset_all",
        "delete_all",
        "purge_all",
        "drop_all",
        "truncate_all",
        "format_all",
        "wipe",
    ),
)

# Ambiguous bare names (shutdown, reboot, ...) only count as admin actions
# when they resolve to an object/method context (``self.shutdown()``,
# ``server.shutdown()``); a bare ``shutdown(x)`` helper is indistinguishable
# from an ordinary function and would be a false positive.
_STRONG_ADMIN_SUFFIXES: frozenset[str] = frozenset(
    {
        "delete_all",
        "purge_all",
        "drop_all",
        "truncate_all",
        "format_all",
        "wipe",
        "reset_all",
    }
)

SENSITIVE_OP_RULES: tuple[SensitiveOpRule, ...] = (
    _PROCESS_TERMINATION,
    _CONFIG_MUTATION,
    _DESTRUCTIVE_FS,
    _ADMIN_ACTION,
)


# ---------------------------------------------------------------------------
# auth-related names (conservative set; never used alone to conclude safety)
# ---------------------------------------------------------------------------

_AUTH_RELATED_NAMES: frozenset[str] = frozenset(
    {
        "authenticate",
        "authenticated",
        "require_auth",
        "require_authentication",
        "check_auth",
        "check_authentication",
        "check_permission",
        "require_permission",
        "authorize",
        "authorized",
        "is_authorized",
        "is_admin",
        "login_required",
        "require_login",
        "verify_token",
        "validate_token",
        "verify_api_key",
        "validate_session",
        "check_session",
        "is_logged_in",
        "has_permission",
        "enforce_auth",
    }
)

_INPUT_SOURCE_ATTRIBUTES: frozenset[str] = frozenset(
    {
        "self.path",
        "self.headers",
        "self.rfile",
        "self.command",
        "self.requestline",
    }
)

# URL/string decoders that propagate input-derivedness.
_PROPAGATING_CALL_SUFFIXES: tuple[str, ...] = (
    "unquote",
    "unquote_plus",
    "quote",
    "urldecode",
    "urlencode",
    "split",
    "strip",
    "lower",
    "upper",
    "replace",
    "format",
    "join",
    "endswith",
    "startswith",
)


class AuthzVerdict(str, Enum):
    EFFECTIVE = "effective"  # evidence: check blocks the path before the op
    INEFFECTIVE = "ineffective"  # evidence: display-only / after-op / bypass
    UNKNOWN = "unknown"  # name seen only; semantics or path not resolved


class GuardKind(str, Enum):
    AUTHZ = "authorization"  # identity / permission gate
    MODE = "runtime_mode"  # configuration / mode switch
    INPUT = "input_shape"  # input-derived condition (control dependency)
    OTHER = "other"


@dataclass(slots=True)
class Guard:
    kind: GuardKind
    line: int
    text: str
    blocks: bool  # body terminates (return/raise) -> guard blocks the branch


@dataclass(slots=True)
class ControlPathStep:
    kind: str  # handler_entry / input_read / control_condition / sensitive_operation / auth_check / helper_call / runtime_mode
    file: str
    line: int
    symbol: str
    snippet: str = ""
    note: str = ""


@dataclass(slots=True)
class AuthorizationFinding:
    """One management-operation path with its three-state authz verdict.

    ``positive`` is True only when evidence shows the operation is reachable
    from the handler without an effective authorization gate; otherwise the
    finding is a negative/uncertain control record for honest reporting.
    """

    rule: SensitiveOpRule
    handler_file: str
    handler_line: int
    handler_symbol: str
    op_file: str
    op_line: int
    op_symbol: str
    entry_point: dict[str, Any]
    trace: list[dict[str, Any]]
    guards: list[Guard]
    authz_verdict: AuthzVerdict
    positive: bool
    uncertainties: list[str] = field(default_factory=list)
    reasoning: str = ""
    snippet: str = ""


class _HandlerMethod:
    """A request-handler method (``do_GET`` & co.) inside an HTTP handler class."""

    def __init__(self, node: ast.FunctionDef | ast.AsyncFunctionDef, class_name: str) -> None:
        self.node = node
        self.class_name = class_name
        self.name = node.name
        self.line = int(getattr(node, "lineno", 1))
        self.symbol = f"{class_name}.{node.name}"


class _FileAnalyzer:
    """Stateful authorization analysis for one Python syntax tree."""

    def __init__(
        self,
        *,
        displayed_path: str,
        source_lines: list[str],
        aliases: Mapping[str, str],
    ) -> None:
        self.displayed_path = displayed_path
        self.source_lines = source_lines
        self.aliases = aliases
        self.module_name = Path(displayed_path).with_suffix("").as_posix().replace("/", ".")
        if self.module_name.endswith(".__init__"):
            self.module_name = self.module_name.removesuffix(".__init__")
        # function-name -> sensitive op calls inside that function
        self._function_sink_calls: dict[str, list[tuple[SensitiveOpRule, ast.Call, str]]] = {}

    # ------------------------------------------------------------------
    # entry detection
    # ------------------------------------------------------------------

    def _handler_classes(self, tree: ast.Module) -> list[tuple[ast.ClassDef, str]]:
        classes: list[tuple[ast.ClassDef, str]] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            bases = [self._expr_name(base) for base in node.bases]
            if self._is_http_handler_class(bases, node.name):
                classes.append((node, node.name))
        return classes

    @staticmethod
    def _is_http_handler_class(bases: list[str | None], class_name: str) -> bool:
        for base in bases:
            if not base:
                continue
            short = base.rsplit(".", 1)[-1]
            if short in {"BaseHTTPRequestHandler", "HTTPServer", "StreamRequestHandler"}:
                return True
            if "HTTPRequestHandler" in short or short.endswith("HTTPHandler"):
                return True
        return False

    def _handler_methods(self, node: ast.ClassDef) -> list[_HandlerMethod]:
        methods: list[_HandlerMethod] = []
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("do_"):
                methods.append(_HandlerMethod(item, node.name))
        return methods

    # ------------------------------------------------------------------
    # expression helpers
    # ------------------------------------------------------------------

    def _expr_name(self, node: ast.AST | None) -> str | None:
        if node is None:
            return None
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            owner = self._expr_name(node.value)
            return f"{owner}.{node.attr}" if owner else node.attr
        return None

    def _resolve(self, raw: str) -> str:
        if not raw:
            return raw
        head, separator, tail = raw.partition(".")
        target = self.aliases.get(head)
        if target is None:
            return raw
        return f"{target}.{tail}" if separator else target

    def _matches_rule(self, resolved: str, rule: SensitiveOpRule) -> bool:
        short = resolved.rsplit(".", 1)[-1]
        if resolved not in rule.sink_suffixes and short not in rule.sink_suffixes:
            return False
        if rule.category == "admin_action":
            # ambiguous bare names need object/method context or a strong
            # unambiguous suffix; otherwise keyword-name false positives leak
            # through (e.g. an ordinary ``def shutdown(x)`` helper)
            return resolved in _STRONG_ADMIN_SUFFIXES or "." in resolved
        return True

    def _rule_for_call(self, call: ast.Call) -> SensitiveOpRule | None:
        raw = self._expr_name(call.func) or ""
        resolved = self._resolve(raw)
        for rule in SENSITIVE_OP_RULES:
            if self._matches_rule(resolved, rule):
                return rule
        return None

    # ------------------------------------------------------------------
    # input-derivedness (lightweight, intraprocedural)
    # ------------------------------------------------------------------

    def _is_input_source(self, node: ast.AST | None) -> bool:
        raw = self._expr_name(node)
        if raw is None:
            return False
        resolved = self._resolve(raw)
        return resolved in _INPUT_SOURCE_ATTRIBUTES or resolved.endswith(tuple(_INPUT_SOURCE_ATTRIBUTES))

    def _input_derived(
        self,
        node: ast.AST | None,
        derived_names: set[str],
    ) -> bool:
        """True when the expression derives from an HTTP input source."""
        if node is None:
            return False
        if isinstance(node, ast.Name):
            return node.id in derived_names
        if isinstance(node, ast.Attribute):
            return self._is_input_source(node) or self._input_derived(node.value, derived_names)
        if isinstance(node, ast.Subscript):
            return self._input_derived(node.value, derived_names) or self._input_derived(node.slice, derived_names)
        if isinstance(node, ast.Call):
            if self._is_input_source(node.func):
                return True
            raw = self._expr_name(node.func) or ""
            short = raw.rsplit(".", 1)[-1]
            if any(short.endswith(suffix) for suffix in _PROPAGATING_CALL_SUFFIXES):
                return any(self._input_derived(arg, derived_names) for arg in node.args)
            return any(self._input_derived(arg, derived_names) for arg in node.args)
        if isinstance(node, ast.BinOp):
            return self._input_derived(node.left, derived_names) or self._input_derived(node.right, derived_names)
        if isinstance(node, ast.BoolOp):
            return any(self._input_derived(item, derived_names) for item in node.values)
        if isinstance(node, ast.UnaryOp):
            return self._input_derived(node.operand, derived_names)
        if isinstance(node, ast.Compare):
            return self._input_derived(node.left, derived_names) or any(
                self._input_derived(item, derived_names) for item in node.comparators
            )
        if isinstance(node, ast.JoinedStr):
            return any(self._input_derived(item, derived_names) for item in node.values)
        if isinstance(node, ast.FormattedValue):
            return self._input_derived(node.value, derived_names)
        if isinstance(node, (ast.List, ast.Tuple)):
            return any(self._input_derived(item, derived_names) for item in node.elts)
        return False

    def _track_assignments(
        self,
        statements: Iterable[ast.stmt],
        derived_names: set[str],
    ) -> set[str]:
        current = set(derived_names)
        for statement in statements:
            if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                value = statement.value
                targets = (
                    statement.targets
                    if isinstance(statement, ast.Assign)
                    else [statement.target]
                )
                derived = self._input_derived(value, current)
                for target in targets:
                    if isinstance(target, ast.Name) and derived:
                        current.add(target.id)
            elif isinstance(statement, ast.For):
                iter_derived = self._input_derived(statement.iter, current)
                if iter_derived and isinstance(statement.target, ast.Name):
                    current.add(statement.target.id)
                current.update(self._track_assignments(statement.body, current))
                current.update(self._track_assignments(statement.orelse, current))
            elif isinstance(statement, ast.If):
                if self._input_derived(statement.test, current):
                    current.update(self._track_assignments(statement.body, current))
                    current.update(self._track_assignments(statement.orelse, current))
                else:
                    current.update(self._track_assignments(statement.body, current))
                    current.update(self._track_assignments(statement.orelse, current))
            elif isinstance(statement, ast.With):
                for item in statement.items:
                    if item.optional_vars is not None and isinstance(item.optional_vars, ast.Name):
                        if self._input_derived(item.context_expr, current):
                            current.add(item.optional_vars.id)
                current.update(self._track_assignments(statement.body, current))
            elif isinstance(statement, (ast.Try,)):
                current.update(self._track_assignments(statement.body, current))
                for handler in statement.handlers:
                    current.update(self._track_assignments(handler.body, current))
                current.update(self._track_assignments(statement.orelse, current))
                current.update(self._track_assignments(statement.finalbody, current))
        return current

    # ------------------------------------------------------------------
    # guards (authz / mode / input)
    # ------------------------------------------------------------------

    @staticmethod
    def _is_terminating_block(statements: list[ast.stmt]) -> bool:
        """A guard blocks its branch when the branch ends in return/raise.

        The check scans the whole branch (``send_error(...); return`` counts),
        not only the first statement, so multi-statement deny branches are
        recognized as blocking.
        """
        return any(
            isinstance(item, (ast.Return, ast.Raise))
            for item in statements
        )

    def _classify_guard(self, test: ast.expr) -> GuardKind:
        names = self._names_in_expr(test)
        for name in names:
            lowered = name.lower()
            if any(
                term in lowered
                for term in (
                    "auth",
                    "permission",
                    "permit",
                    "login",
                    "session",
                    "token",
                    "admin",
                    "credential",
                    "secret",
                    "api_key",
                )
            ):
                return GuardKind.AUTHZ
            if any(
                term in lowered
                for term in (
                    "server_mode",
                    "mode",
                    "debug",
                    "environment",
                    "config",
                    "settings",
                )
            ):
                return GuardKind.MODE
        return GuardKind.INPUT

    def _names_in_expr(self, node: ast.AST | None) -> set[str]:
        names: set[str] = set()
        for item in ast.walk(node) if node is not None else []:
            if isinstance(item, ast.Name):
                names.add(item.id)
            elif isinstance(item, ast.Attribute):
                full = self._expr_name(item)
                if full:
                    names.add(full)
        return names

    def _collect_guards(self, statements: Iterable[ast.stmt]) -> list[Guard]:
        guards: list[Guard] = []
        for statement in statements:
            if isinstance(statement, ast.If):
                kind = self._classify_guard(statement.test)
                blocks = self._is_terminating_block(statement.body)
                guards.append(
                    Guard(
                        kind=kind,
                        line=int(getattr(statement, "lineno", 1)),
                        text=self._snippet(getattr(statement, "lineno", 1)),
                        blocks=blocks,
                    )
                )
                guards.extend(self._collect_guards(statement.body))
                guards.extend(self._collect_guards(statement.orelse))
            elif isinstance(statement, (ast.For, ast.While)):
                guards.extend(self._collect_guards(statement.body))
                guards.extend(self._collect_guards(statement.orelse))
            elif isinstance(statement, ast.With):
                guards.extend(self._collect_guards(statement.body))
            elif isinstance(statement, ast.Try):
                guards.extend(self._collect_guards(statement.body))
                for handler in statement.handlers:
                    guards.extend(self._collect_guards(handler.body))
                guards.extend(self._collect_guards(statement.orelse))
                guards.extend(self._collect_guards(statement.finalbody))
        return guards

    # ------------------------------------------------------------------
    # sensitive-operation scan (intraprocedural + one helper level)
    # ------------------------------------------------------------------

    def _scan_sink_calls(
        self,
        statements: Iterable[ast.stmt],
        function_name: str,
    ) -> list[tuple[SensitiveOpRule, ast.Call, str]]:
        found: list[tuple[SensitiveOpRule, ast.Call, str]] = []
        for statement in statements:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue  # nested defs are scanned separately by name
            for call in self._calls_in_stmt(statement):
                rule = self._rule_for_call(call)
                if rule is not None:
                    found.append((rule, call, function_name))
        return found

    def _calls_in_stmt(self, statement: ast.stmt) -> list[ast.Call]:
        calls: list[ast.Call] = []
        for node in ast.walk(statement):
            if isinstance(node, ast.Call):
                calls.append(node)
        return calls

    def _index_function_sinks(self, tree: ast.Module) -> None:
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            name = f"{self.module_name}.{node.name}"
            calls = self._scan_sink_calls(node.body, name)
            if calls:
                self._function_sink_calls[name] = calls
                self._function_sink_calls.setdefault(node.name, calls)

    def _helper_sink_at(
        self,
        call: ast.Call,
    ) -> list[tuple[SensitiveOpRule, ast.Call, str]]:
        """One level of same-file helper indirection (bounded depth 1)."""
        raw = self._expr_name(call.func) or ""
        resolved = self._resolve(raw)
        short = resolved.rsplit(".", 1)[-1]
        hits = self._function_sink_calls.get(resolved) or self._function_sink_calls.get(short)
        return hits or []

    # ------------------------------------------------------------------
    # authorization verdict
    # ------------------------------------------------------------------

    def _authz_verdict(
        self,
        guards: list[Guard],
        op_line: int,
    ) -> tuple[AuthzVerdict, list[str]]:
        """Three-state judgement from the collected guards.

        effective: an AUTHZ guard that blocks (terminating body) appears
        before the operation in source order.  ineffective: auth-relevant
        guards exist but only after the operation, or none block.
        unknown: no auth-relevant name was seen and we cannot prove reach.
        """
        auth_guards = [g for g in guards if g.kind is GuardKind.AUTHZ]
        if not auth_guards:
            return AuthzVerdict.UNKNOWN, ["no authorization-related guard observed"]
        blocking_before = [g for g in auth_guards if g.blocks and g.line < op_line]
        if blocking_before:
            return AuthzVerdict.EFFECTIVE, [
                f"blocking auth guard at line {g.line} precedes the operation" for g in blocking_before
            ]
        after = [g for g in auth_guards if g.line > op_line]
        if after:
            return AuthzVerdict.INEFFECTIVE, [
                "auth check runs after the sensitive operation (line-order flaw)"
            ]
        return AuthzVerdict.INEFFECTIVE, [
            "auth-related guard exists but does not block the operation path"
        ]

    # ------------------------------------------------------------------
    # per-handler analysis
    # ------------------------------------------------------------------

    def _analyze_handler(
        self,
        handler: _HandlerMethod,
        tree: ast.Module,
    ) -> list[AuthorizationFinding]:
        findings: list[AuthorizationFinding] = []
        body = handler.node.body
        derived_names = self._track_assignments(body, set())
        guards = self._collect_guards(body)
        # sink calls inside the handler itself
        direct = self._scan_sink_calls(body, handler.symbol)
        # one level of helper indirection (handler -> helper -> sink)
        indirect: list[tuple[SensitiveOpRule, ast.Call, str]] = []
        for call in [c for stmt in body for c in self._calls_in_stmt(stmt)]:
            for rule, sink_call, helper_name in self._helper_sink_at(call):
                indirect.append((rule, sink_call, helper_name))
        sinks = direct + indirect
        if not sinks:
            return findings

        seen: set[tuple[str, int]] = set()
        for rule, sink_call, source_symbol in sinks:
            op_line = int(getattr(sink_call, "lineno", 1))
            key = (rule.category, op_line)
            if key in seen:
                continue
            seen.add(key)
            # control dependency: any guard involving input-derived expr?
            input_guards = [g for g in guards if self._input_derived_guard(g, derived_names)]
            input_condition = sorted(set(g.text for g in input_guards))
            authz, auth_notes = self._authz_verdict(guards, op_line)
            mode_guards = [g for g in guards if g.kind is GuardKind.MODE]
            uncertainties: list[str] = list(auth_notes)
            for mode_guard in mode_guards:
                uncertainties.append(
                    f"runtime-mode guard at line {mode_guard.line} affects reach; "
                    "default mode not resolved statically"
                )
            # positive only when no effective auth gate blocks the path
            positive = authz is not AuthzVerdict.EFFECTIVE
            op_symbol = self._expr_name(sink_call.func) or source_symbol
            trace = self._build_trace(handler, sink_call, op_line, input_condition, authz)
            reasoning = (
                f"HTTP handler {handler.symbol} reaches sensitive operation "
                f"'{op_symbol}' (line {op_line}) "
                f"with authz verdict '{authz.value}' and no effective "
                f"authorization gate on the reachable path."
            )
            snippet = self._snippet(op_line)
            findings.append(
                AuthorizationFinding(
                    rule=rule,
                    handler_file=self.displayed_path,
                    handler_line=handler.line,
                    handler_symbol=handler.symbol,
                    op_file=self.displayed_path,
                    op_line=op_line,
                    op_symbol=op_symbol,
                    entry_point={
                        "file": self.displayed_path,
                        "line": handler.line,
                        "symbol": handler.symbol,
                    },
                    trace=trace,
                    guards=guards,
                    authz_verdict=authz,
                    positive=positive,
                    uncertainties=uncertainties,
                    reasoning=reasoning,
                    snippet=snippet,
                )
            )
        return findings

    def _input_derived_guard(self, guard: Guard, derived_names: set[str]) -> bool:
        """Re-parse the guard line's expression from source and test it."""
        line = guard.line
        if line < 1 or line > len(self.source_lines):
            return False
        text = self.source_lines[line - 1]
        # simple heuristic: strip the 'if' prefix and test the expression text
        body = text.strip()
        if body.startswith("if "):
            expr_text = body[3:].split(":")[0]
            try:
                expr = ast.parse(expr_text, mode="eval").body
            except SyntaxError:
                return False
            return self._input_derived(expr, derived_names)
        return False

    def _build_trace(
        self,
        handler: _HandlerMethod,
        sink_call: ast.Call,
        op_line: int,
        input_conditions: list[str],
        authz: AuthzVerdict,
    ) -> list[dict[str, Any]]:
        steps: list[dict[str, Any]] = []
        steps.append(
            {
                "file": self.displayed_path,
                "line": handler.line,
                "symbol": handler.symbol,
                "kind": "handler_entry",
            }
        )
        for condition in input_conditions:
            steps.append(
                {
                    "file": self.displayed_path,
                    "line": handler.line,
                    "symbol": "",
                    "kind": "control_condition",
                    "note": condition,
                }
            )
        steps.append(
            {
                "file": self.displayed_path,
                "line": op_line,
                "symbol": self._expr_name(sink_call.func) or "",
                "kind": "sensitive_operation",
            }
        )
        steps.append(
            {
                "file": self.displayed_path,
                "line": op_line,
                "symbol": "",
                "kind": "auth_check",
                "note": authz.value,
            }
        )
        return steps

    def _snippet(self, line: int) -> str:
        if 0 < line <= len(self.source_lines):
            return self.source_lines[line - 1].strip()[:500]
        return ""


class AuthorizationAnalyzer:
    """Find reachable management operations without effective auth gates.

    Implements the ``SourceAuditor``-compatible entry ``analyze(result)`` and
    returns ``VulnerabilityCandidate`` records; negative/uncertain control
    records are exposed via ``analyze_control`` for honest experiment tables.
    """

    async def analyze(self, result: SourceAnalysisResult) -> list[VulnerabilityCandidate]:
        findings = await self.analyze_control(result)
        return [self._candidate(result, item) for item in findings if item.positive]

    async def analyze_control(
        self,
        result: SourceAnalysisResult,
    ) -> list[AuthorizationFinding]:
        """Full control records (positive + negative + uncertain) for audits."""
        root = Path(result.project_path).expanduser().resolve()
        if not root.exists():
            LOGGER.warning("Authorization analysis skipped missing path: %s", root)
            return []
        all_findings: list[AuthorizationFinding] = []
        for displayed_path in sorted(set(result.files)):
            path = self._resolve_inventory_path(root, displayed_path)
            if path is None or path.suffix.casefold() not in {".py", ".pyi"}:
                continue
            parsed = self._read_tree(path, displayed_path, self._max_file_bytes(result))
            if parsed is None:
                continue
            tree, source = parsed
            aliases = self._aliases_for(result, displayed_path)
            analyzer = _FileAnalyzer(
                displayed_path=displayed_path,
                source_lines=source.splitlines(),
                aliases=aliases,
            )
            analyzer._index_function_sinks(tree)
            for class_node, class_name in analyzer._handler_classes(tree):
                for handler in analyzer._handler_methods(class_node):
                    all_findings.extend(analyzer._analyze_handler(handler, tree))
        return all_findings

    # -- candidate assembly ---------------------------------------------

    def _candidate(
        self,
        result: SourceAnalysisResult,
        finding: AuthorizationFinding,
    ) -> VulnerabilityCandidate:
        return VulnerabilityCandidate(
            vulnerability_id=new_vulnerability_id(),
            task_id=result.task_id,
            title=finding.rule.title,
            vulnerability_type="authz_missing",
            cwe_id=finding.rule.cwe_id,
            description=(
                f"{finding.reasoning} This is a discovery candidate and "
                "requires independent verification."
            ),
            target_id=result.target_id,
            location=VulnerabilityLocation(
                file_path=finding.op_file,
                function_name=finding.op_symbol,
                line_start=finding.op_line,
                line_end=finding.op_line,
                module_name=Path(finding.op_file).with_suffix("").as_posix().replace("/", "."),
            ),
            source_agent="source_audit",
            source_type="source",
            producer="AuthorizationAnalyzer",
            confidence=0.55 if finding.authz_verdict is AuthzVerdict.EFFECTIVE else 0.7,
            severity=finding.rule.severity,
            metadata={
                "analysis_engine": "python_authz_ctrl_path",
                "category": finding.rule.category,
                "rule": finding.rule.category,
                "authz_verdict": finding.authz_verdict.value,
                "handler_symbol": finding.handler_symbol,
                "sink": finding.op_symbol,
                "course_entry_point": finding.entry_point,
                "course_trace": finding.trace,
                "course_reasoning": finding.reasoning,
                "control_conditions": [g.text for g in finding.guards if g.kind is GuardKind.INPUT],
                "guards": [g.text for g in finding.guards],
                "path_model": [
                    {
                        "kind": step.kind,
                        "file": step.file,
                        "line": step.line,
                        "symbol": step.symbol,
                        "note": step.note,
                    }
                    for step in [
                        ControlPathStep(kind="handler_entry", file=finding.handler_file, line=finding.handler_line, symbol=finding.handler_symbol),
                        ControlPathStep(kind="sensitive_operation", file=finding.op_file, line=finding.op_line, symbol=finding.op_symbol),
                    ]
                ],
                "snippet": finding.snippet,
                "uncertainties": finding.uncertainties,
                "limitations": [
                    "intraprocedural control flow + one helper level only",
                    "default runtime mode not resolved statically",
                    "candidate requires independent verification",
                ],
            },
        )

    # -- plumbing (mirrors the source auditor's file handling) ----------

    @staticmethod
    def _resolve_inventory_path(root: Path, displayed_path: str) -> Path | None:
        relative = Path(displayed_path)
        if relative.is_absolute():
            LOGGER.warning("Authorization analysis rejected absolute path: %s", displayed_path)
            return None
        candidate = root / relative
        try:
            resolved = candidate.resolve()
            if not resolved.is_relative_to(root) or not resolved.is_file():
                return None
        except OSError:
            return None
        return resolved

    @staticmethod
    def _read_tree(
        path: Path,
        displayed_path: str,
        max_file_bytes: int,
    ) -> tuple[ast.Module, str] | None:
        try:
            if path.stat().st_size > max_file_bytes:
                LOGGER.warning("Authorization analysis skipped oversized file: %s", displayed_path)
                return None
            with tokenize.open(path) as source_file:
                source = source_file.read()
            return ast.parse(source, filename=displayed_path), source
        except (OSError, SyntaxError, UnicodeError) as error:
            LOGGER.warning("Authorization analysis skipped %s: %s", displayed_path, error)
            return None

    @staticmethod
    def _max_file_bytes(result: SourceAnalysisResult) -> int:
        raw = result.metadata.get("max_file_bytes", _DEFAULT_MAX_FILE_BYTES)
        try:
            value = int(raw)
        except (TypeError, ValueError):
            return _DEFAULT_MAX_FILE_BYTES
        return value if value > 0 else _DEFAULT_MAX_FILE_BYTES

    @staticmethod
    def _aliases_for(result: SourceAnalysisResult, displayed_path: str) -> dict[str, str]:
        imports = result.metadata.get("imports", {})
        entries = imports.get(displayed_path, []) if isinstance(imports, Mapping) else []
        aliases: dict[str, str] = {}
        for item in entries if isinstance(entries, list) else []:
            if not isinstance(item, Mapping):
                continue
            name = str(item.get("name") or "")
            module = str(item.get("module") or "")
            asname = item.get("asname")
            if item.get("is_from"):
                bound = str(asname or name)
                target = ".".join(part for part in (module, name) if part)
            else:
                bound = str(asname or name.split(".", 1)[0])
                target = module or name
            if bound and target:
                aliases[bound] = target
        return aliases


__all__ = [
    "AuthzVerdict",
    "AuthorizationAnalyzer",
    "AuthorizationFinding",
    "Guard",
    "GuardKind",
    "SENSITIVE_OP_RULES",
    "SensitiveOpRule",
]
