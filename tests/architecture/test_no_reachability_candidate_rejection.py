"""Hard point D: reachability may order/annotate candidates, never reject them.

The guard scans the AST of ``src/vulnagent`` for a decision that both reads
AUD-12's reachability summary vocabulary and drops work (``continue`` /
``break`` / ``del`` / ``discard`` / ``remove`` / ``pop`` / ``filter`` /
``exclude`` / returning nothing). Whitelist must stay empty.

The pre-existing R8 localization vocabulary (``REACH_UNREACHABLE``) is
out of AUD-12's scope but is *not* a blanket exemption. Every occurrence is
named in ``_R8_REACH_UNREACHABLE_SITES`` with its symbol and the reason it is
not an illegal candidate rejection. An AST scan of the whole ``src/vulnagent``
tree must reproduce that registry exactly: a new occurrence anywhere fails the
test until it is either removed or registered with a written justification.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

SOURCE_ROOT = Path(__file__).parents[2] / "src" / "vulnagent"

#: AUD-12 T3/T4 capability vocabulary. Local names from the pre-existing R8
#: localization path (``REACH_UNREACHABLE``) are deliberately not matched here:
#: that subsystem has separate entry->sink semantics and is governed by the
#: named registry below instead of the empty whitelist.
_SUMMARY_NAMES = {
    "ReachabilitySummary",
    "summarize_reachability",
    "ensure_reachability",
    "reachable_function_names",
    "reachable_sinks",
    "unknown_sinks",
    "reachability_status",
    "reachability",
}

_REJECTION_NAMES = {"discard", "remove", "pop", "filter", "exclude"}

#: Intentionally empty: no production path may reject a candidate because of
#: reachability. Entries are ``path::lineno`` strings.
_WHITELIST: set[str] = set()

#: Named registry of every ``REACH_UNREACHABLE`` occurrence in production code,
#: keyed by ``(path relative to src/vulnagent, lineno)``. Each entry records the
#: enclosing symbol, what the occurrence does, why it exists, and why it does
#: **not** violate the "reachability never rejects a candidate" invariant.
_R8_REACH_UNREACHABLE_SITES: dict[tuple[str, int], dict[str, str]] = {
    ("research/localized_candidates.py", 62): {
        "symbol": "<module>",
        "role": "export",
        "reason": "listed in __all__ so the R8 vocabulary stays importable",
        "not_a_rejection": "no decision is taken at the export",
    },
    ("research/localized_candidates.py", 67): {
        "symbol": "<module>",
        "role": "definition",
        "reason": "stable value of the R8 reachability vocabulary",
        "not_a_rejection": "pure constant definition",
    },
    ("research/localized_candidates.py", 186): {
        "symbol": "_best_chain",
        "role": "classification",
        "reason": "classifies one sink as unreachable when no external entry reaches it",
        "not_a_rejection": "returns a classification for its caller; no candidate exists yet",
    },
    ("research/localized_candidates.py", 320): {
        "symbol": "build_static_candidates",
        "role": "drop",
        "reason": "R8: drops a (sink, no-external-entry) pair that has no call chain, and counts it",
        "not_a_rejection": (
            "the dropped object is an unprovable entry->sink pair before any "
            "candidate is built; sinks without entry information stay unknown "
            "and are kept (the downgrade at line 731 proves that branch)"
        ),
    },
    ("research/localized_candidates.py", 420): {
        "symbol": "<module>",
        "role": "ranking",
        "reason": "R1: reachability rank used only to order the function frontier",
        "not_a_rejection": (
            "read-only projection ordering; it never drops or demotes a "
            "candidate and never changes the vulnerability list"
        ),
    },
    ("research/localized_candidates.py", 731): {
        "symbol": "validate_llm_picks",
        "role": "downgrade",
        "reason": "a model-named sink no external input reaches is downgraded to unknown",
        "not_a_rejection": "the pick is still accepted as an unknown-reachability lead, never dropped",
    },
}


@dataclass(frozen=True, slots=True)
class _ReachUnreachableOccurrence:
    """One AST occurrence of the R8 vocabulary."""

    relative_path: str
    lineno: int
    symbol: str
    kind: str


class _ReachUnreachableVisitor(ast.NodeVisitor):
    """Collect every name/constant/attribute spelled ``REACH_UNREACHABLE``."""

    def __init__(self) -> None:
        self._scope: list[str] = []
        self.occurrences: list[tuple[int, str, str]] = []

    def _symbol(self) -> str:
        return self._scope[-1] if self._scope else "<module>"

    def _record(self, node: ast.AST, kind: str) -> None:
        self.occurrences.append((node.lineno, self._symbol(), kind))  # type: ignore[attr-defined]

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._scope.append(node.name)
        self.generic_visit(node)
        self._scope.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._scope.append(node.name)
        self.generic_visit(node)
        self._scope.pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._scope.append(node.name)
        self.generic_visit(node)
        self._scope.pop()

    def visit_Name(self, node: ast.Name) -> None:
        if node.id == "REACH_UNREACHABLE":
            self._record(node, "name")
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr == "REACH_UNREACHABLE":
            self._record(node, "attribute")
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if node.value == "REACH_UNREACHABLE":
            self._record(node, "string")
        self.generic_visit(node)


def _collect_reach_unreachable() -> dict[tuple[str, int], list[_ReachUnreachableOccurrence]]:
    found: dict[tuple[str, int], list[_ReachUnreachableOccurrence]] = {}
    for path in sorted(SOURCE_ROOT.rglob("*.py")):
        relative = path.relative_to(SOURCE_ROOT).as_posix()
        visitor = _ReachUnreachableVisitor()
        visitor.visit(ast.parse(path.read_text(encoding="utf-8"), filename=relative))
        for lineno, symbol, kind in visitor.occurrences:
            found.setdefault((relative, lineno), []).append(
                _ReachUnreachableOccurrence(relative, lineno, symbol, kind)
            )
    return found


# --------------------------------------------------------------------------- #
# AUD-12 detector (unchanged semantics): summary vocabulary + drop action
# --------------------------------------------------------------------------- #


def _references_summary(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in _SUMMARY_NAMES:
            return True
        if isinstance(sub, ast.Attribute) and sub.attr in _SUMMARY_NAMES:
            return True
    return False


class _RejectionVisitor(ast.NodeVisitor):
    """Detect a drop action without descending into nested scopes."""

    def __init__(self) -> None:
        self.found = False

    def visit_Continue(self, node: ast.Continue) -> None:
        self.found = True

    def visit_Break(self, node: ast.Break) -> None:
        self.found = True

    def visit_Delete(self, node: ast.Delete) -> None:
        self.found = True

    def visit_Return(self, node: ast.Return) -> None:
        value = node.value
        if value is None:
            self.found = True
        elif isinstance(value, ast.Constant) and value.value in (None, False):
            self.found = True
        elif isinstance(value, (ast.List, ast.Tuple, ast.Set)):
            if not value.elts:
                self.found = True
        elif isinstance(value, ast.Dict):
            if not value.keys:
                self.found = True
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if name in _REJECTION_NAMES:
            self.found = True
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        return

    def visit_Lambda(self, node: ast.Lambda) -> None:
        return

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        return


def _has_rejection(body: list[ast.stmt]) -> bool:
    for stmt in body:
        visitor = _RejectionVisitor()
        visitor.visit(stmt)
        if visitor.found:
            return True
    return False


def _violations(source: str, *, filename: str = "<test>") -> list[str]:
    tree = ast.parse(source, filename=filename)
    out: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and _references_summary(node.test):
            if _has_rejection(node.body):
                out.append(f"{filename}:{node.lineno}: if-branch drops work")
        elif isinstance(
            node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)
        ):
            for generator in node.generators:
                if any(_references_summary(cond) for cond in generator.ifs):
                    out.append(
                        f"{filename}:{node.lineno}: comprehension filters"
                    )
                    break
    return out


def test_no_reachability_driven_candidate_rejection() -> None:
    violations: list[str] = []
    for path in sorted(SOURCE_ROOT.rglob("*.py")):
        for line in _violations(
            path.read_text(encoding="utf-8"), filename=str(path.relative_to(SOURCE_ROOT))
        ):
            key = line.split(":", 2)[0] + ":" + line.split(":", 2)[1]
            if key not in _WHITELIST:
                violations.append(line)
    assert violations == []


def test_r8_reach_unreachable_sites_match_named_registry_exactly() -> None:
    assert _WHITELIST == set()
    found = _collect_reach_unreachable()
    assert set(found) == set(_R8_REACH_UNREACHABLE_SITES), (
        "unregistered REACH_UNREACHABLE site(s): "
        f"{sorted(set(found) - set(_R8_REACH_UNREACHABLE_SITES))}; "
        "stale registry entries: "
        f"{sorted(set(_R8_REACH_UNREACHABLE_SITES) - set(found))}"
    )
    for key, entry in _R8_REACH_UNREACHABLE_SITES.items():
        occurrences = found[key]
        assert {occ.symbol for occ in occurrences} == {entry["symbol"]}
        assert entry["role"].strip(), f"{key}: role missing"
        assert entry["reason"].strip(), f"{key}: reason missing"
        assert entry["not_a_rejection"].strip(), f"{key}: invariant note missing"
        relative, lineno = key
        line = (SOURCE_ROOT / relative).read_text(encoding="utf-8").splitlines()[lineno - 1]
        assert "REACH_UNREACHABLE" in line, f"{key}: registered line drifted"


def test_detector_catches_rejection_and_allows_annotation() -> None:
    rejecting = '''
def choose(candidates, summary):
    for candidate in candidates:
        if candidate.sink in summary.unknown_sinks:
            continue
'''
    assert _violations(rejecting, filename="rejecting.py") != []

    annotation = '''
def annotate(candidates, summary):
    candidates.sort(key=lambda c: c.sink in summary.reachable_sinks)
    return candidates
'''
    assert _violations(annotation, filename="annotation.py") == []

    filtered_in = '''
def filtered(candidates, summary):
    return [c for c in candidates if c.sink in summary.reachable_sinks]
'''
    assert _violations(filtered_in, filename="filtered.py") != []
