"""AUD-15 T10: taint is annotation-only, and the sink catalog is the only
dangerous-name source.

Three guards:

1. ``taint_status`` may be written as a projection / contract field, but it may
   never participate in a keep/drop decision (``if``/``while`` + ``continue`` /
   ``break`` / empty return / ``discard`` / ``remove`` / ``pop`` / ``filter`` /
   ``exclude``). The named exemption table must stay empty.
2. ``research/sink_catalog.py`` owns the dangerous-name list; every other
   ``research/`` module either imports or derives from it. No second literal
   sink list is allowed outside the documented derivation.
3. ``verification/`` and ``agent_runtime/`` never read ``taint_status``:
   confirmation authority stays outside the annotation vocabulary.
"""

from __future__ import annotations

import ast
from pathlib import Path

from vulnagent.research.sink_catalog import DANGEROUS_SINKS

SOURCE_ROOT = Path(__file__).parents[2] / "src" / "vulnagent"
RESEARCH_ROOT = SOURCE_ROOT / "research"

_TAINT_STATUS = "taint_status"

#: Files allowed to spell the per-hypothesis annotation key.
#: * ``research/hypothesis.py`` defines/validates it;
#: * ``research/hypothesis_generator.py`` projects it onto a hypothesis;
#: * ``automation/discovery.py`` writes it into ``metadata["taint_context"]``
#:   only when a concrete sink callsite was actually matched (T7);
#: * ``report/generator.py`` projects the SAME information under
#:   ``content["taint_reachability"]`` keyed by the stage's ``status``, so it
#:   never spells ``taint_status``.
#: * ``research/hypothesis_portfolio.py`` reads the annotation only to order
#:   open leads; it never rejects or filters a lead by taint status.
_ANNOTATION_FILES = {
    "research/hypothesis.py",
    "research/hypothesis_generator.py",
    "research/hypothesis_portfolio.py",
    "automation/discovery.py",
}

#: The annotation sites that MUST exist (proves the guard is not scanning an
#: empty tree). A new site needs an explicit entry in ``_ANNOTATION_FILES``.
_REQUIRED_ANNOTATION_SITES = {
    "research/hypothesis.py",
    "research/hypothesis_generator.py",
    "research/hypothesis_portfolio.py",
    "automation/discovery.py",
}

#: Intentionally empty: no production path may reject a lead because of a
#: taint status. Entries are ``path::lineno`` strings.
_TAINT_STATUS_EXEMPT: dict[str, str] = {}

_REJECTION_NAMES = {"discard", "remove", "pop", "filter", "exclude"}

#: Module-level dangerous names owned by ``sink_catalog.py`` and the one
#: documented derivation in ``hypothesis_generator.py``.
_OWNED_NAMES = {"DANGEROUS_SINKS", "SINK_BY_NAME", "DANGEROUS"}

#: Named registry of every other module-level literal collection that happens
#: to name >= 3 catalog sinks. Exact-match: a new literal list anywhere in
#: ``research/`` fails until it is registered with a written justification.
#: None of these is a second authority for "which callsites are leads" --
#: that set is ``hypothesis_generator.DANGEROUS``, derived from the catalog.
_LITERAL_SINK_REGISTRY: dict[tuple[str, str], dict[str, str]] = {
    ("hypothesis_generator.py", "DANGEROUS"): {
        "role": "lead-surface derivation",
        "reason": (
            "keeps the seven legacy names explicit and unions them with "
            "{sink.name for sink in DANGEROUS_SINKS if tier in write/exec}"
        ),
        "not_a_second_authority": (
            "the catalog remains the only place a sink is DEFINED; this set "
            "only widens the legacy seven with catalog entries"
        ),
    },
    ("crash_cluster.py", "DEFAULT_COMMON_FRAMES"): {
        "role": "crash-state dedup exclusions",
        "reason": "stack-frame names dropped before computing a crash state",
        "not_a_second_authority": (
            "consumed only by crash clustering; it never selects a lead"
        ),
    },
    ("localized_candidates.py", "_CWE_FOR_CALLEE"): {
        "role": "CWE label fallback",
        "reason": "names -> CWE label for R8 candidate descriptions",
        "not_a_second_authority": (
            "maps a label only; candidate generation is fed by DANGEROUS"
        ),
    },
    ("root_cause.py", "DANGEROUS_CALLS"): {
        "role": "crash-log root-cause hints",
        "reason": "names -> (suspected CWE, patch direction) for a crash frame",
        "not_a_second_authority": (
            "post-crash explanation table; it never selects a lead"
        ),
    },
    ("variant_query.py", "VULN_FAMILIES"): {
        "role": "legacy variant-query families",
        "reason": "family bundles (description + API list) for variant queries",
        "not_a_second_authority": (
            "legacy query vocabulary, not the AUD-15 lead surface"
        ),
    },
    ("capacity_facts.py", "_COPY_CALLEES"): {
        "role": "AUD-23 copy-sink recognition",
        "reason": "memcpy-family callees whose destination/length args are read",
        "not_a_second_authority": (
            "only decides how a copy call's arguments are read; sink identity "
            "still comes from sink_catalog.py"
        ),
    },
}


def _references_taint_status(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id == _TAINT_STATUS:
            return True
        if isinstance(sub, ast.Attribute) and sub.attr == _TAINT_STATUS:
            return True
        if isinstance(sub, ast.Constant) and sub.value == _TAINT_STATUS:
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
        if isinstance(node, (ast.If, ast.While)) and _references_taint_status(node.test):
            if _has_rejection(node.body):
                out.append(f"{filename}:{node.lineno}: conditional drops work")
        elif isinstance(
            node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)
        ):
            for generator in node.generators:
                if any(_references_taint_status(cond) for cond in generator.ifs):
                    out.append(f"{filename}:{node.lineno}: comprehension filters")
                    break
    return out


def _module_level_values(tree: ast.Module) -> dict[str, ast.AST]:
    values: dict[str, ast.AST] = {}
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.value is not None:
                values[node.target.id] = node.value
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    values[target.id] = node.value
    return values


def _string_literals(value: ast.AST) -> set[str]:
    return {
        node.value.casefold()
        for node in ast.walk(value)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }


def test_taint_status_never_drives_a_drop_decision() -> None:
    violations: list[str] = []
    for path in sorted(SOURCE_ROOT.rglob("*.py")):
        relative = path.relative_to(SOURCE_ROOT).as_posix()
        for line in _violations(
            path.read_text(encoding="utf-8"), filename=relative
        ):
            key = f"{relative}:{line.split(':', 2)[1]}"
            if key not in _TAINT_STATUS_EXEMPT:
                violations.append(line)
    assert violations == []
    assert _TAINT_STATUS_EXEMPT == {}


def test_taint_status_occurrences_are_annotation_sites_only() -> None:
    found: set[str] = set()
    for path in sorted(SOURCE_ROOT.rglob("*.py")):
        relative = path.relative_to(SOURCE_ROOT).as_posix()
        tree = ast.parse(
            path.read_text(encoding="utf-8"), filename=relative
        )
        if _references_taint_status(tree):
            found.add(relative)
    assert found <= _ANNOTATION_FILES, (
        "unregistered taint_status site(s): "
        f"{sorted(found - _ANNOTATION_FILES)}"
    )
    assert _REQUIRED_ANNOTATION_SITES <= found


def test_confirmation_and_runtime_layers_never_read_taint_status() -> None:
    offenders: list[str] = []
    for layer in ("verification", "agent_runtime"):
        for path in sorted((SOURCE_ROOT / layer).rglob("*.py")):
            if _TAINT_STATUS in path.read_text(encoding="utf-8"):
                offenders.append(path.relative_to(SOURCE_ROOT).as_posix())
    assert offenders == []


def test_sink_catalog_owns_the_only_dangerous_name_lists() -> None:
    definitions: dict[str, list[str]] = {}
    for path in sorted(RESEARCH_ROOT.rglob("*.py")):
        relative = path.relative_to(RESEARCH_ROOT).as_posix()
        tree = ast.parse(
            path.read_text(encoding="utf-8"), filename=relative
        )
        for name in _module_level_values(tree):
            if name in _OWNED_NAMES:
                definitions.setdefault(name, []).append(relative)

    assert definitions.get("DANGEROUS_SINKS") == ["sink_catalog.py"]
    assert definitions.get("SINK_BY_NAME") == ["sink_catalog.py"]
    assert definitions.get("DANGEROUS") == ["hypothesis_generator.py"]

    catalog_tree = ast.parse(
        (RESEARCH_ROOT / "sink_catalog.py").read_text(encoding="utf-8"),
        filename="sink_catalog.py",
    )
    catalog_values = _module_level_values(catalog_tree)
    assert isinstance(catalog_values["SINK_BY_NAME"], ast.DictComp)
    assert _TAINT_STATUS not in _string_literals(catalog_values["SINK_BY_NAME"])

    generator_tree = ast.parse(
        (RESEARCH_ROOT / "hypothesis_generator.py").read_text(encoding="utf-8"),
        filename="hypothesis_generator.py",
    )
    dangerous_value = _module_level_values(generator_tree)["DANGEROUS"]
    referenced = {
        node.id for node in ast.walk(dangerous_value) if isinstance(node, ast.Name)
    }
    assert "DANGEROUS_SINKS" in referenced, (
        "hypothesis_generator.DANGEROUS must stay catalog-derived"
    )


def test_no_unregistered_literal_dangerous_list_in_research() -> None:
    catalog_names = {sink.name.casefold() for sink in DANGEROUS_SINKS}
    found: set[tuple[str, str]] = set()
    for path in sorted(RESEARCH_ROOT.rglob("*.py")):
        relative = path.relative_to(RESEARCH_ROOT).as_posix()
        if relative == "sink_catalog.py":
            continue
        tree = ast.parse(
            path.read_text(encoding="utf-8"), filename=relative
        )
        for name, value in _module_level_values(tree).items():
            if len(_string_literals(value) & catalog_names) >= 3:
                found.add((relative, name))

    assert found == set(_LITERAL_SINK_REGISTRY), (
        "unregistered literal sink list(s): "
        f"{sorted(found - set(_LITERAL_SINK_REGISTRY))}; "
        "stale registry entries: "
        f"{sorted(set(_LITERAL_SINK_REGISTRY) - found)}"
    )
    for key, entry in _LITERAL_SINK_REGISTRY.items():
        assert entry["role"].strip(), f"{key}: role missing"
        assert entry["reason"].strip(), f"{key}: reason missing"
        assert entry["not_a_second_authority"].strip(), (
            f"{key}: invariant note missing"
        )


def test_detector_catches_taint_filter_and_allows_annotation() -> None:
    rejecting = '''
def choose(hypotheses):
    for hypothesis in hypotheses:
        if hypothesis.taint_status == "no_path":
            continue
'''
    assert _violations(rejecting, filename="rejecting.py") != []

    subscript = '''
def choose(rows):
    for row in rows:
        if row["taint_status"] == "no_path":
            continue
'''
    assert _violations(subscript, filename="subscript.py") != []

    filtering = '''
def filtered(hypotheses):
    return [h for h in hypotheses if h.taint_status == "path_found"]
'''
    assert _violations(filtering, filename="filtering.py") != []

    annotation = '''
def annotate(hypotheses):
    hypotheses.sort(key=lambda h: h.taint_status == "path_found")
    return hypotheses
'''
    assert _violations(annotation, filename="annotation.py") == []
