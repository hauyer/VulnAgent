"""AUD-12 T1: the research image reference has a single source of truth."""

from __future__ import annotations

import ast
from dataclasses import MISSING, fields
from pathlib import Path

from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE, RESEARCH_BASE
from vulnagent.research.patch_contrast import PatchContrastRunner

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src"

# Every "no explicit image" default/fallback must reference the single constant.
# Values are the number of ``DEFAULT_RESEARCH_IMAGE`` name references per file.
SRC_CALL_SITES: dict[str, int] = {
    "vulnagent/harness/backends/wsl_docker.py": 1,
    "vulnagent/automation/episode_runner.py": 1,
    "vulnagent/automation/harness_gen.py": 1,
    "vulnagent/agents/fuzz_agent.py": 2,
    "vulnagent/verification/project_replay.py": 1,
    "vulnagent/automation/discovery_resume.py": 1,
    "vulnagent/automation/stages/preparation.py": 1,
    "vulnagent/automation/stages/build_and_smoke.py": 2,
    "vulnagent/automation/stages/research_turns.py": 1,
    "vulnagent/automation/stages/crash_handoff.py": 2,
    "vulnagent/automation/cli.py": 5,
    "vulnagent/agent_runtime/research_tools.py": 1,
}
EXPERIMENT_CALL_SITES: dict[str, int] = {
    "experiments/course/run_course_autonomous.py": 1,
    "experiments/course/run_course_cases.py": 1,
    "experiments/research/libmspack_finalize.py": 1,
    "experiments/research/replay_verify.py": 1,
    "experiments/research/run_full_track.py": 1,
    "experiments/research/run_helper_ablation.py": 1,
    "experiments/research/run_llm_seed_loop.py": 1,
    "experiments/research/seed_loop_evolve.py": 1,
    "experiments/research/seed_loop.py": 1,
    "experiments/research/smoke_compile.py": 1,
    "experiments/research/wp4_trace_demo.py": 1,
}


def test_research_base_tag_is_m1() -> None:
    assert RESEARCH_BASE.tag == "m1"
    assert RESEARCH_BASE.reference == "research-base:m1"


def test_default_research_image_is_derived_from_research_base() -> None:
    assert DEFAULT_RESEARCH_IMAGE == RESEARCH_BASE.reference
    assert DEFAULT_RESEARCH_IMAGE == "research-base:m1"


def _string_constants_without_docstrings(tree: ast.AST) -> list[ast.Constant]:
    docstrings: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(
            node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            body = getattr(node, "body", [])
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                docstrings.add(id(body[0].value))
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in docstrings
    ]


def test_no_research_base_literal_outside_images_module() -> None:
    offenders: list[str] = []
    for path in sorted(SRC_ROOT.rglob("*.py")):
        if path.name == "images.py" and path.parent.name == "harness":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in _string_constants_without_docstrings(tree):
            if "research-base:" in node.value:
                offenders.append(f"{path.relative_to(REPO_ROOT)}:{node.lineno}")
    assert offenders == []


def _code_files() -> list[Path]:
    roots = [
        SRC_ROOT,
        REPO_ROOT / "tests",
        REPO_ROOT / "experiments",
        REPO_ROOT / "configs",
    ]
    skip_dirs = {"__pycache__", ".pytest_cache", "artifacts"}
    files: list[Path] = []
    for root in roots:
        for path in root.rglob("*.py"):
            if any(part in skip_dirs for part in path.parts):
                continue
            files.append(path)
    return files


def test_no_m0_reference_anywhere_in_code() -> None:
    stale_tag = "research-base:" + "m0"
    offenders = [
        path.relative_to(REPO_ROOT).as_posix()
        for path in _code_files()
        if stale_tag in path.read_text(encoding="utf-8", errors="ignore")
    ]
    assert offenders == []


def _name_references(path: Path, name: str) -> int:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return sum(
        1
        for node in ast.walk(tree)
        if isinstance(node, ast.Name) and node.id == name
    )


def _assert_imports_constant(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported = any(
        isinstance(node, ast.ImportFrom)
        and node.module in {"images", "harness.images", "vulnagent.harness.images"}
        and any(alias.name == "DEFAULT_RESEARCH_IMAGE" for alias in node.names)
        for node in ast.walk(tree)
    )
    assert imported, f"{path.relative_to(REPO_ROOT)} does not import the constant"


def test_src_call_sites_reference_the_single_constant() -> None:
    for relative, expected in SRC_CALL_SITES.items():
        path = SRC_ROOT / relative
        _assert_imports_constant(path)
        assert _name_references(path, "DEFAULT_RESEARCH_IMAGE") == expected, relative


def test_experiment_call_sites_reference_the_single_constant() -> None:
    for relative, expected in EXPERIMENT_CALL_SITES.items():
        path = REPO_ROOT / relative
        _assert_imports_constant(path)
        assert _name_references(path, "DEFAULT_RESEARCH_IMAGE") == expected, relative


def _default_image_bindings() -> set[tuple[str, str]]:
    """Return every ``DEFAULT_RESEARCH_IMAGE`` default binding in ``src``.

    A binding is either a function/``__init__`` default argument or a dataclass
    field default. Only the two guarded Docker execution adapters may own one:
    every other call site must pass an image explicitly.
    """
    bindings: set[tuple[str, str]] = set()
    for path in sorted(SRC_ROOT.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        parents: dict[ast.AST, ast.AST] = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                parents[child] = parent

        def qualname(node: ast.AST) -> str:
            parts: list[str] = []
            current: ast.AST | None = node
            while current is not None:
                if isinstance(
                    current,
                    (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef),
                ):
                    parts.append(current.name)
                current = parents.get(current)
            return ".".join(reversed(parts))

        def is_constant(node: ast.AST | None) -> bool:
            return isinstance(node, ast.Name) and node.id == "DEFAULT_RESEARCH_IMAGE"

        relative = path.relative_to(SRC_ROOT).as_posix()
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defaults = list(node.args.defaults) + [
                    default for default in node.args.kw_defaults if default is not None
                ]
                if any(is_constant(default) for default in defaults):
                    bindings.add((relative, qualname(node)))
            elif isinstance(node, ast.ClassDef):
                for statement in node.body:
                    if (
                        isinstance(statement, ast.AnnAssign)
                        and is_constant(statement.value)
                    ):
                        bindings.add((relative, node.name))
    return bindings


def test_only_docker_execution_adapters_bind_the_default_image() -> None:
    allowed = {
        ("vulnagent/harness/backends/wsl_docker.py", "WslDockerBackend.__init__"),
        ("vulnagent/automation/episode_runner.py", "SubprocessDockerRunner"),
    }
    assert _default_image_bindings() == allowed


def test_patch_contrast_requires_an_explicit_image() -> None:
    docker_image_field = next(
        item for item in fields(PatchContrastRunner) if item.name == "docker_image"
    )
    assert docker_image_field.default is MISSING
    assert docker_image_field.default_factory is MISSING
