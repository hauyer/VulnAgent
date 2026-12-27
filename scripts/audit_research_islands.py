#!/usr/bin/env python3
"""Read-only inventory of research modules without a direct production importer.

A module can be absent from non-research imports and still be live: a research
module may import it, or a public production module may import that research
module.  This script therefore separates three cases for every direct island:

* ``research_internal`` -- reachable transitively from a non-research production
  module through other research modules (live, not an orphan);
* ``test_only`` -- only referenced by tests (keep as an explicit experiment or
  wire it before claiming production value);
* ``unreferenced`` -- neither production-reachable nor test-referenced.

This does not delete or move anything.  Dynamic imports and string-based tool
lookups are outside static reachability, so ``unreferenced`` is a review
candidate, not proof that deletion is safe.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESEARCH = ROOT / "src" / "vulnagent" / "research"
PRODUCTION_ROOTS = (ROOT / "src" / "vulnagent", ROOT / "experiments", ROOT / "scripts")


def _module_name(path: Path) -> str:
    rel = path.relative_to(ROOT / "src").with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _imports(path: Path) -> set[str]:
    """Return absolute-looking import names, including ``from package import x``."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, SyntaxError):
        return set()
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                try:
                    owner = _module_name(path).split(".")[:-1]
                except ValueError:
                    owner = [path.stem]
                for _ in range(node.level - 1):
                    if owner:
                        owner.pop()
                base = ".".join([*owner, base]).strip(".")
            if not base:
                continue
            # ``from package import name`` imports the submodule/attribute
            # ``name``; adding the package itself would mark every sibling
            # reachable and hide real islands.
            if not node.names or any(alias.name == "*" for alias in node.names):
                names.add(base)
            for alias in node.names:
                if alias.name != "*":
                    names.add(f"{base}.{alias.name}")
    return names


def _all_modules() -> dict[str, Path]:
    return {
        _module_name(path): path
        for path in sorted((ROOT / "src" / "vulnagent").rglob("*.py"))
    }


def _is_test_path(path: Path) -> bool:
    rel = path.relative_to(ROOT).as_posix()
    return rel.startswith("tests/") or "/tests/" in rel


def audit() -> dict[str, object]:
    all_modules = _all_modules()
    research_modules = {
        module: path for module, path in all_modules.items()
        if path.is_relative_to(RESEARCH) and path.name != "__init__.py"
    }
    direct_importers: dict[str, set[str]] = {module: set() for module in research_modules}
    production_imports: set[str] = set()

    for base in PRODUCTION_ROOTS:
        if not base.exists():
            continue
        for path in base.rglob("*.py"):
            if _is_test_path(path) or path.is_relative_to(RESEARCH):
                continue
            rel = path.relative_to(ROOT).as_posix()
            imports = _imports(path)
            production_imports.update(imports)
            for imported in imports:
                for module in research_modules:
                    if imported == module or imported.startswith(module + "."):
                        direct_importers[module].add(rel)

    # Conservative transitive reachability: a package-level import of
    # ``vulnagent.research`` marks all research modules reachable rather than
    # falsely reporting them as dead.
    reachable: set[str] = set()
    queue: list[str] = []
    for imported in production_imports:
        if imported == "vulnagent.research":
            queue.extend(research_modules)
        elif imported in research_modules:
            queue.append(imported)
        else:
            queue.extend(
                module for module in research_modules
                if imported.startswith(module + ".")
            )
    while queue:
        module = queue.pop()
        if module in reachable or module not in research_modules:
            continue
        reachable.add(module)
        for imported in _imports(research_modules[module]):
            if imported == "vulnagent.research":
                queue.extend(research_modules)
            elif imported in research_modules:
                queue.append(imported)
            else:
                queue.extend(
                    candidate for candidate in research_modules
                    if imported.startswith(candidate + ".")
                )

    islands = []
    for module, path in research_modules.items():
        if direct_importers[module]:
            continue
        test_refs = []
        tests_dir = ROOT / "tests"
        if tests_dir.exists():
            needle = module.rsplit(".", 1)[-1]
            for test in tests_dir.rglob("test_*.py"):
                try:
                    text = test.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if needle in text:
                    test_refs.append(test.relative_to(ROOT).as_posix())
        if module in reachable:
            classification = "research_internal"
            decision = "keep"
        elif test_refs:
            classification = "test_only"
            decision = "candidate_review"
        else:
            classification = "unreferenced"
            decision = "candidate_archive"
        islands.append({
            "module": module,
            "file": path.relative_to(ROOT).as_posix(),
            "production_importers": [],
            "transitively_reachable_from_production": module in reachable,
            "test_only_references": sorted(test_refs),
            "classification": classification,
            "decision": decision,
        })
    islands.sort(key=lambda item: item["module"])
    counts = {
        "direct_islands": len(islands),
        "research_internal": sum(
            item["classification"] == "research_internal" for item in islands),
        "test_only": sum(item["classification"] == "test_only" for item in islands),
        "unreferenced": sum(item["classification"] == "unreferenced" for item in islands),
    }
    return {
        "schema": "research-islands/2",
        "root": str(ROOT),
        "research_modules": len(research_modules),
        "all_modules": len(all_modules),
        "counts": counts,
        "islands": islands,
        "note": (
            "static reachability only; dynamic imports and tool-name lookups are not "
            "counted, so candidate_archive still needs a manual check; no file was moved"
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    parser.add_argument("--write", type=Path, default=None,
                        help="optional JSON output path inside the project")
    args = parser.parse_args(argv)
    report = audit()
    if args.write is not None:
        target = args.write.resolve()
        if not target.is_relative_to(ROOT):
            parser.error("--write must stay inside the repository")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                          encoding="utf-8")
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        counts = report["counts"]
        print(f"research modules: {report['research_modules']}")
        print(f"direct islands: {counts['direct_islands']}")
        print(
            "research-internal: {research_internal}  test-only: {test_only}  "
            "unreferenced: {unreferenced}".format(**counts)
        )
        for item in report["islands"]:
            tests = len(item["test_only_references"])
            print(
                f"- {item['module']}  class={item['classification']}  "
                f"tests={tests}  decision={item['decision']}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
