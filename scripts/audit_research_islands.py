#!/usr/bin/env python3
"""Read-only inventory of research modules with no production importer.

This does not delete or move anything.  It reports each island with its direct
importers so a maintainer can decide: wire it, merge it, archive it, or keep it
as an explicitly opt-in experiment.  A test-only importer is reported separately
and does not count as production connectivity.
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
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, SyntaxError):
        return set()
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def audit() -> dict[str, object]:
    modules = {_module_name(path): path for path in sorted(RESEARCH.glob("*.py"))
               if path.name != "__init__.py"}
    importers: dict[str, set[str]] = {module: set() for module in modules}
    for base in PRODUCTION_ROOTS:
        if not base.exists():
            continue
        for path in base.rglob("*.py"):
            if path.is_relative_to(RESEARCH):
                continue
            for imported in _imports(path):
                for module in modules:
                    if imported == module or imported.startswith(module + "."):
                        rel = path.relative_to(ROOT).as_posix()
                        if "/tests/" in rel or rel.startswith("tests/"):
                            continue
                        importers[module].add(rel)
    islands = []
    for module, path in modules.items():
        if not importers[module]:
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
            islands.append({
                "module": module,
                "file": path.relative_to(ROOT).as_posix(),
                "production_importers": [],
                "test_only_references": sorted(test_refs),
                "decision": "unreviewed",
            })
    islands.sort(key=lambda item: item["module"])
    return {
        "schema": "research-islands/1",
        "root": str(ROOT),
        "research_modules": len(modules),
        "islands": islands,
        "note": "test-only reference is not production connectivity; no file was moved",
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
        print(f"research modules: {report['research_modules']}")
        print(f"islands: {len(report['islands'])}")
        for item in report["islands"]:
            tests = len(item["test_only_references"])
            print(f"- {item['module']}  tests={tests}  decision={item['decision']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
