"""Build / incrementally update the per-case course-delivery bundle.

Usage (host):
    .\\.venv\\Scripts\\python.exe scripts\\build_course_delivery.py
    .\\.venv\\Scripts\\python.exe scripts\\build_course_delivery.py --only <case-key>
    .\\.venv\\Scripts\\python.exe scripts\\build_course_delivery.py --only <case-key> --force
    .\\.venv\\Scripts\\python.exe scripts\\build_course_delivery.py --check

The output directory is a LONG-LIVED accumulator (default
``artifacts/course_delivery``): by default only cases whose expected content
changed are rewritten and no existing case folder is deleted.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from vulnagent.delivery import course_delivery as cd  # noqa: E402
from vulnagent.api.routes.course_delivery_api import (  # noqa: E402
    build_manifest,
)


def _resolve(value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else (REPO_ROOT / path)


def run_check(reg: dict, out_dir: Path) -> list[str]:
    problems: list[str] = []
    problems.extend(cd.check_source_literals(Path(cd.__file__)))
    problems.extend(cd._check_registry_shape(reg))
    problems.extend(cd.check_registry_values(reg))

    if not out_dir.exists():
        problems.append(f"output directory missing: {out_dir} (run the build first)")
        return problems

    with tempfile.TemporaryDirectory() as td:
        expected_root = Path(td) / "bundle"
        summary = cd.generate(reg, expected_root, write_docs=True)
        for row in summary["cases"]:
            folder = row["folder"]
            expected = expected_root / folder
            actual = out_dir / folder
            if not actual.exists():
                problems.append(f"missing case folder: {folder}")
                continue
            for item in cd.diff_dirs(expected, actual):
                problems.append(f"{folder}: {item}")
        for name in ("README.md", "INDEX.md"):
            expected = expected_root / name
            actual = out_dir / name
            if not actual.exists():
                problems.append(f"missing {name}")
                continue
            if expected.read_bytes() != actual.read_bytes():
                problems.append(f"changed: {name}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="artifacts/course_delivery",
                        help="output directory (long-lived accumulator)")
    parser.add_argument("--registry", default="configs/course_delivery/registry.json",
                        help="case registry (paths and selectors only)")
    parser.add_argument("--only", action="append", metavar="CASE",
                        help="limit the update to this case key or folder (repeatable)")
    parser.add_argument("--force", action="store_true",
                        help="rebuild the selected cases from scratch")
    parser.add_argument("--prune", action="store_true",
                        help="remove CASE-* folders that are no longer in the registry")
    parser.add_argument("--check", action="store_true",
                        help="verify per-case determinism and generator hygiene")
    args = parser.parse_args(argv)

    reg = cd.load_registry(_resolve(args.registry))
    out_dir = _resolve(args.out)

    if args.check:
        problems = run_check(reg, out_dir)
        if problems:
            print(f"CHECK FAILED ({len(problems)} problem(s)):")
            for item in problems[:200]:
                print(f"  - {item}")
            return 1
        print("CHECK OK: per-case output is deterministic and the generator has no "
              "hardcoded case data.")
        return 0

    summary = cd.generate(reg, out_dir, force=args.force, only=args.only,
                          prune=args.prune)
    manifest_source = out_dir / "INDEX.md"
    if manifest_source.is_file():
        (out_dir / "manifest.json").write_text(
            json.dumps(build_manifest(out_dir), ensure_ascii=False, indent=2)
            + "\n",
            encoding="utf-8",
        )
    counts: dict[str, int] = {}
    for row in summary["cases"]:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
        print(f"[{row['status']:9}] {row['folder']}")
    print("summary: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    print(f"output: {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
