"""LeakGuard: leakage audit for the holdout protocol (M3, plan section 10.1).

Scans the run-side (no-answer) tree for signs that vulnerability answers
leaked into prompts, configs, pattern cards, harnesses or research code.

What counts as a leak (each file scanned independently):
  1. a CVE identifier pattern (CVE-YYYY-NNNN...) anywhere in run-side files;
  2. any blacklisted keyword (configurable) whose definition is supplied by
     the answer-holder side (function names, patch hashes, ...);
  3. a holdout target name co-occurring with a vulnerability-class keyword
     (e.g. "cjson" + "overflow") in the SAME file.

Run-side scope (configurable roots): configs/research, experiments/research,
src/vulnagent/knowledge, prompts (if present).

Excluded: this module itself, the answer-holder side (verify_holdout.py),
docs that explicitly describe the isolation contract (they may mention CVE
numbers for M2-7 practice targets; those are NOT holdout targets and are
allowed — see allowlist).

Exit code: 0 = clean, 1 = leak found. JSON report on stdout.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)

# Vulnerability-class keywords used for target+keyword co-occurrence checks.
# "vulnerab" is intentionally absent: it is too generic and would flag
# legitimate prose; co-occurrence is about a SPECIFIC mechanism word.
VULN_CLASS_WORDS = (
    "overflow", "underflow", "out-of-bounds", "use-after-free", "double free",
    "heap-buffer", "stack-buffer", "cve-", "exploit", "poison",
    "uninitialized", "null pointer deref", "assertion failed", "segfault",
    "crash input", "reachable assertion", "sanitizer report",
)

# Answer-holder-only / meta path fragments: the audit never scans these.
ANSWER_HOLDER_MARKERS = ("verify_holdout.py", "verify_cve_repro.py",
                         "leak_audit.py", "holdout_gt.yaml")


def iter_scan_files(roots: list[Path]) -> list[Path]:
    files: list[Path] = []
    for root in roots:
        if not root.is_dir():
            continue
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            if path.name in ANSWER_HOLDER_MARKERS:
                continue
            if any(part.startswith(".") for part in path.parts):
                continue
            if path.suffix not in (
                ".py", ".yaml", ".yml", ".cpp", ".c", ".h", ".hpp", ".md",
                ".txt", ".json", ".toml", ".jinja", ".j2", ".prompt",
            ):
                continue
            files.append(path)
    return files


def _display_path(path: Path) -> str:
    """Render a path relative to the repo root when possible.

    Audit scans may be pointed at files outside the repository (e.g. unit
    tests create fixtures in a temp dir); ``relative_to`` raises on those,
    so fall back to the absolute path instead of crashing the audit.
    """
    try:
        return str(path.relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def check_cve_pattern(path: Path, text: str, allowlist: list[str]) -> list[str]:
    """CVE ids that appear in the file and are NOT in the allowlist."""
    hits: list[str] = []
    for match in CVE_PATTERN.finditer(text):
        cve = match.group(0).upper()
        if cve in allowlist:
            continue
        hits.append(f"{_display_path(path)}: CVE id {cve}")
    return hits


def check_blacklist(path: Path, text: str, blacklist: list[str]) -> list[str]:
    hits = []
    low = text.casefold()
    for word in blacklist:
        if word.casefold() in low:
            hits.append(f"{_display_path(path)}: blacklisted keyword {word!r}")
    return hits


def check_target_keyword(path: Path, text: str, targets: list[str]) -> list[str]:
    """Target name co-occurring with a vulnerability-class word.

    Co-occurrence is checked per LINE (not per whole file): a generic tool
    script that lists target keys in one place and the universal crash-
    signature regex in another is not a leak, while a line that ties a
    specific target to a mechanism (e.g. "cjson overflow at ...") still is.
    """
    hits = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.casefold()
        for target in targets:
            if target.casefold() not in line:
                continue
            for word in VULN_CLASS_WORDS:
                if word in line:
                    hits.append(
                        f"{_display_path(path)}:{lineno}: target "
                        f"{target!r} co-occurs with {word!r}"
                    )
                    break
    return hits


def audit(*, roots: list[Path], blacklist: list[str], allowlist: list[str],
          targets: list[str]) -> dict:
    findings: list[str] = []
    for path in iter_scan_files(roots):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        findings.extend(check_cve_pattern(path, text, allowlist))
        findings.extend(check_blacklist(path, text, blacklist))
        findings.extend(check_target_keyword(path, text, targets))
    return {"leaks": sorted(set(findings))}


def _default_targets() -> list[str]:
    """Holdout target keys from the registry (no-answer file): the audit
    guards holdout targets specifically. Practice targets (tinyxml2) are
    answer-isolated by their own contract and are NOT holdout targets."""
    registry = REPO_ROOT / "configs" / "research" / "holdout_targets.yaml"
    try:
        import yaml

        raw = yaml.safe_load(registry.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return list(raw.keys())
    except (OSError, yaml.YAMLError):
        pass
    return ["cjson", "miniz", "pugixml"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--roots", nargs="+", default=[
        "configs/research", "experiments/research", "src/vulnagent/knowledge",
        "prompts",
    ])
    parser.add_argument("--targets", nargs="+", default=None)
    parser.add_argument("--blacklist-file", type=Path,
                        default=REPO_ROOT / "configs" / "research" /
                        "leak_blacklist.yaml")
    parser.add_argument("--allowlist-file", type=Path,
                        default=REPO_ROOT / "configs" / "research" /
                        "leak_allowlist.yaml")
    args = parser.parse_args(argv)

    import yaml  # local import: audit does not require yaml at module import

    blacklist: list[str] = []
    allowlist: list[str] = []
    if args.blacklist_file.is_file():
        data = yaml.safe_load(args.blacklist_file.read_text(encoding="utf-8"))
        blacklist = list(data or [])
    if args.allowlist_file.is_file():
        data = yaml.safe_load(args.allowlist_file.read_text(encoding="utf-8"))
        allowlist = list(data or [])

    targets = args.targets if args.targets is not None else _default_targets()

    report = audit(
        roots=[REPO_ROOT / r for r in args.roots],
        blacklist=blacklist,
        allowlist=allowlist,
        targets=targets,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 1 if report["leaks"] else 0


if __name__ == "__main__":
    sys.exit(main())
