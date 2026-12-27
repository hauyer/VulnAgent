"""Stage 3: Patch analyzer — extract vulnerability patterns from a fix commit.

Input: a unified git diff. Output: a structured PatchPattern describing what
the fix changed, what checks were added, and what CWE it addresses. This is
the Big Sleep variant-analysis entry point: from a known fix, find sibling bugs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

__all__ = ["PatchDiff", "PatchPattern", "PatchAnalyzer"]


@dataclass(frozen=True, slots=True)
class PatchDiff:
    commit_hash: str
    files_changed: tuple[str, ...]
    added_lines: int
    removed_lines: int
    diff_text: str


@dataclass(frozen=True, slots=True)
class PatchPattern:
    pattern_id: str
    cwe: str
    changed_functions: tuple[str, ...]
    added_checks: tuple[str, ...]
    removed_calls: tuple[str, ...]
    description: str


class PatchAnalyzer:
    """Parse a git diff and extract a fix pattern."""

    _CHECK_PATTERNS = [
        (re.compile(r"if\s*\(\s*(\w+)\s*[<>=!]+\s*(\w+)\s*\)"), "boundary_check"),
        (re.compile(r"if\s*\(\s*!\s*(\w+)\s*\)"), "null_check"),
        (re.compile(r"(\w+)\s*=\s*(\w+)\s*\+\s*(\w+)"), "arithmetic"),
    ]

    def parse_diff(self, diff_text: str, commit_hash: str) -> PatchDiff:
        """Parse unified diff into structured PatchDiff."""
        files = tuple(set(re.findall(r"^\+\+\+ b/(.+)$", diff_text, re.M)))
        added = len(re.findall(r"^\+[^+]", diff_text, re.M))
        removed = len(re.findall(r"^-[^-]", diff_text, re.M))
        return PatchDiff(
            commit_hash=commit_hash,
            files_changed=files,
            added_lines=added,
            removed_lines=removed,
            diff_text=diff_text,
        )

    def extract_pattern(self, diff: PatchDiff) -> PatchPattern:
        """Extract the fix pattern from a parsed diff."""
        added_lines = re.findall(r"^\+([^+].*)$", diff.diff_text, re.M)
        checks: list[str] = []
        for line in added_lines:
            for pat, kind in self._CHECK_PATTERNS:
                if pat.search(line):
                    checks.append(kind)
        funcs = tuple(set(re.findall(r"^@@.*@@\s*(\w+)\s*\(", diff.diff_text, re.M)))
        removed_calls = tuple(
            m for m in re.findall(r"^-.*\b(strcpy|sprintf|memcpy|gets)\b.*$", diff.diff_text, re.M)
        )
        cwe = self._guess_cwe(checks, removed_calls)
        return PatchPattern(
            pattern_id=f"pat-{diff.commit_hash[:8]}",
            cwe=cwe,
            changed_functions=funcs,
            added_checks=tuple(checks),
            removed_calls=removed_calls,
            description=f"Fix adds {len(checks)} checks, touches {len(funcs)} functions",
        )

    def _guess_cwe(self, checks: list[str], removed_calls: tuple) -> str:
        if "null_check" in checks:
            return "CWE-476"
        if "boundary_check" in checks:
            return "CWE-119"
        if removed_calls:
            return "CWE-120"
        return "CWE-unknown"
