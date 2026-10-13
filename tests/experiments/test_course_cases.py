"""Tests for the self-authored course high-risk case corpus.

The container compile/run itself is environment-dependent (Docker); these
tests assert the corpus is complete, internally consistent, and honest.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CASES = REPO / "benchmarks" / "course_cases"
BUILD = REPO / "experiments" / "course" / "build_course_cases.py"


def _case_dirs() -> list[Path]:
    return sorted(p for p in CASES.glob("*") if p.is_dir())


def test_corpus_generated_and_min_count():
    assert BUILD.exists()
    assert len(_case_dirs()) >= 10


@pytest.mark.parametrize("case_dir", _case_dirs(),
                         ids=lambda p: p.name)
def test_case_well_formed(case_dir: Path):
    meta = json.loads((case_dir / "meta.json").read_text(encoding="utf-8"))
    ext = "cpp" if meta["kind"] == "cpp" else "c"
    vuln = (case_dir / f"vuln.{ext}").read_text(encoding="utf-8")
    fix = (case_dir / f"fix.{ext}").read_text(encoding="utf-8")
    trigger = (case_dir / "trigger.bin").read_bytes()
    assert meta["case_id"] == case_dir.name
    assert meta["cwe_id"].startswith("CWE-")
    assert meta["expected_signature"]
    assert "LLVMFuzzerTestOneInput" in vuln
    assert trigger
    # fix must differ from vuln
    assert vuln != fix
    # honest origin labeling
    assert "self-authored" in meta["origin"]


def test_at_least_ten_high_or_critical():
    n = 0
    for cd in _case_dirs():
        meta = json.loads((cd / "meta.json").read_text(encoding="utf-8"))
        if meta["severity"] in ("high", "critical"):
            n += 1
    assert n >= 10


def test_generator_is_idempotent():
    before = sorted(p.name for p in _case_dirs())
    subprocess.run([sys.executable, str(BUILD)], check=True,
                   capture_output=True, text=True)
    after = sorted(p.name for p in _case_dirs())
    assert before == after


def test_container_results_all_verified_if_present():
    """If a container run produced index.json, require all cases verified."""
    idx = REPO / "artifacts" / "course_cases" / "index.json"
    if not idx.exists():
        pytest.skip("no container run artifacts; run run_course_cases.py")
    data = json.loads(idx.read_text(encoding="utf-8"))
    assert data["total"] >= 10
    assert data["verified"] == data["total"]
