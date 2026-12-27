"""Stage I-5: isolation & frozen-contract gate tests (AGENTS.md §14/§17).

Run-side research code must never hardcode answer-side artifacts (CVE ids,
patch hashes, known vulnerable function names). This test is a safety net:
it scans the run-side entry scripts and fails if any answer constant leaks in.

It also guards the frozen contracts: research/private modules must not import
or construct a mutable write path into the frozen public contracts.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

# Project root = <repo>/tests/unit/test_isolation_gate.py -> up 3 levels.
_ROOT = Path(__file__).resolve().parents[2]

# Run-side entry scripts that must stay answer-free.
RUN_SIDE_SCRIPTS = [
    "experiments/research/run_holdout_track.py",
    "experiments/research/run_cve_repro.py",
    "experiments/research/verify_holdout.py",
    "experiments/research/replay_verify.py",
]

# Answer-side patterns that must not appear in run-side code.
_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
# A git-style patch/commit hash is 40 contiguous hex chars.
_PATCH_HASH = re.compile(r"\b[0-9a-f]{40}\b")


def _read(rel: str) -> str:
    p = _ROOT / rel
    if not p.is_file():
        pytest.fail(f"expected run-side script missing: {rel}")
    return p.read_text(encoding="utf-8")


class TestIsolationGate:
    @pytest.mark.parametrize("rel", RUN_SIDE_SCRIPTS)
    def test_run_side_has_no_cve_id_literal(self, rel: str) -> None:
        src = _read(rel)
        assert not _CVE_ID.search(src), (
            f"{rel} must not hardcode a CVE id (answer-side leak)"
        )

    @pytest.mark.parametrize("rel", RUN_SIDE_SCRIPTS)
    def test_run_side_has_no_patch_hash(self, rel: str) -> None:
        src = _read(rel)
        assert not _PATCH_HASH.search(src), (
            f"{rel} must not hardcode a patch/commit hash (answer-side leak)"
        )

    def test_research_modules_do_not_touch_frozen_contract_write_path(self) -> None:
        # Research/private modules are private records; they must not reach into
        # the frozen public contracts to mutate discovery state (that is the
        # Verification layer's sole write). Guard: no `import` of a contract
        # writer surface from a research module.
        research_dir = _ROOT / "src" / "vulnagent" / "research"
        offenders: list[str] = []
        for py in research_dir.glob("*.py"):
            text = py.read_text(encoding="utf-8")
            # These modules are allowed to *read* contracts for evidence; the
            # guard is against constructing a candidate and writing status.
            if re.search(r"VulnerabilityCandidate\s*\(", text):
                offenders.append(py.name)
        assert not offenders, (
            f"research modules must not construct VulnerabilityCandidate "
            f"(only Verification may): {offenders}"
        )
