"""AUD-18 T4.1: the focused-libarchive profile table is the SINGLE producer.

The format -> entry-function mapping is format knowledge and lives in the
profile data table (``automation/harness_lifecycle.py``), not in ``research/``.
Intake writes it into ``Target.metadata["taint_entry_names"]`` and Discovery
only consumes it. These tests pin the three requirements:

1. every declared format has a non-empty list of legal C symbols, each traceable
   to a real source file;
2. after intake writes the key, ``build_sync_program_index`` really receives it
   (it is frozen as ``ProgramIndex.taint_entry_basis``);
3. an empty table / undeclared format leaves the key ABSENT, so the conservative
   fallback chain is unchanged.
"""

from __future__ import annotations

import re
from pathlib import Path

from vulnagent.automation.harness_lifecycle import (
    LIFECYCLE_PROFILES,
    intake_metadata_with_taint_entries,
)
from vulnagent.research.program_facts import build_sync_program_index

_C_SYMBOL = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

_PROJECT = """\
#include <string.h>
#include <stdint.h>
void read_header(uint8_t *dst, const uint8_t *src, size_t n) {
  memcpy(dst, src, n);
}
"""


def _libarchive_profile():
    matches = [p for p in LIFECYCLE_PROFILES if p.format_entry_names]
    assert matches, "at least one profile must declare format entry names"
    return matches[0]


def test_every_declared_format_has_legal_c_entry_symbols() -> None:
    profile = _libarchive_profile()

    assert profile.format_entry_names, "libarchive profile must declare formats"
    for spec in profile.format_entry_names:
        assert spec.format, "each format needs a stable name"
        assert spec.entry_names, f"{spec.format} has an empty entry list"
        assert spec.source_files, f"{spec.format} has no source file evidence"
        assert all(path.endswith((".c", ".h")) for path in spec.source_files)
        for name in spec.entry_names:
            assert _C_SYMBOL.fullmatch(name), f"{name!r} is not a legal C symbol"


def test_intake_write_reaches_build_sync_program_index(tmp_path: Path) -> None:
    (tmp_path / "lib.c").write_text(_PROJECT, encoding="utf-8")
    metadata = intake_metadata_with_taint_entries("libarchive-3.9.0", {})

    assert "taint_entry_names" in metadata
    names = metadata["taint_entry_names"]
    assert isinstance(names, list) and names

    index = build_sync_program_index(
        source_dir=tmp_path,
        ingest_result=None,
        source_snapshot_id="snap-intake",
        taint_entry_names=metadata.get("taint_entry_names"),
    )

    # Normalization sorts; the producer itself preserves declaration order.
    assert index.taint_entry_basis == tuple(sorted(names))


def test_empty_table_or_undeclared_format_leaves_key_absent() -> None:
    # No profile matches the path at all.
    assert "taint_entry_names" not in intake_metadata_with_taint_entries(
        "notes.txt", {"analysis_mode": "research"},
    )
    # A profile matches but declares no format table (mujs).
    assert "taint_entry_names" not in intake_metadata_with_taint_entries(
        "mujs-1.3.0", {"analysis_mode": "research"},
    )
