"""Site 3.4: delivery case numbers must be stable across registry edits.

Folder names used to be positional (``CASE-01``, ``CASE-02`` ...), so inserting a
case in the middle renamed every later folder and made diffs useless. Numbers are
now bound to the case key through a lock file.
"""

from __future__ import annotations

import json
from pathlib import Path

from vulnagent.delivery import course_delivery as cd


def _case(key: str, folder: str, report: str = "# CASE-01-x\nbody\n") -> cd.BuiltCase:
    return cd.BuiltCase(
        number=0,
        key=key,
        folder=folder,
        benchmark_label="bench",
        fields={},
        report=report,
        evidence=cd.EvidenceResult(),
    )


class TestStableIdAssignment:
    def test_existing_numbers_are_kept(self):
        cases = [_case("a", "CASE-01-a"), _case("b", "CASE-02-b")]
        ids, problems = cd.assign_stable_ids(cases, {"a": 1, "b": 2})
        assert problems == []
        assert ids == {"a": 1, "b": 2}

    def test_inserted_case_takes_next_free_number(self):
        cases = [
            _case("a", "CASE-01-a"),
            _case("new", "CASE-02-new"),
            _case("b", "CASE-03-b"),
        ]
        ids, problems = cd.assign_stable_ids(cases, {"a": 1, "b": 2})
        assert problems == []
        assert ids == {"a": 1, "b": 2, "new": 3}

        cd.apply_stable_ids(cases, ids)
        folders = {case.key: case.folder for case in cases}
        # Pre-existing cases keep their folder names byte-for-byte.
        assert folders["a"] == "CASE-01-a"
        assert folders["b"] == "CASE-02-b"
        # The new case is appended, not squeezed into the middle.
        assert folders["new"] == "CASE-03-new"

    def test_report_header_follows_the_stable_number(self):
        case = _case("a", "CASE-01-a", report="# CASE-01-a\n\nbody\n")
        cd.apply_stable_ids([case], {"a": 7})
        assert case.folder == "CASE-07-a"
        assert case.report.splitlines()[0] == "# CASE-07-a"
        assert "body" in case.report

    def test_duplicate_ids_are_reported(self):
        cases = [_case("a", "CASE-01-a"), _case("b", "CASE-01-b")]
        _, problems = cd.assign_stable_ids(cases, {"a": 1, "b": 1})
        assert problems and "duplicate stable_id 1" in problems[0]


class TestStableIdLockFile:
    def test_roundtrip(self, tmp_path: Path):
        path = tmp_path / "stable_ids.json"
        cd.save_stable_ids(path, {"b": 2, "a": 1})
        raw = json.loads(path.read_text(encoding="utf-8"))
        assert raw["schema"] == cd.STABLE_ID_SCHEMA
        assert list(raw["ids"]) == ["a", "b"]
        assert cd.load_stable_ids(path) == {"a": 1, "b": 2}

    def test_missing_or_corrupt_lock_is_empty(self, tmp_path: Path):
        assert cd.load_stable_ids(tmp_path / "absent.json") == {}
        broken = tmp_path / "broken.json"
        broken.write_text("{not json", encoding="utf-8")
        assert cd.load_stable_ids(broken) == {}

    def test_default_lock_path_is_repo_relative(self):
        path = cd.stable_ids_path({})
        assert path.is_absolute()
        assert path.name == "stable_ids.json"