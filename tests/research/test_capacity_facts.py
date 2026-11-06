"""AUD-23 capacity/allocation facts: source-text only, annotation only.

Pinned properties:

* constant array dimensions evaluate deterministically (``1 << 10``, hex,
  octal, sums) and an unknown dimension stays ``unresolved`` -- never guessed;
* the two field false positives are provably bounded from source text alone:
  ``rar5.c:2882`` by exact-width shift, ``7z.c:3869`` by a same-branch guard;
* injecting the index changes no lead location and no lead order, and the
  four confirmed cases keep ``exact_at_lead``;
* no index means ``unavailable``, never ``capacity_proven_bounded``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnagent.research.capacity_facts import (
    STATE_BOUNDED,
    STATE_UNRESOLVED,
    build_capacity_facts,
)

ROOT = Path(__file__).resolve().parents[2]
LIBARCHIVE_SRC = (
    ROOT / "artifacts" / "research" / "workspaces" / "9c761706c9164f488933"
    / "workspace" / "src"
)
RAR5 = "libarchive/archive_read_support_format_rar5.c"
SEVEN_ZIP = "libarchive/archive_read_support_format_7zip.c"


def _build(tmp_path: Path, name: str, source: str):
    (tmp_path / name).write_text(source, encoding="utf-8")
    return build_capacity_facts(tmp_path, [name])


def test_constant_dimensions_evaluate(tmp_path):
    index = _build(tmp_path, "dims.c", """
#define N (1 << 10)
uint8_t a[N];
uint8_t b[0x20];
uint8_t c[010];
uint8_t d[2 + 3];
uint8_t e[count];
int main(void) {
    return a[0] + b[3] + c[4] + d[1];
}
""")
    facts = index.files["dims.c"]
    caps = {item.name: (item.dims[0].value, item.dims[0].expr) for item in facts.arrays
            if item.name in {"a", "b", "c", "d", "e"}}
    assert caps["a"] == (1024, "N")
    assert caps["b"] == (32, "0x20")
    assert caps["c"] == (8, "010")
    assert caps["d"] == (5, "2 + 3")
    assert caps["e"][0] is None  # unknown symbol stays unresolved, never guessed


def test_rar5_quick_len_bounded_by_width():
    index = build_capacity_facts(LIBARCHIVE_SRC, [RAR5])
    verdict = index.classify_sink(
        file=RAR5, line=2882, subtype="array_index_read",
        field="table->quick_len[code]",
        function="libarchive.archive_read_support_format_rar5.decode_number",
    )
    assert verdict.state == STATE_BOUNDED
    assert verdict.evidence == "width_bound"
    assert verdict.capacity_value == 1024


def test_7zip_folder_index_bounded_by_branch_guard():
    index = build_capacity_facts(LIBARCHIVE_SRC, [SEVEN_ZIP])
    verdict = index.classify_sink(
        file=SEVEN_ZIP, line=3869, subtype="array_index_read",
        field="zip->si.ci.folders[zip->entry->folderIndex]",
        function="libarchive.archive_read_support_format_7zip.read_stream",
    )
    assert verdict.state == STATE_BOUNDED
    assert verdict.evidence == "explicit_comparison"
    assert "numFolders" in verdict.capacity_expr or "numFolders" in verdict.note


def test_strict_loop_bound_with_offset(tmp_path):
    """``for (i = -6; i < 0; i++) wbox[i + 6]``: strict bound is ``i <= -1``."""
    index = _build(tmp_path, "loop.c", """
int main(void) {
    int i;
    double wbox[6];
    for (i = -6; i < 0; i++) {
        wbox[i + 6] = 1.0;
    }
    return 0;
}
""")
    verdict = index.classify_sink(
        file="loop.c", line=6, subtype="array_index_write",
        field="wbox[i + 6]", function="main",
    )
    assert verdict.state == STATE_BOUNDED
    assert verdict.evidence == "explicit_comparison"


def test_unresolved_is_not_bounded(tmp_path):
    index = _build(tmp_path, "unknown.c", """
struct s { uint8_t *items; };
int pick(struct s *s, int i) { return s->items[i]; }
""")
    verdict = index.classify_sink(
        file="unknown.c", line=3, subtype="array_index_read",
        field="s->items[i]", function="pick",
    )
    assert verdict.state == STATE_UNRESOLVED


@pytest.mark.parametrize("case_id", [
    "ghostscript-44034",
    "ghostscript-44034-real-entry",
    "libmspack-2004-chmd",
    "vvdec-3.1.0-rbsp",
])
def test_annotation_keeps_leads_and_exact(case_id):
    aud22 = ROOT / "artifacts" / "taint_recall_2026-11-05" / "results_aud22" / f"{case_id}.json"
    aud23 = ROOT / "artifacts" / "taint_recall_2026-11-05" / "results_aud23" / f"{case_id}.json"
    if not aud23.exists():
        pytest.skip("AUD-23 results not generated")
    before = json.loads(aud22.read_text(encoding="utf-8"))
    after = json.loads(aud23.read_text(encoding="utf-8"))
    assert after["exact_at_lead"] is True
    assert after["path_count"] == before["path_count"]
    assert after["triage"]["lead_location_count"] == before["triage"]["lead_location_count"]
    old = [(lead["file"], lead["line"], lead["subtype"], lead["rank"])
           for lead in before["triage"]["leads"]]
    new = [(lead["file"], lead["line"], lead["subtype"], lead["rank"])
           for lead in after["triage"]["leads"]]
    assert new == old


def test_baseline_lead_set_and_states():
    aud22 = ROOT / "artifacts" / "taint_recall_2026-11-05" / "results_aud22" / (
        "libarchive-03b4260-baseline.json"
    )
    aud23 = ROOT / "artifacts" / "taint_recall_2026-11-05" / "results_aud23" / (
        "libarchive-03b4260-baseline.json"
    )
    if not aud23.exists():
        pytest.skip("AUD-23 results not generated")
    before = json.loads(aud22.read_text(encoding="utf-8"))
    after = json.loads(aud23.read_text(encoding="utf-8"))
    old = [(lead["file"], lead["line"], lead["subtype"], lead["rank"])
           for lead in before["triage"]["leads"]]
    new = [(lead["file"], lead["line"], lead["subtype"], lead["rank"])
           for lead in after["triage"]["leads"]]
    assert new == old
    assert len(new) == 369
    states = after["capacity"]["states"]
    assert sum(value for key, value in states.items() if key.startswith("capacity_")) == 369
    assert states[STATE_UNRESOLVED] > 0


def test_no_index_is_unavailable():
    from vulnagent.research.taint import TaintSummary
    from vulnagent.research.taint_triage import triage_taint_paths

    summary = TaintSummary(
        status="no_path", index_digest="i", taint_digest="d", reason="no_path",
    )
    report = triage_taint_paths(summary, capacity_index=None)
    assert report.capacity == {
        "status": "unavailable",
        "reason": "no_capacity_index",
        "annotated_lead_count": 0,
        "states": {},
        "evidence": {},
        "states_by_evidence": {},
        "facts": {},
    }
