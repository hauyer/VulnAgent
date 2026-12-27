"""AUD-23/AUD-24 capacity/allocation facts: source-text only, annotation only.

Pinned properties:

* constant array dimensions evaluate deterministically (``1 << 10``, hex,
  octal, sums) and an unknown dimension stays ``unresolved`` -- never guessed;
* ``rar5.c:2882`` is bounded by exact-width shift;
* AUD-24: ``7z.c:3869`` is *not* bounded by a same-member-name comparison any
  more.  ``si->ci.numFolders`` and ``ci->numFolders`` only share the trailing
  field name; the alias layer must say ``alias_absent:member_name_only``;
* AUD-24 alias proof L1 (same-function binding), lockstep invariant B2,
  monotone remaining B1 and the one-level formal capacity summary C are each
  pinned by a positive and a negative fixture;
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
    STATE_VIOLATIBLE,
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


def test_define_after_leading_comment_resolves(tmp_path):
    """A ``#define`` below the license header is still a numeric fact (AUD-24)."""
    index = _build(tmp_path, "late_define.c", """/* license header */
#define UBUFF (64 * 1024)
uint8_t a[UBUFF];
int main(void) {
    return a[0];
}
""")
    facts = index.files["late_define.c"]
    assert facts.defines["UBUFF"] == 65536
    assert facts.arrays[0].dims[0].value == 65536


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


def test_7zip_folder_index_alias_is_not_proven():
    """AUD-24: trailing-member equality alone is not an alias proof."""
    index = build_capacity_facts(LIBARCHIVE_SRC, [SEVEN_ZIP])
    verdict = index.classify_sink(
        file=SEVEN_ZIP, line=3869, subtype="array_index_read",
        field="zip->si.ci.folders[zip->entry->folderIndex]",
        function="libarchive.archive_read_support_format_7zip.read_stream",
    )
    assert verdict.state == STATE_UNRESOLVED
    assert "alias_absent:member_name_only" in verdict.note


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


def test_alias_l1_same_function_binding(tmp_path):
    """``ci = &o->ci`` proves the guard and the allocation size are one object."""
    index = _build(tmp_path, "alias.c", """
struct inner { uint32_t n; uint8_t *items; };
struct outer { struct inner ci; };
int fill(struct outer *o) {
    struct inner *ci = &o->ci;
    uint32_t i;
    ci->items = malloc(ci->n);
    for (i = 0; i < o->ci.n; i++)
        ci->items[i] = 0;
    return 0;
}
""")
    verdict = index.classify_sink(
        file="alias.c", line=9, subtype="array_index_write",
        field="ci->items[i]", function="fill",
    )
    assert verdict.state == STATE_BOUNDED
    assert "alias:L1" in verdict.note


def test_alias_member_name_only_is_not_bounded(tmp_path):
    """Two different roots that share the trailing field name stay unresolved."""
    index = _build(tmp_path, "same_name.c", """
struct a { uint32_t n; uint8_t *items; };
struct b { uint32_t n; };
int fill(struct a *pa, struct b *pb) {
    uint32_t i;
    pa->items = malloc(pa->n);
    pb->n = 8;
    for (i = 0; i < pb->n; i++)
        pa->items[i] = 0;
    return 0;
}
""")
    verdict = index.classify_sink(
        file="same_name.c", line=9, subtype="array_index_write",
        field="pa->items[i]", function="fill",
    )
    assert verdict.state == STATE_UNRESOLVED
    assert "alias_absent:member_name_only" in verdict.note


def test_lockstep_b2_bounds_cursor_copy(tmp_path):
    """``np = entry_names`` + ``nb = ll`` with paired ``+= b`` / ``-= b``."""
    index = _build(tmp_path, "lockstep.c", """
void fill(uint8_t *src, uint32_t ll) {
    uint8_t *entry_names = malloc(ll);
    uint8_t *np = entry_names;
    uint32_t nb = ll;
    while (nb) {
        uint32_t b;
        if (nb > 1024) b = 1024; else b = nb;
        memcpy(np, src, b);
        np += b;
        nb -= b;
    }
}
""")
    verdict = index.classify_sink(
        file="lockstep.c", line=9, subtype="memcpy_dst",
        field="np", function="fill",
    )
    assert verdict.state == STATE_BOUNDED
    assert "invariant:B2" in verdict.note


def test_lockstep_b2_breaks_when_remaining_is_rebound(tmp_path):
    """A second ``r = ...`` breaks the paired invariant."""
    index = _build(tmp_path, "broken.c", """
void fill(uint8_t *src, uint32_t ll) {
    uint8_t *p = malloc(ll);
    uint32_t r = ll;
    r = 3;
    memcpy(p, src, r);
    p += r;
    r -= r;
}
""")
    verdict = index.classify_sink(
        file="broken.c", line=6, subtype="memcpy_dst",
        field="p", function="fill",
    )
    assert verdict.state == STATE_UNRESOLVED


def test_monotone_b1_remaining(tmp_path):
    """``r = CAP`` followed only by ``r -= k`` keeps ``r <= CAP``."""
    index = _build(tmp_path, "monotone.c", """
void fill(uint8_t *src, uint32_t n) {
    uint8_t *p = malloc(n);
    uint32_t r = n;
    r -= 1;
    memcpy(p, src, r);
}
""")
    verdict = index.classify_sink(
        file="monotone.c", line=6, subtype="memcpy_dst",
        field="p", function="fill",
    )
    assert verdict.state == STATE_BOUNDED
    assert "invariant:B1" in verdict.note


def test_param_summary_c1_carries_callsite_capacity(tmp_path):
    """``circular_memcpy``'s ``dst`` gets ``linear_buf[4]`` from its call site."""
    index = _build(tmp_path, "param.c", """
static void circ(uint8_t *dst, const uint8_t *window, int64_t mask,
                 int64_t start, int64_t end) {
    uint32_t len = (uint32_t)(end - start);
    memcpy(dst, &window[start & mask], len);
}
void caller(const uint8_t *window, int64_t mask, int64_t offset) {
    uint8_t linear_buf[4];
    circ(linear_buf, window, mask, offset, offset + 4);
}
""")
    verdict = index.classify_sink(
        file="param.c", line=5, subtype="memcpy_dst",
        field="dst", function="circ",
    )
    assert verdict.state == STATE_BOUNDED
    assert "param_summary:C1" in verdict.note
    assert verdict.capacity_value == 4


def test_param_summary_missing_call_sites(tmp_path):
    """No same-file call site: the summary must say it is unavailable."""
    index = _build(tmp_path, "no_call.c", """
static void circ(uint8_t *dst, const uint8_t *window, uint32_t len) {
    memcpy(dst, window, len);
}
""")
    verdict = index.classify_sink(
        file="no_call.c", line=3, subtype="memcpy_dst",
        field="dst", function="circ",
    )
    assert verdict.state == STATE_UNRESOLVED
    assert "param_summary_unavailable" in verdict.note


def test_aud25_keeps_lead_set_and_exact():
    """AUD-25 adds facts only: same leads, same order, 4/4 exact untouched."""
    aud24 = ROOT / "artifacts" / "taint_recall_2026-11-05" / "results_aud24"
    aud25 = ROOT / "artifacts" / "taint_recall_2026-11-05" / "results_aud25"
    baseline = "libarchive-03b4260-baseline.json"
    if not (aud24 / baseline).exists() or not (aud25 / baseline).exists():
        pytest.skip("AUD-24/AUD-25 results not generated")
    before = json.loads((aud24 / baseline).read_text(encoding="utf-8"))
    after = json.loads((aud25 / baseline).read_text(encoding="utf-8"))
    old = [(lead["file"], lead["line"], lead["subtype"], lead["rank"])
           for lead in before["triage"]["leads"]]
    new = [(lead["file"], lead["line"], lead["subtype"], lead["rank"])
           for lead in after["triage"]["leads"]]
    assert new == old
    assert len(new) == 369
    assert after["capacity"]["states"][STATE_VIOLATIBLE] == 0
    for case_id in (
        "ghostscript-44034", "ghostscript-44034-real-entry",
        "libmspack-2004-chmd", "vvdec-3.1.0-rbsp",
    ):
        path = aud25 / f"{case_id}.json"
        if not path.exists():
            continue
        assert json.loads(path.read_text(encoding="utf-8"))["exact_at_lead"] is True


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


# ---------------------------------------------------------------------------
# AUD-25 T1: structured condition facts + explicit non-registration reasons
# ---------------------------------------------------------------------------

def test_condition_polarity_conjunct_and_loop_head(tmp_path):
    index = _build(tmp_path, "cond.c", """
int arr[8];
void f(int v) {
    if (v >= 8) return;
    if (v < 8 && v >= 0) {
        arr[v] = 1;
    }
    for (int i = 0; i < 8; i++) arr[i] = 2;
}
""")
    facts = index.files["cond.c"]
    by_polarity = {}
    for guard in facts.guards:
        by_polarity.setdefault(guard.polarity, []).append(guard)
    assert len(by_polarity["escape"]) == 1
    assert by_polarity["escape"][0].dominance_scope == "function"
    assert by_polarity["escape"][0].source == "if"
    conjuncts = by_polarity["inside_branch"]
    assert [item.conjunct_index for item in conjuncts] == [1, 2]
    assert all(item.conjunct_total == 2 for item in conjuncts)
    loop = by_polarity["loop_head"]
    assert len(loop) == 1
    assert loop[0].source == "loop"
    counts = index.counts()["condition_facts"]
    assert counts["escape"] == 1 and counts["loop_head"] == 1
    assert sum(value for value in counts.values()) == len(facts.guards)


def test_disjunction_goto_else_complex_are_unregistered(tmp_path):
    index = _build(tmp_path, "skip.c", """
int arr[8];
int check(int v);
void f(int v) {
    if (v < 8 || v > 0) return;
    if (v >= 8) goto fail;
    if (v < 8) { arr[v] = 1; } else { arr[v] = 2; }
    if (check(v)) return;
fail:
    return;
}
""")
    reasons = {item.reason for item in index.files["skip.c"].unregistered}
    assert {"disjunction", "goto_escape", "else_branch", "complex_condition"} <= reasons
    counts = index.counts()["unregistered_conditions"]
    assert counts["disjunction"] >= 1 and counts["goto_escape"] >= 1
    # No guard may be attributed to the ``goto`` or ``||`` conditions.
    assert all("v < 8 || v > 0" not in item.bound_text for item in index.files["skip.c"].guards)
    assert all(item.polarity != "escape" or item.source == "if"
               for item in index.files["skip.c"].guards)


# ---------------------------------------------------------------------------
# AUD-25 T2: lexical block dominance (and its executable counterexamples)
# ---------------------------------------------------------------------------

def test_inside_guard_does_not_leak_into_else(tmp_path):
    index = _build(tmp_path, "else.c", """
int arr[4];
void f(int v) {
    if (v < 4) {
        arr[v] = 1;
    } else {
        arr[v] = 2;
    }
}
""")
    then_verdict = index.classify_sink(
        file="else.c", line=5, subtype="array_index_write",
        field="arr[v]", function="f",
    )
    else_verdict = index.classify_sink(
        file="else.c", line=7, subtype="array_index_write",
        field="arr[v]", function="f",
    )
    assert then_verdict.state == STATE_BOUNDED
    assert else_verdict.state == STATE_UNRESOLVED
    assert "index_unbounded" in else_verdict.note


def test_break_guard_scope_is_loop_body_only(tmp_path):
    index = _build(tmp_path, "break.c", """
int arr[4];
void f(int v) {
    while (v > 0) {
        if (v >= 4) break;
        arr[v] = 1;
    }
    arr[v] = 2;
}
""")
    inside = index.classify_sink(
        file="break.c", line=6, subtype="array_index_write",
        field="arr[v]", function="f",
    )
    outside = index.classify_sink(
        file="break.c", line=8, subtype="array_index_write",
        field="arr[v]", function="f",
    )
    assert inside.state == STATE_BOUNDED
    guard = next(item for item in index.files["break.c"].guards
                 if item.polarity == "escape")
    assert guard.dominance_scope == "loop"
    assert outside.state == STATE_UNRESOLVED


# ---------------------------------------------------------------------------
# AUD-25 T3: object identity through plain binding chains
# ---------------------------------------------------------------------------

def test_alias_l3_multi_hop_binding_chain(tmp_path):
    index = _build(tmp_path, "chain.c", """
void fill(void) {
    uint8_t *base = malloc(4);
    uint8_t *p = base;
    uint8_t *q = p;
    for (uint32_t i = 0; i < 4; i++) q[i] = 0;
}
""")
    verdict = index.classify_sink(
        file="chain.c", line=6, subtype="array_index_write",
        field="q[i]", function="fill",
    )
    assert verdict.state == STATE_BOUNDED
    assert "alias:L3(depth=2" in verdict.note


def test_alias_l3_rebound_variable_is_not_proven(tmp_path):
    index = _build(tmp_path, "rebound.c", """
void fill(uint8_t *other) {
    uint8_t *base = malloc(4);
    uint8_t *q = base;
    q = other;
    q[0] = 0;
}
""")
    verdict = index.classify_sink(
        file="rebound.c", line=6, subtype="array_index_write",
        field="q[0]", function="fill",
    )
    assert verdict.state == STATE_UNRESOLVED
    assert "no_capacity_fact_for_container" in verdict.note


# ---------------------------------------------------------------------------
# AUD-25 T4: multi-call-site parameter capacity summary
# ---------------------------------------------------------------------------

def test_param_summary_min_across_numeric_sites(tmp_path):
    index = _build(tmp_path, "min.c", """
static void copy(uint8_t *dst, const uint8_t *src) {
    memcpy(dst, src, 4);
}
static void one(void) { uint8_t a[4]; uint8_t s[4]; copy(a, s); }
static void two(void) { uint8_t b[8]; uint8_t s[8]; copy(b, s); }
""")
    verdict = index.classify_sink(
        file="min.c", line=3, subtype="memcpy_dst",
        field="dst", function="copy",
    )
    assert verdict.state == STATE_BOUNDED
    assert verdict.capacity_value == 4
    assert "param_summary:C1min" in verdict.note
    assert "values=4,8" in verdict.note


def test_param_summary_mixed_symbol_and_value_is_rejected(tmp_path):
    index = _build(tmp_path, "mixed.c", """
struct g { uint8_t *buf; };
static void copy(uint8_t *dst, const uint8_t *src) {
    memcpy(dst, src, 4);
}
static void one(uint32_t n) { struct g x; x.buf = malloc(n); copy(x.buf, 0); }
static void two(void) { uint8_t a[4]; copy(a, 0); }
""")
    verdict = index.classify_sink(
        file="mixed.c", line=4, subtype="memcpy_dst",
        field="dst", function="copy",
    )
    assert verdict.state == STATE_UNRESOLVED
    assert "param_summary_conflict:mixed_symbol_and_value" in verdict.note


def test_param_summary_constant_offset_reduces_capacity(tmp_path):
    index = _build(tmp_path, "offset.c", """
static void copy(uint8_t *dst, const uint8_t *src) {
    memcpy(dst, src, 2);
}
static void one(void) { uint8_t a[4]; copy(a + 2, 0); }
""")
    verdict = index.classify_sink(
        file="offset.c", line=3, subtype="memcpy_dst",
        field="dst", function="copy",
    )
    assert verdict.state == STATE_BOUNDED
    assert verdict.capacity_value == 2
