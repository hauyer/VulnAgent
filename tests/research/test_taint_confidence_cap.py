"""AUD-15 E2: ``type_origin=undetermined`` CAPS taint confidence at ``low``.

The cap is ``confidence = min(original, low)``: it can only lower a value, and
an already-``unknown`` value stays unknown (raising it to ``low`` would be an
upgrade). The annotation keeps its status and path; nothing here turns
``undetermined`` into ``ok``/``no_path`` or touches a confirmation block.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from vulnagent.automation.discovery import _taint_context_for_location
from vulnagent.automation.harness_validity import (
    SMOKE_OK,
    TAINT_CONFIDENCE_ORDER,
    TYPE_ORIGIN_CLEAN,
    TYPE_ORIGIN_CONFUSED,
    TYPE_ORIGIN_UNDETERMINED,
    HarnessValidity,
    cap_taint_confidence,
    gate_annotations,
)
from vulnagent.research.program_index import index_from_ingest_and_map
from vulnagent.research.program_model import ProgramModelProvider

_ORDER = {name: rank for rank, name in enumerate(TAINT_CONFIDENCE_ORDER)}

# ``free(p); p->len = x`` -> one use_after_free path with confidence "medium".
_FLOW = """\
#include <stdlib.h>
#include <stdint.h>
typedef struct { int len; uint8_t buf[16]; } ctx_t;
void consume(ctx_t *p, int x) {
  free(p);
  p->len = x;
}
void entry(ctx_t *p, int x) {
  consume(p, x);
}
"""

_FREE_LINE = 5


async def _index(tmp_path: Path, name: str):
    root = tmp_path / name / "src"
    root.mkdir(parents=True)
    (root / "lib.c").write_text(_FLOW, encoding="utf-8")
    pm = await ProgramModelProvider(token_budget=4000).build(root)
    entry = pm.symbol("entry")
    assert entry is not None
    pm = replace(pm, entry_points=({"name": entry.qualified_name},))
    return index_from_ingest_and_map(None, pm)


def _validity(**overrides) -> HarnessValidity:
    fields = {
        "build_valid": True,
        "preconditions_ok": True,
        "input_reached_entry": True,
        "type_origin": TYPE_ORIGIN_UNDETERMINED,
    }
    fields.update(overrides)
    return HarnessValidity(**fields)


def test_undetermined_caps_at_low_and_never_raises() -> None:
    for original in TAINT_CONFIDENCE_ORDER:
        capped = cap_taint_confidence(
            original, type_origin=TYPE_ORIGIN_UNDETERMINED,
        )
        # min(): the result can never rank ABOVE the input.
        assert _ORDER[capped] <= _ORDER[original]

    assert cap_taint_confidence(
        "high", type_origin=TYPE_ORIGIN_UNDETERMINED,
    ) == "low"
    assert cap_taint_confidence(
        "medium", type_origin=TYPE_ORIGIN_UNDETERMINED,
    ) == "low"
    assert cap_taint_confidence(
        "low", type_origin=TYPE_ORIGIN_UNDETERMINED,
    ) == "low"
    # ``unknown`` is the floor: capping must not promote it to ``low``.
    assert cap_taint_confidence(
        "unknown", type_origin=TYPE_ORIGIN_UNDETERMINED,
    ) == "unknown"


def test_only_undetermined_caps_other_type_origins_are_unchanged() -> None:
    for origin in ("", TYPE_ORIGIN_CLEAN, TYPE_ORIGIN_CONFUSED):
        for original in TAINT_CONFIDENCE_ORDER:
            assert cap_taint_confidence(
                original,
                type_origin=origin,
                harness_validated=True,
            ) == original


async def test_candidate_annotation_confidence_is_capped_only(
    tmp_path: Path,
) -> None:
    index = await _index(tmp_path, "e2-context")
    summary = index.taint
    assert summary is not None
    assert summary.status == "path_found"

    plain = _taint_context_for_location(
        summary, file="lib.c", line=_FREE_LINE,
    )
    assert plain is not None
    assert plain["confidence"] == "medium"
    assert plain["taint_status"] == "path_found"

    capped = _taint_context_for_location(
        summary, file="lib.c", line=_FREE_LINE,
        type_origin=TYPE_ORIGIN_UNDETERMINED,
    )
    assert capped is not None
    assert capped["confidence"] == "low"
    # Only the confidence changed: the same path/status/tier/subtype remain.
    assert capped == {**plain, "confidence": "low"}
    assert capped["taint_status"] == "path_found"
    assert capped["taint_status"] != "no_path"
    # The shared summary itself is untouched by the annotation cap.
    assert summary.status == "path_found"


def test_cap_leaves_the_gate_projection_and_blocking_unchanged() -> None:
    undetermined = _validity()
    confused = _validity(type_origin=TYPE_ORIGIN_CONFUSED)

    before_undetermined = gate_annotations(undetermined, smoke=SMOKE_OK)
    before_confused = gate_annotations(confused, smoke=SMOKE_OK)
    # ``undetermined`` is missing information, not a proven block; the cap
    # must not relabel it as blocked or as valid.
    assert before_undetermined == {
        "blocked_by_type_origin": False,
        "harness_validated": False,
    }
    assert before_confused["blocked_by_type_origin"] is True

    for original in TAINT_CONFIDENCE_ORDER:
        assert isinstance(
            cap_taint_confidence(original, type_origin=TYPE_ORIGIN_UNDETERMINED),
            str,
        )
    assert gate_annotations(undetermined, smoke=SMOKE_OK) == before_undetermined
    assert gate_annotations(confused, smoke=SMOKE_OK) == before_confused


def test_unvalidated_harness_caps_at_low_and_never_raises() -> None:
    for original in TAINT_CONFIDENCE_ORDER:
        capped = cap_taint_confidence(
            original,
            type_origin=TYPE_ORIGIN_CLEAN,
            harness_validated=False,
        )
        # min(): the result can never rank ABOVE the input.
        assert _ORDER[capped] <= _ORDER[original]

    assert cap_taint_confidence(
        "high", type_origin=TYPE_ORIGIN_CLEAN, harness_validated=False,
    ) == "low"
    assert cap_taint_confidence(
        "medium", type_origin=TYPE_ORIGIN_CLEAN, harness_validated=False,
    ) == "low"
    assert cap_taint_confidence(
        "low", type_origin=TYPE_ORIGIN_CLEAN, harness_validated=False,
    ) == "low"
    assert cap_taint_confidence(
        "unknown", type_origin=TYPE_ORIGIN_CLEAN, harness_validated=False,
    ) == "unknown"


def test_e2_and_e3_are_independent_caps() -> None:
    # Each condition alone reaches the cap; neither depends on the other.
    assert cap_taint_confidence(
        "high", type_origin=TYPE_ORIGIN_UNDETERMINED, harness_validated=True,
    ) == "low"
    assert cap_taint_confidence(
        "high", type_origin=TYPE_ORIGIN_CLEAN, harness_validated=False,
    ) == "low"
    assert cap_taint_confidence(
        "high", type_origin=TYPE_ORIGIN_UNDETERMINED, harness_validated=False,
    ) == "low"
    # Neither condition present: the value is untouched.
    assert cap_taint_confidence(
        "high", type_origin=TYPE_ORIGIN_CLEAN, harness_validated=True,
    ) == "high"


async def test_candidate_annotation_confidence_is_capped_by_unvalidated_harness(
    tmp_path: Path,
) -> None:
    index = await _index(tmp_path, "e3-context")
    summary = index.taint
    assert summary is not None

    plain = _taint_context_for_location(summary, file="lib.c", line=_FREE_LINE)
    assert plain is not None
    assert plain["confidence"] == "medium"
    assert plain["taint_status"] == "path_found"

    capped = _taint_context_for_location(
        summary, file="lib.c", line=_FREE_LINE,
        type_origin=TYPE_ORIGIN_CLEAN,
        harness_validated=False,
    )
    assert capped is not None
    assert capped["confidence"] == "low"
    # Only the confidence changed; the lead/status is not demoted to no_path.
    assert capped == {**plain, "confidence": "low"}
    assert capped["taint_status"] == "path_found"

    annotations = gate_annotations(
        _validity(
            type_origin=TYPE_ORIGIN_CLEAN,
            input_reached_entry=False,
        ),
        smoke=SMOKE_OK,
    )
    # An unvalidated harness is still not a type-origin block; the cap does
    # not touch the blocking projection.
    assert annotations == {
        "blocked_by_type_origin": False,
        "harness_validated": False,
    }
    assert summary.status == "path_found"
