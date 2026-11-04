"""AUD-15 T8: gate annotations are observable, never an override (A11).

The discovery side gained ``blocked_by_type_origin`` / ``harness_validated``
annotations (``harness_validity.gate_annotations``). This test pins the
invariant: the same harness-validity evidence produces the same keep/drop
decision and the same tri-state verdicts with or without the annotations.

Asserted failure criteria (not comments):

* a candidate the unannotated gate keeps is dropped (or vice versa) -> FAIL;
* ``normalize_harness_validity`` returns a different state/source/reasons for
  a record carrying the annotation keys -> FAIL;
* ``blocked_by_type_origin`` is true for anything but the PROVEN ``confused``
  state -> FAIL;
* a discovery decision path reads ``blocked_by_type_origin`` /
  ``harness_validated`` / ``gate_annotations`` -> FAIL.
"""

from __future__ import annotations

import ast
from pathlib import Path

from vulnagent.automation.harness_validity import (
    HARNESS_VALID,
    INPUT_REACH_NOT_REACHED_PROVEN,
    INPUT_REACH_REACHED,
    INPUT_REACH_UNDETERMINED,
    SMOKE_CRASH_ON_SEED,
    SMOKE_OK,
    TYPE_ORIGIN_CLEAN,
    TYPE_ORIGIN_CONFUSED,
    TYPE_ORIGIN_UNDETERMINED,
    HarnessValidity,
    attribute_crash,
    gate_annotations,
    normalize_harness_validity,
)

DISCOVERY = Path(__file__).parents[2] / "src" / "vulnagent" / "automation" / "discovery.py"

_CRASH_LOG = "AddressSanitizer: heap-buffer-overflow on address 0x602000000000"

_ANNOTATION_KEYS = {"blocked_by_type_origin", "harness_validated", "gate_annotations"}


def _validity(
    *,
    build_valid: bool = True,
    preconditions_ok: bool = True,
    input_reached_entry: bool = True,
    type_origin: str = TYPE_ORIGIN_CLEAN,
    input_reach_state: str = INPUT_REACH_REACHED,
    reasons: tuple[str, ...] = (),
) -> HarnessValidity:
    return HarnessValidity(
        build_valid=build_valid,
        preconditions_ok=preconditions_ok,
        input_reached_entry=input_reached_entry,
        type_origin=type_origin,
        reasons=reasons,
        input_reach_state=input_reach_state,
    )


#: (name, validity, smoke, bad_harness_diags, expected (keep/drop, attribution))
CASES = [
    (
        "valid_target_fault",
        _validity(),
        SMOKE_OK,
        (),
        ("keep", "target_fault"),
    ),
    (
        "type_origin_confused",
        # static_harness_validity sets preconditions_ok=False for a PROVEN
        # type confusion, so this mirrors the real evidence shape.
        _validity(preconditions_ok=False, type_origin=TYPE_ORIGIN_CONFUSED),
        SMOKE_OK,
        (),
        ("drop", "harness_invalid"),
    ),
    (
        "type_origin_undetermined",
        _validity(type_origin=TYPE_ORIGIN_UNDETERMINED),
        SMOKE_OK,
        (),
        ("keep", "precondition_unknown"),
    ),
    (
        "input_reach_undetermined",
        _validity(
            input_reached_entry=False,
            input_reach_state=INPUT_REACH_UNDETERMINED,
        ),
        SMOKE_OK,
        (),
        ("drop", "input_reach_undetermined"),
    ),
    (
        "input_reach_not_proven",
        _validity(
            input_reached_entry=False,
            input_reach_state=INPUT_REACH_NOT_REACHED_PROVEN,
        ),
        SMOKE_OK,
        (),
        ("drop", "harness_invalid"),
    ),
    (
        "smoke_crash_on_seed",
        _validity(),
        SMOKE_CRASH_ON_SEED,
        (),
        ("keep", "precondition_unknown"),
    ),
    (
        "harness_owned_diagnostics",
        _validity(),
        SMOKE_OK,
        ("harness.c:1:1: incompatible-pointer-types",),
        ("drop", "harness_invalid"),
    ),
]


def _raw_record(validity: HarnessValidity, smoke: str) -> dict:
    """The legacy discovery-side record: no annotation keys."""
    return {
        "build_valid": validity.build_valid,
        "preconditions_ok": validity.preconditions_ok,
        "input_reached_entry": validity.input_reached_entry,
        "input_reach_state": validity.input_reach_state,
        "type_origin": validity.type_origin,
        "smoke": smoke,
        "reasons": list(validity.reasons),
    }


def _validity_from_record(record: dict) -> HarnessValidity:
    """Rebuild the gate input from the legacy keys only.

    Annotation keys are deliberately NOT read, which is exactly how the
    production path consumes the record.
    """
    return HarnessValidity(
        build_valid=record["build_valid"],
        preconditions_ok=record["preconditions_ok"],
        input_reached_entry=record["input_reached_entry"],
        type_origin=record.get("type_origin", TYPE_ORIGIN_CLEAN),
        reasons=tuple(record.get("reasons", ())),
        input_reach_state=record.get("input_reach_state", ""),
    )


def _discovery_decision(
    validity: HarnessValidity,
    *,
    smoke: str,
    bad_harness_diags,
) -> tuple[str, str]:
    """Mirror the discovery keep/drop block (no annotation parameter)."""
    attribution = attribute_crash(
        crash_log=_CRASH_LOG, validity=validity, smoke=smoke)
    if bad_harness_diags:
        attribution = "harness_invalid"
    if attribution == "harness_invalid":
        return "drop", "harness_invalid"
    if (
        attribution == "precondition_unknown"
        and validity.input_reach == INPUT_REACH_UNDETERMINED
    ):
        return "drop", "input_reach_undetermined"
    return "keep", attribution


def test_annotations_do_not_change_keep_drop_or_verdicts() -> None:
    before: list[tuple[str, str]] = []
    after: list[tuple[str, str]] = []
    for _name, validity, smoke, diagnostics, expected in CASES:
        raw = _raw_record(validity, smoke)
        annotations = gate_annotations(validity, smoke=smoke)
        merged = {**raw, **annotations}

        # Adding the annotation keys to the record must not change the
        # tri-state projection (state / source / reasons).
        assert normalize_harness_validity(merged) == normalize_harness_validity(raw)

        before.append(
            _discovery_decision(
                _validity_from_record(raw),
                smoke=smoke,
                bad_harness_diags=diagnostics,
            )
        )
        after.append(
            _discovery_decision(
                _validity_from_record(merged),
                smoke=smoke,
                bad_harness_diags=diagnostics,
            )
        )

    assert after == before
    assert after == [expected for *_rest, expected in CASES]


def test_annotation_values_are_read_only_projections() -> None:
    for _name, validity, smoke, _diagnostics, _expected in CASES:
        annotations = gate_annotations(validity, smoke=smoke)
        raw = _raw_record(validity, smoke)
        state = normalize_harness_validity(raw)
        assert state is not None
        assert annotations == {
            "blocked_by_type_origin": (
                validity.type_origin == TYPE_ORIGIN_CONFUSED
            ),
            "harness_validated": state.state == HARNESS_VALID,
        }
        assert set(annotations) == {"blocked_by_type_origin", "harness_validated"}


def test_discovery_never_reads_gate_annotations_as_a_decision() -> None:
    tree = ast.parse(
        DISCOVERY.read_text(encoding="utf-8"), filename="discovery.py"
    )

    condition_nodes: set[int] = set()
    for node in ast.walk(tree):
        conditions = []
        if isinstance(node, (ast.If, ast.While)):
            conditions = [node.test]
        elif isinstance(
            node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)
        ):
            conditions = [
                condition
                for generator in node.generators
                for condition in generator.ifs
            ]
        for condition in conditions:
            for sub in ast.walk(condition):
                condition_nodes.add(id(sub))

    hits: list[str] = []
    for node in ast.walk(tree):
        if id(node) not in condition_nodes:
            continue
        name = ""
        if isinstance(node, ast.Name) and node.id in _ANNOTATION_KEYS:
            name = node.id
        elif isinstance(node, ast.Attribute) and node.attr in _ANNOTATION_KEYS:
            name = node.attr
        elif isinstance(node, ast.Constant) and node.value in _ANNOTATION_KEYS:
            name = str(node.value)
        if name:
            hits.append(f"discovery.py:{node.lineno}: condition reads {name}")
    assert hits == []
