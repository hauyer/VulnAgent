"""De-mechanization snapshot tests (route 2026-09-28).

The QuickJS CVE-2023-48183 blind discovery corpus must stay free of the
known trigger structure:

  * no ``eval``-in-arrow constructs feeding an iterator;
  * no class-inheritance + ``super()`` + ``for-in`` combination;
  * no complete GT trigger shape (class A {} class B extends A {
    constructor() { var g = (() => eval('this'))(); super();
    for (var k in g) {} } } new B();).

The R1 overlap template must live only in MechanismGuidedJSPolicy
(known_case_replay), and the blind hint router must never select it.
"""

from __future__ import annotations

import random

import pytest

from vulnagent.benchmark.risk_hint import select_policy_from_hints
from vulnagent.benchmark.runner import (
    GenericJavaScriptPolicy,
    MechanismGuidedJSPolicy,
    NeutralJSPolicy,
)

_GT_TRIGGER = (
    "class A {}\n"
    "class B extends A {\n"
    "  constructor() {\n"
    "    var g = (() => eval('this'))();\n"
    "    super();\n"
    "    for (var k in g) {}\n"
    "  }\n"
    "}\n"
    "new B();\n"
)


def _all_outputs(policy: object, count: int = 400) -> list[str]:
    rng = random.Random(7)
    out = policy.generate(rng, count)  # type: ignore[attr-defined]
    return [p.decode("utf-8", "replace") for p in out]


def test_neutral_source_has_no_eval_constructs() -> None:
    import inspect

    src = inspect.getsource(NeutralJSPolicy).lower()
    # The neutral policy must contain no eval('this') family at all.
    assert "eval('this')" not in src
    assert "eval(\"this\")" not in src
    assert "(() => eval" not in src


def test_neutral_source_has_no_inherit_super_forin_combination() -> None:
    import inspect

    src = inspect.getsource(NeutralJSPolicy)
    # If "extends" appears anywhere (it should not), it must not be combined
    # with super() + for-in.  Strongest form: no "extends" and no "super()".
    assert "extends" not in src
    assert "super(" not in src


def test_neutral_generated_corpus_free_of_trigger_structure() -> None:
    outputs = _all_outputs(NeutralJSPolicy(), count=2000)
    assert len(outputs) == 2000
    for program in outputs:
        assert "eval('this')" not in program
        assert 'eval("this")' not in program
        assert "extends" not in program
        assert "super()" not in program
        # A for-in over an eval result would be the trigger shape.
        assert "for (var k in g)" not in program
        assert "Object.keys(g" not in program


def test_neutral_corpus_is_parsable_shaped_and_varied() -> None:
    outputs = _all_outputs(NeutralJSPolicy(), count=1000)
    assert all(len(p) > 20 for p in outputs)
    assert len({p for p in outputs}) > 50, "corpus is not varied"


def test_mechanism_guided_keeps_r1_template() -> None:
    outputs = _all_outputs(MechanismGuidedJSPolicy(), count=200)
    # The replay track keeps the overlap template reachable for study.
    assert any("eval('this')" in p for p in outputs)
    assert any("extends" in p and "super()" in p for p in outputs)


def test_hint_router_never_selects_mechanism_guided() -> None:
    policy = select_policy_from_hints(
        [{"input_shape": "javascript_source", "entry_id": "input_parser"}]
    )
    assert isinstance(policy, NeutralJSPolicy)
    assert not isinstance(policy, MechanismGuidedJSPolicy)


def test_generic_alias_is_neutral() -> None:
    # Backwards-compatible name must point at the de-mechanized class.
    assert GenericJavaScriptPolicy is NeutralJSPolicy
    outputs = _all_outputs(GenericJavaScriptPolicy(), count=100)
    assert all("eval('this')" not in p for p in outputs)


def test_full_gt_trigger_still_fires_on_old_corpus_only() -> None:
    # Guard: the GT trigger itself still contains the banned shape, so the
    # assertions above are not vacuously true.
    assert "eval('this')" in _GT_TRIGGER
    assert "extends" in _GT_TRIGGER and "super()" in _GT_TRIGGER
    assert "for (var k in g)" in _GT_TRIGGER
