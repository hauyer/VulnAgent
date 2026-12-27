"""WP4: inputs generated from a recipe, selected from observations.

Pins the closed-loop semantics:
* boundary generators (capacity C-1/C/C+1, empty/minimal/maximal, signed
  integer edges, free sequence);
* provenance records source / parent hash / recipe;
* with no prior observation the first input is a planned sequence, never
  feedback-driven;
* a prior observation that reports the call site reached without a fault
  causes the next input to advance to the next edge — feedback-driven;
* the Critic rebuts an untested hypothesis and proposes the cheapest
  experiment that still passes the gate.
"""

from __future__ import annotations

import pytest

from vulnagent.research.input_recipe import (
    InputRecipe,
    InputSource,
    Observation,
    capacity_boundaries,
    critic_refute,
    empty_minimal_maximal,
    free_sequence,
    hash_bytes,
    integer_signed_boundaries,
    materialize,
    select_next_input,
)


def _recipe(cap: int = 16) -> InputRecipe:
    edges = capacity_boundaries(cap)
    return InputRecipe(
        recipe_id="r-cap",
        structure={"body": "variable"},
        length_partitions=edges,
        target_predicate="length within capacity",
        change_reason="walk capacity edges",
    )


class TestBoundaryGenerators:
    def test_capacity_edges(self) -> None:
        assert capacity_boundaries(16) == (15, 16, 17)

    def test_empty_minimal_maximal(self) -> None:
        assert empty_minimal_maximal(1024) == (0, 1, 1024)

    def test_signed_integer_edges(self) -> None:
        vals = integer_signed_boundaries(8)
        assert vals[0] == -128 and vals[-1] == 127

    def test_free_sequence(self) -> None:
        assert free_sequence() == ("use->free", "free->use")

    def test_rejects_invalid_or_unbounded_dimensions(self) -> None:
        with pytest.raises(ValueError, match="capacity"):
            capacity_boundaries(0)
        with pytest.raises(ValueError, match="capacity"):
            capacity_boundaries(True)
        with pytest.raises(ValueError, match="max_len"):
            empty_minimal_maximal(-1)
        with pytest.raises(ValueError, match="integer width"):
            integer_signed_boundaries(129)


class TestMaterialize:
    def test_input_length_and_hash(self) -> None:
        data = materialize(_recipe(), length=17)
        assert len(data) == 17
        assert hash_bytes(data)

    def test_rejects_unbounded_or_malformed_recipe_inputs(self) -> None:
        recipe = _recipe()
        assert materialize(recipe, length=0) == b""
        with pytest.raises(ValueError, match="non-negative"):
            materialize(recipe, length=-1)
        with pytest.raises(TypeError, match="integer"):
            materialize(recipe, length=True)
        with pytest.raises(ValueError, match="exceeds"):
            materialize(recipe, length=1024 * 1024 + 1)
        with pytest.raises(ValueError, match="non-empty bytes"):
            materialize(recipe, length=8, fill=b"")

    def test_rejects_unencodable_or_incomplete_integer_recipe(self) -> None:
        overflow = InputRecipe(
            recipe_id="r-overflow",
            variable_ranges={"size": (0, 2**31)},
            field_offsets={"size": 0},
        )
        with pytest.raises(ValueError, match="signed 32-bit"):
            materialize(overflow, length=8)
        with pytest.raises(ValueError, match="signed 32-bit"):
            materialize(overflow, length=0)

        invalid_lower_bound = InputRecipe(
            recipe_id="r-invalid-lower-bound",
            variable_ranges={"size": (-2**31 - 1, 0)},
            field_offsets={"size": 0},
        )
        with pytest.raises(ValueError, match="signed 32-bit"):
            materialize(invalid_lower_bound, length=8)

        missing_offset = InputRecipe(
            recipe_id="r-missing-offset",
            variable_ranges={"size": (0, 8)},
        )
        with pytest.raises(ValueError, match="offset is missing"):
            materialize(missing_offset, length=8)

    def test_provenance_recipe_source(self) -> None:
        from vulnagent.research.input_recipe import InputProvenance

        data = materialize(_recipe(), length=15)
        prov = InputProvenance(
            source=InputSource.RECIPE, content_hash=hash_bytes(data),
            recipe_id="r-cap",
        )
        assert prov.source is InputSource.RECIPE
        assert prov.parent_hash is None

    def test_provenance_chain_parent(self) -> None:
        from vulnagent.research.input_recipe import InputProvenance

        first = materialize(_recipe(), length=15)
        second = materialize(_recipe(), length=16)
        prov = InputProvenance(
            source=InputSource.PREV_MUTATION,
            content_hash=hash_bytes(second),
            parent_hash=hash_bytes(first),
            generation_params={"edge": "C"},
        )
        assert prov.parent_hash == hash_bytes(first)


class TestFeedbackSelection:
    def test_rejects_empty_and_unbounded_feedback_partitions(self) -> None:
        with pytest.raises(ValueError, match="non-empty"):
            select_next_input(_recipe(), None, lengths=())
        with pytest.raises(ValueError, match="integers"):
            select_next_input(_recipe(), None, lengths=(False, 16, 17))
        with pytest.raises(ValueError, match="non-empty"):
            critic_refute("h", [], candidates=())

    def test_first_input_is_planned_not_feedback(self) -> None:
        decision = select_next_input(
            _recipe(), None, lengths=capacity_boundaries(16)
        )
        assert decision.mode == "planned_sequence"
        assert decision.length == 15

    def test_second_input_advances_from_observation(self) -> None:
        """The second input must be caused by the first observation:
        call site reached, no fault -> advance to the next edge."""
        prior = Observation(
            input_hash="h1", entry_reached=True, callsite_reached=True,
            predicate=False, coverage_delta=12, exit_code=0,
        )
        decision = select_next_input(
            _recipe(), prior, lengths=capacity_boundaries(16)
        )
        assert decision.mode == "feedback_driven"
        assert decision.length == 16
        assert decision.parent_hash == "h1"
        assert "predicate_false" in decision.justification

    def test_fault_observed_repeats_edge(self) -> None:
        prior = Observation(
            input_hash="h1", entry_reached=True, callsite_reached=True,
            predicate=True, fault_signature="heap-buffer-overflow",
        )
        decision = select_next_input(
            _recipe(), prior, lengths=capacity_boundaries(16)
        )
        assert decision.mode == "feedback_driven"
        assert "fault" in decision.justification


class TestCritic:
    def test_critic_rebuts_untested_hypothesis(self) -> None:
        verdict = critic_refute(
            "h-1", [], candidates=capacity_boundaries(16)
        )
        assert verdict.challenged is True
        assert verdict.gate_status == "ready"

    def test_critic_cheapest_experiment_when_not_reached(self) -> None:
        obs = Observation(
            input_hash="h1", entry_reached=True, callsite_reached=False
        )
        verdict = critic_refute(
            "h-1", [obs], candidates=capacity_boundaries(16)
        )
        assert verdict.challenged is True
        assert verdict.cheapest_experiment["length"] == 15

    def test_critic_accepts_fault(self) -> None:
        obs = Observation(
            input_hash="h1", callsite_reached=True,
            fault_signature="heap-buffer-overflow",
        )
        verdict = critic_refute(
            "h-1", [obs], candidates=capacity_boundaries(16)
        )
        assert verdict.challenged is False


class TestClosedLoopThreeRounds:
    """P1-A: prove that round N+1 is CAUSED by round N's observation.

    The chain must be: Observation -> Decision -> materialized input -> new
    Observation, for at least three rounds. Each input records its length,
    content hash, parent hash and the justification that drove the change.
    """

    def test_three_rounds_are_causally_linked(self) -> None:
        recipe = InputRecipe(
            recipe_id="r-cap",
            length_partitions=(15, 16, 17),
            required_syntax=(b"{".decode(),),
            variable_ranges={"len": (0, 20)},
            field_offsets={"len": 0},
            target_predicate="walk capacity edges",
        )
        lengths = recipe.length_partitions

        # Round 1: no prior observation -> planned first edge.
        data1, prov1, d1 = next(iter(
            _materialize_chain(recipe, lengths, prior=None)
        ))
        assert d1.mode == "planned_sequence"
        assert d1.length == 15
        assert len(data1) == 15
        assert prov1.parent_hash is None
        assert prov1.recipe_id == "r-cap"

        # Round 2: round 1 reached the callsite but predicate False -> advance.
        obs1 = Observation(
            input_hash=prov1.content_hash, input_length=d1.length,
            entry_reached=True, callsite_reached=True, predicate=False,
            coverage_delta=5,
        )
        data2, prov2, d2 = _run_one(recipe, lengths, obs1)
        assert d2.mode == "feedback_driven"
        assert d2.length == 16
        assert prov2.parent_hash == prov1.content_hash
        assert "predicate_false" in d2.justification

        # Round 3: round 2 raised coverage without a fault -> advance again.
        obs2 = Observation(
            input_hash=prov2.content_hash, input_length=d2.length,
            entry_reached=True, callsite_reached=True, predicate=False,
            coverage_delta=9,
        )
        data3, prov3, d3 = _run_one(recipe, lengths, obs2)
        assert d3.mode == "feedback_driven"
        assert d3.length == 17
        assert prov3.parent_hash == prov2.content_hash
        # The three inputs are distinct and chained.
        assert prov1.content_hash != prov2.content_hash != prov3.content_hash

    def test_materialize_honors_required_syntax_and_range(self) -> None:
        recipe = InputRecipe(
            recipe_id="r-syntax",
            required_syntax=("{",),
            variable_ranges={"n": (0, 1024)},
            field_offsets={"n": 4},
        )
        data = materialize(recipe, length=24)
        # Required syntax token is placed up front (offset 0).
        assert data[0:1] == b"{"
        # Range edge 1024 = 0x400 encoded little-endian at offset 4.
        assert data[4:8] == (1024).to_bytes(4, "little", signed=True)
        # The input is padded to the requested length.
        assert len(data) == 24

    def test_three_round_trace_round_trips_through_json(self) -> None:
        """P1-A acceptance: the Observation->Decision->Input chain is a durable,
        JSON-readable trace -- each round points at the prior input via
        parent_hash, and the whole thing serializes/parses back."""
        import json
        from dataclasses import asdict

        recipe = InputRecipe(
            recipe_id="r-cap-trace",
            length_partitions=(15, 16, 17),
            target_predicate="walk capacity edges",
        )
        lengths = recipe.length_partitions
        trace: list[dict] = []
        prior = None
        prev_hash: str | None = None
        for round_no in range(3):
            data, prov, decision = _run_one(recipe, lengths, prior)
            obs = Observation(
                input_hash=prov.content_hash, input_length=decision.length,
                entry_reached=True, callsite_reached=True, predicate=False,
                coverage_delta=5 * (round_no + 1),
            )
            trace.append({
                "round": round_no + 1,
                "input_hash": prov.content_hash,
                "parent_hash": prov.parent_hash,
                "mode": decision.mode,
                "length": decision.length,
                "observation": asdict(obs),
            })
            prior = obs

        # Round 1 has no parent; rounds 2..3 chain to the previous input.
        assert trace[0]["parent_hash"] is None
        assert trace[1]["parent_hash"] == trace[0]["input_hash"]
        assert trace[2]["parent_hash"] == trace[1]["input_hash"]
        # Durable JSON round-trip.
        blob = json.dumps(trace)
        restored = json.loads(blob)
        assert restored[2]["parent_hash"] == restored[1]["input_hash"]
        assert restored[0]["observation"]["entry_reached"] is True
        assert [r["length"] for r in restored] == [15, 16, 17]


def _run_one(recipe, lengths, prior):
    from vulnagent.research.input_recipe import select_next_input
    decision = select_next_input(recipe, prior, lengths=lengths)
    data = materialize(recipe, length=decision.length)
    prov = type("P", (), {})()
    return data, _prov(recipe, decision, data), decision


def _prov(recipe, decision, data):
    from vulnagent.research.input_recipe import InputProvenance, InputSource, hash_bytes
    return InputProvenance(
        source=InputSource.RECIPE,
        content_hash=hash_bytes(data),
        parent_hash=decision.parent_hash,
        generation_params={"length": decision.length, "mode": decision.mode},
        recipe_id=recipe.recipe_id,
    )


def _materialize_chain(recipe, lengths, prior):
    from vulnagent.research.input_recipe import select_next_input
    decision = select_next_input(recipe, prior, lengths=lengths)
    data = materialize(recipe, length=decision.length)
    yield data, _prov(recipe, decision, data), decision


def test_experiment_spec_materializes_explicit_json_capacity_boundaries() -> None:
    import json
    from vulnagent.research.experiment_spec import build_experiment_spec
    from vulnagent.research.hypothesis import Hypothesis
    from vulnagent.research.input_recipe import (
        materialize_experiment_inputs,
        parse_json_capacity_condition,
    )

    conditions = "json_field=data; capacity=16; length_unit=utf8_bytes"
    recipe = parse_json_capacity_condition(conditions)
    assert recipe is not None
    hypothesis = Hypothesis(
        hypothesis_id="lead-a", cwe="CWE-120", target_sink="memcpy",
        callsite="input.c:7", required_conditions=conditions,
        falsification="capacity boundaries do not reach the sink",
    )
    spec = build_experiment_spec(
        hypothesis, target_callsite_id="cs-a", harness_calls_target=True,
        input_strategy="size_partition", input_recipe=recipe,
        input_constraints=(recipe["condition"],),
        predicate="UTF-8 byte length of JSON field $.data around capacity 16",
    )
    inputs = materialize_experiment_inputs(spec)
    assert [item.logical_length for item in inputs] == [15, 16, 17]
    assert [item.boundary for item in inputs] == ["below", "at", "above"]
    assert len({item.content_sha256 for item in inputs}) == 3
    assert all(
        len(json.loads(item.data)["data"].encode("utf-8")) == item.logical_length
        for item in inputs
    )

    recipe_b = parse_json_capacity_condition(
        "json_field=data; capacity=24; length_unit=utf8_bytes")
    assert recipe_b is not None
    spec_b = build_experiment_spec(
        hypothesis, target_callsite_id="cs-b", harness_calls_target=True,
        input_strategy="size_partition", input_recipe=recipe_b,
        input_constraints=(recipe_b["condition"],),
        predicate="UTF-8 byte length of JSON field $.data around capacity 24",
    )
    inputs_b = materialize_experiment_inputs(spec_b)
    assert inputs_b[2].content_sha256 != inputs[2].content_sha256


def test_unsupported_or_inconsistent_experiment_recipe_is_not_materialized() -> None:
    from dataclasses import replace
    from vulnagent.research.experiment_spec import build_experiment_spec
    from vulnagent.research.hypothesis import Hypothesis
    from vulnagent.research.input_recipe import (
        materialize_experiment_inputs,
        parse_json_capacity_condition,
    )

    assert parse_json_capacity_condition("buffer may be too small") is None
    assert parse_json_capacity_condition(
        "json_field=data; capacity=5000; length_unit=utf8_bytes") is None
    conditions = "json_field=data; capacity=16; length_unit=utf8_bytes"
    recipe = parse_json_capacity_condition(conditions)
    hypothesis = Hypothesis(
        hypothesis_id="lead", cwe="CWE-120", target_sink="memcpy",
        falsification="no boundary fault", callsite="input.c:7",
    )
    spec = build_experiment_spec(
        hypothesis, target_callsite_id="cs-a", harness_calls_target=True,
        input_strategy="size_partition", input_recipe=recipe,
        input_constraints=(recipe["condition"],),
        predicate="UTF-8 byte length of JSON field $.data around capacity 16",
    )
    assert materialize_experiment_inputs(
        replace(spec, input_constraints=("other",))) == ()
    assert materialize_experiment_inputs(
        replace(spec, status="untestable")) == ()
    assert materialize_experiment_inputs(
        replace(spec, predicate="length boundary")) == ()


def test_callsite_constraints_resolve_to_distinct_materialized_inputs() -> None:
    import json
    from vulnagent.research.experiment_spec import build_experiment_spec
    from vulnagent.research.hypothesis import Hypothesis
    from vulnagent.research.input_recipe import (
        materialize_experiment_inputs,
        resolve_json_capacity_recipe,
    )

    constraints = {
        "cs-a": "json_field=data; capacity=8; length_unit=utf8_bytes",
        "src/b.c:19": "json_field=payload; capacity=16; length_unit=utf8_bytes",
    }
    recipe_a = resolve_json_capacity_recipe(
        constraints, callsite_id="cs-a", locator="src/a.c:7",
        fallback_conditions="capacity may be insufficient",
    )
    recipe_b = resolve_json_capacity_recipe(
        constraints, callsite_id="cs-b", locator="src/b.c:19",
    )
    assert recipe_a is not None and recipe_a["capacity"] == 8
    assert recipe_b is not None and recipe_b["capacity"] == 16
    assert recipe_b["field"] == "payload"
    assert resolve_json_capacity_recipe(
        constraints, callsite_id="cs-other", locator="src/other.c:1") is None
    # An explicit but malformed mapping for this callsite must not fall
    # through to an unrelated hypothesis-level recipe.
    assert resolve_json_capacity_recipe(
        {"cs-a": "buffer may be too small"},
        callsite_id="cs-a", locator="src/a.c:7",
        fallback_conditions="json_field=data; capacity=8; length_unit=utf8_bytes",
    ) is None

    materialized = []
    for callsite_id, recipe in (("cs-a", recipe_a), ("cs-b", recipe_b)):
        assert recipe is not None
        hypothesis = Hypothesis(
            hypothesis_id=f"lead-{callsite_id}", cwe="CWE-120",
            target_sink="memcpy", callsite="src/input.c:7",
            required_conditions="", falsification="no boundary fault",
        )
        spec = build_experiment_spec(
            hypothesis, target_callsite_id=callsite_id,
            harness_calls_target=True, input_strategy="size_partition",
            input_recipe=recipe, input_constraints=(recipe["condition"],),
            predicate=(
                f"UTF-8 byte length of JSON field $.{recipe['field']} "
                f"around capacity {recipe['capacity']}"
            ),
        )
        materialized.append(materialize_experiment_inputs(spec))

    inputs_a, inputs_b = materialized
    assert [item.logical_length for item in inputs_a] == [7, 8, 9]
    assert [item.logical_length for item in inputs_b] == [15, 16, 17]
    assert json.loads(inputs_a[1].data) == {"data": "A" * 8}
    assert json.loads(inputs_b[1].data) == {"payload": "A" * 16}
    assert inputs_a[1].content_sha256 != inputs_b[1].content_sha256


def test_explicit_binary_length_recipe_materializes_content_addressed_boundaries() -> None:
    from dataclasses import replace
    from vulnagent.research.experiment_spec import build_experiment_spec
    from vulnagent.research.hypothesis import Hypothesis
    from vulnagent.research.input_recipe import (
        materialize_experiment_inputs,
        parse_binary_length_condition,
        resolve_binary_length_recipe,
    )

    condition = (
        "binary_length_field_offset=2; width=2; endian=little; "
        "capacity=8; payload_offset=4; magic_hex=4c58; length_unit=bytes"
    )
    recipe = parse_binary_length_condition(condition)
    assert recipe is not None
    hypothesis = Hypothesis(
        hypothesis_id="binary-lead", cwe="CWE-120", target_sink="memcpy",
        callsite="src/parser.c:19", required_conditions=condition,
        falsification="declared and actual payload boundaries do not reach the sink",
    )
    spec = build_experiment_spec(
        hypothesis, target_callsite_id="cs-binary", harness_calls_target=True,
        input_strategy="size_partition", input_recipe=recipe,
        input_constraints=(recipe["condition"],),
        predicate=(
            "binary length field at offset 2 (2 bytes, little) "
            "around payload capacity 8"
        ),
    )

    inputs = materialize_experiment_inputs(spec, max_len=1024)
    assert [item.logical_length for item in inputs] == [7, 8, 9]
    assert [item.boundary for item in inputs] == ["below", "at", "above"]
    assert len({item.content_sha256 for item in inputs}) == 3
    for item in inputs:
        assert item.data[:2] == bytes.fromhex("4c58")
        declared = int.from_bytes(item.data[2:4], "little", signed=False)
        assert declared == item.logical_length
        assert item.data[4:] == b"A" * item.logical_length
        assert len(item.data) == 4 + item.logical_length

    resolved = resolve_binary_length_recipe(
        {"cs-binary": condition}, callsite_id="cs-binary",
        locator="src/parser.c:19", fallback_conditions="unsupported prose",
    )
    assert resolved == recipe
    assert resolve_binary_length_recipe(
        {"cs-binary": "invalid"}, callsite_id="cs-binary",
        locator="src/parser.c:19", fallback_conditions=condition,
    ) is None
    assert materialize_experiment_inputs(
        replace(spec, predicate="length field near capacity 8"),
        max_len=1024,
    ) == ()
    assert materialize_experiment_inputs(spec, max_len=12) == ()


@pytest.mark.parametrize(
    "condition",
    [
        "binary_length_field_offset=0; width=2; endian=little; "
        "capacity=8; payload_offset=4; magic_hex=4c58; length_unit=bytes",
        "binary_length_field_offset=2; width=4; endian=little; "
        "capacity=8; payload_offset=4; magic_hex=4c58; length_unit=bytes",
        "binary_length_field_offset=2; width=1; endian=big; "
        "capacity=255; payload_offset=4; magic_hex=4c58; length_unit=bytes",
        "binary_length_field_offset=2; width=2; endian=little; "
        "capacity=1020; payload_offset=8; magic_hex=4c58; length_unit=bytes",
    ],
)
def test_binary_length_recipe_rejects_ambiguous_overlapping_or_oversized_layouts(
    condition: str,
) -> None:
    from vulnagent.research.input_recipe import parse_binary_length_condition

    assert parse_binary_length_condition(condition) is None


def test_binary_length_recipe_supports_big_endian_32_bit_fields() -> None:
    from vulnagent.research.experiment_spec import build_experiment_spec
    from vulnagent.research.hypothesis import Hypothesis
    from vulnagent.research.input_recipe import (
        materialize_experiment_inputs,
        parse_binary_length_condition,
    )

    condition = (
        "binary_length_field_offset=4; width=4; endian=big; "
        "capacity=8; payload_offset=8; magic_hex=4c585631; length_unit=bytes"
    )
    recipe = parse_binary_length_condition(condition)
    assert recipe is not None
    hypothesis = Hypothesis(
        hypothesis_id="big-endian-lead", cwe="CWE-120",
        target_sink="memcpy", callsite="src/parser.c:19",
        falsification="the length boundary does not control the copy",
    )
    spec = build_experiment_spec(
        hypothesis, target_callsite_id="cs-big", harness_calls_target=True,
        input_strategy="size_partition", input_recipe=recipe,
        input_constraints=(recipe["condition"],),
        predicate=(
            "binary length field at offset 4 (4 bytes, big) "
            "around payload capacity 8"
        ),
    )
    inputs = materialize_experiment_inputs(spec)

    assert len(inputs) == 3
    for item in inputs:
        assert item.data[:4] == bytes.fromhex("4c585631")
        assert item.data[4:8] == item.logical_length.to_bytes(4, "big")
        assert item.data[8:] == b"A" * item.logical_length
