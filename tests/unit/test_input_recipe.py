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


class TestMaterialize:
    def test_input_length_and_hash(self) -> None:
        data = materialize(_recipe(), length=17)
        assert len(data) == 17
        assert hash_bytes(data)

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
