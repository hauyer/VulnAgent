"""Stage A3: structure-preserving JSON mutator tests.

The mutator's whole job is to keep producing *valid* JSON after editing a valid
JSON document. We enforce that by re-parsing every mutated output with
``json.loads`` across many seeds and all three mutation strategies.
"""

from __future__ import annotations

import json
import random
import xml.etree.ElementTree as ET

from vulnagent.research.grammar_seeds import generate_corpus
from vulnagent.research.structure_mutator import mutate_json, mutate_xml


class TestPreservesValidity:
    def test_every_mutation_still_parses(self) -> None:
        bad = []
        for seed in range(30):
            for name, blob in generate_corpus(kind="json", n=8, seed=seed):
                src = blob.decode("utf-8")
                rng = random.Random(seed * 1000 + seed)
                out = mutate_json(src, rng=rng)
                try:
                    json.loads(out)
                except Exception as exc:  # noqa: BLE001
                    bad.append((seed, name, str(exc), src, out))
        assert bad == [], f"mutator broke JSON: {bad[:3]}"


class TestBehavior:
    def test_deterministic_for_seed(self) -> None:
        src = '{"a":[1,2,{"b":"hello world"}]}'
        a = mutate_json(src, rng=random.Random(123))
        b = mutate_json(src, rng=random.Random(123))
        assert a == b

    def test_actually_mutates_sometimes(self) -> None:
        src = '{"a":[1,2,3],"b":"a fairly long string value"}'
        changed = sum(
            1 for s in range(50)
            if mutate_json(src, rng=random.Random(s)) != src
        )
        assert changed >= 10, "mutator never changed the input"

    def test_size_cap_returns_original(self) -> None:
        src = '{"a":[1,2,3]}'
        out = mutate_json(src, rng=random.Random(0), max_size=2)
        assert out == src

    def test_empty_input_returns_unchanged(self) -> None:
        assert mutate_json("", rng=random.Random(1)) == ""


class TestPropertyNoCrash:
    """V-4: large-scale property test — the mutator must never crash itself and
    must never produce a structurally impossible output (it may produce input the
    parser rejects; that is the fuzzer's job, but the mutator itself must be
    robust)."""

    def test_large_batch_mutator_never_crashes(self) -> None:
        samples = [
            '{"a":[1,2,{"b":"hello world"}], "c":"\\u0041\\n\\t"}',
            '{"x":true,"y":null,"z":[{}]}',
            '{"deep":{"list":[1,2,3,4,5],"nested":{"k":"v"}}}',
        ]
        bad: list[tuple[int, str]] = []
        n = 20_000
        for i in range(n):
            src = samples[i % len(samples)]
            rng = random.Random(i)
            try:
                out = mutate_json(src, rng=rng)
            except Exception as exc:  # noqa: BLE001
                bad.append((i, f"mutator raised: {exc}"))
                continue
            # Output must be a string, and either parseable or a clean reject.
            assert isinstance(out, str), "mutator returned non-string"
            try:
                json.loads(out)
            except json.JSONDecodeError:
                pass  # rejected input is acceptable fuzz behavior
        assert bad == [], f"mutator self-crashes: {bad[:5]}"


class TestXmlMutator:
    """5b: the XML mutator edits PCDATA only and keeps output well-formed."""

    def test_every_mutation_still_parses(self) -> None:
        docs = [
            "<root><a>hello world</a><b>123</b></root>",
            "<outer><item id='1'>text value</item><item>another</item></outer>",
            "<root><node attr='x'>deep text content here</node></root>",
        ]
        bad = []
        for seed in range(200):
            src = docs[seed % len(docs)]
            out = mutate_xml(src, rng=random.Random(seed))
            try:
                ET.fromstring(out)
            except ET.ParseError as exc:
                bad.append((seed, str(exc), src, out))
        assert bad == [], f"XML mutator broke well-formedness: {bad[:3]}"

    def test_edits_text_not_tags(self) -> None:
        src = "<root><a>hello</a></root>"
        # Many seeds: tags must remain intact; only text chars may change.
        for seed in range(50):
            out = mutate_xml(src, rng=random.Random(seed))
            assert "<root>" in out and "</root>" in out
            assert "<a>" in out and "</a>" in out

    def test_deterministic_for_seed(self) -> None:
        src = "<r><a>deterministic text</a></r>"
        assert mutate_xml(src, rng=random.Random(7)) == mutate_xml(src, rng=random.Random(7))
