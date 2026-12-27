"""Stage IV-1: structured hypothesis tests."""

from __future__ import annotations

import pytest

from vulnagent.research.hypothesis import Hypothesis, HypothesisError


class TestHypothesis:
    def test_valid_hypothesis_constructs(self) -> None:
        h = Hypothesis(
            hypothesis_id="h-1",
            cwe="CWE-120",
            target_sink="strcpy",
            reach_chain=("main", "parse", "strcpy"),
            needed_seed_features=("key",),
            expected_coverage_gain="expect to cover strcpy",
            falsification="if strcpy remains uncovered after 200 runs, hypothesis dies",
        )
        assert h.cwe == "CWE-120"
        assert "strcpy" in h.target_sink

    def test_missing_falsification_raises(self) -> None:
        with pytest.raises(HypothesisError):
            Hypothesis(
                hypothesis_id="h-2",
                cwe="CWE-119",
                target_sink="memcpy",
                falsification="",
            )

    def test_roundtrip_serialization(self) -> None:
        h = Hypothesis(
            hypothesis_id="h-3",
            cwe="CWE-134",
            target_sink="printf",
            reach_chain=("main", "fmt"),
            falsification="no progress -> dead",
        )
        again = Hypothesis.from_dict(h.to_dict())
        assert again.hypothesis_id == h.hypothesis_id
        assert again.falsification == h.falsification
