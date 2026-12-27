"""Offline unit tests for coverage-stagnation driven seed evolution.

No model, no container, no network: the model is a fake ``BaseLLM`` that returns
a fenced Python snippet, and the generated snippet is executed by the real
sandbox runner (a separate interpreter with a hard timeout).
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from vulnagent.llm.base import BaseLLM, LLMCapabilities, LLMResponse, LLMUsage
from vulnagent.research import seed_evolution as se

GOOD_SCRIPT = """```python
import sys
from pathlib import Path

out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
for index in range(14):
    payload = b"WV" + bytes([index]) + b"\\x00" * (index * 3 + 1)
    (out / f"sample_{index:02d}.wv").write_bytes(payload)
```"""

DUPLICATE_SCRIPT = """```python
import sys
from pathlib import Path

out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
for index in range(14):
    (out / f"dup_{index:02d}.wv").write_bytes(b"same-content")
```"""

SYNTAX_ERROR_SCRIPT = """```python
import sys
out = sys.argv[1]
def broken(:
    return None
```"""

TIMEOUT_SCRIPT = """```python
import sys, time
out = sys.argv[1]
time.sleep(30)
```"""

UNSAFE_SCRIPT = """```python
import socket, sys
socket.socket()
```"""


class FakeLLM(BaseLLM):
    def __init__(self, text: str, *, error: Exception | None = None) -> None:
        self._text = text
        self._error = error
        self.prompts: list[str] = []

    @property
    def provider(self) -> str:
        return "fake"

    @property
    def model(self) -> str:
        return "fake-model"

    async def generate(self, prompt: str, **kwargs) -> str:  # pragma: no cover
        return self._text

    async def generate_with_usage(self, prompt: str, **kwargs) -> LLMResponse:
        self.prompts.append(prompt)
        if self._error is not None:
            raise self._error
        return LLMResponse(
            text=self._text,
            usage=LLMUsage(prompt_tokens=100, completion_tokens=50, total_tokens=150),
        )

    def capabilities(self) -> LLMCapabilities:  # pragma: no cover
        return LLMCapabilities()


def _context(**overrides) -> se.SeedEvolutionContext:
    base = dict(
        target_id="arvo:1972", fuzzer="fuzz_target", sanitizer="address",
        harness_excerpt="int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s);",
        dict_tokens=("WV", "wvpk"),
        cov=1000, ft=2000, stagnant_seconds=120.0, max_len=65536,
    )
    base.update(overrides)
    return se.SeedEvolutionContext(**base)


def _state(**overrides) -> se.StagnationState:
    base = dict(cov=1000, ft=2000, stagnant_seconds=120.0, remaining_budget_seconds=180.0)
    base.update(overrides)
    return se.StagnationState(**base)


def _run(outcome_coro):
    return asyncio.run(outcome_coro)


def test_trigger_requires_stagnation_budget_and_round_headroom() -> None:
    policy = se.SeedEvolutionPolicy()

    assert se.should_trigger(
        _state(stagnant_seconds=10.0), rounds_used=0, policy=policy
    ) == (False, "not_stagnant")
    assert se.should_trigger(
        _state(remaining_budget_seconds=30.0), rounds_used=0, policy=policy
    ) == (False, "insufficient_remaining_budget")
    assert se.should_trigger(
        _state(), rounds_used=2, policy=policy
    ) == (False, "max_rounds_reached")
    assert se.should_trigger(
        _state(), rounds_used=0, policy=policy
    ) == (True, "stagnation_detected")


def test_stagnation_accumulates_only_while_coverage_is_flat() -> None:
    rising = se.stagnation_from_history(
        [(60.0, 900), (60.0, 950), (60.0, 980)], remaining_budget_seconds=300.0)
    assert rising.stagnant_seconds == 0.0
    assert rising.cov == 980

    flat = se.stagnation_from_history(
        [(60.0, 900), (60.0, 900), (60.0, 900)], remaining_budget_seconds=300.0)
    assert flat.stagnant_seconds == 120.0

    mixed = se.stagnation_from_history(
        [(60.0, 900), (60.0, 900), (60.0, 1100)], remaining_budget_seconds=300.0)
    assert mixed.stagnant_seconds == 0.0


def test_evolution_injects_validated_samples_and_records_delta_cov(tmp_path: Path) -> None:
    llm = FakeLLM(GOOD_SCRIPT)
    outcome = _run(se.evolve_seeds(
        llm, _context(), tmp_path / "corpus",
        state=_state(), rounds_used=0, existing_digests=set(),
    ))

    assert outcome.status == "injected", outcome.event()
    assert outcome.samples_injected == 14
    assert outcome.samples_generated == 14
    written = sorted((tmp_path / "corpus").glob("evo_r1_*.bin"))
    assert len(written) == 14
    assert all(item.stat().st_size > 0 for item in written)
    # Nothing is claimed about coverage until the caller probes.
    assert outcome.cov_after is None and outcome.delta_cov is None

    outcome.record_probe(cov_after=1180, ft_after=2100)
    event = outcome.event()
    assert event["delta_cov"] == 180
    assert event["cov_before"] == 1000
    assert event["samples_injected"] == 14
    assert event["status"] == "injected"
    # The prompt carries the bounded, read-only context and the stagnation fact.
    assert "stalled 120s" in llm.prompts[0]
    assert "wvpk" in llm.prompts[0]


def test_duplicate_only_script_is_rejected_without_touching_corpus(tmp_path: Path) -> None:
    outcome = _run(se.evolve_seeds(
        FakeLLM(DUPLICATE_SCRIPT), _context(), tmp_path / "corpus",
        state=_state(), rounds_used=0, existing_digests=set(),
    ))
    assert outcome.status == "failed"
    assert outcome.reason == "insufficient_valid_samples"
    assert outcome.samples_injected == 0
    assert not list((tmp_path / "corpus").glob("evo_*"))


def test_syntax_error_script_fails_closed(tmp_path: Path) -> None:
    outcome = _run(se.evolve_seeds(
        FakeLLM(SYNTAX_ERROR_SCRIPT), _context(), tmp_path / "corpus",
        state=_state(), rounds_used=0, existing_digests=set(),
    ))
    assert outcome.status == "failed"
    assert outcome.reason == "script_error"
    assert outcome.samples_injected == 0


def test_timeout_script_fails_closed(tmp_path: Path) -> None:
    policy = se.SeedEvolutionPolicy(script_timeout_seconds=1.0)
    outcome = _run(se.evolve_seeds(
        FakeLLM(TIMEOUT_SCRIPT), _context(), tmp_path / "corpus",
        state=_state(), rounds_used=0, existing_digests=set(), policy=policy,
    ))
    assert outcome.status == "failed"
    assert outcome.reason == "timeout"
    assert "exceeded" in (outcome.script_error or "")


def test_unsafe_script_is_rejected_before_execution(tmp_path: Path) -> None:
    outcome = _run(se.evolve_seeds(
        FakeLLM(UNSAFE_SCRIPT), _context(), tmp_path / "corpus",
        state=_state(), rounds_used=0, existing_digests=set(),
    ))
    assert outcome.status == "failed"
    assert outcome.reason == "unsafe_script_rejected"
    assert not (tmp_path / "corpus" / "seed_evolution_r1" / "generate_seeds.py").exists()


def test_round_cap_and_missing_model_never_call_the_model(tmp_path: Path) -> None:
    llm = FakeLLM(GOOD_SCRIPT)
    capped = _run(se.evolve_seeds(
        llm, _context(), tmp_path / "corpus",
        state=_state(), rounds_used=2, existing_digests=set(),
    ))
    assert capped.status == "not_triggered"
    assert capped.reason == "max_rounds_reached"
    assert llm.prompts == []

    disabled = _run(se.evolve_seeds(
        None, _context(), tmp_path / "corpus2",
        state=_state(), rounds_used=0, existing_digests=set(),
    ))
    assert disabled.status == "disabled"
    assert disabled.reason == "no_model"


def test_existing_digest_is_not_reinjected(tmp_path: Path) -> None:
    llm = FakeLLM(GOOD_SCRIPT)
    first = _run(se.evolve_seeds(
        llm, _context(), tmp_path / "corpus",
        state=_state(), rounds_used=0, existing_digests=set(),
    ))
    digests = se.existing_corpus_digests(tmp_path / "corpus")
    assert len(digests) == first.samples_injected

    second = _run(se.evolve_seeds(
        llm, _context(), tmp_path / "corpus",
        state=_state(), rounds_used=1, existing_digests=digests,
    ))
    assert second.status == "failed"
    assert second.reason == "insufficient_valid_samples"
    assert second.duplicates == 14


def test_model_error_degrades_without_raising(tmp_path: Path) -> None:
    outcome = _run(se.evolve_seeds(
        FakeLLM("", error=RuntimeError("gateway down")), _context(), tmp_path / "corpus",
        state=_state(), rounds_used=0, existing_digests=set(),
    ))
    assert outcome.status == "failed"
    assert outcome.reason == "model_call_failed"
    assert "gateway down" in (outcome.script_error or "")


def test_prompt_names_the_harness_and_limits() -> None:
    prompt = se.build_prompt(_context(), se.SeedEvolutionPolicy())
    assert "LLVMFuzzerTestOneInput" in prompt
    assert "12-24" in prompt
    assert "```python" in prompt