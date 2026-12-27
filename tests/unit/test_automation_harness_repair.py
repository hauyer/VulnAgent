"""Unit tests for vulnagent.automation.harness_repair. No network, no docker."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnagent.automation.harness_repair import (
    MAX_REPAIR_ATTEMPTS,
    build_repair_prompt,
    extract_harness_candidate,
    repair_harness_once,
)
from vulnagent.automation.target_ingest import EntryFunction, TargetSpec


def _spec() -> TargetSpec:
    entries = (
        EntryFunction(name="x_open", header="include/libx.h",
                      signature="x_ctx *x_open(const uint8_t*, size_t)", return_type="x_ctx*"),
        EntryFunction(name="x_parse", header="include/libx.h",
                      signature="int x_parse(x_ctx*, const uint8_t*, size_t)", return_type="int"),
    )
    return TargetSpec(
        name="libx", source_url="https://github.com/o/libx",
        workspace=Path("/tmp/ws"), language="c", build_system="cmake",
        header_files=("include/libx.h",),
        entry_functions=entries,
        source_snapshot_id="snap-test",
        include_roots=("include",),
    )


# A harness that passes validate_harness for a plain-C libx target.
_VALID_HARNESS = (
    '#include <stdint.h>\n'
    '#include <stddef.h>\n'
    '#include "libx.h"\n'
    '\n'
    'int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n'
    '    x_open(data, size);\n'
    '    x_parse(NULL, data, size);\n'
    '    return 0;\n'
    '}\n'
)


def test_max_repair_attempts_is_three():
    assert MAX_REPAIR_ATTEMPTS == 3


def test_build_prompt_contains_name_and_build_log_tail():
    log = "cmake: configuring\n" + ("error: foo\n" * 50) + "fatal: undefined reference to x_open"
    prompt = build_repair_prompt(
        current_harness=_VALID_HARNESS, build_log=log, spec=_spec(),
    )
    assert "libx" in prompt
    # the tail of the log must be present
    assert "undefined reference to x_open" in prompt
    # the prompt must demand the entry point and no markdown
    assert "LLVMFuzzerTestOneInput" in prompt
    assert "no markdown fences" in prompt.lower() or "no markdown" in prompt.lower()


def test_build_prompt_truncates_long_build_log():
    # 10k-char log: a unique sentinel appears only at the very front (must be
    # cut), and a unique tail sentinel must survive the last-4000 truncation.
    long_log = "ONLY_AT_THE_VERY_START " + "x" * 10000 + "TAIL_SHOULD_SURVIVE"
    prompt = build_repair_prompt(
        current_harness=_VALID_HARNESS, build_log=long_log, spec=_spec(),
    )
    assert "TAIL_SHOULD_SURVIVE" in prompt
    assert "ONLY_AT_THE_VERY_START" not in prompt


def test_extract_strips_c_fence():
    raw = "Here is the fixed harness:\n```c\n" + _VALID_HARNESS + "```\nHope this helps!"
    out = extract_harness_candidate(raw)
    assert "LLVMFuzzerTestOneInput" in out
    assert "```" not in out
    assert "Here is the fixed" not in out


def test_extract_handles_no_fence_prose():
    raw = "Sure, here you go:\n" + _VALID_HARNESS + "\nLet me know if you need more."
    out = extract_harness_candidate(raw)
    assert "LLVMFuzzerTestOneInput" in out
    assert "Sure, here you go" not in out


def test_repair_happy_path_returns_extracted_harness():
    fake = lambda prompt: "```c\n" + _VALID_HARNESS + "```"
    out = repair_harness_once(
        llm_generate=fake, spec=_spec(),
        current_harness=_VALID_HARNESS, build_log="error: undefined x_open",
    )
    assert "LLVMFuzzerTestOneInput" in out
    assert "```" not in out


def test_repair_llm_exception_wrapped_in_valueerror():
    def boom(prompt: str) -> str:
        raise RuntimeError("ollama daemon down")

    with pytest.raises(ValueError, match="repair llm call failed"):
        repair_harness_once(
            llm_generate=boom, spec=_spec(),
            current_harness=_VALID_HARNESS, build_log="err",
        )


def test_repair_rejected_when_harness_invalid():
    # Missing LLVMFuzzerTestOneInput -> validate_harness rejects.
    bad = '#include <stdint.h>\nint notFuzz(const uint8_t *d, size_t s) { return 0; }\n'
    fake = lambda prompt: bad
    with pytest.raises(ValueError, match="repair rejected"):
        repair_harness_once(
            llm_generate=fake, spec=_spec(),
            current_harness=_VALID_HARNESS, build_log="err",
        )


def test_repair_scripted_failure_then_recovery():
    """First call returns an invalid harness, second returns a valid one.

    Mirrors how the orchestrator would loop: each repair_harness_once is one
    round; a ValueError on round 1 must be catchable without taking down the
    outer flow.
    """
    bad = 'int broken(void) { return 0; }\n'
    calls = {"n": 0}

    def fake(prompt: str) -> str:
        calls["n"] += 1
        return bad if calls["n"] == 1 else _VALID_HARNESS

    with pytest.raises(ValueError):
        repair_harness_once(llm_generate=fake, spec=_spec(),
                            current_harness=bad, build_log="err")
    out = repair_harness_once(llm_generate=fake, spec=_spec(),
                             current_harness=bad, build_log="err")
    assert "LLVMFuzzerTestOneInput" in out
    assert calls["n"] == 2
