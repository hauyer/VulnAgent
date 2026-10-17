"""Unit tests for vulnagent.research.llm_rca. No network."""
from __future__ import annotations

import json

from vulnagent.research.llm_rca import (
    LLMRootCause,
    analyze_crash_root_cause,
)


_TOP_FRAMES = [
    "#0 0x... in strcpy dst=0x1 src=0x2",
    "#1 0x... in parse_packet at src/packet.c:42",
    "#2 0x... in main at src/main.c:10",
]


def test_llm_valid_json_yields_source_llm():
    payload = {
        "cwe_id": "CWE-120",
        "location": "src/packet.c:42",
        "mechanism": "strcpy into a fixed stack buffer without length check",
        "confidence": 0.85,
    }
    fake = lambda prompt: json.dumps(payload)
    out = analyze_crash_root_cause(
        llm_generate=fake, crash_log="==ERROR: AddressSanitizer: stack-buffer-overflow",
        top_frames=_TOP_FRAMES,
    )
    assert out.source == "llm"
    assert out.cwe_id == "CWE-120"
    assert out.location == "src/packet.c:42"
    assert 0.0 <= out.confidence <= 1.0
    assert "strcpy" in out.mechanism or "strcpy" in out.reasoning


def test_llm_garbage_falls_back_to_rule():
    fake = lambda prompt: "sorry, I cannot help with that"
    out = analyze_crash_root_cause(
        llm_generate=fake, crash_log="ASAN: heap-buffer-overflow", top_frames=_TOP_FRAMES,
    )
    assert isinstance(out, LLMRootCause)
    assert out.source == "rule_fallback"
    # the rule baseline should spot strcpy in the frames and pin CWE-120.
    assert out.cwe_id == "CWE-120"


def test_llm_none_goes_straight_to_rule():
    out = analyze_crash_root_cause(
        llm_generate=None, crash_log="ignored", top_frames=_TOP_FRAMES,
    )
    assert out.source == "rule_fallback"
    assert out.cwe_id == "CWE-120"
    assert out.confidence > 0.0


def test_llm_raises_falls_back_to_rule():
    def boom(prompt: str) -> str:
        raise RuntimeError("connection refused")

    out = analyze_crash_root_cause(
        llm_generate=boom, crash_log="ASAN", top_frames=_TOP_FRAMES,
    )
    assert out.source == "rule_fallback"


def test_llm_confidence_out_of_range_is_rejected():
    payload = {
        "cwe_id": "CWE-119",
        "location": "src/x.c:1",
        "mechanism": "bad memcpy",
        "confidence": 5.0,  # out of [0,1]
    }
    fake = lambda prompt: json.dumps(payload)
    out = analyze_crash_root_cause(
        llm_generate=fake, crash_log="ASAN", top_frames=_TOP_FRAMES,
    )
    assert out.source == "rule_fallback"


def test_llm_missing_field_is_rejected():
    payload = {"cwe_id": "CWE-416", "location": "x.c:1"}  # no mechanism/confidence
    fake = lambda prompt: json.dumps(payload)
    out = analyze_crash_root_cause(
        llm_generate=fake, crash_log="ASAN", top_frames=_TOP_FRAMES,
    )
    assert out.source == "rule_fallback"


def test_llm_unknown_cwe_becomes_none_but_still_llm_source():
    payload = {
        "cwe_id": "",
        "location": "src/unknown.c:1",
        "mechanism": "something weird",
        "confidence": 0.2,
    }
    fake = lambda prompt: json.dumps(payload)
    out = analyze_crash_root_cause(
        llm_generate=fake, crash_log="ASAN", top_frames=_TOP_FRAMES,
    )
    assert out.source == "llm"
    assert out.cwe_id is None
