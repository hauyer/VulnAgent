"""Phase-3 seed synthesis: format detection, deterministic grammar seeds, and
LLM-guided seeds booked through an injected BaseLLM (no real model / network)."""
from __future__ import annotations

import json

from vulnagent.research.seed_synthesis import (
    detect_format,
    format_max_len,
    llm_guided_seeds,
    sanitize_libfuzzer_dict,
    synthesize_grammar_seeds,
)


class TestFormatDetection:
    def test_mujs_is_json(self):
        assert detect_format("mujs") == "json"
        assert detect_format("libxml2") == "xml"
        assert detect_format("libyaml") == "yaml"
        assert detect_format("someblob") == "binary"

    def test_max_len_per_format(self):
        assert format_max_len("json") == 4096
        assert format_max_len("binary") == 1024


class TestGrammarSeeds:
    def test_json_seeds_round_trip(self):
        seeds = synthesize_grammar_seeds(fmt="json", n=8, seed=1)
        assert len(seeds) == 8
        for s in seeds:
            json.loads(s.decode("utf-8"))  # every grammar seed is valid JSON

    def test_unsupported_format_returns_empty(self):
        assert synthesize_grammar_seeds(fmt="binary", n=4) == []


class TestBinaryContainerSeeds:
    def test_wav_seeds_are_riff(self):
        seeds = synthesize_grammar_seeds(fmt="wav", n=4, seed=7)
        assert len(seeds) == 4
        for s in seeds:
            assert s[:4] == b"RIFF"
            assert s[8:12] == b"WAVE"

    def test_glb_seeds_have_magic_header(self):
        seeds = synthesize_grammar_seeds(fmt="glb", n=3)
        assert len(seeds) == 3
        for s in seeds:
            assert s[:4] == b"glTF"
            assert int.from_bytes(s[4:8], "little") == 2  # version 2

    def test_format_detect_targets(self):
        assert detect_format("miniaudio") == "wav"
        assert detect_format("cgltf") == "glb"


class TestLLMGuidedSeeds:
    def test_seeds_parsed_and_cost_booked(self):
        def gen(prompt):
            return '{"a":1}\n[1,2]\nnot-a-seed\n'

        seeds, cost = llm_guided_seeds(gen, fmt="json", entry_names=["js_dostring"], n=4)
        assert len(seeds) >= 1
        assert cost["tokens"] == 0
        assert cost["calls"] == 1

    def test_no_llm_returns_empty_no_crash(self):
        seeds, cost = llm_guided_seeds(None, fmt="json", entry_names=["x"])
        assert seeds == [] and cost == {}


class TestDictSanitizer:
    def test_bad_token_is_hex_escaped(self):
        out = sanitize_libfuzzer_dict('k1="hello"\nk2="{\\n"')
        # Every entry is a quoted hex-escaped token libFuzzer's parser accepts.
        for line in out.splitlines():
            if line.startswith("#") or not line.strip():
                continue
            assert line.startswith("tok") and line.endswith('"')
        # '{' and newline are hex-escaped, never emitted raw.
        assert "\\x7b" in out
        assert "{" not in out.splitlines()[-1].split("=", 1)[1]

    def test_unparsable_lines_dropped(self):
        out = sanitize_libfuzzer_dict("garbage line\n\n# comment\ntok=\"ab\"")
        assert "garbage" not in out
        assert "\\x61\\x62" in out


class SimpleNamespace:
    def __init__(self, **kw):
        self.__dict__.update(kw)
