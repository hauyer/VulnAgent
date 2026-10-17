"""libFuzzer adapter tests."""

from __future__ import annotations

from vulnagent.fuzz.libfuzzer_adapter import LibFuzzerAdapter


class TestLibFuzzerAdapter:
    def test_mock_run(self) -> None:
        adapter = LibFuzzerAdapter(mock=True)
        result = adapter.run("/bin/fuzz", "/corpus", max_time=10)
        assert result.corpus_size > 0
        assert result.execs_per_sec > 0

    def test_parse_output(self) -> None:
        adapter = LibFuzzerAdapter(mock=True)
        output = "INITED units:128\nsample stats\n5000 exec/s\n"
        result = adapter._parse_output(output)
        assert result.corpus_size == 128
