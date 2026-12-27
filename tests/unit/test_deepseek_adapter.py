"""DeepSeek adapter tests."""

from __future__ import annotations

from vulnagent.llm.adapters.deepseek_adapter import DeepSeekAdapter


class TestDeepSeekAdapter:
    def test_mock_generate(self) -> None:
        adapter = DeepSeekAdapter(mock=True)
        resp = adapter.generate("hello")
        assert resp.content
        assert resp.tokens_used > 0

    def test_generate_script(self) -> None:
        adapter = DeepSeekAdapter(mock=True)
        script = adapter.generate_script("overflow", "cJSON_Parse")
        assert "cJSON_Parse" in script
