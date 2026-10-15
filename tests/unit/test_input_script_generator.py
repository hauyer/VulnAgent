"""Input script generator tests: host-side AST validation, fence stripping."""

from __future__ import annotations

import asyncio

import pytest

from vulnagent.llm.input_script_generator import (
    InputScriptGenerator,
    host_syntax_check,
    strip_code_fence,
)


class TestStripCodeFence:
    def test_fenced_block_extracted(self) -> None:
        raw = "Here is the script:\n```python\ndef generate():\n    return [b'{}']\n```\nDone."
        code = strip_code_fence(raw)
        assert code.startswith("def generate")
        assert "```" not in code

    def test_unfenced_text_returned_stripped(self) -> None:
        raw = "def generate():\n    return [b'{}']\n"
        assert strip_code_fence(raw) == raw.strip()


class TestHostSyntaxCheck:
    def test_valid_json_generator_accepted(self) -> None:
        ok, reason = host_syntax_check(
            "import json\ndef generate():\n    return [json.dumps({'a':1}).encode()]\n"
        )
        assert ok, reason

    def test_disallowed_import_rejected(self) -> None:
        ok, reason = host_syntax_check(
            "import os\ndef generate():\n    return [os.urandom(4)]\n"
        )
        assert not ok and "import" in reason

    def test_disallowed_call_rejected(self) -> None:
        ok, reason = host_syntax_check(
            "def generate():\n    return [open('/etc/passwd','rb').read()]\n"
        )
        assert not ok and "call" in reason

    def test_syntax_error_rejected(self) -> None:
        ok, reason = host_syntax_check("def generate(:\n    return []\n")
        assert not ok and "syntax" in reason

    def test_missing_generate_rejected(self) -> None:
        ok, reason = host_syntax_check("import json\nx = 1\n")
        assert not ok and "generate" in reason


class TestInputScriptGenerator:
    def test_mock_generate_returns_code_and_meta(self) -> None:
        g = InputScriptGenerator(llm=None)
        code, meta = asyncio.run(g.generate("boundary", "cJSON_Parse", fmt="json"))
        assert "generate" in code
        assert meta["source"] == "mock"
        ok, reason = host_syntax_check(code)
        assert ok, reason

    def test_llm_generate_parses_fence_from_fake_llm(self) -> None:
        class FakeLLM:
            async def generate_with_usage(self, prompt, **kw):
                from vulnagent.llm.base import LLMResponse, LLMUsage
                return LLMResponse(
                    text="Sure!\n```python\nimport json\ndef generate():\n    return [b'{}']\n```\n",
                    usage=LLMUsage(prompt_tokens=10, completion_tokens=5),
                )

        g = InputScriptGenerator(llm=FakeLLM())
        code, meta = asyncio.run(g.generate("hyp", "api"))
        assert "def generate" in code
        assert "```" not in code
        assert meta["usage"]["completion_tokens"] == 5
