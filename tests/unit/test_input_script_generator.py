"""Input script generator tests: host-side AST validation, fence stripping."""

from __future__ import annotations

import asyncio
import inspect

import pytest

from vulnagent.llm.input_script_generator import (
    InputScriptGenerator,
    host_mutator_check,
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


class _CapturingLLM:
    """Fake async LLM that stashes prompt + kwargs for assertions."""

    def __init__(self) -> None:
        self.prompts: list[str] = []
        self.kwargs: list[dict] = []

    async def generate_with_usage(self, prompt: str, **kwargs):
        from vulnagent.llm.base import LLMResponse, LLMUsage
        self.prompts.append(prompt)
        self.kwargs.append(kwargs)
        return LLMResponse(
            text="```python\ndef generate() -> list[bytes]:\n    return [b'{}']\n```\n",
            usage=LLMUsage(prompt_tokens=10, completion_tokens=5),
        )


class TestFewShotPrompt:
    def test_prompt_contains_fewshot_bytes_literal(self) -> None:
        llm = _CapturingLLM()
        gen = InputScriptGenerator(llm=llm)
        asyncio.run(gen.generate("hyp", "cJSON_Parse", fmt="json"))
        prompt = llm.prompts[0]
        # The few-shot example embeds concrete bytes literals that must appear
        # verbatim in the prompt so the 7b model has a shape to copy.
        assert 'b"<a></a>"' in prompt
        assert "b'{\"a\":1}'" in prompt

    def test_prompt_contains_minimal_return_style_guidance(self) -> None:
        llm = _CapturingLLM()
        gen = InputScriptGenerator(llm=llm)
        asyncio.run(gen.generate("hyp", "cJSON_Parse", fmt="json"))
        prompt = llm.prompts[0]
        assert "return [b" in prompt
        assert "def generate() -> list[bytes]:" in prompt

    def test_max_tokens_default_is_2048(self) -> None:
        sig = inspect.signature(InputScriptGenerator.generate)
        assert sig.parameters["max_tokens"].default == 2048

    def test_generate_passes_max_tokens_to_llm(self) -> None:
        llm = _CapturingLLM()
        gen = InputScriptGenerator(llm=llm)
        asyncio.run(gen.generate("hyp", "api", fmt="json"))
        assert llm.kwargs[-1].get("max_tokens") == 2048


# ---------------------------------------------------------------------------
# mutate mode: prompt shape + host_mutator_check gate
# ---------------------------------------------------------------------------


class TestMutatorPrompt:
    def test_mutate_prompt_contains_signature_and_fewshot(self) -> None:
        llm = _CapturingLLM()
        gen = InputScriptGenerator(llm=llm)
        asyncio.run(gen.generate("hyp", "cJSON_Parse", fmt="json", mode="mutate"))
        prompt = llm.prompts[0]
        # The required signature must appear verbatim.
        assert "def mutate(data: bytes) -> bytes:" in prompt
        # The few-shot mutator example must be injected.
        assert "Structural mutator" in prompt or "structural" in prompt.lower()
        # And the seed-mode few-shot must NOT leak into the mutate prompt.
        assert "SHAPE TO COPY EXACTLY" in prompt
        assert "return [b" not in prompt

    def test_mutate_mock_script_passes_host_mutator_check(self) -> None:
        g = InputScriptGenerator(llm=None)
        code, meta = asyncio.run(g.generate("hyp", "api", fmt="json",
                                            mode="mutate"))
        assert meta["mode"] == "mutate"
        ok, reason = host_mutator_check(code)
        assert ok, reason

    def test_seed_mock_script_does_not_pass_mutator_check(self) -> None:
        g = InputScriptGenerator(llm=None)
        code, _ = asyncio.run(g.generate("hyp", "api", fmt="json", mode="seed"))
        ok, reason = host_mutator_check(code)
        assert not ok and "mutate" in reason


class TestHostMutatorCheck:
    def test_valid_mutator_accepted(self) -> None:
        code = (
            "def mutate(data: bytes) -> bytes:\n"
            "    if data.startswith(b'<'):\n"
            "        return data + b'<n/>'\n"
            "    return data\n"
        )
        ok, reason = host_mutator_check(code)
        assert ok, reason

    def test_missing_mutate_rejected(self) -> None:
        ok, reason = host_mutator_check("def generate():\n    return [b'{}']\n")
        assert not ok and "mutate" in reason

    def test_disallowed_import_rejected(self) -> None:
        code = (
            "import os\n"
            "def mutate(data: bytes) -> bytes:\n"
            "    return data + os.urandom(1)\n"
        )
        ok, reason = host_mutator_check(code)
        assert not ok and "import" in reason

    def test_wrong_signature_rejected(self) -> None:
        # mutate must take exactly one parameter named `data`.
        code = "def mutate(x, y):\n    return x\n"
        ok, reason = host_mutator_check(code)
        assert not ok and "data" in reason.lower()

    def test_disallowed_call_rejected(self) -> None:
        code = (
            "def mutate(data: bytes) -> bytes:\n"
            "    return open('/etc/passwd','rb').read()\n"
        )
        ok, reason = host_mutator_check(code)
        assert not ok and "call" in reason
