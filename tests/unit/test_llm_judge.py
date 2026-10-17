"""LLM judge tests."""

from __future__ import annotations

from vulnagent.verification.llm_judge import LLMJudge


class TestLLMJudge:
    def test_sub_patch_flagged_superficial(self) -> None:
        j = LLMJudge()
        v = j.judge("if (!input) return;", "overflow in parse")
        assert v.superficial is True
        assert v.patch_valid is False

    def test_real_patch_accepted(self) -> None:
        j = LLMJudge()
        patch = "if (len >= sizeof(buf)) { return -1; }\nmemcpy(buf, input, len);"
        v = j.judge(patch, "overflow in parse")
        assert v.patch_valid is True
        assert v.superficial is False
