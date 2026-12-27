"""Diagnose deepseek-reasoner empty-content behavior with parameter combos.

Bare calls (bypassing driver) to find a combination that reliably yields
non-empty `content` from the reasoning model, before fixing the driver.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from vulnagent.settings import get_settings  # noqa: E402
from vulnagent.llm.openai_compatible import OpenAICompatibleLLM  # noqa: E402

PROMPT = (
    "目标：一个 C 程序（生命周期教学靶标 uaf_001）。"
    "程序地图摘要：入口 file_input()；符号 parse()/validate()/free_node()。"
    "列出 3 个值得动态验证的风险点，每条一行：风险点 | 可疑函数 | 理由 | 可证伪观察。"
    "必须给出最终答案正文，禁止只思考不回答。"
)


async def try_combo(name: str, llm: OpenAICompatibleLLM, **kwargs) -> None:
    try:
        resp = await llm.generate_with_usage(PROMPT, **kwargs)
        text = resp.text or ""
        print(
            f"[{name}] OK len={len(text)} usage_total={resp.usage.total_tokens if resp.usage else None}"
        )
        print("    head:", text[:200].replace("\n", " / "))
    except Exception as exc:  # noqa: BLE001
        print(f"[{name}] FAIL {type(exc).__name__}: {str(exc)[:200]}")


async def main() -> None:
    s = get_settings()
    llm = OpenAICompatibleLLM(
        api_key=str(s.deepseek_api_key),
        base_url=s.deepseek_base_url,
        model="deepseek-reasoner",
        timeout_seconds=120.0,
    )
    # A: system prompt + max 8192
    await try_combo(
        "A sys+8192", llm, system_prompt="你是漏洞研究推理器。直接输出最终答案。",
        max_tokens=8192,
    )
    # B: no system, max 8192
    await try_combo("B plain+8192", llm, max_tokens=8192)
    # C: short english, max 8192
    await try_combo(
        "C en+8192",
        llm,
        max_tokens=8192,
        system_prompt="You are a vulnerability research reasoner. Answer directly.",
    )


if __name__ == "__main__":
    asyncio.run(main())
