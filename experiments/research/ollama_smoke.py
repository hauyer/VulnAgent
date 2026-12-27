"""Smoke test: resolve T1/T2/T3 tiers from .env and call local Ollama.

Verifies the 7b (heavy) / 3b (light) split actually works end to end.
"""

from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from vulnagent.llm.router import LLMRouter, ModelTier  # noqa: E402
from vulnagent.settings import Settings  # noqa: E402


async def main() -> int:
    settings = Settings()
    print(
        f"providers: llm={settings.llm_provider!r} "
        f"reasoner={settings.reasoner_provider!r} local={settings.local_model_provider!r} "
        f"reasoner_model={settings.reasoner_model!r} qwen={settings.ollama_qwen_model!r}"
    )
    router = LLMRouter.from_settings(settings)
    router.configure_tiers(
        reasoner=settings.reasoner_provider,
        default=settings.llm_provider,
        local=settings.local_model_provider,
    )
    print("registered providers:", sorted(router._providers))
    for tier in (ModelTier.T1, ModelTier.T2, ModelTier.T3):
        name = router.tier_provider_name(tier)
        llm = router.get_tier(tier)
        t0 = time.time()
        out = await llm.generate(
            "Reply with exactly one word: OK",
            system_prompt="You are a minimal test harness.",
            max_tokens=20,
            temperature=0.0,
        )
        dt = time.time() - t0
        print(f"[{tier} via {name}] {dt:5.1f}s -> {out.strip()[:80]!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
