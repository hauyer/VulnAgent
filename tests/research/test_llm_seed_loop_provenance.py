"""Parent-hash provenance + llvm-cov uncovered-function wiring for the seed loop.

No Docker, no Ollama, no real fuzz: the container fuzz step and the seed
materializer are dependency-injected, and the LLM is a recording fake. The
function names in fixtures are generic synthetic labels ("foo"/"bar") — they
never encode a known answer, a CVE id, or an "expected function".
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "experiments" / "research"))
sys.path.insert(0, str(REPO_ROOT / "src"))

from vulnagent.llm.base import LLMResponse  # noqa: E402
from vulnagent.llm.input_script_generator import InputScriptGenerator  # noqa: E402
from run_llm_seed_loop import corpus_input_hash, run_seed_loop  # noqa: E402


class RecordingLLM:
    """Fake async LLM that stashes every prompt it was asked to write."""

    def __init__(self) -> None:
        self.prompts: list[str] = []

    async def generate_with_usage(self, prompt: str, **kwargs) -> LLMResponse:
        self.prompts.append(prompt)
        return LLMResponse(
            text="```python\nimport json\ndef generate():\n    return [b'{}']\n```"
        )


def make_fuzzer(main_manifests: list[dict], probe_manifest: dict):
    """A fuzz callable shaped like run_full_track._run_container_fuzz.

    Main-episode manifests are consumed in order; any call whose workdir tag
    contains "probe" gets the probe manifest (the survival check).
    """
    it = iter(main_manifests)

    def fuzzer(target_key: str, seconds: int, ep_workdir: str | None = None,
               extra_seeds=None) -> dict:
        if ep_workdir and "probe" in ep_workdir:
            return dict(probe_manifest)
        return dict(next(it))

    return fuzzer


def _seed_cfg(tmp_path: Path) -> dict:
    seeds = tmp_path / "default_seeds"
    seeds.mkdir(parents=True, exist_ok=True)
    (seeds / "seed1.json").write_bytes(b'{"a":1}')
    return {"seed_dir": str(seeds)}


def _writing_materializer(_script_py, seed_dir: Path, _target_key) -> dict:
    """Fake seed materializer that actually drops one file into the seed dir,
    so the byte-level corpus hash moves when a survived batch is folded in."""
    (seed_dir / "guided-seed-1.bin").write_bytes(b'{"evolved":1}')
    return {"seeds": 1}


# ---------------------------------------------------------------------------
# parent-hash provenance chain
# ---------------------------------------------------------------------------


def test_parent_hash_chain_links_two_episodes(tmp_path: Path) -> None:
    """round N+1.parent_hash must equal round N.input_hash; the chain must
    survive JSON serialization of the final artifact."""
    fuzzer = make_fuzzer(
        [{"fuzz": {"ft": 1000}}, {"fuzz": {"ft": 1000}}],
        probe_manifest={"fuzz": {"ft": 1050}},
    )
    log = asyncio.run(run_seed_loop(
        target_key="yajl-2.1.0", cfg=_seed_cfg(tmp_path),
        episodes=2, seconds=1, mode="no-llm",
        stall_k=1, min_growth_pct=0.02, max_tokens=1024,
        run_id="test-chain", fuzzer=fuzzer,
        materializer=_writing_materializer,
        mutator_mode="seed",
        artifacts_dir=tmp_path / "artifacts", work_out_dir=tmp_path / "work",
    ))
    r0, r1 = log["rounds"]

    # Byte-level provenance fields are present and chained.
    assert r0["parent_hash"] is None          # first episode has no parent
    assert r0["input_hash"]                    # non-empty digest
    assert r1["parent_hash"] == r0["input_hash"]
    assert r0["mode"] == "baseline"
    assert r1["mode"] == "baseline"
    assert r0["observation_ft"] == 1000

    # The default seed file was actually hashed (not an empty-corpus digest).
    assert r0["input_hash"] != corpus_input_hash(None, [])

    # Durable through the on-disk artifact JSON.
    blob = json.loads(
        (tmp_path / "artifacts" / "test-chain.json").read_text(encoding="utf-8")
    )
    assert blob["rounds"][1]["parent_hash"] == blob["rounds"][0]["input_hash"]


def test_survived_batch_changes_input_hash_and_mode(tmp_path: Path) -> None:
    """After an LLM batch survives, the next main episode fingerprints the new
    seed dir (input_hash moves) and its mode flips to llm_seed; the probe is
    recorded as exploratory."""
    fuzzer = make_fuzzer(
        [{"fuzz": {"ft": 1000}},
         {"fuzz": {"ft": 1000}},          # ep2 stalls -> LLM -> probe survives
         {"fuzz": {"ft": 1080}}],         # ep3 feeds the survived seeds
        probe_manifest={"fuzz": {"ft": 1060}},
    )
    fake = RecordingLLM()
    log = asyncio.run(run_seed_loop(
        target_key="yajl-2.1.0", cfg=_seed_cfg(tmp_path),
        episodes=3, seconds=1, mode="llm",
        stall_k=1, min_growth_pct=0.02, max_tokens=1024,
        run_id="test-survive", gen=InputScriptGenerator(llm=fake),
        fuzzer=fuzzer, materializer=_writing_materializer,
        mutator_mode="seed",
        artifacts_dir=tmp_path / "artifacts", work_out_dir=tmp_path / "work",
    ))
    r0, r1, r2 = log["rounds"]
    # ep2's survival probe is tagged exploratory and parents the stalled input.
    assert r1["survival"]["probe_mode"] == "exploratory"
    assert r1["survival"]["probe_parent_hash"] == r1["input_hash"]
    # ep3 feeds the survived LLM seeds: mode flips, input_hash differs.
    assert r2["mode"] == "llm_seed"
    assert r2["input_hash"] != r1["input_hash"]
    assert r2["parent_hash"] == r1["input_hash"]


# ---------------------------------------------------------------------------
# llvm-cov uncovered function names -> LLM prompt
# ---------------------------------------------------------------------------


def test_uncovered_function_names_reach_llm_prompt(tmp_path: Path) -> None:
    """A manifest carrying llvm_cov.uncovered must put those exact names into
    the LLM prompt at stall time (not just a generic 'malformed json')."""
    fuzzer = make_fuzzer(
        [{"fuzz": {"ft": 1000}},
         {"fuzz": {"ft": 1000},
          "llvm_cov": {"uncovered": ["foo", "bar"]}}],
        probe_manifest={"fuzz": {"ft": 1050}},
    )
    fake = RecordingLLM()
    log = asyncio.run(run_seed_loop(
        target_key="yajl-2.1.0", cfg=_seed_cfg(tmp_path),
        episodes=2, seconds=1, mode="llm",
        stall_k=1, min_growth_pct=0.02, max_tokens=1024,
        run_id="test-names", gen=InputScriptGenerator(llm=fake),
        fuzzer=fuzzer, materializer=_writing_materializer,
        mutator_mode="seed",
        artifacts_dir=tmp_path / "artifacts", work_out_dir=tmp_path / "work",
    ))
    # exactly one LLM call (the ep2 stall)
    assert len(fake.prompts) == 1
    prompt = fake.prompts[0]
    assert "foo" in prompt
    assert "bar" in prompt
    # the manifest surfaces the list on the stalled round_rec too
    assert log["rounds"][1]["uncovered_functions"] == ["foo", "bar"]


def test_no_coverage_block_emits_no_fabricated_function_names(tmp_path: Path) -> None:
    """Without a function_coverage/llvm_cov block, the prompt must carry the
    honest 'no per-function map' note and invent zero function names."""
    fuzzer = make_fuzzer(
        [{"fuzz": {"ft": 1000}}, {"fuzz": {"ft": 1000}}],
        probe_manifest={"fuzz": {"ft": 1050}},
    )
    fake = RecordingLLM()
    log = asyncio.run(run_seed_loop(
        target_key="yajl-2.1.0", cfg=_seed_cfg(tmp_path),
        episodes=2, seconds=1, mode="llm",
        stall_k=1, min_growth_pct=0.02, max_tokens=1024,
        run_id="test-nofn", gen=InputScriptGenerator(llm=fake),
        fuzzer=fuzzer, materializer=_writing_materializer,
        mutator_mode="seed",
        artifacts_dir=tmp_path / "artifacts", work_out_dir=tmp_path / "work",
    ))
    assert len(fake.prompts) == 1
    prompt = fake.prompts[0]
    assert log["rounds"][1]["uncovered_functions"] == []
    # honest fallback wording, and NO bullet list of invented functions
    assert "No per-function coverage map is available" in prompt
    assert not any(line.startswith("  - ") for line in prompt.splitlines())
