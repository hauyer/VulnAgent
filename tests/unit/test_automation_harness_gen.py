"""Unit tests for vulnagent.automation.harness_gen. No network."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from vulnagent.automation.harness_gen import HarnessArtifact, HarnessGenerator, OllamaClient
from vulnagent.automation.target_ingest import EntryFunction, TargetSpec


class FakeOllamaDown(OllamaClient):
    def list_models(self):
        return []


class FakeOllamaUp(OllamaClient):
    def list_models(self):
        return ["qwen2.5-coder:7b"]

    def generate(self, prompt, model):
        return (
            "#include <stdint.h>\n#include <stddef.h>\n"
            "extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {"
            " x_open(d, s); return 0; }\n"
        )


def _spec() -> TargetSpec:
    return TargetSpec(
        name="libx", source_url="https://github.com/o/libx",
        workspace=Path("/tmp/ws"), language="c", build_system="cmake",
        header_files=("include/libx.h",),
        entry_functions=(
            EntryFunction(name="x_open", header="include/libx.h",
                          signature="x_ctx *x_open(const uint8_t*, size_t)", return_type="x_ctx*"),
        ),
        source_snapshot_id="snap-test",
    )


def test_template_degradation_when_ollama_down():
    art: HarnessArtifact = HarnessGenerator(_spec(), client=FakeOllamaDown()).generate()
    assert art.degraded is True
    assert art.generator == "template"
    assert "LLVMFuzzerTestOneInput" in art.harness_c
    # build templates carry the manual-loop flags.
    assert "-fsanitize=address,undefined" in art.build_sh
    assert "fprofile-instr-generate" in art.build_cov_sh
    assert "buildtree-fixed" in art.build_fixed_sh
    assert "research-base" in art.build_sh or "BUILD_OK" in art.build_sh


def test_ollama_path_labeled_and_used():
    art = HarnessGenerator(_spec(), client=FakeOllamaUp()).generate()
    assert art.degraded is False
    assert art.generator.startswith("ollama:")
    assert "LLVMFuzzerTestOneInput" in art.harness_c


def test_ollama_output_unusable_falls_back():
    class BadUp(FakeOllamaUp):
        def generate(self, prompt, model):
            return "sorry, I cannot help with that"

    art = HarnessGenerator(_spec(), client=BadUp()).generate()
    assert art.degraded is True
    assert art.generator == "template"
