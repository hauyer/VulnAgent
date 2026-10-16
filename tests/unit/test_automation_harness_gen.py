"""Unit tests for vulnagent.automation.harness_gen. No network."""
from __future__ import annotations

from pathlib import Path

from vulnagent.automation.harness_gen import (
    HarnessArtifact,
    HarnessGenerator,
    OllamaClient,
    classify_entry_kind,
    select_entry_candidates,
    validate_harness,
)
from vulnagent.automation.target_ingest import EntryFunction, TargetSpec


class FakeOllamaDown(OllamaClient):
    def list_models(self):
        return []


class FakeOllamaUp(OllamaClient):
    def list_models(self):
        return ["qwen2.5-coder:7b"]

    def generate(self, prompt, model):
        # plain-C target: no extern "C" (self-check rejects it for .c harnesses)
        return (
            "#include <stdint.h>\n#include <stddef.h>\n"
            "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {"
            " x_open(d, s); x_encode(d, s); return 0; }\n"
        )


def _spec(entries=None) -> TargetSpec:
    entries = entries or (
        EntryFunction(name="x_open", header="include/libx.h",
                      signature="x_ctx *x_open(const uint8_t*, size_t)", return_type="x_ctx*"),
        EntryFunction(name="x_parse", header="include/libx.h",
                      signature="int x_parse(x_ctx*, const uint8_t*, size_t)", return_type="int"),
        EntryFunction(name="x_encode", header="include/libx.h",
                      signature="int x_encode(const uint8_t*, size_t)", return_type="int"),
    )
    return TargetSpec(
        name="libx", source_url="https://github.com/o/libx",
        workspace=Path("/tmp/ws"), language="c", build_system="cmake",
        header_files=("include/libx.h",),
        entry_functions=entries,
        source_snapshot_id="snap-test",
        include_roots=("include",),
    )


def test_entry_kind_classification():
    assert classify_entry_kind("x_decode_frame") == "decoder"
    assert classify_entry_kind("x_parse") == "decoder"
    assert classify_entry_kind("x_encode") == "encoder"
    assert classify_entry_kind("x_emit_event") == "emitter"
    assert classify_entry_kind("x_version") == "generic"


def test_validate_harness_self_check():
    ok, _ = validate_harness("int LLVMFuzzerTestOneInput() {}")
    assert ok
    ok, why = validate_harness("int main() {}")
    assert not ok and "LLVMFuzzerTestOneInput" in why
    ok, why = validate_harness("int LLVMFuzzerTestOneInput() {{{")
    assert not ok and "braces" in why


def test_validate_harness_rejects_c_mode_extern_c_and_hallucinated_include():
    spec = _spec()
    bad = (
        'extern "C" int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {'
        ' x_parse(d, s); }\n'
    )
    ok, why = validate_harness(bad, spec)
    assert not ok and 'extern "C"' in why
    # harness that never passes data to a parse entry is rejected
    ok, why = validate_harness(
        "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { return 0; }", spec,
    )
    assert not ok and "parse" in why
    # hallucinated header not seen by ingest is rejected
    ok, why = validate_harness(
        '#include "phantom.h"\nint LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {'
        ' x_parse(d, s); }', spec,
    )
    assert not ok and "phantom" in why


def test_template_degradation_when_ollama_down():
    art: HarnessArtifact = HarnessGenerator(_spec(), client=FakeOllamaDown()).generate()
    assert art.degraded is True
    assert art.generator == "template"
    assert "LLVMFuzzerTestOneInput" in art.harness_c
    # multi-entry coverage: decoder AND encoder paths both get calls
    assert "x_parse" in art.harness_c
    assert "x_encode" in art.harness_c
    # real build.sh: cmake branch, finds the static archive, links fuzz binary
    assert "cmake --build" in art.build_sh
    assert "lib*.a" in art.build_sh
    assert "-fsanitize=address,undefined,fuzzer" in art.build_sh
    assert art.build_sh.count("BUILD_OK") >= 1
    # build.sh carries the detected public include roots as -I flags
    assert '-I"/workspace/src/include"' in art.build_sh
    # coverage build uses profile instrumentation
    assert "fprofile-instr-generate" in art.build_cov_sh
    # fixed build replays same input on both binaries
    assert "buildtree-fixed" in art.build_fixed_sh
    # dictionary produced
    assert "libx" in art.dict_text and art.dict_text.count('"') >= 2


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
    # fallback template is a complete harness, not an empty shell
    assert "LLVMFuzzerTestOneInput" in art.harness_c
    assert "x_parse" in art.harness_c


def test_select_entry_candidates_picks_parser_like_and_bounds_size():
    many = tuple(
        EntryFunction(name=f"x_{kind}_{i}", header="h", signature=f"int x_{kind}_{i}();", return_type="int")
        for i, kind in enumerate(
            ["table", "version", "debug", "stats", "config", "pool", "cache",
             "buffer", "state", "context", "attr", "handle", "codepoint",
             "parse_document", "decode_frame", "load_config", "open_handle"])
    )
    picked = select_entry_candidates(many)
    # parser-like names win and the prompt set stays bounded
    assert len(picked) <= 10
    names = [e.name for e in picked]
    assert "x_parse_document_13" in names
    assert "x_decode_frame_14" in names
    assert "x_load_config_15" in names
    # junk symbols are not all shoved into the harness call set
    assert "x_table_0" not in names

    # no parser-like name at all -> still picks a small bounded set
    plain = tuple(EntryFunction(name=f"x_{i}", header="h", signature=f"int x_{i}();", return_type="int")
                  for i in range(30))
    assert len(select_entry_candidates(plain)) <= 3
