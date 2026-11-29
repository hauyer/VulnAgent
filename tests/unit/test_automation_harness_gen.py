"""Unit tests for vulnagent.automation.harness_gen. No network."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnagent.automation.harness_gen import (
    HarnessArtifact,
    HarnessGenerator,
    OllamaClient,
    classify_entry_kind,
    select_entry_candidates,
    validate_harness,
)
from vulnagent.automation.target_ingest import EntryFunction, TargetSpec, TargetIngestor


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
    # entries whose input parameter is derivable get calls
    assert "x_open" in art.harness_c
    assert "x_encode" in art.harness_c
    # x_parse(x_ctx*, ...): x_ctx has no public initializer and is not an
    # out-param, so it is excluded instead of called on zeroed storage.
    assert "x_parse" not in art.harness_c
    # real build.sh: cmake branch, finds the static archive, links fuzz binary
    assert "cmake --build" in art.build_sh
    assert "lib*.a" in art.build_sh
    assert "-fsanitize=address,undefined,fuzzer" in art.build_sh
    assert art.build_sh.count("BUILD_OK") >= 1
    # build.sh carries the detected public include roots as -I flags
    assert '-I"/workspace/src/include"' in art.build_sh
    # coverage build uses profile instrumentation
    assert "fprofile-instr-generate" in art.build_cov_sh
    # coverage build MUST carry the same include roots as build.sh (regression:
    # it used to hardcode -I"$SRC" -I"$SRC/include" and miss headers nested
    # under a subdirectory, e.g. uavs3d's source/decoder/parser.h).
    assert '-I"/workspace/src/include"' in art.build_cov_sh
    # fixed build replays same input on both binaries
    assert "buildtree-fixed" in art.build_fixed_sh
    # dictionary produced
    assert "libx" in art.dict_text and art.dict_text.count('"') >= 2


def test_ingested_single_source_target_connects_to_harness_and_build_gates(tmp_path: Path):
    """The formal ingest -> harness path must handle a headerless C parser."""
    project = tmp_path / "single-source"
    project.mkdir()
    (project / "parser with spaces.c").write_text(
        "#include <stddef.h>\n"
        "#include <string.h>\n"
        "int luma_chunk_parse(const unsigned char *data, size_t size) {\n"
        "  unsigned char out[8] = {0};\n"
        "  if (size > sizeof(out)) return -1;\n"
        "  if (size) memcpy(out, data, size);\n"
        "  return out[0];\n"
        "}\n",
        encoding="utf-8",
    )

    spec = TargetIngestor(tmp_path / "workspace").ingest(str(project)).spec
    artifact = HarnessGenerator(spec, client=FakeOllamaDown()).generate()

    assert artifact.generator == "template"
    assert "extern int luma_chunk_parse(const unsigned char *data, size_t size);" in artifact.harness_c
    assert "luma_chunk_parse((const unsigned char *)data, size)" in artifact.harness_c
    assert "direct single-translation-unit C build" in artifact.build_sh
    assert '"$SRC"/\'parser with spaces.c\'' in artifact.build_sh
    assert 'LIB="$B/libsingle-source.a"' in artifact.build_sh
    assert "direct single-translation-unit C coverage build" in artifact.build_cov_sh
    assert '"$SRC"/\'parser with spaces.c\'' in artifact.build_cov_sh


def test_multi_translation_unit_target_without_build_system_gets_a_direct_build(tmp_path: Path):
    """Regression: a 2-TU, no-build-system target used to fail the build gate.

    It was rejected with "not a single C translation unit" even though every
    source is plain C. Compile the library TUs into an archive and skip only
    the TU that defines a fuzzer entry point.
    """
    project = tmp_path / "multi-tu"
    project.mkdir()
    (project / "arc.h").write_text(
        "#ifndef ARC_H\n#define ARC_H\n#include <stddef.h>\n"
        "int arc_parse(const unsigned char *data, size_t size);\n"
        "int arc_version(void);\n"
        "#endif\n",
        encoding="utf-8",
    )
    (project / "arc.c").write_text(
        "#include <stddef.h>\n"
        "int arc_parse(const unsigned char *data, size_t size) {\n"
        "  return size ? data[0] : 0;\n"
        "}\n",
        encoding="utf-8",
    )
    (project / "arc_extra.c").write_text(
        "int arc_version(void) { return 1; }\n",
        encoding="utf-8",
    )
    (project / "arc_fuzz.c").write_text(
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { return d ? (int)s : 0; }\n",
        encoding="utf-8",
    )

    spec = TargetIngestor(tmp_path / "workspace").ingest(str(project)).spec
    artifact = HarnessGenerator(spec, client=FakeOllamaDown()).generate()

    assert "direct multi-translation-unit C build (2 TUs" in artifact.build_sh
    assert '"$SRC"/arc.c' in artifact.build_sh
    assert '"$SRC"/arc_extra.c' in artifact.build_sh
    # The fuzzer TU defines LLVMFuzzerTestOneInput and must not enter the archive.
    assert '"$SRC"/arc_fuzz.c' not in artifact.build_sh
    assert 'LIB="$B/lib' in artifact.build_sh
    assert "direct multi-translation-unit C coverage build (2 TUs)" in artifact.build_cov_sh


def test_coverage_build_cleans_instead_of_forcing_make_dash_b():
    """Regression: ``make -B`` reran generated-data rules.

    On a make target whose header is generated by downloading a data file,
    ``-B`` remade that rule, failed offline (curl missing), and left the
    sanitizer archive behind for the coverage link. Clean + normal make keeps
    existing generated inputs up to date, and an ASan archive is rejected.
    """
    from dataclasses import replace

    from vulnagent.automation.harness_gen import _build_cov_sh

    # cmake legitimately uses ``-B`` for its build directory; the regression is
    # specific to the make branch forcing a remake of generated data rules.
    cov = _build_cov_sh(replace(_spec(), build_system="make"))
    assert " -B " not in cov
    assert "grep -q '^clean:'" in cov
    assert 'make -C "$SRC" clean' in cov
    # An archive carrying ASan symbols must never satisfy the coverage link.
    assert 'grep -q "__asan_"' in cov


def test_fallback_archive_compiles_an_amalgamation_once(tmp_path: Path):
    """Regression: unity builds archive every symbol twice.

    ``all.c`` is just ``#include "core.c"`` + ``#include "extra.c"``. Compiling
    the aggregate *and* its members into one archive makes the link fail with
    "multiple definition of ...". Prefer the aggregate and drop the members it
    already contains -- decided from real ``#include`` directives.
    """
    from dataclasses import replace

    project = tmp_path / "src"
    project.mkdir(parents=True)
    (project / "core.c").write_text("int core_v(void) { return 1; }\n", encoding="utf-8")
    (project / "extra.c").write_text("int extra_v(void) { return 2; }\n", encoding="utf-8")
    (project / "all.c").write_text(
        '#include "core.c"\n#include "extra.c"\n', encoding="utf-8",
    )
    spec = replace(
        _spec(),
        workspace=tmp_path,
        build_system="unknown",
        source_files=("src/core.c", "src/extra.c", "src/all.c"),
    )
    art = HarnessGenerator(spec, client=FakeOllamaDown()).generate()

    marker = "<<'VULNAGENT_LIB_SOURCES'\n"
    start = art.build_cov_sh.index(marker) + len(marker)
    body = art.build_cov_sh[start:art.build_cov_sh.index("\nVULNAGENT_LIB_SOURCES", start)]
    assert "src/all.c" in body
    assert "src/core.c" not in body
    assert "src/extra.c" not in body


def test_fallback_does_not_drop_members_of_a_skipped_entry_source(tmp_path: Path):
    """A ``main`` TU that includes a member must not suppress that member.

    The fallback skips program-entry sources, so letting such a file suppress
    the sources it includes would remove their only copy from the archive.
    """
    from dataclasses import replace

    project = tmp_path / "src"
    project.mkdir(parents=True)
    (project / "core.c").write_text("int core_v(void) { return 1; }\n", encoding="utf-8")
    (project / "cli.c").write_text(
        '#include "core.c"\nint main(void) { return core_v(); }\n', encoding="utf-8",
    )
    spec = replace(
        _spec(),
        workspace=tmp_path,
        build_system="unknown",
        source_files=("src/core.c", "src/cli.c"),
    )
    art = HarnessGenerator(spec, client=FakeOllamaDown()).generate()

    marker = "<<'VULNAGENT_LIB_SOURCES'\n"
    start = art.build_cov_sh.index(marker) + len(marker)
    body = art.build_cov_sh[start:art.build_cov_sh.index("\nVULNAGENT_LIB_SOURCES", start)]
    assert "src/core.c" in body


def test_coverage_probe_accepts_clang_frontend_instrumentation():
    """Regression: ``-fprofile-instr-generate`` objects carry ``__profc_*``.

    ``__llvm_prf_*`` is a section name, not a symbol, so probing ``nm`` for it
    alone rejected every instrumented object the target build produced and
    forced an unnecessary source rebuild.
    """
    art = HarnessGenerator(_spec(), client=FakeOllamaDown()).generate()
    assert "grep -Eq '__llvm_prf|__profc_|__covrec_'" in art.build_cov_sh
    assert "grep -Eq '__asan_'" in art.build_sh


def test_intentionally_disabled_model_uses_template_without_degradation():
    class DisabledClient:
        def is_available(self):
            return False, "model generation disabled"

    art = HarnessGenerator(_spec(), client=DisabledClient()).generate()
    assert art.generator == "template"
    assert art.degraded is False
    assert art.degradation_reason == ""
    assert "LLVMFuzzerTestOneInput" in art.harness_c


def test_model_generation_policy_bypasses_available_client():
    class AvailableClient(FakeOllamaUp):
        generate_calls = 0

        def generate(self, prompt, model):
            self.generate_calls += 1
            return super().generate(prompt, model)

    client = AvailableClient()
    art = HarnessGenerator(
        _spec(), client=client, allow_model_generation=False,
    ).generate()

    assert client.generate_calls == 0
    assert art.generator == "template"
    assert art.degraded is False
    assert "x_open" in art.harness_c


def test_ollama_path_labeled_and_used():
    art = HarnessGenerator(_spec(), client=FakeOllamaUp()).generate()
    assert art.degraded is False
    assert art.generator.startswith("model:")
    assert "LLVMFuzzerTestOneInput" in art.harness_c


def test_ollama_output_unusable_falls_back():
    class BadUp(FakeOllamaUp):
        def generate(self, prompt, model):
            return "sorry, I cannot help with that"

    art = HarnessGenerator(_spec(), client=BadUp()).generate()
    assert art.degraded is True
    assert art.generator == "template"
    assert art.degradation_reason.startswith("model output rejected:")
    # fallback template is a complete harness, not an empty shell
    assert "LLVMFuzzerTestOneInput" in art.harness_c
    assert "x_encode" in art.harness_c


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


def test_c_target_prompt_never_asks_for_extern_c():
    """e2e bug (a): for a plain-C target the few-shot example AND the hard
    requirement must not request ``extern "C"`` -- validate_harness rejects it
    for .c harnesses, which previously made every LLM harness fail self-check
    and fall back to the template."""
    from vulnagent.automation.harness_gen import _ollama_harness

    captured: dict[str, str] = {}

    class CaptureClient(OllamaClient):
        def is_available(self):
            return True, "qwen2.5-coder:7b"

        def generate(self, prompt, model):
            captured["prompt"] = prompt
            return (
                "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {"
                " x_parse(d, s); return 0; }\n"
            )

    spec = _spec()  # language == "c"
    _ollama_harness(CaptureClient(), spec, "qwen2.5-coder:7b")
    # The model must not be told to EMIT extern "C" in the example or the
    # function signature requirement. (Mentioning it only to forbid it is fine.)
    assert 'extern "C" int LLVMFuzzerTestOneInput' not in captured["prompt"]
    assert "WITHOUT any" in captured["prompt"]


def test_cxx_target_prompt_keeps_extern_c():
    from vulnagent.automation.harness_gen import _ollama_harness

    captured: dict[str, str] = {}

    class CaptureClient(OllamaClient):
        def is_available(self):
            return True, "qwen2.5-coder:7b"

        def generate(self, prompt, model):
            captured["prompt"] = prompt
            return (
                'extern "C" int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {'
                " x_parse(d, s); return 0; }\n"
            )

    spec = _spec()
    cpp_entries = spec.entry_functions
    spec = TargetSpec(
        name=spec.name, source_url=spec.source_url, workspace=spec.workspace,
        language="c++", build_system=spec.build_system,
        header_files=spec.header_files, entry_functions=cpp_entries,
        source_snapshot_id=spec.source_snapshot_id, include_roots=spec.include_roots,
    )
    _ollama_harness(CaptureClient(), spec, "qwen2.5-coder:7b")
    assert 'extern "C"' in captured["prompt"]


def test_template_includes_only_entry_headers_by_include_root():
    """e2e bug (b): the template must include the public entry headers by path
    relative to the detected include root, and must not pull in an incidental
    benchmark/test header just because it sits at a shallow depth."""
    from vulnagent.automation.harness_gen import _template_harness
    entries = (
        EntryFunction(name="lxb_html_parse", header="source/lexbor/html/html.h",
                      signature="void lxb_html_parse(const char *html, size_t length)",
                      return_type="void"),
    )
    spec = TargetSpec(
        name="lexbor", source_url="x", workspace=Path("/tmp/ws"),
        language="c", build_system="cmake",
        header_files=("source/lexbor/html/html.h", "benchmarks/benchmark.h"),
        entry_functions=entries, source_snapshot_id="snap",
        include_roots=("source",),
    )
    harness = _template_harness(spec)
    # public header included relative to the source root, NOT basename-only
    assert '#include "lexbor/html/html.h"' in harness
    # the incidental benchmark header must NOT be pulled into the harness
    assert "benchmark.h" not in harness


def test_template_skips_os_only_header_entries(caplog):
    """e2e problem 1b: an entry declared in a Windows-only header
    (win32thread.h -> windows.h) must be skipped entirely, not included and
    called -- the Linux container cannot compile/link it."""
    from vulnagent.automation.harness_gen import _template_harness
    entries = (
        EntryFunction(name="uavs3d_decode", header="source/decoder/uavs3d.h",
                      signature="int uavs3d_decode(const uint8_t *data, size_t size)",
                      return_type="int"),
        EntryFunction(name="uavs3d_thread_start", header="source/decore/win32thread.h",
                      signature="int uavs3d_thread_start(void*)", return_type="int"),
    )
    spec = TargetSpec(
        name="uavs3d", source_url="x", workspace=Path("/tmp/ws"),
        language="c", build_system="cmake",
        header_files=("source/decoder/uavs3d.h", "source/decore/win32thread.h"),
        entry_functions=entries, source_snapshot_id="snap",
        include_roots=("source",),
    )
    with caplog.at_level("WARNING"):
        harness = _template_harness(spec)
    # the OS-only header and its entry are gone
    assert "win32thread.h" not in harness
    assert "windows.h" not in harness
    assert "uavs3d_thread_start" not in harness
    # the real cross-platform entry survives
    assert "uavs3d_decode" in harness
    # a warning records WHY the entry was dropped
    warn = [r for r in caplog.records if r.levelname == "WARNING"]
    assert any("win32thread.h" in r.getMessage() for r in warn)


def test_rejected_llm_harness_logs_the_self_check_reason(caplog):
    """e2e problem 1a: when the LLM harness is rejected by self-check, the
    specific rejection reason must reach the logs -- not just a
    ``generator: template`` marker."""
    class BadClient(OllamaClient):
        def is_available(self):
            return True, "qwen2.5-coder:7b"

        def generate(self, prompt, model):
            # no LLVMFuzzerTestOneInput -> self-check rejects
            return "int main(void) { return 0; }\n"

    spec = _spec()
    gen = HarnessGenerator(spec, client=BadClient())
    with caplog.at_level("WARNING"):
        art = gen.generate()
    assert art.generator == "template"
    assert art.degraded is True
    warns = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert any("self-check" in m or "rejected" in m for m in warns)
    # the target name is in the log line so the operator knows what degraded
    assert any(spec.name in m for m in warns)


def test_unavailable_model_logs_warning_with_reason(caplog):
    class DownClient(OllamaClient):
        def is_available(self):
            return False, "ollama daemon unreachable at http://localhost:11434"

    spec = _spec()
    gen = HarnessGenerator(spec, client=DownClient())
    with caplog.at_level("WARNING"):
        art = gen.generate()
    assert art.generator == "template"
    warns = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert any("unreachable" in m for m in warns)


def test_validate_harness_accepts_data_flow_to_non_hint_named_entry():
    """JS/regex engines expose ingestion as eval/compile/push-lstring rather
    than *parse*: the old name-substring validator rejected those harnesses.
    The new data-flow check only requires the fuzz bytes to reach a known
    entry, regardless of the entry's name."""
    entries = (
        EntryFunction(name="duk_push_lstring", header="src/duktape.h",
                      signature="void duk_push_lstring(void *ctx, const char *data, unsigned long len)",
                      return_type="void"),
        EntryFunction(name="duk_context_create", header="src/duktape.h",
                      signature="void *duk_context_create(void)", return_type="void*"),
    )
    spec = TargetSpec(
        name="duktape", source_url="x", workspace=Path("/tmp/ws"),
        language="c", build_system="make",
        header_files=("src/duktape.h",), entry_functions=entries,
        source_snapshot_id="snap", include_roots=("src",),
    )
    harness = (
        '#include "duktape.h"\n'
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "    void *ctx = duk_context_create();\n"
        "    duk_push_lstring(ctx, (const char *)data, size);\n"
        "    return 0;\n"
        "}\n"
    )
    ok, why = validate_harness(harness, spec)
    assert ok, why


def test_validate_harness_rejects_memcpy_into_scratch_only():
    """memcpy-ing the fuzz bytes into a scratch buffer without handing them to
    any discovered entry must stay rejected -- the harness does nothing."""
    spec = _spec()
    harness = (
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "    static uint8_t scratch[65536];\n"
        "    memcpy(scratch, data, size);\n"
        "    return 0;\n"
        "}\n"
    )
    ok, why = validate_harness(harness, spec)
    assert not ok and "parse" in why


def test_validate_harness_ignores_parser_name_in_comments():
    """A parser name mentioned inside a comment (``// onig_new(data)``) must
    not count as a data-passing call -- the old substring check was fooled by
    exactly that on mujs v1."""
    entries = (
        EntryFunction(name="onig_new", header="src/oniguruma.h",
                      signature="int onig_new(void *r, const void *p, const void *e, int o, void *enc, void *syn, void *ei)",
                      return_type="int"),
    )
    spec = TargetSpec(
        name="oniguruma", source_url="x", workspace=Path("/tmp/ws"),
        language="c", build_system="cmake",
        header_files=("src/oniguruma.h",), entry_functions=entries,
        source_snapshot_id="snap", include_roots=("src",),
    )
    harness = (
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "    /* NOTE: onig_new(data, size) would be the real call, disabled */\n"
        "    return 0;\n"
        "}\n"
    )
    ok, why = validate_harness(harness, spec)
    assert not ok and "parse" in why


def test_validate_harness_follows_renamed_fuzz_params():
    """Models freely rename the fuzzer params (d/s, buf/len). The data-flow
    check must extract the declared names instead of hard-coding data/size."""
    spec = _spec()
    harness = (
        "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {\n"
        "    x_parse((void *)d, s);\n"
        "    return 0;\n"
        "}\n"
    )
    ok, why = validate_harness(harness, spec)
    assert ok, why


def test_select_entry_candidates_ranks_parse_entries_before_teardown():
    """oniguruma-style e2e failure: onig_search/onig_compile must rank ahead of
    pure setup/teardown symbols (onig_add_end_call, onig_free)."""
    entries = (
        EntryFunction(name="onig_add_end_call", header="src/oniguruma.h",
                      signature="int onig_add_end_call(void *a)", return_type="int"),
        EntryFunction(name="onig_compile", header="src/oniguruma.h",
                      signature="int onig_compile(OnigRegex**, const OnigUChar*, const OnigUChar*)", return_type="int"),
        EntryFunction(name="onig_search", header="src/oniguruma.h",
                      signature="int onig_search(OnigRegex, const OnigUChar*, const OnigUChar*, const OnigUChar*, const OnigUChar*, void*, int)", return_type="int"),
        EntryFunction(name="onig_free", header="src/oniguruma.h",
                      signature="void onig_free(OnigRegex)", return_type="void"),
    )
    picked = select_entry_candidates(entries, "oniguruma")
    names = [e.name for e in picked]
    assert names.index("onig_compile") < names.index("onig_add_end_call")
    assert names.index("onig_search") < names.index("onig_free")


def test_normalized_hint_matches_eval_string_family():
    """duktape declares duk_eval_string / duk_peval_lstring: underscore-insensitive
    hint matching must recognize them as decoder entries."""
    from vulnagent.automation.harness_gen import PARSER_NAME_HINTS, _norm_hint
    assert "peval" in PARSER_NAME_HINTS
    assert "pload" in PARSER_NAME_HINTS
    assert _norm_hint("duk_eval_string") == "dukevalstring"
    assert classify_entry_kind("duk_peval_string") == "decoder"
    assert classify_entry_kind("js_dostring") == "decoder"


def test_template_harness_uses_inferred_lifecycle_for_unmined_family():
    """An unmined family (no hand-written LifecycleProfile) still gets a legal
    create -> use -> destroy template when the public headers expose the triple."""
    from vulnagent.automation.harness_gen import _template_harness
    entries = (
        EntryFunction(name="js_newstate", header="src/mujs.h",
                      signature="js_State *js_newstate(void *a, void *b, int flags)", return_type="js_State*"),
        EntryFunction(name="js_freestate", header="src/mujs.h",
                      signature="void js_freestate(js_State *J)", return_type="void"),
        EntryFunction(name="js_dostring", header="src/mujs.h",
                      signature="int js_dostring(js_State *J, const char *s)", return_type="int"),
    )
    spec = TargetSpec(
        name="mujs-unmined", source_url="x", workspace=Path("/tmp/ws"),
        language="c", build_system="make", header_files=("src/mujs.h",),
        entry_functions=entries, source_snapshot_id="snap", include_roots=("src",),
    )
    h = _template_harness(spec)
    ok, why = validate_harness(h, spec)
    assert ok, why
    assert h.index("js_newstate(") < h.index("js_dostring(") < h.index("js_freestate(")
    # NUL-terminated text buffer fed to the C-string entry
    assert "g_text" in h and "\\0" in h


def test_template_harness_emits_real_call_skeleton_for_out_param_heavy_entry():
    """onig_new-style entries (out handle + const input buffer + end pointer +
    scalar options) must get an actual compilable call skeleton, not just a
    TODO comment."""
    from vulnagent.automation.harness_gen import _entry_call
    ef = EntryFunction(
        name="onig_new", header="src/oniguruma.h",
        signature=("int onig_new(OnigRegex*, const OnigUChar* pattern, "
                   "const OnigUChar* pattern_end, int option, void* enc, "
                   "void* syntax, void* einfo);"),
        return_type="int",
    )
    call = _entry_call(ef)
    assert "onig_new(" in call
    assert "data" in call
    assert "data + size" in call
    # Out-parameter style API: the storage variable is OURS and we hand its
    # address over. Passing a bare NULL (the old skeleton) compiled but
    # onig_new dereferenced it on the first seed.
    assert "OnigRegex onig_new_out0 = {0};" in call
    assert "&onig_new_out0" in call


def test_template_harness_uses_local_structs_and_skips_standalone_teardown():
    from vulnagent.automation.harness_gen import _template_harness

    entries = (
        EntryFunction(
            name="route_table_parse", header="include/route_table.h",
            signature="int route_table_parse(const uint8_t *data, size_t size, RouteTable *out)",
            return_type="int",
        ),
        EntryFunction(
            name="route_table_lookup", header="include/route_table.h",
            signature="int route_table_lookup(const RouteTable *table, const uint8_t *key, size_t key_length)",
            return_type="int",
        ),
        EntryFunction(
            name="route_table_reset", header="include/route_table.h",
            signature="void route_table_reset(RouteTable *table)",
            return_type="void",
        ),
    )
    spec = TargetSpec(
        name="route_table", source_url="local", workspace=Path("/tmp/ws"),
        language="c", build_system="cmake",
        header_files=("include/route_table.h",), entry_functions=entries,
        source_snapshot_id="snap-route-table", include_roots=("include",),
    )

    harness = _template_harness(spec)

    assert "route_table_parse((const uint8_t *)data, size, &route_table_parse_out2)" in harness
    assert "RouteTable route_table_parse_out2 = {0};" in harness
    # const-qualified context parameter: the local keeps the qualifier so the
    # compiler accepts handing its address to a ``const RouteTable *`` slot.
    assert "const RouteTable route_table_lookup_arg0 = {0};" in harness
    assert "route_table_lookup(&route_table_lookup_arg0" in harness
    assert "route_table_reset" not in harness
    assert "route_table_reset((void *)data)" not in harness


def _shape_spec(**overrides) -> TargetSpec:
    """A make-based target that only builds CLI executables (no static lib)."""
    entries = (
        EntryFunction(name="core_parse", header="core.h",
                      signature="int core_parse(const uint8_t *data, size_t size)",
                      return_type="int"),
    )
    fields = dict(
        name="tinyexec", source_url="local", workspace=Path("/tmp/ws"),
        language="c", build_system="make", header_files=("core.h",),
        entry_functions=entries, source_snapshot_id="snap-shape",
        include_roots=(".",), source_files=("app.c", "core.c", "util.c"),
    )
    fields.update(overrides)
    return TargetSpec(**fields)


def test_build_sh_falls_back_for_executable_only_target():
    """Shape (a): a Makefile that only links CLI programs and never a lib*.a.

    The generated build must probe the real outputs instead of hard-failing at
    "no lib*.a built": program-entry objects are dropped (libFuzzer owns main),
    the remaining instrumented objects are archived, and only when that yields
    nothing are the admitted library sources compiled directly.
    """
    art = HarnessGenerator(_shape_spec(), client=FakeOllamaDown()).generate()
    sh = art.build_sh

    assert "no static archive; probing actual build outputs" in sh
    assert "skip program-entry object" in sh
    assert "skip uninstrumented object" in sh
    assert "libtinyexec_objects.a" in sh
    assert "libtinyexec_src.a" in sh
    assert "no linkable archive, instrumented objects or library sources" in sh
    # main exclusion is decided from the object/source itself, not a name list
    assert "main" in sh
    # the fallback probes $SRC/$B outputs and never a per-target branch
    assert "libbf" not in sh
    assert "if [ -z \"$LIB\" ]" in sh
    # delegated source list is the admitted tree, in a heredoc (space-safe)
    assert "VULNAGENT_LIB_SOURCES" in sh
    for source in ("app.c", "core.c", "util.c"):
        assert source in sh
    # coverage build carries the same generic fallback with coverage flags
    cov = art.build_cov_sh
    assert "no static archive; probing actual build outputs" in cov
    assert "__llvm_prf" in cov
    assert "$COVCFLAGS" in cov


def test_build_sh_survives_self_linking_makefile():
    """Shape (b): the Makefile links its own executables without our flags.

    Sanitizer CFLAGS reach the objects but not the Makefile's link step, so the
    build must tolerate that failure and still mount the harness on the objects
    through the generated link line (which does carry the runtime).
    """
    art = HarnessGenerator(_shape_spec(), client=FakeOllamaDown()).generate()
    sh = art.build_sh

    make_line = next(line for line in sh.splitlines() if line.startswith("make -C"))
    # a failing target link must not abort the whole build before the probe
    assert make_line.rstrip().endswith("|| true")
    # the harness is linked against the probed archive with the fuzz runtime,
    # never against a target-produced executable
    link_block = sh[sh.index("== linking fuzz binary =="):]
    assert '"$LIB"' in link_block
    assert "$HARNESS_FLAGS" in link_block
    # LDFLAGS are folded from the makefile and extended with the sanitizer
    # runtime, so the target's own link steps do not flood with undefined
    # __asan_*/__sanitizer_cov_* references (which would also blow the bounded
    # docker capture for a build that is otherwise fine).
    assert 'LDFLAGS="$LDFLAGS"' in make_line
    assert "-fsanitize=address,undefined,fuzzer-no-link" in sh


def test_build_sh_fallback_is_shared_by_cmake_targets():
    """The same output-shape probe serves every build system, not just make."""
    art = HarnessGenerator(_spec(), client=FakeOllamaDown()).generate()
    assert "no static archive; probing actual build outputs" in art.build_sh
    assert "liblibx_objects.a" in art.build_sh
    assert "if [ -z \"$LIB\" ]" in art.build_sh


def test_artifact_records_entry_candidates_and_reasons():
    """Derivation output is persisted (harness_candidates.json), including WHY
    each entry was selected -- so a wrong guess can be audited later."""
    art = HarnessGenerator(_spec(), client=FakeOllamaDown()).generate()
    names = [c["name"] for c in art.entry_candidates]
    assert names == ["x_open", "x_encode"]
    assert all(c["reason"] for c in art.entry_candidates)
    assert "length-bounded buffer" in art.entry_candidates[0]["reason"]


def test_diagnostic_formatters_are_not_input_entries():
    """``bf_print_str``-style formatters take a ``const char *`` but only print
    it. Selecting them floods stdout (426 MB in one libbf round) and trips the
    episode-artifact inventory cap, so they are not input candidates."""
    from vulnagent.automation.harness_gen import (
        _template_harness,
        derive_input_entry_candidates,
    )
    entries = (
        EntryFunction(name="x_print_str", header="include/libx.h",
                      signature="void x_print_str(const char *str, const void *a)",
                      return_type="void"),
        EntryFunction(name="x_parse", header="include/libx.h",
                      signature="int x_parse(const char *s)", return_type="int"),
    )
    spec = TargetSpec(
        name="libx", source_url="x", workspace=Path("/tmp/ws"),
        language="c", build_system="cmake", header_files=("include/libx.h",),
        entry_functions=entries, source_snapshot_id="snap",
        include_roots=("include",),
    )
    assert [c.entry.name for c in derive_input_entry_candidates(spec)] == ["x_parse"]
    assert "x_print_str" not in _template_harness(spec)


def test_headerless_void_buffer_with_plain_int_bound_is_recognized():
    """A headerless parser ``j(void*c, const void*b, int l)`` has the same
    ingest shape as ``parse(const uint8_t *d, size_t s)``; the plain ``int``
    bound must be recognized and receive the fuzz length."""
    from vulnagent.automation.harness_gen import (
        _template_harness,
        derive_input_entry_candidates,
    )
    entries = (
        EntryFunction(name="j", header="", signature="int j(void*c,const void*b,int l)",
                      return_type="int"),
    )
    spec = TargetSpec(
        name="jsonparse", source_url="local", workspace=Path("/tmp/ws"),
        language="c", build_system="cmake", header_files=(),
        entry_functions=entries, source_snapshot_id="snap-j",
        include_roots=(".",), source_files=("src/j.c",),
    )
    cands = derive_input_entry_candidates(spec)
    assert [c.entry.name for c in cands] == ["j"]
    assert cands[0].kinds == ("bytes",)
    harness = _template_harness(spec)
    assert "j(j_out0, (const void *)data, size);" in harness
    ok, why = validate_harness(harness, spec)
    assert ok, why


def test_factory_initializer_for_return_style_context():
    """``ctx = foo_new()`` initializers must bind the pointer, not its address."""
    from vulnagent.automation.harness_gen import (
        _ContextBuilder,
        _context_initializer_for,
    )
    entries = (
        EntryFunction(name="x_state_new", header="include/xstate.h",
                      signature="XState *x_state_new(void)", return_type="XState *"),
        EntryFunction(name="x_state_free", header="include/xstate.h",
                      signature="void x_state_free(XState *s)", return_type="void"),
        EntryFunction(name="x_feed", header="include/xstate.h",
                      signature="int x_feed(XState *s, const uint8_t *data, size_t size)",
                      return_type="int"),
    )
    spec = TargetSpec(
        name="xstate", source_url="local", workspace=Path("/tmp/ws"),
        language="c", build_system="make", header_files=("include/xstate.h",),
        entry_functions=entries, source_snapshot_id="snap-xstate",
        include_roots=("include",),
    )
    resolved = _context_initializer_for(spec, "XState")
    assert resolved is not None and resolved[0] == "factory"

    builder = _ContextBuilder(spec)
    local = builder.ensure("XState")
    assert local == "va_obj_XState_0"
    lines = "\n".join(builder.lines)
    assert "XState *va_obj_XState_0 = x_state_new();" in lines
    assert "if (va_obj_XState_0 == NULL) return 0;" in lines
    assert builder.direct == {"XState"}
    assert "x_state_free(va_obj_XState_0);" in "\n".join(builder.cleanup_lines())


def test_camel_case_factory_names_are_recognized():
    """``JS_NewRuntime``-style factories use the same ``new`` token as snake_case."""
    from vulnagent.automation.harness_gen import (
        _cleanup_entry_for,
        _context_initializer_for,
    )
    entries = (
        EntryFunction(name="X_NewState", header="include/x.h",
                      signature="XState *X_NewState(void)", return_type="XState *"),
        EntryFunction(name="X_FreeState", header="include/x.h",
                      signature="void X_FreeState(XState *s)", return_type="void"),
        EntryFunction(name="X_Eval", header="include/x.h",
                      signature="int X_Eval(XState *s, const char *input, size_t input_len)",
                      return_type="int"),
    )
    spec = TargetSpec(
        name="xeng", source_url="local", workspace=Path("/tmp/ws"),
        language="c", build_system="make", header_files=("include/x.h",),
        entry_functions=entries, source_snapshot_id="snap-xeng",
        include_roots=("include",),
    )
    resolved = _context_initializer_for(spec, "XState")
    assert resolved is not None and resolved[0] == "factory"
    assert resolved[1].name == "X_NewState"
    dtor = _cleanup_entry_for(spec, "XState")
    assert dtor is not None and dtor.name == "X_FreeState"


def test_path_entry_materializes_the_fuzz_bytes_as_a_file():
    from vulnagent.automation.harness_gen import _template_harness
    entries = (
        EntryFunction(name="x_load_path", header="include/xfile.h",
                      signature="int x_load_path(const char *path)", return_type="int"),
    )
    spec = TargetSpec(
        name="xfile", source_url="local", workspace=Path("/tmp/ws"),
        language="c", build_system="make", header_files=("include/xfile.h",),
        entry_functions=entries, source_snapshot_id="snap-xfile",
        include_roots=("include",),
    )
    harness = _template_harness(spec)
    # The default path stays, but the smoke gate can inject a per-run nonce.
    assert 'getenv("VULNAGENT_INPUT_PATH")' in harness
    assert '"/tmp/vulnagent_fuzz_input"' in harness
    assert "fwrite(data, 1, n, va_fp);" in harness
    assert "x_load_path(va_input_path);" in harness
    ok, why = validate_harness(harness, spec)
    assert ok, why


def test_fd_entry_materializes_the_fuzz_bytes_and_rewinds_the_descriptor():
    from vulnagent.automation.harness_gen import _template_harness
    entries = (
        EntryFunction(name="x_read_fd", header="include/xfile.h",
                      signature="int x_read_fd(int fd)", return_type="int"),
    )
    spec = TargetSpec(
        name="xfile", source_url="local", workspace=Path("/tmp/ws"),
        language="c", build_system="make", header_files=("include/xfile.h",),
        entry_functions=entries, source_snapshot_id="snap-xfile",
        include_roots=("include",),
    )
    harness = _template_harness(spec)
    assert "#include <fcntl.h>" in harness
    assert "#include <unistd.h>" in harness
    assert "int va_fd = open(va_input_path, O_RDWR);" in harness
    assert "if (va_fd >= 0) lseek(va_fd, 0, SEEK_SET);" in harness
    assert "x_read_fd(va_fd);" in harness
    assert "if (va_fd >= 0) close(va_fd);" in harness
    ok, why = validate_harness(harness, spec)
    assert ok, why


def test_const_struct_zero_init_is_marked_low_confidence():
    """A zero-initialized ``const Struct *`` stays callable but is disclosed."""
    from vulnagent.automation.harness_gen import (
        _candidate_payload,
        _template_harness,
        derive_input_entry_candidates,
    )
    entries = (
        EntryFunction(name="route_table_lookup", header="include/route.h",
                      signature="int route_table_lookup(const RouteTable *table, const uint8_t *key, size_t key_length)",
                      return_type="int"),
    )
    spec = TargetSpec(
        name="libroute", source_url="local", workspace=Path("/tmp/ws"),
        language="c", build_system="make", header_files=("include/route.h",),
        entry_functions=entries, source_snapshot_id="snap-route",
        include_roots=("include",),
    )
    cands = derive_input_entry_candidates(spec)
    assert [c.entry.name for c in cands] == ["route_table_lookup"]
    assert cands[0].confidence == "low"
    assert "zero-initialized" in cands[0].confidence_reason
    payload = _candidate_payload(spec)[0]
    assert payload["confidence"] == "low"
    assert "zero-initialized" in payload["confidence_reason"]
    assert "[low confidence:" in _template_harness(spec)


def test_template_harness_binds_context_initializer_for_required_state():
    """A libbf-style input entry needs a state object that only another public
    call can produce (``bf_context_init``), plus a destructor for cleanup."""
    from vulnagent.automation.harness_gen import (
        _template_harness,
        derive_input_entry_candidates,
    )
    entries = (
        EntryFunction(name="x_ctx_init", header="include/xnum.h",
                      signature="void x_ctx_init(XCtx *s, x_realloc_func_t *realloc_func, void *opaque)",
                      return_type="void"),
        EntryFunction(name="x_ctx_end", header="include/xnum.h",
                      signature="void x_ctx_end(XCtx *s)", return_type="void"),
        EntryFunction(name="x_atof", header="include/xnum.h",
                      signature="int x_atof(XCtx *ctx, const char *str)", return_type="int"),
    )
    spec = TargetSpec(
        name="xnum", source_url="local", workspace=Path("/tmp/ws"),
        language="c", build_system="make", header_files=("include/xnum.h",),
        entry_functions=entries, source_snapshot_id="snap-xnum",
        include_roots=("include",),
    )
    cands = derive_input_entry_candidates(spec)
    assert [c.entry.name for c in cands] == ["x_atof"]
    assert cands[0].context_types == ("XCtx",)

    harness = _template_harness(spec)
    assert "XCtx va_obj_XCtx_0 = {0};" in harness
    assert "x_ctx_init(&va_obj_XCtx_0, va_realloc, NULL);" in harness
    assert "x_atof(&va_obj_XCtx_0, g_text)" in harness
    assert "x_ctx_end(&va_obj_XCtx_0);" in harness
    ok, why = validate_harness(harness, spec)
    assert ok, why


def test_file_entry_template_materializes_fuzz_bytes_and_passes_self_check():
    """A ``FILE *`` entry cannot receive the fuzzer buffer directly; the
    template writes it to a stream, rewinds, and hands that stream over."""
    from vulnagent.automation.harness_gen import _template_harness
    entries = (
        EntryFunction(name="x_file_load", header="include/xfile.h",
                      signature="int x_file_load(FILE *fp)", return_type="int"),
    )
    spec = TargetSpec(
        name="xfile", source_url="local", workspace=Path("/tmp/ws"),
        language="c", build_system="make", header_files=("include/xfile.h",),
        entry_functions=entries, source_snapshot_id="snap-xfile",
        include_roots=("include",),
    )
    harness = _template_harness(spec)
    assert "fwrite(data, 1, n, va_fp);" in harness
    assert "rewind(va_fp);" in harness
    assert "x_file_load(va_fp);" in harness
    ok, why = validate_harness(harness, spec)
    assert ok, why


def test_template_without_derivable_entry_fails_instead_of_running_noop():
    """No input carrier -> explicit 'unable to identify' error. A silent no-op
    harness is what made earlier campaigns execute millions of times at cov 2."""
    entries = (
        EntryFunction(name="x_version", header="include/libx.h",
                      signature="const char *x_version(void)", return_type="const char*"),
    )
    spec = TargetSpec(
        name="libx", source_url="x", workspace=Path("/tmp/ws"),
        language="c", build_system="cmake", header_files=("include/libx.h",),
        entry_functions=entries, source_snapshot_id="snap",
        include_roots=("include",),
    )
    with pytest.raises(ValueError, match="unable to identify an input-consuming entry"):
        HarnessGenerator(spec, client=FakeOllamaDown()).generate()


def test_invalid_template_harness_never_reaches_the_build(monkeypatch):
    """The degradation path is gated by the same self-check as model output."""
    from vulnagent.automation import harness_gen

    monkeypatch.setattr(
        harness_gen, "_template_harness",
        lambda spec: (
            "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) "
            "{ (void)d; (void)s; return 0; }\n"
        ),
    )
    with pytest.raises(ValueError, match="template harness failed self-check"):
        HarnessGenerator(_spec(), client=FakeOllamaDown()).generate()


def test_make_build_folds_the_target_cflags_instead_of_replacing_them(tmp_path: Path):
    """``make CFLAGS=...`` used to drop ``-D_GNU_SOURCE``/``-DCONFIG_VERSION``.

    Regression: the target then failed to compile at all (implicit declarations
    of ``environ``/``CONFIG_VERSION``) and the archive was empty.
    """
    from vulnagent.automation.harness_gen import _build_cov_sh, _build_sh

    entries = (
        EntryFunction(name="x_parse", header="include/libx.h",
                      signature="int x_parse(const uint8_t *data, size_t size)",
                      return_type="int"),
    )
    spec = TargetSpec(
        name="libmake", source_url="local", workspace=tmp_path,
        language="c", build_system="make", header_files=("include/libx.h",),
        entry_functions=entries, source_snapshot_id="snap-make",
        include_roots=("include",),
    )
    build = _build_sh(spec)
    # The makefile's own value is read and PREPENDED to the sanitizer flags.
    assert 'make -C "$SRC" -pn' in build
    assert 'CFLAGS="$MAKE_TARGET_CFLAGS $CFLAGS"' in build
    # ...before the make invocation that consumes the folded value.
    assert build.index("MAKE_TARGET_CFLAGS") < build.index('make -C "$SRC" CC=clang')
    # The same rule keeps the target's LDFLAGS and adds the sanitizer runtimes,
    # so the target's own programs do not link-flood with __asan_* references.
    assert ('LDFLAGS="$MAKE_TARGET_LDFLAGS -fsanitize=address,undefined,'
            'fuzzer-no-link $LDFLAGS"') in build
    assert 'LDFLAGS="$LDFLAGS"' in build
    cov = _build_cov_sh(spec)
    assert 'COVCFLAGS="$MAKE_TARGET_CFLAGS $COVCFLAGS"' in cov
    assert 'COVLDFLAGS="$MAKE_TARGET_LDFLAGS -fprofile-instr-generate' in cov
    # Parallelism is derived from the container's memory: -j$(nproc) under
    # ASan+LTO gets OOM-killed inside a 2 GiB build container, and parallel
    # LTO links collide. 1.5 GiB per job keeps a 2 GiB container at one job.
    assert 'MEM_JOBS=$(( MEM_KB / 1572864 ))' in build
    assert '-j"$JOBS"' in build and '-j"$(nproc)"' not in build
    # A build killed part-way leaves an index-less archive; reindex before use.
    assert "llvm-ranlib" in build and "llvm-ranlib" in cov


def test_cxx_make_target_folds_cxxflags_and_passes_them_to_make(tmp_path: Path):
    """Regression: C++ targets used an undefined fold helper and then threw the
    folded CXXFLAGS away by passing ``CXXFLAGS="$CFLAGS"`` to make."""
    from vulnagent.automation.harness_gen import _build_sh

    spec = TargetSpec(
        name="libcpp", source_url="local", workspace=tmp_path,
        language="c++", build_system="make", header_files=(),
        entry_functions=(), source_snapshot_id="snap-cpp",
        include_roots=(".",),
    )
    build = _build_sh(spec)
    assert 'MAKE_TARGET_CXXFLAGS=' in build
    assert 'CXXFLAGS="$MAKE_TARGET_CXXFLAGS $CXXFLAGS"' in build
    # The instrumented C flags seed CXXFLAGS before the target's own are folded.
    assert build.index('CXXFLAGS="$CFLAGS"') < build.index("MAKE_TARGET_CXXFLAGS")
    # make receives the folded value, not the C flags.
    assert 'CXXFLAGS="$CXXFLAGS"' in build
    assert 'CXXFLAGS="${CXXFLAGS:-$CFLAGS}"' in build


def test_out_param_before_the_input_parameter_is_recognized_from_the_body(tmp_path: Path):
    """An out-param at position 0 (``open(T *out, const char *path, ...)``).

    Position alone is not evidence; the definition body is. A pointer that is
    ``memset`` BEFORE any read is storage the call fills, so zero-init is safe.
    """
    from vulnagent.automation.harness_gen import (
        _entry_call,
        _input_kind,
        _template_harness,
        derive_input_entry_candidates,
    )

    project = tmp_path / "arc"
    (project / "src").mkdir(parents=True)
    (project / "src" / "arc.c").write_text(
        "#include \"arc.h\"\n"
        "#include <string.h>\n"
        "#include <stdio.h>\n"
        "int arc_open(arc_t *arc, const char *filename, const char *mode) {\n"
        "  memset(arc, 0, sizeof(*arc));\n"
        "  arc->stream = fopen(filename, mode);\n"
        "  if (!arc->stream) return -1;\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    (project / "src" / "arc.h").write_text(
        "typedef struct arc_t { void *stream; } arc_t;\n"
        "int arc_open(arc_t *arc, const char *filename, const char *mode);\n",
        encoding="utf-8",
    )
    entries = (
        EntryFunction(name="arc_open", header="src/arc.h",
                      signature="int arc_open(arc_t *arc, const char *filename, const char *mode)",
                      return_type="int"),
    )
    spec = TargetSpec(
        name="arc", source_url="local", workspace=project,
        language="c", build_system="make", header_files=("src/arc.h",),
        entry_functions=entries, source_snapshot_id="snap-arc",
        include_roots=("src",), source_files=("src/arc.c",),
    )
    cands = derive_input_entry_candidates(spec)
    assert [c.entry.name for c in cands] == ["arc_open"]
    # The path is the carrier; the mode selector must not also be fuzz text.
    assert cands[0].kinds == ("path",)
    assert _input_kind("const char *mode", ["const char *filename", "const char *mode"], 1) == ""

    call = _entry_call(entries[0])
    assert 'arc_open(&arc_open_out0, va_input_path, "r");' in call

    harness = _template_harness(spec)
    assert 'arc_open(&arc_open_out0, va_input_path, "r");' in harness
    ok, why = validate_harness(harness, spec)
    assert ok, why


def test_lifecycle_plan_passing_a_value_context_is_rejected():
    """``T ctx; ... f(ctx)`` where ``f`` takes ``T *`` is a compile error.

    Regression: the type-guessed lifecycle plan emitted exactly that for a
    first-argument out-struct API, so the build died on incompatible pointer
    types instead of falling back to the derived entry template.
    """
    from types import SimpleNamespace

    from vulnagent.automation.harness_gen import (
        _lifecycle_plan_binds_context_safely,
    )

    work = EntryFunction(
        name="a_read_data", header="src/a.h",
        signature="int a_read_data(a_t *a, void *ptr, unsigned size)",
        return_type="int",
    )
    plan = SimpleNamespace(
        ctor=EntryFunction(
            name="a_open", header="src/a.h",
            signature="int a_open(a_t *a, const char *filename, const char *mode)",
            return_type="int",
        ),
        work=work,
        dtors=(),
        setup_calls=(
            "    a_t a_ctx;",
            "    int a_rc = a_open(&a_ctx, (const char *)g_text, (void *)0);",
        ),
        work_call="    a_read_data(a_ctx, (void *)0, n);",
        teardown_calls=(),
    )
    assert _lifecycle_plan_binds_context_safely(plan) is False
    # The documented shape -- address of the value context -- stays accepted.
    plan.work_call = "    a_read_data(&a_ctx, data, n);"
    assert _lifecycle_plan_binds_context_safely(plan) is True


def test_lifecycle_plan_passing_null_for_required_state_is_rejected():
    """Regression: a NULL runtime made the harness crash on the EMPTY input.

    A NULL handed to a pointer-to-struct parameter is a guaranteed null-deref,
    so the plan must be rejected rather than sealed as a one-execution
    "target crash" with no coverage.
    """
    from types import SimpleNamespace

    from vulnagent.automation.harness_gen import (
        _lifecycle_plan_binds_context_safely,
    )

    plan = SimpleNamespace(
        ctor=EntryFunction(
            name="e_ctx_new", header="src/e.h",
            signature="ECtx *e_ctx_new(ERuntime *rt)", return_type="ECtx *",
        ),
        work=EntryFunction(
            name="e_eval", header="src/e.h",
            signature="int e_eval(ECtx *ctx, const char *s)",
            return_type="int",
        ),
        dtors=(),
        setup_calls=(
            "    ECtx *e_ctx = e_ctx_new((void *)0);",
            "    int e_rc = e_ctx != NULL;",
        ),
        work_call="    e_eval(e_ctx, g_text);",
        teardown_calls=(),
    )
    assert _lifecycle_plan_binds_context_safely(plan) is False
    # Optional NULL callback slots (plain pointers, not context pointers) are
    # not judged here.
    plan.setup_calls = ("    ECtx *e_ctx = e_ctx_new(va_rt);",)
    plan.work_call = "    e_eval(e_ctx, g_text);"
    assert _lifecycle_plan_binds_context_safely(plan) is True


def test_owned_return_values_are_released_when_a_release_symbol_exists():
    """A refcounted handle returned by an entry must be released.

    Otherwise every execution leaks one reference and a destructor that asserts
    on outstanding objects aborts the whole campaign after a few units.
    """
    from vulnagent.automation.harness_gen import _entry_call

    entries = (
        EntryFunction(name="x_ctx_new", header="src/x.h",
                      signature="XCtx *x_ctx_new(void)", return_type="XCtx *"),
        EntryFunction(name="x_parse", header="src/x.h",
                      signature="int x_parse(XCtx *ctx, const char *text)",
                      return_type="int"),
        EntryFunction(name="x_eval", header="src/x.h",
                      signature="XValue x_eval(XCtx *ctx, const char *text)",
                      return_type="XValue"),
        EntryFunction(name="x_value_free", header="src/x.h",
                      signature="void x_value_free(XCtx *ctx, XValue v)",
                      return_type="void"),
    )
    spec = TargetSpec(
        name="xengine", source_url="local", workspace=Path("/tmp/ws"),
        language="c", build_system="make", header_files=("src/x.h",),
        entry_functions=entries, source_snapshot_id="snap-x",
        include_roots=("src",),
    )
    ev = next(e for e in entries if e.name == "x_eval")
    call = _entry_call(ev, overrides={0: "va_ctx"}, spec=spec)
    assert "XValue va_ret_x_eval = x_eval(va_ctx, g_text);" in call
    assert "x_value_free(va_ctx, va_ret_x_eval);" in call
    # Plain scalar returns have no release symbol and stay discarded.
    plain = _entry_call(entries[1], overrides={0: "va_ctx"}, spec=spec)
    assert "va_ret_x_parse" not in plain


def test_required_input_state_is_still_not_zero_initialized(tmp_path: Path):
    """The body rule must not turn real required state into an out-param."""
    from vulnagent.automation.harness_gen import derive_input_entry_candidates

    project = tmp_path / "engine"
    (project / "src").mkdir(parents=True)
    (project / "src" / "eng.c").write_text(
        "#include \"eng.h\"\n"
        "int eng_parse(eng_t *eng, const char *text) {\n"
        "  unsigned pos = eng->pos + 1;\n"
        "  return (int)pos + (int)text[0];\n"
        "}\n",
        encoding="utf-8",
    )
    entries = (
        EntryFunction(name="eng_parse", header="src/eng.h",
                      signature="int eng_parse(eng_t *eng, const char *text)",
                      return_type="int"),
    )
    spec = TargetSpec(
        name="engine", source_url="local", workspace=project,
        language="c", build_system="make", header_files=("src/eng.h",),
        entry_functions=entries, source_snapshot_id="snap-eng",
        include_roots=("src",), source_files=("src/eng.c",),
    )
    assert derive_input_entry_candidates(spec) == ()




def test_path_entry_harness_takes_its_materialized_path_from_the_environment():
    """Runtime reach evidence needs a per-run nonce path, not a fixed one.

    The static verdict must stay ``undetermined`` for a path entry -- only the
    smoke-run syscall observation may promote it.
    """
    from vulnagent.automation.harness_validity import (
        INPUT_REACH_UNDETERMINED,
        static_harness_validity,
    )

    entry = EntryFunction(
        name="x_open", header="include/libx.h",
        signature="int x_open(const char *filename, const char *mode)",
        return_type="int",
    )
    art = HarnessGenerator(_spec(entries=(entry,)), client=FakeOllamaDown()).generate()
    assert 'getenv("VULNAGENT_INPUT_PATH")' in art.harness_c
    assert '"/tmp/vulnagent_fuzz_input"' in art.harness_c

    validity = static_harness_validity(
        art.harness_c, known_entries=frozenset({"x_open"}),
    )
    assert validity.input_reach_state == INPUT_REACH_UNDETERMINED
    assert validity.input_reached_entry is False
