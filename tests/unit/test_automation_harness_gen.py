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
    assert "x_parse" in art.harness_c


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
                      signature="void lxb_html_parse()", return_type="void"),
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
                      signature="int uavs3d_decode()", return_type="int"),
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
    assert "RouteTable route_table_lookup_arg0 = {0};" in harness
    assert "route_table_lookup(&route_table_lookup_arg0" in harness
    assert "route_table_reset" not in harness
    assert "route_table_reset((void *)data)" not in harness
