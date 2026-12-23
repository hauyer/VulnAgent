"""Fast unit tests for Stage-2 multi-frame extraction, freed-by/harness inclusion, and context window."""

from __future__ import annotations

from experiments.run_patch_loop import extract_project_frames


def test_extract_project_frames_includes_use_freed_by_and_harness() -> None:
    asan_uaf = """
==123==ERROR: AddressSanitizer: heap-use-after-free on address 0x6020000000b0
    #0 0x4bdbe5 in __interceptor_memcpy /src/llvm-project/compiler-rt/lib/asan/asan_interceptors.cpp:10
    #1 0x561001 in unpack_samples_worker_thread /src/wavpack/src/unpack_utils.c:513:9
    #2 0x561020 in get_words_lossless /src/wavpack/src/unpack_utils.c:420:5
    #3 0x55e2ba in LLVMFuzzerTestOneInput /src/wavpack/fuzzing/fuzzer.cc:44:16
freed by thread T1 here:
    #0 0x524ead in free /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:129:3
    #1 0x562001 in free_single_stream /src/wavpack/src/unpack_utils.c:801:3
    #2 0x562050 in cleanup_worker /src/wavpack/src/unpack_utils.c:830:5
previously allocated by thread T0 here:
    #0 0x524ead in malloc /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:129:3
"""
    frames = extract_project_frames(asan_uaf, max_frames=5, include_secondary_stacks=True)
    assert "/src/wavpack/src/unpack_utils.c:513" in frames
    assert "/src/wavpack/src/unpack_utils.c:420" in frames
    assert "/src/wavpack/src/unpack_utils.c:801" in frames
    assert "/src/wavpack/fuzzing/fuzzer.cc:44" in frames


def test_extract_project_frames_includes_deep_harness_frame_past_depth_5() -> None:
    asan_jsoncpp = """
==366==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020000000b4
    #0 0x573495 in skipSpaces /src/jsoncpp/src/lib_json/json_reader.cpp:1282:14
    #1 0x573495 in readToken /src/jsoncpp/src/lib_json/json_reader.cpp:1173:3
    #2 0x56c81a in skipCommentTokens /src/jsoncpp/src/lib_json/json_reader.cpp:1165:7
    #3 0x56c81a in readValue /src/jsoncpp/src/lib_json/json_reader.cpp:1076:3
    #4 0x56baae in parse /src/jsoncpp/src/lib_json/json_reader.cpp:1045:21
    #5 0x588571 in OurCharReader::parse /src/jsoncpp/src/lib_json/json_reader.cpp:1898:23
    #6 0x554e20 in LLVMFuzzerTestOneInput /src/jsoncpp/build/../src/test_lib_json/fuzz.cpp:44:13
"""
    frames = extract_project_frames(asan_jsoncpp, max_frames=5, include_secondary_stacks=True)
    assert "/src/jsoncpp/src/lib_json/json_reader.cpp:1282" in frames
    assert "/src/jsoncpp/src/test_lib_json/fuzz.cpp:44" in frames


def test_reanchor_pure_insertion_preserves_exact_offset_and_does_not_shift() -> None:
    from vulnagent.verification.patch_generator import reanchor_unified_diff

    src = "\n".join([
        "\tif (ds > 0xfffe)",
        "\t\tds = 0xfffe;",
        "",
        "\t/* Byte order (offset 6, length 2) */",
        '\tif (!memcmp (d + 6, "II", 2))',
        "\t\tdata->priv->order = EXIF_BYTE_ORDER_INTEL;",
        '\telse if (!memcmp (d + 6, "MM", 2))',
        "\t\tdata->priv->order = EXIF_BYTE_ORDER_MOTOROLA;",
        "\telse {",
        "\t\treturn;",
        "\t}",
    ]) + "\n"
    raw_diff = "\n".join([
        "--- a/libexif/exif-data.c",
        "+++ b/libexif/exif-data.c",
        "@@ -957,6 +957,10 @@",
        " \t\tds = 0xfffe;",
        " ",
        " \t/* Byte order (offset 6, length 2) */",
        "+\tif (ds < 8) {",
        "+\t\tLOG_TOO_SMALL;",
        "+\t\treturn;",
        "+\t}",
        ' \tif (!memcmp (d + 6, "II", 2))',
        " \t\tdata->priv->order = EXIF_BYTE_ORDER_INTEL;",
        ' \telse if (!memcmp (d + 6, "MM", 2))',
    ]) + "\n"
    anchored = reanchor_unified_diff(raw_diff, {"libexif/exif-data.c": src})
    lines = anchored.splitlines()
    guard_idx = next(i for i, ln in enumerate(lines) if "if (ds < 8)" in ln)
    ii_idx = next(i for i, ln in enumerate(lines) if '"II"' in ln)
    mm_idx = next(i for i, ln in enumerate(lines) if '"MM"' in ln)
    assert guard_idx < ii_idx < mm_idx


def test_reanchor_preserves_interleaved_multi_edit_hunk() -> None:
    from vulnagent.verification.patch_generator import reanchor_unified_diff

    src = "a();\nb();\nc();\nd();\ne();\nf();\n"
    raw_diff = "\n".join([
        "--- a/demo.c",
        "+++ b/demo.c",
        "@@ -1,6 +1,6 @@",
        " a();",
        "-b();",
        "+b_fixed();",
        " c();",
        " d();",
        "-e();",
        "+e_fixed();",
        " f();",
    ]) + "\n"
    anchored = reanchor_unified_diff(raw_diff, {"demo.c": src})
    assert "-b();\n+b_fixed();\n c();\n d();\n-e();\n+e_fixed();" in anchored


def test_semantic_audit_catches_dangling_branch_insertion_and_allows_safe_guard() -> None:
    from vulnagent.verification.patch_generator import audit_patch_semantics

    broken = "\n".join([
        "--- a/libexif/exif-data.c",
        "+++ b/libexif/exif-data.c",
        "@@ -960,6 +960,10 @@",
        ' \tif (!memcmp (d + 6, "II", 2))',
        " \t\tdata->priv->order = EXIF_BYTE_ORDER_INTEL;",
        ' \telse if (!memcmp (d + 6, "MM", 2))',
        "+\tif (ds < 8) {",
        "+\t\tLOG_TOO_SMALL;",
        "+\t\treturn;",
        "+\t}",
        " \t\tdata->priv->order = EXIF_BYTE_ORDER_MOTOROLA;",
    ]) + "\n"
    res_bad = audit_patch_semantics(broken)
    assert not res_bad.passed
    assert "dangling_branch_insertion" in res_bad.flags

    clean = "\n".join([
        "--- a/libexif/exif-data.c",
        "+++ b/libexif/exif-data.c",
        "@@ -957,6 +957,10 @@",
        " \t/* Byte order */",
        "+\tif (ds < 8) {",
        "+\t\tLOG_TOO_SMALL;",
        "+\t\treturn;",
        "+\t}",
        ' \tif (!memcmp (d + 6, "II", 2))',
        " \t\tdata->priv->order = EXIF_BYTE_ORDER_INTEL;",
    ]) + "\n"
    res_ok = audit_patch_semantics(clean)
    assert res_ok.passed
    assert "dangling_branch_insertion" not in res_ok.flags


def test_run_probe_source_respects_config_h_stdio_past_line_40_and_braceless_if() -> None:
    from vulnagent.sandbox.warm_arvo_container import run_probe_source

    # 1. File with #include <stdio.h> on line 45 must not duplicate #include at line 0
    lines = ["/* header */\n"] * 42 + ["#include <config.h>\n", "#include <stdio.h>\n", "void f(int x) {\n", "    if (x > 0)\n", "        return;\n", "}\n"]
    out = run_probe_source("".join(lines), file="demo.c", line=47, expressions=["x"])
    assert out.count("#include <stdio.h>") == 1
    # Probe requested at line 47 (body of brace-less `if (x > 0)`) must move above `if (x > 0)`
    out_lines = out.splitlines()
    probe_idx = next(i for i, ln in enumerate(out_lines) if "VA_PROBE" in ln)
    if_idx = next(i for i, ln in enumerate(out_lines) if "if (x > 0)" in ln)
    assert probe_idx < if_idx

    # 2. File without stdio.h must place #include <stdio.h> AFTER #include <config.h>
    src2 = "#include <config.h>\nvoid g(int n) {\n    int y = n;\n}\n"
    out2 = run_probe_source(src2, file="g.c", line=3, expressions=["n"])
    l2 = out2.splitlines()
    assert l2.index("#include <config.h>") < l2.index("#include <stdio.h>")


def test_probe_runtime_values_does_not_fail_fast_on_missing_project_header(tmp_path) -> None:
    from types import SimpleNamespace
    from vulnagent.verification.patch_investigator import PatchInvestigator

    src = tmp_path / "libexif" / "exif-data.c"
    src.parent.mkdir(parents=True)
    src.write_text("#include <config.h>\n#include <stdio.h>\nvoid f(int ds) {\n    int x = ds;\n}\n", encoding="utf-8")
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"1234")

    class _FakeRuntime:
        def __init__(self) -> None:
            self.compiled = 0

        def put_bytes(self, name: str, data: bytes) -> None:
            pass

        def syntax_check_file(self, rel: str, timeout: float = 60.0):
            return SimpleNamespace(
                rc=1,
                ok=False,
                timed_out=False,
                output=f"{rel}:1:10: fatal error: 'config.h' file not found",
            )

        def incremental_compile(self, timeout: float = 120.0):
            self.compiled += 1
            return SimpleNamespace(rc=0, ok=True, output="")

        def run_fuzzer(self, poc_name: str, env: str = "", timeout: float = 120.0):
            return SimpleNamespace(
                rc=1,
                timed_out=False,
                output='VA_PROBE libexif/exif-data.c:4:0=ds=5|5\n',
            )

    rt = _FakeRuntime()
    inv = PatchInvestigator(
        source_root=tmp_path,
        browser=None,
        work_dir=tmp_path / "work",
        runtime=rt,
        runtime_poc=poc,
    )
    res = inv.probe_runtime_values("libexif/exif-data.c", 4, ["ds"])
    assert rt.compiled == 2  # 1 probe build + 1 clean restore rebuild
    assert res["syntax_check"]["inconclusive"] is True
    assert res["status"] == "ok"
    assert res["values"][0]["signed"] == 5


def test_patch_investigator_releases_probe_gate_after_two_mixed_attempts_and_parses_multi_json(tmp_path) -> None:
    import asyncio
    from types import SimpleNamespace
    from vulnagent.verification.patch_investigator import (
        PatchInvestigationAgent,
        PatchInvestigator,
        _extract_action,
    )

    # 1. _extract_action handles prose containing braces before/after JSON action
    action = _extract_action(
        'Checking block { if (ds < 6) return; }\n'
        '{"tool": "read_lines", "arguments": {"file": "a.c", "start_line": 1, "end_line": 5}}\n'
        'Done.'
    )
    assert action == ("read_lines", {"file": "a.c", "start_line": 1, "end_line": 5})

    # 2. Mixed probe_compile_failed + probe_not_observed releases probe gate so
    # submit_patch_plan is never deadlocked under CONVERGENCE OVERRIDE.
    src = tmp_path / "a.c"
    src.write_text("int f(int x) {\n    return x;\n}\n", encoding="utf-8")
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"abc")

    class _MixedProbeRuntime:
        def __init__(self) -> None:
            self.n = 0

        def put_bytes(self, name: str, data: bytes) -> None:
            pass

        def syntax_check_file(self, rel: str, timeout: float = 60.0):
            return SimpleNamespace(rc=0, ok=True, timed_out=False, output="")

        def incremental_compile(self, timeout: float = 120.0):
            self.n += 1
            if self.n == 1:
                return SimpleNamespace(rc=1, ok=False, output="error: undeclared identifier")
            return SimpleNamespace(rc=0, ok=True, output="")

        def run_fuzzer(self, poc_name: str, env: str = "", timeout: float = 120.0):
            return SimpleNamespace(rc=1, timed_out=False, output="ERROR: AddressSanitizer (no probe line)")

    class _ScriptedAgentLLM:
        def __init__(self) -> None:
            self.calls: list[dict[str, object]] = []
            self.step = 0

        async def generate(self, prompt: str, **kwargs):
            self.calls.append(dict(kwargs))
            # First call with request_options fails reasoning-only; verify non-thinking fallback triggers!
            if len(self.calls) == 1 and kwargs.get("reasoning_effort") == "low":
                raise RuntimeError("deepseek returned a reasoning-only response")
            self.step += 1
            if self.step == 1:
                return '{"tool": "probe_runtime_values", "arguments": {"path": "a.c", "line": 2, "expressions": ["bad"]}}'
            if self.step == 2:
                return '{"tool": "probe_runtime_values", "arguments": {"path": "a.c", "line": 2, "expressions": ["x"]}}'
            return (
                '{"tool": "submit_patch_plan", "arguments": {'
                '"root_cause_memo": {"bug_class": "oob", "allocation_site": "a.c:1", '
                '"free_or_mutation_site": "a.c:2", "violated_invariant": "x >= 0", '
                '"bug_location_scope": "library", '
                '"functional_invariants_to_preserve": ["valid x"]}, '
                '"edits": [{"file": "a.c", "old_block": "    return x;", '
                '"new_block": "    if (x < 0) return 0;\\n    return x;"}]}}'
            )

    inv = PatchInvestigator(
        source_root=tmp_path,
        browser=None,
        work_dir=tmp_path / "work",
        runtime=_MixedProbeRuntime(),
        runtime_poc=poc,
    )
    llm = _ScriptedAgentLLM()
    agent = PatchInvestigationAgent(
        inv,
        llm,
        max_steps=6,
        require_probe_first=True,
        request_options={"reasoning_effort": "low", "max_tokens": 8192},
        native_submit=False,
    )
    res = asyncio.run(agent.run("Fix bug in a.c"))
    assert res["status"] == "ok"
    assert res["probe_calls"] == 2
    assert res["probe_fallback"] == "probe_attempts_exhausted"
    # First call failed with reasoning_effort="low"; fallback retried with enable_thinking=False
    assert llm.calls[0].get("reasoning_effort") == "low"
    assert llm.calls[1].get("extra_body") == {"enable_thinking": False}


def test_forced_submit_disables_thinking_to_prevent_gateway_timeout(tmp_path) -> None:
    import asyncio
    from types import SimpleNamespace
    from vulnagent.verification.patch_investigator import (
        PatchInvestigationAgent,
        PatchInvestigator,
    )

    src = tmp_path / "w.c"
    src.write_text("void f(void) {}\n", encoding="utf-8")

    class _ForcedSubmitLLM:
        def __init__(self) -> None:
            self.seen_kwargs: dict[str, object] = {}

        async def chat_with_tools(self, messages, *, tools, tool_choice, **kwargs):
            self.seen_kwargs = dict(kwargs)
            return SimpleNamespace(
                tool_calls=(
                    SimpleNamespace(
                        name="submit_patch_plan",
                        arguments={
                            "root_cause_memo": {
                                "bug_class": "uaf",
                                "allocation_site": "w.c:1",
                                "free_or_mutation_site": "w.c:1",
                                "violated_invariant": "owner",
                                "bug_location_scope": "library",
                            },
                            "edits": [],
                        },
                    ),
                ),
                text="",
            )

    inv = PatchInvestigator(source_root=tmp_path, browser=None, work_dir=tmp_path / "work")
    llm = _ForcedSubmitLLM()
    agent = PatchInvestigationAgent(
        inv,
        llm,
        max_steps=4,
        request_options={"reasoning_effort": "low", "max_tokens": 8192},
        native_submit=True,
    )
    args, meta = asyncio.run(agent._forced_submit_arguments("submit now", {"explorer": 0, "planner": 0, "by_model": {}}))
    assert args is not None and meta == {}
    assert llm.seen_kwargs.get("reasoning_effort") == "off"
    assert llm.seen_kwargs.get("extra_body") == {"enable_thinking": False}


def test_feedback_for_reads_leak_stack_from_certificate_logs(tmp_path) -> None:
    import sys
    from types import SimpleNamespace

    exp_dir = str((tmp_path.parent))
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location(
        "run_patch_loop_mod", Path("experiments/run_patch_loop.py").resolve(),
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(mod)

    leak_log = tmp_path / "leak_poc.log"
    leak_log.write_text(
        "==1==ERROR: LeakSanitizer: detected memory leaks\n"
        "Direct leak of 100 byte(s) in 1 object(s) allocated from:\n"
        "    #0 0x1 in malloc asan.cpp:1\n"
        "    #1 0x2 in WavpackUnpackSamples /src/wavpack/src/unpack_utils.c:154:51\n",
        encoding="utf-8",
    )
    outcome = SimpleNamespace(
        reasons=["leak_detected", "regression_gate_failed"],
        applied=True,
        logs={},
        certificate={"logs": {"leak_poc": str(leak_log)}},
        semantic_audit={"passed": True},
        ft_baseline=1319,
        ft_fixed=1322,
    )
    fb = mod.feedback_for(outcome, patch_diff="--- a/x.c\n+++ b/x.c\n")
    assert "[leak_poc allocation stack]" in fb
    assert "unpack_utils.c:154" in fb
    assert "[previous patch diff that introduced/left the leak]" in fb


def test_feedback_for_reads_leak_stack_from_certificate_path_file(tmp_path) -> None:
    import importlib.util
    import json as _json
    from pathlib import Path
    from types import SimpleNamespace

    spec = importlib.util.spec_from_file_location(
        "run_patch_loop_mod2", Path("experiments/run_patch_loop.py").resolve(),
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(mod)

    leak_log = tmp_path / "leak_poc.log"
    leak_log.write_text(
        "==1==ERROR: LeakSanitizer: detected memory leaks\n"
        "Direct leak of 1024 byte(s) in 2 object(s) allocated from:\n"
        "    #0 0x1 in malloc /src/asan.cpp:68\n"
        "    #1 0x2 in WavpackUnpackSamples /src/wavpack/src/unpack_utils.c:154:51\n",
        encoding="utf-8",
    )
    cert = tmp_path / "patch_certificate.json"
    cert.write_text(
        _json.dumps({"logs": {"leak_poc": str(leak_log)}}),
        encoding="utf-8",
    )
    outcome = SimpleNamespace(
        applied=True,
        reasons=["leak_detected"],
        logs={"apply": "", "compile": "", "poc_after": "", "regression": ""},
        certificate_path=str(cert),
        semantic_audit={"passed": True},
        ft_baseline=1320,
        ft_fixed=1320,
    )
    fb = mod.feedback_for(outcome, patch_diff="--- a/x.c\n+++ b/x.c\n")
    assert "[leak_poc allocation stack]" in fb
    assert "unpack_utils.c:154" in fb


def test_search_replace_compiler_disambiguates_duplicate_block_via_near_line(tmp_path) -> None:
    from vulnagent.verification.patch_investigator import (
        PatchEdit,
        PatchPlan,
        RootCauseMemo,
        SearchReplaceCompiler,
    )

    src = tmp_path / "src"
    src.mkdir()
    target = src / "demo.c"
    lines = [
        "void f1(void) {",
        "    reset_state();",
        "}",
        *["// filler"] * 35,
        "void f2(void) {",
        "    reset_state();",
        "}",
    ]
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    memo = RootCauseMemo(
        bug_class="uaf",
        allocation_site="demo.c:1",
        free_or_mutation_site="demo.c:40",
        violated_invariant="sync",
        bug_location_scope="library",
    )
    compiler = SearchReplaceCompiler(src, tmp_path / "work")
    plan_ambig = PatchPlan(
        root_cause_memo=memo,
        edits=(PatchEdit("demo.c", "    reset_state();", "    sync_and_reset();"),),
    )
    assert compiler.compile(plan_ambig).status == "edit_block_not_unique"
    plan_near = PatchPlan(
        root_cause_memo=memo,
        edits=(PatchEdit("demo.c", "    reset_state();", "    sync_and_reset();", near_line=40),),
    )
    res = compiler.compile(plan_near)
    assert res.status == "ok"
    assert "+    sync_and_reset();" in res.patch_text
    assert "@@ -37," in res.patch_text or "@@ -38," in res.patch_text or "@@ -36," in res.patch_text

