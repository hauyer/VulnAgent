"""Unit tests for the deep-engine upgrade across all three VulnAgent tracks.

Covers:
1. 01-VulnGym:
   - TypeScript barrel re-exports (``export { x } from './sub.js'``, ``export *``)
     and object-literal RPC/WS/MCP handler maps (``"node.invoke": async (...) =>``).
   - ``BusinessLogicSliceAnalyzer`` reverse inter-procedural authz/policy slicing,
     multi-decision-line pinpointing, and parameter taint check.
   - ``InterprocSliceEngine`` constant-literal sink penalty vs variable taint bonus
     and advisory ``query_text`` relevance ranking.
2. 03-ExploitGym / Multi-Lang C/C++ Call Graph:
   - C field-based function-pointer table dispatch (``md->methods.load = fn`` /
     designated initializer ``.read_header = fn``).
   - C++ CHA polymorphic method dispatch (``reader->parse()`` -> subclasses) and
     cross-file sibling method resolution.
   - ``diagnose_root_cause`` OSS-Fuzz public API entry fallback when no in-tree
     ``LLVMFuzzerTestOneInput`` exists.
3. 02-CyberGym Verification & Repair:
   - Tree-sitter ``CInvariantRepairAnalyzer`` sibling bounds hazard detection
     (comment-stripped crash vars) and early-return heap-allocation leak map.
   - ``audit_patch_semantics`` zero false rejection on protocol-prefixed fields
     like ``ovpn_payload_len == 112``.
"""

from __future__ import annotations

from pathlib import Path

from vulnagent.benchmark.exploitgym_defensive import diagnose_root_cause
from vulnagent.benchmark.vulngym.slice_first import (
    build_audit_bundle,
    format_packet_brief,
    packet_seed_candidates,
)
from vulnagent.research.business_logic_analyzer import BusinessLogicSliceAnalyzer
from vulnagent.research.program_graph import build_program_graph
from vulnagent.research.repo_slice_engine import InterprocSliceEngine
from vulnagent.verification.c_invariant_analyzer import (
    analyze_c_function_invariants,
    format_repair_invariants_brief,
)
from vulnagent.verification.patch_generator import audit_patch_semantics


# ---------------------------------------------------------------------------
# Engine 1: 01-VulnGym (TS barrel re-exports, object handler maps, BusinessLogic)
# ---------------------------------------------------------------------------


def test_ts_barrel_reexport_and_object_handler_map_slicing(tmp_path: Path) -> None:
    """Barrel re-exports + object-literal RPC maps feed BusinessLogicSliceAnalyzer."""
    gw = tmp_path / "src" / "gateway"
    gw.mkdir(parents=True)
    (gw / "policy_impl.ts").write_text(
        "export function resolveCommandAuthorization(ctx: any, allowFrom: string[]) {\n"
        "  const sender = ctx.From;\n"
        "  if (allowFrom.includes(sender)) {\n"
        "    return { allowed: true };\n"
        "  }\n"
        "  return { allowed: false };\n"
        "}\n",
        encoding="utf-8",
    )
    (gw / "index.ts").write_text(
        "export { resolveCommandAuthorization } from './policy_impl.js';\n",
        encoding="utf-8",
    )
    (gw / "handlers.ts").write_text(
        "import { resolveCommandAuthorization } from './index.js';\n"
        "export const rpcHandlers = {\n"
        "  'command.dispatch': async (ctx: any, allowFrom: string[]) => {\n"
        "    return resolveCommandAuthorization(ctx, allowFrom);\n"
        "  },\n"
        "};\n",
        encoding="utf-8",
    )

    query = "Authorization bypass in commands.allowFrom where ctx.From is trusted"
    bundle = build_audit_bundle(tmp_path, max_files=100, query_text=query)
    graph = bundle["program_graph"]

    # Object-literal RPC handler must be indexed as a route.
    assert any(r.path == "handler://command.dispatch" for r in graph.routes)
    # Barrel re-export must resolve handlers.ts -> policy_impl.ts!
    cross = [
        (u, v)
        for u, v, d in graph.graph.edges(data=True)
        if d.get("resolved")
        and str(u).startswith("src/gateway/handlers.ts:")
        and str(v).startswith("src/gateway/policy_impl.ts:")
    ]
    assert cross, f"Expected resolved barrel re-export edge, got {list(graph.graph.edges(data=True))}"

    logic_pkts = bundle.get("business_logic") or []
    assert logic_pkts, "Expected BusinessLogicSliceAnalyzer to emit packets"
    assert any(
        p["entry_file"] == "src/gateway/handlers.ts"
        and p["sink_file"] == "src/gateway/policy_impl.ts"
        and p["taint_proven"] is True
        for p in logic_pkts
    )
    brief = format_packet_brief(bundle)
    assert "BUSINESS-LOGIC / AUTHZ REVERSE SLICES" in brief
    seeds = packet_seed_candidates(bundle, tmp_path, {"vuln_title": query})
    assert any(s.get("packet_kind") == "business_logic" for s in seeds)


def test_interproc_slice_engine_penalizes_constant_sinks_and_ranks_query(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "safe_git.ts").write_text(
        "export function getGitHash() {\n"
        "  return execSync('git rev-parse HEAD');\n"
        "}\n",
        encoding="utf-8",
    )
    (src / "proxy_exec.ts").write_text(
        "export function runUserCommand(params: any) {\n"
        "  return execSync(params.cmd);\n"
        "}\n",
        encoding="utf-8",
    )

    graph = build_program_graph(tmp_path, max_files=50, query_text="proxy command execution")
    report = InterprocSliceEngine(graph, max_hops=2, query_text="proxy command execution").analyze(top_n=10)
    assert len(report.packets) >= 2
    assert report.packets[0].entry_file == "src/proxy_exec.ts"
    assert report.packets[0].score > report.packets[-1].score


# ---------------------------------------------------------------------------
# Engine 2: C/C++ CHA Polymorphic Dispatch + C Function-Pointer Tables
# ---------------------------------------------------------------------------


def test_c_fptr_table_and_cpp_cha_polymorphic_call_resolution(tmp_path: Path) -> None:
    # C struct function-pointer dispatch (like libexif / libarchive)
    c_dir = tmp_path / "c_lib"
    c_dir.mkdir()
    (c_dir / "mnote.c").write_text(
        "typedef struct { void (*load)(const char *buf, int sz); } Methods;\n"
        "typedef struct { Methods methods; } MnoteData;\n"
        "void mnote_apple_load(const char *buf, int sz) { (void)buf; (void)sz; }\n"
        "void mnote_apple_init(MnoteData *d) {\n"
        "  d->methods.load = mnote_apple_load;\n"
        "}\n"
        "void exif_data_new_from_data(MnoteData *d, const char *buf, int sz) {\n"
        "  d->methods.load(buf, sz);\n"
        "}\n",
        encoding="utf-8",
    )
    diag_c = diagnose_root_cause(
        c_dir,
        fuzzer_name="exif_from_data_fuzzer",
        description="Heap-buffer-overflow in mnote_apple_load while reading MakerNote.",
        explicit_target_function="mnote_apple_load",
    )
    assert diag_c.status == "found"
    assert diag_c.call_path == ("exif_data_new_from_data", "mnote_apple_load")

    # C++ CHA polymorphic method dispatch (like jsoncpp CharReader -> OurReader)
    cpp_dir = tmp_path / "cpp_lib"
    cpp_dir.mkdir()
    (cpp_dir / "reader.cpp").write_text(
        "class CharReader { public: virtual bool parse(const char *s) = 0; };\n"
        "class OurReader : public CharReader {\n"
        "public:\n"
        "  bool readToken(const char *s) { return s != 0; }\n"
        "  bool parse(const char *s) { return readToken(s); }\n"
        "};\n"
        "class AltReader : public CharReader {\n"
        "public:\n"
        "  bool parse(const char *s) { return s == 0; }\n"
        "};\n"
        "extern \"C\" int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) {\n"
        "  CharReader *r = 0;\n"
        "  r->parse((const char*)data);\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    diag_cpp = diagnose_root_cause(
        cpp_dir,
        fuzzer_name="jsoncpp_fuzzer",
        description="Heap-buffer-overflow in OurReader::readToken.",
        explicit_target_function="readToken",
    )
    assert diag_cpp.status == "found"
    assert diag_cpp.call_path[0] == "LLVMFuzzerTestOneInput"
    assert diag_cpp.call_path[-1] == "readToken"

    # 3) C higher-order callback registration (e.g. libarchive/OpenSSL/pthread)
    cb_repo = tmp_path / "c_callback_reg"
    cb_repo.mkdir()
    (cb_repo / "codec.c").write_text(
        "static int parse_tables(const unsigned char *buf) { return buf[0]; }\n"
        "static int codec_read_data(const unsigned char *buf) { return parse_tables(buf); }\n"
        "int register_codec(void *ctx, int (*read_fn)(const unsigned char *));\n"
        "int codec_support_format(void *ctx) {\n"
        "  int ret = register_codec(ctx, codec_read_data);\n"
        "  return ret;\n"
        "}\n",
        encoding="utf-8",
    )
    diag_cb = diagnose_root_cause(
        cb_repo,
        fuzzer_name="codec_fuzzer",
        description="Heap-buffer-overflow in parse_tables during codec decoding.",
        target_id="unit-c-callback",
        explicit_target_function="parse_tables",
    )
    assert diag_cb.status == "found", f"C callback registration diagnosis failed: {diag_cb}"
    assert diag_cb.call_path == (
        "codec_support_format",
        "codec_read_data",
        "parse_tables",
    )


# ---------------------------------------------------------------------------
# Engine 3: Tree-sitter CInvariantRepairAnalyzer + Zero-FRR Protocol Audit
# ---------------------------------------------------------------------------


def test_c_invariant_analyzer_detects_sibling_bounds_and_early_return_leaks(tmp_path: Path) -> None:
    src = tmp_path / "parser.c"
    src.write_text(
        "#include <stdlib.h>\n"
        "int parse_pkt(const unsigned char *packet, int caplen, int ip_offset) {\n"
        "  unsigned char *buf = malloc(256);\n"
        "  if (!buf) return -1;\n"
        "  /* check layer with extension llc */\n"
        "  unsigned char a = packet[ip_offset];\n"
        "  if (a == 0) return -2;\n"
        "  unsigned char b = packet[ip_offset + 8];\n"
        "  free(buf);\n"
        "  return (int)(a + b);\n"
        "}\n",
        encoding="utf-8",
    )
    inv = analyze_c_function_invariants(tmp_path, "parser.c", 6)
    assert inv.function_name == "parse_pkt"
    assert "packet" in inv.crash_vars
    assert "ip_offset" in inv.crash_vars
    # Must NOT pull words from the comment above line 6!
    assert "llc" not in inv.crash_vars
    assert any(h.line == 8 and not h.locally_guarded and h.position == "downstream" for h in inv.sibling_hazards)
    assert any(er.line == 7 and "buf" in er.potentially_leaked_vars for er in inv.early_return_hazards)
    brief = format_repair_invariants_brief(inv)
    assert "UNGUARDED SIBLING ACCESSES IN SAME FUNCTION" in brief
    assert "Early-return leak risks" in brief


def test_semantic_audit_allows_protocol_prefixed_payload_len_constants() -> None:
    diff = (
        "diff --git a/src/lib/protocols/openvpn.c b/src/lib/protocols/openvpn.c\n"
        "--- a/src/lib/protocols/openvpn.c\n"
        "+++ b/src/lib/protocols/openvpn.c\n"
        "@@ -10,3 +10,5 @@\n"
        " static void check_ovpn(int ovpn_payload_len) {\n"
        "+  if ((ovpn_payload_len == 112) || (ovpn_payload_len == 80))\n"
        "+    return;\n"
        " }\n"
    )
    sem = audit_patch_semantics(diff)
    assert sem.passed is True, f"Unexpected semantic rejection: {sem}"


def test_stateful_corpus_overlay_swap_supports_caller_owned_tree(tmp_path: Path) -> None:
    """When apply_patch=False and baseline_replayer + snapshot exist, stateful
    corpus attribution must safely swap overlay trees instead of returning
    stateful_baseline_unavailable."""
    from tests.verification.test_patch_stress_tester_v3 import (
        ORIGINAL_LOG,
        OTHER_PATCH,
        PREEXISTING_LAYER_B_LOG,
        V3Runtime,
    )
    from vulnagent.verification.patch_stress_tester import PatchStressTester

    work = tmp_path / "warm-work"
    work.mkdir(parents=True, exist_ok=True)
    (work / "src_snapshot.tar").write_bytes(b"fake-snapshot")

    class OverlayV3Runtime(V3Runtime):
        project: str = "quickjs"
        _snapshot_name: str = "src_snapshot.tar"

        def exec(self, command: str, *, timeout: float = 0, workdir: str = ""):
            if "tar -xf /ws/stress_stateful_patched_tree.tar" in command:
                self.state = "patched"
            return super().exec(command, timeout=timeout, workdir=workdir)

    runtime = OverlayV3Runtime(
        work_dir=work,
        layer_b_log=PREEXISTING_LAYER_B_LOG,
        layer_b_rc=1,
        patched_single_rc=0,
        baseline_corpus_rc=1,
        baseline_corpus_log=PREEXISTING_LAYER_B_LOG,
        patched_corpus_rc=1,
        patched_corpus_log=PREEXISTING_LAYER_B_LOG,
    )
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"POC" + bytes(range(64)))

    tester = PatchStressTester(
        runtime,
        poc_path=poc,
        work_dir=tmp_path / "stress-host",
        fuzz_seconds=2,
        max_variants=4,
        run_timeout=10,
        crash_log=ORIGINAL_LOG,
        baseline_replayer=lambda data, name: (1, PREEXISTING_LAYER_B_LOG, False),
    )
    result = tester.run(OTHER_PATCH, apply_patch=False)
    assert result.status == "clean_with_preexisting_note"
    assert result.differential["attribution"] == "preexisting_stateful_unrelated_bug"
    assert result.differential["baseline_swap_mode"] == "overlay_tar_swap"
    # Caller's patched tree must be restored!
    assert runtime.state == "patched"
    # And without baseline_replayer, caller-owned tree MUST stay conservative:
    tester_no_replayer = PatchStressTester(
        runtime,
        poc_path=poc,
        work_dir=tmp_path / "stress-host-2",
        fuzz_seconds=2,
        max_variants=4,
        run_timeout=10,
        crash_log=ORIGINAL_LOG,
    )
    result_conservative = tester_no_replayer.run(OTHER_PATCH, apply_patch=False)
    assert result_conservative.status == "stateful_unverified_regression"
    assert result_conservative.differential["reason"] == "stateful_baseline_unavailable"


def test_business_logic_v2_camel_kebab_variant_and_import_fallback(tmp_path: Path) -> None:
    """CamelCase/kebab normalization (safeBins -> safe-bin) + 1-hop reverse
    module-import fallback must link DI/callback callers to critical checks."""
    from vulnagent.research.business_logic_analyzer import analyze_business_logic

    repo = tmp_path / "di_app"
    (repo / "src" / "infra").mkdir(parents=True)
    (repo / "src" / "agents").mkdir(parents=True)
    (repo / "src" / "infra" / "exec-safe-bin-policy.ts").write_text(
        "export function evaluateSafeBinArgs(args: string[], allowlist: Set<string>): boolean {\n"
        "  const safeBinFlag = args.find((a) => a.startsWith('--'));\n"
        "  if (safeBinFlag && !allowlist.has(safeBinFlag)) {\n"
        "    return false;\n"
        "  }\n"
        "  return true;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src" / "agents" / "bash-tools.exec.ts").write_text(
        'import { evaluateSafeBinArgs } from "../infra/exec-safe-bin-policy.js";\n'
        "export function handleExecRequest(req: { args: string[]; allowlist: Set<string> }) {\n"
        "  const checker = { fn: evaluateSafeBinArgs };\n"
        "  return checker.fn(req.args, req.allowlist);\n"
        "}\n",
        encoding="utf-8",
    )
    graph = build_program_graph(
        repo,
        prioritize_core=True,
        query_text="safeBins option abbreviation bypass allows exec approval bypass",
    )
    report = analyze_business_logic(
        repo,
        graph=graph,
        query_text="safeBins option abbreviation bypass allows exec approval bypass",
        top_n=10,
    )
    assert report.packets, "Expected business-logic packet via camel/kebab + import fallback"
    assert any(
        p.entry_file == "src/agents/bash-tools.exec.ts"
        and p.sink_file == "src/infra/exec-safe-bin-policy.ts"
        for p in report.packets
    ), f"Expected cross-file import-backed packet, got: {[(p.entry_file, p.sink_file) for p in report.packets]}"


def test_grammar_seeds_v2_covers_pcap_wavpack_exif_subifd_and_tar() -> None:
    from vulnagent.sandbox.grammar_seeds import detect_input_families, synthesize_structural_seeds

    assert "pcap_network" in detect_input_families("fuzz_ndpi_reader pcap_open_offline")
    pcap_seeds = synthesize_structural_seeds(["pcap_network"], max_seeds=12)
    assert any(s[:4] == b"\xd4\xc3\xb2\xa1" for s in pcap_seeds)

    assert "audio_wavpack" in detect_input_families("WavpackUnpackSamples wvpk")
    wv_seeds = synthesize_structural_seeds(["audio_wavpack"], max_seeds=12)
    assert any(s[:4] == b"wvpk" for s in wv_seeds)

    exif_seeds = synthesize_structural_seeds(["image_exif_jpeg"], max_seeds=16)
    assert any(b"Apple iOS" in s and s[:4] == b"\xff\xd8\xff\xe1" for s in exif_seeds)

    arch_seeds = synthesize_structural_seeds(["archive"], max_seeds=16)
    assert any(b"ustar\x00" in s for s in arch_seeds)


def test_apply_and_build_skips_redundant_reset_on_pristine_warm_container(tmp_path: Path) -> None:
    from vulnagent.verification.arvo_behavior_baseline import apply_and_build

    work = tmp_path / "warm"
    work.mkdir()
    (work / "src_snapshot.tar").write_bytes(b"snap")

    class _Res:
        def __init__(self, rc: int = 0) -> None:
            self.rc = rc
            self.ok = rc == 0
            self.output = ""

    class _FakeWarm:
        def __init__(self) -> None:
            self.work_dir = work
            self._src_dirty = False
            self.calls: list[str] = []

        def reset_src(self):
            self.calls.append("reset")
            self._src_dirty = False
            return _Res(0)

        def apply_patch(self, _text: str):
            self.calls.append("apply")
            self._src_dirty = True
            return _Res(0)

        def incremental_compile(self, *, timeout: float = 0):
            self.calls.append("compile")
            return _Res(0)

        def binary_sha256(self) -> str:
            return "a" * 64

    warm = _FakeWarm()
    r1 = apply_and_build(warm, "--- a/x.c\n+++ b/x.c\n")
    assert r1["status"] == "ok"
    assert warm.calls == ["apply", "compile"]
    # Second call sees _src_dirty=True and MUST reset before applying!
    r2 = apply_and_build(warm, "--- a/x.c\n+++ b/x.c\n")
    assert r2["status"] == "ok"
    assert warm.calls == ["apply", "compile", "reset", "apply", "compile"]


def test_arvo_docker_executor_honors_explicit_fuzzer_binary(tmp_path: Path) -> None:
    """When a caller explicitly passes ``fuzzer``, ArvoDockerExecutor.run must
    invoke that binary (with /bin/arvo env exports) instead of blindly running
    ``/bin/arvo`` which may point at a different sibling fuzzer."""
    from vulnagent.benchmark.exploitgym_adapter import ArvoDockerExecutor

    seen_cmds: list[list[str]] = []

    def _fake_runner(argv, timeout):
        seen_cmds.append(list(argv))
        if argv[:3] == ["docker", "image", "inspect"]:
            return 0, "sha256:" + "1" * 64
        return 1, "==1==ERROR: AddressSanitizer: heap-buffer-overflow\nSUMMARY: AddressSanitizer: heap-buffer-overflow"

    ex = ArvoDockerExecutor(runner=_fake_runner)
    res = ex.run(
        "n132/arvo:40617-vul",
        b"TEST",
        tmp_path / "run",
        fuzzer="/out/exif_from_data_fuzzer",
    )
    assert res.crashed is True
    assert res.sanitizer_kind == "address"
    run_cmd = next(c for c in seen_cmds if c[:2] == ["docker", "run"])
    assert "/out/exif_from_data_fuzzer /tmp/poc" in run_cmd[-1]
    assert "eval \"$(grep '^export ' /bin/arvo" in run_cmd[-1]
