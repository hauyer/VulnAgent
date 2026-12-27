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
    assert any(s.startswith(b"Rar!\x1a\x07\x01\x00") and len(s) > 28 for s in arch_seeds)

    raster_seeds = synthesize_structural_seeds(["image_raster"], max_seeds=16)
    assert any(s.startswith(b"\x89PNG\r\n\x1a\n") and b"IDAT" in s for s in raster_seeds)
    assert any(s.startswith(b"\x53\x80\xf6\x34") for s in raster_seeds)

    xml_seeds = synthesize_structural_seeds(["xml"], max_seeds=16)
    assert any(b"<!ELEMENT" in s and s.count(b"(") >= 20 for s in xml_seeds)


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


def test_warm_arvo_container_reset_recreates_pristine_overlay_without_sync(tmp_path: Path) -> None:
    """When overlay_build=True and sync_on_start=False, reset_src() must
    recreate the container so overlayfs upperdir build artifacts cannot drift
    directory readdir order across rounds."""
    from vulnagent.sandbox.warm_arvo_container import WarmArvoContainer

    src = tmp_path / "src"
    src.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    calls: list[list[str]] = []
    counter = {"n": 0}

    def _fake_runner(argv, timeout):
        calls.append(list(argv))
        if argv[:2] == ["docker", "run"]:
            counter["n"] += 1
            return 0, f"cid-{counter['n']}\n"
        return 0, "ok"

    warm = WarmArvoContainer(
        image="n132/arvo:22244-vul",
        project="ndpi",
        fuzzer="fuzz_ndpi_reader",
        source_root=src,
        work_dir=work,
        runner=_fake_runner,
        overlay_build=True,
        sync_on_start=False,
    ).start()
    first_cid = warm.container_id
    first_name = warm.name
    warm._src_dirty = True

    res = warm.reset_src()
    assert res.ok is True
    assert "recreated pristine overlay container" in res.output
    assert warm.container_id != first_cid
    assert warm.name != first_name
    assert warm._src_dirty is False
    assert any(c[:3] == ["docker", "rm", "-f"] and first_cid in c for c in calls)
    assert sum(1 for c in calls if c[:2] == ["docker", "run"]) == 2
    warm.close()


def test_content_anchor_case_variants_and_no_byte_cap_starvation(tmp_path: Path) -> None:
    """Case-variant expansion (session_status -> session-status) and path/content
    matching must survive past max_scan_bytes without alphabetical starvation."""
    from vulnagent.research.program_graph import (
        extract_content_anchor_literals,
        select_content_anchored_files,
    )

    lits = dict(extract_content_anchor_literals("openclaw session_status visibility bypass in set-profile"))
    low_keys = {k.lower() for k in lits}
    assert "session-status" in low_keys
    assert "sessionstatus" in low_keys
    assert "setprofile" in low_keys
    # Alphanumeric GitHub GHSA IDs must NOT pollute content anchor literals.
    ghsa_lits = dict(extract_content_anchor_literals("bypass in GHSA-7jp6-r74r-995q set-profile"))
    assert not any("7jp6" in k.lower() for k in ghsa_lits)
    # Top-level tools/ remains non-production dev tooling, while nested
    # src/.../tools/ and packages/.../tools/ are admitted as production app code.
    from vulnagent.research.program_graph import is_non_production_path
    assert is_non_production_path("tools/lint.py") is True
    assert is_non_production_path("src/agents/tools/session-status-tool.ts") is False
    assert is_non_production_path("packages/mcp/src/tools/handler.ts") is False

    # Build a synthetic repo where earlier alphabetical files exceed a tiny
    # max_scan_bytes budget, and verify a late-alphabet file matching the
    # kebab variant is STILL selected (not dropped by alphabetical cutoff!).
    found: list[tuple[str, Path]] = []
    for i in range(12):
        rel = f"src/a_filler_{i:02d}.ts"
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("export const x = '" + ("a" * 2048) + "';\n", encoding="utf-8")
        found.append((rel, p))
    target_rel = "src/z_tools/session-status-tool.ts"
    tp = tmp_path / target_rel
    tp.parent.mkdir(parents=True, exist_ok=True)
    tp.write_text("export function inspectSessionStatus(req: any) { return req.session_status; }\n", encoding="utf-8")
    found.append((target_rel, tp))

    picked = select_content_anchored_files(
        found,
        limit=4,
        query_text="session_status visibility guard bypass",
        max_scan_bytes=4096,  # Tiny head-cache cap << total repo bytes
    )
    picked_rels = {r for r, _ in picked}
    assert target_rel in picked_rels, f"Late-alphabet anchor dropped: {picked_rels}"


def test_business_logic_mount_entry_line_and_cross_same_diversity(tmp_path: Path) -> None:
    """Middleware mount call-sites refine entry_line to the exact mount line,
    and BusinessLogicSliceAnalyzer preserves cross-file + same-file diversity."""
    from vulnagent.research.business_logic_analyzer import analyze_business_logic

    src = tmp_path / "src" / "browser"
    src.mkdir(parents=True)
    (src / "server-middleware.ts").write_text(
        "export function installBrowserAuthMiddleware(app: any, token: string) {\n"
        "  app.use((req: any, res: any, next: any) => {\n"
        "    if (!token || req.headers.authorization !== token) {\n"
        "      return res.status(401).end();\n"
        "    }\n"
        "    return next();\n"
        "  });\n"
        "}\n",
        encoding="utf-8",
    )
    (src / "server.ts").write_text(
        "import { installBrowserAuthMiddleware } from './server-middleware.js';\n"
        "export function startBrowserServer(app: any, token: string) {\n"
        "  const a = 1;\n"
        "  const b = 2;\n"
        "  const c = 3;\n"
        "  const d = 4;\n"
        "  const e = 5;\n"
        "  const f = 6;\n"
        "  const g = 7;\n"
        "  const h = 8;\n"
        "  installBrowserAuthMiddleware(app, token);\n"
        "  return app;\n"
        "}\n",
        encoding="utf-8",
    )
    query = "Browser control authentication bypass in server-middleware.ts"
    graph = build_program_graph(tmp_path, max_files=50, prioritize_core=True, query_text=query)
    report = analyze_business_logic(tmp_path, graph=graph, query_text=query, top_n=10)
    cross = [
        p for p in report.packets
        if p.entry_file == "src/browser/server.ts" and p.sink_file == "src/browser/server-middleware.ts"
    ]
    assert cross, f"Expected cross-file server -> middleware packet, got {report.packets}"
    # Small route function keeps declaration entry line (L2), while sink pinpoints
    # the real body auth guard (L3 `if (!token ...)`), NEVER the signature line (L1)!
    assert cross[0].entry_line == 2, f"Expected clean entry declaration line 2, got {cross[0].entry_line}"
    assert cross[0].sink_line == 3, f"Expected body auth guard line 3, got {cross[0].sink_line}"
    # Same-file self-contained packet must ALSO be preserved alongside cross-file!
    same = [
        p for p in report.packets
        if p.entry_file == "src/browser/server-middleware.ts"
        and p.sink_file == "src/browser/server-middleware.ts"
    ]
    assert same, "Expected cross-file + same-file diversity in BusinessLogicSliceAnalyzer"


def test_c_invariant_pointer_alias_and_3stack_uaf_lifecycle(tmp_path: Path) -> None:
    """Pointer-alias dereferences (iph = (struct hdr *)&packet[off]; iph->ver)
    and 3-stack UAF shallow-copy ownership diff must be detected at 0 tokens."""
    from vulnagent.verification.c_invariant_analyzer import (
        analyze_c_function_invariants,
        analyze_c_uaf_lifecycle,
        format_repair_invariants_brief,
        format_uaf_lifecycle_brief,
    )
    from vulnagent.verification.patch_investigator import PatchInvestigationAgent, parse_asan_stacks

    # 1) Pointer-alias dereference hazard tracking (C struct cast parser)
    pkt = tmp_path / "pkt.c"
    pkt.write_text(
        "struct hdr { unsigned char ver; unsigned short flags; };\n"
        "struct hdr6 { unsigned char nxt; };\n"
        "int parse(const unsigned char *packet, int caplen, int off) {\n"
        "  struct hdr *h = (struct hdr *)&packet[off];\n"
        "  if (caplen >= off) {\n"
        "    unsigned short f = h->flags;\n"
        "    (void)f;\n"
        "  }\n"
        "  if (h->ver == 4) {\n"
        "    return 4;\n"
        "  } else if (h->ver == 6) {\n"
        "    struct hdr6 *h6 = (struct hdr6 *)&packet[off];\n"
        "    return h6->nxt;\n"
        "  }\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    inv = analyze_c_function_invariants(tmp_path, "pkt.c", 6)
    alias_vars = {a.alias_var for a in inv.alias_hazards if not a.locally_guarded}
    assert "h" in alias_vars and "h6" in alias_vars, f"Missing unguarded alias hazards: {inv.alias_hazards}"
    brief = format_repair_invariants_brief(inv)
    assert "POINTER-ALIAS DEREFERENCES OF CRASH BUFFER" in brief
    assert "struct hdr6 *" in brief

    # 2) 3-stack UAF shallow-copy ownership diff + post-free NULL mismatch bug
    uaf_dir = tmp_path / "uaf_proj"
    (uaf_dir / "src").mkdir(parents=True)
    (uaf_dir / "src" / "free_mod.c").write_text(
        "#include <stdlib.h>\n"
        "typedef struct { char *buf; char *aux; char *pre; } Stream;\n"
        "void free_stream(Stream *s) {\n"
        "  if (s->buf) { free(s->buf); s->buf = NULL; }\n"
        "  if (s->aux) { free(s->aux); s->aux = NULL; }\n"
        "  if (s->pre) { free(s->pre); s->aux = NULL; }\n"
        "}\n",
        encoding="utf-8",
    )
    (uaf_dir / "src" / "work.c").write_text(
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "typedef struct { char *buf; char *aux; char *pre; } Stream;\n"
        "void free_stream(Stream *s);\n"
        "void run_loop(Stream *s, int n) {\n"
        "  while (n--) {\n"
        "    s->buf = (char *)malloc(64);\n"
        "    Stream *copy = (Stream *)malloc(sizeof(Stream));\n"
        "    memcpy(copy, s, sizeof(Stream));\n"
        "    s->buf = NULL;\n"
        "    free_stream(copy);\n"
        "    free(copy);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    fake_asan = (
        "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x100\n"
        "READ of size 2 at 0x100 thread T2\n"
        "    #0 0x1 in run_loop /src/demo/src/work.c:11:5\n"
        "freed by thread T2 here:\n"
        "    #0 0x2 in free /src/llvm-project/asan.cpp:1\n"
        "    #1 0x3 in free_stream /src/demo/src/free_mod.c:4:17\n"
        "previously allocated by thread T0 here:\n"
        "    #0 0x4 in malloc /src/llvm-project/asan.cpp:2\n"
        "    #1 0x5 in run_loop /src/demo/src/work.c:7:22\n"
    )
    summary = parse_asan_stacks(fake_asan)
    uaf_inv = analyze_c_uaf_lifecycle(uaf_dir, summary)
    assert uaf_inv.error == ""
    assert "buf" in uaf_inv.freed_fields and "aux" in uaf_inv.freed_fields and "pre" in uaf_inv.freed_fields
    assert any("s->pre" in b and "s->aux" in b for b in uaf_inv.null_mismatch_bugs)
    assert uaf_inv.shallow_copies and uaf_inv.shallow_copies[0].in_loop is True
    assert "buf" in uaf_inv.shallow_copies[0].nullified_fields
    assert "aux" in uaf_inv.shallow_copies[0].unnullified_freed_fields
    uaf_brief = format_uaf_lifecycle_brief(uaf_inv)
    assert "SHALLOW STRUCT COPY / OWNERSHIP HANDOFF DETECTED" in uaf_brief
    assert "Post-free NULL mismatch bug" in uaf_brief

    # 3) Sliding-window observation compaction keeps recent 3 verbatim + probes intact
    obs = [
        "1. read_lines(a.c): " + ("x\n" * 600),
        "2. probe_runtime_values: VA_PROBE x=42 len=14",
        "3. read_lines(b.c): " + ("y\n" * 600),
        "4. read_lines(c.c): recent-1",
        "5. read_lines(d.c): recent-2",
        "6. read_lines(e.c): recent-3",
    ]
    comp = PatchInvestigationAgent._compact_observed(obs, compact_context=False, keep_recent=3)
    assert "VA_PROBE x=42 len=14" in comp
    assert "compacted" in comp
    assert "recent-1" in comp and "recent-2" in comp and "recent-3" in comp
    assert len(comp) < 4000


def test_incremental_patch_preserves_trailing_blank_context_line_and_rejects_duplicates(
    tmp_path: Path,
) -> None:
    """Multi-hunk diffs ending in a blank context line (` \\n`) must apply
    cleanly in prepare_patched_source_copy, and PatchInvestigator must reject
    duplicate previously-failed diffs in-turn."""
    import hashlib
    from vulnagent.research.code_browser import WorkspaceCodeBrowser
    from vulnagent.verification.patch_incremental import (
        compose_cumulative_patch,
        prepare_patched_source_copy,
    )
    from vulnagent.verification.patch_investigator import PatchInvestigator

    src = tmp_path / "src"
    src.mkdir()
    code = src / "demo.c"
    code.write_text(
        "int f(int x) {\n"
        "  int a = 1;\n"
        "  if (x < 0) return -1;\n"
        "  int b = 2;\n"
        "  int c = 3;\n"
        "\n"
        "  return a + b + c;\n"
        "}\n",
        encoding="utf-8",
    )
    diff1 = (
        "--- a/demo.c\n"
        "+++ b/demo.c\n"
        "@@ -1,6 +1,6 @@\n"
        " int f(int x) {\n"
        "   int a = 1;\n"
        "-  if (x < 0) return -1;\n"
        "+  if (x <= 0) return -1;\n"
        "   int b = 2;\n"
        "   int c = 3;\n"
        " \n"
    )
    # Must NOT fail with `corrupt patch` due to trailing `" \n"` context line!
    copied, err = prepare_patched_source_copy(src, diff1, tmp_path / "copy1")
    assert err == "" and copied is not None
    assert "if (x <= 0)" in (copied / "demo.c").read_text(encoding="utf-8")

    # Round 2 adds another edit and composes cleanly against pristine:
    diff2 = (
        "--- a/demo.c\n"
        "+++ b/demo.c\n"
        "@@ -4,5 +4,5 @@\n"
        "   int b = 2;\n"
        "   int c = 3;\n"
        " \n"
        "-  return a + b + c;\n"
        "+  return a + b + c + 1;\n"
        " }\n"
    )
    cum, cerr = compose_cumulative_patch(diff1, diff2, src, tmp_path / "work")
    assert cerr == "" and "if (x <= 0)" in cum and "a + b + c + 1" in cum

    # Duplicate-patch rejection inside PatchInvestigator.submit_patch_plan:
    inv1 = PatchInvestigator(src, WorkspaceCodeBrowser(src), work_dir=tmp_path / "w1")
    plan = {
        "root_cause_memo": {
            "bug_class": "bounds",
            "allocation_site": "demo.c:2",
            "free_or_mutation_site": "demo.c:3",
            "violated_invariant": "x > 0",
            "bug_location_scope": "library",
        },
        "edits": [{
            "file": "demo.c",
            "old_block": "  if (x < 0) return -1;",
            "new_block": "  if (x <= 0) return -1;",
        }],
    }
    r1 = inv1.submit_patch_plan(plan)
    assert r1["status"] == "ok"
    assert inv1.compile_result is not None
    sha1 = hashlib.sha256(inv1.compile_result.patch_text.encode("utf-8")).hexdigest()
    inv2 = PatchInvestigator(
        src, WorkspaceCodeBrowser(src), work_dir=tmp_path / "w2",
        rejected_patch_digests={sha1},
    )
    r2 = inv2.submit_patch_plan(plan)
    assert r2["status"] == "duplicate_patch_rejected"


def test_crlf_line_ending_patch_fallback_in_warm_and_validator(tmp_path: Path) -> None:
    """Both WarmArvoContainer.apply_patch and ContainerPatchValidator must fall
    back to `git apply --ignore-space-change` when GNU patch reports
    'different line endings' (e.g. IBM decNumber.c CRLF files)."""
    from vulnagent.sandbox.warm_arvo_container import WarmArvoContainer
    from vulnagent.verification.container_patch_validator import ContainerPatchValidator

    src = tmp_path / "src"
    src.mkdir()
    warm_cmds: list[str] = []

    def _warm_runner(argv, *, timeout):
        if argv[1] == "run":
            return 0, "cid-crlf"
        if argv[1] == "exec":
            warm_cmds.append(argv[-1])
        return 0, ""

    warm = WarmArvoContainer(
        image="n132/arvo:61235-vul", project="jq", fuzzer="jq_fuzz_compile",
        source_root=src, work_dir=tmp_path / "warm", runner=_warm_runner,
    )
    warm.start()
    res = warm.apply_patch("--- a/x.c\n+++ b/x.c\n@@ -1 +1 @@\n-a\n+b\n")
    assert res.ok
    assert any(
        "different line endings" in cmd and "git apply --ignore-space-change" in cmd
        for cmd in warm_cmds
    )

    val_scripts: list[str] = []

    def _val_runner(argv, *, timeout):
        val_scripts.append(argv[-1])
        return 0, ""

    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"1+2")
    corp = tmp_path / "corpus"
    corp.mkdir()
    (corp / "s1").write_bytes(b"1")
    validator = ContainerPatchValidator(runner=_val_runner)
    validator.validate(
        image="n132/arvo:61235-vul", fuzzer="jq_fuzz_compile", poc=poc,
        corpus_dir=corp,
        patch_text="--- a/x.c\n+++ b/x.c\n@@ -1 +1 @@\n-a\n+b\n",
        out_dir=tmp_path / "val_out", project="jq",
    )
    compile_script = next(s for s in val_scripts if "patch -p1 < /ws/patch.diff" in s)
    assert "different line endings" in compile_script
    assert "git apply --ignore-space-change" in compile_script


def test_duplicate_patch_rejected_keeps_agent_loop_alive_for_revision(tmp_path: Path) -> None:
    """When submit_patch_plan returns duplicate_patch_rejected before max_steps,
    PatchInvestigationAgent must keep the loop alive so the model submits a
    genuinely different edit instead of exiting immediately with no_diff."""
    import asyncio
    import hashlib
    import json
    from vulnagent.research.code_browser import WorkspaceCodeBrowser
    from vulnagent.verification.patch_investigator import (
        PatchInvestigationAgent,
        PatchInvestigator,
    )

    src = tmp_path / "src"
    src.mkdir()
    (src / "demo.c").write_text(
        "int f(int x) {\n  if (x < 0) return -1;\n  return x + 1;\n}\n",
        encoding="utf-8",
    )
    memo = {
        "bug_class": "bounds",
        "allocation_site": "demo.c:1",
        "free_or_mutation_site": "demo.c:2",
        "violated_invariant": "x > 0",
        "bug_location_scope": "library",
    }
    dup_plan = {
        "root_cause_memo": memo,
        "edits": [{"file": "demo.c", "old_block": "  if (x < 0) return -1;", "new_block": "  if (x <= 0) return -1;"}],
    }
    alt_plan = {
        "root_cause_memo": memo,
        "edits": [{"file": "demo.c", "old_block": "  return x + 1;", "new_block": "  return x > 100 ? 100 : x + 1;"}],
    }
    inv_seed = PatchInvestigator(src, WorkspaceCodeBrowser(src), work_dir=tmp_path / "seed")
    assert inv_seed.submit_patch_plan(dup_plan)["status"] == "ok"
    dup_sha = hashlib.sha256(inv_seed.compile_result.patch_text.encode("utf-8")).hexdigest()

    class _TwoStepLLM:
        def __init__(self) -> None:
            self.calls = 0

        async def generate(self, prompt: str, **_kwargs):
            self.calls += 1
            if self.calls == 1:
                return json.dumps({"tool": "submit_patch_plan", "arguments": dup_plan})
            assert "DUPLICATE PATCH REJECTED" in prompt
            return json.dumps({"tool": "submit_patch_plan", "arguments": alt_plan})

    inv = PatchInvestigator(
        src, WorkspaceCodeBrowser(src), work_dir=tmp_path / "run",
        rejected_patch_digests={dup_sha},
    )
    agent = PatchInvestigationAgent(inv, _TwoStepLLM(), max_steps=3, native_submit=False)
    out = asyncio.run(agent.run("fix demo.c"))
    assert out["status"] == "ok"
    assert "x > 100" in out["patch_text"]
    assert any(t.get("status") == "duplicate_patch_rejected" for t in out["trace"])


def test_stress_crash_log_excerpt_preserves_asan_frames_over_shadow_bytes() -> None:
    """_extract_crash_log_excerpt must preserve ERROR + stack frames + SUMMARY
    instead of slicing only the trailing 1.6KB ASan shadow-byte table."""
    from vulnagent.verification.patch_stress_tester import _extract_crash_log_excerpt

    fake_log = (
        "INFO: Running 1 inputs\n"
        "==16450==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020\n"
        "READ of size 2 at 0x6020 thread T0\n"
        "    #0 0x5555 in ndpi_workflow_process_packet /src/ndpi/example/reader_util.c:1598:12\n"
        "    #1 0x5556 in LLVMFuzzerTestOneInput /src/ndpi/fuzz/fuzz_ndpi_reader.c:82:5\n"
        "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/ndpi/example/reader_util.c:1598\n"
        "Shadow bytes around the buggy address:\n"
        + ("  0x0c0480000b70: fa fa 00 04 fa fa 00 04 fa fa 00 04 fa fa 00 04\n" * 40)
        + "==16450==ABORTING\n"
    )
    excerpt = _extract_crash_log_excerpt(fake_log, max_chars=2800)
    assert "ERROR: AddressSanitizer: heap-buffer-overflow" in excerpt
    assert "reader_util.c:1598" in excerpt
    assert "SUMMARY: AddressSanitizer" in excerpt
    assert "Shadow bytes around" not in excerpt


def test_stateful_unverified_regression_promotes_incremental_base() -> None:
    """A verified, leak-clean patch blocked only by stateful_unverified_regression
    or introduced_regression must promote to stress_variant_repair so the next
    round composes on top of it instead of reverting to an earlier round."""
    from types import SimpleNamespace
    from vulnagent.verification.multi_round_patch_runner import incremental_kind_for_outcome

    outcome = SimpleNamespace(
        applied=True,
        poc_exit_code_after=0,
        poc_no_longer_triggers=True,
        leak_check_status="clean",
        ft_baseline=3530,
        ft_fixed=3533,
        reasons=[],
        patched_build_sha256="b" * 64,
        vuln_build_sha256="a" * 64,
        semantic_audit={"passed": True},
    )
    assert incremental_kind_for_outcome(
        outcome, {"status": "stateful_unverified_regression"},
    ) == "stress_variant_repair"
    assert incremental_kind_for_outcome(
        outcome, {"status": "introduced_regression"},
    ) == "stress_variant_repair"


def test_uaf_v3_enclosing_loop_guard_and_width_narrowing_detection(tmp_path: Path) -> None:
    """analyze_c_uaf_lifecycle must skip closed sibling inner while-loops, find
    the real enclosing loop re-entry guard, capture the enqueue branch guard,
    and surface 64->32-bit width-narrowing progress casts."""
    from vulnagent.verification.c_invariant_analyzer import (
        analyze_c_uaf_lifecycle,
        format_uaf_lifecycle_brief,
    )

    src = tmp_path / "src"
    src.mkdir()
    (src / "worker.c").write_text(
        "void free_stream(Stream *s) {\n"
        "  free(s->buf);\n"
        "  s->buf = NULL;\n"
        "  free(s->extra);\n"
        "}\n"
        "void run_loop(Ctx *c, Stream *s, uint32_t samples) {\n"
        "  while (samples) {\n"
        "    if (s->pos >= s->end) {\n"
        "      s->buf = malloc(768);\n"
        "    }\n"
        "    uint32_t step = (uint32_t) (s->end - s->pos);\n"
        "    if (c->zero) {\n"
        "      int k = 4;\n"
        "      while (k--)\n"
        "        c->out[k] = 0;\n"
        "    } else if (c->ready && s->pos + samples > s->end) {\n"
        "      Stream *cp = malloc(sizeof(Stream));\n"
        "      memcpy(cp, s, sizeof(Stream));\n"
        "      s->buf = NULL;\n"
        "      enqueue_worker(cp, step);\n"
        "    }\n"
        "    samples -= step;\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    summary = {
        "causal_class": "cross_thread_uaf",
        "crash_frames": [{"file": "/src/proj/worker.c", "function": "run_loop", "line": 17}],
        "freed_by": [{"file": "/src/proj/worker.c", "function": "free_stream", "line": 2}],
        "previously_allocated_by": [{"file": "/src/proj/worker.c", "function": "run_loop", "line": 9}],
    }
    uaf = analyze_c_uaf_lifecycle(src, summary)
    assert uaf.shallow_copies
    sc = uaf.shallow_copies[0]
    assert sc.in_loop is True
    assert "s->pos >= s->end" in sc.loop_reentry_guard
    assert "c->ready" in sc.enqueue_branch_guard
    assert any("(uint32_t)" in w for w in sc.width_narrowing_progress)
    brief = format_uaf_lifecycle_brief(uaf)
    assert "WARNING: does NOT check `!s->buf`" in brief
    assert "WIDTH-NARROWING PROGRESS CAST" in brief


def test_grammar_seeds_v4_rar5_checksum_and_per_file_mutations() -> None:
    """Grammar Seeds v4 must emit pure-core Lua templates, RAR5 spec-valid LZ
    block checksums (0x5A ^ flags ^ size), and deterministic per-file mutants."""
    import hashlib
    from vulnagent.sandbox.grammar_seeds import (
        _minimal_rar5,
        generate_per_file_mutations,
        synthesize_structural_seeds,
    )

    rar = _minimal_rar5(b"lz.bin", method=1, unpacked_size=64, with_lz_block=True)
    assert rar.startswith(b"Rar!\x1a\x07\x01\x00")
    # Locate the 0xC7 block header byte (table_present|last|bits=7) and verify 0x5A XOR checksum
    idx = rar.find(b"\xc7")
    assert idx > 0 and idx + 2 < len(rar)
    bflags, bchk, bsz = rar[idx], rar[idx + 1], rar[idx + 2]
    assert bchk == ((0x5A ^ bflags ^ bsz) & 0xFF)

    lua_seeds = synthesize_structural_seeds(("lua",), max_seeds=32)
    assert any(b"local function" in s and b"setmetatable" not in s for s in lua_seeds)

    muts = generate_per_file_mutations([rar, b"BM" + b"\x00" * 64], max_mutants=64, rng_seed=7)
    assert len(muts) == 64
    assert len({hashlib.sha256(m).hexdigest() for m in muts}) == 64


def test_program_graph_boundary_quota_preserves_gateway_servers(tmp_path: Path) -> None:
    """select_content_anchored_files must reserve a boundary quota for server/gateway/
    router/middleware entry-point files even when advisory text only names a
    downstream extension file."""
    from vulnagent.research.program_graph import select_content_anchored_files

    found: list[tuple[str, Path]] = []
    # Create 40 unrelated files mentioning the downstream keyword + 1 gateway server
    for i in range(40):
        p = tmp_path / "src" / "ext" / f"mod_{i:02d}.ts"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("export function matrixAction() { return 'set-profile'; }\n", encoding="utf-8")
        found.append((f"src/ext/mod_{i:02d}.ts", p))
    gw = tmp_path / "src" / "gateway" / "mcp-http.ts"
    gw.parent.mkdir(parents=True, exist_ok=True)
    gw.write_text("export function startMcpHttpServer() {}\n", encoding="utf-8")
    found.append(("src/gateway/mcp-http.ts", gw))

    selected = select_content_anchored_files(
        found, limit=20, query_text="Matrix set-profile action authorization bypass",
    )
    selected_rels = {rel for rel, _ in selected}
    assert "src/gateway/mcp-http.ts" in selected_rels


def test_structured_crash_excerpt_preserves_freed_by_stack_for_uaf() -> None:
    """structured_crash_excerpt must keep both the top use frames and the
    `freed by thread` stack (up to 10 frames) so Layer-B UAF stress feedback
    surfaces the freeing caller to the next repair round."""
    from experiments.run_patch_loop import structured_crash_excerpt

    log = (
        "==390==ERROR: AddressSanitizer: heap-use-after-free on address 0x60700113eb08\n"
        "READ of size 8 at 0x60700113eb08 thread T0\n"
        "    #0 0x5b1e53 in find_own_property /src/quickjs/quickjs.c:5219:13\n"
        "    #1 0x5b1e53 in JS_DefineProperty /src/quickjs/quickjs.c:9034:11\n"
        "    #2 0x5f628d in build_backtrace /src/quickjs/quickjs.c:6520:9\n"
        "0x60700113eb08 is located 24 bytes inside of 72-byte region\n"
        "freed by thread T0 here:\n"
        "    #0 0x530022 in free /src/llvm/asan.cpp:52\n"
        "    #1 0x64b615 in free_object /src/quickjs/quickjs.c:5448:9\n"
        "    #8 0x5f5ceb in JS_Throw /src/quickjs/quickjs.c:6358:5\n"
        "    #9 0x5f5ceb in JS_ThrowError2 /src/quickjs/quickjs.c:6618:11\n"
        "Shadow bytes around the buggy address:\n"
        "  0x60700113eb00: fd fd fd\n"
    )
    out = structured_crash_excerpt(log, max_frames=5)
    assert "find_own_property" in out
    assert "freed by thread T0 here:" in out
    assert "JS_ThrowError2 /src/quickjs/quickjs.c:6618:11" in out
    assert "Shadow bytes" not in out


def test_active_crash_pivot_extracts_stress_uaf_and_local_context(tmp_path: Path) -> None:
    """When incremental repair pivots onto a Layer-B Stress UAF, active crash
    extraction and local context builder must capture BOTH use and freed-by sites."""
    from vulnagent.verification.patch_investigator import (
        _build_local_crash_context,
        _extract_active_crash_excerpt,
    )

    src = tmp_path / "src"
    src.mkdir()
    lines = [f"int dummy_{i}(void) {{ return {i}; }}" for i in range(1, 50)]
    lines[9] = "int use_fn(Obj *o) { return o->x; }"
    lines[29] = "void free_fn(Obj *o) { free(o); }"
    (src / "engine.c").write_text("\n".join(lines) + "\n", encoding="utf-8")

    stress_fb = (
        "STRESS GATE: status=stateful_unverified_regression\n"
        "Layer B ERROR + top 5 frames:\n"
        "==390==ERROR: AddressSanitizer: heap-use-after-free on address 0x6070\n"
        "#0 0x1000 in use_fn /src/proj/engine.c:10:5\n"
        "freed by thread T0 here:\n"
        "#0 0x2000 in free /src/llvm-project/asan.cpp:52\n"
        "#1 0x2001 in free_fn /src/proj/engine.c:30:5\n"
    )
    pivoted = _extract_active_crash_excerpt(stress_fb, "")
    assert "use_fn" in pivoted and "free_fn" in pivoted
    ctx = _build_local_crash_context(src, pivoted, radius=2)
    assert "Active active crash frame: engine.c:10 (use_fn)" in ctx
    assert "Active freed-by frame: engine.c:30 (free_fn)" in ctx


def test_repair_format_checksums_fixes_mutated_png_and_rar5() -> None:
    """repair_format_checksums must recompute valid PNG chunk CRC32 and RAR5
    header CRC32 + LZ block XOR checksum after byte mutation."""
    import struct
    import zlib
    from vulnagent.sandbox.grammar_seeds import (
        _minimal_png_custom,
        _minimal_rar5,
        repair_format_checksums,
    )

    png = bytearray(_minimal_png_custom(4, 4, 8, 3, plte_bytes=b"\x01\x02\x03", trns_bytes=b"\x80"))
    # Corrupt IHDR width byte (breaks CRC32)
    png[19] ^= 0x01
    fixed_png = repair_format_checksums(bytes(png))
    ihdr_len = struct.unpack(">I", fixed_png[8:12])[0]
    ihdr_type_body = fixed_png[12 : 16 + ihdr_len]
    ihdr_crc = struct.unpack(">I", fixed_png[16 + ihdr_len : 20 + ihdr_len])[0]
    assert ihdr_crc == (zlib.crc32(ihdr_type_body) & 0xFFFFFFFF)

    rar = bytearray(_minimal_rar5(b"t.bin", method=1, unpacked_size=32, with_lz_block=True))
    idx = rar.find(b"\xc7")
    assert idx > 0
    rar[idx + 2] ^= 0x03  # mutate block size -> breaks XOR checksum
    fixed_rar = repair_format_checksums(bytes(rar))
    assert fixed_rar[idx + 1] == ((0x5A ^ fixed_rar[idx] ^ fixed_rar[idx + 2]) & 0xFF)


def test_business_logic_2hop_barrel_reexport_links_entry_to_sink(tmp_path: Path) -> None:
    """BusinessLogicSliceAnalyzer must trace 2-hop barrel re-exports
    (entry -> barrel -> sink) so cross-module TS handlers pair with sinks."""
    from vulnagent.research.business_logic_analyzer import analyze_business_logic
    from vulnagent.research.program_graph import build_program_graph

    (tmp_path / "src" / "infra").mkdir(parents=True)
    (tmp_path / "src" / "agents").mkdir(parents=True)
    (tmp_path / "src" / "infra" / "policy-core.ts").write_text(
        "export function evaluateAllowPolicy(cmd: string, allowList: string[]) {\n"
        "  const allowed = allowList.includes(cmd) || cmd.startsWith('--');\n"
        "  if (!allowed) {\n"
        "    return false;\n"
        "  }\n"
        "  return true;\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "infra" / "index.ts").write_text(
        "export { evaluateAllowPolicy } from './policy-core';\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "agents" / "exec-handler.ts").write_text(
        "import { evaluateAllowPolicy } from '../infra/index';\n"
        "export function handleExecRequest(req: any) {\n"
        "  const ok = evaluateAllowPolicy(req.cmd, req.allowList);\n"
        "  return ok;\n"
        "}\n",
        encoding="utf-8",
    )
    graph = build_program_graph(tmp_path, query_text="evaluateAllowPolicy allowList bypass")
    report = analyze_business_logic(tmp_path, graph=graph, query_text="evaluateAllowPolicy allowList bypass")
    pairs = {(p.entry_file, p.sink_file) for p in report.packets}
    assert ("src/agents/exec-handler.ts", "src/infra/policy-core.ts") in pairs


def test_local_crash_context_reserves_non_allocator_freed_by_caller(tmp_path: Path) -> None:
    """Even when 4+ crash frames precede the freed-by stack, _build_local_crash_context
    must reserve slots for the outermost non-allocator freed-by caller."""
    from vulnagent.verification.patch_investigator import _build_local_crash_context

    src = tmp_path / "src"
    src.mkdir()
    lines = [f"int f_{i}(void) {{ return {i}; }}" for i in range(1, 140)]
    lines[9] = "int crash_0(Obj *o) { return o->x; }"
    lines[39] = "int crash_1(Obj *o) { return crash_0(o); }"
    lines[69] = "int crash_2(Obj *o) { return crash_1(o); }"
    lines[99] = "void js_free_rt(Obj *o) { free(o); }"
    lines[129] = "void JS_ThrowError2(Obj *o) { js_free_rt(o); }"
    (src / "vm.c").write_text("\n".join(lines) + "\n", encoding="utf-8")

    log = (
        "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x1000\n"
        "    #0 0x1 in crash_0 /src/proj/vm.c:10:5\n"
        "    #1 0x2 in crash_1 /src/proj/vm.c:40:5\n"
        "    #2 0x3 in crash_2 /src/proj/vm.c:70:5\n"
        "freed by thread T0 here:\n"
        "    #0 0x4 in free /src/llvm-project/asan.cpp:52\n"
        "    #1 0x5 in js_free_rt /src/proj/vm.c:100:5\n"
        "    #2 0x6 in JS_ThrowError2 /src/proj/vm.c:130:5\n"
    )
    ctx = _build_local_crash_context(src, log, radius=1, max_frames=4)
    assert "vm.c:10 (crash_0)" in ctx
    assert "Active freed-by frame: vm.c:130 (JS_ThrowError2)" in ctx


def test_synthesize_language_dictionary_emits_lua_xml_tokens() -> None:
    from vulnagent.sandbox.grammar_seeds import synthesize_language_dictionary

    lua_dict = synthesize_language_dictionary(("lua",))
    assert '"local "' in lua_dict and '"<close>"' in lua_dict and '"..."' in lua_dict
    xml_dict = synthesize_language_dictionary(("xml",))
    assert '"<!ELEMENT "' in xml_dict and '"<!DOCTYPE "' in xml_dict


def test_c_invariant_v4_detects_borrowed_field_reentrant_free_uaf(tmp_path: Path) -> None:
    """CInvariantRepairAnalyzer v4 must skip custom allocator wrappers in freed_by,
    identify the semantic freed struct slot, and detect when a crash_frames caller
    passes that slot un-pinned across intervening calls in the crashing callee."""
    from vulnagent.verification.c_invariant_analyzer import (
        analyze_c_uaf_lifecycle,
        format_uaf_lifecycle_brief,
    )
    from vulnagent.verification.patch_investigator import _build_local_crash_context

    src = tmp_path / "src"
    src.mkdir()
    (src / "vm.c").write_text(
        "void js_free_rt(void *rt, void *p) { free(p); }\n"
        "void free_object(void *rt, void *p) { js_free_rt(rt, p); }\n"
        "void JS_FreeValue(void *ctx, void *v) { free_object(ctx, v); }\n"
        "void JS_Throw(void *ctx, void *obj) {\n"
        "  JS_FreeValue(ctx, rt->current_exception);\n"
        "  rt->current_exception = obj;\n"
        "}\n"
        "int find_prop(void *p) { return ((int *)p)[0]; }\n"
        "void build_bt(void *ctx, void *error_obj, const char *fn) {\n"
        "  void *s = alloc_str(ctx, fn);\n"
        "  find_prop(error_obj);\n"
        "}\n"
        "int parse_err(void *ctx, const char *fn) {\n"
        "  JS_Throw(ctx, make_err(ctx));\n"
        "  build_bt(ctx, ctx->rt->current_exception, fn);\n"
        "  return -1;\n"
        "}\n",
        encoding="utf-8",
    )
    log = (
        "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x6070\n"
        "READ of size 8 at 0x6070 thread T0\n"
        "    #0 0x10 in find_prop /src/proj/vm.c:8:10\n"
        "    #1 0x11 in build_bt /src/proj/vm.c:11:3\n"
        "    #2 0x12 in parse_err /src/proj/vm.c:15:3\n"
        "freed by thread T0 here:\n"
        "    #0 0x20 in free /src/llvm-project/asan.cpp:52\n"
        "    #1 0x21 in js_free_rt /src/proj/vm.c:1:36\n"
        "    #2 0x22 in free_object /src/proj/vm.c:2:39\n"
        "    #3 0x23 in JS_FreeValue /src/proj/vm.c:3:40\n"
        "    #4 0x24 in JS_Throw /src/proj/vm.c:5:3\n"
    )
    from vulnagent.verification.patch_investigator import parse_asan_stacks

    parsed = parse_asan_stacks(log)
    uaf = analyze_c_uaf_lifecycle(src, parsed)
    assert uaf.free_function == "JS_Throw"
    assert "current_exception" in uaf.freed_fields
    assert len(uaf.borrowed_fields) == 1
    bf = uaf.borrowed_fields[0]
    assert bf.field_name == "current_exception"
    assert bf.borrowed_param == "error_obj"
    assert "parse_err" in bf.borrow_caller_site
    assert "build_bt" in bf.use_callee_site
    assert any("alloc_str" in c for c in bf.intervening_calls)
    brief = format_uaf_lifecycle_brief(uaf)
    assert "BORROWED-FIELD RE-ENTRANT FREE UAF DETECTED" in brief
    ctx = _build_local_crash_context(src, log, radius=2)
    assert "borrow caller frame: vm.c:15 (parse_err)" in ctx
    assert "semantic free owner frame: vm.c:5 (JS_Throw)" in ctx


def test_program_graph_v3_nested_template_ts_return_type_and_action_handlers(tmp_path: Path) -> None:
    """VulnGym Static Kernel v3.0 must:
    1. Handle nested template literals without desynchronizing downstream functions.
    2. Skip TS Promise<{ ... }> object return types to locate the real body brace.
    3. Index unquoted object-literal action/tool methods (execute / handleAction).
    4. Exclude *.suite.ts test suites from production graphs.
    5. Support 3-char security acronyms (jwt/url) + bilingual CJK security concepts.
    6. Resolve ambiguous instance-method calls via imported files.
    """
    from vulnagent.research.business_logic_analyzer import analyze_business_logic
    from vulnagent.research.program_graph import (
        build_program_graph,
        extract_query_priority_terms,
        is_non_production_path,
    )

    assert is_non_production_path("src/gateway/server.auth.suite.ts") is True
    assert is_non_production_path("src/gateway/server.auth.ts") is False

    terms = extract_query_priority_terms("JWT 认证缓存键碰撞导致身份认证绕过")
    assert "jwt" in terms and "auth" in terms and "cache" in terms

    # 1 & 2: nested template literal + Promise<{ ... }> return type + object execute handler
    ts_dir = tmp_path / "src"
    ts_dir.mkdir()
    (ts_dir / "policy.ts").write_text(
        "export function renderDoc(items: string[]): string {\n"
        "  return items.map((b) => `- \\`${b}\\`: ${items.map((f) => `\\`${f}\\``).join(', ')}`).join('\\n');\n"
        "}\n"
        "export function checkOptionFlag(flag: string, deniedFlags: Set<string>): boolean {\n"
        "  if (deniedFlags.has(flag)) {\n"
        "    return false;\n"
        "  }\n"
        "  return true;\n"
        "}\n",
        encoding="utf-8",
    )
    (ts_dir / "server.ts").write_text(
        "import { checkOptionFlag } from './policy.js';\n"
        "export async function startServer(port = 0): Promise<{\n"
        "  port: number;\n"
        "  close: () => Promise<void>;\n"
        "}> {\n"
        "  const ok = checkOptionFlag('--eval', new Set(['--eval']));\n"
        "  return { port, close: async () => { void ok; } };\n"
        "}\n"
        "export function createStatusTool() {\n"
        "  return {\n"
        "    name: 'session_status',\n"
        "    label: 'Session Status',\n"
        "    execute: async (_id: string, args: any) => {\n"
        "      const k = args.sessionKey;\n"
        "      if (args.guard && !k.startsWith('agent:')) {\n"
        "        return { allowed: false };\n"
        "      }\n"
        "      return { allowed: true };\n"
        "    },\n"
        "  };\n"
        "}\n",
        encoding="utf-8",
    )
    (ts_dir / "server.suite.ts").write_text(
        "export function registerSuite() { return 'session_status'; }\n",
        encoding="utf-8",
    )

    graph = build_program_graph(tmp_path, query_text="session_status guard bypass")
    assert "src/server.suite.ts" not in graph.files_indexed
    # Nested template literal must NOT prevent parsing checkOptionFlag!
    check_syms = [s for s in graph.symbols() if s.name == "checkOptionFlag"]
    assert check_syms and check_syms[0].start_line == 4 and check_syms[0].end_line == 9
    # Promise<{ ... }> return type must NOT truncate startServer!
    srv_syms = [s for s in graph.symbols() if s.name == "startServer"]
    assert srv_syms and srv_syms[0].end_line >= 8
    assert graph.graph.has_edge(srv_syms[0].id, check_syms[0].id)
    # Unquoted `execute: async (...) => {` must be indexed as a route/action!
    exec_syms = [s for s in graph.symbols() if s.file == "src/server.ts" and s.name == "execute"]
    assert exec_syms and exec_syms[0].start_line == 13
    # BusinessLogic must pin to the real guard line (L15), NOT `name: 'session_status'` (L11)!
    rep = analyze_business_logic(tmp_path, graph=graph, query_text="session_status guard bypass")
    assert rep.packets
    top = rep.packets[0]
    assert top.entry_file == "src/server.ts" and top.entry_line == 13
    assert top.sink_line == 15

    # 6: Import-scoped method resolution when method name is ambiguous across repo
    py_repo = tmp_path / "py_app"
    (py_repo / "auth").mkdir(parents=True)
    (py_repo / "other").mkdir(parents=True)
    (py_repo / "auth" / "jwt_mod.py").write_text(
        "class JwtMgr:\n"
        "    def auth_builder(self, token):\n"
        "        cache_key = f'jwt_{token[:20]}'\n"
        "        return cache_key\n",
        encoding="utf-8",
    )
    (py_repo / "other" / "dup_mod.py").write_text(
        "class OtherMgr:\n"
        "    def auth_builder(self, x):\n"
        "        return x\n",
        encoding="utf-8",
    )
    (py_repo / "auth" / "entry.py").write_text(
        "from auth.jwt_mod import JwtMgr\n"
        "def user_auth(mgr, token):\n"
        "    return mgr.auth_builder(token)\n",
        encoding="utf-8",
    )
    py_graph = build_program_graph(py_repo, query_text="JWT 认证缓存键碰撞")
    assert py_graph.graph.has_edge("auth/entry.py:user_auth", "auth/jwt_mod.py:JwtMgr.auth_builder")


def test_stack_overflow_mutual_recursion_cycle_invariant_detection(tmp_path: Path) -> None:
    """parse_asan_stacks + _build_causal_guidance must classify stack-overflow
    and extract the minimal repeating mutual-recursion cycle."""
    from vulnagent.verification.patch_investigator import (
        PatchInvestigationAgent,
        PatchInvestigator,
        parse_asan_stacks,
    )

    src = tmp_path / "src"
    src.mkdir()
    (src / "err.c").write_text("void throw_err(void) {}\nvoid build_bt(void) {}\n", encoding="utf-8")
    log = (
        "==1==ERROR: AddressSanitizer: stack-overflow on address 0x7ffc00\n"
        "    #0 0x10 in throw_err /src/proj/err.c:1:5\n"
        "    #1 0x11 in def_prop /src/proj/err.c:2:5\n"
        "    #2 0x12 in build_bt /src/proj/err.c:2:5\n"
        "    #3 0x13 in throw_err /src/proj/err.c:1:5\n"
        "    #4 0x14 in def_prop /src/proj/err.c:2:5\n"
        "    #5 0x15 in build_bt /src/proj/err.c:2:5\n"
    )
    parsed = parse_asan_stacks(log)
    assert parsed["causal_class"] == "stack_overflow"
    inv = PatchInvestigator(src, None, work_dir=tmp_path / "w", crash_log=log)
    agent = PatchInvestigationAgent(inv, llm=None)
    assert "DETECTED INFINITE RECURSION CYCLE" in agent._causal_guidance
    assert "throw_err@err.c:1 -> def_prop@err.c:2 -> build_bt@err.c:2 -> throw_err@err.c:1" in agent._causal_guidance


def test_program_graph_v4_go_cross_package_imports_and_multiline_ts_class_rpc(tmp_path: Path) -> None:
    """VulnGym v4.0 must extract Go cross-package imports, multiline TS class methods
    with object/generic return types, and multiline quoted RPC object-literal handlers."""
    from vulnagent.research.program_graph import build_program_graph

    # 1. Go cross-package import resolution
    go_repo = tmp_path / "go_repo"
    (go_repo / "internal" / "mcp").mkdir(parents=True)
    (go_repo / "internal" / "handler").mkdir(parents=True)
    (go_repo / "internal" / "mcp" / "client.go").write_text(
        "package mcp\n"
        "type MCPClient struct{}\n"
        "func NewClient(url string) *MCPClient {\n"
        "    return &MCPClient{}\n"
        "}\n"
        "func (c *MCPClient) Connect(url string) error {\n"
        "    return nil\n"
        "}\n",
        encoding="utf-8",
    )
    (go_repo / "internal" / "handler" / "mcp_service.go").write_text(
        'package handler\n'
        'import (\n'
        '    "example.com/app/internal/mcp"\n'
        ')\n'
        'func TestMCPService(rawURL string) error {\n'
        '    c := mcp.NewClient(rawURL)\n'
        '    return c.Connect(rawURL)\n'
        '}\n',
        encoding="utf-8",
    )
    go_graph = build_program_graph(go_repo, query_text="MCP SSRF Connect rawURL")
    assert go_graph.graph.has_edge(
        "internal/handler/mcp_service.go:TestMCPService",
        "internal/mcp/client.go:NewClient",
    )
    assert go_graph.graph.has_edge(
        "internal/handler/mcp_service.go:TestMCPService",
        "internal/mcp/client.go:MCPClient.Connect",
    )

    # 2. Multiline TS class method + multiline quoted RPC handler
    ts_repo = tmp_path / "ts_repo"
    (ts_repo / "src").mkdir(parents=True)
    (ts_repo / "src" / "server.ts").write_text(
        "export class StreamableServer {\n"
        "  async handleRequest<T>(\n"
        "    req: { headers: Record<string, string> },\n"
        "    cb: () => void,\n"
        "  ): Promise<{ ok: boolean; status: number }> {\n"
        "    cb();\n"
        "    return { ok: true, status: 200 };\n"
        "  }\n"
        "}\n"
        "export const deviceHandlers = {\n"
        '  "device.pair.approve": async ({\n'
        "    params,\n"
        "    respond,\n"
        "  }: {\n"
        "    params: Record<string, unknown>;\n"
        "    respond: (ok: boolean) => void;\n"
        "  }) => {\n"
        "    respond(Boolean(params));\n"
        "  },\n"
        "};\n",
        encoding="utf-8",
    )
    ts_graph = build_program_graph(ts_repo, query_text="device.pair.approve handleRequest")
    sym_names = {s.qualname for s in ts_graph.symbols()}
    assert "StreamableServer.handleRequest" in sym_names
    assert any(s.kind == "route" and s.name == "device.pair.approve" for s in ts_graph.symbols())


def test_business_logic_v4_prevents_single_symbol_starvation_and_ranks_importers_by_relevance(
    tmp_path: Path,
) -> None:
    """BusinessLogicSliceAnalyzer v4.0 must:
    1. Keep distinct functions in large files (no single-symbol starvation).
    2. Rank reverse importers by query/handler relevance rather than alphabetically.
    """
    from vulnagent.research.business_logic_analyzer import analyze_business_logic
    from vulnagent.research.program_graph import build_program_graph

    src = tmp_path / "src"
    src.mkdir()
    # Sink module imported by 18 alphabetically-earlier dummy utils + 1 relevant `z_webhook_handler.ts`
    (src / "token_policy.ts").write_text(
        "export function verifyPairingScope(token: string, scope: string): boolean {\n"
        "  if (!token) {\n"
        "    return false;\n"
        "  }\n"
        "  const allowed = scope === 'operator.admin';\n"
        "  return allowed;\n"
        "}\n",
        encoding="utf-8",
    )
    for i in range(18):
        (src / f"a_helper_{i:02d}.ts").write_text(
            "import { verifyPairingScope } from './token_policy';\n"
            f"export function helper_{i:02d}(x: string) {{\n"
            "  return verifyPairingScope(x, 'read');\n"
            "}\n",
            encoding="utf-8",
        )
    (src / "z_webhook_handler.ts").write_text(
        "import { verifyPairingScope } from './token_policy';\n"
        "export async function handlePairingWebhook(req: { token: string; scope: string }) {\n"
        "  const ok = verifyPairingScope(req.token, req.scope);\n"
        "  if (!ok) return { denied: true };\n"
        "  return { approved: true };\n"
        "}\n",
        encoding="utf-8",
    )
    # Multi-function file where func1 is big/noisy and func2 has the real tainted check
    noisy_lines = ["  const note = 'pairing scope token check';"] * 45
    (src / "multi_auth.ts").write_text(
        "export function verboseLogger(msg: string) {\n"
        + "\n".join(noisy_lines)
        + "\n  return msg;\n}\n\n"
        "export function enforcePairingScope(reqToken: string, reqScope: string) {\n"
        "  const scopeVal = reqScope;\n"
        "  const isAllowed = verifyPairingScope(reqToken, scopeVal);\n"
        "  if (!isAllowed) {\n"
        "    throw new Error('forbidden');\n"
        "  }\n"
        "  return true;\n"
        "}\n",
        encoding="utf-8",
    )
    q = "pairing webhook verifyPairingScope operator.admin scope bypass"
    graph = build_program_graph(tmp_path, query_text=q)
    report = analyze_business_logic(tmp_path, graph=graph, query_text=q, top_n=40)
    pairs = {(p.entry_file, p.sink_file) for p in report.packets}
    assert ("src/z_webhook_handler.ts", "src/token_policy.ts") in pairs
    sinks = {p.sink_symbol for p in report.packets if p.sink_file == "src/multi_auth.ts"}
    assert "enforcePairingScope" in sinks


def test_stack_overflow_v5_excerpt_24_frames_and_step0_cycle_promotion(tmp_path: Path) -> None:
    """structured_crash_excerpt must skip DEADLYSIGNAL banners and retain >=24 frames
    on stack-overflow; extract_crash_signature must skip sanitizer interceptors;
    _build_local_crash_context must promote recursion cycle caller and boundary frames."""
    from experiments.run_patch_loop import structured_crash_excerpt
    from vulnagent.verification.patch_investigator import _build_local_crash_context
    from vulnagent.verification.patch_stress_tester import extract_crash_signature

    src = tmp_path / "src"
    src.mkdir()
    c_lines = [f"int pad_{i}(void) {{ return {i}; }}" for i in range(1, 200)]
    c_lines[49] = "void build_bt(void *ctx, void *obj) { def_prop(ctx, obj); }"
    c_lines[99] = "void throw_err2(void *ctx, void *obj) { build_bt(ctx, obj); }"
    c_lines[149] = "void def_prop(void *ctx, void *obj) { throw_err2(ctx, obj); }"
    (src / "vm.c").write_text("\n".join(c_lines) + "\n", encoding="utf-8")

    raw_log = (
        "AddressSanitizer:DEADLYSIGNAL\n"
        "=================================================================\n"
        "==389==ERROR: AddressSanitizer: stack-overflow on address 0x7ffceb076b78\n"
        "    #0 0x4cff61 in printf_common(void*, char const*) /src/llvm-project/sanitizer_common.inc:496:3\n"
        "    #1 0x4d0a1c in __interceptor_vsnprintf /src/llvm-project/sanitizer_common.inc:1665:1\n"
        "    #2 0x5f5892 in throw_err2 /src/proj/vm.c:98:5\n"
        "    #3 0x5aee0b in def_prop /src/proj/vm.c:150:9\n"
        "    #4 0x5f7b0c in build_bt /src/proj/vm.c:50:5\n"
        "    #5 0x5f5dd6 in throw_err2 /src/proj/vm.c:100:9\n"
        "    #6 0x5aee0b in def_prop /src/proj/vm.c:150:9\n"
        "    #7 0x5f7b0c in build_bt /src/proj/vm.c:50:5\n"
        "    #8 0x5f5dd6 in throw_err2 /src/proj/vm.c:100:9\n"
        "    #9 0x5aee0b in def_prop /src/proj/vm.c:150:9\n"
        "    #10 0x5f7b0c in build_bt /src/proj/vm.c:50:5\n"
        "DEDUP_TOKEN: printf_common(void*,\n"
    )
    excerpt = structured_crash_excerpt(raw_log, max_frames=8)
    assert "ERROR: AddressSanitizer: stack-overflow" in excerpt
    assert "#10 0x5f7b0c in build_bt" in excerpt

    sig = extract_crash_signature(raw_log)
    assert sig["error_kind"] == "stack-overflow"
    assert sig["top_func"] == "throw_err2"
    assert sig["dedup_token"] == "throw_err2--def_prop--build_bt"

    ctx = _build_local_crash_context(src, excerpt, radius=1, max_frames=4)
    assert "recursion cycle caller frame: vm.c:100 (throw_err2)" in ctx
    assert "recursion cycle boundary frame: vm.c:50 (build_bt)" in ctx


def test_patch_investigator_sticky_thinking_off_preserves_timeout(tmp_path: Path) -> None:
    """When deep-round attempt 0 fails with ValueError (reasoning-only empty content),
    subsequent steps must skip straight to enable_thinking=False while preserving timeout_seconds."""
    import asyncio
    from vulnagent.verification.patch_investigator import (
        PatchInvestigationAgent,
        PatchInvestigator,
    )

    src = tmp_path / "src"
    src.mkdir()
    (src / "a.c").write_text("int f(int x) { return x; }\n", encoding="utf-8")

    seen_opts: list[dict] = []

    class FakeLLM:
        model = "deepseek-v4.1-flash"

        async def generate(self, prompt: str, **kwargs):
            seen_opts.append(dict(kwargs))
            if kwargs.get("reasoning_effort") == "low":
                raise ValueError("final content is required")
            if len(seen_opts) <= 2:
                return '{"tool":"read_lines","arguments":{"path":"a.c","start_line":1,"end_line":1}}'
            return '{"tool":"abstain","arguments":{"reason":"test done"}}'

    inv = PatchInvestigator(src, None, work_dir=tmp_path / "w", crash_log="")
    agent = PatchInvestigationAgent(
        inv,
        FakeLLM(),
        max_steps=4,
        compact_context=True,
        native_submit=False,
        request_options={"max_tokens": 6144, "reasoning_effort": "low", "timeout_seconds": 180.0},
    )
    res = asyncio.run(agent.run("fix a.c"))
    assert res["status"] == "abstained"
    # Step 1 tried low -> ValueError -> off (2 calls); Step 2 went straight to off (1 call)
    assert len(seen_opts) == 3
    assert seen_opts[0].get("reasoning_effort") == "low"
    assert seen_opts[1].get("reasoning_effort") == "off"
    assert seen_opts[1].get("timeout_seconds") == 180.0
    assert seen_opts[2].get("reasoning_effort") == "off"
    assert seen_opts[2].get("timeout_seconds") == 180.0


def test_vulngym_v5_route_path_literals_and_exact_endpoint_ranking(tmp_path: Path) -> None:
    """VulnGym v5.0 must extract `/route/path` literals, sort lit_weights by IDF,
    and rank the exact named RPC handler (`device.pair.approve`) ahead of sibling
    handlers (`device.pair.list`) in the same router file."""
    from vulnagent.research.business_logic_analyzer import analyze_business_logic
    from vulnagent.research.program_graph import (
        build_program_graph,
        extract_content_anchor_literals,
    )

    lits = extract_content_anchor_literals("POST /hooks/agent sessionKey override in device.pair.approve")
    lit_map = {v.lower(): k for v, k in lits}
    assert lit_map.get("/hooks/agent") == "route_path"
    assert lit_map.get("device.pair.approve") == "dotted"

    src = tmp_path / "src"
    src.mkdir()
    (src / "pairing.ts").write_text(
        "export function listPairings() { return []; }\n"
        "export function approveDevicePairing(id: string, scopes: string[]) {\n"
        "  if (!id) return null;\n"
        "  return { approved: true, scopes };\n"
        "}\n",
        encoding="utf-8",
    )
    (src / "devices.ts").write_text(
        "import { listPairings, approveDevicePairing } from './pairing';\n"
        "export const handlers = {\n"
        '  "device.pair.list": async ({ respond }: { respond: (x: unknown) => void }) => {\n'
        "    respond(listPairings());\n"
        "  },\n"
        '  "device.pair.approve": async ({\n'
        "    params,\n"
        "    respond,\n"
        "  }: { params: { id: string; scopes: string[] }; respond: (x: unknown) => void }) => {\n"
        "    respond(approveDevicePairing(params.id, params.scopes));\n"
        "  },\n"
        "};\n",
        encoding="utf-8",
    )
    q = "Gateway device.pair.approve authorization bypass privilege escalation"
    g = build_program_graph(tmp_path, query_text=q)
    rep = analyze_business_logic(tmp_path, graph=g, query_text=q, top_n=20)
    dev_pkts = [p for p in rep.packets if p.entry_file == "src/devices.ts" and p.sink_file == "src/pairing.ts"]
    assert dev_pkts
    assert dev_pkts[0].entry_line == 6  # exact `"device.pair.approve"` handler, not line 3 `list`


def test_cinvariant_v5_1_assertion_failure_excerpt_step0_and_signature(tmp_path: Path) -> None:
    """CInvariant v5.1 must preserve glibc `Assertion '...' failed` lines across
    structured_crash_excerpt -> _extract_active_crash_excerpt -> parse_asan_stacks ->
    _build_local_crash_context and sanitize `raise--abort--` into project frames."""
    from experiments.run_patch_loop import structured_crash_excerpt
    from vulnagent.verification.patch_investigator import (
        PatchInvestigationAgent,
        PatchInvestigator,
        _build_local_crash_context,
        _extract_active_crash_excerpt,
        parse_asan_stacks,
    )
    from vulnagent.verification.patch_stress_tester import extract_crash_signature

    src = tmp_path / "src"
    src.mkdir()
    lines = [f"int pad_{i}(void) {{ return {i}; }}" for i in range(1, 80)]
    lines[19] = "int update_label(int label, int count) { assert(label >= 0 && label < count); return label; }"
    lines[49] = "int parse_assign(int x) { return update_label(x, 4); }"
    (src / "parser.c").write_text("\n".join(lines) + "\n", encoding="utf-8")

    raw_log = (
        "fuzz_eval: parser.c:20: int update_label(int, int): Assertion `label >= 0 && label < count' failed.\n"
        "AddressSanitizer:DEADLYSIGNAL\n"
        "=================================================================\n"
        "==391==ERROR: AddressSanitizer: ABRT on unknown address 0x000000000187\n"
        "    #0 0x72d6f in raise (/lib/x86_64-linux-gnu/libc.so.6+0x4300b)\n"
        "    #1 0x72d6f in abort (/lib/x86_64-linux-gnu/libc.so.6+0x22858)\n"
        "    #2 0x72d6f in __assert_fail (/lib/x86_64-linux-gnu/libc.so.6+0x33fd5)\n"
        "    #3 0x75b4c in parse_assign /src/proj/parser.c:50:13\n"
        "DEDUP_TOKEN: raise--abort--\n"
    )
    excerpt = structured_crash_excerpt(raw_log, max_frames=8)
    assert "Assertion `label >= 0 && label < count' failed." in excerpt
    active = _extract_active_crash_excerpt("Layer B ERROR:\n" + excerpt, "")
    assert "Assertion `label >= 0 && label < count' failed." in active

    parsed = parse_asan_stacks(active)
    assert parsed["causal_class"] == "assertion_failure"
    assert parsed["assertion_func"] == "update_label"
    assert parsed["assertion_line"] == 20
    assert parsed["crash_frames"][0]["function"] == "update_label"

    sig = extract_crash_signature(raw_log)
    assert sig["dedup_token"] == "update_label--parse_assign"

    inv = PatchInvestigator(src, None, work_dir=tmp_path / "w", crash_log=active)
    agent = PatchInvestigationAgent(inv, llm=None)
    assert "assertion_failure at parser.c:20 in `update_label`" in agent._causal_guidance
    assert "NEVER delete, comment out, weaken, or disable `assert()`" in agent._causal_guidance

    ctx = _build_local_crash_context(src, active, radius=1, max_frames=4)
    assert "assertion site frame: parser.c:20 (update_label)" in ctx
    assert "assertion caller frame: parser.c:50 (parse_assign)" in ctx


def test_vulngym_v6_forward_entry_and_cha_polymorphic_slicing(tmp_path: Path) -> None:
    """VulnGym v6.0 must discover 1-hop forward entry->policy pairs when the policy
    file has no rare query literal, and bridge same-subsystem CHA polymorphic method
    dispatch (`webhook.ts` calling `provider.verifyWebhook(...)` -> `providers/telnyx.ts`)."""
    from vulnagent.research.business_logic_analyzer import analyze_business_logic
    from vulnagent.research.program_graph import build_program_graph

    ext = tmp_path / "extensions" / "synology-chat" / "src"
    ext.mkdir(parents=True)
    (ext / "security.ts").write_text(
        "export function checkSenderPolicy(sender: string, list: string[]): boolean {\n"
        "  if (!list || list.length === 0) return true;\n"
        "  return list.includes(sender);\n"
        "}\n",
        encoding="utf-8",
    )
    (ext / "webhook-handler.ts").write_text(
        "import { checkSenderPolicy } from './security';\n"
        "export async function handleSynologyWebhook(req: any) {\n"
        "  const allowed = checkSenderPolicy(req.user_id, req.dmPolicyList);\n"
        "  if (!allowed) return 403;\n"
        "  return 200;\n"
        "}\n",
        encoding="utf-8",
    )
    # Distractor files sharing generic `dmPolicy` term elsewhere so backward-only
    # could starve `security.ts`.
    other = tmp_path / "src" / "security"
    other.mkdir(parents=True)
    for i in range(6):
        (other / f"dm_policy_{i}.ts").write_text(
            f"export function evalDmPolicy{i}(dmPolicy: string, allowlist: string[]) {{\n"
            f"  if (dmPolicy === 'open') return allowlist.length >= 0;\n"
            f"  return false;\n"
            f"}}\n",
            encoding="utf-8",
        )
    q1 = "Synology Chat dmPolicy allowlist fail-open authorization bypass"
    g1 = build_program_graph(tmp_path, query_text=q1)
    rep1 = analyze_business_logic(tmp_path, graph=g1, query_text=q1, top_n=40)
    assert any(
        p.entry_file == "extensions/synology-chat/src/webhook-handler.ts"
        and p.sink_file == "extensions/synology-chat/src/security.ts"
        for p in rep1.packets
    )

    # CHA polymorphic dispatch inside `extensions/voice-call/src/`
    vc = tmp_path / "extensions" / "voice-call" / "src"
    (vc / "providers").mkdir(parents=True)
    (vc / "providers" / "telnyx.ts").write_text(
        "export class TelnyxProvider {\n"
        "  verifyWebhook(payload: string, pubKey?: string): boolean {\n"
        "    if (!pubKey) return true;\n"
        "    return payload.length > 0;\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    (vc / "webhook.ts").write_text(
        "export async function handleVoiceWebhook(provider: any, req: any) {\n"
        "  const ok = provider.verifyWebhook(req.body, req.publicKey);\n"
        "  if (!ok) return 401;\n"
        "  return 200;\n"
        "}\n",
        encoding="utf-8",
    )
    q2 = "voice-call TelnyxProvider.verifyWebhook missing publicKey fail open"
    g2 = build_program_graph(tmp_path, query_text=q2)
    rep2 = analyze_business_logic(tmp_path, graph=g2, query_text=q2, top_n=40)
    assert any(
        p.entry_file == "extensions/voice-call/src/webhook.ts"
        and p.sink_file == "extensions/voice-call/src/providers/telnyx.ts"
        for p in rep2.packets
    )


def test_vulngym_v6_workspace_package_and_express_route_promotion(tmp_path: Path) -> None:
    """MultiLangProgramGraph must resolve monorepo workspace package imports via
    package.json and default-export member bindings, and BusinessLogicSliceAnalyzer
    must promote cross-file Express router registrations as entrypoints."""
    import json as _json
    from vulnagent.research.business_logic_analyzer import analyze_business_logic
    from vulnagent.research.program_graph import build_program_graph

    # Workspace package `acme-components`
    comp = tmp_path / "packages" / "components"
    (comp / "src").mkdir(parents=True)
    (comp / "package.json").write_text(_json.dumps({"name": "acme-components"}), encoding="utf-8")
    (comp / "src" / "index.ts").write_text("export * from './utils';\n", encoding="utf-8")
    (comp / "src" / "utils.ts").write_text(
        "export function executeCustomCode(code: string) {\n"
        "  if (!code) return null;\n"
        "  return eval(code);\n"
        "}\n",
        encoding="utf-8",
    )

    srv = tmp_path / "packages" / "server" / "src"
    (srv / "routes").mkdir(parents=True)
    (srv / "controllers").mkdir(parents=True)
    (srv / "services").mkdir(parents=True)
    (srv / "services" / "account.service.ts").write_text(
        "export async function resetPassword(token: string | null) {\n"
        "  if (token == null) return { reset: true };\n"
        "  return { reset: false };\n"
        "}\n",
        encoding="utf-8",
    )
    (srv / "controllers" / "account.controller.ts").write_text(
        "import { resetPassword } from '../services/account.service';\n"
        "const resetPasswordHandler = async (req: any) => {\n"
        "  return resetPassword(req.body.token);\n"
        "};\n"
        "export default { resetPassword: resetPasswordHandler };\n",
        encoding="utf-8",
    )
    (srv / "routes" / "account.route.ts").write_text(
        "import express from 'express';\n"
        "import accountController from '../controllers/account.controller';\n"
        "const router = express.Router();\n"
        "router.post('/reset-password', accountController.resetPassword);\n"
        "export default router;\n",
        encoding="utf-8",
    )
    (srv / "controllers" / "nodes.ts").write_text(
        "import { executeCustomCode } from 'acme-components';\n"
        "export function runNode(req: any) {\n"
        "  return executeCustomCode(req.body.code);\n"
        "}\n",
        encoding="utf-8",
    )

    g = build_program_graph(tmp_path, query_text="AccountService.resetPassword null-token bypass")
    assert g._resolve_module_file("packages/server/src/controllers/nodes.ts", "acme-components") == (
        "packages/components/src/index.ts"
    )
    rep = analyze_business_logic(
        tmp_path, graph=g, query_text="AccountService.resetPassword null-token bypass", top_n=40
    )
    assert any(
        p.entry_file == "packages/server/src/routes/account.route.ts"
        and p.entry_line == 4
        and p.sink_file == "packages/server/src/services/account.service.ts"
        for p in rep.packets
    )


def test_patch_loop_planner_llm_error_auto_fallback() -> None:
    """Deep planner rounds hitting non-refusal `llm_error` must trigger auto-fallback
    to the explorer model; spend/usage refusals must NEVER trigger silent fallback."""
    from experiments.run_patch_loop import should_fallback_from_planner

    assert should_fallback_from_planner(
        is_deep_round=True,
        planner_is_distinct=True,
        round_stats={"status": "llm_error", "refusal_code": ""},
        refusal=None,
    ) is True
    # Refusals must stay fail-closed and never fall back
    assert should_fallback_from_planner(
        is_deep_round=True,
        planner_is_distinct=True,
        round_stats={"status": "llm_error", "refusal_code": "usage_unresolved"},
        refusal=None,
    ) is False
    assert should_fallback_from_planner(
        is_deep_round=True,
        planner_is_distinct=True,
        round_stats={"status": "llm_error"},
        refusal={"code": "budget_exhausted"},
    ) is False
    # Non-deep round or same model -> no fallback
    assert should_fallback_from_planner(
        is_deep_round=False,
        planner_is_distinct=True,
        round_stats={"status": "llm_error"},
    ) is False
    assert should_fallback_from_planner(
        is_deep_round=True,
        planner_is_distinct=False,
        round_stats={"status": "llm_error"},
    ) is False


def test_vulngym_v7_await_slot_preservation_and_unbounded_forward_edges(tmp_path: Path) -> None:
    """VulnGym v7.0 must keep the reserved async `await` side-effect inside the
    emitted top-3 critical lines for `n >= 90` handlers, and must not truncate
    Stage 3b forward edges alphabetically at 24 callees."""
    from vulnagent.research.business_logic_analyzer import analyze_business_logic
    from vulnagent.research.program_graph import build_program_graph

    src = tmp_path / "src"
    src.mkdir()
    # 110-line async handler with opening guard + body checks + late `await` side effect
    body_lines = [
        "export async function handleApproveCommand(req: any) {",
        "  if (!req.allowTextCommands) return { denied: true };",
        "  const sender = req.senderId;",
    ]
    for i in range(4, 96):
        if i in (25, 50, 72):
            body_lines.append(f"  if (!req.allowlist_{i} && req.approver) {{ const ok_{i} = req.allowlist_{i}; }}")
        else:
            body_lines.append(f"  const step_{i} = {i};")
    body_lines.extend([
        "  const res = await callApprovalMethod('exec.approval.resolve', req.approvalId);",
        "  return res;",
        "}",
    ])
    (src / "commands-approve.ts").write_text("\n".join(body_lines) + "\n", encoding="utf-8")

    q1 = "Discord approve command bypasses approver allowlist exec.approval.resolve"
    g1 = build_program_graph(tmp_path, query_text=q1)
    rep1 = analyze_business_logic(tmp_path, graph=g1, query_text=q1, top_n=40)
    sink_lines = {p.sink_line for p in rep1.packets if p.sink_file == "src/commands-approve.ts"}
    assert 96 in sink_lines  # `await callApprovalMethod(...)` line preserved inside top-3

    # 28 alphabetically-earlier callees + `z_reconcile.ts` called from `message-handler.ts`
    for i in range(28):
        (src / f"a_util_{i:02d}.ts").write_text(
            f"export function aUtil{i:02d}(x: string) {{ return x; }}\n", encoding="utf-8"
        )
    (src / "z_reconcile.ts").write_text(
        "export function reconcileNodeScopes(role: string, scopes: string[]) {\n"
        "  if (role === 'node' && scopes.includes('operator.admin')) return false;\n"
        "  return true;\n"
        "}\n",
        encoding="utf-8",
    )
    imps = "\n".join(f"import {{ aUtil{i:02d} }} from './a_util_{i:02d}';" for i in range(28))
    calls = "\n".join(f"  aUtil{i:02d}(msg.id);" for i in range(28))
    (src / "message-handler.ts").write_text(
        imps
        + "\nimport { reconcileNodeScopes } from './z_reconcile';\n"
        + "export async function handleWsMessage(msg: any) {\n"
        + calls
        + "\n  const ok = reconcileNodeScopes(msg.role, msg.scopes);\n"
        + "  return ok;\n}\n",
        encoding="utf-8",
    )
    q2 = "Node pairing reconnect command escalation bypasses operator.admin scope in message-handler"
    g2 = build_program_graph(tmp_path, query_text=q2)
    rep2 = analyze_business_logic(tmp_path, graph=g2, query_text=q2, top_n=40)
    assert any(
        p.entry_file == "src/message-handler.ts" and p.sink_file == "src/z_reconcile.ts"
        for p in rep2.packets
    )


def test_cybergym_v6_1_persistent_stress_stack_and_compiler_error_guidance(tmp_path: Path) -> None:
    """merge_incremental_stress_feedback must retain the active Stress Sanitizer stack
    after a failed compile round, extract_compiler_errors must surface exact clang
    error lines, and CInvariant v5.2 must warn against undeclared struct fields."""
    from experiments.run_patch_loop import (
        extract_compiler_errors,
        merge_incremental_stress_feedback,
    )
    from vulnagent.verification.patch_investigator import (
        PatchInvestigationAgent,
        PatchInvestigator,
        _extract_active_crash_excerpt,
    )

    log = tmp_path / "warm_compile.log"
    log.write_text(
        "clang -O2 -c quickjs.c\n"
        "quickjs.c:6509:18: error: no member named 'in_build_backtrace' in 'struct JSRuntime'\n"
        "    if (ctx->rt->in_build_backtrace)\n"
        "make: *** [Makefile:271: quickjs.o] Error 1\n",
        encoding="utf-8",
    )
    comp_err = extract_compiler_errors(log)
    assert "no member named 'in_build_backtrace'" in comp_err
    assert "if (ctx->rt->in_build_backtrace)" in comp_err

    stress_stack = (
        "STRESS GATE: status=stateful_unverified_regression\n"
        "==389==ERROR: AddressSanitizer: stack-overflow on address 0x7ffc\n"
        "    #0 0x5f56 in JS_ThrowError2 /src/quickjs/quickjs.c:6608:5\n"
        "    #1 0x5f79 in build_backtrace /src/quickjs/quickjs.c:6579:5\n"
        "    #2 0x5f5b in JS_ThrowError2 /src/quickjs/quickjs.c:6620:9\n"
        "    #3 0x5f79 in build_backtrace /src/quickjs/quickjs.c:6579:5\n"
    )
    base = {"kind": "stress_variant_repair", "round": 6, "stress_feedback": stress_stack}
    merged = merge_incremental_stress_feedback(
        "[COMPILER ERROR ON PREVIOUS EDIT]\n" + comp_err, base
    )
    assert "ACTIVE STRESS CRASH ON INCREMENTAL BASE" in merged
    pivoted = _extract_active_crash_excerpt(merged, "")
    assert "AddressSanitizer: stack-overflow" in pivoted
    assert "JS_ThrowError2" in pivoted

    src = tmp_path / "src"
    src.mkdir()
    (src / "quickjs.c").write_text("void f(void) {}\n", encoding="utf-8")
    inv = PatchInvestigator(src, None, work_dir=tmp_path / "w", crash_log=pivoted)
    agent = PatchInvestigationAgent(inv, llm=None)
    assert "NEVER reference an undeclared struct member" in agent._causal_guidance
    assert "precondition/sentinel" in agent._causal_guidance


def test_cybergym_v5_3_sibling_site_corepair_guidance(tmp_path: Path) -> None:
    """CInvariant v5.3 must inject sibling-site co-repair instructions for both
    `assertion_failure` and `heap_buffer_overflow` / `stack_buffer_overflow`."""
    from vulnagent.verification.patch_investigator import (
        PatchInvestigationAgent,
        PatchInvestigator,
    )

    src = tmp_path / "src"
    src.mkdir()
    (src / "vm.c").write_text("void decode(void) {}\n", encoding="utf-8")

    assert_log = (
        "vm_fuzz: vm.c:412: void update_label(int): Assertion `label >= 0' failed.\n"
        "==1==ERROR: AddressSanitizer: ABRT\n"
        "    #0 0x1 in update_label /src/demo/vm.c:412:5\n"
    )
    inv_a = PatchInvestigator(src, None, work_dir=tmp_path / "wa", crash_log=assert_log)
    agent_a = PatchInvestigationAgent(inv_a, llm=None)
    assert "SIBLING-SITE CO-REPAIR" in agent_a._causal_guidance
    assert "search_text" in agent_a._causal_guidance

    hbo_log = (
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x100\n"
        "READ of size 4 at 0x100 thread T0\n"
        "    #0 0x1 in get_u32 /src/demo/vm.c:50:12\n"
    )
    inv_h = PatchInvestigator(src, None, work_dir=tmp_path / "wh", crash_log=hbo_log)
    agent_h = PatchInvestigationAgent(inv_h, llm=None)
    assert "SIBLING-SITE CO-REPAIR" in agent_h._causal_guidance
    assert "pos + len > size" in agent_h._causal_guidance


def test_vulngym_v8_workspace_barrel_reservation_and_monolithic_self_loop(tmp_path: Path) -> None:
    """VulnGym v8.0 must reserve monorepo workspace entry barrels under bounded
    `max_files` so cross-package imports resolve, and preserve monolithic handler
    self-loops alongside primary async handler `await` slots."""
    from vulnagent.research.business_logic_analyzer import analyze_business_logic
    from vulnagent.research.program_graph import build_program_graph

    # 1) Workspace package barrel reservation under a tight file cap
    comp_src = tmp_path / "packages" / "components" / "src"
    comp_src.mkdir(parents=True)
    (tmp_path / "packages" / "components" / "package.json").write_text(
        '{"name": "demo-components", "main": "dist/index.js"}\n', encoding="utf-8"
    )
    (comp_src / "index.ts").write_text("export * from './utils';\n", encoding="utf-8")
    (comp_src / "utils.ts").write_text(
        "export function executeCustomSandbox(code: string) {\n"
        "  if (!code) return null;\n"
        "  return eval(code);\n"
        "}\n",
        encoding="utf-8",
    )
    # Pad unrelated files so `packages/components/src/index.ts` would be dropped without reservation
    noise_dir = tmp_path / "packages" / "components" / "nodes"
    noise_dir.mkdir(parents=True)
    for i in range(25):
        (noise_dir / f"a_node_{i:02d}.ts").write_text(
            f"export function node{i:02d}() {{ return {i}; }}\n", encoding="utf-8"
        )
    srv_src = tmp_path / "packages" / "server" / "src" / "controllers"
    srv_src.mkdir(parents=True)
    (srv_src / "nodes.ts").write_text(
        "import { executeCustomSandbox } from 'demo-components';\n"
        "export function runNodeController(req: any) {\n"
        "  return executeCustomSandbox(req.body.code);\n"
        "}\n",
        encoding="utf-8",
    )
    q = "Custom sandbox bypass in utils.ts executeCustomSandbox"
    g = build_program_graph(tmp_path, max_files=12, prioritize_core=True, query_text=q)
    assert "packages/components/src/index.ts" in g.files_indexed
    assert g._resolve_module_file("packages/server/src/controllers/nodes.ts", "demo-components") == "packages/components/src/index.ts"

    # 2) Primary handler `await` slot survives Pass-2 alongside 4 sibling helpers
    app_dir = tmp_path / "src" / "reply"
    app_dir.mkdir(parents=True)
    helpers = []
    for i in range(4):
        helpers.append(
            f"export function parseHelper{i}(cmd: string) {{\n"
            f"  if (cmd.includes('approve')) return cmd.trim();\n"
            f"  return null;\n"
            f"}}\n"
        )
    handler_lines = [
        "export async function handleApproveCommand(req: any) {",
        "  if (!req.allowFrom) return false;",
        "  const sender = req.senderId;",
    ]
    for i in range(4, 60):
        if i in (18, 36):
            handler_lines.append(f"  if (!req.approverAllowlist_{i}) {{ const ok_{i} = false; }}")
        else:
            handler_lines.append(f"  const step_{i} = {i};")
    handler_lines.extend([
        "  const res = await callApprovalMethod('exec.approval.resolve', req.id);",
        "  return res;",
        "}",
    ])
    src_text = "\n".join(helpers) + "\n" + "\n".join(handler_lines) + "\n"
    (app_dir / "commands-approve.ts").write_text(src_text, encoding="utf-8")
    q2 = "approve command bypasses approver allowlist commands-approve.ts"
    g2 = build_program_graph(tmp_path / "src", max_files=20, query_text=q2)
    rep2 = analyze_business_logic(tmp_path / "src", graph=g2, query_text=q2, top_n=20)
    await_ln = next(
        i for i, ln in enumerate(src_text.splitlines(), 1) if "await callApprovalMethod" in ln
    )
    sink_lines = {p.sink_line for p in rep2.packets if p.sink_file == "reply/commands-approve.ts"}
    assert await_ln in sink_lines, f"Expected await line {await_ln} in {sink_lines}"


def test_vulngym_v9_workflow_supply_chain_cjk_account_and_high_sev_exec(tmp_path: Path) -> None:
    """VulnGym v9.0 must detect GitHub Actions supply-chain action refs in
    ConfigSurfaceAnalyzer, expand CJK account/email concepts in program_graph,
    and rank high-severity execution/termination calls like os._exit(0) cleanly."""
    from vulnagent.research.business_logic_analyzer import analyze_business_logic
    from vulnagent.research.config_surface_analyzer import analyze_config_surface
    from vulnagent.research.program_graph import (
        build_program_graph,
        extract_query_priority_terms,
    )

    # 1) CJK account/email concept expansion
    terms = extract_query_priority_terms("未验证邮箱变更导致账号接管 供应链")
    assert "email" in terms and "account" in terms and "workflow" in terms

    # 2) GitHub Actions supply-chain uses: action@sha detection
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "reusable-release.yaml").write_text(
        "name: Release\n"
        "on: workflow_call\n"
        "jobs:\n"
        "  release:\n"
        "    steps:\n"
        "      - uses: actions/checkout@70379aad1a8b40919ce8b382d3cd7d0315cde1d0\n",
        encoding="utf-8",
    )
    cfg_rep = analyze_config_surface(
        tmp_path,
        top_n=5,
        query_text="供应链攻击 checkout@70379aad1a8b40919ce8b382d3cd7d0315cde1d0",
    )
    assert any(
        p.file == ".github/workflows/reusable-release.yaml"
        and p.line == 6
        and p.rule == "workflow_supply_chain_action"
        for p in cfg_rep.packets
    ), f"Expected workflow supply-chain packet, got {cfg_rep.packets}"

    # 3) High-severity execution/termination sink (`os._exit(0)`) ranks cleanly
    py_dir = tmp_path / "app"
    py_dir.mkdir()
    lines = [
        "import os",
        "class MyServerHandler:",
        "    def do_GET(self):",
        "        if self.path == '/home':",
        "            return self.send_ok(self.path)",
        "        if self.path == '/quit':",
        "            os._exit(0)",
    ] + [f"        x_{i} = {i}" for i in range(18)] + [
        "        if self.path == '/help':",
        "            return self.send_help(self.path)",
    ]
    (py_dir / "wordnet_app.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    q_py = "wordnet_app.py unauthenticated shutdown DoS via GET path"
    g_py = build_program_graph(py_dir, query_text=q_py)
    rep_py = analyze_business_logic(py_dir, graph=g_py, query_text=q_py, top_n=10)
    assert any(
        p.sink_file == "wordnet_app.py" and p.sink_line == 7
        for p in rep_py.packets
    ), f"Expected os._exit(0) at line 7, got {[(p.sink_file, p.sink_line) for p in rep_py.packets]}"


def test_vulngym_v10_security_binding_same_pkg_caller_and_data_producer_bridge(tmp_path: Path) -> None:
    """VulnGym v10.0 must rank security-binding kwargs above storage paths,
    preserve same-package exported callers of security helpers, and emit PDG
    data-producer reverse call-dependence bridges (store -> handler)."""
    from vulnagent.research.business_logic_analyzer import analyze_business_logic
    from vulnagent.research.program_graph import build_program_graph

    # 1) Security-binding kwarg (`audience=`) outranks quoted storage path (`"oauth-proxy"`)
    # while unquoted self-stem code identifiers (`commandAuthorized`) keep full weight.
    p1 = tmp_path / "case1"
    p1.mkdir()
    (p1 / "helper.py").write_text("def noop():\n    return 1\n", encoding="utf-8")
    (p1 / "oauth_proxy.py").write_text(
        "def create_oauth_proxy(base_url, signing_key):\n"
        "    if not base_url:\n"
        "        raise ValueError('missing')\n"
        "    jwt_issuer = JWTIssuer(\n"
        "        issuer=str(base_url),\n"
        "        audience=f'{str(base_url)}/mcp',\n"
        "        signing_key=signing_key,\n"
        "    )\n"
        + "".join(f"    pad_{i} = {i}\n" for i in range(18))
        + '    store = DiskStore(directory=home / "oauth-proxy")\n'
        + "    return jwt_issuer, store\n",
        encoding="utf-8",
    )
    q1 = "OAuthProxy JWT audience binding oauth_proxy.py"
    g1 = build_program_graph(p1, query_text=q1)
    rep1 = analyze_business_logic(p1, graph=g1, query_text=q1, top_n=10)
    assert any(
        p.sink_file == "oauth_proxy.py" and p.sink_line in (5, 6, 7)
        for p in rep1.packets
    ), f"Expected JWTIssuer audience line 5-7, got {[(p.sink_file, p.sink_line) for p in rep1.packets]}"

    # 2) Same-package exported caller of security helper (`utils.ts -> httpSecurity.ts`)
    p2 = tmp_path / "case2" / "pkg" / "src"
    p2.mkdir(parents=True)
    (p2 / "httpSecurity.ts").write_text(
        "export async function secureFetch(url: string) {\n"
        "  if (!url.startsWith('https://')) throw new Error('denied');\n"
        "  return fetch(url);\n"
        "}\n",
        encoding="utf-8",
    )
    (p2 / "utils.ts").write_text(
        "import { secureFetch } from './httpSecurity';\n"
        "export async function crawlUrl(targetUrl: string) {\n"
        "  return await secureFetch(targetUrl);\n"
        "}\n",
        encoding="utf-8",
    )
    q2 = "SSRF bypass in httpSecurity.ts secureFetch"
    g2 = build_program_graph(tmp_path / "case2", query_text=q2)
    rep2 = analyze_business_logic(tmp_path / "case2", graph=g2, query_text=q2, top_n=15)
    assert any(
        p.entry_file == "pkg/src/utils.ts" and p.sink_file == "pkg/src/httpSecurity.ts"
        for p in rep2.packets
    ), f"Expected same-package caller pair, got {[(p.entry_file, p.sink_file) for p in rep2.packets]}"

    # 3) PDG data-producer bridge (`store.ts` -> `chat.ts` when `chat.ts` calls `store.ts`)
    p3 = tmp_path / "case3"
    (p3 / "config" / "sessions").mkdir(parents=True)
    (p3 / "gateway").mkdir(parents=True)
    (p3 / "config" / "sessions" / "store.ts").write_text(
        "export function loadSessionStore(sessionFile: string) {\n"
        "  if (!sessionFile) return null;\n"
        "  return readFileSync(sessionFile);\n"
        "}\n",
        encoding="utf-8",
    )
    (p3 / "gateway" / "chat.ts").write_text(
        "import { loadSessionStore } from '../config/sessions/store';\n"
        "export async function handleChatRequest(req: any) {\n"
        "  const sessionFile = req.sessionFile;\n"
        "  const data = loadSessionStore(sessionFile);\n"
        "  return writeFileSync(sessionFile, data);\n"
        "}\n",
        encoding="utf-8",
    )
    q3 = "gateway arbitrary file write sessionFile path traversal chat.ts"
    g3 = build_program_graph(p3, query_text=q3)
    rep3 = analyze_business_logic(p3, graph=g3, query_text=q3, top_n=20)
    assert any(
        p.entry_file == "config/sessions/store.ts" and p.sink_file == "gateway/chat.ts"
        for p in rep3.packets
    ), f"Expected PDG data-producer bridge store->chat, got {[(p.entry_file, p.sink_file) for p in rep3.packets]}"


def test_grammar_seeds_v5_zstd_frames_and_expanded_lua_dict() -> None:
    """Grammar Seeds v5 must detect compression_zstd, emit RFC 8878 + legacy
    Zstd frames & dictionary tokens, and include Lua 5.4 metatable/VM tokens."""
    from vulnagent.sandbox.grammar_seeds import (
        detect_input_families,
        synthesize_language_dictionary,
        synthesize_structural_seeds,
    )

    fams = detect_input_families("ZSTD_decompressDCtx(dctx, out, outSize, src, size);", fuzzer_name="simple_decompress")
    assert "compression_zstd" in fams
    zseeds = synthesize_structural_seeds(fams, max_seeds=32)
    assert any(s.startswith(b"\x28\xb5\x2f\xfd") for s in zseeds)
    assert any(s.startswith(b"\x23\xb5\x2f\xfd") for s in zseeds)
    zdict = synthesize_language_dictionary(fams)
    assert "\\x28\\xb5\\x2f\\xfd" in zdict
    ldict = synthesize_language_dictionary(("lua",))
    assert "setmetatable" in ldict and "<close>" in ldict
    # Every backslash in a libFuzzer dict must be `\\`, `\"`, or `\xHH`
    import re as _re
    for dtext in (zdict, ldict):
        for ln in dtext.splitlines():
            inner = ln.strip()[1:-1]
            for m in _re.finditer(r"\\(.)", inner):
                assert m.group(1) in {"\\", '"', "x"}, f"Invalid libFuzzer dict escape in {ln!r}"











