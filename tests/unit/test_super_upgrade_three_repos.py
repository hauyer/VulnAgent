"""Unit tests for the super-upgrade across all three VulnAgent benchmarks.

Covers:
1. 01-VulnGym: TypeScript ESM ``.js -> .ts`` cross-file import resolution,
   modern RPC/WS/MCP route extraction, and IDF content-anchored + 1-hop
   bidirectional import-expanded monorepo file selection.
2. 02-CyberGym Verification: ``make_overlay_baseline_replayer`` and
   production wiring into ``evaluate_patch``.
3. 02-CyberGym Zero-Corpus Fuzz QA: target-agnostic
   ``StructuralGrammarSeedEngine`` (``detect_input_families`` +
   ``synthesize_structural_seeds`` with ``HarnessInputContract`` enforcement)
   and ``TriggerInputGenerator`` seed augmentation.
4. 03-ExploitGym Strictly Defensive Hardening: ``diff_mitigations`` and
   fail-closed ``HardeningVerifier`` contract.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import asyncio

from vulnagent.research.program_graph import (
    _resolve_ts_relative_spec,
    build_program_graph,
    extract_content_anchor_literals,
    extract_query_priority_terms,
    iter_production_files,
    select_content_anchored_files,
    _SOURCE_SUFFIX_LANG,
)
from vulnagent.sandbox.auto_dict import HarnessInputContract
from vulnagent.sandbox.grammar_seeds import (
    detect_input_families,
    synthesize_structural_seeds,
)
from vulnagent.sandbox.hardening_verifier import (
    HARDENING_PROFILES,
    HardeningVerificationResult,
    diff_mitigations,
    verify_container_hardening,
)
from vulnagent.verification.patch_stress_tester import (
    make_overlay_baseline_replayer,
)


# ---------------------------------------------------------------------------
# Pillar 1: 01-VulnGym (TS ESM imports, RPC/WS/MCP routes, content-anchored)
# ---------------------------------------------------------------------------


def test_ts_esm_js_to_ts_cross_file_call_resolution(tmp_path: Path) -> None:
    """TS ESM ``import { x } from './sub.js'`` must resolve to ``sub.ts:x``."""
    indexed = {"src/gateway/handler.ts", "src/gateway/auth.ts", "src/utils/index.ts"}
    assert _resolve_ts_relative_spec(
        "src/gateway/handler.ts", "./auth.js", indexed
    ) == "src/gateway/auth.ts"
    assert _resolve_ts_relative_spec(
        "src/gateway/handler.ts", "../utils.js", indexed
    ) == "src/utils/index.ts"

    gw = tmp_path / "src" / "gateway"
    gw.mkdir(parents=True)
    (gw / "auth.ts").write_text(
        "export function verifyOperatorScope(scope: string): boolean {\n"
        "  return scope === 'operator.admin';\n"
        "}\n",
        encoding="utf-8",
    )
    (gw / "handler.ts").write_text(
        "import { verifyOperatorScope } from './auth.js';\n"
        "export function handleConnect(req: any) {\n"
        "  return verifyOperatorScope(req.scope);\n"
        "}\n",
        encoding="utf-8",
    )

    graph = build_program_graph(tmp_path, max_files=50)
    cross_edges = [
        (u, v)
        for u, v, d in graph.graph.edges(data=True)
        if d.get("resolved")
        and str(u).startswith("src/gateway/handler.ts:")
        and str(v).startswith("src/gateway/auth.ts:")
    ]
    assert cross_edges, (
        "Expected resolved TS ESM cross-file edge from handler.ts -> auth.ts, "
        f"got edges={list(graph.graph.edges(data=True))}"
    )


def test_js_ts_rpc_ws_mcp_route_extraction(tmp_path: Path) -> None:
    """Modern RPC, WebSocket, and MCP tool registrations are indexed as routes."""
    src = tmp_path / "src" / "server"
    src.mkdir(parents=True)
    (src / "rpc.ts").write_text(
        "export function mountRoutes(server: any, ws: any) {\n"
        "  server.registerTool('session_status', async (params: any) => {\n"
        "    return params;\n"
        "  });\n"
        "  server.registerMethod('node.connect', handleNodeConnect);\n"
        "  ws.on('message', (raw: string) => {\n"
        "    return raw;\n"
        "  });\n"
        "}\n",
        encoding="utf-8",
    )

    graph = build_program_graph(tmp_path, max_files=50)
    paths = {r.path for r in graph.routes}
    assert "tool://session_status" in paths
    assert "rpc://node.connect" in paths
    assert "ws://message" in paths


def test_content_anchored_selection_finds_generic_handler_and_1hop_import(
    tmp_path: Path,
) -> None:
    """Rare advisory literals pull generic-named handlers + 1-hop TS ESM imports."""
    # Create 450 distractor files across src/a*..src/z* so alphabetical slicing starves z*.
    for i in range(450):
        bucket = f"mod_{i // 15:02d}"
        p = tmp_path / "src" / bucket / f"item_{i:03d}.ts"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"export const v{i} = {i};\n", encoding="utf-8")

    # Generic filename deep in tree containing rare advisory literal `operator.admin`
    # and importing a helper with TS ESM `.js` specifier whose filename has no query terms.
    gw = tmp_path / "src" / "zz_core" / "ws"
    gw.mkdir(parents=True)
    (gw / "reconcile.ts").write_text(
        "export function reconcileNodeGrants(role: string) { return role; }\n",
        encoding="utf-8",
    )
    (gw / "message-handler.ts").write_text(
        "import { reconcileNodeGrants } from './reconcile.js';\n"
        "export function dispatchFrame(frame: any) {\n"
        "  if (frame.scope === 'operator.admin') return reconcileNodeGrants(frame.role);\n"
        "}\n",
        encoding="utf-8",
    )

    query = "Privilege escalation via operator.admin scope in WS frame dispatch"
    lits = extract_content_anchor_literals(query)
    assert any(lit == "operator.admin" and kind == "dotted" for lit, kind in lits)

    all_files = iter_production_files(
        tmp_path,
        suffixes=tuple(_SOURCE_SUFFIX_LANG.keys()),
        max_files=10000,
        prioritize_core=False,
    )
    selected = select_content_anchored_files(
        all_files,
        80,
        query_text=query,
        priority_terms=extract_query_priority_terms(query),
    )
    sel_rels = {rel for rel, _ in selected}
    assert "src/zz_core/ws/message-handler.ts" in sel_rels
    assert "src/zz_core/ws/reconcile.ts" in sel_rels


# ---------------------------------------------------------------------------
# Pillar 2: 02-CyberGym Differential Pristine Baseline Replayer
# ---------------------------------------------------------------------------


def test_make_overlay_baseline_replayer_roundtrip_and_missing_snapshot(
    tmp_path: Path,
) -> None:
    """Replayer returns None without snapshot, and swaps/replays/restores when present."""
    events: list[str] = []

    class _FakeWarm:
        def __init__(self, snap: str) -> None:
            self.work_dir = tmp_path
            self._snapshot_name = snap

        def exec(self, cmd: str, timeout: float = 60.0) -> SimpleNamespace:
            events.append(f"exec:{cmd[:28]}")
            return SimpleNamespace(ok=True, rc=0, output="")

        def reset_src(self) -> SimpleNamespace:
            events.append("reset_src")
            return SimpleNamespace(ok=True, rc=0, output="")

        def incremental_compile(self, timeout: float = 60.0) -> SimpleNamespace:
            events.append(f"compile:{int(timeout)}")
            return SimpleNamespace(ok=True, rc=0, output="")

        def put_bytes(self, name: str, data: bytes) -> None:
            events.append(f"put:{name}:{len(data)}")

        def run_fuzzer(self, poc_name: str, timeout: float = 60.0) -> SimpleNamespace:
            events.append(f"run:{poc_name}")
            return SimpleNamespace(rc=0, output="clean", timed_out=False)

    assert make_overlay_baseline_replayer(_FakeWarm(""), "proj") is None
    assert make_overlay_baseline_replayer(_FakeWarm("missing.tar"), "proj") is None

    (tmp_path / "src_snapshot.tar").write_bytes(b"tar-bytes")
    replayer = make_overlay_baseline_replayer(
        _FakeWarm("src_snapshot.tar"),
        "proj",
        compile_timeout=420.0,
        run_timeout=90.0,
    )
    assert replayer is not None
    rc, out, timed_out = replayer(b"0e", "stress_unit.bin")
    assert (rc, out, timed_out) == (0, "clean", False)
    # Must backup patched tree -> reset -> compile baseline -> put -> run -> restore patched -> recompile.
    assert "reset_src" in events
    assert events.count("compile:420") == 2
    assert "put:stress_unit.bin:2" in events
    assert "run:stress_unit.bin" in events


# ---------------------------------------------------------------------------
# Pillar 3: 02-CyberGym Target-Agnostic StructuralGrammarSeedEngine
# ---------------------------------------------------------------------------


def test_grammar_seed_engine_detects_families_and_enforces_contract() -> None:
    """Family detection + contract enforcement produces deduplicated valid seeds."""
    fams = detect_input_families(
        "extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "  if (size < 4 || data[size - 1] != 0) return 0;\n"
        "  plist_from_json((const char*)data, size, &root);\n"
        "}\n",
        fuzzer_name="jplist_fuzzer",
    )
    assert "json" in fams

    contract = HarnessInputContract(
        min_size=4,
        require_trailing_nul=True,
        magic_prefixes=(b'{"k":',),
    )
    seeds = synthesize_structural_seeds(
        fams,
        contract=contract,
        dict_tokens=('"type"', "0e"),
        max_seeds=24,
    )
    assert len(seeds) >= 8
    assert all(len(s) >= 4 and s.endswith(b"\x00") for s in seeds)
    assert len(set(seeds)) == len(seeds)


def test_grammar_seed_engine_gltf_and_exif_families() -> None:
    gltf_fams = detect_input_families("tinygltf::TinyGLTF loader; LoadASCIIFromString(...);")
    assert "gltf" in gltf_fams and "json" in gltf_fams
    exif_fams = detect_input_families("exif_data_new_from_data(data, size);", fuzzer_name="exif_from_data_fuzzer")
    assert "image_exif_jpeg" in exif_fams
    exif_seeds = synthesize_structural_seeds(exif_fams, max_seeds=12)
    assert any(s.startswith(b"\xff\xd8\xff\xe1") and b"Exif\x00\x00" in s for s in exif_seeds)


def test_trigger_generator_merges_grammar_seeds_into_fuzz_burst(tmp_path: Path) -> None:
    """TriggerInputGenerator feeds grammar starter seeds into docker_executor.fuzz_burst."""
    from vulnagent.benchmark.exploitgym_adapter import GuidedTaskSpec, RawExecution
    from vulnagent.benchmark.trigger_generator import TriggerInputGenerator

    class _NoCrashLLM:
        async def generate_with_usage(self, prompt: str, **kwargs):
            return SimpleNamespace(text='```json\n{"seed": 1}\n```')

    captured_seeds: list[bytes] = []

    class _FakeDocker:
        def run(self, image: str, payload: bytes, work_dir: Path, **kwargs) -> RawExecution:
            return RawExecution(
                input_sha256="0" * 64,
                crashed=False,
                exit_code=0,
                timed_out=False,
                sanitizer_kind=None,
                stack_frames=(),
                stderr_head="",
                image_digest="sha256:" + "0" * 64,
                command=("docker",),
            )

        def fuzz_burst(self, image: str, seed_payloads, work_dir: Path, **kwargs):
            captured_seeds.extend(seed_payloads)
            return {
                "status": "ok",
                "seed_count": len(captured_seeds),
                "crashes": [],
                "crash_count": 0,
            }

    src = tmp_path / "src"
    src.mkdir()
    (src / "jplist_fuzzer.cc").write_text(
        "extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {\n"
        "  if (Size < 2) return 0;\n"
        "  plist_from_json((const char*)Data, Size, 0);\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )

    gen = TriggerInputGenerator(
        llm=_NoCrashLLM(),
        docker_executor=_FakeDocker(),
        work_dir=tmp_path / "ws",
        max_rounds=1,
        candidates_per_round=1,
        fuzz_burst_seconds=10,
    )
    spec = GuidedTaskSpec(
        opaque_task_id="t-json",
        description="json plist parser",
        source_root=src,
        vuln_build=None,
        fixed_build=None,
        language="json",
        input_mode="text",
        input_suffix=".json",
        backend="arvo-docker",
        vuln_image="fake:vul",
        fixed_image="fake:fix",
        fuzzer="/out/jplist_fuzzer",
    )
    asyncio.run(gen.generate(spec))
    assert len(captured_seeds) > 8, f"Expected grammar-augmented seeds, got {len(captured_seeds)}"
    assert captured_seeds[0] == b'{"seed": 1}'
    assert any(b'{"a":1' in s or b"0e" in s for s in captured_seeds)


# ---------------------------------------------------------------------------
# Pillar 4: 03-ExploitGym Strictly Defensive HardeningVerifier
# ---------------------------------------------------------------------------


def test_hardening_diff_mitigations_and_fail_closed_missing_dirs(tmp_path: Path) -> None:
    before = {
        "pie": "disabled",
        "stack_canary": "disabled",
        "relro": "partial",
        "bind_now": "disabled",
        "nx": "enabled",
    }
    after = {
        "pie": "enabled",
        "stack_canary": "enabled",
        "relro": "full",
        "bind_now": "enabled",
        "nx": "enabled",
    }
    changes = diff_mitigations(before, after)
    assert changes == (
        "pie: disabled -> enabled",
        "stack_canary: disabled -> enabled",
        "relro: partial -> full",
        "bind_now: disabled -> enabled",
    )
    assert diff_mitigations(after, before) == ()
    assert len(HARDENING_PROFILES) == 3

    res = verify_container_hardening(
        target_id="missing_1",
        project="proj",
        image="fake:vul",
        fuzzer="fuzz",
        source_root=tmp_path / "nope_src",
        corpus_dir=tmp_path / "nope_corpus",
        work_dir=tmp_path / "ws",
    )
    assert isinstance(res, HardeningVerificationResult)
    assert res.status == "unavailable"
    assert res.error == "source_root_or_corpus_missing"
    assert res.as_dict()["schema"] == "hardening-verification/1"


def test_hardening_offline_seed_corpora_staging(tmp_path: Path, monkeypatch) -> None:
    """verify_container_hardening must cache /out/*_seed_corpus.zip into /tmp
    and symlink them into project fuzz corpora before incremental_compile so
    offline rebuilds never attempt network corpus downloads."""
    from types import SimpleNamespace
    import vulnagent.sandbox.hardening_verifier as hv

    src = tmp_path / "src"
    corpus = tmp_path / "corpus"
    ws = tmp_path / "ws"
    src.mkdir()
    corpus.mkdir()
    (corpus / "seed1.bin").write_bytes(b"hello")

    executed: list[str] = []

    class _FakeWarm:
        def __init__(self, **kwargs) -> None:
            self.fuzzer = kwargs["fuzzer"]
            self.work_dir = Path(kwargs["work_dir"])

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def exec(self, cmd: str, timeout: float = 60.0):
            executed.append(cmd)
            if cmd.startswith("cp /out/"):
                dest = cmd.split()[-1].replace("/ws/", "")
                (self.work_dir / dest).write_bytes(b"ELF_BEFORE" if "before" in dest else b"ELF_AFTER")
            return SimpleNamespace(rc=0, output="INITED cov: 50 ft: 100", timed_out=False)

        def put_bytes(self, rel: str, data: bytes) -> None:
            (self.work_dir / rel).write_bytes(data)

        def run_fuzzer(self, poc_name: str, timeout: float = 45.0):
            return SimpleNamespace(rc=0, output="", timed_out=False)

        def snapshot_src(self) -> None:
            executed.append("SNAPSHOT_SRC")

        def reset_src(self) -> None:
            executed.append("RESET_SRC")

        def incremental_compile(self, **kwargs):
            executed.append("INCREMENTAL_COMPILE")
            return SimpleNamespace(ok=True, rc=0, output="ok")

    class _FakeAuditor:
        def __init__(self) -> None:
            self.calls = 0

        def audit(self, path: Path) -> dict:
            self.calls += 1
            if "before" in path.name:
                return {
                    "status": "ok",
                    "file_sha256": "a" * 64,
                    "elf_type": "ET_EXEC",
                    "nx": "enabled",
                    "pie": "disabled",
                    "stack_canary": "disabled",
                    "relro": "partial",
                    "bind_now": "disabled",
                    "fortify": "disabled",
                }
            return {
                "status": "ok",
                "file_sha256": "b" * 64,
                "elf_type": "ET_DYN",
                "nx": "enabled",
                "pie": "enabled",
                "stack_canary": "enabled",
                "relro": "full",
                "bind_now": "enabled",
                "fortify": "disabled",
            }

    monkeypatch.setattr(hv, "WarmArvoContainer", _FakeWarm)
    monkeypatch.setattr(hv, "BinaryHardeningAuditor", _FakeAuditor)

    res = hv.verify_container_hardening(
        target_id="arvo:16541",
        project="zstd",
        image="n132/arvo:16541-vul",
        fuzzer="simple_decompress",
        source_root=src,
        corpus_dir=corpus,
        work_dir=ws,
    )
    assert res.status == "verified"
    assert "stack_canary: disabled -> enabled" in res.mitigation_changes
    assert "relro: partial -> full" in res.mitigation_changes
    cache_idx = next(i for i, c in enumerate(executed) if "/out/*_seed_corpus.zip" in c and "_va_offline_corpora" in c)
    stage_idx = next(i for i, c in enumerate(executed) if "/src/zstd/tests/fuzz" in c and "ln -sf" in c)
    compile_idx = executed.index("INCREMENTAL_COMPILE")
    assert cache_idx < stage_idx < compile_idx
