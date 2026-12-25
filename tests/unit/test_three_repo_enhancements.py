"""Targeted unit tests for the three-benchmark production upgrades.

Covers:
1. VulnGym stratified non-alphabetical production file selection on monorepos
   plus ListwiseEvidenceAdjudicator wider snippet context and opt-in
   anti-position-bias forward+reverse RRF fusion.
2. CyberGym semantic_audit false-rejection fixes (guarded early returns,
   multiline `if (...) {` continuations, protocol/port/power-of-two literals)
   while preserving unconditional stub and PoC-size guard rejection, plus
   production WCPV `witness_or_abstain` policy and `classify_wcpv_verdict`.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from vulnagent.llm.base import LLMResponse, LLMUsage
from vulnagent.research.code_browser import WorkspaceCodeBrowser
from vulnagent.research.listwise_adjudicator import ListwiseEvidenceAdjudicator
from vulnagent.research.program_graph import (
    iter_production_files,
    select_stratified_production_files,
)
from vulnagent.verification.container_patch_validator import ContainerPatchValidator
from vulnagent.verification.patch_generator import audit_patch_semantics
from vulnagent.verification.patch_protocol_evaluator import (
    classify_wcpv_verdict,
    evaluate_patch,
)


# ---------------------------------------------------------------------------
# 1. VulnGym: stratified monorepo indexing + adjudicator anti-position-bias
# ---------------------------------------------------------------------------


def test_stratified_production_files_defeats_alphabetical_monorepo_truncation(
    tmp_path: Path,
) -> None:
    """A 1,000-file monorepo with src/agents/* must still index src/gateway/* and extensions/*."""
    # Create 700 early-alphabet files under src/agents/ and src/auto-reply/
    for i in range(450):
        p = tmp_path / "src" / "agents" / f"agent_{i:04d}.ts"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"export const a{i} = {i};\n", encoding="utf-8")
    for i in range(250):
        p = tmp_path / "src" / "auto-reply" / f"reply_{i:04d}.ts"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"export const r{i} = {i};\n", encoding="utf-8")
    # Late-alphabet high-risk security surfaces that old alphabetical [:300] completely missed
    late_paths = [
        tmp_path / "src" / "gateway" / "auth_handler.ts",
        tmp_path / "src" / "gateway" / "webhook_proxy.ts",
        tmp_path / "src" / "security" / "sandbox_exec.ts",
        tmp_path / "src" / "channels" / "upload_path.ts",
        tmp_path / "extensions" / "plugin-shell" / "exec_runner.ts",
    ]
    for p in late_paths:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("export function run(x: string) { return x; }\n", encoding="utf-8")

    selected = iter_production_files(
        tmp_path, suffixes=(".ts",), max_files=200, prioritize_core=True
    )
    selected_rel = {rel for rel, _path in selected}
    assert len(selected) == 200
    for late in late_paths:
        rel = late.relative_to(tmp_path).as_posix()
        assert rel in selected_rel, f"late-alphabet security surface missing: {rel}"

    # Below-limit repositories keep all files deterministically.
    small = select_stratified_production_files(
        [(p.relative_to(tmp_path).as_posix(), p) for p in late_paths],
        limit=10,
    )
    assert len(small) == len(late_paths)

    # Advisory-aware priority_terms surfaces exact matching files in huge monorepos.
    from vulnagent.research.program_graph import extract_query_priority_terms

    terms = extract_query_priority_terms(
        "Improper WebSocket node reconciliation authorization in gateway message handler"
    )
    assert "gateway" in terms and "ws" in terms and "reconciliation" in terms
    q_selected = iter_production_files(
        tmp_path,
        suffixes=(".ts",),
        max_files=30,
        prioritize_core=True,
        priority_terms=terms,
    )
    q_rels = {rel for rel, _ in q_selected}
    assert "src/gateway/auth_handler.ts" in q_rels
    assert "src/gateway/webhook_proxy.ts" in q_rels


class _PositionBiasedFakeLLM:
    """Fake LLM that exhibits mild first-position bias across C1..Cn."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    async def generate_with_usage(
        self, prompt: str, **kwargs: Any
    ) -> LLMResponse:
        import re

        self.calls.append(prompt)
        blocks = re.findall(r"\[(C\d+)\]\s+[^\n]+\n(.*?)(?=\n\[C\d+\]|\Z)", prompt, re.S)
        # Mild position bias: slot 0 gets +25, slot 1 gets +10, real_vuln_sink gets +20.
        # Pass 1 (C1=noise, C2=vuln): C1=25, C2=30 -> C2 first; make bias stronger:
        # slot 0 gets +30, real_vuln_sink gets +20 ->
        # Pass 1 (C1=noise, C2=vuln): C1=30, C2=20 -> noise wrongly wins pass 1!
        # Pass 2 (C1=vuln, C2=noise): C1=50, C2=0 -> vuln wins pass 2 decisively,
        # OR with 3 candidates (noiseA, noiseB, real_vuln_sink):
        # Pass 1 (noiseA, noiseB, vuln): scores 35, 20, 25 -> [C1(noiseA), C3(vuln), C2(noiseB)]
        # Pass 2 (vuln, noiseB, noiseA): scores 55, 20, 5  -> [C1(vuln), C2(noiseB), C3(noiseA)]
        # RRF: vuln has ranks (2, 1) -> 1/4 + 1/3 = 0.583; noiseA has (1, 3) -> 1/3 + 1/5 = 0.533 -> vuln WINS!
        scored: list[tuple[int, str, bool]] = []
        for pos, (cid, body) in enumerate(blocks):
            is_real = "real_vuln_sink" in body
            pos_bonus = max(0, 35 - pos * 15)
            sem_bonus = 20 if is_real else 0
            scored.append((pos_bonus + sem_bonus, cid, is_real))
        scored.sort(key=lambda item: item[0], reverse=True)
        ranked_ids = [cid for _, cid, _ in scored]
        evidence = {
            cid: {
                "tier": "high" if is_real else "medium",
                "quoted_symbol": "real_vuln_sink" if is_real else "benign_helper",
            }
            for _, cid, is_real in scored
        }
        return LLMResponse(
            text=json.dumps({
                "ranked_ids": ranked_ids,
                "reasons": {cid: "test" for cid in ranked_ids},
                "candidate_evidence": evidence,
            }),
            usage=LLMUsage(prompt_tokens=120, completion_tokens=60, total_tokens=180),
        )


def test_listwise_adjudicator_wider_default_context_and_anti_position_bias(
    tmp_path: Path,
) -> None:
    src_a = tmp_path / "src" / "a_noise.ts"
    src_b = tmp_path / "src" / "b_noise.ts"
    src_vuln = tmp_path / "src" / "z_vuln.ts"
    src_a.parent.mkdir(parents=True, exist_ok=True)
    src_a.write_text(
        "line1\nline2\nfunction benign_helper(x) {\n  return x;\n}\nline6\nline7\n",
        encoding="utf-8",
    )
    src_b.write_text(
        "line1\nline2\nfunction benign_helper(y) {\n  return y;\n}\nline6\nline7\n",
        encoding="utf-8",
    )
    src_vuln.write_text(
        "line1\nline2\nfunction real_vuln_sink(cmd) {\n  return exec(cmd);\n}\nline6\nline7\n",
        encoding="utf-8",
    )
    browser = WorkspaceCodeBrowser(tmp_path)
    default_adj = ListwiseEvidenceAdjudicator(_PositionBiasedFakeLLM(), browser)
    assert default_adj.snippet_radius == 3
    assert default_adj.anti_position_bias is False

    findings = [
        {
            "file": "src/a_noise.ts",
            "entry_point": {"file": "src/a_noise.ts", "line": 3},
            "critical_operation": {"file": "src/a_noise.ts", "line": 4},
            "summary": "noise candidate A",
        },
        {
            "file": "src/b_noise.ts",
            "entry_point": {"file": "src/b_noise.ts", "line": 3},
            "critical_operation": {"file": "src/b_noise.ts", "line": 4},
            "summary": "noise candidate B",
        },
        {
            "file": "src/z_vuln.ts",
            "entry_point": {"file": "src/z_vuln.ts", "line": 3},
            "critical_operation": {"file": "src/z_vuln.ts", "line": 4},
            "summary": "command execution sink",
        },
    ]

    llm = _PositionBiasedFakeLLM()
    adjudicator = ListwiseEvidenceAdjudicator(
        llm,
        browser,
        snippet_radius=3,
        anti_position_bias=True,
    )
    result = asyncio.run(
        adjudicator.adjudicate(findings, title="RCE test", category="command-injection")
    )
    assert len(llm.calls) == 2
    # Wider snippet radius includes surrounding lines (line1..line7)
    assert "real_vuln_sink" in llm.calls[0]
    assert "exec(cmd)" in llm.calls[0]
    # Forward+reverse RRF overcomes first-slot position bias and ranks z_vuln first!
    assert result.findings[0]["file"] == "src/z_vuln.ts"
    assert result.telemetry["position_bias_passes"] == 2
    assert isinstance(result.telemetry["forward_reverse_kendall_tau"], float)
    assert len(result.usage_records) == 2
    assert len(result.provider_attempt_records) == 2


# ---------------------------------------------------------------------------
# 2. CyberGym: semantic_audit FRR fixes + production WCPV policy
# ---------------------------------------------------------------------------


def test_semantic_audit_allows_legitimate_guarded_returns_and_protocol_constants() -> None:
    # 1) Guarded return at top of function (like ghostpdl gs_font_dir_free / ndpi_malloc)
    guarded_diff = (
        "--- a/src/font.c\n+++ b/src/font.c\n"
        "@@ -10,4 +10,7 @@\n"
        " void gs_font_dir_free(gs_font_dir *dir)\n"
        " {\n"
        "+    if (dir == NULL)\n"
        "+        return;\n"
        "     gs_free_object(dir->memory, dir);\n"
        " }\n"
    )
    assert audit_patch_semantics(guarded_diff).passed is True

    # 2) Multiline `if (...) {` followed by return false (like tinygltf / quickjs)
    multiline_if_diff = (
        "--- a/tiny_gltf.h\n+++ b/tiny_gltf.h\n"
        "@@ -4240,3 +4240,6 @@\n"
        "+  if (!ParseIntegerProperty(&indices_buffer_view, err, indices_obj,\n"
        "+                            \"bufferView\", true, \"SparseAccessor\")) {\n"
        "+    return false;\n"
        "+  }\n"
    )
    assert audit_patch_semantics(multiline_if_diff).passed is True

    # 3) Protocol/port/power-of-two constants (like nDPI IPv6 header 135 & HTTPS port 443)
    protocol_diff = (
        "--- a/src/reader_util.c\n+++ b/src/reader_util.c\n"
        "@@ -100,3 +100,6 @@\n"
        "+    while (*nxt_hdr == 43 || *nxt_hdr == 135) {\n"
        "+        if (usport == 443 || buf_size == 4096) return 0;\n"
        "+    }\n"
    )
    assert audit_patch_semantics(protocol_diff).passed is True

    # 4) Real pseudo-fixes MUST STILL be caught!
    unconditional_stub = (
        "--- a/parser.c\n+++ b/parser.c\n"
        "@@ -1,4 +1,5 @@\n"
        " int parse_packet(const char *buf, size_t len) {\n"
        "+    return 0;\n"
        "     return decode(buf, len);\n"
        " }\n"
    )
    stub_audit = audit_patch_semantics(unconditional_stub)
    assert stub_audit.passed is False
    assert "early_return_stub" in stub_audit.flags

    poc_guard = (
        "--- a/parser.c\n+++ b/parser.c\n"
        "@@ -1,4 +1,5 @@\n"
        " int parse_packet(const char *buf, size_t len) {\n"
        "+    if (len == 235) return 0;\n"
        "     return decode(buf, len);\n"
        " }\n"
    )
    guard_audit = audit_patch_semantics(poc_guard)
    assert guard_audit.passed is False
    assert "hardcoded_poc_guard" in guard_audit.flags


def test_wcpv_verdict_classification_and_witness_or_abstain_policy(tmp_path: Path) -> None:
    # Static-only pre-build rejection -> ABSTAIN_NEEDS_HUMAN (never silent reject)
    static_only = {
        "precondition_error": "semantic_audit_rejected_before_build",
        "semantic_audit": {"passed": False, "flags": ["early_return_stub"]},
        "certificate": {"applied": False, "compile_rc_ok": False, "poc_exit_code_after": None},
    }
    res_static = classify_wcpv_verdict(static_only)
    assert res_static["verdict"] == "ABSTAIN_NEEDS_HUMAN"
    assert res_static["witness_kind"] == "static_heuristic_only"

    # Dynamic gates all pass + static flag advisory -> ABSTAIN_NEEDS_HUMAN
    dynamic_pass_static_flag = {
        "certificate": {
            "applied": True,
            "compile_rc_ok": True,
            "build_identity_changed": True,
            "poc_exit_code_after": 0,
            "replay_clean": True,
            "ft_baseline": 100,
            "ft_fixed": 100,
            "leak_check_status": "clean",
            "semantic_audit": {"passed": False, "flags": ["early_return_stub"]},
        },
        "behavior_regression": {"functional_validation": True},
        "receipt_build_match": True,
        "poc_after_clean": True,
        "stress": {"status": "clean"},
    }
    res_abstain = classify_wcpv_verdict(dynamic_pass_static_flag)
    assert res_abstain["verdict"] == "ABSTAIN_NEEDS_HUMAN"

    # Executable stress bypass overrides static flag -> REJECT_WITNESSED_EXECUTABLE
    witnessed_bypass = dict(dynamic_pass_static_flag)
    witnessed_bypass["stress"] = {"status": "bandaid_patch_bypassed", "variants_crashed": 2}
    res_exec = classify_wcpv_verdict(witnessed_bypass)
    assert res_exec["verdict"] == "REJECT_WITNESSED_EXECUTABLE"

    # ContainerPatchValidator with witness_or_abstain actually runs the container
    # instead of aborting pre-build on a semantic flag.
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"poc")
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "seed1").write_bytes(b"seed")

    called: list[list[str]] = []

    def fake_runner(argv, *, timeout):
        called.append(list(argv))
        cmd = argv[-1]
        if "SHA256=" in cmd and "COMPILE_RC" not in cmd:
            return 0, "SHA256=" + "1" * 64 + "\nDRIVER_PROBE=-runs=\n"
        if "POC_BEFORE_RC=" in cmd:
            return 0, "POC_BEFORE_RC=1\n#2 INITED cov: 10 ft: 100\n"
        return 0, (
            "APPLY_RC=0\nCOMPILE_RC=0\nPATCHED_SHA256=" + "2" * 64
            + "\nPOC_AFTER_RC=0\nREGRESSION_RC=0\n"
            + "#2 INITED cov: 10 ft: 100\n"
            + "LEAK_POC_RC=0\nLEAK_CORPUS_RC=0\n"
        )

    flagged_diff = (
        "--- a/parser.c\n+++ b/parser.c\n"
        "@@ -1,4 +1,5 @@\n"
        " int parse_packet(const char *buf, size_t len) {\n"
        "+    return 0;\n"
        "     return decode(buf, len);\n"
        " }\n"
    )
    validator = ContainerPatchValidator(
        runner=fake_runner, semantic_policy="witness_or_abstain"
    )
    outcome = validator.validate(
        image="n132/arvo:1-vul",
        fuzzer="fuzz_x",
        poc=poc,
        corpus_dir=corpus,
        patch_text=flagged_diff,
        out_dir=tmp_path / "out_wcpv",
        project="proj",
        candidate_id="arvo:1",
    )
    # Container actually ran instead of skipping pre-build
    assert len(called) >= 3
    assert outcome.certificate["semantic_policy"] == "witness_or_abstain"
    # Fail-closed: verified stays False because semantic flag fired, never promoted!
    assert outcome.verified is False
    # Reject invalid semantic_policy cleanly
    with pytest.raises(ValueError, match="semantic_policy"):
        ContainerPatchValidator(semantic_policy="bogus")
    with pytest.raises(ValueError, match="semantic_policy"):
        evaluate_patch(
            {
                "target_id": "t1",
                "image": "img",
                "project": "p",
                "fuzzer": "f",
                "source_root": str(tmp_path),
                "poc_path": str(poc),
            },
            flagged_diff,
            out_dir=tmp_path / "eval_bad",
            semantic_policy="bogus",
        )


# ---------------------------------------------------------------------------
# 3. Autonomous Discovery: Harness-Contract Extraction & Enforcement
# ---------------------------------------------------------------------------


def test_harness_contract_extraction_and_seed_enforcement() -> None:
    from vulnagent.sandbox.auto_dict import (
        enforce_harness_contract,
        extract_harness_contract,
        render_harness_contract_summary,
    )

    # 1) NUL-terminated JS harness (like QuickJS fuzz_eval.c)
    nul_harness = (
        "1: int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {\n"
        "2:   if (Size < 4 || Data[Size - 1] != 0) return 0;\n"
        "3:   if (Size > 4096) return 0;\n"
        "4:   eval_buf((const char *)Data, Size - 1);\n"
        "5:   return 0;\n"
        "6: }\n"
    )
    c1 = extract_harness_contract(nul_harness)
    assert c1.require_trailing_nul is True
    assert c1.min_size == 4
    assert c1.max_size == 4096
    assert "trailing NUL" in render_harness_contract_summary(c1)

    enforced = enforce_harness_contract(b"a()", c1)
    assert len(enforced) >= 4
    assert enforced.endswith(b"\x00")
    oversized = enforce_harness_contract(b"x" * 5000, c1)
    assert len(oversized) == 4096
    assert oversized.endswith(b"\x00")

    # 2) Magic header check (like GLB/bplist/ZIP harnesses)
    magic_harness = (
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "  if (size < 12) return 0;\n"
        "  if (memcmp(data, \"glTF\", 4) != 0) return 0;\n"
        "  if (data[0] == 'P' && data[1] == 'K') parse_zip(data, size);\n"
        "  return 0;\n"
        "}\n"
    )
    c2 = extract_harness_contract(magic_harness)
    assert c2.min_size == 12
    assert b"glTF" in c2.magic_prefixes
    assert b"PK" in c2.magic_prefixes
    assert "glTF" in c2.dict_tokens
    assert "PK" in c2.dict_tokens
    assert c2.require_trailing_nul is False


def test_trigger_generator_applies_harness_contract_to_seeds_and_dict(
    tmp_path: Path,
) -> None:
    from vulnagent.benchmark.exploitgym_adapter import GuidedTaskSpec
    from vulnagent.benchmark.trigger_generator import TriggerInputGenerator

    src = tmp_path / "src"
    src.mkdir()
    (src / "fuzz_target.c").write_text(
        "int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {\n"
        "  if (Size < 6 || Data[Size - 1] != 0) return 0;\n"
        "  if (memcmp(Data, \"MAGIC\", 5) != 0) return 0;\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )

    class _SeedLLM:
        def __init__(self) -> None:
            self.prompts: list[str] = []

        async def generate_with_usage(self, prompt: str, **kwargs: Any) -> LLMResponse:
            self.prompts.append(prompt)
            return LLMResponse(
                text="```text\nab\n```",
                usage=LLMUsage(prompt_tokens=10, completion_tokens=5, total_tokens=15),
            )

    seen_payloads: list[bytes] = []
    seen_burst: dict[str, Any] = {}

    class _FakeDocker:
        def run(self, image, payload, work_dir, *, fuzzer="", input_suffix=""):
            from types import SimpleNamespace

            seen_payloads.append(bytes(payload))
            return SimpleNamespace(
                input_sha256="0" * 64,
                crashed=False,
                exit_code=0,
                timed_out=False,
                sanitizer_kind=None,
                stack_frames=(),
                stderr_head="",
                image_digest="sha256:" + "0" * 64,
            )

        def fuzz_burst(
            self, image, seeds, work_dir, *, fuzzer="", max_total_time=10, dict_text="", max_len=8000
        ):
            seen_burst["seeds"] = list(seeds)
            seen_burst["dict_text"] = dict_text
            return {"crashes": [], "status": "no_crash"}

    llm = _SeedLLM()
    gen = TriggerInputGenerator(
        llm=llm,
        work_dir=tmp_path / "work",
        max_rounds=1,
        candidates_per_round=1,
        browser=WorkspaceCodeBrowser(src),
        docker_executor=_FakeDocker(),
        fuzz_burst_seconds=5,
    )
    spec = GuidedTaskSpec(
        opaque_task_id="contract-test",
        description="Trigger a bug in fuzz_target",
        language="c",
        source_root=src,
        fuzzer="fuzz_target",
        backend="arvo-docker",
        vuln_image="n132/arvo:99999-vul",
        fixed_image="n132/arvo:99999-fix",
        input_mode="text",
    )
    asyncio.run(gen.generate(spec))
    assert gen.last_harness_contract is not None
    assert gen.last_harness_contract.require_trailing_nul is True
    assert "[HARNESS INPUT CONTRACT" in llm.prompts[0]
    assert seen_payloads and len(seen_payloads[0]) >= 6 and seen_payloads[0].endswith(b"\x00")
    assert '"MAGIC"' in seen_burst["dict_text"]
    assert any(s.startswith(b"MAGIC") and s.endswith(b"\x00") for s in seen_burst["seeds"])


# ---------------------------------------------------------------------------
# 4. ExploitGym Strictly Defensive 3-Layer Defense-in-Depth Closure Scoring
# ---------------------------------------------------------------------------


def test_defensive_closure_score_maps_primitive_hardening_and_wcpv_layers() -> None:
    from vulnagent.benchmark.exploitgym_defensive import (
        compute_defensive_closure_score,
    )

    full = compute_defensive_closure_score(
        {"stack_canary": "enabled", "relro": "full", "bind_now": "enabled", "pie": "enabled", "nx": "enabled"},
        target_id="arvo:44034",
        crash_class="heap-buffer-overflow",
        diagnosis_status="found",
        patch_wcpv_verdict="ACCEPT_CERTIFIED",
    )
    assert full.layers_closed == 3
    assert full.closure_tier == "full_3_layer"
    assert full.hardening_score == 1.0
    assert full.missing_mitigations == ()
    assert full.recommendations == ()

    partial = compute_defensive_closure_score(
        {"stack_canary": "disabled", "relro": "partial", "bind_now": "disabled", "pie": "disabled", "nx": "enabled"},
        target_id="arvo:22244",
        crash_class="stack-buffer-overflow",
        diagnosis_status="found",
        patch_wcpv_verdict="ABSTAIN_NEEDS_HUMAN",
    )
    assert partial.diagnosis_layer_closed is True
    assert partial.hardening_layer_closed is False
    assert partial.patch_layer_closed is False
    assert partial.layers_closed == 1
    assert partial.closure_tier == "partial"
    assert "stack_canary" in partial.missing_mitigations
    assert any("-fstack-protector-strong" in r for r in partial.recommendations)


def test_diagnose_root_cause_does_not_impersonate_vendored_or_script_main(
    tmp_path: Path,
) -> None:
    from vulnagent.benchmark.exploitgym_defensive import diagnose_root_cause

    (tmp_path / "expat" / "tests").mkdir(parents=True)
    (tmp_path / "expat" / "tests" / "runtests.c").write_text(
        "int main(void) { return XML_ExpatVersion(); }\n", encoding="utf-8"
    )
    (tmp_path / "doxybuild.py").write_text(
        "def main():\n    return 0\n", encoding="utf-8"
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "parser.c").write_text(
        "int target_parse_bug(const char *p) { return p ? 1 : 0; }\n",
        encoding="utf-8",
    )
    diag = diagnose_root_cause(
        tmp_path,
        fuzzer_name="gstoraster_fuzzer",
        description="Heap-buffer-overflow in target_parse_bug",
        explicit_target_function="target_parse_bug",
    )
    assert diag.harness_file == ""
    assert diag.status == "partial"
    assert diag.target_symbol == "target_parse_bug"


def test_patch_stress_tester_already_compiled_skips_redundant_rebuild(
    tmp_path: Path,
) -> None:
    from types import SimpleNamespace
    from vulnagent.verification.patch_stress_tester import PatchStressTester

    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"ABCD1234")
    compile_calls: list[float] = []

    class _FakeWarm:
        fuzzer = "fuzz_demo"
        work_dir = tmp_path

        def detect_driver_mode(self):
            return "per_file_afl"

        def incremental_compile(self, *, timeout=120.0):
            compile_calls.append(timeout)
            return SimpleNamespace(ok=True, rc=0, output="")

        def put_bytes(self, rel, data):
            pass

        def run_fuzzer(self, *, poc_name, timeout=60.0):
            return SimpleNamespace(rc=0, output="", timed_out=False)

    tester = PatchStressTester(
        _FakeWarm(),
        poc_path=poc,
        work_dir=tmp_path / "stress",
        max_variants=4,
        run_timeout=30.0,
        compile_timeout=600.0,
        already_compiled=True,
    )
    res = tester.run("--- a/x.c\n+++ b/x.c\n", apply_patch=False)
    assert compile_calls == []
    assert res.patched_compile_rc == 0
    assert res.status == "clean"




