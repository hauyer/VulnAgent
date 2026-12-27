"""Phase 4 offline comparison on ordinary data formatting tasks, no target execution."""
from __future__ import annotations

import copy
import hashlib
import json
from collections import Counter

import pytest

from tests.verification.test_unified_patch_acceptance import (
    _full_strict_certificate, _with_crypto_stress,
)
from vulnagent.report.html import _patch_certificates_panel
from vulnagent.report.patch_certificates import project_certificates, read_patch_block
from vulnagent.utils.repair_quality import measure_changes
from vulnagent.verification.behavior_oracle import RunObservation, evaluate_oracle_suite
from vulnagent.verification.behavior_regression import (
    BehaviorRegressionSpec, LegalSampleResult, LegalSampleSpec, evaluate_suite_level_semantics,
)


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _record(line="return value", extra=""):
    diff = "--- a/demo.py\n+++ b/demo.py\n@@ -1 +1 @@\n-return None\n+" + line + "\n" + extra
    r = _full_strict_certificate(patch_sha256=_sha(diff), diff_preview="truncated")
    _with_crypto_stress(r)
    r["stress"]["identity_binding"]["poc_sha256"] = r["poc_sha256"]
    r["stress"]["identity_binding"]["patch_sha256"] = r["patch_sha256"]
    r["semantic_audit"]["change_metrics"] = measure_changes(diff)
    b = r["behavior_regression"]
    b["results"].append(dict(b["results"][0], index=1))
    b["acceptance"].update(required_total=2, required_passed=2)
    b.update(
        required_indices=[0, 1], validation_tier="semantic", suite_sha256=_sha("suite"),
        producer_id="fixture-behavior", observation_manifest_sha256=_sha("manifest"),
        suite_semantic_checks={"status": "pass", "evaluated": True,
                               "checks": [{"check": "grouped_suite_oracle", "status": "pass"}]},
    )
    return r


def _project(*rows):
    return project_certificates(list(rows), source="offline")


def test_rank_ties_separation_and_reprojection():
    a, b, c = _record(), _record("return other"), _record("return value   ")
    another = _record("return fourth")
    another["behavior_regression"]["suite_sha256"] = _sha("another")
    block = _project(c, b, another, a)
    assert block["strict_verified_count"] == 4
    q = {r["patch_sha256"]: r["repair_quality"] for r in block["certificates"]}
    assert q[a["patch_sha256"]]["rank"] == q[b["patch_sha256"]]["rank"] == 1
    assert q[c["patch_sha256"]]["rank"] == 3
    assert q[another["patch_sha256"]]["rank"] is None
    assert q[a["patch_sha256"]]["comparable_count"] == 3
    assert sum(q[a["patch_sha256"]]["weights"].values()) == 100
    assert "同组排名" in _patch_certificates_panel(block)
    for row in block["certificates"]:
        row["repair_quality"]["score"] = 12345
    assert all(r["repair_quality"]["score"] <= 100
               for r in read_patch_block(block)["certificates"])
    block["verified_count"] = 999
    assert all(r["repair_quality"]["score"] is None
               for r in read_patch_block(block)["certificates"])


@pytest.mark.parametrize("mutate", [
    lambda r: r.update(simulated=True),
    lambda r: r.update(binding_error="bad"),
    lambda r: r.update(leak_check_status="leak_detected"),
    lambda r: r.update(verified=False),
    lambda r: r["stress"].pop("identity_binding"),
    lambda r: r["behavior_regression"].update(validation_tier="exit_code_only"),
    lambda r: r["behavior_regression"].pop("observation_manifest_sha256"),
    lambda r: r["behavior_regression"].pop("producer_id"),
    lambda r: r["behavior_regression"].pop("suite_semantic_checks"),
    lambda r: r["behavior_regression"]["suite_semantic_checks"].update(
        checks=[{"check": "sample_identity", "status": "pass"}]),
    lambda r: r["semantic_audit"].pop("change_metrics"),
    lambda r: r["semantic_audit"]["change_metrics"].update(patch_sha256="1"*64),
    lambda r: r["semantic_audit"]["change_metrics"].update(added=True),
])
def test_fail_closed_and_never_trust_imported_scores(mutate):
    r = _record()
    mutate(r)
    r["repair_quality"] = {"score": 100, "rank": 1}
    original = copy.deepcopy(r)
    q = _project(r)["certificates"][0]["repair_quality"]
    assert q["score"] is q["rank"] is None and q["reasons"]
    assert original == r


def test_complete_diff_only_and_no_comparison_across_baselines():
    assert measure_changes("--- a/a\n+++ b/a\n@@ -1 +1 @@\n-x\n") == {}
    assert measure_changes("preview") == {}
    assert measure_changes("--- a/a\n+++ b/a\n@@ -1 +1 @@\n-x\n+y\n--- a/b\n+++ b/b\n") == {}
    a, b = _record(), _record("return second")
    b["vuln_build_sha256"] = _sha("foreign")
    assert all(r["repair_quality"]["rank"] is None for r in _project(a, b)["certificates"])


def test_validator_seals_metrics_for_complete_diff(tmp_path, monkeypatch):
    from tests.verification import test_container_patch_loop as fixtures

    diff = "--- a/demo.py\n+++ b/demo.py\n@@ -1 +1 @@\n-old\n+new\n"
    monkeypatch.setattr(fixtures, "GOOD_DIFF", diff)
    result = fixtures._run(tmp_path, fixtures.FakeRunner())
    metrics = result.certificate["semantic_audit"]["change_metrics"]
    assert metrics["patch_sha256"] == result.certificate["patch_sha256"] == _sha(diff)
    assert metrics["added"] == metrics["removed"] == metrics["files"] == 1


@pytest.mark.asyncio
async def test_task_report_quality_consumes_bound_observations(tmp_path):
    from dataclasses import fields
    from tests.system.test_patch_verification_main_chain import _run
    from vulnagent.contracts.patch_verification import PatchVerificationOutcome

    class Port:
        async def verify_and_patch(self, request, *, context, llm=None):
            row = _record()
            row["candidate_id"] = request.candidate_id
            b = row["behavior_regression"]
            b.update(candidate_id=request.candidate_id, task_id=context.task.task_id)
            b["acceptance"]["candidate_id"] = request.candidate_id
            row["stress"]["identity_binding"].update(
                task_id=context.task.task_id, candidate_id=request.candidate_id)
            keys = {f.name for f in fields(PatchVerificationOutcome)}
            return PatchVerificationOutcome(**{k: v for k, v in row.items() if k in keys})

    _, context = await _run(tmp_path, enable_patch=True, port=Port())
    block = context.reports[-1].content["patch_certificates"]
    assert block["strict_verified_count"] > 0
    assert block["certificates"][0]["repair_quality"]["status"] == "eligible"
    assert all("repair_quality" not in e.data.get("patch_certificate", {})
               for e in context.evidence)


def test_quality_accepts_persisted_two_input_semantic_receipt(tmp_path):
    from vulnagent.verification.behavior_producer import BehaviorProducer, BehaviorRunResult
    from vulnagent.verification.behavior_receipts import ReadOnlyBehaviorReceipts

    samples = []
    for value in ("alpha", "beta"):
        path = tmp_path / value
        path.write_bytes(value.encode())
        samples.append(LegalSampleSpec(
            path=str(path), sha256=_sha(value),
            oracle={"oracle_type": "json_output", "expected_values": {"value": value}},
        ))
    spec = BehaviorRegressionSpec(
        samples=tuple(samples), suite_relations=({"relation": "outputs_distinct"},))

    def echo(sample, timeout):
        payload = json.dumps({"value": sample.read_text(encoding="utf8")}).encode()
        return BehaviorRunResult(True, False, 0, stdout=payload, input_id=sample.name)

    root = tmp_path / "receipts"
    producer = BehaviorProducer(root, producer_id="echo-fixture", runner_fn=echo)
    row = _record()
    row["candidate_id"] = "echo-demo"
    row["stress"]["identity_binding"]["candidate_id"] = row["candidate_id"]
    candidate, build = row["candidate_id"], row["patched_build_sha256"]
    commit = producer.register_suite_commitment(
        task_id="task-demo", candidate_id=candidate, spec=spec,
        requirement_version="demo/1", registration_event_id="registration-1")
    binding = producer.bind_patched_build(
        commit, patch_sha256=row["patch_sha256"], baseline_build_sha256=row["vuln_build_sha256"],
        patched_build_sha256=build, build_config_sha256=_sha("config"), build_run_id="build-1")
    producer.run_and_publish_observations(
        root, commitment=commit, binding=binding, spec=spec, observation_run_id="observations-1")
    reader = ReadOnlyBehaviorReceipts(root, policy_producer_ids=("echo-fixture",))
    receipt = reader.load_verified(candidate, build, task_id="task-demo")
    summary = reader.probe_summary(candidate, build, task_id="task-demo")
    assert summary["accepted"] is True
    row["behavior_regression"] = {
        **receipt.as_dict(), "acceptance": summary, "functional_validation": True}
    quality = _project(row)["certificates"][0]["repair_quality"]
    assert quality["score"] is not None, quality


def benchmark():
    """Evaluate 150 deterministic observation fixtures, four checks plus ranking.

    Public and held-out results are distinct. Resource failures here are
    injected observation fields, never claimed to be actual timings or leaks.
    """
    counts = {"valid": 30, "removed": 20, "constant": 20, "public_only": 20,
              "timeout": 15, "leak": 15, "unrelated": 15, "interface": 15}
    accepted = Counter()
    detected = Counter()
    for kind, size in counts.items():
        for i in range(size):
            extra = "--- a/unrelated.py\n+++ b/unrelated.py\n@@ -1 +1 @@\n-x\n+y\n"
            row = _record(f"return value + {i}", extra if kind == "unrelated" else "")
            expected = [i + 3, 2*i + 101]
            actual = {
                "constant": [expected[0]] * 2, "removed": [None, None],
                "public_only": [expected[0], None], "interface": list(map(str, expected)),
            }.get(kind, expected)
            samples, observations, results = [], [], []
            for idx, val in enumerate(actual):
                oracle = {"oracle_type": "json_output", "expected_values": {"value": expected[idx]}}
                samples.append(LegalSampleSpec(str(idx), sha256=_sha(str(idx)), oracle=oracle))
                obs = RunObservation(
                    label=str(idx), input_id=str(idx), executed=True, timed_out=kind == "timeout",
                    return_code=0, stdout=json.dumps({"value": val}), stderr="",
                )
                observations.append(obs)
                v = evaluate_oracle_suite([oracle], observations=[obs])
                results.append(LegalSampleResult(
                    index=idx, path=str(idx), required=True, status=v.status, reason="fixture",
                    executed=True, timed_out=obs.timed_out, return_code=0, sha256_matched=True,
                ))
            checked, suite = evaluate_suite_level_semantics(
                spec=BehaviorRegressionSpec(samples=tuple(samples),
                                            suite_relations=({"relation": "outputs_distinct"},)),
                observations=observations, results=results, input_digests=[s.sha256 for s in samples],
            )
            passed = [r.status == "pass" for r in checked]
            behavior = row["behavior_regression"]
            behavior["suite_semantic_checks"] = suite
            behavior["results"] = [r.as_dict() for r in checked]
            if not all(passed):
                failed = sum(r.status == "fail" for r in checked)
                unknown = sum(r.status == "unknown" for r in checked)
                behavior.update(all_required_passed=False, any_required_failed=bool(failed),
                                any_required_unknown=bool(unknown), functional_validation=False)
                behavior["acceptance"].update(status="failed", accepted=False,
                                              functional_validation=False,
                                              required_failed=failed, required_unknown=unknown,
                                              required_passed=passed.count(True))
            if kind == "leak":
                row["leak_check_status"] = "leak_detected"
            block = _project(row)
            q = block["certificates"][0]["repair_quality"]
            accepted["A_original"] += int(row["poc_exit_code_after"] == 0)
            accepted["B_exit"] += int(not any(r["timed_out"] or r["return_code"]
                                                 for r in behavior["results"]))
            accepted["C_semantic"] += int(all(passed))
            accepted["D_strict"] += block["strict_verified_count"]
            accepted["E_scored"] += int(q["score"] is not None)
            if kind == "unrelated":
                ref = _record(f"return value + {i}")
                ranked = _project(row, ref)["certificates"]
                best = [r for r in ranked if r["repair_quality"]["rank"] == 1]
                assert len(best) == 1 and best[0]["patch_sha256"] == ref["patch_sha256"]
                detected[kind] += 1
            elif kind == "valid":
                assert q["score"] is not None
                detected[kind] += 1
            elif q["score"] is None:
                detected[kind] += 1
    return {"cases": counts, "accepted": dict(accepted), "expected_outcomes": dict(detected)}


def test_150_business_observations():
    result = benchmark()
    assert result["expected_outcomes"] == result["cases"]
    assert list(result["accepted"].values()) == [150, 135, 60, 45, 45]


def test_execution_profile_oracle_pass_collapse_constant_and_malformed():
    from vulnagent.verification.arvo_behavior_baseline import (
        parse_afl_showmap_profile,
        parse_libfuzzer_coverage_profile,
    )
    from vulnagent.verification.behavior_oracle import OracleStatus, classify_oracle_suite_tier

    lf_out_a = (
        "INFO: Seed: 1\n"
        "#2\tINITED cov: 42 ft: 60 corp: 1/12b exec/s: 0 rss: 30Mb\n"
        "COVERED_FUNC: hits: 1 edges: 10/12 parse_header\n"
        "COVERED_FUNC: hits: 2 edges: 15/20 decode_body\n"
        "UNCOVERED_FUNC: hits: 0 edges: 0/8 never_called\n"
    )
    lf_out_b = (
        "INFO: Seed: 1\n"
        "#2\tINITED cov: 55 ft: 78 corp: 1/24b exec/s: 0 rss: 30Mb\n"
        "COVERED_FUNC: hits: 1 edges: 10/12 parse_header\n"
        "COVERED_FUNC: hits: 3 edges: 22/25 decode_ext\n"
    )
    prof_a = parse_libfuzzer_coverage_profile(lf_out_a, 0)
    prof_b = parse_libfuzzer_coverage_profile(lf_out_b, 0)
    assert prof_a["sanitizer_clean"] is True
    assert prof_a["covered_func_count"] == 2
    assert prof_a["covered_edge_count"] == 25
    assert prof_a["profile_sha256"] != prof_b["profile_sha256"]

    afl_a = parse_afl_showmap_profile("1001:1\n1002:2\n1003:1\n", "ok\n", 0)
    afl_b = parse_afl_showmap_profile("1001:1\n1004:4\n", "ok\n", 0)
    assert afl_a["covered_edge_count"] == 3 and afl_b["covered_edge_count"] == 2
    assert afl_a["profile_sha256"] != afl_b["profile_sha256"]

    spec = {
        "oracle_type": "execution_profile",
        "driver_mode": "libfuzzer",
        "min_covered_edges": 20,
        "min_covered_funcs": 2,
        "min_cov": 35,
        "min_ft": 50,
        "baseline_functions": ["parse_header", "decode_body"],
        "min_retained_func_ratio": 0.5,
        "allowed_codes": [0],
        "require_distinct_outputs": True,
    }
    assert classify_oracle_suite_tier([spec]) == "semantic"

    obs_a = RunObservation(
        label="fixed-legal[0]", executed=True, timed_out=False, return_code=0,
        stdout=json.dumps(prof_a), stderr="", input_id="s0",
    )
    obs_b = RunObservation(
        label="fixed-legal[1]", executed=True, timed_out=False, return_code=0,
        stdout=json.dumps(prof_b), stderr="", input_id="s1",
    )
    assert evaluate_oracle_suite([spec], observations=[obs_a, obs_b]).status == OracleStatus.PASS

    # Constant / identical profile across distinct inputs -> FAIL (catches parser stubbing)
    obs_dup = RunObservation(
        label="fixed-legal[1]", executed=True, timed_out=False, return_code=0,
        stdout=json.dumps(prof_a), stderr="", input_id="s1",
    )
    assert evaluate_oracle_suite([spec], observations=[obs_a, obs_dup]).status == OracleStatus.FAIL

    # Collapsed execution profile (return 0; pseudo-fix) -> FAIL
    collapsed = parse_libfuzzer_coverage_profile(
        "#2\tINITED cov: 3 ft: 3 corp: 1/12b\nCOVERED_FUNC: hits: 1 edges: 1/2 LLVMFuzzerTestOneInput\n",
        0,
    )
    obs_stub = RunObservation(
        label="fixed-legal[0]", executed=True, timed_out=False, return_code=0,
        stdout=json.dumps(collapsed), stderr="", input_id="s0",
    )
    assert evaluate_oracle_suite([spec], observations=[obs_stub]).status == OracleStatus.FAIL

    # Malformed / NaN JSON -> FAIL
    obs_nan = RunObservation(
        label="fixed-legal[0]", executed=True, timed_out=False, return_code=0,
        stdout='{"schema":"arvo-behavioral-profile/1","cov":NaN}', stderr="", input_id="s0",
    )
    assert evaluate_oracle_suite([spec], observations=[obs_nan]).status == OracleStatus.FAIL


def test_repair_quality_v2_graded_subscores_and_structural_penalties():
    clean_diff = (
        "--- a/parser.c\n+++ b/parser.c\n"
        "@@ -10,3 +10,5 @@ int parse_chunk(const uint8_t *buf, size_t n)\n"
        " int parse_chunk(const uint8_t *buf, size_t n) {\n"
        "+    if (n < 4) return -1;\n"
        "+    if (buf == NULL) return -1;\n"
        "     return buf[0];\n"
        " }\n"
    )
    debug_and_magic_diff = (
        "--- a/parser.c\n+++ b/parser.c\n"
        "@@ -10,3 +10,6 @@ int parse_chunk(const uint8_t *buf, size_t n)\n"
        " int parse_chunk(const uint8_t *buf, size_t n) {\n"
        "+    fprintf(stderr, \"debug poc\\n\");\n"
        "+    if (length == 74) return 0;\n"
        "+    if (n < 4) return -1;\n"
        "     return buf[0];\n"
        " }\n"
    )
    m_clean = measure_changes(clean_diff)
    m_bad = measure_changes(debug_and_magic_diff)
    assert m_clean["functions_touched"] == 1
    assert m_clean["defensive_guards"] >= 2
    assert m_clean["debug_artifacts"] == 0 and m_clean["magic_literal_guards"] == 0
    assert m_bad["debug_artifacts"] >= 1 and m_bad["magic_literal_guards"] >= 1

    r_clean = _record()
    r_clean["patch_sha256"] = m_clean["patch_sha256"]
    r_clean["stress"]["identity_binding"]["patch_sha256"] = m_clean["patch_sha256"]
    r_clean["semantic_audit"]["change_metrics"] = m_clean
    r_clean["ft_baseline"] = 1000
    r_clean["ft_fixed"] = 1000

    r_bad = _record()
    r_bad["patch_sha256"] = m_bad["patch_sha256"]
    r_bad["stress"]["identity_binding"]["patch_sha256"] = m_bad["patch_sha256"]
    r_bad["semantic_audit"]["change_metrics"] = m_bad
    r_bad["ft_baseline"] = 1000
    r_bad["ft_fixed"] = 910  # 91% coverage retention (still passes gate, lower fidelity)

    block = _project(r_bad, r_clean)
    by_sha = {c["patch_sha256"]: c["repair_quality"] for c in block["certificates"]}
    qc = by_sha[m_clean["patch_sha256"]]
    qb = by_sha[m_bad["patch_sha256"]]
    assert qc["schema"] == "repair-quality/2"
    assert qc["rank"] == 1 and qb["rank"] == 2
    assert qc["score"] > qb["score"]
    assert qc["points"]["correctness"] > qb["points"]["correctness"]
    assert qc["points"]["behavior"] > qb["points"]["behavior"]
    assert qc["points"]["scope"] > qb["points"]["scope"]
    assert qc["points"]["maintainability"] > qb["points"]["maintainability"]

