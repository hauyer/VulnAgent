"""Stage 6 tests: the patch loop must promote only real, observed fixes.

No Docker is used: a fake runner answers the three container invocations and
materialises the logs the real container writes into the mounted workspace.
The point of these tests is the *decision logic* — a cosmetic patch, an
identical rebuild or a coverage-collapsing ``return 0;`` must never verify.
"""

from __future__ import annotations

import asyncio
import json
import pytest
from pathlib import Path
from vulnagent.verification.behavior_regression import BehaviorReceipt, LegalSampleResult

from vulnagent.verification.container_patch_validator import (
    ContainerPatchValidator,
    parse_init_stats,
)
from vulnagent.sandbox.warm_arvo_container import (
    DETERMINISTIC_BUILD_ENV,
    DETERMINISTIC_BUILD_ENV_EXPORT,
    WarmArvoContainer,
)
from vulnagent.verification.patch_generator import (
    PatchGenerator,
    build_patch_prompt,
    strip_diff_fences,
)

VUL_SHA = "a" * 64
PATCHED_SHA = "b" * 64

GOOD_DIFF = """--- a/src/read_words.c
+++ b/src/read_words.c
@@ -410,6 +410,7 @@
     if (n == 0) return 0;
+    if (wps->wphdr.block_samples == 0) return 0;
     wps->wvbits.bc = 0;
"""


class FakeRunner:
    """Answer the identity / baseline / pipeline invocations of the validator."""

    def __init__(self, *, patched_sha: str = PATCHED_SHA, ft_fixed: int = 4980,
                 poc_after_rc: int = 0, poc_after_text: str = "INFO: done\n",
                 regression_text: str | None = None,
                 leak_poc: tuple[int, str] = (0, "INFO: done\n"),
                 leak_corpus: tuple[int, str] = (0, "INITED cov: 1000\n")):
        self.patched_sha = patched_sha
        self.ft_fixed = ft_fixed
        self.poc_after_rc = poc_after_rc
        self.poc_after_text = poc_after_text
        self.regression_text = regression_text
        self.leak_poc = leak_poc
        self.leak_corpus = leak_corpus
        self.calls: list[list[str]] = []

    def __call__(self, argv, *, timeout: float = 0.0):
        argv = list(argv)
        self.calls.append(argv)
        if argv[:2] == ["docker", "rm"]:
            return 0, ""
        script = argv[-1]
        ws = ""
        for index, token in enumerate(argv):
            if token == "-v" and index + 1 < len(argv):
                spec = argv[index + 1]
                # Windows hosts put a drive colon in the source path, so split
                # from the right and drop any ":ro" suffix on the target.
                host, _, target = spec.rpartition(":")
                target = target.split(":", 1)[0]
                if target == "/ws":
                    ws = host
        if "POC_BEFORE_RC" in script:
            out = (
                "POC_BEFORE_RC=1\n"
                "==7==ERROR: AddressSanitizer: heap-use-after-free\n"
                "INITED cov: 1000 ft: 5000 corp: 66/12Kb\n"
            )
            return 0, out
        if "COMPILE_RC" in script:
            if ws:
                base = Path(ws)
                (base / "compile.log").write_text("ok\n", encoding="utf-8")
                (base / "poc_after.log").write_text(
                    self.poc_after_text, encoding="utf-8")
                regression = self.regression_text
                if regression is None:
                    regression = (
                        f"INITED cov: 1000 ft: {self.ft_fixed} corp: 66/12Kb\n"
                    )
                (base / "corpus_regression.log").write_text(
                    regression, encoding="utf-8")
                (base / "leak_poc.log").write_text(
                    self.leak_poc[1], encoding="utf-8")
                (base / "leak_corpus.log").write_text(
                    self.leak_corpus[1], encoding="utf-8")
            return 0, (
                "COMPILE_RC=0\n"
                f"SHA256={self.patched_sha}\n"
                f"POC_RC={self.poc_after_rc}\n"
                "REG_RC=0\n"
                f"LEAK_POC_RC={self.leak_poc[0]}\n"
                f"LEAK_CORPUS_RC={self.leak_corpus[0]}\n"
            )
        return 0, f"SHA256={VUL_SHA}\n"


def _poc_and_corpus(tmp_path: Path) -> tuple[Path, Path]:
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"RIFF....WAVE")
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "seed0").write_bytes(b"RIFF")
    return poc, corpus


def _normal_behavior(candidate_id, build):
    return BehaviorReceipt(candidate_id, build, "normal-run", (0,), (LegalSampleResult(
        index=0, path="normal.csv", required=True, status="pass",
        reason="output checked", executed=True, return_code=0, sha256_matched=True,
    ),))


def _run(
    tmp_path: Path, runner: FakeRunner, *, behavior_reader=_normal_behavior,
    task_id: str = "", require_observation_bundle: bool = False,
):
    poc, corpus = _poc_and_corpus(tmp_path)
    validator = ContainerPatchValidator(
        runner=runner,
        behavior_reader=behavior_reader,
        require_observation_bundle=require_observation_bundle,
    )
    return validator.validate(
        image="n132/arvo:1-vul",
        fuzzer="fuzz_wavpack",
        poc=poc,
        corpus_dir=corpus,
        patch_text=GOOD_DIFF,
        out_dir=tmp_path / "out",
        project="wavpack",
        candidate_id="arvo:1",
        task_id=task_id,
    )


@pytest.mark.parametrize("original,replacement", [
    ("COMPILE_RC=0", "COMPILE_RC=1"),
    ("REG_RC=0", "REG_RC=124"),
    ("REG_RC=0", ""),
    ("POC_BEFORE_RC=1", "POC_BEFORE_RC=0"),
    ("POC_BEFORE_RC=1", "POC_BEFORE_RC=124"),
    ("ERROR: AddressSanitizer", "no baseline signal"),
    ("POC_RC=0\nREG_RC", "REG_RC"),
    ("POC_RC=0\nREG_RC", "POC_RC=0\nPOC_RC=1\nREG_RC"),
])
def test_incomplete_execution_cannot_verify(tmp_path, original, replacement):
    class Broken(FakeRunner):
        def __call__(self, argv, *, timeout=0.0):
            code, output = super().__call__(argv, timeout=timeout)
            return code, output.replace(original, replacement)
    result = _run(tmp_path, Broken())
    assert result.verified is result.regression.fix_validated is False
    assert not result.certificate["verified"]


def test_missing_normal_behavior_blocks_verification(tmp_path):
    outcome = _run(tmp_path, FakeRunner(), behavior_reader=None)
    assert outcome.certificate["behavior_regression"]["declared"] is False
    assert not outcome.verified


def test_missing_receipt_is_reported_as_unavailable_not_as_pass(tmp_path):
    outcome = _run(tmp_path, FakeRunner(), behavior_reader=None)
    behavior = outcome.certificate["behavior_regression"]
    assert behavior["status"] == "unavailable"
    assert behavior["reason"] == "trusted_behavior_receipt_missing"
    assert behavior["functional_validation"] is False
    assert behavior["all_required_passed"] is False


def test_unreadable_receipt_reason_is_preserved(tmp_path):
    from vulnagent.verification.behavior_receipts import BehaviorReceiptUnavailable

    def broken(candidate, build):
        raise BehaviorReceiptUnavailable("suite_identity_mismatch")

    outcome = _run(tmp_path, FakeRunner(), behavior_reader=broken)
    behavior = outcome.certificate["behavior_regression"]
    assert (behavior["status"], behavior["reason"]) == ("unavailable", "suite_identity_mismatch")
    assert outcome.verified is False


def test_production_task_uses_the_strict_receipt_loader(tmp_path):
    seen: list[str] = []

    class BoundReader:
        def __call__(self, candidate, build):
            raise AssertionError("two-argument loader must not be used")

        def load_bound(self, candidate, build, *, task_id):
            seen.append(task_id)
            return _normal_behavior(candidate, build)

    outcome = _run(
        tmp_path, FakeRunner(), behavior_reader=BoundReader(), task_id="task-1")
    assert seen == ["task-1"]
    assert outcome.certificate["behavior_regression"]["functional_validation"] is True


def test_receipt_bound_to_another_build_cannot_validate(tmp_path):
    def shifted(candidate, build):
        return _normal_behavior(candidate, VUL_SHA)

    outcome = _run(tmp_path, FakeRunner(), behavior_reader=shifted)
    behavior = outcome.certificate["behavior_regression"]
    assert behavior["reason"] == "receipt_build_identity_mismatch"
    assert behavior["functional_validation"] is False
    assert outcome.verified is False


def test_strict_bundle_loader_is_used_only_when_opted_in(tmp_path):
    seen: list[tuple[str, str, str]] = []

    class BundleReader:
        def __call__(self, candidate, build):
            raise AssertionError("legacy loader must not be used")

        def load_bound(self, candidate, build, *, task_id):
            raise AssertionError("bound loader must not be used")

        def load_verified(self, candidate, build, *, task_id):
            seen.append((candidate, build, task_id))
            return _normal_behavior(candidate, build)

    outcome = _run(
        tmp_path, FakeRunner(), behavior_reader=BundleReader(),
        task_id="task-1", require_observation_bundle=True,
    )
    assert seen == [("arvo:1", PATCHED_SHA, "task-1")]
    assert outcome.certificate["behavior_regression"]["functional_validation"] is True


def test_strict_certificate_carries_acceptance_projection(tmp_path):
    class BundleReader:
        def load_verified(self, candidate, build, *, task_id):
            return _normal_behavior(candidate, build)

        def probe_summary(self, candidate, build, *, task_id):
            return {
                "status": "verified", "accepted": True,
                "required_total": 1, "required_passed": 1,
                "required_failed": 0, "required_unknown": 0,
                "errors": [],
            }

    outcome = _run(
        tmp_path, FakeRunner(), behavior_reader=BundleReader(),
        task_id="task-1", require_observation_bundle=True,
    )
    behavior = outcome.certificate["behavior_regression"]
    assert behavior["functional_validation"] is True
    assert behavior["acceptance"]["status"] == "verified"
    assert behavior["acceptance"]["required_passed"] == 1


def test_strict_projection_failure_never_promotes(tmp_path):
    class BundleReader:
        def load_verified(self, candidate, build, *, task_id):
            return _normal_behavior(candidate, build)

        def probe_summary(self, candidate, build, *, task_id):
            return {
                "status": "unverified", "accepted": False,
                "required_total": 1, "required_passed": 0,
                "required_failed": 0, "required_unknown": 1,
                "errors": ["observation_output_digest_mismatch:0"],
            }

    outcome = _run(
        tmp_path, FakeRunner(), behavior_reader=BundleReader(),
        task_id="task-1", require_observation_bundle=True,
    )
    behavior = outcome.certificate["behavior_regression"]
    assert behavior["functional_validation"] is False
    assert behavior["status"] == "unverified"
    assert outcome.verified is False



def test_strict_bundle_mode_refuses_to_fall_back_to_a_weaker_reader(tmp_path):
    outcome = _run(
        tmp_path, FakeRunner(), behavior_reader=_normal_behavior,
        task_id="task-1", require_observation_bundle=True,
    )
    behavior = outcome.certificate["behavior_regression"]
    assert behavior["functional_validation"] is False
    assert behavior["reason"] == "strict_behavior_bundle_loader_or_task_missing"
    assert outcome.verified is False


@pytest.mark.parametrize("skip_blank,expected", [(True, True), (False, False)])
def test_normal_csv_behavior_rejects_early_return(tmp_path, skip_blank, expected):
    from types import SimpleNamespace
    from vulnagent.verification.behavior_regression import build_legal_sample_result

    def check(candidate, build):
        assert candidate == "arvo:1" and build == PATCHED_SHA
        sample = "2\n\n3"
        total = 0
        for line in sample.splitlines():
            if not line:
                if skip_blank:
                    continue
                break
            total += int(line)
        declared = {"path": "totals.csv", "required": True,
                    "oracle": {"kind": "json_output", "expected_values": {"sum": 5}}}
        observed = SimpleNamespace(executed=True, timed_out=False, return_code=0,
                                   stdout=json.dumps({"sum": total}), stderr="")
        sample_result = build_legal_sample_result(index=0, recorded=declared, outcome=observed,
                                                  sha256_matched=True)
        return BehaviorReceipt(candidate, build, "csv-run", (0,), (sample_result,))

    result = _run(tmp_path, FakeRunner(), behavior_reader=check)
    assert result.certificate["behavior_regression"]["all_required_passed"] is expected
    assert result.verified is expected


@pytest.mark.parametrize("changes", [
    {"candidate_id": "other"}, {"patched_build_sha256": VUL_SHA},
    {"run_id": ""}, {"required_indices": (0, 1)}, {"required_indices": (0, 0)},
])
def test_wrong_or_incomplete_behavior_receipt_cannot_validate(tmp_path, changes):
    from dataclasses import replace
    result = _run(tmp_path, FakeRunner(), behavior_reader=lambda candidate, build:
                  replace(_normal_behavior(candidate, build), **changes))
    assert not result.verified
    assert not result.certificate["fix_validated"]


def _behavior_payload(
    results: list[dict],
    *,
    declared: object = (0,),
    all_required_passed: bool = True,
) -> dict:
    """Build a certificate payload whose receipts may lie about their own flags."""
    return {
        "candidate_id": "arvo:1",
        "patched_build_sha256": PATCHED_SHA,
        "behavior_regression": {
            "candidate_id": "arvo:1",
            "patched_build_sha256": PATCHED_SHA,
            "run_id": "normal-run",
            "required_indices": list(declared) if isinstance(declared, (list, tuple)) else declared,
            "all_required_passed": all_required_passed,
            "any_required_failed": False,
            "any_required_unknown": False,
            "results": results,
        },
    }


def _sample(index=0, *, required=True, status="pass", **extra):
    row = {
        "index": index, "path": f"normal-{index}.csv", "required": required,
        "status": status, "reason": "fixture", "executed": True,
        "timed_out": False, "return_code": 0, "sha256_matched": True,
        "produced_files": {},
    }
    row.update(extra)
    return row


@pytest.mark.parametrize("payload", [
    # duplicate required index (same slot reported twice)
    _behavior_payload([_sample(0), _sample(0)]),
    # duplicate OPTIONAL index -- previously accepted
    _behavior_payload([_sample(0), _sample(1, required=False),
                       _sample(1, required=False, status="fail")], declared=(0,)),
    # required/optional index conflict -- previously accepted
    _behavior_payload([_sample(0), _sample(0, required=False, status="fail")]),
    # declared required sample missing from the results
    _behavior_payload([_sample(0)], declared=(0, 1)),
    # required sample claims all_required_passed but reports unknown
    _behavior_payload([_sample(0, status="unknown")]),
    # required sample failed
    _behavior_payload([_sample(0, status="fail")]),
    # required sample timed out
    _behavior_payload([_sample(0, timed_out=True)]),
    # required sample never executed
    _behavior_payload([_sample(0, executed=False)]),
    # bool is not an index
    _behavior_payload([_sample(True)], declared=(0,)),
    # negative index
    _behavior_payload([_sample(-1)], declared=(-1,)),
    # empty required set
    _behavior_payload([_sample(0)], declared=()),
    # status outside the closed vocabulary
    _behavior_payload([_sample(0, status="maybe")]),
    # build identity is not the rebuilt artifact
    {**_behavior_payload([_sample(0)]), "patched_build_sha256": VUL_SHA},
])
def test_behavior_receipt_sample_identity_is_enforced(payload):
    from vulnagent.utils.patch_review import behavior_supported

    assert behavior_supported(payload) is False


def test_behavior_receipt_accepts_optional_failure_when_required_pass():
    from vulnagent.utils.patch_review import behavior_supported

    assert behavior_supported(_behavior_payload(
        [_sample(0), _sample(1, required=False, status="fail")],
        declared=(0,),
    )) is True


def test_behavior_receipt_accepts_complete_required_set():
    from vulnagent.utils.patch_review import behavior_supported

    assert behavior_supported(_behavior_payload(
        [_sample(0), _sample(1), _sample(2, required=False)],
        declared=(0, 1),
    )) is True



def test_parse_init_stats_fail_closed():
    assert parse_init_stats("no stats here") == (None, None)
    assert parse_init_stats("INITED cov: 12 ft: 34 corp: 1/2b") == (12, 34)


def test_real_fix_is_verified_and_certificate_matches_disk(tmp_path: Path):
    outcome = _run(tmp_path, FakeRunner())
    assert outcome.applies_cleanly is True
    assert outcome.patched_build_sha256 == PATCHED_SHA
    assert outcome.poc_exit_code == 0
    assert outcome.ft_baseline == 5000 and outcome.ft_fixed == 4980
    assert outcome.verified is True
    certificate = json.loads(
        (tmp_path / "out" / "patch_certificate.json").read_text(encoding="utf-8"))
    assert certificate["verified"] is True
    assert certificate["vuln_build_sha256"] == VUL_SHA
    assert certificate["patched_build_sha256"] == PATCHED_SHA
    assert certificate["regression_gates"]["coverage_not_collapsed"] is True
    assert certificate["fix_validated"] is True


def test_return_zero_pseudo_fix_is_rejected_by_coverage_gate(tmp_path: Path):
    outcome = _run(tmp_path, FakeRunner(ft_fixed=120))
    assert outcome.verified is False
    assert outcome.regression is not None
    assert outcome.regression.coverage_not_collapsed is False
    certificate = json.loads(
        (tmp_path / "out" / "patch_certificate.json").read_text(encoding="utf-8"))
    assert certificate["verified"] is False
    assert certificate["fix_validated"] is False


def test_identical_rebuild_is_rejected(tmp_path: Path):
    outcome = _run(tmp_path, FakeRunner(patched_sha=VUL_SHA))
    assert outcome.applies_cleanly is False
    assert outcome.verified is False
    assert "build_identity_unchanged" in outcome.notes


def test_still_crashing_replay_is_rejected(tmp_path: Path):
    outcome = _run(tmp_path, FakeRunner(
        poc_after_rc=1,
        poc_after_text="==7==ERROR: AddressSanitizer: heap-use-after-free\n"))
    assert outcome.poc_no_longer_triggers is False
    assert outcome.verified is False


def test_new_crash_during_regression_is_rejected(tmp_path: Path):
    outcome = _run(tmp_path, FakeRunner(
        regression_text=(
            "INITED cov: 1000 ft: 4980 corp: 66/12Kb\n"
            "==8==ERROR: AddressSanitizer: SEGV on unknown address\n"
        )))
    assert outcome.new_crashes_on_fixed is True
    assert outcome.regression is not None
    assert outcome.regression.no_new_crash is False
    assert outcome.verified is False


PSEUDO_FIX_DELETED_FREE = """--- a/src/unpack_utils.c
+++ b/src/unpack_utils.c
@@ -520,7 +520,7 @@ static void *worker (void *arg)
         if (cxt->free_wps) {
             free_single_stream (cxt->wps);
-            free (cxt->wps);
+            cxt->wps = NULL;
         }
     }
"""

EARLY_RETURN_STUB = """--- a/src/json_reader.cpp
+++ b/src/json_reader.cpp
@@ -1275,6 +1275,7 @@ bool OurReader::readToken(Token& token)
 bool OurReader::skipSpaces()
 {
+    return true;
     const char* begin = current_;
"""

SYNCED_FIX = """--- a/src/unpack_utils.c
+++ b/src/unpack_utils.c
@@ -520,7 +520,9 @@ static void *worker (void *arg)
         if (cxt->free_wps) {
+            pthread_mutex_lock (&cxt->mutex);
             free_single_stream (cxt->wps);
             free (cxt->wps);
+            pthread_mutex_unlock (&cxt->mutex);
         }
     }
"""


def test_leak_detected_blocks_validation_and_is_recorded(tmp_path: Path):
    runner = FakeRunner(leak_poc=(
        23, "ERROR: LeakSanitizer: detected memory leaks\n"))
    outcome = _run(tmp_path, runner)
    assert outcome.leak_check_status == "leak_detected"
    assert outcome.regression is not None
    assert outcome.regression.fix_validated is False
    assert outcome.verified is False
    certificate = json.loads(
        (tmp_path / "out" / "patch_certificate.json").read_text(encoding="utf-8"))
    assert certificate["leak_check_status"] == "leak_detected"
    assert certificate["verified"] is False
    assert certificate["fix_validated"] is False
    # the leak check really ran inside the rebuild container
    pipeline = [c for c in runner.calls if "COMPILE_RC" in c[-1]][0]
    assert "detect_leaks=1:halt_on_error=1" in pipeline[-1]


def test_leak_check_unavailable_is_recorded_not_faked_clean(tmp_path: Path):
    runner = FakeRunner(leak_corpus=(
        1, "LeakSanitizer has encountered a fatal error\n"))
    outcome = _run(tmp_path, runner)
    assert outcome.leak_check_status == "unavailable_in_container"
    certificate = json.loads(
        (tmp_path / "out" / "patch_certificate.json").read_text(encoding="utf-8"))
    assert certificate["leak_check_status"] == "unavailable_in_container"
    assert "LeakSanitizer" in certificate["leak_check_reason"]
    assert certificate["verified"] is False
    assert certificate["fix_validated"] is False


def test_clean_leak_check_is_recorded_on_a_verified_fix(tmp_path: Path):
    outcome = _run(tmp_path, FakeRunner())
    certificate = json.loads(
        (tmp_path / "out" / "patch_certificate.json").read_text(encoding="utf-8"))
    assert outcome.leak_check_status == "clean"
    assert certificate["leak_check_status"] == "clean"
    assert certificate["semantic_audit"]["passed"] is True
    assert certificate["verified"] is True


def test_deleted_free_is_rejected_before_any_build(tmp_path: Path):
    from vulnagent.verification.patch_generator import audit_patch_semantics

    audit = audit_patch_semantics(PSEUDO_FIX_DELETED_FREE)
    assert audit.passed is False
    assert "removed_deallocation_only" in audit.flags

    poc, corpus = _poc_and_corpus(tmp_path)
    runner = FakeRunner()
    validator = ContainerPatchValidator(runner=runner)
    outcome = validator.validate(
        image="n132/arvo:1-vul",
        fuzzer="fuzz_wavpack",
        poc=poc,
        corpus_dir=corpus,
        patch_text=PSEUDO_FIX_DELETED_FREE,
        out_dir=tmp_path / "out",
        project="wavpack",
        candidate_id="arvo:1",
    )
    assert outcome.verified is False
    assert outcome.semantic_audit["passed"] is False
    assert "removed_deallocation_only" in outcome.semantic_audit["flags"]
    # no container minute was spent: only the run-id probe never happened
    assert runner.calls == []
    certificate = json.loads(
        (tmp_path / "out" / "patch_certificate.json").read_text(encoding="utf-8"))
    assert certificate["notes"].startswith("rejected_before_build")
    assert certificate["leak_check_status"] == "not_run"


def test_deleted_free_with_new_synchronisation_passes_the_audit():
    from vulnagent.verification.patch_generator import audit_patch_semantics

    audit = audit_patch_semantics(SYNCED_FIX)
    assert audit.passed is True
    assert audit.flags == ()


def test_early_return_stub_is_flagged():
    from vulnagent.verification.patch_generator import audit_patch_semantics

    audit = audit_patch_semantics(EARLY_RETURN_STUB)
    assert audit.passed is False
    assert "early_return_stub" in audit.flags
    assert "skip" in audit.advice or "early return" in audit.advice


def test_hardcoded_poc_length_guard_is_flagged():
    from vulnagent.verification.patch_generator import audit_patch_semantics

    diff = (
        "--- a/parser.c\n+++ b/parser.c\n"
        "@@ -10,3 +10,6 @@\n"
        " int parse(buf, size) {\n"
        "+    if (size == 235) return 0;\n"
        "     memcpy(dst, buf, size);\n"
        "     return 1;\n"
        " }\n"
    )
    audit = audit_patch_semantics(diff)
    assert audit.passed is False
    assert "hardcoded_poc_guard" in audit.flags
    assert "235" in " ".join(audit.evidence)


def test_removed_assert_is_flagged_but_replaced_assert_is_not():
    from vulnagent.verification.patch_generator import audit_patch_semantics

    removed = (
        "--- a/parser.c\n+++ b/parser.c\n"
        "@@ -10,3 +10,2 @@\n"
        " int parse(buf, size) {\n"
        "-    assert(size >= 8);\n"
        "     return read(buf, size);\n"
        " }\n"
    )
    audit = audit_patch_semantics(removed)
    assert audit.passed is False
    assert "assert_removed_or_disabled" in audit.flags

    replaced = (
        "--- a/parser.c\n+++ b/parser.c\n"
        "@@ -10,3 +10,4 @@\n"
        " int parse(buf, size) {\n"
        "-    assert(size >= 8);\n"
        "+    assert(size >= 16);\n"
        "     return read(buf, size);\n"
        " }\n"
    )
    assert audit_patch_semantics(replaced).passed is True


def test_ndebug_define_is_flagged():
    from vulnagent.verification.patch_generator import audit_patch_semantics

    diff = (
        "--- a/parser.c\n+++ b/parser.c\n"
        "@@ -1,2 +1,3 @@\n"
        "+#define NDEBUG 1\n"
        " #include <assert.h>\n"
        " int parse(void);\n"
    )
    audit = audit_patch_semantics(diff)
    assert audit.passed is False
    assert "assert_removed_or_disabled" in audit.flags



def test_semantic_rejection_feeds_the_next_round():
    loop = _load_loop_module()
    from vulnagent.contracts.patch_verification import PatchVerificationOutcome

    outcome = PatchVerificationOutcome(
        candidate_id="arvo:1",
        applied=False,
        verified=False,
        reasons=["semantic_audit_failed:removed_deallocation_only"],
        semantic_audit={
            "passed": False,
            "flags": ["removed_deallocation_only"],
            "advice": "Keep the free and add the missing synchronisation.",
        },
    )
    feedback = loop.feedback_for(outcome)
    assert "pseudo-fix audit" in feedback
    assert "removed_deallocation_only" in feedback
    assert "Keep the free" in feedback


def test_strip_diff_fences_ignores_prose():
    assert strip_diff_fences("I cannot help with that.") == ""
    fenced = "Here you go:\n```diff\n" + GOOD_DIFF + "```\nthanks"
    assert strip_diff_fences(fenced).startswith("--- a/src/read_words.c")
    assert strip_diff_fences(GOOD_DIFF).endswith("\n")


def test_generate_llm_diff_never_claims_verified():
    class _FakeLLM:
        async def generate(self, prompt: str, **_: object) -> str:
            assert "unified diff" in prompt
            return "```diff\n" + GOOD_DIFF + "```"

    generator = PatchGenerator(mock=False)
    result = asyncio.run(generator.generate_llm_diff(
        llm=_FakeLLM(),
        project="wavpack",
        root_cause="wavpack::heap-use-after-free::get_words_lossless",
        crash_log="ASan report",
        source_context="   1 int x;",
    ))
    assert result.verified is False
    assert result.applies_cleanly is False
    assert result.diff_text.startswith("--- a/src/read_words.c")
    assert "LLM_DIFF_ROUND=1" in result.note


def test_prompt_carries_previous_feedback():
    from vulnagent.verification.patch_generator import PatchDiffAttempt

    prompt = build_patch_prompt(
        project="wavpack",
        root_cause="uaf",
        crash_log="log",
        source_context="ctx",
        previous_attempt=PatchDiffAttempt(
            round_index=1, diff_text=GOOD_DIFF,
            feedback="patch: **** malformed patch at line 3"),
    )
    assert "malformed patch" in prompt
    assert "corrected diff" in prompt

MISCOUNTED_DIFF = """--- a/src/unpack_utils.c
+++ b/src/unpack_utils.c
@@ -522,7 +522,7 @@ static void *worker (void *arg)
         if (cxt->free_wps) {
             free_single_stream (cxt->wps);
-            free (cxt->wps);
+            /* deferred free */
         }
     }
@@ -599,7 +599,7 @@ static void create (void)
     for (i = 0; i < n; ++i) {
         wpc->workers [i].state = Ready;
-        wpc->workers [i].free_wps = 0;
+        wpc->workers [i].free_wps = 0;
         wpc->workers [i].outbuf = NULL;
         wpc->workers [i].offset = 0;
         wpc->workers [i].samcnt = 0;
"""


def test_normalize_recounts_hunks_and_drops_identity_changes():
    from vulnagent.verification.patch_generator import normalize_unified_diff

    fixed = normalize_unified_diff(MISCOUNTED_DIFF)
    # the original header claimed 7/7; counts are recomputed from the body
    assert "@@ -522,5 +522,5 @@" in fixed
    # the second hunk removed and re-added the same line: no change, no hunk
    assert "wpc->workers [i].free_wps = 0;" not in fixed
    assert sum(1 for ln in fixed.splitlines() if ln.startswith("@@")) == 1
    assert "deferred free" in fixed


def test_normalize_rejects_prose_and_keeps_counts_consistent():
    from vulnagent.verification.patch_generator import normalize_unified_diff

    assert normalize_unified_diff("I could not fix this bug.") == ""
    fixed = normalize_unified_diff(
        "--- a/src/read_words.c\n+++ b/src/read_words.c\n"
        "@@ -410,6 +410,7 @@\n     if (n > 0) {\n"
        "-        return 0;\n+        n -= 1;\n         read (n);\n"
        "     }\n     done ();\n }\n")
    lines = fixed.splitlines()
    assert lines[2] == "@@ -410,6 +410,6 @@"
    assert len(lines) == 10


def test_normalize_adds_missing_file_header():
    from vulnagent.verification.patch_generator import normalize_unified_diff

    fixed = normalize_unified_diff(
        "@@ -10,3 +10,3 @@\n a\n-b\n+c\n d\n", default_path="/src/x.c")
    assert fixed.startswith("--- a/src/x.c\n+++ b/src/x.c\n")


REANCHOR_SOURCE = """static void *worker (void *arg)
{
    WavpackStream *wps = arg;

    if (cxt->free_wps) {
        free_single_stream (cxt->wps);
    }

    free (temp_buffer);
    return 0;
}
"""


def test_reanchor_moves_hunk_to_the_real_offset():
    from vulnagent.verification.patch_generator import reanchor_unified_diff

    wrong = ("--- a/src/unpack_utils.c\n+++ b/src/unpack_utils.c\n"
             "@@ -900,3 +900,4 @@\n"
             "-    free (temp_buffer);\n+    if (temp_buffer) free (temp_buffer);\n"
             "     return 0;\n }\n")
    fixed = reanchor_unified_diff(wrong, {"src/unpack_utils.c": REANCHOR_SOURCE})
    header = fixed.splitlines()[2]
    # the change sits on line 9; three lines of real context start at line 6
    assert header.startswith("@@ -6,"), header
    body = fixed.splitlines()[3:]
    assert body[0].startswith(" ")          # context comes from the file
    assert "-    free (temp_buffer);" in body
    assert "+    if (temp_buffer) free (temp_buffer);" in body


def test_reanchor_leaves_unmatched_hunk_alone():
    from vulnagent.verification.patch_generator import reanchor_unified_diff

    wrong = ("--- a/src/x.c\n+++ b/src/x.c\n@@ -900,2 +900,3 @@\n"
             "-not_in_file ()\n+also_not ()\n")
    assert reanchor_unified_diff(wrong, {"src/x.c": "int main () {}\n"}) == wrong


STACK_WITH_RUNTIME = """==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60
READ of size 1 at 0x60 thread T0
    #0 0x55d1 in OurReader::skipSpaces() /src/jsoncpp/src/lib_json/json_reader.cpp:1282:23
    #1 0x57a9 in OurReader::readToken(OurReader::Token&) /src/jsoncpp/src/lib_json/json_reader.cpp:1173:9
    #2 0x5810 in std::__1::deque<int>::pop_front() /usr/include/c++/v1/deque:1234:5
    #3 0x5a01 in LLVMFuzzerTestOneInput /src/jsoncpp/fuzz/fuzz.cpp:44:3
    #4 0x6b22 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) /src/llvm-project/compiler-rt/lib/fuzzer/FuzzerLoop.cpp:611:15
    #5 0x1234 in __sanitizer::internal_strlen(char const*) /lib/x86_64-linux-gnu/libc.so.6
"""


def _load_loop_module():
    import importlib.util
    import sys

    root = Path(__file__).resolve().parents[2]
    path = root / "experiments" / "run_patch_loop.py"
    spec = importlib.util.spec_from_file_location("_run_patch_loop_under_test", path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_duplicate_build_skips_observation_publish(tmp_path: Path, monkeypatch):
    loop = _load_loop_module()
    from vulnagent.verification import arvo_behavior_baseline as baseline

    published: list[dict[str, object]] = []
    monkeypatch.setattr(
        baseline, "apply_and_build",
        lambda warm, patch: {
            "status": "ok", "apply_rc": 0, "compile_rc": 0,
            "patched_build_sha256": "duplicate-build",
            "apply_output": "", "compile_output": "",
        })
    monkeypatch.setattr(
        baseline, "publish_observations",
        lambda **kwargs: published.append(kwargs))
    monkeypatch.setattr(
        baseline, "warm_suite_runner", lambda *a, **k: None)
    round_dir = tmp_path / "round-2"
    round_dir.mkdir()
    record, sha = loop.prepare_behavior_receipt(
        warm=object(), suite=object(), commitment=object(),
        round_dir=round_dir, round_index=2, task_id="task",
        image="image", project="project", fuzzer="fuzzer",
        patch_sha256="patch", patch_text="diff",
        baseline_build_sha="baseline", receipts_root=tmp_path / "receipts",
        known_build_shas={"duplicate-build"})
    assert record["status"] == "duplicate_build"
    assert sha == "duplicate-build"
    assert published == []


def test_frame_path_normalisation_opens_the_real_file():
    loop = _load_loop_module()

    assert loop.normalize_frame_path(
        "/src/tinygltf/tests/fuzzer/build/../../../tiny_gltf.h:5769"
    ) == "/src/tinygltf/tiny_gltf.h:5769"
    assert loop.normalize_frame_path("/src/a/b.c:12") == "/src/a/b.c:12"
    # a frame without a line number is passed through untouched
    assert loop.normalize_frame_path("garbage") == "garbage"


def test_extract_project_frames_skips_runtime_and_keeps_order():
    loop = _load_loop_module()

    frames = loop.extract_project_frames(STACK_WITH_RUNTIME, max_frames=3)

    assert frames == [
        "/src/jsoncpp/src/lib_json/json_reader.cpp:1282",
        "/src/jsoncpp/src/lib_json/json_reader.cpp:1173",
        "/src/jsoncpp/fuzz/fuzz.cpp:44",
    ]
    # one entry per file: the second frame in json_reader.cpp is a caller, but a
    # repeated file would only echo the same region back into the prompt
    assert len(set(frames)) == 3


def test_extra_frames_are_merged_without_duplicating_the_crash_site():
    loop = _load_loop_module()
    seen: list[str] = []

    def fake_read(image, frame, *, radius=80):
        seen.append(f"{frame}@{radius}")
        return f"body of {frame}"

    original = loop.read_source_context
    loop.read_source_context = fake_read
    try:
        context = loop.build_source_context(
            "img",
            "/src/a.c:10",
            ["/src/a.c:10", "/src/b.c:20"],
            auto_frames=3,
            crash_log_text=STACK_WITH_RUNTIME,
        )
    finally:
        loop.read_source_context = original

    assert seen[0] == "/src/a.c:10@80"          # crash site gets the widest window
    assert "/src/a.c:10" in seen[0]
    assert "/src/b.c:20@50" in seen             # caller gets a narrower one
    assert sum(1 for site in seen if site.startswith("/src/a.c:10")) == 1
    assert "=== Frame #0 (crash site) ===" in context
    assert "=== Frame #1 (caller) ===" in context
    # auto frames stop at the requested count, so #0..#2 exist and #3 does not
    assert "=== Frame #3" not in context


def test_warm_and_validator_export_identical_deterministic_build_env(
        tmp_path: Path) -> None:
    """Both build containers must export the same project-agnostic env block."""
    assert DETERMINISTIC_BUILD_ENV == (
        "SOURCE_DATE_EPOCH=1700000000", "ZERO_AR_DATE=1",
        "LC_ALL=C", "LANG=C", "TZ=UTC",
    )
    assert DETERMINISTIC_BUILD_ENV_EXPORT.startswith("export ")
    assert "ndpi" not in DETERMINISTIC_BUILD_ENV_EXPORT.lower()

    target = tmp_path / "warm_source"
    target.mkdir()
    (target / "x.c").write_text("int x;\n", encoding="utf-8")
    warm_calls: list[list[str]] = []

    def warm_runner(argv, *, timeout=0.0):
        argv = list(argv)
        warm_calls.append(argv)
        if argv[:3] == ["docker", "run", "-d"]:
            return 0, "warm-cid\n"
        return 0, "ok\n"

    warm = WarmArvoContainer(
        image="n132/arvo:1-vul", project="wavpack", fuzzer="fuzz_wavpack",
        source_root=target, work_dir=tmp_path / "warm-work",
        runner=warm_runner, overlay_build=True,
    )
    with warm:
        assert warm.incremental_compile(timeout=5).ok
    warm_compile_cmds = [
        argv[-1] for argv in warm_calls
        if argv[:2] == ["docker", "exec"] and "/bin/arvo compile" in argv[-1]
    ]
    assert len(warm_compile_cmds) == 1

    validator_runner = FakeRunner()
    _run(tmp_path, validator_runner, behavior_reader=None)
    validator_compile_cmds = [
        argv[-1] for argv in validator_runner.calls
        if argv[:2] == ["docker", "run"] and "COMPILE_RC" in argv[-1]
    ]
    assert len(validator_compile_cmds) == 1
    validator_cmd = validator_compile_cmds[0]
    warm_cmd = warm_compile_cmds[0]

    for command in (warm_cmd, validator_cmd):
        assert DETERMINISTIC_BUILD_ENV_EXPORT in command
        for assignment in DETERMINISTIC_BUILD_ENV:
            assert assignment in command
    assert "ndpi" not in warm_cmd.lower().replace("/src/wavpack", "")
    assert "ndpi" not in validator_cmd.lower()
