"""Predeclared suite identity, receipt v2 binding and the read-only receipt store."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from vulnagent.verification.behavior_receipts import (
    BehaviorReceiptUnavailable,
    ReadOnlyBehaviorReceipts,
    dump_expectation,
    dump_receipt,
    summarize_unavailable,
)
from vulnagent.verification.behavior_regression import (
    BEHAVIOR_RECEIPT_SCHEMA,
    BehaviorExpectation,
    BehaviorReceipt,
    BehaviorRegressionSpec,
    LegalSampleResult,
    LegalSampleSpec,
    behavior_receipt_errors,
    behavior_suite_identity,
)

TASK = "task-1"
CAND = "cand-1"
BUILD = "a" * 64
MANIFEST = "b" * 64
PRODUCER = "independent-regression-runner"


def _sample(index=0, *, required=True, sha="c" * 64, oracle=None):
    return LegalSampleResult(
        index=index, path=f"sample{index}.txt", required=required,
        status="pass", reason="ok", executed=True, return_code=0,
    )


def _receipt(**changes) -> BehaviorReceipt:
    base = BehaviorReceipt(
        candidate_id=CAND, patched_build_sha256=BUILD, run_id="run-1",
        required_indices=(0,), results=(_sample(0),),
        task_id=TASK, suite_sha256="d" * 64, producer_id=PRODUCER,
        observation_manifest_sha256=MANIFEST,
    )
    return replace(base, **changes)


def _spec(**changes) -> BehaviorRegressionSpec:
    sample = LegalSampleSpec(
        path="sample.txt", sha256="c" * 64,
        expected_behavior="clean_exit_with_output",
        oracle={"oracle_type": "exit_code", "allowed_codes": [0]},
    )
    # Same oracle, distinct input digest: only then does order carry meaning.
    second = replace(sample, path="b.txt", sha256="d" * 64)
    base = BehaviorRegressionSpec(samples=(sample, second))
    return replace(base, **changes)


def _expectation(**changes) -> BehaviorExpectation:
    base = BehaviorExpectation(
        task_id=TASK, candidate_id=CAND, patched_build_sha256=BUILD,
        suite_sha256="d" * 64, required_indices=(0,),
        allowed_producer_ids=(PRODUCER,), excluded_run_ids=(),
    )
    return replace(base, **changes)


def test_suite_identity_ignores_paths_and_is_order_sensitive():
    first = behavior_suite_identity(_spec())
    assert len(first) == 64
    moved = replace(_spec(), samples=tuple(
        replace(sample, path=f"elsewhere/{sample.path}") for sample in _spec().samples
    ))
    assert behavior_suite_identity(moved) == first
    flipped = replace(_spec(), samples=tuple(reversed(_spec().samples)))
    assert behavior_suite_identity(flipped) != first


def test_suite_identity_tracks_required_flag_oracle_and_digest():
    baseline = behavior_suite_identity(_spec())
    samples = list(_spec().samples)
    optional = replace(_spec(), samples=(replace(samples[0], required=False), samples[1]))
    assert behavior_suite_identity(optional) != baseline
    weaker = replace(_spec(), samples=(replace(
        samples[0], oracle={"oracle_type": "exit_code", "allowed_codes": [0, 1]}), samples[1]))
    assert behavior_suite_identity(weaker) != baseline
    drifted = replace(_spec(), samples=(replace(samples[0], sha256="e" * 64), samples[1]))
    assert behavior_suite_identity(drifted) != baseline


def test_suite_identity_rejects_unsafe_specs():
    with pytest.raises(ValueError):
        behavior_suite_identity(BehaviorRegressionSpec(samples=()))
    no_required = replace(_spec(), samples=tuple(
        replace(sample, required=False) for sample in _spec().samples))
    with pytest.raises(ValueError, match="required"):
        behavior_suite_identity(no_required)
    with pytest.raises(ValueError, match="64-hex"):
        behavior_suite_identity(replace(_spec(), samples=(
            replace(_spec().samples[0], sha256="abc"), _spec().samples[1])))
    with pytest.raises(ValueError):
        behavior_suite_identity(replace(_spec(), samples=(
            replace(_spec().samples[0], oracle={"oracle_type": "json_output", "expected_values": {"x": float("nan")}}),
            _spec().samples[1])))


def test_receipt_accepts_a_fully_bound_receipt():
    assert behavior_receipt_errors(_receipt(), _expectation()) == ()


@pytest.mark.parametrize(
    "changes, expected",
    [
        ({"schema": "behavior-receipt/1"}, "unsupported_receipt_schema"),
        ({"task_id": ""}, "task_identity_mismatch"),
        ({"task_id": "other"}, "task_identity_mismatch"),
        ({"candidate_id": "other"}, "candidate_identity_mismatch"),
        ({"patched_build_sha256": "f" * 64}, "build_identity_mismatch"),
        ({"patched_build_sha256": "abc"}, "build_identity_mismatch"),
        ({"suite_sha256": "f" * 64}, "suite_identity_mismatch"),
        ({"run_id": ""}, "missing_run_id"),
        ({"producer_id": ""}, "untrusted_producer"),
        ({"producer_id": "candidate-self-report"}, "untrusted_producer"),
        ({"observation_manifest_sha256": ""}, "missing_observation_identity"),
        ({"required_indices": (0, 1)}, "required_set_mismatch"),
    ],
)
def test_receipt_errors_are_specific(changes, expected):
    errors = behavior_receipt_errors(_receipt(**changes), _expectation())
    assert expected in errors
    assert len(errors) == 1


def test_non_independent_run_is_rejected():
    errors = behavior_receipt_errors(
        _receipt(), _expectation(excluded_run_ids=("run-1",)))
    assert errors == ("non_independent_run",)


def test_receipt_rejects_duplicate_required_indices():
    with pytest.raises(ValueError):
        _receipt(required_indices=(0, 0))


def test_receipt_schema_is_v2():
    payload = _receipt().as_dict()
    assert payload["schema"] == BEHAVIOR_RECEIPT_SCHEMA == "behavior-receipt/2"
    assert payload["task_id"] == TASK
    assert payload["suite_sha256"] == "d" * 64
    assert payload["producer_id"] == PRODUCER


def test_store_round_trips_a_bound_receipt(tmp_path: Path):
    dump_receipt(_receipt(), tmp_path / f"{CAND}.json")
    dump_expectation(_expectation(), tmp_path / "expectations" / f"{CAND}.json")
    store = ReadOnlyBehaviorReceipts(tmp_path)
    loaded = store(CAND, BUILD)
    assert loaded == _receipt()
    assert loaded.as_dict()["all_required_passed"] is True


def test_store_refuses_missing_or_unbound_receipts(tmp_path: Path):
    store = ReadOnlyBehaviorReceipts(tmp_path)
    with pytest.raises(BehaviorReceiptUnavailable, match="missing_receipt"):
        store(CAND, BUILD)
    dump_receipt(_receipt(), tmp_path / f"{CAND}.json")
    with pytest.raises(BehaviorReceiptUnavailable, match="missing_expectation"):
        store(CAND, BUILD)
    dump_expectation(_expectation(), tmp_path / "expectations" / f"{CAND}.json")
    with pytest.raises(BehaviorReceiptUnavailable, match="build_identity_mismatch"):
        store(CAND, "f" * 64)


def test_store_refuses_receipts_that_fail_binding(tmp_path: Path):
    dump_receipt(_receipt(suite_sha256="f" * 64), tmp_path / f"{CAND}.json")
    dump_expectation(_expectation(), tmp_path / "expectations" / f"{CAND}.json")
    with pytest.raises(BehaviorReceiptUnavailable, match="suite_identity_mismatch"):
        ReadOnlyBehaviorReceipts(tmp_path)(CAND, BUILD)


def test_store_refuses_receipts_without_a_declared_schema(tmp_path: Path):
    payload = _receipt().as_dict()
    del payload["schema"]
    (tmp_path / f"{CAND}.json").write_text(json.dumps(payload), encoding="utf-8")
    dump_expectation(_expectation(), tmp_path / "expectations" / f"{CAND}.json")
    with pytest.raises(
        BehaviorReceiptUnavailable, match="unsupported_receipt_schema"
    ):
        ReadOnlyBehaviorReceipts(tmp_path)(CAND, BUILD)


def test_store_refuses_a_receipt_for_another_requested_candidate(tmp_path: Path):
    other = "cand-2"
    dump_receipt(_receipt(), tmp_path / f"{other}.json")
    dump_expectation(_expectation(), tmp_path / "expectations" / f"{other}.json")
    with pytest.raises(
        BehaviorReceiptUnavailable, match="requested_candidate_mismatch"
    ):
        ReadOnlyBehaviorReceipts(tmp_path)(other, BUILD)


def test_empty_trust_list_does_not_authorize_any_producer():
    problems = behavior_receipt_errors(
        _receipt(producer_id="other"),
        _expectation(allowed_producer_ids=()),
    )
    assert problems == ("untrusted_producer",)


def test_store_load_bound_rejects_a_receipt_from_another_task(tmp_path: Path):
    dump_receipt(_receipt(), tmp_path / f"{CAND}.json")
    dump_expectation(_expectation(), tmp_path / "expectations" / f"{CAND}.json")
    store = ReadOnlyBehaviorReceipts(tmp_path)
    with pytest.raises(
        BehaviorReceiptUnavailable, match="requested_task_mismatch"
    ):
        store.load_bound(CAND, BUILD, task_id="other-task")
    assert store.load_bound(CAND, BUILD, task_id=TASK) == _receipt()


def test_store_load_bound_rejects_an_excluded_run_or_wrong_suite(tmp_path: Path):
    dump_receipt(_receipt(), tmp_path / f"{CAND}.json")
    dump_expectation(_expectation(), tmp_path / "expectations" / f"{CAND}.json")
    store = ReadOnlyBehaviorReceipts(tmp_path)
    with pytest.raises(BehaviorReceiptUnavailable, match="requested_suite_mismatch"):
        store.load_bound(CAND, BUILD, task_id=TASK, suite_sha256="e" * 64)
    with pytest.raises(BehaviorReceiptUnavailable, match="non_independent_run"):
        store.load_bound(
            CAND, BUILD, task_id=TASK, excluded_run_ids=("run-1",))


def test_store_refuses_path_escapes_and_malformed_payloads(tmp_path: Path):
    store = ReadOnlyBehaviorReceipts(tmp_path)
    for candidate in ("../escape", "a/b", "", ".", "a\0b"):
        with pytest.raises(BehaviorReceiptUnavailable, match="invalid_candidate_id"):
            store(candidate, BUILD)
    (tmp_path / f"{CAND}.json").write_text("{not json", encoding="utf-8")
    dump_expectation(_expectation(), tmp_path / "expectations" / f"{CAND}.json")
    with pytest.raises(BehaviorReceiptUnavailable, match="unreadable_receipt"):
        store(CAND, BUILD)
    payload = _receipt().as_dict()
    payload["results"] = [{**payload["results"][0], "required": "yes"}]
    (tmp_path / f"{CAND}.json").write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(BehaviorReceiptUnavailable, match="malformed_receipt"):
        store(CAND, BUILD)


def test_unavailable_payload_never_claims_functional_validation():
    payload = summarize_unavailable("trusted_behavior_receipt_missing")
    assert payload["status"] == "unavailable"
    assert payload["reason"] == "trusted_behavior_receipt_missing"
    assert payload["functional_validation"] is False
    assert payload["declared"] is False
    assert payload["all_required_passed"] is False
    assert payload["results"] == []
