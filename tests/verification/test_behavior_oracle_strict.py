"""Stage D / P0-01: a functional JSON assertion may never pass by omission.

These are ordinary business-function fixtures (a program that should print
``{"sum": 5}``), not vulnerability samples: the point is that a repaired program
which exits 0 but returns the wrong business result must FAIL.
"""

from __future__ import annotations

import pytest

from vulnagent.verification.behavior_oracle import (
    JsonOutputOracle,
    OracleStatus,
    OutputFileOracle,
    RunObservation,
    build_oracle,
)


def observation(stdout: str, *, label: str = "ordinary-functional-test") -> RunObservation:
    return RunObservation(
        label=label,
        executed=True,
        timed_out=False,
        return_code=0,
        stdout=stdout,
        stderr="",
    )


@pytest.mark.parametrize(
    "expected, actual, wanted",
    [
        # missing field must not pass
        ({"sum": 5}, "{}", OracleStatus.FAIL),
        ({"sum": 5}, '{"sum": 5}', OracleStatus.PASS),
        # wrong value
        ({"sum": 5}, '{"sum": 2}', OracleStatus.FAIL),
        # JSON type change (string instead of number)
        ({"sum": 5}, '{"sum": "5"}', OracleStatus.FAIL),
        # JSON type change (1 instead of true) -- Python True == 1 must not help
        ({"ok": True}, '{"ok": 1}', OracleStatus.FAIL),
        ({"ok": True}, '{"ok": true}', OracleStatus.PASS),
        # explicitly expected null still requires the key to exist
        ({"sum": None}, "{}", OracleStatus.FAIL),
        ({"sum": None}, '{"sum": null}', OracleStatus.PASS),
        # duplicate keys are ambiguous business output
        ({"sum": 5}, '{"sum": 2, "sum": 5}', OracleStatus.FAIL),
        # NaN is not standard JSON
        ({"sum": 5}, '{"sum": 5, "value": NaN}', OracleStatus.FAIL),
        # nothing observed is unmeasured, never a pass
        ({"sum": 5}, "", OracleStatus.UNKNOWN),
        # a non-object root is a contradiction
        ({"sum": 5}, "[]", OracleStatus.FAIL),
        ({"sum": 5}, "invalid JSON", OracleStatus.FAIL),
        # extra fields are allowed (only declared assertions are judged)
        ({"sum": 5}, '{"sum": 5, "note": "ok"}', OracleStatus.PASS),
    ],
)
def test_json_assertion(expected, actual, wanted):
    oracle = JsonOutputOracle(expected_values=expected)
    result = oracle.evaluate([observation(actual)], {})
    assert result.status == wanted


def test_required_fields_only_still_checked():
    oracle = JsonOutputOracle(required_fields=["version", "ok"])
    assert oracle.evaluate(
        [observation('{"version": "1.2.3", "ok": true}')], {},
    ).status == OracleStatus.PASS
    assert oracle.evaluate(
        [observation('{"version": "1.2.3"}')], {},
    ).status == OracleStatus.FAIL


def test_one_good_sample_cannot_hide_bad_sample():
    oracle = JsonOutputOracle(expected_values={"sum": 5})
    good = observation('{"sum": 5}', label="sample-0")
    bad = observation("{}", label="sample-1")
    for records in ([good, bad], [bad, good]):
        assert oracle.evaluate(records, {}).status == OracleStatus.FAIL


def test_empty_observation_is_unknown():
    oracle = JsonOutputOracle(expected_values={"sum": 5})
    assert oracle.evaluate([], {}).status == OracleStatus.UNKNOWN


def test_incomplete_observation_is_unknown():
    oracle = JsonOutputOracle(expected_values={"sum": 5})
    for bad in (
        RunObservation("x", executed=False, timed_out=False, return_code=None,
                       stdout='{"sum": 5}'),
        RunObservation("x", executed=True, timed_out=True, return_code=None,
                       stdout='{"sum": 5}'),
        RunObservation("x", executed=True, timed_out=False, return_code=None,
                       stdout='{"sum": 5}'),
    ):
        assert oracle.evaluate([bad], {}).status == OracleStatus.UNKNOWN


def test_empty_declaration_is_rejected():
    with pytest.raises(ValueError):
        JsonOutputOracle()


def test_invalid_required_fields_are_rejected():
    with pytest.raises(ValueError):
        build_oracle({"kind": "json_output", "required_fields": "version"})
    with pytest.raises(ValueError):
        build_oracle({"kind": "json_output", "expected_values": ["sum"]})
    with pytest.raises(ValueError):
        build_oracle({"kind": "json_output",
                      "required_fields": ["  "]})
    with pytest.raises(ValueError):
        build_oracle({"kind": "json_output", "expected_values": {"sum": float("nan")}})


def test_suite_marks_broken_declaration_unknown_not_pass():
    from vulnagent.verification.behavior_oracle import evaluate_oracle_suite

    suite = evaluate_oracle_suite(
        [{"kind": "json_output", "required_fields": "version"}],
        observations=[observation('{"version": "1"}')],
    )
    assert suite.status == OracleStatus.UNKNOWN
    assert suite.per_oracle and suite.per_oracle[-1].status == OracleStatus.UNKNOWN


# --------------------------------------------------------------------------- #
# P0-03: produced-file identity
# --------------------------------------------------------------------------- #
FULL = "a" * 64
OTHER = "b" * 64


def test_complete_sha256_identity_matches():
    oracle = OutputFileOracle("out.json", sha256=FULL)
    assert oracle.evaluate([], {"out.json": FULL}).status == OracleStatus.PASS


def test_complete_sha256_identity_mismatch_fails():
    oracle = OutputFileOracle("out.json", sha256=FULL)
    assert oracle.evaluate([], {"out.json": OTHER}).status == OracleStatus.FAIL


def test_short_preview_never_proves_identity():
    oracle = OutputFileOracle("out.json", sha256=FULL)
    # a one-character "digest" must not match by prefix
    assert oracle.evaluate([], {"out.json": "a"}).status == OracleStatus.UNKNOWN
    assert oracle.evaluate(
        [], {"out.json": FULL[:16]},
    ).status == OracleStatus.UNKNOWN


def test_short_declared_digest_is_not_an_identity():
    oracle = OutputFileOracle("out.json", sha256="a" * 16)
    assert oracle.evaluate([], {"out.json": FULL}).status == OracleStatus.UNKNOWN


def test_missing_required_output_file_fails():
    oracle = OutputFileOracle("out.json", sha256=FULL)
    assert oracle.evaluate([], {}).status == OracleStatus.FAIL


def test_existence_only_declaration_proves_existence_only():
    oracle = OutputFileOracle("out.json", must_exist=True)
    assert oracle.evaluate([], {"out.json": None}).status == OracleStatus.PASS
    oracle = OutputFileOracle("out.json", must_exist=False)
    assert oracle.evaluate([], {}) .status == OracleStatus.UNKNOWN
