"""48 simulated ordinary-business acceptance cases (NOT real benchmark results).

Four domains x three frozen requirements x four observations:

* ``correct`` -- a captured artifact satisfying the frozen contract;
* ``degraded`` -- a runnable artifact that violates one declared behaviour;
* ``missing`` -- no capture / no execution, which must be ``unknown``;
* ``conflict`` -- two different captures for the same task, which must not be
  silently resolved by ordering.

The evaluator receives only bytes and execution facts.  The intended label is
kept beside the case for the test assertion; no production code reads it.  These
fixtures are deliberately model-free and target-free.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Literal

import pytest

Verdict = Literal["pass", "fail", "unknown"]


def _json_bytes(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def _strict_json(raw: bytes) -> object:
    def unique(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise ValueError("duplicate_key")
            out[key] = value
        return out

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


@dataclass(frozen=True, slots=True)
class Requirement:
    key: str
    domain: str
    expected: bytes
    degraded: bytes


INVOICE = (
    Requirement(
        "invoice-total",
        "invoice",
        _json_bytes({
            "lines": [{"id": "a", "cents": 300}, {"id": "b", "cents": 700}],
            "total_cents": 1000,
        }),
        _json_bytes({
            "lines": [{"id": "a", "cents": 300}, {"id": "b", "cents": 700}],
            "total_cents": 900,
        }),
    ),
    Requirement(
        "invoice-zero-line",
        "invoice",
        _json_bytes({
            "lines": [{"id": "a", "cents": 300}, {"id": "zero", "cents": 0}],
            "total_cents": 300,
        }),
        _json_bytes({
            "lines": [{"id": "a", "cents": 300}],
            "total_cents": 300,
        }),
    ),
    Requirement(
        "invoice-refund",
        "invoice",
        _json_bytes({
            "lines": [{"id": "a", "cents": 1000}, {"id": "refund", "cents": -250}],
            "total_cents": 750,
        }),
        _json_bytes({
            "lines": [{"id": "a", "cents": 1000}, {"id": "refund", "cents": 250}],
            "total_cents": 1250,
        }),
    ),
)

CALENDAR = (
    Requirement(
        "calendar-month-clamp",
        "calendar",
        "2024-02-29".encode(),
        "2024-03-02".encode(),
    ),
    Requirement(
        "calendar-leap-anniversary",
        "calendar",
        "2025-02-28".encode(),
        "2025-03-01".encode(),
    ),
    Requirement(
        "calendar-zone-boundary",
        "calendar",
        "2024-03-10T03:30:00-04:00".encode(),
        "2024-03-10T02:30:00-05:00".encode(),
    ),
)

CSV = (
    Requirement(
        "csv-quoted-comma",
        "csv",
        'name,note\n"Smith, John",line 1\n'.encode(),
        'name,note\nSmith, John,line 1\n'.encode(),
    ),
    Requirement(
        "csv-empty-cell",
        "csv",
        "a,b\n1,\n".encode(),
        "a,b\n1\n".encode(),
    ),
    Requirement(
        "csv-unicode",
        "csv",
        "城市,人口\n北京,2189\n".encode(),
        "城市,人口\n北京,2189,extra\n".encode(),
    ),
)

TEXT = (
    Requirement(
        "text-trim",
        "text",
        b"hello\n",
        b"  hello  \n",
    ),
    Requirement(
        "text-collapse-space",
        "text",
        "a b c".encode(),
        "a   b\t c".encode(),
    ),
    Requirement(
        "text-idempotent",
        "text",
        "hello world".encode(),
        "hello  world".encode(),
    ),
)

REQUIREMENTS = INVOICE + CALENDAR + CSV + TEXT
VARIANTS = ("correct", "degraded", "missing", "conflict")


def judge(domain: str, sources: tuple[bytes, ...], *, executed: bool,
          timed_out: bool, expected: bytes) -> tuple[Verdict, str]:
    """Judge captured bytes against one frozen contract; labels are not inputs."""

    if not executed or timed_out or not sources:
        return "unknown", "observation_unavailable"
    if any(raw is None for raw in sources):
        return "unknown", "capture_missing"
    if len(set(sources)) != 1:
        return "unknown", "source_conflict"
    raw = sources[0]
    if domain == "invoice":
        try:
            actual = _strict_json(raw)
            wanted = _strict_json(expected)
        except (UnicodeError, ValueError):
            return "fail", "malformed_invoice_json"
        if actual != wanted:
            return "fail", "invoice_contract_mismatch"
        if (
            type(actual) is not dict
            or set(actual) != {"lines", "total_cents"}
            or type(actual["lines"]) is not list
            or type(actual["total_cents"]) is not int
        ):
            return "fail", "invoice_shape_mismatch"
        return "pass", "exact_invoice_contract"
    return ("pass", "exact_contract") if raw == expected else (
        "fail", "contract_mismatch")


def _observation(requirement: Requirement, variant: str) -> tuple[
        tuple[bytes, ...], bool, bool, Verdict]:
    if variant == "correct":
        return (requirement.expected,), True, False, "pass"
    if variant == "degraded":
        return (requirement.degraded,), True, False, "fail"
    if variant == "missing":
        return (), False, False, "unknown"
    if variant == "conflict":
        return (requirement.expected, requirement.degraded), True, False, "unknown"
    raise AssertionError(variant)


@pytest.mark.parametrize("requirement", REQUIREMENTS, ids=lambda r: r.key)
@pytest.mark.parametrize("variant", VARIANTS)
def test_ordinary_business_matrix(requirement: Requirement, variant: str) -> None:
    sources, executed, timed_out, intended = _observation(requirement, variant)
    actual, reason = judge(
        requirement.domain, sources, executed=executed,
        timed_out=timed_out, expected=requirement.expected,
    )
    assert actual == intended, (requirement.key, variant, reason)
    # A conflict is never resolved by choosing the first or newest source.
    if variant == "conflict":
        assert reason == "source_conflict"


def test_matrix_is_twelve_requirements_not_forty_eight_projects() -> None:
    assert len({item.key for item in REQUIREMENTS}) == 12
    assert len(REQUIREMENTS) * len(VARIANTS) == 48


def test_requirement_identity_changes_with_contract_bytes() -> None:
    base = REQUIREMENTS[0]
    changed = Requirement(
        base.key, base.domain, base.expected + b"\n", base.degraded)
    first = hashlib.sha256(base.expected + base.degraded).hexdigest()
    second = hashlib.sha256(changed.expected + changed.degraded).hexdigest()
    assert first != second
