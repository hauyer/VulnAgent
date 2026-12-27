"""Wave L3: micro-PoC prover never guesses without a sandbox result."""

from __future__ import annotations

from vulnagent.research.micro_poc_prover import MicroPoCProver, MicroProbe


def _probe(kind: str = "path_traversal") -> MicroProbe:
    return MicroProbe(kind=kind, payload="../../etc/passwd", expectation="blocked")


def test_without_runtime_is_unavailable() -> None:
    result = MicroPoCProver(None).prove(_probe())
    assert result.status == "unavailable"
    assert result.confirmed is False


def test_real_blocked_observation_confirms_guard() -> None:
    prover = MicroPoCProver(lambda probe: {"guard_blocked": True,
                                           "normalized": "/safe/" + probe.payload})
    result = prover.prove(_probe())
    assert result.status == "confirmed"
    assert result.confirmed is True
    assert result.observed["normalized"].startswith("/safe/")


def test_observed_bypass_refutes_guard() -> None:
    prover = MicroPoCProver(lambda _probe: '{"guard_blocked": false}')
    result = prover.prove(_probe())
    assert result.status == "refuted"
    assert result.confirmed is False


def test_runtime_error_is_not_a_result() -> None:
    def boom(_probe):
        raise TimeoutError("sandbox timed out")

    result = MicroPoCProver(boom).prove(_probe())
    assert result.status == "unavailable"
    assert "TimeoutError" in result.error


def test_runtime_must_report_boolean_guard_blocked() -> None:
    result = MicroPoCProver(lambda _probe: {"guard_blocked": "yes"}).prove(_probe())
    assert result.status == "unavailable"
    assert "not a boolean" in result.error
