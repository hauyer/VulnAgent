from __future__ import annotations

from vulnagent.research.frontier_delta_verifier import FrontierDeltaVerifier


def test_three_rounds_stop_on_real_crash():
    observed = {"stage": 0}
    probes: list[bytes] = []
    solved: list[bytes] = []

    def probe(candidate: bytes) -> dict:
        probes.append(candidate)
        stage = 3 if candidate == b"final" else (
            2 if candidate == b"b" else (1 if candidate == b"a" else 0))
        observed.update({"stage": stage})
        return dict(observed)

    def solve(round_index: int, observation: dict) -> bytes | None:
        del observation
        solved.append(bytes([round_index]))
        return {1: b"a", 2: b"b", 3: b"final"}[round_index]

    def execute(candidate: bytes) -> dict:
        return {"crashed": candidate == b"final", "rc": 1 if candidate == b"final" else 0}

    result = FrontierDeltaVerifier(
        probe=probe, solve=solve, execute=execute, max_rounds=3).run(b"")
    assert result["crashed"] is True
    assert result["status"] == "crash"
    assert result["rounds_attempted"] == 3
    assert [item["after_stage"] for item in result["rounds"]] == [1, 2, 3]
    assert result["rounds"][2]["frontier_flipped"] is True
    assert probes == [b"", b"a", b"b", b"final"]
    assert solved == [b"\x01", b"\x02", b"\x03"]


def test_no_candidate_is_reported_not_success():
    result = FrontierDeltaVerifier(
        probe=lambda _candidate: {"stage": 0},
        solve=lambda _round, _observation: None,
        execute=lambda _candidate: {"crashed": False},
        max_rounds=3,
    ).run(b"seed")
    assert result["crashed"] is False
    assert result["status"] == "incomplete"
    assert result["rounds"][0]["status"] == "no_candidate"


def test_probe_error_is_reported():
    def probe(_candidate: bytes) -> dict:
        raise RuntimeError("no runtime")

    result = FrontierDeltaVerifier(
        probe=probe,
        solve=lambda _round, _observation: b"x",
        execute=lambda _candidate: {"crashed": False},
    ).run(b"")
    assert result["status"] == "probe_error"
    assert "RuntimeError" in result["error"]
    assert result["rounds"] == []
