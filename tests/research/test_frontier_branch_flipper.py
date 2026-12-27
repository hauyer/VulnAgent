from __future__ import annotations

from typing import Any

from vulnagent.research.frontier_branch_flipper import (
    FrontierBranchFlipper,
    FrontierFlipConfig,
    read_only_toolbox,
)


def test_governor_opens_only_after_measured_plateau() -> None:
    flipper = FrontierBranchFlipper(
        probe=lambda candidate: {"stage": 0},
        solve=lambda index, observation: None,
        execute=lambda candidate: {"crashed": False},
        config=FrontierFlipConfig(plateau_seconds=45.0, max_rounds=3),
    )
    first = flipper.observe(100, 0.0)
    assert first["mode"] == "libfuzzer"
    growing = flipper.observe(101, 45.0)
    assert growing["mode"] == "libfuzzer"
    stalled = flipper.observe(101, 90.0)
    assert stalled["mode"] == "frontier_branch_flip"
    assert flipper.should_flip


def test_run_keeps_real_rounds_and_crash() -> None:
    stages: list[int] = []

    def probe(candidate: bytes) -> dict[str, Any]:
        stages.append(len(candidate))
        return {"stage": 0 if not candidate else 1, "raw": "VA_FRONTIER stage=0"}

    def solve(index: int, observation: dict[str, Any]) -> bytes | None:
        if index == 1:
            return b"first"
        if index == 2:
            return b"second"
        return None

    def execute(candidate: bytes) -> dict[str, Any]:
        return {
            "crashed": candidate == b"second",
            "log": "SUMMARY: AddressSanitizer: heap-buffer-overflow" if candidate == b"second" else "",
            "rc": 1 if candidate == b"second" else 0,
        }

    flipper = FrontierBranchFlipper(
        probe=probe,
        solve=solve,
        execute=execute,
        config=FrontierFlipConfig(max_rounds=3),
    )
    result = flipper.run(b"")
    assert result["schema"] == "frontier-branch-flipper/1"
    assert result["status"] == "crash"
    assert result["rounds_attempted"] == 2
    assert result["frontier_flips"] == 1
    assert result["rounds"][0]["frontier_flipped"] is True
    assert result["rounds"][1]["status"] == "crash"
    assert "VA_FRONTIER" in result["rounds"][0]["probe"]["raw"]


def test_no_candidate_is_not_a_flip() -> None:
    flipper = FrontierBranchFlipper(
        probe=lambda candidate: {"stage": 0},
        solve=lambda index, observation: None,
        execute=lambda candidate: {"crashed": False},
    )
    result = flipper.run(b"")
    assert result["status"] == "incomplete"
    assert result["rounds"][0]["status"] == "no_candidate"
    assert result["frontier_flips"] == 0


def test_not_plateau_never_calls_ports() -> None:
    called: list[bytes] = []

    def probe(candidate: bytes) -> dict[str, Any]:
        called.append(candidate)
        return {"stage": 0}

    flipper = FrontierBranchFlipper(
        probe=probe,
        solve=lambda index, observation: b"x",
        execute=lambda candidate: {"crashed": False},
        config=FrontierFlipConfig(plateau_seconds=45.0),
    )
    flipper.observe(10, 0.0)
    flipper.observe(11, 45.0)
    result = flipper.run_if_plateau(b"")
    assert result["status"] == "not_plateau"
    assert called == []


def test_toolbox_is_read_only_and_z3_optional() -> None:
    box = read_only_toolbox()
    assert box.pack("<I", 7) == b"\x07\x00\x00\x00"
    assert box.crc32(b"abc") == 0x352441C2
    assert box.sha256(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    assert box.as_dict()["struct"] is True
    assert box.as_dict()["zlib"] is True
    assert box.as_dict()["hashlib"] is True
    assert "z3" in box.as_dict()
