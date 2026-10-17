"""P1-2: lifecycle sequence tests."""

from __future__ import annotations

from vulnagent.research.lifecycle_sequence import (
    generate_double_free_sequence,
    generate_uaf_sequence,
)


class TestLifecycleSequence:
    def test_uaf_order(self) -> None:
        seq = generate_uaf_sequence("buf")
        ops = [s.op for s in seq]
        assert ops == ["create", "mutate", "read", "release", "use_after"]
        # The trigger is after release.
        assert seq[-1].op == "use_after"
        assert seq[-1].target == "buf"

    def test_double_free_order(self) -> None:
        seq = generate_double_free_sequence("node")
        ops = [s.op for s in seq]
        assert ops == ["create", "release", "release"]
        assert seq[1].op == "release" and seq[2].op == "release"
