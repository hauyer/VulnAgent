"""Stage D2: crash-stack normalization + LCS clustering tests."""

from __future__ import annotations

from vulnagent.research.crash_cluster import (
    cluster,
    crash_state_fingerprint,
    lcs_similarity,
    normalize_frame,
    normalize_stack,
)


class TestNormalize:
    def test_strips_address_offset_and_path(self) -> None:
        raw = "#0 0x7ff123 in cJSON_Parse at D:\\proj\\cJSON.c:120"
        out = normalize_frame(raw)
        assert "0x7ff123" not in out
        assert "cJSON_Parse" in out
        assert "D:\\proj" not in out

    def test_normalizes_two_same_root_cause_stacks_identically(self) -> None:
        a = normalize_stack([
            "#0 0xaaa1 in cJSON_Parse at cJSON.c:120",
            "#1 0xbbb2 in main at test.c:8",
        ])
        b = normalize_stack([
            "#0 0xccc3 in cJSON_Parse at cJSON.c:121",  # different line/addr
            "#1 0xddd4 in main at test.c:9",
        ])
        assert a == b


class TestLcsSimilarity:
    def test_identical_stacks_similarity_one(self) -> None:
        s = ("cJSON_Parse", "main")
        assert lcs_similarity(s, s) == 1.0

    def test_unrelated_stacks_low_similarity(self) -> None:
        a = ("cJSON_Parse", "main")
        b = ("yaml_parser_load", "emit")
        assert lcs_similarity(a, b) < 0.5


class TestCluster:
    def test_same_root_cause_collapses_to_one_cluster(self) -> None:
        stacks = [
            ["#0 0x111 in cJSON_Parse at cJSON.c:120", "#1 0x222 in main"],
            ["#0 0x333 in cJSON_Parse at cJSON.c:121", "#1 0x444 in main"],
        ]
        groups = cluster(stacks, threshold=0.8)
        assert len(groups) == 1
        assert sorted(groups[0]) == [0, 1]

    def test_different_root_cause_stay_separate(self) -> None:
        stacks = [
            ["#0 0x111 in cJSON_Parse at cJSON.c:120", "#1 0x222 in main"],
            ["#0 0x555 in yaml_parser_load at parser.c:30", "#1 0x666 in main"],
        ]
        groups = cluster(stacks, threshold=0.8)
        assert len(groups) == 2

    def test_empty_stacks_do_not_crash(self) -> None:
        groups = cluster([[], []])
        # Two empty stacks are mutually identical -> one cluster of two.
        assert len(groups) == 1


class TestCrashStateFingerprint:
    """ClusterFuzz first-stage key: (crash_type, top-N target frames, flag)."""

    def test_harness_and_common_frames_excluded(self) -> None:
        stack = [
            "#0 0x1 in LLVMFuzzerTestOneInput at fuzz.c:10",
            "#1 0x2 in __asan_memcpy at asan_interceptors.cpp:22",
            "#2 0x3 in cJSON_strdup at cJSON.c:88",
            "#3 0x4 in cJSON_Parse at cJSON.c:201",
        ]
        state = crash_state_fingerprint(stack, crash_type="heap-buffer-overflow")
        # Harness + ASan glue dropped; first two TARGET frames are the state.
        joined = " | ".join(state.frames)
        assert "cJSON_strdup" in joined and "cJSON_Parse" in joined
        assert "LLVMFuzzerTestOneInput" not in joined
        assert "__asan_memcpy" not in joined
        assert len(state.frames) == 2
        assert state.fingerprint

    def test_same_root_cause_regardless_of_address_and_line(self) -> None:
        a = crash_state_fingerprint(
            ["#0 0xaaa in LLVMFuzzerTestOneInput", "#1 0xbbb in cJSON_strdup at cJSON.c:88"],
            crash_type="heap-buffer-overflow",
        )
        b = crash_state_fingerprint(
            ["#0 0xccc in LLVMFuzzerTestOneInput", "#1 0xddd in cJSON_strdup at cJSON.c:99"],
            crash_type="heap-buffer-overflow",
        )
        assert a.fingerprint == b.fingerprint

    def test_different_crash_type_differs(self) -> None:
        common = ["#0 0x1 in LLVMFuzzerTestOneInput", "#1 0x2 in cJSON_strdup"]
        a = crash_state_fingerprint(common, crash_type="heap-buffer-overflow")
        b = crash_state_fingerprint(common, crash_type="stack-buffer-overflow")
        assert a.fingerprint != b.fingerprint

    def test_no_target_frame_is_empty_state_not_vuln(self) -> None:
        # Pure harness/ASan stack (e.g. harness self-crash) must yield an
        # empty target frame set -- never silently treated as a target bug.
        stack = [
            "#0 0x1 in LLVMFuzzerTestOneInput at fuzz.c:10",
            "#1 0x2 in main at test.c:4",
        ]
        state = crash_state_fingerprint(stack, crash_type="timeout")
        assert state.frames == ()
        assert state.fingerprint  # still deterministic, but frames empty

    def test_security_flag_changes_fingerprint(self) -> None:
        stack = ["#0 0x1 in cJSON_strdup at cJSON.c:88"]
        a = crash_state_fingerprint(stack, crash_type="heap-buffer-overflow",
                                    security_flag="security")
        b = crash_state_fingerprint(stack, crash_type="heap-buffer-overflow")
        assert a.fingerprint != b.fingerprint
