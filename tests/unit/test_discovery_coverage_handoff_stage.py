"""Unit tests for the post-execution coverage / candidate handoff stage.

These are pure-function tests: the live crash loop (root-cause model call,
minimization, ReplayJob sealing, verification reservation) still lives inline in
``_discover``, so the engine-level proof is the closed-loop suite. What is
checked here is that the extracted decisions keep their exact strings and
shapes -- a drift in any of them silently changes what a report claims.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.automation.stages import coverage_handoff as stage


class _FakeCtx:
    def __init__(self) -> None:
        self.stages: dict = {}
        self.recorded: list[tuple[str, dict]] = []

    def record(self, stage_name, payload, *args, **kwargs):  # noqa: ANN001
        self.recorded.append((stage_name, dict(payload)))
        return SimpleNamespace(evidence_id=f"ev-{stage_name}")


def test_record_final_coverage_replaces_snapshot_and_books_evidence() -> None:
    ctx = _FakeCtx()
    ctx.stages["coverage_layers"] = {"layers": {"functions": 0.0}}
    payload = stage.record_final_coverage(
        ctx, SimpleNamespace(to_dict=lambda: {"layers": {"functions": 0.42}}),
    )

    assert ctx.stages["coverage_layers"] == {"layers": {"functions": 0.42}}
    assert payload is ctx.stages["coverage_layers"]
    assert ctx.recorded == [("coverage_layers", {"layers": {"functions": 0.42}})]


@pytest.mark.parametrize(
    ("recorded", "observed", "expected"),
    [
        ("a" * 64, "a" * 64, "sealed"),
        ("a" * 64, "b" * 64, "identity_mismatch"),
        ("a" * 64, None, "identity_incomplete"),
        (None, "b" * 64, "identity_incomplete"),
    ],
)
def test_classify_raw_sample(recorded, observed, expected) -> None:
    assert stage.classify_raw_sample(recorded, observed) == expected


@pytest.mark.parametrize(
    ("attribution", "reach_undetermined", "expected"),
    [
        ("harness_invalid", False, stage.GATE_HARNESS_INVALID),
        ("harness_invalid", True, stage.GATE_HARNESS_INVALID),
        ("precondition_unknown", True, stage.GATE_INPUT_REACH_UNDETERMINED),
        ("precondition_unknown", False, stage.GATE_HANDOFF),
        ("target_fault", True, stage.GATE_HANDOFF),
    ],
)
def test_crash_gate_status(attribution, reach_undetermined, expected) -> None:
    assert stage.crash_gate_status(
        attribution, input_reach_undetermined=reach_undetermined,
    ) == expected


def test_gate_status_strings_match_recorded_evidence() -> None:
    # The reject records keep these literal status strings; the gate must not
    # drift away from them or a blocked crash would be filed under another name.
    assert stage.GATE_HARNESS_INVALID == "harness_invalid"
    assert stage.GATE_INPUT_REACH_UNDETERMINED == "input_reach_undetermined"


@pytest.mark.parametrize(
    ("fixed_root", "sources", "expected"),
    [
        (False, False, stage.HANDOFF_VULN_ONLY_FIX_NOT_PROVIDED),
        (True, True, stage.HANDOFF_VULN_VS_FIXED),
        (True, False, stage.HANDOFF_VULN_ONLY_FIXED_TREE_EMPTY),
    ],
)
def test_verification_handoff_label(fixed_root, sources, expected) -> None:
    assert stage.verification_handoff_label(
        fixed_root_provided=fixed_root, fixed_sources_present=sources,
    ) == expected
    assert expected.startswith("project_replay_")


def test_build_crash_lifecycle_keeps_pending_downstream_steps() -> None:
    crash = SimpleNamespace(
        crash_fingerprint="fp-1", fingerprint_kind="stack_hash",
        episode_id="ep1", round_index=3, build_id="b7",
    )
    lifecycle = stage.build_crash_lifecycle(
        run_id="run-1", crash=crash, raw_sample_status="sealed",
        recorded_input_sha256="a" * 64, observed_input_sha256="a" * 64,
        input_evidence_id="ev-in", crash_log_evidence_id="ev-log",
        related_crash_count=2,
    )

    assert lifecycle["schema"] == "crash-lifecycle/1"
    assert lifecycle["completion_status"] == "incomplete"
    raw = lifecycle["stages"]["raw_sample"]
    assert raw["status"] == "sealed"
    assert raw["discovery_run_id"] == "run-1"
    assert raw["build_id"] == "b7"
    assert lifecycle["stages"]["dedup"] == {
        "status": "cluster_representative", "key": "fp-1",
        "fingerprint_kind": "stack_hash", "related_crash_count": 2,
        "identity_basis": "crash_fingerprint",
    }
    # Nothing downstream is fabricated by the handoff builder.
    for step in ("minimization", "independent_replay", "fixed_comparison"):
        assert lifecycle["stages"][step] == {"status": "pending"}


def test_build_crash_lifecycle_without_fingerprint_or_build_id() -> None:
    crash = SimpleNamespace(
        crash_fingerprint=None, fingerprint_kind=None,
        episode_id="ep1", round_index=0, build_id="",
    )
    lifecycle = stage.build_crash_lifecycle(
        run_id="run-2", crash=crash, raw_sample_status="identity_incomplete",
        recorded_input_sha256=None, observed_input_sha256=None,
        input_evidence_id="ev-in", crash_log_evidence_id="ev-log",
        related_crash_count=0,
    )

    assert lifecycle["stages"]["raw_sample"]["build_id"] is None
    assert lifecycle["stages"]["dedup"] == {
        "status": "isolated", "key": None, "fingerprint_kind": None,
        "related_crash_count": 0, "identity_basis": "episode_round_input",
    }


def test_build_handoff_item_shape_and_no_alias_leak() -> None:
    evidence_ids = ["ev-in"]
    metadata = {"authorized": True}
    location = {"file_path": "a.c", "function_name": "f", "line_start": 7}

    item = stage.build_handoff_item(
        vulnerability_id="cand-run-0", cwe_id="CWE-787", target_name="libx",
        evidence_ids=evidence_ids, location=location, metadata=metadata,
    )

    assert item == {
        "vulnerability_id": "cand-run-0",
        "cwe_id": "CWE-787",
        "title": "Observed fault in libx",
        "evidence_ids": ["ev-in"],
        "location": location,
        "metadata": metadata,
    }
    assert item["metadata"] is metadata  # same object: later fields must land
    item["evidence_ids"].append("ev-late")
    assert evidence_ids == ["ev-in"]


def test_stage_is_wired_into_discovery() -> None:
    discovery_path = (
        Path(__file__).resolve().parents[2]
        / "src" / "vulnagent" / "automation" / "discovery.py"
    )
    parts_dir = discovery_path.with_name("_discovery_parts")
    # Guard the logical monolithic source: facade plus ordered split parts.
    source = "\n".join(
        [
            discovery_path.read_text(encoding="utf-8"),
            *(
                part.read_text(encoding="utf-8")
                for part in sorted(parts_dir.glob("part_*.pyfrag"))
            ),
        ]
    )

    for anchor in (
        "record_final_coverage(discovery_ctx, layers)",
        "gate_status = crash_gate_status(",
        'candidate_metadata["crash_lifecycle"] = build_crash_lifecycle(',
        "verification_handoff_label(",
        "hand_off.append(build_handoff_item(",
        "HANDOFF_DEFERRED_INVALID_FIXED",
    ):
        assert anchor in source, anchor
    # The old inline construction in the crash loop must be gone, not
    # duplicated. The two remaining literals belong to the interrupted-campaign
    # restore paths, which rebuild a lifecycle from a preserved record.
    assert source.count('"schema": "crash-lifecycle/1"') == 2