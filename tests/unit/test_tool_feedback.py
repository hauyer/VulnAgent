"""P0-3: ACI-style compact tool feedback."""

import json

import pytest

from vulnagent.agent_runtime import (
    CompactFeedback,
    FeedbackPolicy,
    ToolExecutionError,
    ToolRegistry,
    ToolSpec,
)


def test_short_output_passes_through_untouched() -> None:
    policy = FeedbackPolicy(max_feedback_chars=2000)

    feedback = policy.compact("ok", label="source.parse")

    assert feedback.text == "ok"
    assert feedback.artifact_path is None
    assert feedback.truncated is False
    assert feedback.original_chars == 2


def test_long_output_is_shortened_and_spilled_to_disk(tmp_path) -> None:
    policy = FeedbackPolicy(max_feedback_chars=100, artifact_dir=tmp_path)

    long_body = "y" * 5000
    feedback = policy.compact(long_body, label="binary.inspect")

    assert feedback.truncated is True
    assert len(feedback.text) < len(long_body)
    assert len(feedback.text) <= 100
    assert feedback.original_chars == 5000
    assert feedback.artifact_path is not None
    assert feedback.artifact_path not in feedback.text
    # The full body is recoverable from the artifact path.
    artifact = feedback.artifact_path
    assert artifact.startswith(str(tmp_path.resolve()))
    with open(artifact, encoding="utf-8") as handle:
        assert handle.read() == long_body


def test_structured_result_is_json_compacted(tmp_path) -> None:
    policy = FeedbackPolicy(max_feedback_chars=2000, artifact_dir=tmp_path)
    payload = {"functions": [{"name": f"fn_{index}"} for index in range(10)]}

    feedback = policy.compact(payload, label="binary.logic")

    assert json.loads(feedback.text) == payload


@pytest.mark.parametrize("limit", [1, 2, 8, 32])
def test_truncation_respects_small_hard_limits(limit, tmp_path) -> None:
    feedback = FeedbackPolicy(
        max_feedback_chars=limit,
        artifact_dir=tmp_path,
    ).compact("x" * 1000, label="tiny-budget")

    assert feedback.truncated is True
    assert len(feedback.text) <= limit
    assert feedback.artifact_path is not None


def test_recovery_hint_maps_failure_families() -> None:
    assert "absolute target path" in FeedbackPolicy.recovery_hint(
        FileNotFoundError("missing")
    )
    assert "workspace" in FeedbackPolicy.recovery_hint(PermissionError())
    assert "timeout" in FeedbackPolicy.recovery_hint(TimeoutError())
    assert "prerequisites" in FeedbackPolicy.recovery_hint(ValueError("bad"))


def test_absolutize_forces_absolute_path(tmp_path) -> None:
    assert FeedbackPolicy.absolutize("relative/path.txt") != "relative/path.txt"
    assert FeedbackPolicy.absolutize(tmp_path / "x.c") == str(
        (tmp_path / "x.c").resolve()
    )


async def test_registry_invoke_compacts_long_tool_output(tmp_path) -> None:
    async def verbose_tool() -> str:
        return "z" * 4000

    registry = ToolRegistry(
        feedback_policy=FeedbackPolicy(
            max_feedback_chars=200,
            artifact_dir=tmp_path,
        )
    )
    registry.register(
        ToolSpec(
            name="source.parse",
            description="parse source",
            adapter=verbose_tool,
            owner="P2",
            capability_type="source",
        )
    )

    feedback = await registry.invoke("source.parse")

    assert isinstance(feedback, CompactFeedback)
    assert feedback.truncated is True
    assert len(feedback.text) <= 200
    assert feedback.artifact_path is not None


async def test_registry_invoke_wraps_failure_with_recovery_hint() -> None:
    async def missing_tool() -> None:
        raise FileNotFoundError("nope")

    registry = ToolRegistry()
    registry.register(
        ToolSpec(
            name="binary.inspect",
            description="inspect binary",
            adapter=missing_tool,
            owner="P4",
            capability_type="binary",
        )
    )

    with pytest.raises(ToolExecutionError) as captured:
        await registry.invoke("binary.inspect")

    assert captured.value.tool_name == "binary.inspect"
    assert "absolute target path" in captured.value.hint
    assert "nope" not in str(captured.value)
