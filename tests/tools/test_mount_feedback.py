"""Mount, feedback and evidence-mapping tests (section 5.2/5.4/7.6)."""

from __future__ import annotations

from pathlib import Path

from vulnagent.tools.base import ToolResult
from vulnagent.tools.evidence_map import register_artifacts
from vulnagent.tools.feedback import render_feedback
from vulnagent.tools.inventory import TargetProfile, ToolInventory
from vulnagent.tools.mount import mount_for_profile

_REPO_ROOT = Path(__file__).resolve().parents[2]
_INVENTORY = ToolInventory.load_yaml(
    (_REPO_ROOT / "configs" / "tools" / "tool_inventory.yaml").read_text(encoding="utf-8")
)


class FakeCollector:
    def __init__(self) -> None:
        self.saved: list[object] = []

    def collect(self, evidence: list[object]) -> None:
        self.saved.extend(evidence)


def test_mount_c_source_rebuild_exposes_only_relevant_tools() -> None:
    profile = TargetProfile(
        target_type="source",
        language="c",
        has_source=True,
        can_rebuild=True,
    )
    mounted, result = mount_for_profile(_INVENTORY, profile, workspace_root="/workspace")
    names = set(mounted)
    assert {"codeql", "libfuzzer", "llvm-cov", "introspector", "triage", "symbol"} <= names
    # Orthogonality: tools for other target shapes are NOT visible to the AI.
    assert "ghidra" not in names
    assert "aflpp_qemu" not in names
    assert "nuclei" not in names
    assert result.serialized_tokens <= 1500


def test_mount_binary_no_source() -> None:
    profile = TargetProfile(
        target_type="binary",
        language="c",
        has_source=False,
        can_rebuild=False,
    )
    mounted, _ = mount_for_profile(_INVENTORY, profile)
    names = set(mounted)
    # Section 5.2.2 binary profile: ghidra / aflpp_qemu / frida / angr / triage / memory
    assert {"ghidra", "aflpp_qemu", "frida", "angr", "triage", "memory"} <= names
    assert "codeql" not in names
    assert "libfuzzer" not in names
    assert "symbol" not in names


def test_bandit_and_radare2_absent_from_ai_visible_surface() -> None:
    """Legacy duplicate tools must not appear in the research tool surface."""
    profile = TargetProfile(target_type="source", language="c", has_source=True, can_rebuild=True)
    mounted, result = mount_for_profile(_INVENTORY, profile)
    all_names = {e.name for e in result.entries}
    visible_names = set(mounted)
    for legacy in ("bandit", "radare2", "radare"):
        assert legacy not in visible_names
    # and none of the entries (mounted or not) is named bandit/radare2
    assert "bandit" not in all_names
    assert "radare2" not in all_names


def test_feedback_template_renders_compact() -> None:
    result = ToolResult(
        status="ok",
        summary="3 CodeQL findings",
        fields={"findings": 3, "top_rules": ["cpp/path-injection"]},
        artifacts=[{"evidence_hint": "taint_path", "path": "/workspace/artifacts/db.sarif"}],
        next_actions=["symbol.fetch", "fuzz.build_harness"],
    )
    text = render_feedback(result)
    assert text.startswith("OK: 3 CodeQL findings")
    assert "findings: 3" in text
    assert "taint_path->/workspace/artifacts/db.sarif" in text
    assert "next: symbol.fetch" in text


def test_feedback_error_includes_recovery_hint() -> None:
    result = ToolResult(
        status="error",
        summary="build failed",
        recovery_hint="feed build.log back to Toolsmith",
    )
    text = render_feedback(result)
    assert text.startswith("ERROR(error): build failed")
    assert "fix: feed build.log" in text


def test_register_artifacts_maps_hints_to_evidence() -> None:
    collector = FakeCollector()
    ids = register_artifacts(
        task_id="t1",
        producer="libfuzzer",
        producer_version="clang-18",
        artifacts=[
            {"evidence_hint": "fuzz_input", "path": "/workspace/artifacts/crashes/crash-a", "description": "crash input"},
            {"evidence_hint": "sanitizer_output", "path": "/workspace/artifacts/sanitizer/a.log", "description": "asan"},
            {"evidence_hint": "made_up_hint", "path": "/workspace/x.txt", "description": "fallback"},
        ],
        collector=collector,
    )
    assert len(ids) == 3
    types = [e.evidence_type.value for e in collector.saved]  # type: ignore[attr-defined]
    assert types == ["fuzz_input", "sanitizer_output", "tool_result"]
    reliabilities = [e.reliability for e in collector.saved]  # type: ignore[attr-defined]
    assert reliabilities == [0.9, 0.95, 0.6]
