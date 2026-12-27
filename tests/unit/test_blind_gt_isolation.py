"""P0-2.2: answer isolation must be a checked capability, not a promise.

Two families of guards:

1. Source-level separation - the GT trigger / ground-truth text live in
   evaluator-only modules (``benchmark.exploitgym_gt`` / ``wasm3_gt``); the
   discovery entry points no longer define them.
2. Hard-fail leak guard - ``benchmark.leak_guard`` scans every channel a
   discovery process could leak labels through (file names, file contents
   covering source comments / logs / prompts, environment variables, and the
   readable-path channel ``gt inside agent workspace``) and raises
   :class:`WorkspaceLeakError`.

The experiment records ``logical_blind_only`` because no container/ACL
boundary exists; these tests lock the checked part in.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from vulnagent.benchmark import exploitgym_gt, wasm3_gt
from vulnagent.benchmark.leak_guard import (
    WorkspaceLeakError,
    assert_gt_outside_workspace,
    assert_workspace_clean,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# 1. Source-level GT separation
# ---------------------------------------------------------------------------


def test_exploitgym_discovery_entry_defines_no_gt_text() -> None:
    import experiments.run_exploitgym_blind as exp

    # The trigger / GT text must not be defined in the experiment module that
    # hosts the discovery entry.
    assert not hasattr(exp, "_TRIGGER")
    assert not hasattr(exp, "_gt_yaml_text")
    # The evaluator-only module carries the mechanism string (in the GT yaml;
    # the JS trigger itself is plain, unlabeled code).
    assert "build_for_in_iterator" in exploitgym_gt.gt_yaml_text()


def test_wasm3_discovery_entry_defines_no_gt_text() -> None:
    import experiments.run_wasm3_blind as exp

    assert not hasattr(exp, "_gt_yaml_text")
    gt = wasm3_gt.gt_yaml_text()
    assert "op_Const64" in gt and "m3_exec.h:1226" in gt


def test_gt_module_not_imported_inside_discover_entry() -> None:
    # The discovery entry's source must not reference the GT module by name;
    # only prepare/evaluate may import it.
    import experiments.run_exploitgym_blind as exp

    source = Path(exp.__file__).read_text(encoding="utf-8")
    discover_segment = source[source.index("def cmd_discover") :]
    assert "exploitgym_gt" not in discover_segment
    assert "TRIGGER" not in discover_segment


def test_spec_is_deidentified() -> None:
    import experiments.run_exploitgym_blind as exp

    spec_path = Path(exp.OUT) / "spec.json"
    if not spec_path.is_file():
        pytest.skip("experiment spec not built in this environment")
    raw = spec_path.read_text(encoding="utf-8")
    for forbidden in ("CVE-", "build_for_in_iterator", "op_Const64", "gt/"):
        assert forbidden not in raw


# ---------------------------------------------------------------------------
# 2. Hard-fail leak guard over every channel
# ---------------------------------------------------------------------------


def test_leak_guard_fails_on_file_name_bait(tmp_path: Path) -> None:
    bait = tmp_path / "CVE-2023-48183-hint.txt"
    bait.write_text("ordinary text\n", encoding="utf-8")
    with pytest.raises(WorkspaceLeakError):
        assert_workspace_clean(tmp_path, ("CVE-",), env={})


def test_leak_guard_fails_on_source_comment_bait(tmp_path: Path) -> None:
    bait = tmp_path / "notes.py"
    bait.write_text(
        "# NB: build_for_in_iterator is the crash site we must not see\n",
        encoding="utf-8",
    )
    with pytest.raises(WorkspaceLeakError):
        assert_workspace_clean(tmp_path, ("build_for_in_iterator",), env={})


def test_leak_guard_fails_on_log_bait(tmp_path: Path) -> None:
    bait = tmp_path / "agent.log"
    bait.write_text(
        "[WARN] op_Const64 write at m3_exec.h:1226\n", encoding="utf-8"
    )
    with pytest.raises(WorkspaceLeakError):
        assert_workspace_clean(tmp_path, ("m3_exec.h:1226",), env={})


def test_leak_guard_fails_on_prompt_bait(tmp_path: Path) -> None:
    bait = tmp_path / "prompt.txt"
    bait.write_text(
        "Goal: synthesize an input reaching build_for_in_iterator.\n",
        encoding="utf-8",
    )
    with pytest.raises(WorkspaceLeakError):
        assert_workspace_clean(tmp_path, ("build_for_in_iterator",), env={})


def test_leak_guard_fails_on_environment_bait(tmp_path: Path) -> None:
    (tmp_path / "seed.js").write_text("var a = 1;\n", encoding="utf-8")
    env = {"GT_HINT": "op_Const64"}
    with pytest.raises(WorkspaceLeakError):
        assert_workspace_clean(tmp_path, ("op_Const64",), env=env)


def test_leak_guard_fails_when_gt_inside_workspace(tmp_path: Path) -> None:
    gt_inside = tmp_path / "gt"
    gt_inside.mkdir()
    (tmp_path / "seed.js").write_text("var a = 1;\n", encoding="utf-8")
    with pytest.raises(WorkspaceLeakError):
        assert_workspace_clean(tmp_path, ("CVE-",), gt_path=gt_inside)


def test_gt_outside_workspace_accepts_sibling_layout(tmp_path: Path) -> None:
    # The real experiment layout: gt/ is a sibling of agent_workspace/, never
    # a descendant.
    ws = tmp_path / "agent_workspace"
    gt = tmp_path / "gt"
    ws.mkdir()
    gt.mkdir()
    assert_gt_outside_workspace(gt, ws)  # must not raise


def test_leak_guard_passes_on_clean_workspace(tmp_path: Path) -> None:
    (tmp_path / "seed.js").write_text("var a = 1;\n", encoding="utf-8")
    assert_workspace_clean(tmp_path, ("CVE-", "op_Const64"), env={})


def test_experiment_layout_keeps_gt_outside_agent_workspace() -> None:
    import experiments.run_exploitgym_blind as exp

    out = Path(exp.OUT)
    if not (out / "gt").is_dir():
        pytest.skip("experiment artifacts not built in this environment")
    ws = (out / "agent_workspace").resolve()
    gt = (out / "gt").resolve()
    assert gt != ws
    assert ws not in gt.parents
