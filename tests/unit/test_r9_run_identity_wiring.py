"""R9 wiring: the executed discovery campaign record must carry the R9
reproducibility identity (content manifest incl. untracked files, target commit
flag, model identity).  All probes are best-effort: without git / ollama the
fields degrade to unknown/unavailable and the run MUST NOT abort.
"""
from __future__ import annotations

import json
from pathlib import Path

from tests.unit.test_discovery_closed_loop import (
    FakeLLM, _engine, _make_target, _run,
)


def _find_identity_json(ws: Path) -> Path:
    return next(ws.glob("*/run_identity.json"))


def test_executed_records_r9_identity(tmp_path, git_repo):
    runner_kwargs = {"crashes_per_round": {0: ["crash-abc"]}}
    engine = _engine(tmp_path, FakeLLM(), runner_kwargs=runner_kwargs)
    res = _run(engine, _make_target(tmp_path))
    assert res.executed is True

    ident = json.loads(_find_identity_json(tmp_path / "ws").read_text(encoding="utf-8"))

    # Content manifest: written into the run artifact dir, not the source tree;
    # tree_hash non-empty (it fingerprints the whole target incl. untracked).
    assert ident["code_manifest_path"]
    manifest_path = Path(ident["code_manifest_path"])
    assert manifest_path.is_file(), "manifest must be persisted next to the run"
    assert "artifacts" in manifest_path.parts, "manifest lives under run artifacts"
    assert ident["code_manifest_tree_hash"]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["tree_hash"] == ident["code_manifest_tree_hash"]
    assert manifest["counts"]["total"] >= 1

    # The temporary target lives under the project repository. The repository
    # commit is recorded separately from the exact target content snapshot.
    assert ident["target_commit_known"] is True
    assert ident["target_repo_root"]
    assert ident["target_dirty"] is True
    assert ident["target_tree_hash"] == manifest["tree_hash"]

    # FakeLLM is not a local Ollama model and exposes no immutable content
    # digest; identity records that limitation without probing Ollama.
    assert ident["model_digest"] == "unavailable:provider_does_not_expose_local_digest"
    assert ident["model_template"]
    assert ident["model_invocation"] == \
        "automation.discovery.AutomationDiscoveryEngine.run"


def test_no_model_path_records_r9_identity_without_aborting(tmp_path):
    runner_kwargs = {"crashes_per_round": {0: ["crash-abc"]}}
    engine = _engine(tmp_path, None, runner_kwargs=runner_kwargs)
    res = _run(engine, _make_target(tmp_path))
    assert res.executed is True

    ident = json.loads(_find_identity_json(tmp_path / "ws").read_text(encoding="utf-8"))
    # Content manifest still produced on the no-model / template path.
    assert Path(ident["code_manifest_path"]).is_file()
    assert ident["code_manifest_tree_hash"]
    # No LLM -> no model tag; model fields degrade to unknown/empty, run ok.
    assert ident["model_template"] == "no_model_template"
