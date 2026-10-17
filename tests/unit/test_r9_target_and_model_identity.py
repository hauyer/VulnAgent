"""R9.2 acceptance tests: target identity (commit vs archive) and model identity.

Rules under test:
* a real git checkout records its commit and marks commit_known=True;
* a target without any git history keeps the source archive + a full tree
  hash and is explicitly flagged commit_known=False;
* model digest is best-effort: missing/unavailable -> literal "unknown",
  never empty and never fabricated.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from vulnagent.research.run_identity import (
    build_research_run_record,
    collect_model_identity,
    collect_target_identity,
    write_run_identity_json,
)

GIT = shutil.which("git")


@pytest.fixture
def git_checkout(tmp_path: Path) -> Path:
    if not GIT:
        pytest.skip("git not available")
    repo = tmp_path / "target_src"
    repo.mkdir()

    def g(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["git", *args], cwd=str(repo), capture_output=True, text=True
        )

    g("init", "-q")
    g("config", "user.email", "t@example.com")
    g("config", "user.name", "t")
    (repo / "lib.c").write_text("void f(void){}\n", encoding="utf-8", newline="\n")
    g("add", ".")
    g("commit", "-q", "-m", "v1")
    return repo


def test_target_with_known_commit_records_it(git_checkout: Path) -> None:
    out = collect_target_identity(git_checkout)
    assert out["commit"]
    assert len(out["commit"]) == 40
    assert out["commit_known"] is True
    assert out["tree_hash"] == ""  # pinned commit => no separate tree hash needed


def test_target_without_commit_keeps_archive_and_tree_hash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import vulnagent.research.run_identity as ri

    # Deterministic "no git" branch: tmp_path may live inside the repo's git
    # work tree, so force every git subprocess call to fail.
    def boom(*args: object, **kwargs: object) -> object:
        raise OSError("git not installed")

    monkeypatch.setattr(ri.subprocess, "run", boom)

    src = tmp_path / "downloaded_src"
    src.mkdir()
    (src / "lib.c").write_text("void f(void){}\n", encoding="utf-8", newline="\n")
    archive = tmp_path / "uavs3d-1.2.tar.gz"
    archive.write_bytes(b"tarball-bytes")

    out = collect_target_identity(src, source_archive=archive)
    assert out["commit"] == ""
    assert out["commit_known"] is False  # explicitly NOT a known commit
    assert out["archive_path"] == str(archive)
    assert out["tree_hash"]
    assert not out["tree_hash"].startswith("unavailable")


def test_model_identity_unknown_digest_is_not_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    import vulnagent.research.run_identity as ri

    def boom(*args: object, **kwargs: object) -> subprocess.CompletedProcess:
        raise OSError("ollama not installed")

    monkeypatch.setattr(ri.subprocess, "run", boom)
    m = collect_model_identity(
        "qwen2.5:7b-instruct-q4_K_M",
        provider="ollama",
        params={"temperature": 0.0, "num_predict": 192},
        template="chat",
        invocation="OllamaLocalClient.generate",
    )
    assert m["digest"] == "unknown"  # not "", not fabricated
    assert m["tag"] == "qwen2.5:7b-instruct-q4_K_M"
    assert m["params"] == {"temperature": 0.0, "num_predict": 192}
    assert m["template"] == "chat"
    assert m["invocation"] == "OllamaLocalClient.generate"


def test_model_digest_parsed_from_modelfile(monkeypatch: pytest.MonkeyPatch) -> None:
    import vulnagent.research.run_identity as ri

    class FakeResult:
        returncode = 0
        stdout = (
            "# Modelfile\n"
            "FROM sha256:9f244a04280781b73b94627f7f2b0c82\n"
            "PARAMETER temperature 0\n"
        )

    monkeypatch.setattr(ri.subprocess, "run", lambda *a, **k: FakeResult())
    m = collect_model_identity("qwen2.5:3b-instruct-q4_K_M")
    assert m["digest"] == "sha256:9f244a04280781b73b94627f7f2b0c82"


def test_run_identity_r9_fields_roundtrip(tmp_path: Path) -> None:
    rec = build_research_run_record(
        run_id="r-r9",
        target_hash="t-hash",
        harness_hash="h-hash",
        build_config="harness-v1",
        sanitizer="address",
        seed_corpus_hash="seed-hash",
        code_manifest_path="/work/manifest.json",
        code_manifest_tree_hash="deadbeef",
        target_archive_path="/work/uavs3d.tar.gz",
        target_commit_known=False,
        model_digest="sha256:abc",
        model_params={"temperature": 0.0},
        model_template="chat",
        model_invocation="OllamaLocalClient.generate",
    )
    path = write_run_identity_json(tmp_path / "run_identity.json", rec)
    import json

    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["code_manifest_path"] == "/work/manifest.json"
    assert data["code_manifest_tree_hash"] == "deadbeef"
    assert data["target_archive_path"] == "/work/uavs3d.tar.gz"
    assert data["target_commit_known"] is False
    assert data["model_digest"] == "sha256:abc"
    assert data["model_params"] == {"temperature": 0.0}
    assert data["model_template"] == "chat"


def test_run_identity_r9_defaults_are_empty_and_backward_compatible() -> None:
    rec = build_research_run_record(
        run_id="r-r9",
        target_hash="t",
        harness_hash="h",
        build_config="c",
        sanitizer="s",
        seed_corpus_hash="",
    )
    assert rec.code_manifest_path == ""
    assert rec.code_manifest_tree_hash == ""
    assert rec.target_archive_path == ""
    assert rec.target_commit_known is True
    assert rec.model_digest == ""
    assert rec.model_params == {}
    assert rec.model_template == ""
    assert rec.model_invocation == ""
