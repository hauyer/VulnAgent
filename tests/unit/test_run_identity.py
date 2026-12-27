"""P0-7: run identity & workspace isolation tests."""

from __future__ import annotations

import hashlib

import pytest

from vulnagent.research.run_identity import (
    RunIdentity,
    build_run_identity,
    collect_vuln_source_snapshot,
    run_workspace,
    verify_identity,
)
from vulnagent.llm.base import llm_provider_identity, normalize_provider_identity
from vulnagent.llm.mock import MockLLM


def _id(run: str = "run-1", ep: str = "ep-1", **kw) -> RunIdentity:
    base = dict(
        run_id=run, episode_id=ep, target_hash="aaa", harness_hash="bbb",
        build_config="clang-18", sanitizer="asan", seed_corpus_hash="ccc",
    )
    base.update(kw)
    return build_run_identity(**base)


class TestRunIdentity:
    def test_provider_identity_uses_stable_provider_keys(self) -> None:
        class DeepSeekLikeLLM(MockLLM):
            provider = "deepseek"

        assert llm_provider_identity(MockLLM()) == "mock"
        assert llm_provider_identity(DeepSeekLikeLLM()) == "deepseek"
        assert llm_provider_identity(None) == "unavailable"
        assert normalize_provider_identity("DeepSeekAdapter") == "deepseek"
        assert normalize_provider_identity("OllamaLocalLLM") == "ollama"

    def test_identical_identity_matches(self) -> None:
        assert verify_identity(_id(), _id()) == []

    def test_drifted_target_hash_rejected(self) -> None:
        drift = verify_identity(_id(), _id(target_hash="zzz"))
        assert "target_hash" in drift

    def test_drifted_harness_hash_rejected(self) -> None:
        drift = verify_identity(_id(), _id(harness_hash="zzz"))
        assert "harness_hash" in drift

    def test_workspace_is_unique_per_run(self, tmp_path) -> None:
        ws1 = run_workspace(tmp_path, _id("run-a", "ep-1"))
        ws2 = run_workspace(tmp_path, _id("run-b", "ep-1"))
        assert ws1 != ws2
        assert ws1.exists() and ws2.exists()

    def test_workspace_reused_run_fails(self, tmp_path) -> None:
        ident = _id("run-c", "ep-1")
        run_workspace(tmp_path, ident)
        # Second attempt with the same run_id/episode must not silently reuse.
        with pytest.raises(FileExistsError):
            run_workspace(tmp_path, ident)


def test_source_snapshot_missing_root_is_fail_closed(tmp_path) -> None:
    result = collect_vuln_source_snapshot(tmp_path / "absent")
    assert result["status"] == "missing"
    assert result["reason"] == "source_root_absent"
    assert result["files"] == {}
    assert result["file_count"] == 0


def test_source_snapshot_records_per_file_sha256(tmp_path) -> None:
    root = tmp_path / "src"
    (root / "pkg").mkdir(parents=True)
    payload = b"int main(void) { return 0; }\n"
    (root / "pkg" / "a.c").write_bytes(payload)
    result = collect_vuln_source_snapshot(root)
    assert result["status"] == "available"
    assert result["files"] == {
        "pkg/a.c": hashlib.sha256(payload).hexdigest(),
    }
    assert result["file_count"] == 1
