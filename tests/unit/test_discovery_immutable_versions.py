"""W2: immutable harness/build versions, run identity on disk, and ReplayJob
binding.  No docker / no real model -- reuses the closed-loop fakes.

Verifies that a repair produces harness-v1 WITHOUT overwriting harness-v0, that
failed build logs are kept, that run_identity.json lands with the required fields,
and that ReplayJob binds the versioned (immutable) source paths.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnagent.automation.discovery import AutomationDiscoveryEngine
from vulnagent.contracts import FuzzRequest
from vulnagent.fuzz.mock import MockFuzzEngine

from tests.unit.test_discovery_closed_loop import (
    FakeLLM,
    FakeRunner,
    _make_target,
)


@pytest.fixture(autouse=True)
def _offline_osv_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep discovery tests on a deterministic local upstream-audit port."""
    from vulnagent.automation import discovery as discovery_module

    monkeypatch.setattr(discovery_module, "_osv_http_post", lambda *_args: "{}")


def _run(engine: AutomationDiscoveryEngine, target: Path,
         extra_metadata: dict | None = None):
    import asyncio
    metadata = {"analysis_mode": "research", "execute": True,
                "local_authorized": True, "dynamic_validation": True,
                "generate_harness": True, "rounds": [10],
                "image": "research-base:m1", "time_budget_seconds": 600}
    if extra_metadata:
        metadata.update(extra_metadata)
    request = FuzzRequest(
        task_id="t-w2", target_id="libx", target_path=str(target),
        authorized=True, time_budget_seconds=600, metadata=metadata,
    )
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(engine.run(request))
    finally:
        loop.close()


def _engine(tmp_path: Path, llm, runner_kwargs: dict | None = None):
    return AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws", fallback=MockFuzzEngine(), llm=llm,
        runner_factory=lambda ws, img: FakeRunner(ws, **(runner_kwargs or {})),
    )


def test_repair_creates_new_harness_version_without_touching_v0(tmp_path: Path):
    llm = FakeLLM()
    engine = _engine(tmp_path, llm, runner_kwargs={"build_fail_times": 1, "crashes_per_round": {0: []}})
    res = _run(engine, _make_target(tmp_path))
    run_dir = tmp_path / "ws" / res.metadata["run_id"]
    ws = run_dir / "workspace"

    v0 = ws / "harness-v0"
    v1 = ws / "harness-v1"
    assert v0.is_dir(), "immutable v0 snapshot must survive repair"
    assert v1.is_dir(), "a repaired harness must become a new v1 snapshot"

    v0_src = (v0 / "libx_fuzzer.c").read_text(encoding="utf-8")
    v1_src = (v1 / "libx_fuzzer.c").read_text(encoding="utf-8")
    # The repaired harness text differs from the generated v0.
    assert v0_src != v1_src
    # v0 is never mutated: it still holds the original generated body.
    assert "LLVMFuzzerTestOneInput" in v0_src

    # Failed v0 build log is preserved; v1 build log exists.
    assert (ws / "build-v0.log").is_file()
    assert "fatal error" in (ws / "build-v0.log").read_text(encoding="utf-8", errors="replace")
    assert (ws / "build-v1.log").is_file()

    manifest = json.loads((ws / "harness_manifest.json").read_text(encoding="utf-8"))
    assert manifest["active_version"] == 1
    assert set(manifest["versions"]) == {"0", "1"}


def test_run_identity_json_is_written_with_required_fields(tmp_path: Path):
    llm = FakeLLM()
    engine = _engine(tmp_path, llm, runner_kwargs={"build_fail_times": 0, "crashes_per_round": {0: []}})
    res = _run(engine, _make_target(tmp_path))
    identity_path = tmp_path / "ws" / res.metadata["run_id"] / "run_identity.json"
    assert identity_path.is_file()
    data = json.loads(identity_path.read_text(encoding="utf-8"))
    # Required W0 fields present (values may be empty = unavailable, never fabricated).
    for key in ("run_id", "code_commit", "code_dirty", "target_name", "image",
                "llm_provider", "analysis_mode", "profile", "execute_enabled",
                "harness_hash", "sanitizer", "timestamp"):
        assert key in data, f"run_identity.json missing {key}"
    assert data["run_id"] == res.metadata["run_id"]
    assert data["analysis_mode"] == "research"
    assert data["execute_enabled"] is True
    # No secret / URL leakage.
    blob = json.dumps(data)
    def keys_in(value):
        if isinstance(value, dict):
            for key, nested in value.items():
                yield str(key).lower()
                yield from keys_in(nested)
        elif isinstance(value, list):
            for nested in value:
                yield from keys_in(nested)

    sensitive_fields = {
        "api_key", "access_token", "authorization", "password", "secret",
        "token",
    }
    assert not sensitive_fields.intersection(keys_in(data))
    assert "https://" not in blob.lower()
    assert "http://" not in blob.lower()


def test_prepare_only_identity_records_model_tag(tmp_path: Path):
    llm = FakeLLM()
    llm.model = "local-test-model"
    engine = _engine(tmp_path, llm)
    res = _run(engine, _make_target(tmp_path), extra_metadata={"execute": False})

    identity_path = tmp_path / "ws" / res.metadata["run_id"] / "run_identity.json"
    data = json.loads(identity_path.read_text(encoding="utf-8"))

    assert data["execute_enabled"] is False
    assert data["model_generation_enabled"] is True
    assert data["llm_model"] == "local-test-model"
    assert data["llm_provider"] == "fakellm"
    assert data["model_invocation"] == \
        "automation.discovery.AutomationDiscoveryEngine.run"


def test_provisional_identity_does_not_mislabel_an_authorized_run(tmp_path: Path):
    def runner_factory(*_args):
        raise RuntimeError("runner construction failed after identity snapshot")

    engine = AutomationDiscoveryEngine(
        workspace_root=tmp_path / "ws", fallback=MockFuzzEngine(),
        llm=FakeLLM(), runner_factory=runner_factory,
    )
    result = _run(engine, _make_target(tmp_path))
    identity_path = tmp_path / "ws" / result.metadata["run_id"] / "run_identity.json"
    data = json.loads(identity_path.read_text(encoding="utf-8"))
    assert data["execute_enabled"] is True
    assert data["authorization_source"] == "explicit_local_dynamic_authorization"


def test_replay_job_binds_versioned_harness_sources(tmp_path: Path, tmp_path_factory):
    # Supply a fixed source tree so a ReplayJob is actually built.
    fixed = tmp_path / "fixed"
    (fixed / "src").mkdir(parents=True)
    (fixed / "src" / "libx.c").write_text("int x_parse(void*c,const void*b,int l){return 0;}\n", encoding="utf-8")
    llm = FakeLLM()
    engine = _engine(tmp_path, llm, runner_kwargs={"build_fail_times": 0, "crashes_per_round": {0: ["crash-abc"]}})
    res = _run(engine, _make_target(tmp_path),
               extra_metadata={"fixed_source_path": str(fixed)})
    cands = [c for c in res.metadata["crash_candidates"]
             if c["vulnerability_id"].startswith("cand-") and "variant" not in c["vulnerability_id"]]
    assert cands, "expected a crash candidate"
    replay_ctx = cands[-1]["metadata"].get("replay_context") or {}
    # The replay sources must point at the immutable harness-v{N} snapshot, not
    # the re-materialized container-facing harness/ dir.
    bound = replay_ctx.get("vuln_sources", [])
    assert any("harness-v0" in s for s in bound), f"replay sources not versioned: {bound}"
    # Per-source sha256 identity was recorded.
    assert replay_ctx.get("vuln_sources_sha256"), "replay job must record source identity hashes"
