import hashlib
import json
import threading
from types import SimpleNamespace

import pytest

from vulnagent.core.checkpoint import (
    _material,
    _validate_transient_fields,
    component_fingerprint,
    validate_checkpoint_identity,
    validate_evidence_artifact_identities,
)


def test_inventory_rejects_changed_file_and_traversal(tmp_path):
    artifact = tmp_path / "log"
    artifact.write_bytes(b"original")
    manifest_path = tmp_path / "manifest.json"
    manifest = {
        "file_inventory_schema": "content-file-inventory/1",
        "task_id": "task", "run_id": "run", "target_id": "target",
        "episode_record": {"episode_id": "episode"},
        "files": [{"path": "log", "size_bytes": 8,
                   "sha256": hashlib.sha256(b"original").hexdigest()}],
    }
    item = SimpleNamespace(
        evidence_id="ev", task_id="task", artifact_path=str(artifact),
        data={"task_id": "task", "run_id": "run", "target_id": "target",
              "episode_id": "episode", "artifact_file_refs": [{
                  "role": "episode_record", "path": str(manifest_path),
                  "sha256": "", "validate_inventory": True,
              }]},
    )

    def save():
        payload = json.dumps(manifest).encode()
        manifest_path.write_bytes(payload)
        item.data["artifact_file_refs"][0]["sha256"] = hashlib.sha256(payload).hexdigest()

    save()
    assert validate_evidence_artifact_identities([item]) == []
    artifact.write_bytes(b"changed!")
    assert validate_evidence_artifact_identities([item]) == [
        "evidence_artifact:ev:episode_record:inventory_invalid",
    ]
    artifact.write_bytes(b"original")
    manifest["files"][0]["path"] = "../log"
    save()
    assert validate_evidence_artifact_identities([item]) == [
        "evidence_artifact:ev:episode_record:inventory_invalid",
    ]


def test_complete_inventory_rejects_unlisted_files(tmp_path):
    rounds = tmp_path / "rounds"
    rounds.mkdir()
    (tmp_path / "crashes").mkdir()
    log = rounds / "chunk_0.log"
    log.write_bytes(b"log")
    manifest = {
        "file_inventory_schema": "content-file-inventory/2",
        "inventory_roots": ["rounds", "crashes"], "task_id": "task",
        "files": [{"path": "rounds/chunk_0.log", "size_bytes": 3,
                   "sha256": hashlib.sha256(b"log").hexdigest()}],
    }
    manifest_path = tmp_path / "manifest.json"
    payload = json.dumps(manifest).encode()
    manifest_path.write_bytes(payload)
    item = SimpleNamespace(
        evidence_id="ev", task_id="task", artifact_path=str(log),
        data={"artifact_file_refs": [{"role": "episode_record",
              "path": str(manifest_path), "sha256": hashlib.sha256(payload).hexdigest(),
              "validate_inventory": True}]},
    )
    assert validate_evidence_artifact_identities([item]) == []
    extra = tmp_path / "crashes" / "unlisted"
    extra.write_bytes(b"new")
    assert validate_evidence_artifact_identities([item]) == [
        "evidence_artifact:ev:episode_record:inventory_invalid",
    ]
    extra.unlink()
    log.unlink()
    assert validate_evidence_artifact_identities([item]) == [
        "evidence_artifact:ev:episode_record:inventory_invalid",
    ]


def test_episode_manifest_reconstructs_crash_and_build_identity(tmp_path):
    from dataclasses import asdict
    from vulnagent.automation.discovery import EpisodeRecord, _restore_longhaul_episode_record
    from vulnagent.automation.episode_runner import CrashRecord

    episode = tmp_path / "episodes" / "ep-1"
    rounds, crashes = episode / "rounds", episode / "crashes"
    rounds.mkdir(parents=True)
    crashes.mkdir()
    log, crash = rounds / "chunk_0.log", crashes / "crash-a"
    log.write_bytes(b"log")
    crash.write_bytes(b"crash")
    record = EpisodeRecord(
        episode_id="ep-1", attempt_id=1, kind="longhaul_chunk", action_seq=1,
        harness_version=2, build_id="build-2", rounds_dir=str(rounds),
        crashes_dir=str(crashes), log_name_pattern="chunk",
        crashes=(CrashRecord(input_name="crash-a", round_index=0,
                 fault_kind="asan", root_cause_key="site", episode_id="ep-1",
                 input_sha256=hashlib.sha256(b"crash").hexdigest()),),
        binary_sha256="binary", source_snapshot_id="source",
    )
    saved_record = asdict(record)
    saved_record["rounds_dir"] = "episodes/ep-1/rounds"
    saved_record["crashes_dir"] = "episodes/ep-1/crashes"
    chunk_observation = {
        "chunk_id": "chunk-1", "index": 0, "status": "target_crash",
        "reason": "sanitizer crash", "exit_code": 1, "spent_seconds": 1.0,
        "executed_units": 10, "executed_units_source": "libfuzzer_stat",
        "executed_units_complete": True, "ft_before": 0, "ft_after": 1,
        "cov_before": 0, "cov_after": 1, "corpus_hash_before": "before",
        "corpus_hash_after": "after", "budget_consumed_seconds": 1.0,
        "budget_remaining_seconds": 9.0,
        "log_sha256": hashlib.sha256(b"log").hexdigest(),
        "new_crashes": [{
            "name": "crash-a", "sha256": hashlib.sha256(b"crash").hexdigest(),
        }],
    }
    payload = json.dumps({
        "schema": "discovery-episode-record/1",
        "file_inventory_schema": "content-file-inventory/2",
        "inventory_roots": ["rounds", "crashes"], "task_id": "task",
        "run_id": "run-1", "target_id": "target-1",
        "episode_record": saved_record,
        "chunk_observation": chunk_observation,
        "files": [{"path": f"{folder}/{name}", "size_bytes": len(content),
                   "sha256": hashlib.sha256(content).hexdigest()}
                  for folder, name, content in
                  (("rounds", "chunk_0.log", b"log"), ("crashes", "crash-a", b"crash"))],
    }).encode()
    manifest = episode / "episode_record.json"
    manifest.write_bytes(payload)
    evidence = SimpleNamespace(
        evidence_id="ev", task_id="task", artifact_path=str(log),
        data={
            **chunk_observation,
            "run_id": "run-1", "target_id": "target-1", "episode_id": "ep-1",
            "chunk_index": 0, "new_crash_count": 1,
            "new_crashes_truncated": False,
            "artifact_file_refs": [{
                "role": "episode_record", "path": str(manifest),
                "sha256": hashlib.sha256(payload).hexdigest(), "validate_inventory": True,
            }],
        },
    )
    assert _restore_longhaul_episode_record(tmp_path, evidence) == record
    crash.write_bytes(b"changed")
    with pytest.raises(ValueError, match="artifact validation"):
        _restore_longhaul_episode_record(tmp_path, evidence)


class _UndeclaredLockHolder:
    """Fake Agent that never declares its mutex as transient."""

    def __init__(self) -> None:
        self.model = "deepseek"
        self._guard = threading.RLock()


class _DeclaredLockHolder:
    """Fake Agent that declares only runtime bookkeeping as transient."""

    __checkpoint_transient_fields__ = ("_guard", "_inflight")

    def __init__(self) -> None:
        self.model = "deepseek"
        self._guard = threading.RLock()
        self._inflight: dict[str, object] = {}


def test_undeclared_runtime_lock_still_blocks_resume_identity() -> None:
    """The transient mechanism is not a blanket exemption.

    A live lock that is *not* declared keeps the component fingerprint
    incomplete, so resume stays refused exactly as before.
    """
    fingerprint = component_fingerprint(_UndeclaredLockHolder())
    assert fingerprint["complete"] is False
    material, exact = _material(_UndeclaredLockHolder())
    assert exact is False
    assert material["fields"]["_guard"]["opaque"] == "_thread.RLock"

    class _Runtime:
        _agents = {"fuzz": _UndeclaredLockHolder()}
        tool_registry = None

    current = {
        "schema": "task-checkpoint-identity/1",
        "task_spec_hash": "x", "target_tree_hash": "t", "code_tree_hash": "c",
        "runtime_global_hash": "g", "runtime_global_complete": True,
        "agent_components": {
            "fuzz": component_fingerprint(_UndeclaredLockHolder()),
        },
        "tool_components": {},
    }
    problems = validate_checkpoint_identity(
        dict(current), current, completed_agents=[], runtime=_Runtime(),
    )
    assert "agent_identity_incomplete:fuzz" in problems


def test_declared_runtime_bookkeeping_is_complete() -> None:
    fingerprint = component_fingerprint(_DeclaredLockHolder())
    assert fingerprint["complete"] is True
    other = _DeclaredLockHolder()
    other.model = "another-provider"
    assert component_fingerprint(other)["digest"] != fingerprint["digest"]


@pytest.mark.parametrize("hidden", ["_image", "_model", "_timeout", "_prompt", "_path"])
def test_transient_fields_may_not_hide_configuration(hidden: str) -> None:
    """Configuration-semantic names are rejected, not silently dropped."""

    class _Sneaky:
        __checkpoint_transient_fields__ = (hidden,)

        def __init__(self) -> None:
            self._image = "img:v1"
            self.model = "deepseek"

    with pytest.raises(ValueError, match="configuration semantics"):
        _validate_transient_fields(_Sneaky, _Sneaky.__checkpoint_transient_fields__)
    fingerprint = component_fingerprint(_Sneaky())
    assert fingerprint["complete"] is False
    assert fingerprint["reason"].startswith("ValueError")
    assert hidden in fingerprint["reason"]


@pytest.mark.parametrize("declared", [("image",), ("model",), ("_ok", "timeout")])
def test_transient_fields_must_be_underscore_prefixed(declared: tuple[str, ...]) -> None:
    class _Invalid:
        __checkpoint_transient_fields__ = declared

    with pytest.raises(ValueError, match="underscore-prefixed"):
        _validate_transient_fields(_Invalid, _Invalid.__checkpoint_transient_fields__)


def test_default_code_browser_factory_is_checkpoint_complete() -> None:
    """A closure here would make code_audit's checkpoint identity incomplete."""

    from vulnagent.bootstrap import _default_code_browser_factory

    fingerprint = component_fingerprint(_default_code_browser_factory())
    assert fingerprint["complete"] is True
    assert fingerprint["digest"]
