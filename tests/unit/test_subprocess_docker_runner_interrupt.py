"""Cancellation cleanup for the per-invocation Docker runner."""

from __future__ import annotations

import io
import subprocess
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

import vulnagent.automation.episode_runner as episode_runner_module
from vulnagent.automation.episode_runner import (
    ActiveContainerRecoveryBusy,
    EpisodeExecutionError,
    RunVerdict,
    SubprocessDockerRunner,
)
from vulnagent.utils.research_operation import bind_research_operation
from vulnagent.core.checkpoint import validate_evidence_artifact_identities


@pytest.fixture(autouse=True)
def _image_available(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests fake Docker; the image probe is covered in tests/harness."""
    monkeypatch.setattr(
        episode_runner_module,
        "require_image_available_sync",
        lambda *args, **kwargs: None,
    )


def test_keyboard_interrupt_removes_only_the_active_container(tmp_path, monkeypatch):
    class InterruptedProcess:
        returncode = None
        terminated = False
        stdout = io.BytesIO()
        stderr = io.BytesIO()
        interrupt_pending = True

        def poll(self):
            if self.interrupt_pending:
                self.interrupt_pending = False
                raise KeyboardInterrupt
            return self.returncode

        def terminate(self):
            self.terminated = True
            self.returncode = 0

        def wait(self, timeout=None):
            self.returncode = 0
            return 0

        def kill(self):
            self.returncode = -9

    process = InterruptedProcess()
    removed: list[list[str]] = []

    def fake_run(argv, **kwargs):
        removed.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: process)
    monkeypatch.setattr(subprocess, "run", fake_run)
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )

    with pytest.raises(KeyboardInterrupt):
        runner.run_shell("sleep 30", timeout_s=30)

    assert process.terminated
    assert len(removed) == 1
    assert removed[0][:3] == ["docker", "rm", "--force"]
    assert removed[0][3].startswith("vulnagent-episode-")
    assert runner._active_container_name is None
    assert not (tmp_path / ".vulnagent-active-container.json").exists()


def test_sigkill_exit_is_not_reported_as_oom_without_container_evidence(tmp_path, monkeypatch):
    class KilledProcess:
        returncode = 137
        stdout = io.BytesIO()
        stderr = io.BytesIO()

        def wait(self, timeout=None):
            return self.returncode

        def poll(self):
            return self.returncode

    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: KilledProcess())
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, "", ""),
    )
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )

    with pytest.raises(EpisodeExecutionError) as exc:
        runner.run_shell("true", timeout_s=1)

    assert exc.value.failure_kind == RunVerdict.ENV_FAILURE
    assert "SIGKILL (137)" in str(exc.value)
    assert "OOM cause unconfirmed" in str(exc.value)


def test_active_marker_is_durable_before_docker_launch(tmp_path, monkeypatch):
    class CompletedProcess:
        returncode = 0
        stdout = io.BytesIO(b"ok")
        stderr = io.BytesIO()

        def wait(self, timeout=None):
            return self.returncode

        def poll(self):
            return self.returncode

    marker = tmp_path / ".vulnagent-active-container.json"
    launched: list[str] = []

    def fake_popen(argv, **kwargs):
        payload = json.loads(marker.read_text(encoding="utf-8"))
        assert payload["container_name"] == argv[argv.index("--name") + 1]
        assert payload["image"] == "research-base:test"
        launched.append(payload["container_name"])
        return CompletedProcess()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )

    result = runner.run_shell("true", timeout_s=1)

    assert result.returncode == 0
    assert len(launched) == 1
    assert not marker.exists()


def test_existing_active_marker_is_not_overwritten_or_launched(tmp_path, monkeypatch):
    marker = tmp_path / ".vulnagent-active-container.json"
    original = '{"container_name":"vulnagent-episode-existing"}'
    marker.write_text(original, encoding="utf-8")
    launched = False

    def unexpected_popen(*args, **kwargs):
        nonlocal launched
        launched = True
        raise AssertionError("Docker must not launch with an unresolved marker")

    monkeypatch.setattr(subprocess, "Popen", unexpected_popen)
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )

    with pytest.raises(EpisodeExecutionError, match="unresolved Docker container marker"):
        runner.run_shell("true", timeout_s=1)

    assert not launched
    assert marker.read_text(encoding="utf-8") == original


def test_active_marker_write_failure_blocks_docker_launch(tmp_path, monkeypatch):
    import vulnagent.automation.episode_runner as episode_runner_module

    launched = False

    def unexpected_popen(*args, **kwargs):
        nonlocal launched
        launched = True
        raise AssertionError("Docker must not launch without a durable marker")

    def fail_open(*args, **kwargs):
        raise OSError("simulated marker storage failure")

    monkeypatch.setattr(subprocess, "Popen", unexpected_popen)
    monkeypatch.setattr(episode_runner_module.os, "open", fail_open)
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )

    with pytest.raises(EpisodeExecutionError, match="no container launched"):
        runner.run_shell("true", timeout_s=1)

    assert not launched
    assert not (tmp_path / ".vulnagent-active-container.json").exists()


def test_popen_failure_removes_reserved_active_marker(tmp_path, monkeypatch):
    def fail_popen(*args, **kwargs):
        raise OSError("simulated Docker client launch failure")

    monkeypatch.setattr(subprocess, "Popen", fail_popen)
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )

    with pytest.raises(EpisodeExecutionError, match="Docker unavailable"):
        runner.run_shell("true", timeout_s=1)

    assert not (tmp_path / ".vulnagent-active-container.json").exists()


def _write_stale_runner_marker(runner: SubprocessDockerRunner, *, pid: int = 987654321):
    container_name = "vulnagent-episode-" + "a" * 32
    invocation_id = "a" * 32
    workspace_sha256 = runner._workspace_identity_sha256()
    marker = runner._active_container_marker()
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(
        json.dumps(
            {
                "schema": "vulnagent-active-container/2",
                "container_name": container_name,
                "invocation_id": invocation_id,
                "workspace_sha256": workspace_sha256,
                "pid": pid,
                "image": runner.image,
                "started_at_unix_ns": 1,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    return marker, container_name, invocation_id, workspace_sha256


def test_stale_owned_container_is_removed_before_new_launch(tmp_path, monkeypatch):
    class CompletedProcess:
        returncode = 0
        stdout = io.BytesIO(b"ok")
        stderr = io.BytesIO()

        def wait(self, timeout=None):
            return self.returncode

        def poll(self):
            return self.returncode

    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )
    marker, old_name, old_invocation, workspace_sha256 = _write_stale_runner_marker(runner)
    monkeypatch.setattr(runner, "_process_is_alive", lambda _pid: False)
    commands: list[list[str]] = []

    def fake_run(argv, **kwargs):
        commands.append(argv)
        if argv[1] == "rm":
            return subprocess.CompletedProcess(argv, 0, "", "")
        if len([item for item in commands if item[1] == "inspect"]) == 1:
            labels = {
                "com.vulnagent.managed": "episode-runner-v1",
                "com.vulnagent.image-reference": runner.image,
                "com.vulnagent.workspace-sha256": workspace_sha256,
                "com.vulnagent.invocation-id": old_invocation,
            }
            return subprocess.CompletedProcess(argv, 0, json.dumps(labels), "")
        return subprocess.CompletedProcess(argv, 1, "", "Error: No such object: " + old_name)

    launched: list[str] = []

    def fake_popen(argv, **kwargs):
        new_marker = json.loads(marker.read_text(encoding="utf-8"))
        assert new_marker["container_name"] == argv[argv.index("--name") + 1]
        labels = [argv[index + 1] for index, value in enumerate(argv[:-1]) if value == "--label"]
        assert "com.vulnagent.managed=episode-runner-v1" in labels
        assert f"com.vulnagent.image-reference={runner.image}" in labels
        assert f"com.vulnagent.workspace-sha256={workspace_sha256}" in labels
        launched.append(new_marker["container_name"])
        return CompletedProcess()

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    result = runner.run_shell("true", timeout_s=1)

    assert result.returncode == 0
    assert len(launched) == 1
    assert [command[1] for command in commands] == ["inspect", "rm", "inspect"]
    assert not marker.exists()


def test_stale_marker_with_unrelated_container_labels_is_never_removed(tmp_path, monkeypatch):
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )
    marker, _container_name, _invocation_id, _workspace_sha256 = _write_stale_runner_marker(runner)
    monkeypatch.setattr(runner, "_process_is_alive", lambda _pid: False)
    commands: list[list[str]] = []

    def fake_run(argv, **kwargs):
        commands.append(argv)
        labels = {"com.vulnagent.managed": "some-other-container"}
        return subprocess.CompletedProcess(argv, 0, json.dumps(labels), "")

    def unexpected_popen(*args, **kwargs):
        raise AssertionError("new Docker work must not start after ownership mismatch")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(subprocess, "Popen", unexpected_popen)

    with pytest.raises(EpisodeExecutionError, match="ownership does not match"):
        runner.run_shell("true", timeout_s=1)

    assert len(commands) == 1
    assert commands[0][1] == "inspect"
    assert marker.exists()


def test_live_launcher_pid_keeps_active_container_and_blocks_recovery(tmp_path, monkeypatch):
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )
    marker, _container_name, _invocation_id, _workspace_sha256 = _write_stale_runner_marker(runner)
    monkeypatch.setattr(runner, "_process_is_alive", lambda _pid: True)

    def unexpected_run(*args, **kwargs):
        raise AssertionError("Docker must not be queried or removed while the launcher is alive")

    def unexpected_popen(*args, **kwargs):
        raise AssertionError("new Docker work must not start while the launcher is alive")

    monkeypatch.setattr(subprocess, "run", unexpected_run)
    monkeypatch.setattr(subprocess, "Popen", unexpected_popen)

    with pytest.raises(EpisodeExecutionError, match="active or unresolved"):
        runner.run_shell("true", timeout_s=1)

    assert marker.exists()


def test_public_resource_recovery_reports_no_orphan_without_docker_io(
    tmp_path, monkeypatch,
):
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )

    def unexpected_run(*args, **kwargs):
        raise AssertionError("no marker must require no Docker command")

    monkeypatch.setattr(subprocess, "run", unexpected_run)
    assert runner.recover_orphaned_resources() == "no_orphan"


def test_public_resource_recovery_waits_for_live_launcher(tmp_path, monkeypatch):
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )
    marker, *_ = _write_stale_runner_marker(runner)
    monkeypatch.setattr(runner, "_process_is_alive", lambda _pid: True)

    with pytest.raises(ActiveContainerRecoveryBusy):
        runner.recover_orphaned_resources()

    assert marker.exists()


def test_process_liveness_check_distinguishes_current_and_nonexistent_pid():
    assert SubprocessDockerRunner._process_is_alive(os.getpid())
    assert not SubprocessDockerRunner._process_is_alive(2**31 - 1)


def test_process_liveness_check_recognizes_a_waited_child_as_exited():
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    child.wait(timeout=5)

    assert not SubprocessDockerRunner._process_is_alive(child.pid)


def test_unconfirmed_orphan_removal_keeps_marker_and_blocks_new_action(tmp_path, monkeypatch):
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )
    marker, _container_name, invocation_id, workspace_sha256 = _write_stale_runner_marker(runner)
    monkeypatch.setattr(runner, "_process_is_alive", lambda _pid: False)
    commands: list[list[str]] = []

    def fake_run(argv, **kwargs):
        commands.append(argv)
        if argv[1] == "inspect":
            labels = {
                "com.vulnagent.managed": "episode-runner-v1",
                "com.vulnagent.image-reference": runner.image,
                "com.vulnagent.workspace-sha256": workspace_sha256,
                "com.vulnagent.invocation-id": invocation_id,
            }
            return subprocess.CompletedProcess(argv, 0, json.dumps(labels), "")
        return subprocess.CompletedProcess(argv, 1, "", "permission denied")

    def unexpected_popen(*args, **kwargs):
        raise AssertionError("new Docker work must not start before orphan removal is confirmed")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(subprocess, "Popen", unexpected_popen)

    with pytest.raises(EpisodeExecutionError, match="removal was not confirmed"):
        runner.run_shell("true", timeout_s=1)

    assert [command[1] for command in commands] == ["inspect", "rm"]
    assert marker.exists()


def test_absent_container_clears_stale_marker_before_new_launch(tmp_path, monkeypatch):
    class CompletedProcess:
        returncode = 0
        stdout = io.BytesIO(b"ok")
        stderr = io.BytesIO()

        def wait(self, timeout=None):
            return self.returncode

        def poll(self):
            return self.returncode

    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )
    marker, old_name, _invocation_id, _workspace_sha256 = _write_stale_runner_marker(runner)
    monkeypatch.setattr(runner, "_process_is_alive", lambda _pid: False)
    inspected: list[str] = []
    launched: list[str] = []

    def fake_run(argv, **kwargs):
        inspected.append(argv[-1])
        return subprocess.CompletedProcess(argv, 1, "", "Error: No such object: " + old_name)

    def fake_popen(argv, **kwargs):
        assert not json.loads(marker.read_text(encoding="utf-8"))["container_name"] == old_name
        launched.append(argv[argv.index("--name") + 1])
        return CompletedProcess()

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    result = runner.run_shell("true", timeout_s=1)

    assert result.returncode == 0
    assert inspected == [old_name]
    assert len(launched) == 1
    assert not marker.exists()


def test_docker_inspection_failure_preserves_marker_and_blocks_launch(tmp_path, monkeypatch):
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )
    marker, _container_name, _invocation_id, _workspace_sha256 = _write_stale_runner_marker(runner)
    monkeypatch.setattr(runner, "_process_is_alive", lambda _pid: False)

    def unavailable_docker(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 1, "", "Docker daemon unavailable")

    def unexpected_popen(*args, **kwargs):
        raise AssertionError("new Docker work must not start when orphan state is unknown")

    monkeypatch.setattr(subprocess, "run", unavailable_docker)
    monkeypatch.setattr(subprocess, "Popen", unexpected_popen)

    with pytest.raises(EpisodeExecutionError, match="could not verify"):
        runner.run_shell("true", timeout_s=1)

    assert marker.exists()


def test_runner_spools_complete_output_and_binds_it_to_formal_operation(
    tmp_path, monkeypatch,
):
    class OutputProcess:
        def __init__(self):
            self.returncode = 0
            self.stdout = io.BytesIO(b"stdout payload\n")
            self.stderr = io.BytesIO(b"stderr payload\n")

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            return self.returncode

    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: OutputProcess())
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )

    with bind_research_operation("op-output-spool") as capture:
        result = runner.run_shell("printf output", timeout_s=1)

    assert result.stdout == "stdout payload\n"
    assert result.stderr == "stderr payload\n"
    output_dir = tmp_path / result.output_manifest_artifact
    assert (tmp_path / result.stdout_artifact).read_bytes() == b"stdout payload\n"
    assert (tmp_path / result.stderr_artifact).read_bytes() == b"stderr payload\n"
    original_manifest_bytes = output_dir.read_bytes()
    manifest = json.loads(original_manifest_bytes)
    assert manifest["schema"] == "vulnagent-runner-output/1"
    assert manifest["status"] == "completed"
    assert manifest["streams"]["stdout"]["sha256"] == result.stdout_sha256
    assert manifest["streams"]["stderr"]["sha256"] == result.stderr_sha256
    call = capture.snapshot()["calls"][0]
    assert call["output"]["manifest_artifact"] == result.output_manifest_artifact
    assert call["output"]["complete"] is True
    from vulnagent.automation.discovery import _runner_output_artifacts

    manifest_path, output_refs = _runner_output_artifacts(
        tmp_path, result.output_manifest_artifact,
    )
    assert manifest_path == output_dir
    assert {item["role"] for item in output_refs} == {
        "runner_stdout", "runner_stderr", "runner_output_manifest",
    }
    evidence = SimpleNamespace(
        evidence_id="runner-output-test",
        task_id="task-output-test",
        artifact_path=None,
        data={"artifact_file_refs": output_refs},
    )
    assert validate_evidence_artifact_identities([evidence]) == []
    manifest["streams"]["stdout"]["sha256"] = "0" * 64
    output_dir.write_text(json.dumps(manifest), encoding="utf-8")
    manifest_ref = next(
        item for item in output_refs if item["role"] == "runner_output_manifest"
    )
    manifest_ref["sha256"] = episode_runner_module.hashlib.sha256(
        output_dir.read_bytes(),
    ).hexdigest()
    assert validate_evidence_artifact_identities([evidence]) == [
        "evidence_artifact:runner-output-test:runner_output_manifest:inventory_invalid",
    ]
    output_dir.write_bytes(original_manifest_bytes)
    manifest_ref["sha256"] = episode_runner_module.hashlib.sha256(
        original_manifest_bytes,
    ).hexdigest()
    (tmp_path / result.stdout_artifact).write_bytes(b"tampered output\n")
    assert "evidence_artifact:runner-output-test:runner_output_manifest:inventory_invalid" in (
        validate_evidence_artifact_identities([evidence])
    )
    assert runner.checkpoint_identity()["output_bytes_per_workspace"] == (
        episode_runner_module.MAX_RUNNER_OUTPUT_BYTES_PER_WORKSPACE
    )


def test_runner_exports_stopped_container_artifacts_with_bounded_identity(
    tmp_path, monkeypatch,
):
    class OutputProcess:
        def __init__(self):
            self.returncode = 0
            self.stdout = io.BytesIO(b"build complete\n")
            self.stderr = io.BytesIO()

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            return self.returncode

        def terminate(self):
            self.returncode = 0

        def kill(self):
            self.returncode = -9

    launched: list[list[str]] = []
    completed: list[list[str]] = []

    def fake_popen(argv, **kwargs):
        launched.append(argv)
        return OutputProcess()

    def fake_run(argv, **kwargs):
        completed.append(argv)
        if argv[1] == "cp":
            destination = Path(argv[-1])
            destination.mkdir(parents=True)
            (destination / "CMakeCache.txt").write_bytes(b"cache bytes")
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(subprocess, "run", fake_run)
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )

    result = runner.run_shell_with_exports(
        "mkdir -p /workspace/build/cmbuild",
        {"/workspace/build": ".vulnagent-host-readback/build-v1"},
        timeout_s=30,
    )

    assert "--rm" not in launched[0]
    assert "VULNAGENT_EXPORT_PREFLIGHT_" in launched[0][-1]
    assert "du -sb" in launched[0][-1]
    assert (
        f"{runner._container_path(tmp_path / '.vulnagent-host-readback')}"
        ":/workspace/.vulnagent-host-readback:ro"
    ) in launched[0]
    assert (
        f"{runner._container_path(tmp_path / '.vulnagent-runner-logs')}"
        ":/workspace/.vulnagent-runner-logs:ro"
    ) in launched[0]
    assert (
        f"{runner._container_path(tmp_path / '.vulnagent-active-container.json')}"
        ":/workspace/.vulnagent-active-container.json:ro"
    ) in launched[0]
    assert [command[1] for command in completed] == ["cp", "rm"]
    assert result.returncode == 0
    assert result.workspace_exports == ({
        "container_path": "/workspace/build",
        "workspace_path": ".vulnagent-host-readback/build-v1",
        "sha256": episode_runner_module.hashlib.sha256(
            len(b"CMakeCache.txt").to_bytes(8, "big")
            + b"CMakeCache.txt"
            + len(b"cache bytes").to_bytes(8, "big")
            + episode_runner_module.hashlib.sha256(b"cache bytes").digest()
        ).hexdigest(),
        "bytes": len(b"cache bytes"),
        "file_count": 1,
    },)
    assert (tmp_path / ".vulnagent-host-readback/build-v1/CMakeCache.txt").read_bytes() == b"cache bytes"
    assert runner._active_container_name is None
    assert not (tmp_path / ".vulnagent-active-container.json").exists()


def test_cancellation_only_exports_are_not_copied_after_a_normal_action(
    tmp_path, monkeypatch,
):
    class OutputProcess:
        def __init__(self):
            self.returncode = 0
            self.stdout = io.BytesIO(b"round complete\n")
            self.stderr = io.BytesIO()

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            return self.returncode

        def terminate(self):
            self.returncode = 0

        def kill(self):
            self.returncode = -9

    completed: list[list[str]] = []

    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: OutputProcess())

    def fake_run(argv, **kwargs):
        completed.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )

    result = runner.run_shell_with_cancel_exports(
        "mkdir -p /workspace/crashes",
        {},
        {"/workspace/crashes": ".vulnagent-host-readback/cancelled/crashes"},
        timeout_s=30,
    )

    assert result.returncode == 0
    assert result.workspace_exports == ()
    assert [argv[1] for argv in completed] == ["rm"]
    assert runner._active_container_name is None
    assert not (tmp_path / ".vulnagent-active-container.json").exists()


def test_runner_discards_all_staged_exports_when_a_later_copy_fails(
    tmp_path, monkeypatch,
):
    class OutputProcess:
        def __init__(self):
            self.returncode = 0
            self.stdout = io.BytesIO()
            self.stderr = io.BytesIO()

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            return self.returncode

        def terminate(self):
            self.returncode = 0

        def kill(self):
            self.returncode = -9

    completed: list[list[str]] = []
    copy_count = 0

    def fake_popen(argv, **kwargs):
        return OutputProcess()

    def fake_run(argv, **kwargs):
        nonlocal copy_count
        completed.append(argv)
        if argv[1] == "cp":
            copy_count += 1
            partial = Path(argv[-1])
            partial.mkdir(parents=True)
            (partial / "partial.bin").write_bytes(b"partial")
            return subprocess.CompletedProcess(
                argv, 1 if copy_count == 2 else 0, "", "synthetic copy failure",
            )
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(subprocess, "run", fake_run)
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )

    with pytest.raises(EpisodeExecutionError, match="artifact readback failed"):
        runner.run_shell_with_exports(
            "mkdir -p /workspace/build /workspace/rounds",
            {
                "/workspace/build": ".vulnagent-host-readback/build-v1",
                "/workspace/rounds": ".vulnagent-host-readback/rounds-v1",
            },
            timeout_s=30,
        )

    readback = tmp_path / ".vulnagent-host-readback"
    assert list(readback.iterdir()) == []
    assert [command[1] for command in completed] == ["cp", "cp", "rm"]
    assert runner._active_container_name is None
    assert not (tmp_path / ".vulnagent-active-container.json").exists()


def test_runner_recovers_interrupted_export_publish_under_owned_marker(
    tmp_path, monkeypatch,
):
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )
    current_id = "f" * 32
    interrupted_id = "a" * 32
    runner._write_active_container_marker(
        f"vulnagent-episode-{current_id}",
        workspace_sha256=runner._workspace_identity_sha256(),
        invocation_id=current_id,
    )

    readback = tmp_path / ".vulnagent-host-readback"
    readback.mkdir()
    stage = readback / f".vulnagent-export-stage-{interrupted_id}-deadbeef"
    stage.mkdir()
    staged_item = stage / "item-00"
    staged_item.mkdir()
    (staged_item / "first.bin").write_bytes(b"first staged file")
    (staged_item / "second.bin").write_bytes(b"second staged file")
    pre_manifest_stage = readback / (
        f".vulnagent-export-stage-{'c' * 32}-deadbeef"
    )
    pre_manifest_stage.mkdir()
    (pre_manifest_stage / "item-00").write_bytes(b"partial docker cp")
    published_item = readback / "rounds-v1"
    published_item.mkdir()
    (published_item / "chunk.log").write_bytes(b"published before process exit")

    def item_record(index, source, destination, artifact_path):
        artifact = runner._describe_export(
            artifact_path,
            container_path=source,
            max_bytes=1024,
            max_files=16,
        )
        return {
            "container_path": source,
            "destination": destination,
            "staged_name": f"item-{index:02d}",
            "quarantine_name": f"recovery-item-{index:02d}",
            "sha256": artifact.sha256,
            "bytes": artifact.bytes,
            "file_count": artifact.file_count,
        }

    manifest = stage / episode_runner_module._RUNNER_EXPORT_TRANSACTION_MANIFEST
    runner._write_output_manifest(manifest, {
        "schema": "runner-export-transaction/1",
        "invocation_id": interrupted_id,
        "phase": "publishing",
        "items": [
            item_record(0, "/workspace/build", ".vulnagent-host-readback/build-v1", staged_item),
            item_record(1, "/workspace/rounds", ".vulnagent-host-readback/rounds-v1", published_item),
        ],
    })

    rename = os.rename
    interrupted = False

    def rename_then_interrupt(source, destination):
        nonlocal interrupted
        rename(source, destination)
        if not interrupted and Path(source) == published_item:
            interrupted = True
            raise OSError("synthetic process interruption after rollback rename")

    monkeypatch.setattr(episode_runner_module.os, "rename", rename_then_interrupt)
    with pytest.raises(EpisodeExecutionError, match="could not be safely reconciled"):
        runner._recover_stale_export_staging(current_id)
    assert interrupted
    assert not published_item.exists()
    assert (stage / "recovery-item-01/chunk.log").read_bytes() == (
        b"published before process exit"
    )
    # Model another process exit during the bottom-up removal of an already
    # verified staged directory. The rolling_back receipt must allow safe,
    # idempotent cleanup after the directory's original digest has changed.
    (staged_item / "first.bin").unlink()

    monkeypatch.setattr(episode_runner_module.os, "rename", rename)
    assert runner._recover_stale_export_staging(current_id) == 2
    assert list(readback.iterdir()) == []
    assert (tmp_path / ".vulnagent-active-container.json").exists()
    runner._clear_active_container_marker(f"vulnagent-episode-{current_id}")


def test_runner_refuses_to_reconcile_export_with_changed_published_bytes(tmp_path):
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )
    current_id = "e" * 32
    interrupted_id = "b" * 32
    runner._write_active_container_marker(
        f"vulnagent-episode-{current_id}",
        workspace_sha256=runner._workspace_identity_sha256(),
        invocation_id=current_id,
    )
    readback = tmp_path / ".vulnagent-host-readback"
    readback.mkdir()
    stage = readback / f".vulnagent-export-stage-{interrupted_id}-cafebabe"
    stage.mkdir()
    destination = readback / "build-v1"
    destination.mkdir()
    (destination / "binary").write_bytes(b"changed bytes")
    expected = tmp_path / "expected-build"
    expected.mkdir()
    (expected / "binary").write_bytes(b"original bytes")
    artifact = runner._describe_export(
        expected,
        container_path="/workspace/build",
        max_bytes=1024,
        max_files=16,
    )
    runner._write_output_manifest(
        stage / episode_runner_module._RUNNER_EXPORT_TRANSACTION_MANIFEST,
        {
            "schema": "runner-export-transaction/1",
            "invocation_id": interrupted_id,
            "phase": "publishing",
            "items": [{
                "container_path": "/workspace/build",
                "destination": ".vulnagent-host-readback/build-v1",
                "staged_name": "item-00",
                "quarantine_name": "recovery-item-00",
                "sha256": artifact.sha256,
                "bytes": artifact.bytes,
                "file_count": artifact.file_count,
            }],
        },
    )

    with pytest.raises(EpisodeExecutionError, match="could not be safely reconciled"):
        runner._recover_stale_export_staging(current_id)

    assert (destination / "binary").read_bytes() == b"changed bytes"
    assert stage.is_dir()
    assert (tmp_path / ".vulnagent-active-container.json").exists()
    runner._clear_active_container_marker(f"vulnagent-episode-{current_id}")


def test_runner_rejects_export_paths_outside_task_workspace(tmp_path, monkeypatch):
    launched = False

    def unexpected_popen(*args, **kwargs):
        nonlocal launched
        launched = True
        raise AssertionError("invalid export paths must be rejected before Docker")

    monkeypatch.setattr(subprocess, "Popen", unexpected_popen)
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )

    with pytest.raises(ValueError, match="below /workspace"):
        runner.run_shell_with_exports(
            "true", {"/etc/passwd": ".vulnagent-host-readback/passwd"},
        )

    assert not launched


@pytest.mark.parametrize(
    ("exports", "message"),
    [
        ({}, "non-empty path mapping"),
        ({"/workspace/build\x00escape": ".vulnagent-host-readback/build"}, "NUL"),
        ({"/workspace/build": ".vulnagent-host-readback/build\x00escape"}, "NUL"),
        (
            {
                "/workspace/build": ".vulnagent-host-readback/build",
                "/workspace/build/logs": ".vulnagent-host-readback/build/logs",
            },
            "non-overlapping",
        ),
    ],
)
def test_runner_rejects_ambiguous_or_unrepresentable_export_paths(
    tmp_path, monkeypatch, exports, message,
):
    launched = False

    def unexpected_popen(*args, **kwargs):
        nonlocal launched
        launched = True
        raise AssertionError("invalid export paths must be rejected before Docker")

    monkeypatch.setattr(subprocess, "Popen", unexpected_popen)
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )

    with pytest.raises(ValueError, match=message):
        runner.run_shell_with_exports("true", exports)

    assert not launched


def test_runner_fails_closed_when_workspace_export_quota_is_exhausted(
    tmp_path, monkeypatch,
):
    readback = tmp_path / ".vulnagent-host-readback"
    readback.mkdir()
    (readback / "prior.bin").write_bytes(b"1234")
    monkeypatch.setattr(
        episode_runner_module,
        "MAX_RUNNER_EXPORT_BYTES_PER_WORKSPACE",
        3,
    )
    launched = False

    def unexpected_popen(*args, **kwargs):
        nonlocal launched
        launched = True
        raise AssertionError("workspace quota rejection must occur before launch")

    monkeypatch.setattr(subprocess, "Popen", unexpected_popen)
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )

    with pytest.raises(EpisodeExecutionError, match="workspace quota"):
        runner.run_shell_with_exports(
            "true", {"/workspace/build": ".vulnagent-host-readback/build"},
        )

    assert not launched


def test_runner_stops_and_preserves_bounded_prefix_when_output_exceeds_limit(
    tmp_path, monkeypatch,
):
    class OversizedProcess:
        def __init__(self):
            self.returncode = 0
            self.stdout = io.BytesIO(b"0123456789")
            self.stderr = io.BytesIO()

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            return self.returncode

        def terminate(self):
            self.returncode = -15

        def kill(self):
            self.returncode = -9

    monkeypatch.setattr(
        episode_runner_module, "MAX_RUNNER_OUTPUT_BYTES_PER_STREAM", 4,
    )
    monkeypatch.setattr(
        episode_runner_module, "MAX_RUNNER_OUTPUT_BYTES_PER_WORKSPACE", 16_384,
    )
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: OversizedProcess())
    removed: list[list[str]] = []

    def fake_run(argv, **kwargs):
        removed.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )

    with bind_research_operation("op-output-limit") as capture:
        with pytest.raises(EpisodeExecutionError) as exc:
            runner.run_shell("yes output", timeout_s=1)

    assert exc.value.failure_kind == RunVerdict.OUTPUT_LIMIT
    manifest_path = exc.value.output_manifest_path
    assert manifest_path is not None
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "output_limit_exceeded"
    assert manifest["streams"]["stdout"]["bytes_seen"] == 10
    assert manifest["streams"]["stdout"]["bytes_stored"] == 4
    assert manifest["streams"]["stdout"]["truncated"] is True
    assert (manifest_path.parent / "stdout.bin").read_bytes() == b"0123"
    assert removed and removed[0][1:3] == ["rm", "--force"]
    call = capture.snapshot()["calls"][0]
    assert call["output"]["complete"] is False
    assert call["output"]["stdout_stored_bytes"] == 4


def test_runner_marks_closed_pipe_read_error_as_capture_failure(tmp_path, monkeypatch):
    class BrokenPipe:
        def read(self, _size):
            raise ValueError("I/O operation on closed file")

        def close(self):
            return None

    class CompletedProcess:
        returncode = 0
        stdout = BrokenPipe()
        stderr = io.BytesIO()

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            return self.returncode

    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: CompletedProcess())
    monkeypatch.setattr(
        subprocess, "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, "", ""),
    )
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )

    with bind_research_operation("op-output-read-error") as capture:
        with pytest.raises(EpisodeExecutionError) as exc:
            runner.run_shell("emit output", timeout_s=1)

    assert exc.value.failure_kind == RunVerdict.ENV_FAILURE
    assert exc.value.output_manifest_path is not None
    manifest = json.loads(exc.value.output_manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "capture_failed"
    assert manifest["streams"]["stdout"]["capture_error"] == "ValueError"
    assert capture.snapshot()["calls"][0]["output"]["complete"] is False


def test_runner_workspace_output_quota_blocks_launch(tmp_path, monkeypatch):
    log_root = tmp_path / episode_runner_module._RUNNER_OUTPUT_DIRECTORY
    oversized = log_root / "old-run" / "stdout.bin"
    oversized.parent.mkdir(parents=True)
    oversized.write_bytes(b"x" * 1024)
    monkeypatch.setattr(
        episode_runner_module, "MAX_RUNNER_OUTPUT_BYTES_PER_WORKSPACE", 1024,
    )
    launched = False

    def unexpected_popen(*args, **kwargs):
        nonlocal launched
        launched = True
        raise AssertionError("Docker must not launch after output quota is exhausted")

    monkeypatch.setattr(subprocess, "Popen", unexpected_popen)
    runner = SubprocessDockerRunner(
        host_workspace=tmp_path, image="research-base:test", docker_bin="docker",
    )

    with pytest.raises(EpisodeExecutionError, match="quota is exhausted"):
        runner.run_shell("true", timeout_s=1)

    assert not launched


def test_single_file_export_identity_survives_host_staging_rename(tmp_path):
    staged = tmp_path / "item-00"
    published = tmp_path / "chunk_1.log"
    content = b"completed fuzz chunk log\n"
    staged.write_bytes(content)
    published.write_bytes(content)

    staged_identity = episode_runner_module.describe_workspace_artifact(
        staged,
        container_path="/workspace/rounds/chunk_1.log",
        max_bytes=1024,
        max_files=4,
    )
    published_identity = episode_runner_module.describe_workspace_artifact(
        published,
        container_path="/workspace/rounds/chunk_1.log",
        max_bytes=1024,
        max_files=4,
    )

    assert staged_identity.sha256 == published_identity.sha256
    assert staged_identity.bytes == published_identity.bytes == len(content)
    assert staged_identity.file_count == published_identity.file_count == 1
