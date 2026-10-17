"""P0-6: container policy tests."""

from __future__ import annotations

from vulnagent.research.container_policy import DEFAULT_POLICY, validate_mounts


class TestContainerPolicy:
    def test_clean_mounts_pass(self) -> None:
        mounts = {"/snapshot/src": "/snapshot/src", "/run/output": "/run/output"}
        assert validate_mounts(DEFAULT_POLICY, mounts) == []

    def test_env_mount_denied(self) -> None:
        mounts = {"/repo/.env": "/app/.env"}
        v = validate_mounts(DEFAULT_POLICY, mounts)
        assert any(".env" in x for x in v)

    def test_answers_mount_denied(self) -> None:
        mounts = {"/data/answers": "/answers"}
        v = validate_mounts(DEFAULT_POLICY, mounts)
        assert any("answers" in x for x in v)

    def test_ssh_mount_denied(self) -> None:
        mounts = {"/home/user/.ssh": "/root/.ssh"}
        v = validate_mounts(DEFAULT_POLICY, mounts)
        assert v  # non-empty
