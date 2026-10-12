"""WSL2/Docker kernel backend (development environment, section 7.1/7.5).

This backend drives the research-base container through the docker CLI on
the Windows host. M0 delivers the command construction layer (fully unit
tested without a daemon); the container supervisor (kernel_supervisor.py)
implements the persistent IPython kernel inside the image.
"""

from __future__ import annotations

import shlex
from pathlib import Path

from ...contracts.common import ContractModel
from ..backend import KernelObservation


class DockerRunSpec(ContractModel):
    """Fully constructed docker run command pieces (for audit/replay)."""

    image: str
    task_id: str
    container_name: str
    workspace_mount: str
    network: str = "none"
    memory_limit: str = "4g"
    cpus: float = 2.0
    pids_limit: int = 512


class WslDockerBackend:
    """Command-layer WSL2/Docker backend (no daemon required to test)."""

    def __init__(self, docker_bin: str = "docker", image: str = "research-base:m0") -> None:
        self.docker_bin = docker_bin
        self.image = image
        self._container_name: str | None = None

    def build_run_argv(self, spec: DockerRunSpec) -> list[str]:
        """Return the exact docker run argv for this session."""
        return [
            self.docker_bin,
            "run",
            "-d",
            "--name",
            spec.container_name,
            "--network",
            spec.network,
            "--read-only",
            "--tmpfs",
            "/tmp:rw,size=512m",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            str(spec.pids_limit),
            "--ulimit",
            "core=0",
            "-m",
            spec.memory_limit,
            "--cpus",
            str(spec.cpus),
            "-v",
            spec.workspace_mount,
            spec.image,
            "/opt/vatools/kernel_supervisor.py",
        ]

    async def start(self, task_id: str, workspace_root: str, image: str = "") -> str:
        image = image or self.image
        container = f"va-{task_id}"
        self._container_name = container
        spec = DockerRunSpec(
            image=image,
            task_id=task_id,
            container_name=container,
            workspace_mount=f"{Path(workspace_root).as_posix()}:/workspace",
        )
        self._last_argv = self.build_run_argv(spec)
        return container

    async def exec_python(self, code: str, timeout: float) -> KernelObservation:
        raise NotImplementedError("M0: exec via docker exec once container runs")

    async def exec_shell(self, command: str, timeout: float, cwd: str) -> KernelObservation:
        raise NotImplementedError("M0: exec via docker exec once container runs")

    async def close(self, reason: str) -> KernelObservation:
        raise NotImplementedError("M0: container teardown with M1")

    @property
    def last_argv(self) -> list[str] | None:
        """Return the most recently constructed argv (test hook)."""
        return getattr(self, "_last_argv", None)
