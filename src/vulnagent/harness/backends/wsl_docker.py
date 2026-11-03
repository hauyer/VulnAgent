"""WSL2/Docker kernel backend (development environment, section 7.1/7.5).

Drives the research-base container through the docker CLI on the Windows
host. M0 delivered the command-construction layer (unit-tested without a
daemon); WP3 completes the execution layer — real ``docker run``,
``docker exec`` with guardrails, hard timeout kill, container teardown and
failure classification.  Everything that touches the daemon degrades to an
explicit failure rather than a silent pass (fail-closed).
"""

from __future__ import annotations

import asyncio
import re
import shlex
from pathlib import Path
from typing import Any

from ...contracts.common import ContractModel
from ..aci import AciGuard
from ..backend import KernelObservation
from ..images import DEFAULT_RESEARCH_IMAGE, require_image_available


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


_FAILURE_CLASS_RE: tuple[tuple[str, str], ...] = (
    ("container", r"cannot connect to the Docker daemon|No such container|is not running"),
    ("build", r"cc1: error|collect2: error|undefined reference|fatal error: .*: No such file"),
    ("instrumentation", r"llvm-cov|coverage instrumentation|sancov"),
    ("target", r"AddressSanitizer|runtime error:|UndefinedBehaviorSanitizer|==ERROR:|core dumped"),
    ("harness", r"harness error|aci_python|Traceback \(most recent call last\)"),
)


def classify_failure(stderr: str, status: str) -> str:
    """Classify a failed run into build/harness/instrumentation/target/
    container buckets (WP3).  ``ok``/``timeout``/``killed`` pass through.
    """
    if status in {"ok", "running", "timeout", "killed"}:
        return status
    if status != "error":
        return "unknown"
    for bucket, pattern in _FAILURE_CLASS_RE:
        if re.search(pattern, stderr, re.IGNORECASE):
            return bucket
    return "target_unknown"


class WslDockerBackend:
    """WSL2/Docker backend: command layer (M0) + execution layer (WP3)."""

    def __init__(
        self,
        docker_bin: str = "docker",
        image: str = DEFAULT_RESEARCH_IMAGE,
        exec_timeout_s: float = 60.0,
    ) -> None:
        self.docker_bin = docker_bin
        self.image = image
        self.exec_timeout_s = exec_timeout_s
        self._container_name: str | None = None
        self._guard = AciGuard()
        self._last_argv: list[str] | None = None

    # -- command layer -----------------------------------------------------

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

    # -- execution layer (WP3) ---------------------------------------------

    async def _run_process(
        self,
        argv: list[str],
        *,
        stdin: str | None = None,
        timeout: float | None = None,
    ) -> KernelObservation:
        """Run one docker CLI command with hard timeout; timeout kills the
        container (strong stop) instead of leaking it."""
        timeout = timeout or self.exec_timeout_s
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE if stdin is not None else None,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(stdin.encode("utf-8") if stdin is not None else None),
                    timeout=timeout,
                )
            except asyncio.TimeoutError:
                await self._kill_container()
                return KernelObservation(
                    status="timeout",
                    stdout="",
                    stderr="killed by hard timeout (docker kill)",
                    killed_by_policy=True,
                    metadata={"failure_class": "timeout"},
                )
        except FileNotFoundError:
            return KernelObservation(
                status="error",
                stderr=f"docker binary not found: {self.docker_bin}",
                metadata={"failure_class": "container"},
            )
        text_out = stdout.decode("utf-8", errors="replace")
        text_err = stderr.decode("utf-8", errors="replace")
        status = "ok" if proc.returncode == 0 else "error"
        return KernelObservation(
            status=status,
            stdout=text_out,
            stderr=text_err,
            returncode=proc.returncode,
            metadata={"failure_class": classify_failure(text_err, status)},
        )

    async def _kill_container(self) -> None:
        if not self._container_name:
            return
        for action in ("kill", "rm"):
            try:
                proc = await asyncio.create_subprocess_exec(
                    self.docker_bin, action, "-f", self._container_name,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                await asyncio.wait_for(proc.communicate(), timeout=15)
            except (FileNotFoundError, asyncio.TimeoutError):
                pass

    async def start(
        self,
        task_id: str,
        workspace_root: str,
        image: str = "",
        *,
        dry_run: bool = False,
    ) -> str:
        """Provision the container; return the session handle.

        ``dry_run=True`` only constructs the exact argv (M0 command-layer
        contract, testable without a daemon).  With ``dry_run=False`` the
        daemon is touched and failures surface explicitly (WP3).
        """
        image = image or self.image
        container = f"va-{task_id}"
        self._container_name = container
        spec = DockerRunSpec(
            image=image,
            task_id=task_id,
            container_name=container,
            workspace_mount=f"{Path(workspace_root).as_posix()}:/workspace",
        )
        argv = self.build_run_argv(spec)
        self._last_argv = argv
        if dry_run:
            return container
        # Fail-closed: the image must exist locally before the first docker call.
        await require_image_available(image, docker_bin=self.docker_bin)
        # Fail-closed: refuse to run when the container is already running.
        probe = await self._run_process(
            [self.docker_bin, "inspect", container], timeout=10
        )
        if probe.status == "ok":
            raise RuntimeError(
                f"container {container} already exists; refusing to shadow it"
            )
        result = await self._run_process(argv, timeout=120)
        if result.status != "ok":
            raise RuntimeError(
                f"docker run failed: {result.stderr[:400]} "
                f"(class={result.metadata.get('failure_class')})"
            )
        return container

    async def exec_python(
        self, code: str, timeout: float
    ) -> KernelObservation:
        if not self._container_name:
            return KernelObservation(
                status="error", stderr="backend not started", metadata={"failure_class": "harness"}
            )
        argv = [
            self.docker_bin, "exec", "-i", self._container_name,
            "python", "-c", code,
        ]
        return await self._run_process(argv, stdin=code, timeout=timeout)

    async def exec_shell(
        self, command: str, timeout: float, cwd: str
    ) -> KernelObservation:
        if not self._container_name:
            return KernelObservation(
                status="error", stderr="backend not started", metadata={"failure_class": "harness"}
            )
        decision = self._guard.vet(command)
        if not decision.allowed:
            return KernelObservation(
                status="error",
                stderr=f"aci deny: {decision.reason}",
                killed_by_policy=True,
                metadata={"failure_class": "policy_kill"},
            )
        argv = [
            self.docker_bin, "exec", self._container_name,
            "sh", "-c", f"cd {shlex.quote(cwd)} && {command}",
        ]
        return await self._run_process(argv, timeout=timeout)

    async def close(self, reason: str) -> KernelObservation:
        if not self._container_name:
            return KernelObservation(
                status="ok", stderr=f"close({reason}): no container started"
            )
        await self._kill_container()
        self._container_name = None
        return KernelObservation(
            status="ok", stdout=f"container torn down (reason={reason})"
        )

    @property
    def last_argv(self) -> list[str] | None:
        """Return the most recently constructed argv (test hook)."""
        return self._last_argv
