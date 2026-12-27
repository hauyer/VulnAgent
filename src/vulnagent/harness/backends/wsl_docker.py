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
import json
import re
import shlex
import subprocess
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

#: Interpreter candidates probed inside the container, in preference order.
#: The research image ships ``python3`` only, so ``python`` is a legacy fallback.
_PYTHON_CANDIDATES: tuple[str, ...] = ("python3", "python")

#: Short probe budget; a probe must not consume the caller's execution timeout.
_PYTHON_PROBE_TIMEOUT_S: float = 10.0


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
        self._python_interpreter: str | None = None

    # -- command layer -----------------------------------------------------

    def build_run_argv(
        self, spec: DockerRunSpec, *, has_image_entrypoint: bool = True
    ) -> list[str]:
        """Return the exact docker run argv for this session.

        ``has_image_entrypoint`` mirrors the image's ``Config.Entrypoint``.
        When the image declares one (``research-base`` declares the kernel
        supervisor), the command must NOT be repeated after the image name:
        the ENTRYPOINT already runs it, and a duplicate turns into an
        ``unrecognized arguments`` exit 2.  Such entrypoints are driven over
        stdin instead, so ``-i`` keeps the pipe open and the container alive.
        Images without an ENTRYPOINT receive no extra command either; their
        own ``Cmd`` is what the image expects.
        """
        argv = [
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
        ]
        if has_image_entrypoint:
            argv.append("-i")
        argv += [
            "-v",
            spec.workspace_mount,
            spec.image,
        ]
        return argv

    def _image_entrypoint(self, image: str) -> tuple[str, ...]:
        """Return the image's ``Config.Entrypoint`` (empty tuple when unset).

        This is the single source of the "does the image own an entrypoint"
        decision; no image name is hardcoded anywhere in this backend.
        """
        completed = subprocess.run(
            [
                self.docker_bin,
                "image",
                "inspect",
                image,
                "--format",
                "{{json .Config.Entrypoint}}",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if completed.returncode != 0:
            raise RuntimeError(
                f"docker image inspect {image} failed: {completed.stderr[:400]}"
            )
        raw = completed.stdout.strip() or "null"
        data = json.loads(raw)
        if not data:
            return ()
        return tuple(str(item) for item in data)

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
        self._python_interpreter = None
        spec = DockerRunSpec(
            image=image,
            task_id=task_id,
            container_name=container,
            workspace_mount=f"{Path(workspace_root).as_posix()}:/workspace",
        )
        if dry_run:
            # No daemon: the command layer defaults to the research image
            # convention (image owns an ENTRYPOINT).
            argv = self.build_run_argv(spec)
            self._last_argv = argv
            return container
        # Fail-closed: the image must exist locally before the first docker call.
        await require_image_available(image, docker_bin=self.docker_bin)
        # The image config, not a hardcoded name, decides the run shape.
        has_entrypoint = bool(await asyncio.to_thread(self._image_entrypoint, image))
        argv = self.build_run_argv(spec, has_image_entrypoint=has_entrypoint)
        self._last_argv = argv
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

    async def _resolve_python(self) -> str | None:
        """Probe ``python3`` then ``python`` inside the container.

        Returns the first interpreter that executes, ``None`` when neither
        exists.  The result is cached for the container's lifetime.
        """
        if self._python_interpreter is not None:
            return self._python_interpreter
        if not self._container_name:
            return None
        for candidate in _PYTHON_CANDIDATES:
            probe = await self._run_process(
                [
                    self.docker_bin,
                    "exec",
                    self._container_name,
                    candidate,
                    "-c",
                    "print(1)",
                ],
                timeout=_PYTHON_PROBE_TIMEOUT_S,
            )
            if probe.status == "ok":
                self._python_interpreter = candidate
                return candidate
        return None

    async def exec_python(
        self, code: str, timeout: float
    ) -> KernelObservation:
        if not self._container_name:
            return KernelObservation(
                status="error", stderr="backend not started", metadata={"failure_class": "harness"}
            )
        interpreter = await self._resolve_python()
        if interpreter is None:
            return KernelObservation(
                status="error",
                stderr=(
                    "no python interpreter in container "
                    f"{self._container_name}: tried "
                    f"{', '.join(_PYTHON_CANDIDATES)}"
                ),
                returncode=127,
                metadata={"failure_class": "harness"},
            )
        argv = [
            self.docker_bin, "exec", "-i", self._container_name,
            interpreter, "-c", code,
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
