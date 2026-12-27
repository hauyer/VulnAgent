"""WP4: simple patch-contrast interface (fixed input, fixed build identity).

Runs one fixed input against the vulnerable build and the fixed build,
records the *behavior difference of this input in this verification* and
never overclaims "formally fixed" from a finite sample (dev doc WP4).

The build identity is the sha256 of the source file + compiler + flags, so
a contrast result is tied to an exact build — re-running on different
source proves nothing about this record.
"""

from __future__ import annotations

import hashlib
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vulnagent.contracts.common import ContractModel


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


def file_sha256(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def build_identity(source: Path, compiler: str, flags: list[str]) -> str:
    """Deterministic build identity: source hash + toolchain + flags."""
    payload = "\n".join(
        [
            file_sha256(source),
            compiler,
            " ".join(flags),
        ]
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


class PatchContrastReport(ContractModel):
    """Behavior difference of ONE fixed input across two builds."""

    input_name: str
    input_sha256: str
    build_vuln_sha: str
    build_fixed_sha: str
    vuln_exit_code: int | None = None
    vuln_crash_sig: str = ""
    vuln_stderr_head: str = ""
    fixed_exit_code: int | None = None
    fixed_crash_sig: str = ""
    fixed_stderr_head: str = ""
    observed_difference: list[str] = field(default_factory=list)

    @property
    def bounded_verdict(self) -> str:
        """The honest one-line verdict for report packs."""
        if self.vuln_crash_sig and not self.fixed_crash_sig:
            return (
                "crash reproduced on vulnerable build, absent on fixed "
                "build — for THIS input and THESE builds only"
            )
        if self.vuln_crash_sig and self.fixed_crash_sig:
            return (
                "crash present on BOTH builds — contrast does not show a fix "
                "for this input"
            )
        if not self.vuln_crash_sig:
            return "no crash on vulnerable build — input did not trigger"
        return "behavior differs (no crash on fixed build)"


@dataclass(slots=True)
class PatchContrastRunner:
    """Compile-and-run one input against vulnerable and fixed sources.

    ``docker_image`` (e.g. ``research-base:m1``) is REQUIRED: the caller owns
    the image choice, so this module never contributes a third "default image"
    path next to the guarded Docker execution adapters.  A string runs the whole
    compile-and-run inside that container with the work dir mounted at
    ``/work`` — the path used by the course CVE-repro experiments.  ``None``
    explicitly selects the host toolchain.
    """

    docker_image: str | None
    compiler: str = "clang"
    flags: list[str] = field(
        default_factory=lambda: ["-g", "-fsanitize=address", "-O1"]
    )
    timeout_s: float = 30.0
    work_dir: Path | None = None  # None -> temp dir

    def run(
        self,
        source_vuln: Path,
        source_fixed: Path,
        *,
        input_data: bytes,
        input_name: str = "input.bin",
        argv_extra: list[str] = (),
    ) -> PatchContrastReport:
        import shutil

        work = Path(self.work_dir or tempfile.mkdtemp(prefix="wp4-contrast-"))
        work.mkdir(parents=True, exist_ok=True)
        vuln_copy = work / "vuln.c"
        fixed_copy = work / "fixed.c"
        shutil.copy2(source_vuln, vuln_copy)
        shutil.copy2(source_fixed, fixed_copy)
        input_path = work / input_name
        input_path.write_bytes(input_data)

        def _run_one(src_name: str, label: str):
            src = work / src_name
            identity = build_identity(src, self.compiler, self.flags)
            if self.docker_image:
                compile_argv = [
                    "docker", "run", "--rm",
                    "--entrypoint", self.compiler,
                    "-v", f"{work.as_posix()}:/work",
                    "-w", "/work",
                    self.docker_image,
                    *self.flags, f"/work/{src_name}", "-o", f"/work/{label}",
                ]
                run_argv = [
                    "docker", "run", "--rm",
                    "--entrypoint", f"/work/{label}",
                    "-v", f"{work.as_posix()}:/work",
                    "-w", "/work",
                    self.docker_image,
                    *argv_extra, f"/work/{input_name}",
                ]
            else:
                compile_argv = [self.compiler, *self.flags, str(src), "-o", str(work / label)]
                run_argv = [str(work / label), *argv_extra, str(input_path)]
            subprocess.run(compile_argv, check=True, capture_output=True, timeout=self.timeout_s)
            try:
                proc = subprocess.run(run_argv, capture_output=True, timeout=self.timeout_s)
            except subprocess.TimeoutExpired:
                return identity, None, "timeout", "timeout"
            stderr = proc.stderr.decode("utf-8", errors="replace")
            return identity, proc.returncode, _crash_sig(stderr), stderr[:600]

        vuln_id, vuln_rc, vuln_sig, vuln_err = _run_one("vuln.c", "vuln")
        fixed_id, fixed_rc, fixed_sig, fixed_err = _run_one("fixed.c", "fixed")

        difference: list[str] = []
        if vuln_sig and not fixed_sig:
            difference.append("crash removed by the fixed build")
        if vuln_sig and fixed_sig:
            difference.append("crash still present on the fixed build")
        if not vuln_sig:
            difference.append("input did not trigger on the vulnerable build")

        return PatchContrastReport(
            input_name=input_name,
            input_sha256=_sha256_bytes(input_data),
            build_vuln_sha=vuln_id,
            build_fixed_sha=fixed_id,
            vuln_exit_code=vuln_rc,
            vuln_crash_sig=vuln_sig,
            vuln_stderr_head=vuln_err,
            fixed_exit_code=fixed_rc,
            fixed_crash_sig=fixed_sig,
            fixed_stderr_head=fixed_err,
            observed_difference=difference,
        )


def _crash_sig(stderr: str) -> str:
    from vulnagent.harness.run_manifest import stack_signature

    return stack_signature(stderr) or ""


__all__ = [
    "PatchContrastReport",
    "PatchContrastRunner",
    "build_identity",
    "file_sha256",
]
