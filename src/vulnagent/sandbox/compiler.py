"""Local C/C++ compilation sandbox for authorized dynamic targets.

The compiler sandbox locates a real clang-cl toolchain, builds a libFuzzer
target with AddressSanitizer and prepares the Windows ASan runtime next to
the executable. A missing or unusable toolchain is reported as ``not_run``
with an explicit reason — never as a successful build or as "zero findings".
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .native_toolchain import (
    ASAN_DLL_NAME,
    CommandRunner,
    NativeToolchainUnavailable,
    subprocess_runner,
)

SANITIZER_FLAGS = ("-fsanitize=fuzzer,address",)

_LLVM_BIN_CANDIDATES = (
    Path(os.environ.get("VULNAGENT_CLANG_DIR", "")).expanduser(),
    Path("C:/Program Files/LLVM/bin"),
    Path("C:/Program Files (x86)/LLVM/bin"),
)

_ASAN_DLL_NAME = ASAN_DLL_NAME


@dataclass(frozen=True, slots=True)
class CompileResult:
    """Honest outcome of one compiler-sandbox build."""

    compiled: bool
    binary_path: str | None = None
    engine_version: str | None = None
    compile_command_hash: str | None = None
    reason: str | None = None
    stderr: str = ""


def locate_clang() -> Path | None:
    """Return the clang executable path or ``None`` when unavailable.

    The GNU driver (``clang``) is used instead of ``clang-cl`` because the
    Windows ``clang-cl`` build links ASan without effective instrumentation
    (verified locally: heap/stack checks are silently disabled), while the
    GNU driver's ``-fsanitize=address`` works correctly.
    """

    # 1. Explicit environment override.
    env_path = os.environ.get("VULNAGENT_CLANG")
    if env_path and Path(env_path).is_file():
        return Path(env_path)

    # 2. Well-known install locations.
    for candidate in _LLVM_BIN_CANDIDATES:
        clang_exe = candidate / "clang.exe"
        if clang_exe.is_file():
            return clang_exe

    # 3. PATH lookup.
    found = shutil.which("clang")
    return Path(found) if found else None


def clang_version(clang: Path) -> str:
    """Read the clang version banner (engine_version fact)."""

    try:
        proc = subprocess.run(
            [str(clang), "--version"],
            capture_output=True,
            timeout=10,
            check=False,
        )
        first = (proc.stdout or b"").decode(errors="replace").splitlines()
        if first:
            return first[0].strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "unknown"


def compile_libfuzzer_target(
    source: Path,
    output_dir: Path,
    *,
    clang: Path | None = None,
    sanitizer: str = "address",
    opt_level: str = "-O0",
) -> CompileResult:
    """Compile a libFuzzer + sanitizer target for local authorized runs.

    DELIBERATE TRADE-OFF -- READ THIS BEFORE CHANGING THE DEFAULT.
    ``-O0`` is kept on purpose. It buys uniform, well-tested instrumentation at
    the cost of throughput. Measured on the 7z libarchive target (same corpus,
    ``-max_len=4096``, 60 s, no competing fuzz process): ``-O0`` 11.1k-11.5k
    exec/s vs ``-O1`` 12.1k exec/s, i.e. only +5~9%. That is below the 20%
    threshold needed to justify a different build profile, so the default must
    not be raised casually.

    The earlier note claiming that ``-O1`` "optimizes away the instrumented
    stack accesses so ASan reports nothing" was a FALSE NEGATIVE: the probe
    itself was eliminated by dead-code elimination. Re-measured with a probe
    that performs a real read-back, ``-O1`` still reports
    ``AddressSanitizer: heap-buffer-overflow``, and an ``-O1`` libFuzzer target
    still catches the crash. The ASan preflight probe in
    :mod:`vulnagent.sandbox.native_toolchain` therefore stays pinned to ``-O0``
    independently of any future default change here.

    Returns ``CompileResult(compiled=False, reason=...)`` when the toolchain
    is missing, the source is invalid, or the build fails.
    """

    resolved_clang = clang or locate_clang()
    if resolved_clang is None:
        return CompileResult(
            compiled=False,
            reason="clang toolchain unavailable; set VULNAGENT_CLANG or install LLVM",
        )

    source = Path(source).resolve()
    if not source.is_file():
        return CompileResult(
            compiled=False,
            reason=f"source not found: {source}",
        )

    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    binary = output_dir / "target.exe"
    sanitizer_flag = f"-fsanitize=fuzzer,{sanitizer}"
    command = [
        str(resolved_clang),
        sanitizer_flag,
        opt_level,
        str(source),
        "-o",
        str(binary),
    ]

    command_hash = hashlib.sha256(
        " ".join(command).encode("utf-8")
    ).hexdigest()[:16]

    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CompileResult(
            compiled=False,
            reason=f"compiler launch failed: {exc}",
            engine_version=clang_version(resolved_clang),
        )

    if proc.returncode != 0 or not binary.is_file():
        return CompileResult(
            compiled=False,
            reason="clang build failed",
            engine_version=clang_version(resolved_clang),
            stderr=(proc.stderr or b"").decode(errors="replace")[:4096],
        )

    staging_failure = _stage_or_fail(binary.parent, resolved_clang)
    if staging_failure is not None:
        return CompileResult(
            compiled=False,
            reason=f"{staging_failure.code}: {staging_failure.detail}",
            engine_version=clang_version(resolved_clang),
        )

    return CompileResult(
        compiled=True,
        binary_path=str(binary),
        engine_version=clang_version(resolved_clang),
        compile_command_hash=command_hash,
    )


def _stage_or_fail(
    build_dir: Path, clang: Path
) -> NativeToolchainUnavailable | None:
    """Stage the ASan runtime, returning the refusal instead of raising.

    A missing runtime DLL used to be a silent no-op; the compiled binary would
    then exit ``0xC0000135`` at runtime with no sanitizer report. Callers fold
    the returned refusal into ``CompileResult(compiled=False, reason=...)`` so
    the existing result contract stays intact while the degradation is visible.
    """

    try:
        _stage_asan_runtime(build_dir, clang)
    except NativeToolchainUnavailable as exc:
        return exc
    return None


def compile_fuzz_target(
    sources: list[Path],
    output_path: Path,
    *,
    clang: Path | None = None,
    flags: tuple[str, ...] = ("-fsanitize=fuzzer,address", "-g", "-O0"),
    timeout: float = 120,
) -> CompileResult:
    """Compile multiple C/C++ sources (library + generated harness) into one
    fuzz binary through the compiler sandbox.

    This is the controlled multi-source entry used by the fuzz layer; the
    fuzz layer itself never launches a compiler directly. Missing toolchain,
    missing sources, or a failed build return ``compiled=False`` with an
    explicit reason — never a silent success.

    Args:
        sources: target library sources plus the harness source file.
        output_path: exact output binary path.
        clang: explicit compiler executable; ``None`` resolves via
            :func:`locate_clang`.
        flags: compiler flags; default keeps the fuzzer+ASan instrumented
            build used by the fuzz harness pipeline. The default ``-O0`` is a
            deliberate trade-off -- see :func:`compile_libfuzzer_target` for the
            measured reason; do not raise it without re-running the A/B.
        timeout: compile wall-clock timeout in seconds, including fractions.
    """

    resolved_clang = clang or locate_clang()
    if resolved_clang is None:
        return CompileResult(
            compiled=False,
            reason="clang toolchain unavailable; set VULNAGENT_CLANG or install LLVM",
        )

    resolved_sources = [Path(s).resolve() for s in sources]
    missing = [str(s) for s in resolved_sources if not s.is_file()]
    if missing:
        return CompileResult(
            compiled=False,
            reason=f"sources not found: {', '.join(missing)}",
        )

    output_path = Path(output_path).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    command = [
        str(resolved_clang),
        *flags,
        *[str(s) for s in resolved_sources],
        "-o",
        str(output_path),
    ]
    command_hash = hashlib.sha256(
        " ".join(command).encode("utf-8")
    ).hexdigest()[:16]

    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CompileResult(
            compiled=False,
            reason=f"compiler launch failed: {exc}",
            engine_version=clang_version(resolved_clang),
        )

    if proc.returncode != 0 or not output_path.is_file():
        return CompileResult(
            compiled=False,
            reason="clang build failed",
            engine_version=clang_version(resolved_clang),
            stderr=(proc.stderr or b"").decode(errors="replace")[:4096],
        )

    staging_failure = _stage_or_fail(output_path.parent, resolved_clang)
    if staging_failure is not None:
        return CompileResult(
            compiled=False,
            reason=f"{staging_failure.code}: {staging_failure.detail}",
            engine_version=clang_version(resolved_clang),
        )

    return CompileResult(
        compiled=True,
        binary_path=str(output_path),
        engine_version=clang_version(resolved_clang),
        compile_command_hash=command_hash,
    )


def _stage_asan_runtime(
    build_dir: Path,
    clang: Path,
    *,
    command_runner: CommandRunner | None = None,
) -> Path:
    """Copy the Windows dynamic ASan runtime next to the executable.

    clang links ASan dynamically on Windows; the DLL must sit beside the
    binary or the process fails with STATUS_DLL_NOT_FOUND. The runtime
    directory comes from the compiler itself (``-print-runtime-dir``), never
    from a hard-coded ``lib/clang/<version>`` path. A missing DLL or a byte
    mismatch is an explicit refusal, never a silent success.
    """

    runner = command_runner or subprocess_runner
    result = runner([str(clang), "-print-runtime-dir"], 30.0)
    value = result.stdout.strip().splitlines()[0].strip() if result.stdout.strip() else ""
    if result.returncode != 0 or not value:
        raise NativeToolchainUnavailable(
            "asan_runtime_missing",
            "clang -print-runtime-dir did not return a resource directory",
            "Reinstall LLVM with the compiler-rt/ASan runtime components.",
        )
    runtime_dir = Path(value)
    dll = _find_asan_dll(runtime_dir)
    if dll is None:
        raise NativeToolchainUnavailable(
            "asan_runtime_missing",
            f"{_ASAN_DLL_NAME} not found under {runtime_dir}",
            "Reinstall LLVM 23 so lib\\clang\\<version>\\lib\\windows contains "
            "the dynamic ASan runtime.",
        )

    build_dir.mkdir(parents=True, exist_ok=True)
    target = build_dir / _ASAN_DLL_NAME
    try:
        shutil.copy2(dll, target)
    except OSError as exc:
        raise NativeToolchainUnavailable(
            "asan_runtime_stage_failed",
            f"could not copy {_ASAN_DLL_NAME}: {exc}",
            "Check write permissions on the build output directory.",
        )
    if _file_sha256(target) != _file_sha256(dll):
        raise NativeToolchainUnavailable(
            "asan_runtime_stage_failed",
            "staged ASan DLL bytes differ from the compiler runtime",
            "Check disk corruption and rebuild.",
        )
    return target


def _find_asan_dll(runtime_dir: Path) -> Path | None:
    for candidate in (
        runtime_dir / _ASAN_DLL_NAME,
        runtime_dir.parent / "windows" / _ASAN_DLL_NAME,
    ):
        if candidate.is_file():
            return candidate
    return None


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()
