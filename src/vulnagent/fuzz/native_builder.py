"""Deterministic native build driver for a snapshotted campaign.

Compiles one translation unit per process (Windows argv limits make a
one-shot 134-file command unsafe), links the harness with the libFuzzer/ASan
runtime, stages the dynamic ASan DLL beside the binary, and refuses on the
first failed compile instead of producing a partially built target.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from vulnagent.sandbox.native_toolchain import (
    ASAN_DLL_NAME,
    CommandRunner,
    NativeToolchainStatus,
    subprocess_runner,
)

from .native_spec import NativeCampaignSpec, SourceSnapshot

_PER_COMMAND_TIMEOUT_S = 300.0
#: Optimization level for the campaign build itself (the fuzz target). The ASan
#: preflight probe deliberately does NOT follow this value; see
#: ``vulnagent.sandbox.native_toolchain`` where every probe is pinned to ``-O0``.
DEFAULT_OPT_LEVEL = "-O0"
_BASE_LINK_LIBS = (
    "-lbcrypt",
    "-lws2_32",
    "-lcrypt32",
    "-ladvapi32",
    "-luser32",
    "-lole32",
    "-lshell32",
)


class NativeBuildError(Exception):
    """Stable refusal for a failed native build."""

    def __init__(self, code: str, detail: str, log_tail: str = "") -> None:
        self.code = code
        self.detail = detail
        self.log_tail = log_tail
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True, slots=True)
class NativeBuildResult:
    compiled: bool
    binary_path: str
    build_command: str
    build_command_sha256: str
    build_log_path: str
    build_log_sha256: str
    compiled_units: int
    reused_prebuilt: bool
    toolchain_fingerprint: str
    #: Exact optimisation level used for the campaign build; ``not_applicable``
    #: for a reused prebuilt binary. Recorded in the run identity.
    optimization_level: str = "unknown"
    #: Semantic flag line (no include paths) recorded in identity and replay
    #: context, e.g. ``-fsanitize=fuzzer,address -g -O0 -fno-omit-frame-pointer``.
    forced_flags: str = ""


def build_native_campaign(
    spec: NativeCampaignSpec,
    snapshot: SourceSnapshot,
    run_root: Path,
    toolchain: NativeToolchainStatus,
    *,
    msvc_toolset_root: Path | None = None,
    command_runner: CommandRunner | None = None,
    optimization_level: str = DEFAULT_OPT_LEVEL,
) -> NativeBuildResult:
    """Build ``spec`` from ``snapshot`` or reuse an explicitly declared binary."""

    runner = command_runner or subprocess_runner
    build_dir = Path(run_root).resolve() / "build"
    log_path = build_dir / "build.log"

    if spec.prebuilt_binary is not None:
        if spec.prebuilt_binary_sha256 is None:
            raise NativeBuildError(
                "native_spec_invalid:prebuilt_binary",
                "prebuilt binary is missing its recorded sha256",
            )
        return NativeBuildResult(
            compiled=True,
            binary_path=str(spec.prebuilt_binary),
            build_command="prebuilt_binary_reused",
            build_command_sha256=hashlib.sha256(b"prebuilt_binary_reused").hexdigest(),
            build_log_path="",
            build_log_sha256="",
            compiled_units=0,
            reused_prebuilt=True,
            toolchain_fingerprint=toolchain.fingerprint,
            optimization_level="not_applicable",
            forced_flags="prebuilt_binary_reused",
        )

    msvc_root = msvc_toolset_root or _discover_msvc_root()
    if msvc_root is None:
        raise NativeBuildError(
            "msvc_toolset_missing",
            "no Visual Studio 2022 MSVC toolset directory found",
        )

    object_dir = build_dir / "obj"
    if object_dir.exists():
        shutil.rmtree(object_dir)
    object_dir.mkdir(parents=True, exist_ok=True)
    binary = build_dir / "bin" / spec.binary_name
    binary.parent.mkdir(parents=True, exist_ok=True)

    common = _common_flags(toolchain, msvc_root, optimization_level)
    log_lines: list[str] = []
    commands: list[list[str]] = []
    objects: list[Path] = []

    # Compile exactly the DECLARED translation units. ``source_dir`` also
    # contains every file copied along with the declared include directories
    # (libarchive ships ``libarchive/test/*.c``), which must not be built.
    library_sources = [
        snapshot.source_dir / path.relative_to(spec.source_root)
        for path in spec.source_files
    ]
    harness_sources = [snapshot.harness_dir / path.relative_to(spec.harness.directory)
                       for path in spec.harness.files]
    if not library_sources:
        raise NativeBuildError(
            "native_build_failed", "snapshot contains no C translation units"
        )

    for index, source in enumerate(library_sources + harness_sources):
        is_harness = source in harness_sources
        obj = object_dir / f"{index:03d}_{source.stem}.o"
        argv = [toolchain.clang_path, *common]
        if spec.config_header_path is not None:
            config = snapshot.config_header or spec.config_header_path
            if is_harness:
                argv.extend(["-include", _slash(config)])
            else:
                # archive_platform.h uses ``#include PLATFORM_CONFIG_H``, so the
                # macro value must expand to a quoted header name.
                argv.append(f'-DPLATFORM_CONFIG_H="{_slash(config)}"')
        argv.extend(_include_flags(snapshot.include_dirs))
        argv.extend(["-c", str(source), "-o", str(obj)])
        _run(runner, argv, log_lines, "native_build_failed")
        if not obj.is_file():
            raise NativeBuildError(
                "native_build_failed",
                f"compiler produced no object for {source.name}",
                _tail(log_lines),
            )
        commands.append(argv)
        objects.append(obj)

    link_argv = [toolchain.clang_path, *common]
    link_argv.extend(_lib_paths(toolchain, msvc_root))
    link_argv.extend(str(obj) for obj in objects)
    link_argv.extend(["-o", str(binary)])
    link_argv.extend(_BASE_LINK_LIBS)
    _run(runner, link_argv, log_lines, "native_build_failed")
    if not binary.is_file():
        raise NativeBuildError(
            "native_build_no_binary",
            "linker produced no executable",
            _tail(log_lines),
        )
    if not _is_instrumented(binary):
        raise NativeBuildError(
            "native_build_not_instrumented",
            "built binary contains no ASan instrumentation symbols",
            _tail(log_lines),
        )
    commands.append(link_argv)

    _stage_runtime(binary.parent, toolchain)

    log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    command_text = " && ".join(" ".join(argv) for argv in commands)
    return NativeBuildResult(
        compiled=True,
        binary_path=str(binary),
        build_command=command_text,
        build_command_sha256=hashlib.sha256(command_text.encode("utf-8")).hexdigest(),
        build_log_path=str(log_path),
        build_log_sha256=_file_sha256(log_path),
        compiled_units=len(library_sources) + len(harness_sources),
        reused_prebuilt=False,
        toolchain_fingerprint=toolchain.fingerprint,
        optimization_level=optimization_level,
        forced_flags=forced_flag_text(optimization_level),
    )


def forced_flag_text(optimization_level: str) -> str:
    """Return the semantic build-flag line recorded in the run identity.

    Include/library search paths are deliberately excluded: they are
    machine-local and belong to the build log, while this line must stay
    comparable across runs and be reproducible in a replay context.
    """

    return (
        "-fsanitize=fuzzer,address -g "
        f"{optimization_level} -fno-omit-frame-pointer"
    )


def _common_flags(
    toolchain: NativeToolchainStatus, msvc_root: Path, optimization_level: str
) -> list[str]:
    sdk = Path(toolchain.sdk_root)
    version = toolchain.sdk_version
    include = sdk / "Include" / version
    flags = [
        optimization_level,
        "-g",
        "-fno-omit-frame-pointer",
        "-fsanitize=fuzzer,address",
    ]
    for sub in ("ucrt", "um", "shared", "winrt"):
        directory = include / sub
        if directory.is_dir():
            flags.extend(["-isystem", str(directory)])
    msvc_include = msvc_root / "include"
    if msvc_include.is_dir():
        flags.extend(["-isystem", str(msvc_include)])
    return flags


def _include_flags(include_dirs: Sequence[Path]) -> list[str]:
    flags: list[str] = []
    for directory in include_dirs:
        flags.extend(["-I", str(directory)])
    return flags


def _lib_paths(toolchain: NativeToolchainStatus, msvc_root: Path) -> list[str]:
    sdk = Path(toolchain.sdk_root)
    version = toolchain.sdk_version
    flags: list[str] = []
    for sub in ("um", "ucrt"):
        directory = sdk / "Lib" / version / sub / "x64"
        if directory.is_dir():
            flags.extend(["-L", str(directory)])
    msvc_lib = msvc_root / "lib" / "x64"
    if msvc_lib.is_dir():
        flags.extend(["-L", str(msvc_lib)])
    return flags


def _run(
    runner: CommandRunner,
    argv: list[str],
    log_lines: list[str],
    failure_code: str,
) -> None:
    command = " ".join(argv)
    log_lines.append(f"$ {command}")
    try:
        result = runner(argv, _PER_COMMAND_TIMEOUT_S)
    except OSError as exc:
        log_lines.append(f"failed to start: {exc}")
        raise NativeBuildError(
            failure_code, f"failed to start compiler: {exc}"
        ) from exc
    if result.stdout:
        log_lines.append(result.stdout.rstrip())
    if result.stderr:
        log_lines.append(result.stderr.rstrip())
    log_lines.append(f"exit={result.returncode}")
    if result.timed_out or result.returncode != 0:
        # A missing ASan DLL or a path/toolchain crash must never masquerade as
        # an ordinary compiler error.
        if result.returncode in (-1073741515, 3221225781):
            failure_code = "asan_runtime_load_failed"
        elif result.returncode in (-1073740791, 3221226505):
            failure_code = "native_build_path_unsupported"
        raise NativeBuildError(
            failure_code,
            f"command failed with exit {result.returncode}: {argv[0]}",
            _tail(log_lines),
        )


def _is_instrumented(binary: Path) -> bool:
    """Fail closed when a "successful" link produced an uninstrumented binary."""

    try:
        data = binary.read_bytes()
    except OSError:
        return False
    return b"__asan_" in data or b"AsanInit" in data


def _stage_runtime(binary_dir: Path, toolchain: NativeToolchainStatus) -> None:
    source = Path(toolchain.asan_dll_path)
    if not source.is_file():
        raise NativeBuildError(
            "asan_runtime_missing",
            f"ASan runtime DLL is missing: {source}",
        )
    target = binary_dir / ASAN_DLL_NAME
    try:
        shutil.copy2(source, target)
    except OSError as exc:
        raise NativeBuildError(
            "asan_runtime_stage_failed", f"could not stage ASan DLL: {exc}"
        ) from exc
    if _file_sha256(target) != _file_sha256(source):
        raise NativeBuildError(
            "asan_runtime_stage_failed",
            "staged ASan DLL bytes differ from the toolchain runtime",
        )


def _discover_msvc_root() -> Path | None:
    candidates = (
        Path("C:/Program Files/Microsoft Visual Studio/2022/Community/VC/Tools/MSVC"),
        Path("C:/Program Files/Microsoft Visual Studio/2022/Professional/VC/Tools/MSVC"),
        Path("C:/Program Files/Microsoft Visual Studio/2022/Enterprise/VC/Tools/MSVC"),
        Path("C:/Program Files/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC"),
    )
    versions: list[Path] = []
    for root in candidates:
        if root.is_dir():
            versions.extend(path for path in root.iterdir() if path.is_dir())
    if not versions:
        return None
    return sorted(versions, key=lambda p: p.name)[-1]


def _slash(path: Path) -> str:
    return str(path).replace("\\", "/")


def _tail(lines: Sequence[str], limit: int = 30) -> str:
    return "\n".join(lines[-limit:])


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()
