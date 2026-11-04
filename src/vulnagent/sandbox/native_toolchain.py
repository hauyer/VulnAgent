"""Fail-closed probe for the host-native Windows fuzz toolchain.

The native backend must never run with a silently degraded AddressSanitizer.
This module pins the MSVC-target clang (never the PATH ``clang``, which is an
LLVM-MinGW GNU build on this host), validates the Windows SDK and MSVC toolset,
locates the dynamic ASan runtime next to the compiler's own resource directory,
and proves ASan effectiveness by compiling and running a deliberate
out-of-bounds probe. A missing ``heap-buffer-overflow`` report is a refusal,
not a zero-finding result.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

ASAN_DLL_NAME = "clang_rt.asan_dynamic-x86_64.dll"
EXPECTED_TARGET_TRIPLE = "x86_64-pc-windows-msvc"
#: Cache key component: bumping it invalidates statuses probed by an older,
#: less complete preflight.
PROBE_SCHEMA_VERSION = 2
#: Directory name deliberately containing non-ASCII characters (Q8=A probe).
_UNICODE_PROBE_DIR = "路径探针_unicode"

# The verified toolchain from the local feasibility probe (F2/F4). The PATH
# ``clang`` is LLVM-MinGW 22.1.8 (windows-gnu) and must never be selected.
_WHITELISTED_CLANG_PATHS = (
    Path("C:/Program Files/LLVM/bin/clang.exe"),
    Path("C:/Program Files (x86)/LLVM/bin/clang.exe"),
)
_DEFAULT_SDK_ROOTS = (
    Path("D:/Windows Kits/10"),
    Path("C:/Program Files (x86)/Windows Kits/10"),
)
_MSVC_ROOT_CANDIDATES = (
    Path("C:/Program Files/Microsoft Visual Studio/2022/Community/VC/Tools/MSVC"),
    Path("C:/Program Files/Microsoft Visual Studio/2022/Professional/VC/Tools/MSVC"),
    Path("C:/Program Files/Microsoft Visual Studio/2022/Enterprise/VC/Tools/MSVC"),
    Path("C:/Program Files/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC"),
    Path("C:/Program Files (x86)/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC"),
)

# STATUS_DLL_NOT_FOUND, as returned by the Windows loader.
_DLL_NOT_FOUND_CODES = (3221225781, -1073741515)


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Minimal process result shared by the real and fake probe runners."""

    returncode: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False


CommandRunner = Callable[[Sequence[str], float], CommandResult]


@dataclass(frozen=True, slots=True)
class NativeToolchainStatus:
    """Verified toolchain facts recorded in the native run identity."""

    clang_path: str
    clang_version: str
    target_triple: str
    clang_sha256: str
    sdk_root: str
    sdk_version: str
    msvc_toolset: str
    asan_runtime_dir: str
    asan_dll_path: str
    asan_dll_sha256: str
    libfuzzer_supported: bool
    probe_passed: bool
    probe_log_sha256: str
    fingerprint: str
    unicode_path_supported: bool = True

    def identity(self) -> dict[str, object]:
        """Return the JSON-safe identity block used by run manifests."""

        return {
            "clang_path": self.clang_path,
            "clang_version": self.clang_version,
            "target_triple": self.target_triple,
            "clang_sha256": self.clang_sha256,
            "sdk_root": self.sdk_root,
            "sdk_version": self.sdk_version,
            "msvc_toolset": self.msvc_toolset,
            "asan_runtime_dir": self.asan_runtime_dir,
            "asan_dll_path": self.asan_dll_path,
            "asan_dll_sha256": self.asan_dll_sha256,
            "libfuzzer_supported": self.libfuzzer_supported,
            "probe_passed": self.probe_passed,
            "probe_log_sha256": self.probe_log_sha256,
            "unicode_path_supported": self.unicode_path_supported,
            "fingerprint": self.fingerprint,
        }


class NativeToolchainUnavailable(RuntimeError):
    """Raised when the native toolchain cannot be proven usable.

    ``code`` is stable and machine-readable; ``repair_hint`` must describe an
    executable next step rather than a generic "check your setup" message.
    """

    def __init__(self, code: str, detail: str, repair_hint: str) -> None:
        self.code = code
        self.detail = detail
        self.repair_hint = repair_hint
        super().__init__(f"{code}: {detail} | repair: {repair_hint}")


def subprocess_runner(argv: Sequence[str], timeout: float) -> CommandResult:
    """Run one probe command with an explicit timeout."""

    try:
        proc = subprocess.run(
            list(argv),
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return CommandResult(
            returncode=-1,
            stdout=_decode(getattr(exc, "stdout", b"")),
            stderr=_decode(getattr(exc, "stderr", b"")),
            timed_out=True,
        )
    except OSError as exc:
        return CommandResult(returncode=-1, stderr=str(exc))
    return CommandResult(
        returncode=proc.returncode,
        stdout=_decode(proc.stdout),
        stderr=_decode(proc.stderr),
        timed_out=False,
    )


#: libFuzzer status pulse, verified against the real 2026-11-04 hunt logs:
#: ``#1829\tINITED cov: 5837 ft: 15424 corp: 625/...`` and
#: ``#2048\tpulse  cov: 5837 ft: 15424 ...``.
_STATUS_RE = re.compile(
    r"#(\d+)[^\r\n]*?\bcov:\s*(\d+)(?:[^\r\n]*?\bft:\s*(\d+))?"
)

ProgressReporter = Callable[[int, int], bool]


@dataclass(frozen=True, slots=True)
class StatusPulse:
    """One parsed libFuzzer status line."""

    runs: int
    coverage: int
    features: int | None


def parse_status(text: str) -> list[StatusPulse]:
    """Parse every libFuzzer status pulse in ``text`` (``\n`` or ``\r``)."""

    return [
        StatusPulse(
            runs=int(match.group(1)),
            coverage=int(match.group(2)),
            features=int(match.group(3)) if match.group(3) else None,
        )
        for match in _STATUS_RE.finditer(text)
    ]


def streaming_subprocess_runner(
    argv: Sequence[str], timeout: float, on_progress: ProgressReporter
) -> CommandResult:
    """Run one campaign process, reporting ``(runs, cov)`` while it prints.

    ``on_progress`` returning True kills the process; the external watchdog
    uses that to stop a stalled run. Stdout/stderr are still captured in full
    so the evidence tail is real.
    """

    try:
        proc = subprocess.Popen(
            list(argv),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
    except OSError as exc:
        return CommandResult(returncode=-1, stderr=str(exc))

    stdout_parts: list[str] = []
    stderr_parts: list[str] = []

    def pump_stdout() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            stdout_parts.append(line)
            for pulse in parse_status(line):
                if on_progress(pulse.runs, pulse.coverage):
                    proc.kill()
                    return

    def pump_stderr() -> None:
        assert proc.stderr is not None
        for line in proc.stderr:
            stderr_parts.append(line)

    stdout_thread = threading.Thread(target=pump_stdout, daemon=True)
    stderr_thread = threading.Thread(target=pump_stderr, daemon=True)
    stdout_thread.start()
    stderr_thread.start()

    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        proc.wait()
    stdout_thread.join(timeout=5.0)
    stderr_thread.join(timeout=5.0)

    return CommandResult(
        returncode=-1 if timed_out else int(proc.returncode or 0),
        stdout="".join(stdout_parts),
        stderr="".join(stderr_parts),
        timed_out=timed_out,
    )


def probe_native_toolchain(
    settings: object,
    *,
    command_runner: CommandRunner | None = None,
    probe_root: Path | None = None,
    cache_root: Path | None = None,
) -> NativeToolchainStatus:
    """Validate the pinned native toolchain or raise ``NativeToolchainUnavailable``.

    The probe never falls back to the PATH clang, never treats a missing ASan
    runtime as "probably fine", and never accepts a probe run that lacks the
    ``AddressSanitizer: heap-buffer-overflow`` marker -- even when the exit
    code is zero. Results are cached only by content hash; every cached hit
    re-verifies the compiler and runtime bytes.
    """

    runner = command_runner or subprocess_runner
    run_root = _resolve_run_root(settings)
    root = Path(probe_root) if probe_root is not None else run_root / "_toolchain_probe"
    cache_dir = Path(cache_root) if cache_root is not None else run_root / "_toolchain"

    clang = _resolve_clang(settings)
    version = _clang_version(clang, runner)
    triple = _clang_triple(clang, runner)
    if triple != EXPECTED_TARGET_TRIPLE:
        raise NativeToolchainUnavailable(
            "clang_target_not_msvc",
            f"clang reports target {triple!r}, expected {EXPECTED_TARGET_TRIPLE!r}",
            "Use the standalone LLVM at C:\\Program Files\\LLVM\\bin\\clang.exe "
            "(MSVC target); do not use the PATH LLVM-MinGW clang.",
        )

    sdk_root, sdk_version = _resolve_sdk(settings)
    msvc_toolset = _resolve_msvc_toolset()
    runtime_dir = _asan_runtime_dir(clang, runner)
    asan_dll = _locate_asan_dll(runtime_dir)
    clang_sha = _sha256_file(clang)
    dll_sha = _sha256_file(asan_dll)

    fingerprint = _toolchain_fingerprint(
        clang_sha=clang_sha,
        triple=triple,
        sdk_version=sdk_version,
        msvc_toolset=msvc_toolset,
        asan_dll_sha=dll_sha,
        clang_version=version,
    )

    cached = _load_cached_status(cache_dir, fingerprint)
    if cached is not None:
        return cached

    root.mkdir(parents=True, exist_ok=True)
    staged_dll = _stage_dll(asan_dll, root)
    probe_log = _run_asan_probe(clang, root, staged_dll, runner)
    # Q8=A: prove the run root actually works with non-ASCII characters instead
    # of assuming it from CMake's historical failures.
    unicode_path_ok = _run_unicode_path_probe(clang, root, asan_dll, runner)
    libfuzzer_ok = _run_libfuzzer_probe(clang, root, staged_dll, runner)
    probe_digest = hashlib.sha256(probe_log.encode("utf-8")).hexdigest()

    status = NativeToolchainStatus(
        clang_path=str(clang),
        clang_version=version,
        target_triple=triple,
        clang_sha256=clang_sha,
        sdk_root=str(sdk_root),
        sdk_version=sdk_version,
        msvc_toolset=msvc_toolset,
        asan_runtime_dir=str(runtime_dir),
        asan_dll_path=str(asan_dll),
        asan_dll_sha256=dll_sha,
        libfuzzer_supported=libfuzzer_ok,
        probe_passed=True,
        probe_log_sha256=probe_digest,
        fingerprint=fingerprint,
        unicode_path_supported=unicode_path_ok,
    )
    _write_cached_status(cache_dir, status)
    return status


def _decode(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    if value is None:
        return ""
    return str(value)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_run_root(settings: object) -> Path:
    value = str(getattr(settings, "native_run_root", "artifacts/native_fuzz") or "")
    root = Path(value)
    if not root.is_absolute():
        root = Path.cwd() / root
    return root


def _resolve_clang(settings: object) -> Path:
    explicit = str(getattr(settings, "native_clang_path", "") or "").strip()
    if explicit:
        path = Path(explicit)
        if path.is_file():
            return path
        raise NativeToolchainUnavailable(
            "clang_missing",
            f"configured native_clang_path does not exist: {path}",
            "Set VULNAGENT_NATIVE_CLANG to "
            "C:\\Program Files\\LLVM\\bin\\clang.exe or install LLVM 23.",
        )
    for candidate in _WHITELISTED_CLANG_PATHS:
        if candidate.is_file():
            return candidate
    raise NativeToolchainUnavailable(
        "clang_missing",
        "no whitelisted MSVC-target clang found; PATH lookup is intentionally "
        "disabled because PATH clang is LLVM-MinGW (windows-gnu)",
        "Set VULNAGENT_NATIVE_CLANG to C:\\Program Files\\LLVM\\bin\\clang.exe "
        "or install LLVM 23 with the MSVC target.",
    )


def _clang_version(clang: Path, runner: CommandRunner) -> str:
    result = runner([str(clang), "--version"], 30.0)
    lines = result.stdout.splitlines()
    if result.returncode != 0 or not lines:
        raise NativeToolchainUnavailable(
            "clang_missing",
            f"clang --version failed ({result.returncode}): {result.stderr.strip()[:300]}",
            "Reinstall LLVM and verify `clang --version` runs from "
            "C:\\Program Files\\LLVM\\bin.",
        )
    return lines[0].strip()


def _clang_triple(clang: Path, runner: CommandRunner) -> str:
    result = runner([str(clang), "-print-target-triple"], 30.0)
    triple = result.stdout.strip().splitlines()[0].strip() if result.stdout.strip() else ""
    if result.returncode != 0 or not triple:
        raise NativeToolchainUnavailable(
            "clang_missing",
            f"clang -print-target-triple failed ({result.returncode})",
            "Reinstall LLVM and re-run the native preflight.",
        )
    return triple


def _resolve_sdk(settings: object) -> tuple[Path, str]:
    configured = str(getattr(settings, "native_sdk_root", "") or "").strip()
    roots: list[Path] = []
    if configured:
        roots.append(Path(configured))
    else:
        env = os.environ.get("WindowsSdkDir")
        if env:
            roots.append(Path(env))
        roots.extend(_DEFAULT_SDK_ROOTS)

    for root in roots:
        include = root / "Include"
        lib = root / "Lib"
        if not include.is_dir() or not lib.is_dir():
            continue
        include_versions = {p.name for p in include.iterdir() if p.is_dir()}
        lib_versions = {p.name for p in lib.iterdir() if p.is_dir()}
        common = sorted(include_versions & lib_versions, key=_version_key)
        if common:
            return root, common[-1]
        if include_versions and not lib_versions:
            raise NativeToolchainUnavailable(
                "sdk_version_mismatch",
                f"Windows SDK {root} has Include versions but no matching Lib versions",
                "Install matching Windows SDK Include/Lib components or set "
                "VULNAGENT_NATIVE_SDK_ROOT to a complete SDK.",
            )

    raise NativeToolchainUnavailable(
        "sdk_missing",
        "no Windows SDK with both Include and Lib version directories found",
        "Install the Windows 10/11 SDK or set VULNAGENT_NATIVE_SDK_ROOT "
        "to e.g. D:\\Windows Kits\\10.",
    )


def _version_key(name: str) -> tuple[int, ...]:
    parts: list[int] = []
    for chunk in name.split("."):
        try:
            parts.append(int(chunk))
        except ValueError:
            parts.append(-1)
    return tuple(parts)


def _discover_msvc_toolset() -> Path | None:
    for root in _MSVC_ROOT_CANDIDATES:
        if not root.is_dir():
            continue
        versions = [p for p in root.iterdir() if p.is_dir()]
        if not versions:
            continue
        return sorted(versions, key=lambda p: _version_key(p.name))[-1]
    return None


def _resolve_msvc_toolset() -> str:
    toolset = _discover_msvc_toolset()
    if toolset is None:
        raise NativeToolchainUnavailable(
            "msvc_toolset_missing",
            "no Visual Studio 2022 MSVC toolset directory found",
            "Install Visual Studio Build Tools 2022 with the C++ workload.",
        )
    return toolset.name


def _asan_runtime_dir(clang: Path, runner: CommandRunner) -> Path:
    result = runner([str(clang), "-print-runtime-dir"], 30.0)
    value = result.stdout.strip().splitlines()[0].strip() if result.stdout.strip() else ""
    if result.returncode != 0 or not value:
        raise NativeToolchainUnavailable(
            "asan_runtime_missing",
            "clang -print-runtime-dir did not return a resource directory",
            "Reinstall LLVM with the compiler-rt/ASan runtime components.",
        )
    return Path(value)


def _locate_asan_dll(runtime_dir: Path) -> Path:
    candidates = (
        runtime_dir / ASAN_DLL_NAME,
        runtime_dir.parent / "windows" / ASAN_DLL_NAME,
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise NativeToolchainUnavailable(
        "asan_runtime_missing",
        f"{ASAN_DLL_NAME} not found under {runtime_dir}",
        "Reinstall LLVM 23 so lib\\clang\\<version>\\lib\\windows contains "
        "the dynamic ASan runtime.",
    )


def _toolchain_fingerprint(
    *,
    clang_sha: str,
    triple: str,
    sdk_version: str,
    msvc_toolset: str,
    asan_dll_sha: str,
    clang_version: str,
) -> str:
    payload = {
        "probe_schema": PROBE_SCHEMA_VERSION,
        "clang_sha256": clang_sha,
        "target_triple": triple,
        "sdk_version": sdk_version,
        "msvc_toolset": msvc_toolset,
        "asan_dll_sha256": asan_dll_sha,
        "clang_version": clang_version,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _cache_path(cache_dir: Path, fingerprint: str) -> Path:
    return cache_dir / f"{fingerprint}.json"


def _load_cached_status(cache_dir: Path, fingerprint: str) -> NativeToolchainStatus | None:
    path = _cache_path(cache_dir, fingerprint)
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if payload.get("fingerprint") != fingerprint or not payload.get("probe_passed"):
            return None
        return NativeToolchainStatus(**payload)
    except (OSError, TypeError, ValueError, json.JSONDecodeError):
        return None


def _write_cached_status(cache_dir: Path, status: NativeToolchainStatus) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "clang_path": status.clang_path,
        "clang_version": status.clang_version,
        "target_triple": status.target_triple,
        "clang_sha256": status.clang_sha256,
        "sdk_root": status.sdk_root,
        "sdk_version": status.sdk_version,
        "msvc_toolset": status.msvc_toolset,
        "asan_runtime_dir": status.asan_runtime_dir,
        "asan_dll_path": status.asan_dll_path,
        "asan_dll_sha256": status.asan_dll_sha256,
        "libfuzzer_supported": status.libfuzzer_supported,
        "probe_passed": status.probe_passed,
        "probe_log_sha256": status.probe_log_sha256,
        "unicode_path_supported": status.unicode_path_supported,
        "fingerprint": status.fingerprint,
    }
    _cache_path(cache_dir, status.fingerprint).write_text(
        json.dumps(payload, indent=2, sort_keys=True),
        encoding="utf-8",
    )


def _stage_dll(asan_dll: Path, root: Path) -> Path:
    target = root / ASAN_DLL_NAME
    try:
        shutil.copy2(asan_dll, target)
    except OSError as exc:
        raise NativeToolchainUnavailable(
            "asan_runtime_stage_failed",
            f"could not stage {ASAN_DLL_NAME}: {exc}",
            "Check write permissions on the native run root.",
        )
    if _sha256_file(target) != _sha256_file(asan_dll):
        raise NativeToolchainUnavailable(
            "asan_runtime_stage_failed",
            "staged ASan DLL bytes differ from the compiler runtime",
            "Check disk corruption and re-run the native preflight.",
        )
    return target


_ASAN_PROBE_SOURCE = """#include <stdlib.h>
#include <string.h>
int main(void) {
    char *p = (char *)malloc(8);
    if (p == NULL) { return 2; }
    memset(p, 'A', 32);
    return 0;
}
"""

_LIBFUZZER_PROBE_SOURCE = """#include <stddef.h>
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 0) { return (int)data[0]; }
    return 0;
}
"""


def _run_asan_probe(
    clang: Path,
    root: Path,
    staged_dll: Path,
    runner: CommandRunner,
) -> str:
    source = root / "asan_probe.c"
    binary = root / "asan_probe.exe"
    source.write_text(_ASAN_PROBE_SOURCE, encoding="utf-8")
    compile_result = runner(
        [
            str(clang),
            "-fsanitize=address",
            "-g",
            "-O0",
            str(source),
            "-o",
            str(binary),
        ],
        120.0,
    )
    if compile_result.returncode != 0 or not binary.is_file():
        raise NativeToolchainUnavailable(
            "asan_not_effective",
            "could not build the deliberate out-of-bounds ASan probe: "
            f"{compile_result.stderr.strip()[:300]}",
            "Verify clang can compile with -fsanitize=address and that the "
            "runtime DLL is staged beside the probe executable.",
        )

    run_result = runner([str(binary)], 60.0)
    log = (run_result.stdout or "") + "\n" + (run_result.stderr or "")
    if run_result.returncode in _DLL_NOT_FOUND_CODES:
        raise NativeToolchainUnavailable(
            "asan_runtime_load_failed",
            "ASan probe exited with STATUS_DLL_NOT_FOUND (0xC0000135)",
            f"Copy {staged_dll.name} beside every built executable or add "
            f"{staged_dll.parent} to PATH for the campaign process.",
        )
    if "AddressSanitizer: heap-buffer-overflow" not in log:
        raise NativeToolchainUnavailable(
            "asan_not_effective",
            "ASan probe ran but printed no heap-buffer-overflow report "
            f"(exit={run_result.returncode})",
            "Rebuild with -O0 and the GNU clang driver; do not proceed until "
            "the probe reports heap-buffer-overflow.",
        )
    return f"asan_probe_exit={run_result.returncode}\n{log}"


def _run_unicode_path_probe(
    clang: Path,
    root: Path,
    asan_dll: Path,
    runner: CommandRunner,
) -> bool:
    """Compile and run the OOB probe from a directory with Chinese characters.

    Q8=A keeps the run root under ``artifacts/`` but refuses to *assume* that a
    non-ASCII path works. clang 23.1.2 with the MSVC target does handle it on
    this host, so the probe must actually run; only a real failure refuses.
    """

    probe_dir = root / _UNICODE_PROBE_DIR
    probe_dir.mkdir(parents=True, exist_ok=True)
    staged_dll = probe_dir / ASAN_DLL_NAME
    shutil.copy2(asan_dll, staged_dll)
    source = probe_dir / "asan_probe.c"
    binary = probe_dir / "asan_probe.exe"
    source.write_text(_ASAN_PROBE_SOURCE, encoding="utf-8")
    compile_result = runner(
        [
            str(clang),
            "-fsanitize=address",
            "-g",
            "-O0",
            str(source),
            "-o",
            str(binary),
        ],
        120.0,
    )
    repair = (
        "Set VULNAGENT_NATIVE_RUN_ROOT to an ASCII-only path (for example "
        "D:/vulnagent-artifacts/native_fuzz) and re-run "
        "python -m vulnagent.automation native-preflight."
    )
    if compile_result.returncode != 0 or not binary.is_file():
        raise NativeToolchainUnavailable(
            "native_build_path_unsupported",
            "clang could not build the probe inside a non-ASCII directory "
            f"({probe_dir}): {compile_result.stderr.strip()[:300]}",
            repair,
        )

    run_result = runner([str(binary)], 60.0)
    log = (run_result.stdout or "") + "\n" + (run_result.stderr or "")
    if run_result.returncode in _DLL_NOT_FOUND_CODES:
        raise NativeToolchainUnavailable(
            "native_build_path_unsupported",
            "the non-ASCII probe exited with STATUS_DLL_NOT_FOUND (0xC0000135)",
            repair,
        )
    if "AddressSanitizer: heap-buffer-overflow" not in log:
        raise NativeToolchainUnavailable(
            "native_build_path_unsupported",
            "the non-ASCII probe ran but printed no heap-buffer-overflow "
            f"(exit={run_result.returncode})",
            repair,
        )
    return True


def _run_libfuzzer_probe(
    clang: Path,
    root: Path,
    staged_dll: Path,
    runner: CommandRunner,
) -> bool:
    source = root / "libfuzzer_probe.c"
    binary = root / "libfuzzer_probe.exe"
    source.write_text(_LIBFUZZER_PROBE_SOURCE, encoding="utf-8")
    compile_result = runner(
        [
            str(clang),
            "-fsanitize=fuzzer,address",
            "-g",
            "-O0",
            str(source),
            "-o",
            str(binary),
        ],
        120.0,
    )
    if compile_result.returncode != 0 or not binary.is_file():
        raise NativeToolchainUnavailable(
            "libfuzzer_unavailable",
            "could not link the libFuzzer runtime: "
            f"{compile_result.stderr.strip()[:300]}",
            "Install an LLVM build that ships the libFuzzer runtime "
            "(compiler-rt fuzzer).",
        )
    run_result = runner([str(binary), "-runs=0"], 60.0)
    if run_result.returncode in _DLL_NOT_FOUND_CODES:
        raise NativeToolchainUnavailable(
            "asan_runtime_load_failed",
            "libFuzzer probe exited with STATUS_DLL_NOT_FOUND (0xC0000135)",
            f"Copy {staged_dll.name} beside every built executable.",
        )
    if run_result.returncode != 0:
        raise NativeToolchainUnavailable(
            "libfuzzer_unavailable",
            f"libFuzzer probe -runs=0 exited {run_result.returncode}: "
            f"{run_result.stderr.strip()[:300]}",
            "Verify the LLVM installation includes the libFuzzer runtime.",
        )
    return True
