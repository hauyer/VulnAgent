"""Identity-bound reuse of compact CMake feature-probe results."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path


_CACHE_LINE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*):([A-Z]+)=(.*)$")
_PROBE_NAME = re.compile(r"^(?:HAVE_[A-Z0-9_]+|CMAKE_HAVE_[A-Z0-9_]+|SIZEOF_[A-Z0-9_]+)$")
_TEST_RESULT_COMMENT = re.compile(
    r"^//(?:Test [A-Za-z_][A-Za-z0-9_]*|Result of TRY_COMPILE|"
    r"Have symbol .+|CHECK_TYPE_SIZE:.*|Check size of .+)$"
)
_SAFE_PROBE_VALUE = re.compile(
    r"^(?:|0|1|[0-9]{1,8}|ON|OFF|TRUE|FALSE|YES|NO)$", re.IGNORECASE,
)
_IMAGE_DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")
_TREE_HASH = re.compile(r"^[a-f0-9]{64}$")


def parse_cmake_probe_cache(
    text: str, *, allowed_probe_names: set[str] | frozenset[str] = frozenset(),
) -> dict[str, str]:
    """Keep primitive feature-check results; discard paths and build settings.

    Most CMake checks use ``HAVE_*``/``SIZEOF_*`` names. Some CMake modules
    store results under the caller's custom name, so accept those only when
    the cache itself marks the immediately following entry as a generated
    test result. This avoids importing similarly-shaped package or path data.
    """
    probes: dict[str, str] = {}
    next_entry_is_test_result = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("//"):
            next_entry_is_test_result = bool(_TEST_RESULT_COMMENT.fullmatch(stripped))
            continue
        if not stripped:
            next_entry_is_test_result = False
            continue
        match = _CACHE_LINE.fullmatch(stripped)
        if not match:
            next_entry_is_test_result = False
            continue
        name, kind, value = match.groups()
        is_named_test_result = next_entry_is_test_result
        next_entry_is_test_result = False
        if not (
            _PROBE_NAME.fullmatch(name)
            or is_named_test_result
            or name in allowed_probe_names
        ):
            continue
        if kind not in {"INTERNAL", "BOOL", "STRING", "UNINITIALIZED"}:
            continue
        if not _SAFE_PROBE_VALUE.fullmatch(value):
            continue
        if name.startswith("SIZEOF_") and not value.isdecimal():
            continue
        probes[name] = value
    return dict(sorted(probes.items()))


def render_cmake_probe_init(
    probes: dict[str, str], *, allowed_probe_names: set[str] | frozenset[str] = frozenset(),
) -> str:
    """Render an allowlisted probe map as a CMake preload script."""
    safe = parse_cmake_probe_cache(
        "\n".join(f"{key}:INTERNAL={value}" for key, value in probes.items()),
        allowed_probe_names=allowed_probe_names,
    )
    rows = [
        "# Generated from exact target and immutable build-image identity.",
        "# Only compact CMake feature checks are reused; all other checks run normally.",
    ]
    rows.extend(
        f'set({key} "{value}" CACHE INTERNAL "reused measured probe" FORCE)'
        for key, value in safe.items()
    )
    return "\n".join(rows) + "\n"


def cmake_config_signature(build_script: str, *, mode: str) -> str | None:
    """Hash the generated CMake configure command and its effective flag declaration."""
    if mode not in {"build", "coverage"}:
        return None
    lines = build_script.splitlines()
    start = None
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("cmake -G ") or stripped.startswith(
            "cmake_with_probe_cache "
        ):
            start = index
            break
    if start is None:
        return None
    command: list[str] = []
    for line in lines[start:]:
        clean = line.strip()
        if not command and clean.startswith("cmake_with_probe_cache "):
            clean = re.sub(
                r"^cmake_with_probe_cache\s+/workspace/cmake_probe_init_[A-Za-z0-9_.-]+\s+",
                "cmake ", clean,
            )
        # CMake's -C cache file is an optimization input, not part of the
        # configuration identity, so a cache hit hashes identically to a miss.
        clean = re.sub(
            r"\s+-C\s+/workspace/cmake_probe_init_[A-Za-z0-9_.-]+", "", clean,
        )
        command.append(clean.rstrip("\\").strip())
        if not line.rstrip().endswith("\\"):
            break
    flag_name = "COVCFLAGS" if mode == "coverage" else "CFLAGS"
    flag_line = next(
        (line.strip() for line in lines if line.strip().startswith(flag_name + "=")),
        "",
    )
    normalized = " ".join(" ".join(command).split())
    if not normalized or not flag_line:
        return None
    identity = {"mode": mode, "flags": flag_line, "configure": normalized}
    encoded = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def cmake_probe_memo_key(
    *,
    target_name: str,
    target_tree_hash: str,
    image_digest: str,
    build_script: str,
    mode: str,
) -> str | None:
    """Return a key only for complete, immutable target and image identities."""
    if (
        not isinstance(target_name, str) or not target_name.strip()
        or not _TREE_HASH.fullmatch(target_tree_hash or "")
        or not _IMAGE_DIGEST.fullmatch(image_digest or "")
    ):
        return None
    signature = cmake_config_signature(build_script, mode=mode)
    if signature is None:
        return None
    identity = {
        "schema": "cmake-probe-memo/2",
        "target_name": target_name,
        "target_tree_hash": target_tree_hash,
        "image_digest": image_digest,
        "configure_signature": signature,
    }
    encoded = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def read_completed_cmake_cache(cache_path: Path) -> dict[str, str] | None:
    """Read a generated cache only after CMake completed generation."""
    cache_path = Path(cache_path)
    build_dir = cache_path.parent
    if not (
        cache_path.is_file()
        and (build_dir / "CMakeFiles" / "cmake.check_cache").is_file()
        and (build_dir / "CMakeFiles" / "Makefile.cmake").is_file()
        and (build_dir / "Makefile").is_file()
    ):
        return None
    try:
        probes = parse_cmake_probe_cache(cache_path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return None
    return probes or None


def find_legacy_cmake_probe_values(
    *,
    artifacts_root: Path,
    target_name: str,
    target_tree_hash: str,
    image_digest: str,
    build_script: str,
    mode: str,
    limit: int = 128,
) -> dict[str, str] | None:
    """Import a prior completed run only when all cache identity fields match."""
    root = Path(artifacts_root) / "research_runs"
    if not root.is_dir() or limit < 1:
        return None
    current_signature = cmake_config_signature(build_script, mode=mode)
    if current_signature is None:
        return None
    try:
        candidates = list(root.glob("*/runs/*/run_identity.json"))
        candidates.sort(key=lambda path: path.stat().st_mtime, reverse=True)
    except OSError:
        return None
    for identity_path in candidates[:limit]:
        try:
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            if not isinstance(identity, dict) or not (
                identity.get("target_name") == target_name
                and identity.get("target_tree_hash") == target_tree_hash
                and identity.get("image_digest") == image_digest
                and identity.get("target_dirty") is False
            ):
                continue
            workspace = identity_path.parent / "workspace"
            harness_dir = workspace / f"harness-v{identity.get('build_config', 'harness-v0').removeprefix('harness-v')}"
            script_path = harness_dir / ("build_cov.sh" if mode == "coverage" else "build.sh")
            if not script_path.is_file():
                # Older artifact layouts kept immutable harness files in v0.
                script_path = workspace / "harness-v0" / ("build_cov.sh" if mode == "coverage" else "build.sh")
            if not script_path.is_file():
                continue
            old_script = script_path.read_text(encoding="utf-8", errors="replace")
            if cmake_config_signature(old_script, mode=mode) != current_signature:
                continue
            version = str(identity.get("build_config") or "harness-v0").removeprefix("harness-v")
            build_name = "cmbuild-cov" if mode == "coverage" else "cmbuild"
            possible = (
                workspace / f"build-v{version}" / build_name / "CMakeCache.txt",
                workspace / "build" / build_name / "CMakeCache.txt",
            )
            for cache_path in possible:
                probes = read_completed_cmake_cache(cache_path)
                if probes:
                    return probes
        except (OSError, ValueError, TypeError):
            continue
    return None


__all__ = [
    "cmake_config_signature",
    "cmake_probe_memo_key",
    "find_legacy_cmake_probe_values",
    "parse_cmake_probe_cache",
    "read_completed_cmake_cache",
    "render_cmake_probe_init",
]
