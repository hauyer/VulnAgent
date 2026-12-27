"""Load and validate the declared native campaign specification.

The native backend never guesses a build: sources, include dirs, harness
entries, run mode and the sealed configuration header are all declared in
``FuzzRequest.metadata["native_campaign"]``. Any missing field or path that
escapes the declared source root is refused before a single compile runs.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from vulnagent.fuzz.corpus import CORPUS_MODES

NATIVE_SPEC_SCHEMA = "native-campaign-spec/1"

# Q4=C: sealed configuration headers are declared in the manifest under
# sandbox/native_config/manifest.json rather than hardcoded per project here.
NATIVE_CONFIG_DIR = Path(__file__).resolve().parents[1] / "sandbox" / "native_config"
NATIVE_CONFIG_MANIFEST_PATH = NATIVE_CONFIG_DIR / "manifest.json"


def _load_sealed_config_manifest() -> tuple[dict[str, dict[str, Any]], str]:
    if not NATIVE_CONFIG_MANIFEST_PATH.is_file():
        return {}, ""
    payload = json.loads(NATIVE_CONFIG_MANIFEST_PATH.read_text(encoding="utf-8"))
    entries: dict[str, dict[str, Any]] = {}
    for row in payload.get("entries", []):
        if isinstance(row, Mapping) and isinstance(row.get("config_id"), str):
            entries[row["config_id"]] = dict(row)
    default_id = str(payload.get("default_config_id") or "")
    return entries, default_id


_SEALED_CONFIG_ENTRIES, _DEFAULT_SEALED_CONFIG_ID = _load_sealed_config_manifest()
_DEFAULT_SEALED_ENTRY = _SEALED_CONFIG_ENTRIES.get(_DEFAULT_SEALED_CONFIG_ID, {})
SEALED_CONFIG_HEADER_PATH = (
    NATIVE_CONFIG_DIR / str(_DEFAULT_SEALED_ENTRY["filename"])
    if _DEFAULT_SEALED_ENTRY.get("filename")
    else NATIVE_CONFIG_DIR / "missing_sealed_config.h"
)
SEALED_CONFIG_HEADER_SHA256 = str(_DEFAULT_SEALED_ENTRY.get("sha256") or "")

#: Parallel workers for a native campaign: N INDEPENDENT libFuzzer processes,
#: each with its own writable corpus and ``-artifact_prefix``.
#:
#: Provenance (2026-11-04): the probe summary records
#: ``"probe": "libarchive 7z parallel scaling (independent processes, no -jobs)"``.
#: Same corpus and binary, 60 s per point, N independent processes,
#: 16 vCPU = 8 physical cores + SMT:
#:   W=1   332,289 execs   5,447 exec/s   ratio 1.00   RSS  322 MB
#:   W=2   605,844 execs   9,931 exec/s   ratio 1.82   RSS  590 MB
#:   W=8 1,605,043 execs  26,308 exec/s   ratio 4.83   RSS 2451 MB
#:   W=16 1,492,637 execs 24,462 exec/s   ratio 4.49   RSS 4606 MB
#: W=16 is 7% SLOWER than W=8 (per-worker 1,525 vs 3,300 exec/s) and doubles
#: RSS. Every number above is independent-process scaling: libFuzzer ``-fork``
#: scaling has NOT been measured, so these figures must never be reused to
#: justify a ``-fork`` default or to claim ``-fork`` was verified. Never raise
#: the default to 16 just because ``nproc`` reports 16; pass ``workers=16``
#: explicitly only for a measured reason.
DEFAULT_WORKERS: int = 8


class NativeSpecError(Exception):
    """Stable refusal for a declared native campaign specification."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True, slots=True)
class EntryFunction:
    name: str
    signature: str
    returns_void: bool


@dataclass(frozen=True, slots=True)
class HarnessSpec:
    directory: Path
    files: tuple[Path, ...]
    entry: Path
    entry_functions: tuple[EntryFunction, ...]


@dataclass(frozen=True, slots=True)
class NativeCampaignSpec:
    schema: str
    source_root: Path
    source_files: tuple[Path, ...]
    include_dirs: tuple[Path, ...]
    defines: Mapping[str, str]
    compiler_flags: tuple[str, ...]
    harness: HarnessSpec
    binary_name: str
    mode: str
    runs: int | None
    max_total_time_s: int | None
    seed: int
    max_len: int | None
    workers: int
    seed_corpus: tuple[Path, ...]
    format: str
    fixed_sources: tuple[Path, ...]
    fixed_commit: str | None
    source_commit: str | None
    config_header_path: Path | None
    config_header_sha256: str | None
    prebuilt_binary: Path | None
    prebuilt_binary_sha256: str | None
    #: F04.2: optional F04.1 corpus manifest consumed by ``_populate_corpus``.
    corpus_manifest: Path | None = None
    #: ``existing`` (default) keeps today's seed/bootstrap behaviour.
    corpus_mode: str = "existing"
    #: F03.2: optional libFuzzer ``-dict`` file. ``None`` keeps the argv
    #: byte-identical to the pre-F03 golden command.
    dict_path: Path | None = None
    #: F03.3: user opt-in for ``-use_value_profile``; the engine still requires
    #: a passed flag probe and a landed replay baseline before emitting it.
    use_value_profile: bool = False


@dataclass(frozen=True, slots=True)
class SourceSnapshot:
    """Immutable copy of everything the build may read."""

    root: Path
    source_dir: Path
    harness_dir: Path
    include_dirs: tuple[Path, ...]
    config_header: Path | None
    file_count: int
    snapshot_id: str
    manifest_sha256: str


def load_native_campaign_spec(request: object) -> NativeCampaignSpec:
    """Parse and validate ``request.metadata["native_campaign"]``."""

    metadata = getattr(request, "metadata", None) or {}
    raw = metadata.get("native_campaign") if isinstance(metadata, Mapping) else None
    if not isinstance(raw, Mapping):
        raise NativeSpecError(
            "native_spec_invalid:native_campaign",
            "metadata.native_campaign must be an object",
        )

    schema = raw.get("schema")
    if schema != NATIVE_SPEC_SCHEMA:
        raise NativeSpecError(
            "native_spec_invalid:schema",
            f"schema must be {NATIVE_SPEC_SCHEMA!r}",
        )

    target_path = Path(getattr(request, "target_path", "") or "").resolve()
    source_root_raw = raw.get("source_root", ".")
    source_root = _resolve_source_root(target_path, source_root_raw)

    source_files = _require_relative_files(
        source_root, raw.get("source_files"), "source_files", suffixes=(".c",)
    )
    include_dirs = _require_relative_dirs(
        source_root, raw.get("include_dirs", []), "include_dirs"
    )
    defines = _require_defines(raw.get("defines", {}))
    compiler_flags = _require_compiler_flags(raw.get("compiler_flags", []))
    harness = _require_harness(source_root, raw.get("harness"))
    binary_name = _require_str(raw.get("binary_name"), "binary_name")
    if "/" in binary_name or "\\" in binary_name or binary_name in {".", ".."}:
        raise NativeSpecError(
            "native_spec_invalid:binary_name", "binary_name must be a plain file name"
        )

    mode = _require_str(raw.get("mode"), "mode")
    runs, max_total_time_s = _require_run_mode(mode, raw)
    seed = _require_int(raw.get("seed"), "seed", minimum=0)
    max_len = _optional_int(raw.get("max_len"), "max_len", minimum=1)
    workers = _require_int(raw.get("workers", DEFAULT_WORKERS), "workers", minimum=1)
    seed_corpus = _require_absolute_files(
        raw.get("seed_corpus", []), "seed_corpus"
    )
    corpus_manifest = _optional_absolute_file(
        raw.get("corpus_manifest"), "corpus_manifest"
    )
    corpus_mode = raw.get("corpus_mode", "existing")
    if not isinstance(corpus_mode, str) or corpus_mode not in CORPUS_MODES:
        raise NativeSpecError(
            "native_spec_invalid:corpus_mode",
            f"corpus_mode must be one of {CORPUS_MODES}",
        )
    if corpus_mode != "existing" and corpus_manifest is None:
        raise NativeSpecError(
            "native_spec_invalid:corpus_manifest",
            f"corpus_mode={corpus_mode} requires an explicit corpus_manifest",
        )
    format_name = _require_str(raw.get("format"), "format")
    dict_path = _resolve_dict_path(raw.get("dict_path"))
    use_value_profile = raw.get("use_value_profile", False)
    if not isinstance(use_value_profile, bool):
        raise NativeSpecError(
            "native_spec_invalid:use_value_profile",
            "use_value_profile must be a boolean",
        )

    fixed_sources = _require_absolute_files(
        raw.get("fixed_sources", []), "fixed_sources"
    )
    fixed_commit = raw.get("fixed_commit")
    if fixed_commit is not None and not isinstance(fixed_commit, str):
        raise NativeSpecError(
            "native_spec_invalid:fixed_commit", "fixed_commit must be a string"
        )
    if fixed_sources and not fixed_commit:
        fixed_commit = _resolve_git_commit(source_root)

    source_commit = raw.get("source_commit")
    if source_commit is not None and not isinstance(source_commit, str):
        raise NativeSpecError(
            "native_spec_invalid:source_commit", "source_commit must be a string"
        )
    if not source_commit:
        source_commit = _resolve_git_commit(source_root)

    config_header_path, config_header_sha = _resolve_config_header(
        source_root, raw.get("config_header")
    )
    required_marker = _requires_sealed_config_header(
        source_root, source_files, include_dirs
    )
    if config_header_path is None and required_marker is not None:
        raise NativeSpecError(
            "native_spec_invalid:config_header",
            f"sources containing {required_marker!r} require config_header='sealed'; "
            "compiling with source default macros is forbidden",
        )

    prebuilt_binary, prebuilt_sha = _resolve_prebuilt_binary(raw.get("prebuilt_binary"))

    return NativeCampaignSpec(
        schema=schema,
        source_root=source_root,
        source_files=source_files,
        include_dirs=include_dirs,
        defines=defines,
        compiler_flags=compiler_flags,
        harness=harness,
        binary_name=binary_name,
        mode=mode,
        runs=runs,
        max_total_time_s=max_total_time_s,
        seed=seed,
        max_len=max_len,
        workers=workers,
        seed_corpus=seed_corpus,
        format=format_name,
        fixed_sources=fixed_sources,
        fixed_commit=fixed_commit,
        source_commit=source_commit,
        config_header_path=config_header_path,
        config_header_sha256=config_header_sha,
        prebuilt_binary=prebuilt_binary,
        prebuilt_binary_sha256=prebuilt_sha,
        corpus_manifest=corpus_manifest,
        corpus_mode=corpus_mode,
        dict_path=dict_path,
        use_value_profile=use_value_profile,
    )


def snapshot_sources(spec: NativeCampaignSpec, run_root: Path) -> SourceSnapshot:
    """Copy every declared input into ``run_root`` before any compile.

    In-place compilation is forbidden (Q5=A): the snapshot is the only build
    input, so later artifact writes cannot mutate the user's tree.
    """

    root = Path(run_root).resolve()
    source_dir = root / "src"
    harness_dir = root / "harness"
    config_dir = root / "config"
    include_targets: list[Path] = []

    for path in spec.source_files:
        relative = path.relative_to(spec.source_root)
        _copy_file(path, source_dir / relative)

    for include_dir in spec.include_dirs:
        relative = include_dir.relative_to(spec.source_root)
        destination = source_dir / relative
        _copy_tree(include_dir, destination)
        include_targets.append(destination)

    for file_path in spec.harness.files:
        relative = file_path.relative_to(spec.harness.directory)
        _copy_file(file_path, harness_dir / relative)

    config_header: Path | None = None
    if spec.config_header_path is not None:
        config_header = config_dir / spec.config_header_path.name
        _copy_file(spec.config_header_path, config_header)
        if spec.config_header_sha256 and _file_sha256(config_header) != spec.config_header_sha256:
            raise NativeSpecError(
                "native_config_hash_mismatch",
                "copied configuration header differs from the verified digest",
            )

    manifest = _manifest(root, [source_dir, harness_dir, config_dir])
    manifest_sha = hashlib.sha256(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return SourceSnapshot(
        root=root,
        source_dir=source_dir,
        harness_dir=harness_dir,
        include_dirs=tuple(include_targets),
        config_header=config_header,
        file_count=len(manifest),
        snapshot_id=manifest_sha,
        manifest_sha256=manifest_sha,
    )


def _resolve_source_root(target_path: Path, value: object) -> Path:
    if not isinstance(value, str) or not value:
        raise NativeSpecError(
            "native_spec_invalid:source_root", "source_root must be a non-empty path"
        )
    raw = Path(value)
    candidate = raw if raw.is_absolute() else target_path / raw
    resolved = candidate.resolve()
    try:
        resolved.relative_to(target_path)
    except ValueError as exc:
        raise NativeSpecError(
            "native_spec_path_escape",
            f"source_root {resolved} is outside target root {target_path}",
        ) from exc
    if not resolved.is_dir():
        raise NativeSpecError(
            "native_spec_invalid:source_root", f"{resolved} is not a directory"
        )
    return resolved


def _require_relative_files(
    root: Path,
    value: object,
    field_name: str,
    *,
    suffixes: tuple[str, ...],
) -> tuple[Path, ...]:
    items = _require_str_list(value, field_name)
    if not items:
        raise NativeSpecError(
            f"native_spec_invalid:{field_name}", f"{field_name} must not be empty"
        )
    paths: list[Path] = []
    for item in items:
        resolved = _resolve_under(root, item, field_name)
        if not resolved.is_file():
            raise NativeSpecError(
                f"native_spec_invalid:{field_name}", f"{item} is not a file"
            )
        if suffixes and resolved.suffix not in suffixes:
            raise NativeSpecError(
                f"native_spec_invalid:{field_name}",
                f"{item} must have one of {suffixes}",
            )
        paths.append(resolved)
    return tuple(paths)


def _require_relative_dirs(root: Path, value: object, field_name: str) -> tuple[Path, ...]:
    items = _require_str_list(value, field_name)
    paths: list[Path] = []
    for item in items:
        resolved = _resolve_under(root, item, field_name)
        if not resolved.is_dir():
            raise NativeSpecError(
                f"native_spec_invalid:{field_name}", f"{item} is not a directory"
            )
        paths.append(resolved)
    return tuple(paths)


def _require_harness(root: Path, value: object) -> HarnessSpec:
    if not isinstance(value, Mapping):
        raise NativeSpecError(
            "native_spec_invalid:harness", "harness must be an object"
        )
    directory = _resolve_under(root, value.get("dir"), "harness.dir")
    if not directory.is_dir():
        raise NativeSpecError(
            "native_spec_invalid:harness.dir", f"{directory} is not a directory"
        )
    files = _require_str_list(value.get("files"), "harness.files")
    if not files:
        raise NativeSpecError(
            "native_spec_invalid:harness.files", "harness.files must not be empty"
        )
    file_paths: list[Path] = []
    for item in files:
        resolved = _resolve_under(directory, item, "harness.files")
        if not resolved.is_file():
            raise NativeSpecError(
                "native_spec_invalid:harness.files", f"{item} is not a file"
            )
        file_paths.append(resolved)
    entry_value = value.get("entry")
    if not isinstance(entry_value, str) or not entry_value:
        raise NativeSpecError(
            "native_spec_invalid:harness.entry", "harness.entry must be a file name"
        )
    entry = _resolve_under(directory, entry_value, "harness.entry")
    if entry not in file_paths:
        raise NativeSpecError(
            "native_spec_invalid:harness.entry",
            "harness.entry must be listed in harness.files",
        )

    raw_entries = value.get("entry_functions")
    if not isinstance(raw_entries, list) or not raw_entries:
        raise NativeSpecError(
            "native_spec_invalid:entry_functions",
            "harness.entry_functions must be a non-empty list",
        )
    entries: list[EntryFunction] = []
    for item in raw_entries:
        if not isinstance(item, Mapping):
            raise NativeSpecError(
                "native_spec_invalid:entry_functions",
                "each entry function must be an object",
            )
        name = item.get("name")
        signature = item.get("signature")
        returns_void = item.get("returns_void")
        if not isinstance(name, str) or not name.isidentifier():
            raise NativeSpecError(
                "native_spec_invalid:entry_functions",
                "entry function name must be a C identifier",
            )
        if not isinstance(signature, str) or "(" not in signature or ")" not in signature:
            raise NativeSpecError(
                "native_spec_invalid:entry_functions",
                "entry function signature must be a complete prototype",
            )
        if not isinstance(returns_void, bool):
            raise NativeSpecError(
                "native_spec_invalid:entry_functions",
                "returns_void must be a boolean",
            )
        entries.append(
            EntryFunction(name=name, signature=signature, returns_void=returns_void)
        )
    return HarnessSpec(
        directory=directory,
        files=tuple(file_paths),
        entry=entry,
        entry_functions=tuple(entries),
    )


def _require_defines(value: object) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise NativeSpecError(
            "native_spec_invalid:defines", "defines must be an object"
        )
    result: dict[str, str] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not key.isidentifier():
            raise NativeSpecError(
                "native_spec_invalid:defines", f"{key!r} is not a C identifier"
            )
        if not isinstance(item, (str, int)) or isinstance(item, bool):
            raise NativeSpecError(
                "native_spec_invalid:defines", f"{key} must map to a scalar"
            )
        result[key] = str(item)
    return result


def _require_compiler_flags(value: object) -> tuple[str, ...]:
    items = _require_str_list(value, "compiler_flags")
    for flag in items:
        if flag.startswith("-fno-sanitize"):
            raise NativeSpecError(
                "native_spec_invalid:compiler_flags",
                "compiler_flags may not disable the sanitizer",
            )
    return tuple(items)


def _require_run_mode(mode: str, raw: Mapping[str, Any]) -> tuple[int | None, int | None]:
    if mode == "fixed_runs":
        runs = _require_int(raw.get("runs"), "runs", minimum=1)
        if raw.get("max_total_time_s") not in (None, 0):
            raise NativeSpecError(
                "native_spec_invalid:max_total_time_s",
                "fixed_runs mode must not declare max_total_time_s",
            )
        return runs, None
    if mode == "time_bounded":
        seconds = _require_int(raw.get("max_total_time_s"), "max_total_time_s", minimum=1)
        if raw.get("runs") not in (None, 0):
            raise NativeSpecError(
                "native_spec_invalid:runs", "time_bounded mode must not declare runs"
            )
        return None, seconds
    raise NativeSpecError(
        "native_spec_invalid:mode",
        "mode must be 'fixed_runs' or 'time_bounded'",
    )


def _resolve_config_header(root: Path, value: object) -> tuple[Path | None, str | None]:
    if value is None or value == "":
        return None, None
    if not isinstance(value, str):
        raise NativeSpecError(
            "native_spec_invalid:config_header", "config_header must be a string"
        )
    if value == "sealed":
        path = SEALED_CONFIG_HEADER_PATH
        if not path.is_file():
            raise NativeSpecError(
                "native_config_missing",
                f"sealed configuration header is missing: {path}",
            )
        digest = _file_sha256(path)
        if digest != SEALED_CONFIG_HEADER_SHA256:
            raise NativeSpecError(
                "native_config_hash_mismatch",
                "sealed configuration header does not match the verified digest",
            )
        return path, digest
    resolved = _resolve_under(root, value, "config_header")
    if not resolved.is_file():
        raise NativeSpecError(
            "native_config_missing", f"configuration header is missing: {resolved}"
        )
    return resolved, _file_sha256(resolved)


def _requires_sealed_config_header(
    root: Path, source_files: tuple[Path, ...], include_dirs: tuple[Path, ...]
) -> str | None:
    """Return the manifest-declared marker header if this tree requires a sealed config."""

    markers: list[str] = []
    for entry in _SEALED_CONFIG_ENTRIES.values():
        raw_markers = entry.get("required_marker_headers") or ()
        if isinstance(raw_markers, list):
            markers.extend(str(item) for item in raw_markers if isinstance(item, str))
    for marker in markers:
        for directory in (root, *include_dirs):
            if (directory / marker).is_file():
                return marker
        if any(path.name == marker for path in source_files):
            return marker
    return None


def _resolve_prebuilt_binary(value: object) -> tuple[Path | None, str | None]:
    if value is None or value == "":
        return None, None
    if not isinstance(value, str):
        raise NativeSpecError(
            "native_spec_invalid:prebuilt_binary", "prebuilt_binary must be a path"
        )
    path = Path(value)
    if not path.is_absolute() or not path.is_file():
        raise NativeSpecError(
            "native_spec_invalid:prebuilt_binary",
            "prebuilt_binary must be an existing absolute file",
        )
    if path.suffix.lower() != ".exe":
        raise NativeSpecError(
            "native_spec_invalid:prebuilt_binary",
            "prebuilt_binary must be a Windows .exe built with ASan",
        )
    return path, _file_sha256(path)


def _resolve_under(root: Path, value: object, field_name: str) -> Path:
    if not isinstance(value, str) or not value:
        raise NativeSpecError(
            f"native_spec_invalid:{field_name}", f"{field_name} must be a path"
        )
    raw = Path(value)
    candidate = raw if raw.is_absolute() else root / raw
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError as exc:
        raise NativeSpecError(
            "native_spec_path_escape",
            f"{field_name}={value!r} escapes {root}",
        ) from exc
    return resolved


def _require_str(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise NativeSpecError(
            f"native_spec_invalid:{field_name}", f"{field_name} must be a string"
        )
    return value.strip()


def _require_str_list(value: object, field_name: str) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise NativeSpecError(
            f"native_spec_invalid:{field_name}", f"{field_name} must be a string list"
        )
    return list(value)


def _require_int(value: object, field_name: str, *, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise NativeSpecError(
            f"native_spec_invalid:{field_name}",
            f"{field_name} must be an integer >= {minimum}",
        )
    return value


def _optional_int(value: object, field_name: str, *, minimum: int) -> int | None:
    if value is None:
        return None
    return _require_int(value, field_name, minimum=minimum)


def _require_absolute_files(value: object, field_name: str) -> tuple[Path, ...]:
    items = _require_str_list(value, field_name)
    paths: list[Path] = []
    for item in items:
        path = Path(item)
        if not path.is_absolute() or not path.is_file():
            raise NativeSpecError(
                f"native_spec_invalid:{field_name}",
                f"{item} must be an existing absolute file",
            )
        paths.append(path)
    return tuple(paths)


def _optional_absolute_file(value: object, field_name: str) -> Path | None:
    """One optional absolute file (F04.2 corpus manifest)."""
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not Path(value).is_absolute():
        raise NativeSpecError(
            f"native_spec_invalid:{field_name}", f"{field_name} must be an absolute path"
        )
    path = Path(value)
    if not path.is_file():
        raise NativeSpecError(
            f"native_spec_invalid:{field_name}", f"{value} is not a file"
        )
    return path


def _resolve_dict_path(value: object) -> Path | None:
    """F03.2: optional absolute ``-dict`` file, refused by name when missing.

    A declared but unreadable dictionary must never be silently dropped: the
    campaign would run with no comparison-guided mutations while claiming it
    used a dictionary, so the refusal code is explicit (``native_dict_missing``).
    """
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not Path(value).is_absolute():
        raise NativeSpecError(
            "native_spec_invalid:dict_path", "dict_path must be an absolute path"
        )
    path = Path(value)
    if not path.is_file():
        raise NativeSpecError(
            "native_dict_missing", f"dict_path is not a readable file: {value}"
        )
    return path


def _resolve_git_commit(root: Path) -> str | None:
    """Read the current commit from ``.git`` without spawning a process.

    The ``fuzz`` package is forbidden from uncontrolled process execution, so
    the commit is read from HEAD/refs/packed-refs. A missing or unreadable
    repository is recorded as ``unknown`` rather than treated as fixed.
    """

    git_dir = root / ".git"
    if git_dir.is_file():
        content = git_dir.read_text(encoding="utf-8", errors="replace").strip()
        if content.startswith("gitdir:"):
            git_dir = (root / content.split(":", 1)[1].strip()).resolve()
        else:
            return None
    head = git_dir / "HEAD"
    if not head.is_file():
        return None
    value = head.read_text(encoding="utf-8", errors="replace").strip()
    if not value.startswith("ref:"):
        return value if _is_sha1(value) else None
    ref = value.split(":", 1)[1].strip()
    ref_file = git_dir / ref
    if ref_file.is_file():
        candidate = ref_file.read_text(encoding="utf-8", errors="replace").strip()
        return candidate if _is_sha1(candidate) else None
    packed = git_dir / "packed-refs"
    if packed.is_file():
        for line in packed.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.strip().split(" ", 1)
            if len(parts) == 2 and parts[1] == ref and _is_sha1(parts[0]):
                return parts[0]
    return None


def _is_sha1(value: str) -> bool:
    return len(value) == 40 and all(ch in "0123456789abcdef" for ch in value.lower())


def _copy_file(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)


def _copy_tree(source: Path, destination: Path) -> None:
    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(source, destination)


def _manifest(root: Path, directories: list[Path]) -> dict[str, str]:
    entries: dict[str, str] = {}
    for directory in directories:
        if not directory.exists():
            continue
        for path in sorted(directory.rglob("*")):
            if path.is_file():
                entries[path.relative_to(root).as_posix()] = _file_sha256(path)
    return entries


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()
