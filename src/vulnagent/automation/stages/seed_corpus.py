"""Stage ``seed_corpus``: format seeds, LLM-guided seeds, real-sample harvest.

Extracted from ``DiscoveryAgent._discover`` (station 4.1, Batch B). The body is
the previously inlined code, kept in the same order and with the same side
effects:

1. format detection and deterministic grammar seeds;
2. LLM-guided seeds (through the injected model gateway) with the model-call
   recorder chain preserved: ``model_context_sources`` -> ``model_context_manifest``
   -> call summary -> ``model_call_refs`` -> ``model_call_consumption``;
3. libFuzzer dict sanitisation of the promoted view;
4. real-sample harvest into a separate read-only ``seed_corpus`` dir, with the
   focused-libarchive magic filter and its zip exclusion allowlist;
5. opt-in C custom mutator self-validation;
6. the ``seed_corpus`` stage payload.

Nothing here decides a vulnerability, books budget or calls the runner.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from vulnagent.automation.custom_mutator import (
    emit_custom_mutator_c,
    should_use_custom_mutator,
    validate_custom_mutator_c,
)
from vulnagent.automation.episode_runner import SeedDirMount, SeedFileEntry
from vulnagent.automation.seed_harvester import (
    assemble_seed_corpus,
    bundled_samples,
    download_seed_sources,
    harvest_seeds,
)
from vulnagent.automation.stages.ablation import ablated_payload, is_ablated
from vulnagent.automation.stages.context import DiscoveryContext
from vulnagent.automation.stages.contracts import (
    ModelLedgerHooks,
    StageArtifact,
    digest_payload,
)
from vulnagent.contracts import Evidence
from vulnagent.llm.observability import sha256_text
from vulnagent.llm.policy import ModelPurpose
from vulnagent.research.direction_selection import DIRECTIONS as AUTONOMOUS_DIRECTIONS
from vulnagent.research.seed_synthesis import (
    detect_format,
    format_max_len,
    llm_guided_seeds,
    sanitize_libfuzzer_dict,
    synthesize_grammar_seeds,
)

LOGGER = logging.getLogger(__name__)

__all__ = [
    "ModelLedgerHooks",
    "SeedCorpusOutcome",
    "SeedMountOutcome",
    "prepare_seed_corpus",
    "record_seed_mount",
]

STAGE_SEED_CORPUS = "seed_corpus"
STAGE_SEED_SOURCES = "seed_sources"

#: Magic prefixes accepted by the focused libarchive direction.
_FOCUSED_SIGNATURES: tuple[tuple[str, bytes], ...] = (
    ("rar5", b"Rar!\x1a\x07\x01\x00"),
    ("7z", b"7z\xbc\xaf\x27\x1c"),
    ("xz", b"\xfd7zXZ\x00"),
)

_ZIP_MAGICS: tuple[bytes, ...] = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


@dataclass(frozen=True, slots=True)
class SeedCorpusOutcome:
    """Values later stages read after the seed corpus is prepared."""

    fmt: str
    max_len: int
    grammar_seed_list: list[bytes]
    seed_candidates: list[bytes]
    llm_seeds: list[bytes]
    llm_seed_cost: dict[str, int]
    llm_seed_generation_enabled: bool
    llm_seed_generation_call_count: int
    dict_container_path: str
    promoted_dict_path: Path
    seed_corpus_dir: Path
    format_seed_dirs: dict[str, Path]
    harvest_total: int
    harvest_counts: dict[str, Any]
    focused_seed_counts: dict[str, int]
    excluded_zip_seeds: int
    excluded_other_seeds: int
    custom_mutator_written: str
    stage_payload: dict[str, Any]
    artifact: StageArtifact


@dataclass(frozen=True, slots=True)
class SeedMountOutcome:
    """The read-only seed-dir mount, its manifest and the optional pull report."""

    seed_corpus_dir: Path
    seed_source_report: dict[str, Any]
    seed_mount: SeedDirMount
    seed_manifest: dict[str, Any]
    seed_manifest_path: Path
    file_count: int
    artifact: StageArtifact


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sanitize_promoted_dict(promoted_dict: Path) -> None:
    """Re-emit the promoted dict as valid libFuzzer hex entries (best-effort)."""
    try:
        if promoted_dict.is_file():
            sanitized = sanitize_libfuzzer_dict(
                promoted_dict.read_text(encoding="utf-8", errors="replace"))
            promoted_dict.write_text(sanitized, encoding="utf-8", newline="\n")
    except Exception as exc:
        LOGGER.warning("dict sanitize failed: %s", exc)


def _emit_custom_mutator(
    fmt: str,
    *,
    promoted_dict: Path,
    vdir: Path,
    workspace: Path,
    focused_libarchive: bool,
) -> str:
    """Write the self-validated C custom mutator; return its file name or ``""``."""
    try:
        dict_tokens: list[str] = []
        if promoted_dict.is_file():
            dict_tokens = [t for t in
                           promoted_dict.read_text(encoding="utf-8", errors="replace")
                           .splitlines() if t.strip()]
        if not focused_libarchive and should_use_custom_mutator(
            fmt, has_dict=bool(dict_tokens)
        ):
            mut_c = emit_custom_mutator_c(fmt, dict_tokens=dict_tokens)
            ok, _errs = validate_custom_mutator_c(mut_c)
            if ok:
                (vdir / "custom_mutator.c").write_text(
                    mut_c, encoding="utf-8", newline="\n")
                (workspace / "harness" / "custom_mutator.c").write_text(
                    mut_c, encoding="utf-8", newline="\n")
                return "custom_mutator.c"
    except Exception as exc:  # custom mutator is best-effort
        LOGGER.warning("custom mutator emission skipped: %s", exc)
    return ""


def _prepare_ablated_seed_corpus(
    ctx: DiscoveryContext,
    *,
    spec: Any,
    vdir: Path,
    focused_libarchive: bool,
) -> SeedCorpusOutcome:
    """The ``--ablate seed_corpus`` path: no synthesis, no harvest -- honestly.

    Grammar seeds, LLM-guided seeds and the real-sample harvest (including the
    focused-libarchive collection) are all switched off, so the campaign fuzzes
    from the single 64-byte ``corpus/bootstrap`` seed written by
    ``prepare_harness``. Dict sanitisation and the custom mutator are KEPT: they
    belong to the harness, not to the seed corpus, and dropping them would
    confound the measurement. The stage records ``ablated``.
    """
    workspace = ctx.workspace
    fmt = detect_format(spec.name)
    max_len = format_max_len(fmt)
    dict_container_path = f"/workspace/harness/{spec.name}.dict"
    promoted_dict = workspace / "harness" / f"{spec.name}.dict"
    _sanitize_promoted_dict(promoted_dict)
    custom_mutator_written = _emit_custom_mutator(
        fmt, promoted_dict=promoted_dict, vdir=vdir,
        workspace=workspace, focused_libarchive=focused_libarchive,
    )
    seed_corpus_dir = workspace / "seed_corpus"
    seed_corpus_dir.mkdir(exist_ok=True)
    format_seed_dirs = {
        fmt_name: seed_corpus_dir / "by_format" / fmt_name
        for fmt_name in AUTONOMOUS_DIRECTIONS
    }
    stage_payload = ablated_payload(
        STAGE_SEED_CORPUS,
        format=fmt,
        max_len=max_len,
        grammar_seeds=0,
        llm_seeds=0,
        llm_seed_tokens=0,
        total_seed_files=1,
        bootstrap_seed="/workspace/corpus/bootstrap",
        dict_path=dict_container_path,
        harvested_total=0,
        harvested_by_provenance={},
        focused_archive_seed_counts={},
        excluded_zip_seed_count=0,
        excluded_other_seed_count=0,
        scope={
            "focus_symbols": list(ctx.metadata.get("focus_symbols") or ()),
            "excluded_symbols": list(ctx.metadata.get("excluded_symbols") or ()),
            "zip_parser_registered": False if focused_libarchive else None,
        },
        seed_corpus_dir="/workspace/seed_corpus",
        custom_mutator=custom_mutator_written or "none",
        skipped_mechanisms=[
            "grammar_seed_synthesis",
            "llm_guided_seeds",
            "real_sample_harvest",
            "focused_libarchive_harvest",
        ],
    )
    artifact = ctx.publish(
        STAGE_SEED_CORPUS, stage_payload,
        input_digest=digest_payload({
            "format": fmt,
            "focused_libarchive": focused_libarchive,
            "ablated": True,
        }),
        status="ablated",
        record_evidence=False,
    )
    return SeedCorpusOutcome(
        fmt=fmt,
        max_len=max_len,
        grammar_seed_list=[],
        seed_candidates=[],
        llm_seeds=[],
        llm_seed_cost={"tokens": 0, "calls": 0},
        llm_seed_generation_enabled=False,
        llm_seed_generation_call_count=0,
        dict_container_path=dict_container_path,
        promoted_dict_path=promoted_dict,
        seed_corpus_dir=seed_corpus_dir,
        format_seed_dirs=format_seed_dirs,
        harvest_total=0,
        harvest_counts={},
        focused_seed_counts={},
        excluded_zip_seeds=0,
        excluded_other_seeds=0,
        custom_mutator_written=custom_mutator_written,
        stage_payload=stage_payload,
        artifact=artifact,
    )


def prepare_seed_corpus(
    ctx: DiscoveryContext,
    *,
    corpus: Path,
    vdir: Path,
    spec: Any,
    focused_libarchive: bool,
    program_index: Any,
    program_index_evidence: Evidence,
    hooks: ModelLedgerHooks,
) -> SeedCorpusOutcome:
    """Build the format-aware seed corpus; return the values ``_discover`` needs."""
    if is_ablated(ctx.ablated_stages, STAGE_SEED_CORPUS):
        return _prepare_ablated_seed_corpus(
            ctx, spec=spec, vdir=vdir, focused_libarchive=focused_libarchive,
        )
    workspace = ctx.workspace
    metadata = ctx.metadata
    run_id = ctx.run_id
    request = ctx.request
    focus_symbols = tuple(
        str(symbol) for symbol in (metadata.get("focus_symbols") or ())
    )
    excluded_symbols = tuple(
        str(symbol) for symbol in (metadata.get("excluded_symbols") or ())
    )

    # --- Phase-3: format-aware seed corpus (not only the 64B zero blob).
    # Grammar seeds are deterministic happy-path samples; LLM-guided seeds
    # go through the injected BaseLLM and their token/calls are booked to
    # the shared Task budget. Both land in /workspace/corpus so the first
    # libFuzzer round mutates from a deep, valid region.
    fmt = detect_format(spec.name)
    max_len = format_max_len(fmt)
    grammar_seed_list: list[bytes] = (
        [] if focused_libarchive
        else list(synthesize_grammar_seeds(fmt=fmt, n=24))
    )
    seed_candidates: list[bytes] = list(grammar_seed_list)
    llm_seed_cost: dict = {"tokens": 0, "calls": 0}
    llm_seed_generation_enabled = (
        metadata.get("llm_seed_generation_enabled") is not False
    )
    llm_seed_calls_before = hooks.call_count()
    seed_model_summary_start = len(hooks.summaries)
    llm_seeds: list[bytes] = []
    if not focused_libarchive and llm_seed_generation_enabled:
        try:
            has_model, _ = hooks.model_available()
            entry_names = list(program_index.entry_api_names)
            seed_gen = (
                lambda p: hooks.generate(
                    p,
                    purpose=ModelPurpose.SEED_GENERATION,
                    downstream_consumer="llm_guided_seeds",
                    source_descriptors=({
                        "kind": "parser_entry_surface",
                        "format": fmt,
                        "entry_count": len(entry_names),
                        "entry_names_sha256": sha256_text(json.dumps(
                            entry_names, ensure_ascii=False,
                        )),
                    },),
                    source_evidence_ids=(
                        program_index_evidence.evidence_id,
                    ),
                )
            ) if has_model else None
            llm_seeds, llm_cost = llm_guided_seeds(
                seed_gen, fmt=fmt, entry_names=entry_names, n=4)
            seed_candidates.extend(llm_seeds)
            llm_seed_cost = {"tokens": int(llm_cost.get("tokens", 0)),
                             "calls": int(llm_cost.get("calls", 0))}
        except Exception as exc:
            LOGGER.warning("LLM guided seeds skipped: %s", exc)
    llm_seed_generation_call_count = max(
        0, hooks.call_count() - llm_seed_calls_before,
    )
    seed_model_call_summaries = list(hooks.summaries[seed_model_summary_start:])
    seed_model_call_refs = hooks.refs(seed_model_call_summaries)
    for i, data in enumerate(seed_candidates):
        (corpus / f"seed-{i:03d}").write_bytes(data)
    seed_model_consumption: Evidence | None = None
    seed_output_manifest: Path | None = None
    if seed_model_call_summaries:
        generated_seed_refs = []
        for index, seed in enumerate(llm_seeds):
            name = f"seed-{len(grammar_seed_list) + index:03d}"
            path = corpus / name
            generated_seed_refs.append({
                "name": name,
                "sha256": _sha256_file(path),
                "size_bytes": path.stat().st_size,
            })
        seed_output_sha256 = sha256_text(json.dumps([
            item["sha256"] for item in generated_seed_refs
        ], ensure_ascii=True))
        seed_output_manifest = workspace / "llm_seed_outputs.json"
        seed_output_manifest.write_text(
            json.dumps({
                "schema": "llm-seed-output-manifest/1",
                "task_id": request.task_id,
                "run_id": run_id,
                "format": fmt,
                "call_ids": [
                    item.get("call_id")
                    for item in seed_model_call_summaries
                ],
                "seed_count": len(generated_seed_refs),
                "seeds": generated_seed_refs,
                "output_sha256": seed_output_sha256,
                "seed_contents_persisted": False,
            }, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
            encoding="utf-8", newline="\n",
        )
        seed_model_consumption = hooks.consumption(
            seed_model_call_summaries,
            purpose=ModelPurpose.SEED_GENERATION,
            downstream_consumer="llm_guided_seeds",
            consumer_status=(
                "accepted" if llm_seeds
                else "empty_or_deterministic_fallback"
            ),
            output_sha256=seed_output_sha256,
            output_artifact=seed_output_manifest,
        )
    # The generated dictionary lives at /workspace/harness/<name>.dict
    # (materialized from the immutable harness snapshot). Pass it to
    # libFuzzer only when it exists; a missing dict is not fatal.
    dict_container_path = f"/workspace/harness/{spec.name}.dict"
    # W3-A: the harness generator may emit tokens libFuzzer's dict parser
    # rejects (e.g. "{\\n"); re-emit the promoted-view dict as valid
    # hex-escaped entries so -dict= actually parses. A dict that still
    # produces no entries is not passed (handled by the EpisodeRunner).
    promoted_dict = workspace / "harness" / f"{spec.name}.dict"
    _sanitize_promoted_dict(promoted_dict)
    # --- Stage-3b/B: harvest the target's OWN real samples
    # (tests/data, examples, fuzzing/corpus, ...) plus bundled format
    # fallbacks into a SEPARATE read-only seed corpus dir, kept apart
    # from the writable working /workspace/corpus.  Real samples are
    # sha-deduped and provenance-tagged.  Never raises on a bare tree.
    seed_corpus_dir = workspace / "seed_corpus"
    seed_corpus_dir.mkdir(exist_ok=True)
    format_seed_dirs = {
        fmt_name: seed_corpus_dir / "by_format" / fmt_name
        for fmt_name in AUTONOMOUS_DIRECTIONS
    }
    format_for_seed_sha: dict[str, str] = {}
    harvest_counts: dict = {}
    harvest_total = 0
    focused_seed_counts: dict[str, int] = {}
    focused_seed_records: list[dict[str, object]] = []
    excluded_zip_seeds = 0
    excluded_other_seeds = 0
    try:
        seed_format_filter = None if focused_libarchive else fmt
        harvested = harvest_seeds(
            ctx.src_dir, fmt=seed_format_filter,
            max_files=4096 if focused_libarchive else 512,
        )
        harvested_by_sha = {
            seed.sha256: seed.relpath for seed in harvested
        }
        bundled = bundled_samples(fmt)
        assembly = assemble_seed_corpus(
            harvested=harvested, bundled=bundled, fmt=seed_format_filter)
        items = assembly.items
        if focused_libarchive:
            focused_items = []
            for item in items:
                if item.data.startswith(_ZIP_MAGICS[0]) or item.data.startswith(
                    _ZIP_MAGICS[1:]
                ):
                    excluded_zip_seeds += 1
                    continue
                matched = next(
                    (name for name, magic in _FOCUSED_SIGNATURES
                     if item.data.startswith(magic)),
                    None,
                )
                if matched is None:
                    excluded_other_seeds += 1
                    continue
                focused_seed_counts[matched] = focused_seed_counts.get(matched, 0) + 1
                focused_items.append(item)
                focused_seed_records.append({
                    "name": item.name,
                    "sha256": item.sha256,
                    "size_bytes": item.size,
                    "format": matched,
                    "provenance": item.provenance,
                    "source_path": harvested_by_sha.get(item.sha256),
                })
            items = tuple(focused_items)
            format_for_seed_sha = {
                str(item["sha256"]): str(item["format"])
                for item in focused_seed_records
            }
            harvest_counts = {
                "source_before_focus_filter": dict(assembly.by_provenance),
                "accepted_by_format": focused_seed_counts,
                "excluded_zip": excluded_zip_seeds,
                "excluded_other": excluded_other_seeds,
            }
            (workspace / "focused_seed_manifest.json").write_text(
                json.dumps({
                    "schema": "focused-archive-seeds/1",
                    "target": spec.name or "unknown",
                    "focus_symbols": list(focus_symbols),
                    "excluded_symbols": list(excluded_symbols),
                    "excluded_zip_seed_count": excluded_zip_seeds,
                    "excluded_other_seed_count": excluded_other_seeds,
                    "accepted_by_format": dict(focused_seed_counts),
                    "accepted_seed_count": len(focused_seed_records),
                    "seeds": focused_seed_records,
                }, ensure_ascii=False, indent=2, sort_keys=True),
                encoding="utf-8", newline="\n",
            )
        else:
            harvest_counts = dict(assembly.by_provenance)
        for item in items:
            (seed_corpus_dir / item.name).write_bytes(item.data)
            if focused_libarchive:
                direction = format_for_seed_sha.get(item.sha256)
                if direction in format_seed_dirs:
                    direction_dir = format_seed_dirs[direction]
                    direction_dir.mkdir(parents=True, exist_ok=True)
                    (direction_dir / f"seed-{item.sha256}.bin").write_bytes(item.data)
        harvest_total = len(items)
    except Exception as exc:  # harvesting must never kill the campaign
        LOGGER.warning("seed harvesting skipped: %s", exc)
    # --- Stage-3b/D: structured-binary formats get an opt-in C custom
    # mutator that preserves magic + repairs length fields.  It is
    # self-validated before being written into the immutable harness
    # snapshot; a failed self-check drops it and falls back to the
    # plain harness (recorded honestly, R3 gate still applies).
    custom_mutator_written = _emit_custom_mutator(
        fmt, promoted_dict=promoted_dict, vdir=vdir,
        workspace=workspace, focused_libarchive=focused_libarchive,
    )
    stage_payload = {
        "format": fmt, "max_len": max_len,
        "grammar_seeds": len(grammar_seed_list),
        "llm_seeds": llm_seed_cost["calls"], "llm_seed_tokens": llm_seed_cost["tokens"],
        "llm_seed_model_call_refs": seed_model_call_refs,
        "llm_seed_output_manifest": (
            str(seed_output_manifest)
            if seed_output_manifest else None
        ),
        "llm_seed_model_call_consumption_evidence_id": (
            seed_model_consumption.evidence_id
            if seed_model_consumption else None
        ),
        "total_seed_files": 1 + len(seed_candidates),
        "dict_path": dict_container_path,
        # real-sample harvest provenance (separate /workspace/seed_corpus)
        "harvested_total": harvest_total,
        "harvested_by_provenance": harvest_counts,
        "focused_archive_seed_counts": focused_seed_counts,
        "excluded_zip_seed_count": excluded_zip_seeds,
        "excluded_other_seed_count": excluded_other_seeds,
        "scope": {
            "focus_symbols": list(focus_symbols),
            "excluded_symbols": list(excluded_symbols),
            "zip_parser_registered": False if focused_libarchive else None,
        },
        "seed_corpus_dir": "/workspace/seed_corpus",
        "custom_mutator": custom_mutator_written or "none",
    }
    artifact = ctx.publish(
        STAGE_SEED_CORPUS, stage_payload,
        input_digest=digest_payload({
            "format": fmt, "focused_libarchive": focused_libarchive,
            "llm_seed_generation_enabled": llm_seed_generation_enabled,
            "focus_symbols": list(focus_symbols),
        }),
        # ``seed_corpus`` never had its own evidence event: the payload only
        # lands in the stage map, exactly as before the extraction.
        record_evidence=False,
    )
    return SeedCorpusOutcome(
        fmt=fmt,
        max_len=max_len,
        grammar_seed_list=grammar_seed_list,
        seed_candidates=seed_candidates,
        llm_seeds=llm_seeds,
        llm_seed_cost=llm_seed_cost,
        llm_seed_generation_enabled=llm_seed_generation_enabled,
        llm_seed_generation_call_count=llm_seed_generation_call_count,
        dict_container_path=dict_container_path,
        promoted_dict_path=promoted_dict,
        seed_corpus_dir=seed_corpus_dir,
        format_seed_dirs=format_seed_dirs,
        harvest_total=harvest_total,
        harvest_counts=harvest_counts,
        focused_seed_counts=focused_seed_counts,
        excluded_zip_seeds=excluded_zip_seeds,
        excluded_other_seeds=excluded_other_seeds,
        custom_mutator_written=custom_mutator_written,
        stage_payload=stage_payload,
        artifact=artifact,
    )


def record_seed_mount(
    ctx: DiscoveryContext,
    *,
    seed_corpus_dir: Path,
    harvest_total: int,
) -> SeedMountOutcome:
    """Pull the optional seed_sources manifest, then record the mount manifest."""
    workspace = ctx.workspace
    metadata = ctx.metadata
    spec = ctx.spec
    # --- Stage B1: optionally pull real seeds from the documented
    # seed_sources manifest (docs/current/seed_sources_*.json). Network
    # is OFF unless a caller-injected downloader is configured; here we
    # only attempt it when the manifest path is explicitly passed. Git
    # entries are recorded skipped:git rather than silently dropped.
    seed_source_report: dict = {"status": "not_requested"}
    seed_sources_manifest = metadata.get("seed_sources_manifest")
    if seed_sources_manifest:
        try:
            src_target = str(
                metadata.get("seed_sources_target_filter") or spec.name)
            report = download_seed_sources(
                seed_sources_manifest, seed_corpus_dir,
                downloader=None,  # offline by default; production injects a urllib downloader
                target_filter=src_target,
            )
            seed_source_report = {
                "status": "processed",
                "manifest": str(seed_sources_manifest),
                "downloaded": report.downloaded_count,
                "skipped": report.skipped_count,
                "failed": report.failed_count,
                "entries": [
                    {"name": e.name, "status": e.status,
                     "sha256": e.sha256, "bytes": e.bytes_written}
                    for e in report.entries
                ],
            }
        except Exception as exc:  # seed pull must never kill the campaign
            LOGGER.warning("seed_sources manifest pull failed: %s", exc)
            seed_source_report = {"status": "error", "reason": str(exc)}
    artifact = ctx.publish(
        STAGE_SEED_SOURCES, seed_source_report,
        input_digest=digest_payload({
            "seed_sources_manifest": str(seed_sources_manifest or ""),
        }),
        record_evidence=False,
    )
    # --- Stage B1: build the read-only seed-dir MOUNT manifest from the
    # on-disk seed_corpus. Every file gets a sha256 + provenance so the
    # fuzz command, the docker mount, the log and this manifest agree on
    # exactly what is mounted read-only.
    seed_mount_files: list[SeedFileEntry] = []
    for path in sorted(seed_corpus_dir.iterdir()):
        if not path.is_file():
            continue
        try:
            digest = _sha256_file(path)
            size = path.stat().st_size
        except OSError:
            continue
        seed_mount_files.append(SeedFileEntry(
            name=path.name, sha256=digest, size_bytes=size))
    seed_mount = SeedDirMount(
        container_path="/workspace/seed_corpus/",
        source="harvested+bundled" if harvest_total else "bundled",
        host_path=str(seed_corpus_dir),
        files=tuple(seed_mount_files),
    )
    seed_manifest = {
        "schema": "stage-b1/1",
        "working_corpus_dir": "/workspace/corpus/",
        "read_only_seed_dirs": [
            {
                "container_path": seed_mount.container_path,
                "host_path": seed_mount.host_path,
                "source": seed_mount.source,
                "file_count": seed_mount.file_count,
                "files": [
                    {"name": f.name, "sha256": f.sha256, "size_bytes": f.size_bytes}
                    for f in seed_mount.files
                ],
            }
        ],
        "dedup": "sha256",
    }
    seed_manifest_path = workspace / "seed_corpus_manifest.json"
    seed_manifest_path.write_text(
        json.dumps(seed_manifest, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8", newline="\n",
    )
    return SeedMountOutcome(
        seed_corpus_dir=seed_corpus_dir,
        seed_source_report=seed_source_report,
        seed_mount=seed_mount,
        seed_manifest=seed_manifest,
        seed_manifest_path=seed_manifest_path,
        file_count=seed_mount.file_count,
        artifact=artifact,
    )


