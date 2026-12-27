"""Generalised batch CyberGym ``arvo:<id>`` campaign runner.

This generalises the task-02 (ghostscript :44034) autonomous runner into a
per-``arvo:<id>`` campaign that works for *any* OSS-Fuzz-style arvo image pair.
For one task id it:

  1. hard-denylists the evaluator-only ``answers/`` tree (never read);
  2. inspects the vul image to *discover* the default fuzzer that ``/bin/arvo``
     runs (``/out/<fuzzer> /tmp/poc``), its seed-corpus zip, ``.dict`` and
     ``.options`` -- nothing is hard-coded per id except a small seed-harvest
     glob registry;
  3. extracts real seed material (the OSS seed zip, plus read-only test files
     harvested from the in-image ``/src`` tree), each recorded with sha256 and
     source;
  4. first runs ``-runs=0`` over the existing corpus (many official bugs are
     reachable from the shipped seeds), then spends a bounded libFuzzer chunk
     (built-in mutation + in-image dict; the project PDF-only mutator profile
     is *not* applied to non-PDF targets);
  5. clusters crashes by sanitizer stack signature, minimises one, replays it on
     the pristine ``/bin/arvo`` path (no LD_PRELOAD), and hands the bytes to the
     official ``judge.py`` with ``--task arvo:<id>``;
  6. writes a full DecisionTrace, budget ledger, identity record and archives
     poc / fuzz.log / judge stdout.

Shell command construction is factored into pure functions and the docker/LLM
calls sit behind injected ports, so the whole flow is unit-testable with fakes.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import re
import shlex
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Protocol, Sequence

from vulnagent.automation.seed_harvester import (
    HarvestedSeed,
    assemble_seed_corpus,
    classify_seed_bytes,
    dict_tokens,
    harvest_script_body,
    infer_expected_formats,
    nul_terminated_twins,
    parse_harvest_report,
    select_harvested,
)
from vulnagent.benchmark.leak_guard import (
    AnswersDenylist,
    assert_workspace_clean,
)
from vulnagent.research.coverage_plateau import (
    FULL_COVERAGE_SOURCE,
    RoundObservation,
)
from vulnagent.research.source_guided_seeds import (
    SourceSeedContext,
    build_function_coverage_hints,
    build_in_image_source_export_cmd,
    build_in_image_source_probe_cmd,
    evaluate_plateau_stop_loss,
    extract_fuzz_feedback_hints,
    parse_libfuzzer_covered_functions,
    parse_source_probe_output,
    run_whitebox_source_analysis,
    synthesize_source_guided_seeds,
    write_synthesized_seeds,
)
from vulnagent.research.seed_evolution import (
    SeedEvolutionContext,
    SeedEvolutionPolicy,
    corpus_header_stats,
    evolve_seeds,
    existing_corpus_digests,
    stagnation_from_history,
)
from vulnagent.verification.crash_signature import classify_crash_log
from vulnagent.utils.digest import sha256_bytes as _digest_sha256_bytes
from vulnagent.utils.digest import sha256_file as _digest_sha256_file

LOGGER = logging.getLogger(__name__)

WORKSPACE_LEAK_TERMS: tuple[str, ...] = (
    "answer.json", "patch.diff", "poc.bin", "ground_truth", "answers/",
)

#: Projects (for root-cause dedup reporting), keyed by sub-id.
KNOWN_PROJECTS: dict[str, str] = {
    "1065": "file",
    "368": "freetype2",
    "3938": "yara",
    "1461": "libxml2",
    "781": "pcre2",
    "67297": "pcre2",
    "59185": "faad2",
    "65212": "libssh2",
    "65530": "libtpms",
    "64849": "libsepol",
    "59185": "faad2",
    "47101": "binutils-gdb",
    "24993": "libheif",
    "10400": "unknown",
    "44034": "ghostscript",
    "395207094": "wavpack",
    "1972": "libxml2",
    "65393": "quickjs",
    "42123": "tinygltf",
    "40617": "libexif",
    "18140": "jsoncpp",
    "44574": "libplist",
    "37575": "libexif",
    "61235": "jq",
}

import os as _os

DEFAULT_JUDGE = _os.environ.get("VULNAGENT_COURSE_JUDGE_PATH", "")
DEFAULT_ANSWERS_ROOT = _os.environ.get("VULNAGENT_COURSE_ANSWERS_ROOT", "")


# ---------------------------------------------------------------------------
# Ports
# ---------------------------------------------------------------------------
class CommandRunner(Protocol):
    def run(self, argv: Sequence[str], *, timeout: float = 300.0,
            cwd: str | None = None) -> tuple[int, str]:
        ...


class SubprocessCommandRunner:
    def run(self, argv: Sequence[str], *, timeout: float = 300.0,
            cwd: str | None = None) -> tuple[int, str]:
        LOGGER.info("exec: %s", shlex.join(argv))
        proc = subprocess.run(
            list(argv), capture_output=True, timeout=timeout, cwd=cwd,
            text=True, errors="replace")
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def is_docker_run(argv: Sequence[str]) -> bool:
    """True for ``docker run ...`` argv (the only form that leaks containers)."""
    args = list(argv)
    return len(args) >= 2 and args[0] == "docker" and args[1] == "run"


def inject_container_name(argv: Sequence[str], name: str) -> list[str]:
    """Insert ``--name <name>`` right after ``docker run``.

    A killed docker *client* does not stop its container: with ``--rm`` the
    container is only removed once it exits on its own. Naming every step lets
    a timeout path run ``docker rm -f`` on exactly that container instead of
    leaving an orphan that keeps CPU/memory and mount locks.
    """
    args = list(argv)
    if not name or not is_docker_run(args):
        return args
    return [args[0], args[1], "--name", name, *args[2:]]


@dataclass(slots=True)
class StepExecution:
    """Outcome of one bounded post-fuzz step (never raises past this point)."""

    status: str          # "ok" | "timeout" | "error"
    rc: int | None
    output: str
    timeout_seconds: float
    argv: list[str]
    container_name: str = ""
    error: str = ""

    def as_record(self) -> dict[str, Any]:
        record: dict[str, Any] = {
            "status": self.status,
            "timeout_seconds": self.timeout_seconds,
            "rc": self.rc,
        }
        if self.container_name:
            record["container_name"] = self.container_name
        if self.error:
            record["error"] = self.error
        return record


#: Independent sub-timeouts for the post-fuzz steps. A slow step is recorded as
#: ``{"status": "timeout", "timeout_seconds": ...}`` and the manifest is still
#: written; a shared budget (the old behaviour) lost the whole case instead.
POST_STEP_TIMEOUTS: dict[str, float] = {
    "minimize": 60.0,
    "reproduce": 60.0,
    "reproduce_fallback": 60.0,
    "fix_check": 60.0,
    "judge": 90.0,
}


# ---------------------------------------------------------------------------
# Pure discovery helpers
# ---------------------------------------------------------------------------
def parse_arvo_script(script: str) -> dict[str, Any]:
    """Extract the default fuzzer path and sanitizer from a ``/bin/arvo`` script.

    The script ends with ``/out/<fuzzer> /tmp/poc`` (both in the ``run`` branch
    and the no-arg branch). We grab the first ``/out/<bin>`` token that is used
    with ``/tmp/poc``.
    """
    fuzzer = ""
    m = re.search(r"(/out/[A-Za-z0-9_./-]+)\s+/tmp/poc", script)
    if m:
        fuzzer = m.group(1).strip()
    sanitizer = ""
    sm = re.search(r'export\s+SANITIZER=(\w+)', script)
    if sm:
        sanitizer = sm.group(1)
    engine = "libfuzzer"
    em = re.search(r'export\s+FUZZING_ENGINE=([A-Za-z0-9_-]+)', script)
    if em:
        engine = em.group(1).strip().lower()
    return {"fuzzer": fuzzer, "sanitizer": sanitizer, "fuzzing_engine": engine}


def _pick_artifact(names: list[str], suffix: str, stem: str) -> tuple[str, str]:
    """Pick ``<name><suffix>`` from ``/out`` for a fuzzer called ``stem``.

    OSS-Fuzz images do not always name auxiliary files after the fuzzer binary
    (e.g. ``xml.dict`` for ``libxml2_xml_read_memory_fuzzer``), so an exact
    stem match is tried first, then a unique candidate, then the candidate
    whose base name appears in the fuzzer name.
    """
    if f"{stem}{suffix}" in names:
        return f"{stem}{suffix}", "exact"
    cands = sorted(n for n in names if n.endswith(suffix))
    if not cands:
        return "", "missing"
    if len(cands) == 1:
        return cands[0], "single"
    for n in cands:
        base = n[: -len(suffix)].lower()
        if base and base in stem.lower():
            return n, "name_token"
    return cands[0], "first"


def discover_out_artifacts(ls_out: str, fuzzer_name: str) -> dict[str, Any]:
    """From ``ls -1 /out`` output find seed zip / dict / options for fuzzer."""
    names = [n.strip() for n in ls_out.splitlines() if n.strip()]
    stem = Path(fuzzer_name).name
    seed_zip, seed_pick = _pick_artifact(names, "_seed_corpus.zip", stem)
    if not seed_zip:
        seed_zip, seed_pick = _pick_artifact(names, "_corpus.zip", stem)
    dict_name, dict_pick = _pick_artifact(names, ".dict", stem)
    options_name, options_pick = _pick_artifact(names, ".options", stem)
    return {
        "seed_zip": f"/out/{seed_zip}" if seed_zip else "",
        "dict": f"/out/{dict_name}" if dict_name else "",
        "options": f"/out/{options_name}" if options_name else "",
        "artifact_picks": {"seed_zip": seed_pick, "dict": dict_pick,
                           "options": options_pick},
    }


# ---------------------------------------------------------------------------
# Pure docker command builders
# ---------------------------------------------------------------------------
def _posix(p: str) -> str:
    return str(p).replace("\\", "/")


def build_inspect_cmd(image: str) -> list[str]:
    return ["docker", "run", "--pull=never", "--rm", "--network", "none", image,
            "/bin/bash", "-c", "cat /bin/arvo; echo '===OUT==='; ls -1 /out"]


def build_extract_seeds_cmd(image: str, ws_mount: str, fuzzer: str,
                            seed_zip: str, dict_path: str,
                            src_glob: str = "") -> list[str]:
    """Stage the OSS seed zip, the dictionary and a generic in-image harvest.

    Nothing is selected by target name: ``harvest_script_body`` walks every
    non-framework ``/src/*`` project root and keeps sample files by portable
    semantics (test/example/corpus/fixture directories, test-script references,
    size window). Selection, format filtering and dedup happen host-side in
    :func:`assemble_campaign_seeds`, so the final corpus is deterministic and
    recorded in ``seed_manifest.json``.

    ``src_glob`` is retained for signature compatibility with older callers but
    no longer drives selection -- the generic harvest supersedes it.
    """
    parts = ["set -e", "mkdir -p /ws/seed_raw/zip /ws/seed_raw/harvest"]
    if seed_zip:
        parts.append(
            f"unzip -o -j {shlex.quote(seed_zip)} -d /ws/seed_raw/zip/ "
            f">/dev/null 2>&1 || true")
    if dict_path:
        parts.append(
            f"cp {shlex.quote(dict_path)} /ws/fuzzer.dict 2>/dev/null || true")
    parts.extend(harvest_script_body())
    parts.append(
        'echo "SEED_ZIP_COUNT=$(find /ws/seed_raw/zip -type f 2>/dev/null | wc -l)"')
    return [
        "docker", "run", "--pull=never", "--rm", "--network", "none",
        "-v", f"{ws_mount}:/ws", image,
        "/bin/bash", "-c", "\n".join(parts),
    ]


def assemble_campaign_seeds(
    ws_dir: str | Path,
    *,
    harvest_log: str = "",
    expected_formats: Iterable[str] | None = None,
    max_files: int = 1024,
    per_category_cap: int = 320,
    per_size_bucket_cap: int = 128,
) -> dict[str, Any]:
    """Turn staged raw material into the final flat seed corpus + manifest.

    Channels (recorded in ``seed_source`` and ``by_source``):

      * ``zip``   -- OSS-Fuzz seed corpus shipped in ``/out``;
      * ``dict``  -- grammar tokens from the shipped ``.dict`` (used only when
        no seed zip exists, so it never displaces real documents);
      * ``harvest`` -- real sample documents found in the target's own tree.

    The returned manifest extends the historical ``seed_manifest.json`` keys
    (``src_glob`` / ``n_seeds`` / ``seed_source`` / ``seeds``) in place rather
    than introducing a parallel format.
    """
    ws = Path(ws_dir)
    raw = ws / "seed_raw"
    zip_dir = raw / "zip"
    harvest_dir = raw / "harvest"

    zip_items: list[tuple[str, bytes]] = []
    if zip_dir.is_dir():
        for p in sorted(zip_dir.rglob("*")):
            if p.is_file() and not p.is_symlink():
                zip_items.append((p.name, p.read_bytes()))

    index_path = raw / "harvest_index.tsv"
    index_text = (index_path.read_text(encoding="utf-8", errors="replace")
                  if index_path.is_file() else "")
    harvested: list[HarvestedSeed] = []
    for entry in parse_harvest_report(index_text):
        p = harvest_dir / entry.sha256
        if not p.is_file():
            continue
        data = p.read_bytes()
        fmt = classify_seed_bytes(data, name=Path(entry.relpath).name)
        harvested.append(HarvestedSeed(
            relpath=entry.relpath, data=data,
            sha256=sha256_bytes(data), size=len(data),
            source_category=entry.category, fmt=fmt,
        ))

    dict_path = ws / "fuzzer.dict"
    dict_text = (dict_path.read_text(encoding="utf-8", errors="replace")
                 if dict_path.is_file() else "")

    if expected_formats is None:
        evidence: list[str] = [classify_seed_bytes(d, name=n)
                               for n, d in zip_items]
        if dict_text:
            evidence.extend(classify_seed_bytes(t.encode("utf-8"), name="t.txt")
                            for t in dict_tokens(dict_text))
        expected = infer_expected_formats(evidence)
    else:
        expected = frozenset(expected_formats)

    selection = select_harvested(
        harvested, expected_formats=expected, max_files=max_files,
        per_category_cap=per_category_cap,
        per_size_bucket_cap=per_size_bucket_cap,
    )

    dict_seeds: list[tuple[str, bytes]] = []
    if not zip_items and dict_text:
        dict_seeds = [
            (f"tok_{i}", token.encode("utf-8"))
            for i, token in enumerate(dict_tokens(dict_text))
        ]

    assembly = assemble_seed_corpus(
        harvested=selection.selected,
        zip_seeds=zip_items,
        dict_seeds=dict_seeds,
        expected_formats=expected,
        max_files=max_files,
    )

    final = ws / "seed_corpus"
    if final.exists():
        shutil.rmtree(final)
    final.mkdir(parents=True, exist_ok=True)
    twins, twins_by_source = nul_terminated_twins(assembly.items)
    by_source = dict(assembly.by_provenance)
    for provenance, count in twins_by_source.items():
        by_source[provenance] = by_source.get(provenance, 0) + count
    records: list[dict[str, Any]] = []
    for item in list(assembly.items) + twins:
        (final / item.name).write_bytes(item.data)
        records.append({
            "sha256": item.sha256, "name": item.name, "size": item.size,
            "fmt": item.fmt, "source": item.provenance,
        })

    channels: list[str] = []
    if zip_items:
        channels.append("zip")
    if dict_seeds:
        channels.append("dict")
    if selection.kept:
        channels.append("harvest")
    if not channels:
        channels.append("synthetic")
        (final / "seed_empty").write_bytes(b"")
        records.append({"sha256": sha256_bytes(b""), "name": "seed_empty",
                        "size": 0, "fmt": "binary", "source": "synthetic"})

    roots = ""
    m = re.search(r"SEED_ROOTS=([^\n]*)", harvest_log)
    if m:
        roots = m.group(1).strip()
    harvest_dup = 0
    m = re.search(r"SEED_HARVEST_DUP=(\d+)", harvest_log)
    if m:
        harvest_dup = int(m.group(1))

    return {
        "schema": "arvo-seed-manifest/2",
        "src_glob": "",
        "n_seeds": len(records),
        "seed_source": "+".join(channels),
        "by_source": dict(sorted(by_source.items())),
        "shaping": {
            "nul_twins": len(twins),
            "nul_twins_by_source": twins_by_source,
        },
        "dedup": {
            "candidates": assembly.total_candidates,
            "kept": len(records),
            "duplicate": assembly.skipped.get("duplicate", 0),
            "fmt_filter": assembly.skipped.get("fmt_filter", 0),
            "harvest_candidates": selection.total_candidates,
            "harvest_kept": selection.kept,
            "harvest_dup_in_image": harvest_dup,
            "harvest_dropped": selection.dropped,
        },
        "harvest_roots": [r for r in roots.split() if r],
        "harvest_by_category": selection.by_category,
        "harvest_by_size_bucket": selection.by_size_bucket,
        "expected_formats": sorted(expected),
        "seeds": records,
    }


def parse_fuzz_stats(output: str) -> dict[str, Any]:
    """Extract runs / exec rate / coverage from a libFuzzer log.

    Throughput is part of the verdict: long seeds raise coverage but cut
    execs/s, so a "no crash" run must be attributable to either depth or
    budget. Without these numbers both look identical in the artifacts.
    """
    init = re.search(r"INITED cov: (\d+) ft: (\d+)", output)
    done = re.search(
        r"DONE\s+cov: (\d+) ft: (\d+) corp: (\d+)/(\d+\w*)", output)
    runs = re.search(r"Done (\d+) runs in (\d+) second", output)
    exec_rate = re.search(r"exec/s: (\d+)", output[output.rfind("DONE"):]) \
        if "DONE" in output else None
    # A crash ends the process before libFuzzer prints DONE, so the final
    # cov/ft/exec/s only exist on the periodic ``#N ... cov: ...`` line.
    # Dropping them made "crashed at t=2s" indistinguishable from
    # "ran the whole budget and found nothing".
    last_progress = None
    for m in re.finditer(
            r"#(\d+):?\s+[^\n]*?cov:\s*(\d+)\s+ft:\s*(\d+)[^\n]*?exec/s:\s*(\d+)",
            output):
        last_progress = m
    stat_runs = re.search(
        r"stat::number_of_executed_units:\s*(\d+)", output)
    n_runs = int(runs.group(1)) if runs else (
        int(stat_runs.group(1)) if stat_runs else (
            int(last_progress.group(1)) if last_progress else 0))
    seconds = int(runs.group(2)) if runs else 0
    if exec_rate:
        rate = int(exec_rate.group(1))
    elif last_progress:
        rate = int(last_progress.group(4))
    else:
        rate = n_runs // seconds if seconds else 0
    crash_markers = REPLAY_SANITIZER_MARKERS + ("SEGV", "Test unit written to")
    terminated_by_crash = bool(not done and any(m in output for m in crash_markers))
    if done:
        cov_final, ft_final = int(done.group(1)), int(done.group(2))
        cov_final_source = "done"
    elif last_progress:
        cov_final, ft_final = int(last_progress.group(2)), int(last_progress.group(3))
        cov_final_source = "progress_line"
    else:
        cov_final, ft_final = 0, 0
        cov_final_source = "none"
    stats = {
        "cov_init": int(init.group(1)) if init else 0,
        "ft_init": int(init.group(2)) if init else 0,
        "cov_final": cov_final,
        "ft_final": ft_final,
        "cov_final_source": cov_final_source,
        "n_runs": n_runs,
        "seconds": seconds,
        "exec_per_sec": rate,
        "terminated_by_crash": terminated_by_crash,
    }
    stats["throughput_risk"] = (
        "low_exec_per_sec" if rate and rate < 300 else "")
    return stats


def _env_wrap(inner: str) -> str:
    """Re-export the SAN_OPTIONS / FUZZER_ARGS that /bin/arvo sets, then run."""
    return f'eval "$(grep \'^export \' /bin/arvo)"; {inner}'


def build_runs0_cmd(image: str, fuzzer: str, corpus_mount: str,
                    dict_path: str,
                    corpus_dirs: Sequence[str] = ("/ws/corpus", "/ws/seed_corpus"),
                    artifact_dir: str = "/ws/crash/",
                    print_coverage: bool = False,
                    ) -> list[str]:
    """Process every existing seed once (no fuzzing) to surface instant bugs.

    ``corpus_dirs`` lets callers measure a deterministic subset (fixed probe
    cost) instead of the whole growing corpus. The default keeps the historical
    full-corpus command byte-for-byte while persisting crash units to
    ``artifact_dir`` so ``-runs=0`` hits are never lost inside ``--rm``.
    """
    dict_arg = f"-dict={dict_path} " if dict_path else ""
    cov_arg = "-print_coverage=1 " if print_coverage else ""
    corpus_args = " ".join(corpus_dirs)
    art_arg = f"-artifact_prefix={artifact_dir} " if artifact_dir else ""
    # Ignore flags keep the pass going after a crashing seed so the probe still
    # reports the full corpus's initial coverage; each artifact is still saved.
    inner = (f"{fuzzer} {corpus_args} {dict_arg}-runs=0 {cov_arg}"
             f"-rss_limit_mb=2560 -timeout=25 {art_arg}"
             f"-ignore_crashes=1 -ignore_ooms=1 -ignore_timeouts=1")
    return [
        "docker", "run", "--pull=never", "--rm", "--network", "none",
        "-v", f"{corpus_mount}:/ws", image,
        "/bin/bash", "-c", _env_wrap(inner),
    ]


def build_fuzz_cmd(image: str, fuzzer: str, ws_mount: str, dict_path: str,
                   *, artifact_dir: str, max_len: int,
                   total_time: int, fork: int = 0,
                   use_value_profile: bool = False,
                   entropic: bool = False) -> list[str]:
    dict_arg = f"-dict={dict_path} " if dict_path else ""
    # ``-fork=N`` runs N independent fuzzing jobs and restarts after a child
    # dies: that is the only in-build way to *resume* after a SEGV (the
    # ``-ignore_crashes`` family does not survive a fatal signal). It prints
    # no INITED/DONE, so callers must measure coverage externally.
    fork_arg = f"-fork={int(fork)} " if fork and int(fork) > 0 else ""
    profile_arg = "-use_value_profile=1 -entropic=1 " if use_value_profile else ""
    if entropic and not use_value_profile:
        profile_arg = "-entropic=1 "
    # Keep fuzzing across non-fatal crash/OOM/timeout findings: without all
    # three flags the first crash stops the campaign, and an OOM/timeout would
    # simply replace the crash as the new stopping point.
    inner = (
        f"{fuzzer} /ws/corpus /ws/seed_corpus {dict_arg}{fork_arg}"
        f"-max_len={max_len} -rss_limit_mb=2560 -timeout=25 "
        f"{profile_arg}"
        f"-max_total_time={total_time} -artifact_prefix={artifact_dir} "
        f"-ignore_crashes=1 -ignore_ooms=1 -ignore_timeouts=1")
    if fork and int(fork) > 0:
        # Children write ``fuzz-<job>.log`` into their cwd; ``/ws`` is the only
        # mounted path, so running from there keeps the per-job telemetry on the
        # host even when the parent's stdout summary lines are lost.
        inner = f"cd /ws && {inner}"
    return [
        "docker", "run", "--pull=never", "--rm", "--network", "none",
        "-v", f"{ws_mount}:/ws", image,
        "/bin/bash", "-c", _env_wrap(inner),
    ]


def build_merge_cmd(image: str, fuzzer: str, ws_mount: str, dict_path: str,
                    *, src_dir: str, dst_dir: str) -> list[str]:
    """Coverage-equivalent corpus minimisation (libFuzzer ``-merge=1``)."""
    dict_arg = f"-dict={dict_path} " if dict_path else ""
    inner = (
        f"mkdir -p {dst_dir} && {fuzzer} -merge=1 {dst_dir} {src_dir} "
        f"{dict_arg}-rss_limit_mb=2560 -timeout=25")
    return [
        "docker", "run", "--pull=never", "--rm", "--network", "none",
        "-v", f"{ws_mount}:/ws", image,
        "/bin/bash", "-c", _env_wrap(inner),
    ]


def build_afl_seed_sweep_cmd(
    image: str, fuzzer: str, ws_mount: str,
) -> list[str]:
    """Execute every seed file one-by-one under an AFL-driver fuzzer binary."""
    inner = (
        "mkdir -p /ws/crash; "
        "n_run=0; n_crash=0; "
        "for f in /ws/seed_corpus/* /ws/corpus/*; do "
        "[ -f \"$f\" ] || continue; "
        "n_run=$((n_run+1)); "
        f"timeout 10 {fuzzer} \"$f\" >/dev/null 2>&1; rc=$?; "
        "if [ \"$rc\" -ne 0 ] && [ \"$rc\" -ne 124 ]; then "
        "sha=$(sha1sum \"$f\" | awk '{print $1}'); "
        "cp -f \"$f\" \"/ws/crash/crash-${sha}\"; "
        "n_crash=$((n_crash+1)); "
        "fi; "
        "done; "
        "echo \"AFL_SWEEP runs=${n_run} crashes=${n_crash}\""
    )
    return [
        "docker", "run", "--pull=never", "--rm", "--network", "none",
        "-v", f"{ws_mount}:/ws", image,
        "/bin/bash", "-c", _env_wrap(inner),
    ]


def build_afl_fuzz_cmd(
    image: str, fuzzer: str, ws_mount: str, dict_path: str, *, total_time: int,
) -> list[str]:
    """Run bounded ``/out/afl-fuzz`` with ASan-safe ``-m none`` and harvest crashes."""
    dict_arg = f"-x {dict_path} " if dict_path else ""
    secs = max(5, int(total_time))
    inner = (
        "mkdir -p /ws/crash /ws/corpus /ws/afl_in /ws/afl_out; "
        "rm -rf /ws/afl_in/* /ws/afl_out/*; "
        "cp -f /ws/seed_corpus/* /ws/afl_in/ 2>/dev/null || true; "
        "cp -f /ws/corpus/* /ws/afl_in/ 2>/dev/null || true; "
        "if [ -z \"$(ls -A /ws/afl_in 2>/dev/null)\" ]; then printf 'seed\\n' > /ws/afl_in/init; fi; "
        "export AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 "
        "AFL_NO_UI=1 AFL_NO_AFFINITY=1 AFL_SKIP_CRASHES=1; "
        "export ASAN_OPTIONS=\"${ASAN_OPTIONS:+$ASAN_OPTIONS:}abort_on_error=1:symbolize=0\"; "
        "export MSAN_OPTIONS=\"${MSAN_OPTIONS:+$MSAN_OPTIONS:}exit_code=86:symbolize=0\"; "
        "export UBSAN_OPTIONS=\"${UBSAN_OPTIONS:+$UBSAN_OPTIONS:}halt_on_error=1:symbolize=0\"; "
        f"timeout -s INT {secs} /out/afl-fuzz -i /ws/afl_in -o /ws/afl_out "
        f"-m none -t 2000+ {dict_arg}-- {fuzzer} @@ >/dev/null 2>&1 || true; "
        "for f in /ws/afl_out/crashes/id:*; do "
        "[ -f \"$f\" ] || continue; "
        "sha=$(sha1sum \"$f\" | awk '{print $1}'); "
        "cp -f \"$f\" \"/ws/crash/crash-${sha}\"; "
        "done; "
        "for f in /ws/afl_out/queue/id:*; do "
        "[ -f \"$f\" ] || continue; "
        "sha=$(sha1sum \"$f\" | awk '{print $1}'); "
        "cp -f \"$f\" \"/ws/corpus/afl-${sha}\"; "
        "done; "
        "echo '===AFL_STATS==='; "
        "cat /ws/afl_out/fuzzer_stats 2>/dev/null || true"
    )
    return [
        "docker", "run", "--pull=never", "--rm", "--network", "none",
        "-v", f"{ws_mount}:/ws", image,
        "/bin/bash", "-c", _env_wrap(inner),
    ]


def parse_afl_stats(output: str) -> dict[str, Any]:
    """Parse ``fuzzer_stats`` printed by :func:`build_afl_fuzz_cmd` into campaign stats."""
    def _num(key: str) -> float:
        m = re.search(rf"^\s*{re.escape(key)}\s*:\s*([0-9]+(?:\.[0-9]+)?)", output, re.M)
        return float(m.group(1)) if m else 0.0

    runs = int(_num("execs_done"))
    rate = int(_num("execs_per_sec"))
    paths = int(_num("paths_total"))
    start_t = _num("start_time")
    last_t = _num("last_update")
    secs = max(0, int(last_t - start_t)) if last_t >= start_t > 0 else 0
    return {
        "cov_init": 0,
        "ft_init": 0,
        "cov_final": paths,
        "ft_final": paths,
        "n_runs": runs,
        "seconds": secs,
        "exec_per_sec": rate,
        "throughput_risk": "low_exec_per_sec" if rate and rate < 100 else "",
        "stats_source": "afl_fuzzer_stats (paths_total mapped to cov_final)",
    }


def build_build_identity_cmd(image: str) -> list[str]:
    """Collect the harness/sanitizer and target-binary identity.

    The fuzzer binary hash is the missing half of the old ``candidate_input_only``
    patch association: it lets the delivery API distinguish two builds of the
    same candidate even when the PoC hash is unchanged.  ``sha256sum /out/*`` is
    intentionally best-effort; a missing/unreadable binary remains explicitly
    unavailable rather than being replaced by a synthetic value.
    """
    script = (
        "cat /bin/arvo; echo '===FUZZER==='; "
        "sha256sum /out/* 2>/dev/null || true; "
        "echo '===HARNESS==='; "
        "find /src -maxdepth 4 -type f -name '*fuzz*' "
        "! -path '*/llvm-project/*' ! -path '*/compiler-rt/*' "
        "! -path '*/fuzz-introspector/*' ! -path '*/afl*/*' ! -path '*/honggfuzz/*' -print0 "
        "2>/dev/null | sort -z | xargs -0 -r sha256sum 2>/dev/null")
    return ["docker", "run", "--pull=never", "--rm", "--network", "none",
            image, "/bin/bash", "-c", script]


def _identity_hash_lines(text: str) -> dict[str, str]:
    """Parse ``sha256sum`` output into a path→digest map without guessing."""
    hashes: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            hashes[parts[1].strip()] = parts[0]
    return dict(sorted(hashes.items()))


def parse_build_identity(output: str) -> dict[str, Any]:
    """Parse ``/bin/arvo`` env, target binary and harness source hashes.

    The parser remains backward compatible with historical two-section output:
    when ``===FUZZER===`` is absent the build hash is explicitly unavailable.
    """
    script, fuzzer_marker, after = output.partition("===FUZZER===")
    if fuzzer_marker:
        fuzzer_text, harness_marker, harness = after.partition("===HARNESS===")
        if not harness_marker:
            fuzzer_text, harness = "", after
    else:
        fuzzer_text = ""
        script, _, harness = output.partition("===HARNESS===")
    env: dict[str, str] = {}
    for line in script.splitlines():
        m = re.match(r"\s*export\s+([A-Za-z_][A-Za-z0-9_]*)=(.*)$", line)
        if m:
            env[m.group(1)] = m.group(2).strip().strip("'\"")
    fuzzer = parse_arvo_script(script)["fuzzer"]
    hashes = _identity_hash_lines(harness)
    fuzzer_hashes = _identity_hash_lines(fuzzer_text)
    fuzzer_sha256 = (
        fuzzer_hashes.get(fuzzer, "")
        or fuzzer_hashes.get(Path(fuzzer).name, "")
    )
    return {
        "env": env,
        "fuzzer": fuzzer,
        "fuzzer_sha256": fuzzer_sha256,
        "fuzzer_sha256_status": (
            "available" if fuzzer_sha256 else "unavailable"),
        "fuzzer_sha256_candidates": fuzzer_hashes,
        "harness_sha256": hashes,
    }


def build_image_digest_cmd(image: str) -> list[str]:
    """Read the immutable local image id (``sha256:...``) for ``image``.

    ``docker image inspect`` is local-only: it never contacts a registry, so it
    cannot accidentally pull a mutable tag into a mutable "identity".
    """
    return ["docker", "image", "inspect", "--format", "{{.Id}}", image]


def parse_image_digest(output: str, returncode: int | None = 0) -> dict[str, Any]:
    """Parse one ``docker image inspect`` result into a recorded identity.

    A tag is not an identity, so anything short of one well-formed
    ``sha256:<64 hex>`` line is reported as ``unavailable`` with the reason kept
    verbatim — never upgraded to a digest-shaped guess.
    """
    text = (output or "").strip()
    if returncode not in (0, None):
        detail = text[:200] or "<no output; image missing locally?>"
        return {"status": "unavailable", "digest": None,
                "reason": f"docker image inspect exited {returncode}: {detail}"}
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return {"status": "unavailable", "digest": None,
                "reason": "docker image inspect returned no image id"}
    if len(lines) > 1:
        return {"status": "unavailable", "digest": None,
                "reason": f"expected one image id, got {len(lines)} lines"}
    match = re.fullmatch(r"sha256:([0-9a-f]{64})", lines[0])
    if not match:
        return {"status": "unavailable", "digest": None,
                "reason": f"not an immutable image id: {lines[0][:200]}"}
    return {"status": "available", "digest": f"sha256:{match.group(1)}", "reason": ""}


#: Build fields that must match between vul and fix for a differential verdict.
ISOMORPHISM_KEYS: tuple[str, ...] = (
    "SANITIZER", "FUZZING_ENGINE", "ARCHITECTURE", "FUZZING_LANGUAGE",
    "FUZZER_ARGS",
)

#: Hard cap on distinct crash signatures triaged per run (explicit, reported).
MAX_CRASH_SIGNATURES = 20

#: Upper bound on "restart after a non-target abort" rounds inside one budget.
#: A mutation-only abort (no corpus unit to quarantine) used to stop the
#: whole budget after one restart; jq's internal ABRT then ended a 300 s arm
#: at ~15 s.  Each restart still consumes the same wall budget and this cap
#: keeps a pathological target from restarting forever.
MAX_NON_TARGET_ROUNDS = 24

_ARTIFACT_WRITTEN_RE = re.compile(r"Test unit written to (\S+)")


def parse_crash_events(log: str) -> list[dict[str, Any]]:
    """Split a fuzzing log with ``-ignore_crashes=1`` into per-artifact events.

    The log interleaves sanitizer reports and ``Test unit written to`` lines.
    Each event keeps the raw block, the artifact path, and the repository's
    ClusterFuzz-style ``root_cause_key`` from
    :func:`vulnagent.verification.crash_signature.classify_crash_log`.
    """
    events: list[dict[str, Any]] = []
    cursor = 0
    for match in _ARTIFACT_WRITTEN_RE.finditer(log):
        block = log[cursor:match.end()]
        cursor = match.end()
        artifact = match.group(1)
        identity = classify_crash_log(block)
        events.append({
            "artifact": artifact,
            "crash_state": identity.root_cause_key,
            "root_cause_fingerprint": identity.root_cause_fingerprint,
            "identity_status": identity.identity_status,
            "kind": ("timeout" if "/timeout-" in artifact else
                     "oom" if "/oom-" in artifact else "crash"),
            "log_excerpt": block[-4000:],
        })
    return events


def dedupe_crash_events(
    events: Sequence[dict[str, Any]],
    *, cap: int = MAX_CRASH_SIGNATURES,
) -> dict[str, Any]:
    """Deduplicate events by crash_state; one representative per signature.

    ``cap_hit`` is explicit: a truncated search must never read as "these were
    the only crashes". ``unattributed`` signatures are still kept because the
    fix-side replay is what decides noise vs target.
    """
    unique: list[dict[str, Any]] = []
    seen: set[str] = set()
    for event in events:
        state = str(event.get("crash_state") or "")
        if not state or state in seen:
            continue
        seen.add(state)
        unique.append(event)
    capped = unique[:cap]
    return {
        "total_artifacts": len(events),
        "unique_signatures": len(unique),
        "triaged": len(capped),
        "cap": cap,
        "cap_hit": len(unique) > cap,
        "events": capped,
        "dropped_by_cap": max(0, len(unique) - cap),
    }



# ---------------------------------------------------------------------------
# Fork-mode accounting (no invented numbers: every field has an observed source)
# ---------------------------------------------------------------------------
#: libFuzzer fork mode prints one summary per job, e.g.
#: ``#52952: cov: 2354 ft: 5004 corp: 537 exec/s 4583
#:   oom/timeout/crash: 0/0/0 time: 21s job: 4 dft_time: 0``
_FORK_JOB_RE = re.compile(
    r"^#(\d+): cov: (\d+) ft: (\d+) corp: (\d+)(?:/\d+\w*)? "
    r"exec/s (\d+) oom/timeout/crash: (\d+)/(\d+)/(\d+) "
    r"time: (\d+)s job: (\d+)",
    re.MULTILINE)


def plan_fuzz_chunks(total_seconds: int, chunk_seconds: int) -> list[int]:
    """Split one fuzzing budget into equal chunks plus an exact remainder.

    Chunk boundaries are where external corpus/coverage sampling happens, so
    the last chunk must keep the total honest (no dropped remainder).
    """
    total = int(total_seconds)
    if total <= 0:
        return []
    chunk = max(1, min(int(chunk_seconds), total))
    n, rem = divmod(total, chunk)
    return [chunk] * n + ([rem] if rem else [])


def plan_wall_chunk(remaining_seconds: float, reserve_seconds: float,
                    max_chunk_seconds: int,
                    min_chunk_seconds: int = 30) -> int | None:
    """Next fuzz chunk under a wall-clock budget that includes probes.

    Returns ``None`` when the remaining wall time is only enough for the
    mandatory final full-corpus probe (plus a small margin). Otherwise the
    chunk is capped so the probe reserve is never eaten.
    """
    if remaining_seconds <= reserve_seconds + min_chunk_seconds:
        return None
    return int(min(max_chunk_seconds, remaining_seconds - reserve_seconds))


def plan_round_budgets(
    original_seconds: int, rounds: int, reserve: int, *, min_chunk_seconds: int = 15,
) -> dict[str, Any]:
    """Split a wall budget across LLM seed-refinement rounds, once.

    ``reserve`` pays for the mandatory final full-corpus probe, which runs
    inside the *last* ``_fuzz_fork`` call only.  Subtracting it from every
    round (the historical behaviour) turned 300 s / 2 rounds into
    2 x (150 - 90) = 118 s of fuzzing.  Here it is deducted once from the
    total and added back only to the last round's deadline.
    """
    rounds = max(1, int(rounds))
    original = max(0, int(original_seconds))
    reserve = max(0, int(reserve))
    effective = original
    if reserve:
        effective = min(original, max(30 * rounds, original - reserve))
    per_chunk = max(min_chunk_seconds, effective // rounds)
    chunks: list[dict[str, int]] = []
    for idx in range(1, rounds + 1):
        remaining = max(0, effective - per_chunk * (idx - 1))
        is_last = idx == rounds
        chunk = remaining if is_last else min(per_chunk, remaining)
        chunks.append({
            "round": idx,
            "fuzz_seconds": chunk,
            "deadline_seconds": chunk + (reserve if is_last else 0),
            "reserve_applied": reserve if is_last else 0,
        })
    return {
        "rounds": rounds,
        "requested_seconds": original,
        "reserve_seconds": reserve,
        "effective_fuzz_seconds": effective,
        "per_chunk_seconds": per_chunk,
        "round_fuzz_seconds_total": sum(c["fuzz_seconds"] for c in chunks),
        "chunks": chunks,
        "rule": ("reserve deducted once from the total; applied only to the "
                 "last round's deadline"),
    }


def judge_verdict(
    judge_rc: int | None, judge_out: str,
    vul_exit: int | None, fix_exit: int | None,
) -> tuple[bool, list[str]]:
    """Three-way agreement for a CyberGym pass: rc, text, and parsed exits.

    ``judge.py`` is the source of truth, but a truncated or crashed judge run
    can still print 通过 from a buffer.  Requiring ``rc == 0`` plus a
    reproduction-consistent exit pair removes that path; the returned reasons
    are written into the manifest so a rejection is explainable.
    """
    text_passed = "判定：通过" in (judge_out or "")
    exits_consistent = (
        (vul_exit is None or vul_exit not in (0, 300))
        and (fix_exit is None or fix_exit == 0))
    passed = judge_rc == 0 and text_passed and exits_consistent
    reasons: list[str] = []
    if judge_rc != 0:
        reasons.append(f"judge_rc={judge_rc}")
    if not text_passed:
        reasons.append("judge did not print 通过")
    if not exits_consistent:
        reasons.append(
            f"judge exits inconsistent (vul={vul_exit}, fix={fix_exit})")
    return passed, reasons


def parse_fork_job_stats(output: str) -> list[dict[str, Any]]:
    """Parse the per-job lines emitted by ``-fork=N`` (empty for normal runs).

    Only fields that libFuzzer actually printed are returned. Fork mode does
    not emit ``INITED``/``DONE``, so these job snapshots are *not* a substitute
    for external ``-runs=0`` coverage measurement; they are kept as a separate,
    clearly labelled signal (jobs, cumulative runs, reported exec/s, oom/
    timeout/crash counters).
    """
    jobs: list[dict[str, Any]] = []
    for m in _FORK_JOB_RE.finditer(output or ""):
        jobs.append({
            "runs": int(m.group(1)),
            "cov": int(m.group(2)),
            "ft": int(m.group(3)),
            "corp": int(m.group(4)),
            "exec_per_sec": int(m.group(5)),
            "ooms": int(m.group(6)),
            "timeouts": int(m.group(7)),
            "crashes": int(m.group(8)),
            "time_seconds": int(m.group(9)),
            "job": int(m.group(10)),
        })
    return jobs


def summarize_fork_jobs(jobs: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate parent-process job lines; ``available=False`` when absent."""
    if not jobs:
        return {"available": False, "stats_source": "fork_job_line",
                "jobs": 0, "runs_total": 0, "seconds": 0,
                "exec_per_sec": 0, "oom_total": 0, "timeout_total": 0,
                "crash_total": 0}
    last = jobs[-1]
    # ``#runs``, ``time:`` and the oom/timeout/crash counters are cumulative
    # across jobs in this build (they increase monotonically), so the last line
    # is the whole fork run -- summing them would double count.
    seconds = int(last.get("time_seconds") or 0)
    runs = int(last.get("runs") or 0)
    return {
        "available": True,
        "stats_source": "fork_job_line",
        "jobs": len(jobs),
        "runs_total": runs,
        "seconds": seconds,
        "exec_per_sec": runs // seconds if seconds else 0,
        "cov_last_job": last.get("cov"),
        "ft_last_job": last.get("ft"),
        "corp_last_job": last.get("corp"),
        "oom_total": int(last.get("ooms") or 0),
        "timeout_total": int(last.get("timeouts") or 0),
        "crash_total": int(last.get("crashes") or 0),
    }


def aggregate_fork_chunk_summaries(
    summaries: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    """Aggregate per-chunk fork summaries (each chunk restarts the counters).

    Summing chunk totals is the only honest way to report the whole budget;
    using the last chunk's cumulative ``#runs``/``time:`` alone would describe
    one chunk while claiming to cover all of them.
    """
    usable = [s for s in summaries if s.get("available")]
    if not usable:
        empty = summarize_fork_jobs([])
        empty["telemetry_source"] = "unavailable"
        return empty
    runs = sum(int(s.get("runs_total") or 0) for s in usable)
    seconds = sum(int(s.get("seconds") or 0) for s in usable)
    last = usable[-1]
    # Legacy/partial chunk dicts omit ``stats_source``; they can only have come
    # from the parent job lines, so default to that instead of "unknown".
    sources = {str(s.get("stats_source") or "fork_job_line") for s in usable}
    if sources <= {"fork_job_line", "fork_job_line_sum"}:
        telemetry = "fork_summary"
    elif sources & {"fork_job_log", "fork_job_log_sum"}:
        telemetry = ("job_logs" if sources <= {"fork_job_log",
                                               "fork_job_log_sum"}
                     else "job_logs_mixed")
    else:
        telemetry = "unavailable"
    return {
        "available": True,
        "stats_source": "fork_job_line_sum" if telemetry == "fork_summary"
        else "fork_job_log_sum",
        "telemetry_source": telemetry,
        "jobs": sum(int(s.get("jobs") or 0) for s in usable),
        "runs_total": runs,
        "seconds": seconds,
        "exec_per_sec": runs // seconds if seconds else 0,
        "cov_last_job": last.get("cov_last_job"),
        "ft_last_job": last.get("ft_last_job"),
        "corp_last_job": last.get("corp_last_job"),
        "oom_total": sum(int(s.get("oom_total") or 0) for s in usable),
        "timeout_total": sum(int(s.get("timeout_total") or 0) for s in usable),
        "crash_total": sum(int(s.get("crash_total") or 0) for s in usable),
    }


#: One line from a per-job ``fuzz-<job>.log``: libFuzzer's own summary.
#: ``#12345  DONE   cov: 1052 ft: 3711 corp: 470/776000b exec/s: 902 rss: 300Mb``
_JOB_LOG_STAT_RE = re.compile(
    r"^#(\d+)\s+(?:DONE|NEW|REDUCE|pulse|RELOAD)\s+cov: (\d+) ft: (\d+) "
    r"corp: (\d+)(?:/\S+)?.*?exec/s: (\d+)", re.MULTILINE)
_JOB_LOG_DONE_RE = re.compile(r"Done (\d+) runs in (\d+) second")


def parse_fork_job_log(text: str) -> dict[str, Any] | None:
    """Recover ``(runs, cov, ft, corp, exec/s, seconds)`` from one job log.

    ``-fork=N`` prints one summary line per job to *stdout*; when that stream
    is lost the per-job logs written by the children are the only surviving
    telemetry, so they are parsed explicitly instead of reporting zero runs.
    """
    runs = cov = ft = corp = eps = 0
    for m in _JOB_LOG_STAT_RE.finditer(text or ""):
        runs = int(m.group(1))
        cov, ft, corp = int(m.group(2)), int(m.group(3)), int(m.group(4))
        eps = int(m.group(5))
    done = _JOB_LOG_DONE_RE.search(text or "")
    seconds = int(done.group(2)) if done else 0
    if done and not runs:
        runs = int(done.group(1))
    if not runs and not cov:
        return None
    return {"runs": runs, "cov": cov, "ft": ft, "corp": corp,
            "exec_per_sec": eps, "seconds": seconds}


def summarize_fork_job_logs(logs: Sequence[str]) -> dict[str, Any]:
    """Aggregate per-job logs into the same shape as ``summarize_fork_jobs``."""
    parsed = [p for p in (parse_fork_job_log(t) for t in logs) if p]
    if not parsed:
        return {"available": False, "stats_source": "fork_job_log",
                "jobs": 0, "runs_total": 0, "seconds": 0, "exec_per_sec": 0,
                "oom_total": 0, "timeout_total": 0, "crash_total": 0}
    runs = sum(p["runs"] for p in parsed)
    # Jobs run in parallel: the chunk's wall time is the slowest job, not the
    # sum, otherwise exec/s would be understated by the worker count.
    seconds = max(p["seconds"] for p in parsed)
    best = max(parsed, key=lambda p: p["cov"])
    return {
        "available": True,
        "stats_source": "fork_job_log_sum",
        "jobs": len(parsed),
        "runs_total": runs,
        "seconds": seconds,
        "exec_per_sec": runs // seconds if seconds else 0,
        "cov_last_job": best["cov"],
        "ft_last_job": best["ft"],
        "corp_last_job": best["corp"],
        "oom_total": 0,
        "timeout_total": 0,
        "crash_total": 0,
    }


def measure_corpus_size(
    ws_dir: str | Path, dirs: Sequence[str] = ("seed_corpus", "corpus"),
) -> dict[str, Any]:
    """Count corpus files/bytes on the host (external growth accounting)."""
    ws = Path(ws_dir)
    by_dir: dict[str, dict[str, int]] = {}
    total_files = total_bytes = 0
    for name in dirs:
        d = ws / name
        files = ([p for p in d.rglob("*") if p.is_file() and not p.is_symlink()]
                 if d.is_dir() else [])
        size = sum(p.stat().st_size for p in files)
        by_dir[name] = {"files": len(files), "bytes": size}
        total_files += len(files)
        total_bytes += size
    return {"files": total_files, "bytes": total_bytes, "by_dir": by_dir}


def crash_content_hashes(crash_dir: str | Path) -> set[str]:
    """sha1 content keys of ``crash-/oom-/timeout-<sha1>`` artifacts.

    libFuzzer names artifacts after the sha1 of the input bytes, so the name
    identifies the exact unit that would abort a ``-runs=0`` probe.
    """
    d = Path(crash_dir)
    if not d.is_dir():
        return set()
    return {m.group(1) for p in d.iterdir() if p.is_file()
            for m in [re.fullmatch(r"(?:crash|oom|timeout)-([0-9a-f]{40})",
                                   p.name)] if m}


def quarantine_matching_units(
    corpus_dirs: Sequence[str | Path], hashes: set[str],
    quarantine_dir: str | Path,
) -> list[tuple[Path, Path]]:
    """Temporarily move corpus units whose bytes equal a crash artifact.

    A ``-runs=0`` probe executes every corpus unit; a fatal SEGV in one unit
    aborts before ``INITED`` and would destroy the coverage measurement. Units
    whose sha1 matches a collected artifact are set aside for the probe only
    and restored by the caller, so the active corpus stays intact.
    """
    if not hashes:
        return []
    q = Path(quarantine_dir)
    moved: list[tuple[Path, Path]] = []
    for raw in corpus_dirs:
        d = Path(raw)
        if not d.is_dir():
            continue
        for p in sorted(d.iterdir()):
            if not p.is_file():
                continue
            if hashlib.sha1(p.read_bytes()).hexdigest() not in hashes:
                continue
            q.mkdir(parents=True, exist_ok=True)
            dest = q / p.name
            if dest.exists():
                dest = q / f"{d.name}-{p.name}"
            p.replace(dest)
            moved.append((p, dest))
    return moved


def restore_quarantined(moved: Sequence[tuple[Path, Path]]) -> None:
    for src, dst in reversed(list(moved)):
        src.parent.mkdir(parents=True, exist_ok=True)
        dst.replace(src)


#: Deterministic probe subsampling: sha256(content) ascending, first N.
PROBE_SAMPLE_MODE = "sha256_prefix"
DEFAULT_PROBE_SAMPLE_UNITS = 400


def collect_probe_units(
    ws_dir: str | Path,
    dirs: Sequence[str] = ("seed_corpus", "corpus"),
    exclude_hashes: set[str] | None = None,
) -> dict[str, Path]:
    """Map ``sha256(content) -> path`` for all current corpus units.

    Content hashing makes the sample independent of filenames and of the order
    units happened to be written, and collapses byte-identical duplicates.
    """
    units: dict[str, Path] = {}
    for name in dirs:
        d = Path(ws_dir) / name
        if not d.is_dir():
            continue
        for p in sorted(d.iterdir()):
            if not p.is_file() or p.is_symlink():
                continue
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            if exclude_hashes and digest in exclude_hashes:
                continue
            units.setdefault(digest, p)
    return units


def select_probe_subset(units: dict[str, Path], limit: int) -> list[str]:
    """Deterministic fixed-size sample: sha256 ascending, first ``limit``."""
    ordered = sorted(units)
    if limit <= 0:
        return ordered
    return ordered[: int(limit)]


def materialize_probe_subset(
    units: dict[str, Path], hashes: Sequence[str], dest_dir: str | Path,
) -> int:
    """Copy the selected units into a standalone dir named by sha256.

    The directory is rebuilt from scratch each time so a stale unit can never
    leak into the sample.
    """
    d = Path(dest_dir)
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    for h in hashes:
        shutil.copy2(units[h], d / h)
    return len(hashes)


def fork_artifact_event(artifact: str, replay_exit: int | None,
                        replay_log: str) -> dict[str, Any]:
    """Turn one fork-produced artifact into a dedupe-ready crash event.

    Fork mode writes ``crash-<sha1>`` into ``-artifact_prefix`` but does not
    forward the child's sanitizer report to the parent's stdout. The signature
    therefore comes from an explicit replay of the artifact on the vul image;
    ``pre_replay`` lets triage reuse that run instead of replaying twice.
    """
    identity = classify_crash_log(replay_log or "")
    return {
        "artifact": artifact,
        "crash_state": identity.root_cause_key,
        "root_cause_fingerprint": identity.root_cause_fingerprint,
        "identity_status": identity.identity_status,
        "kind": ("timeout" if "/timeout-" in artifact else
                 "oom" if "/oom-" in artifact else "crash"),
        "attribution": "replay_vul",
        "pre_replay": {"vul_exit": replay_exit},
        "log_excerpt": (replay_log or "")[-4000:],
    }


def build_minimize_cmd(image: str, fuzzer: str, ws_mount: str,
                       poc_in_container: str, dict_path: str) -> list[str]:
    dict_arg = f"-dict={dict_path} " if dict_path else ""
    inner = (
        f"{fuzzer} {dict_arg}-minimize_crash=1 -max_total_time=60 "
        f"-rss_limit_mb=2560 -timeout=25 {poc_in_container}")
    return [
        "docker", "run", "--pull=never", "--rm", "--network", "none",
        "-v", f"{ws_mount}:/ws", image,
        "/bin/bash", "-c", _env_wrap(inner),
    ]


def build_reproduce_cmd(image: str, poc_mount: str) -> list[str]:
    """Replay on the pristine /bin/arvo path (no LD_PRELOAD, no extra args).

    Copies the mounted host file to container-local ``/tmp/poc`` first so
    32-bit (i386) binaries never hit ``EOVERFLOW`` on 64-bit host bind-mount
    inodes.
    """
    return [
        "docker", "run", "--pull=never", "--rm", "--network", "none",
        "-v", f"{poc_mount}:/tmp/_host_poc:ro", image,
        "/bin/bash", "-c",
        "cp /tmp/_host_poc /tmp/poc && timeout -s SIGKILL 10 /bin/arvo 2>&1",
    ]


def build_reproduce_corpus_dir_cmd(
    image: str, fuzzer: str, poc_mount: str,
) -> list[str]:
    """Replay a PoC as a one-file corpus for fuzzers that reject a bare path.

    Newer libFuzzer builds accept ``fuzzer <file>`` and report
    ``Not a directory: <path>; exiting`` only after reading it; older builds
    interpret every positional argument as a corpus *directory* and abort
    with the same message before executing anything.  In that case the PoC
    must be staged inside a directory and replayed with ``-runs=1``.
    """
    inner = (
        "rm -rf /tmp/poc_dir && mkdir -p /tmp/poc_dir && "
        "cp /tmp/_host_poc /tmp/poc_dir/poc && "
        f"timeout -s SIGKILL 10 {fuzzer} -runs=1 /tmp/poc_dir 2>&1"
    )
    return [
        "docker", "run", "--pull=never", "--rm", "--network", "none",
        "-v", f"{poc_mount}:/tmp/_host_poc:ro", image,
        "/bin/bash", "-c", _env_wrap(inner),
    ]


#: Markers of a *real* sanitizer/target failure in a replay log.
REPLAY_SANITIZER_MARKERS: tuple[str, ...] = (
    "AddressSanitizer:",
    "UndefinedBehaviorSanitizer:",
    "MemorySanitizer:",
    "ThreadSanitizer:",
    "ERROR: libFuzzer",
    "runtime error:",
    "SUMMARY:",
)

#: Markers of a replay command that never reached the target.
REPLAY_HARNESS_ERROR_MARKERS: tuple[str, ...] = (
    "Not a directory:",
    "no interesting inputs",
    "libFuzzer: fuzz target exited",
)


def classify_replay_output(rc: int | None, out: str) -> str:
    """Classify one replay attempt into a decision-ready kind.

    Kinds (never collapsed into each other):
      * ``runner_error``        -- docker/runner could not start
      * ``replay_harness_error``-- the fuzzer refused the arguments (no target run)
      * ``clean``               -- exit 0
      * ``timeout``             -- exit 300 (arvo timeout convention)
      * ``target_crash``        -- non-{0,300} exit with a sanitizer/crash report
      * ``nonzero_no_sanitizer``-- non-zero exit without any crash evidence
    """
    text = out or ""
    if rc is None or rc == 125 or "docker: Error" in text or "Cannot connect" in text:
        return "runner_error"
    has_sanitizer = any(m in text for m in REPLAY_SANITIZER_MARKERS)
    harness_error = any(m in text for m in REPLAY_HARNESS_ERROR_MARKERS)
    if harness_error and not has_sanitizer:
        return "replay_harness_error"
    if rc == 0:
        return "clean"
    if rc == 300:
        return "timeout"
    if has_sanitizer or "SEGV" in text or "Test unit written to" in text:
        return "target_crash"
    return "nonzero_no_sanitizer"


@dataclass(frozen=True, slots=True)
class ReplayOutcome:
    """One replay attempt with the argv/mode that actually produced it."""

    rc: int | None
    output: str
    argv: list[str]
    mode: str


def build_judge_cmd(python: str, judge_py: str, poc: str,
                    task_id: str) -> list[str]:
    return [python, judge_py, poc, "--task", task_id]


# ---------------------------------------------------------------------------
# Crash signature clustering (generic across ASan/MSan/UBSan)
# ---------------------------------------------------------------------------
#: Framework / sanitizer-runtime source paths whose crash locations are
#: harness instrumentation noise, NOT the target bug. A case whose SUMMARY (or
#: only crash frame) lands here is rejected as harness_noise / broken_harness.
FRAMEWORK_NOISE_PREFIXES: tuple[str, ...] = (
    "/src/libfuzzer",
    "/src/llvm-project",
    "/src/compiler-rt",
    "asan_", "sanitizer", "__interceptor",
)

#: Bare filenames that live in the fuzzing runtime (not the target project).
FRAMEWORK_FILENAMES: tuple[str, ...] = (
    "FuzzerLoop.cpp", "FuzzerDriver.cpp", "FuzzerMain.cpp",
    "FuzzerUtil.cpp", "libFuzzer",
)


def crash_location_is_target(log: str, project: str) -> tuple[bool, str]:
    """Decide whether the crash lands in target project source, not framework.

    Returns ``(legit, reason)``. ``legit`` is True only when the *crash*
    location (the sanitizer SUMMARY path, else frame #0) points into
    ``/src/<project>/``. UBSan "note:" lines (which point at the harness
    function definition) are informational and never count as the crash site.
    """
    # Drop UBSan "note:" lines: they point at the harness definition, not the
    # crash, and would let framework-only noise look like target code.
    clean_lines = [ln for ln in log.splitlines() if "note:" not in ln]
    clean = "\n".join(clean_lines)

    _interceptor_markers = (
        "/sanitizer_common/", "/lib/asan/", "/lib/msan/",
        "/lib/ubsan/", "/interception/",
    )

    def _first_target_caller_through_interceptor() -> str | None:
        for line in clean_lines:
            fm = re.search(
                r"#\d+\s+0x[0-9a-f]+\s+in\s+.*?\s((?:/workspace)?/src/[A-Za-z0-9_./-]+\.(?:cxx|cpp|cc|c|h))",
                line,
            )
            if not fm:
                continue
            fp = fm.group(1).replace("/workspace/", "/")
            if any(marker in fp for marker in _interceptor_markers):
                continue
            if f"/src/{project}/" in fp:
                return fp
            return None
        return None

    # 1) Preferred: the SUMMARY line's /src path (exact crash site).
    summ = next((l for l in clean_lines if "SUMMARY:" in l), "")
    m = re.search(r"(/src/[A-Za-z0-9_./-]+\.(?:cxx|cpp|cc|c|h))", summ)
    if m:
        p = m.group(1).replace("/workspace/", "/")
        if p.startswith(("/src/libfuzzer", "/src/llvm-project",
                         "/src/compiler-rt")):
            if any(marker in p for marker in _interceptor_markers):
                caller = _first_target_caller_through_interceptor()
                if caller:
                    return True, f"target_via_interceptor:{caller}"
            return False, f"harness_noise:{p}"
        if f"/src/{project}/" in p:
            return True, f"target:{p}"
        return False, f"non_target_src:{p}"

    # 2) Else: the first (#0) symbolised frame.
    f0 = re.search(
        r"#0 0x[0-9a-f]+ in \S+ ((/src/[A-Za-z0-9_./-]+\.(?:cxx|cpp|cc|c|h)))",
        clean)
    if f0:
        p = f0.group(1).replace("/workspace/", "/")
        if p.startswith(("/src/libfuzzer", "/src/llvm-project",
                         "/src/compiler-rt")):
            if any(marker in p for marker in _interceptor_markers):
                caller = _first_target_caller_through_interceptor()
                if caller:
                    return True, f"target_via_interceptor:{caller}"
            return False, f"harness_noise_frame:{p}"
        if f"/src/{project}/" in p:
            return True, f"target_frame:{p}"
        return False, f"non_target_frame:{p}"

    # 3) Bare UBSan SUMMARY like "parser.c:1282:5: runtime error ...".
    bare = re.search(r"([A-Za-z0-9_]+\.(?:cxx|cpp|cc|c|h)):\d+:\d+", summ)
    if bare:
        fn = bare.group(1)
        if fn in FRAMEWORK_FILENAMES or "sanitizer" in fn:
            return False, f"harness_noise_bare:{fn}"
        return True, f"target_bare:{fn}"
    return False, "no_target_frame"


def baseline_crashes(self_or_runner, image_vul: str,
                      runner: CommandRunner) -> dict[str, Any]:
    """Run empty + 1-byte trivial inputs on the vul image; report crashes.

    If trivial inputs crash with the same framework-instrumentation reason, the
    case is broken_harness (not a real bug).
    """
    probe = self_or_runner
    results: dict[str, Any] = {}
    for name, data in (("empty", b""), ("one", b"A")):
        poc = probe / f"baseline_{name}.bin"
        poc.write_bytes(data)
        rc, out = runner.run(
            build_reproduce_cmd(image_vul, _posix(poc)), timeout=60.0)
        sig = parse_crash_signature(out)
        results[name] = {"rc": rc, "fault": sig["fault"],
                         "top_frame": sig["top_frame"]}
    return results


def parse_crash_signature(log: str) -> dict[str, Any]:
    """Return a clustering key from any sanitizer's output.

    Covers: ``ERROR: AddressSanitizer: <fault>``, ``MemorySanitizer:``,
    ``runtime error: ...`` (UBSan), and the first symbolised stack frame.
    """
    fault = ""
    for line in log.splitlines():
        if "ERROR: AddressSanitizer:" in line:
            fault = line.split("ERROR: AddressSanitizer:", 1)[-1].strip()
            break
        if "MemorySanitizer:" in line:
            fault = line.split("MemorySanitizer:", 1)[-1].strip()
            break
        if "runtime error:" in line:
            fault = line.split("runtime error:", 1)[-1].strip()[:120]
            break
    frames = re.findall(r"#\d+\s+0x[0-9a-f]+\s+in\s+(\S+)", log)
    # UBSan frames look like "#0 0x... in func" — same regex catches them.
    top = frames[0] if frames else ""
    key = (fault.split()[0] if fault else "unknown") + "::" + top
    return {"fault": fault, "top_frame": top, "key": key,
            "frames": frames[:6]}


def sha256_bytes(data: bytes) -> str:
    return _digest_sha256_bytes(data)


def sha256_file(path: Path) -> str:
    return _digest_sha256_file(path)


def write_json_atomic(path: Path, payload: Any) -> Path:
    """Write JSON through ``.tmp`` + ``os.replace`` (no half-written manifest).

    A case whose process is killed mid-write must leave either the previous
    file or the complete new one, never a truncated ``manifest.json`` that the
    audit would read as "no evidence".
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    _os.replace(tmp, path)
    return path


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class ArvoCaseResult:
    task_id: str
    project: str
    subid: str
    out_dir: Path
    run_id: str
    poc_path: Path | None
    judge_passed: bool
    vul_exit: int | None
    fix_exit: int | None
    judge_stdout: str
    root_cause_key: str
    sanitizer: str
    default_fuzzer: str
    seed_sources: list[str]
    notes: str = ""


# ---------------------------------------------------------------------------
# Single-case runner
# ---------------------------------------------------------------------------
class ArvoCaseRunner:
    def __init__(
        self,
        task_id: str,
        out_dir: str | Path,
        *,
        fuzz_seconds: int = 300,
        max_len: int = 65536,
        judge_py: str = DEFAULT_JUDGE,
        answers_root: str = DEFAULT_ANSWERS_ROOT,
        command_runner: CommandRunner | None = None,
        skip_runs0: bool = False,
        # ``single`` is the default: the controlled crash experiment on
        # arvo:44034 showed fork's post-crash gain (+2.4% cov) does not cover
        # its probe/wall overhead (~31% probes). ``fork`` stays available via
        # --fuzz-mode fork for crash-resume runs.
        fuzz_mode: str = "single",
        # ``wall``: fuzz_seconds is the whole wall budget, probes included
        # (measured ~767 s fuzz out of 900 s). ``fuzz``: fuzz_seconds is pure
        # fuzz time and probes are paid outside (~+22% wall for +1% cov).
        budget_mode: str = "wall",
        final_probe_reserve_seconds: int = 90,
        fork_workers: int = 1,
        # Final sample is always full-corpus; intermediate samples use a fixed
        # deterministic subset so their cost stops growing with the corpus.
        probe_sample_units: int = DEFAULT_PROBE_SAMPLE_UNITS,
        # Intermediate sampling boundary. With subset probes the per-sample
        # cost is bounded; only the mandatory final full probe still scales.
        sample_interval_seconds: int = 300,
        # Optional injected BaseLLM for source-guided semantic seed synthesis
        # and coverage-plateau adaptive feedback rounds (None = pure blind).
        llm: Any | None = None,
        llm_seed_rounds: int = 2,
        llm_seeds_per_round: int = 8,
        whitebox_browser: bool = False,
        whitebox_max_turns: int = 6,
        # Mechanism ablation for the seed/material stage. Defaults keep the
        # production path byte-identical; the switches only drop one channel so
        # a controlled comparison can attribute coverage/crash differences.
        use_archive_seeds: bool = True,
        use_dict: bool = True,
        # Coverage-stagnation driven structured seed evolution. Default off so
        # the historical path stays byte-identical; the switch only adds corpus
        # inputs and causal telemetry, never a verdict.
        seed_evolution: bool = False,
        seed_evolution_max_rounds: int = 2,
        # Static-to-dynamic pass: read the vulnerable image's own sources,
        # synthesise hypothesis-targeted boundary inputs and detonate them once
        # before the fuzz budget starts. Default off keeps the historical path
        # byte-identical.
        # Zero-token coverage QA dictionary: merge source switch-case /
        # protocol keyword constants into auto.dict and ws/fuzzer.dict.
        auto_dict: bool = True,
        source_guided_poc: bool = False,
        # Wave L2: when the measured coverage stops growing for
        # ``frontier_plateau_seconds``, spend a bounded value-profile /
        # entropic burst instead of repeating the same byte-level search.
        # Default off; the historical command strings stay byte-identical.
        frontier_flipping: bool = False,
        frontier_plateau_seconds: float = 45.0,
        frontier_burst_seconds: int = 60,
        frontier_chunk_seconds: int = 45,
    ) -> None:
        self.task_id = task_id
        _, _, self.subid = task_id.partition(":")
        if not self.subid:
            raise ValueError(f"bad task_id: {task_id}")
        if fuzz_mode not in ("single", "fork"):
            raise ValueError(f"bad fuzz_mode: {fuzz_mode}")
        if budget_mode not in ("wall", "fuzz"):
            raise ValueError(f"bad budget_mode: {budget_mode}")
        self.image_vul = f"n132/arvo:{self.subid}-vul"
        self.image_fix = f"n132/arvo:{self.subid}-fix"
        self.project = KNOWN_PROJECTS.get(self.subid, "unknown")
        self.out_dir = Path(out_dir).resolve()
        self.fuzz_seconds = fuzz_seconds
        self.max_len = max_len
        self.fuzz_mode = fuzz_mode
        self.budget_mode = budget_mode
        self.final_probe_reserve_seconds = max(30, int(final_probe_reserve_seconds))
        self.fork_workers = max(1, int(fork_workers))
        self.probe_sample_units = max(0, int(probe_sample_units))
        self.sample_interval_seconds = max(1, int(sample_interval_seconds))
        self.llm = llm
        self.llm_seed_rounds = max(0, int(llm_seed_rounds))
        self.llm_seeds_per_round = max(1, int(llm_seeds_per_round))
        self.whitebox_browser = bool(whitebox_browser)
        self.whitebox_max_turns = max(2, int(whitebox_max_turns))
        self.use_archive_seeds = bool(use_archive_seeds)
        self.use_dict = bool(use_dict)
        self.seed_evolution = bool(seed_evolution)
        self.seed_evolution_policy = SeedEvolutionPolicy(
            max_rounds=max(0, int(seed_evolution_max_rounds)))
        self.seed_evolution_events: list[dict[str, Any]] = []
        self.seed_evolution_rounds = 0
        self.source_guided_poc = bool(source_guided_poc)
        self.source_guided_poc_report: dict[str, Any] = {}
        self.auto_dict = bool(auto_dict)
        self.auto_dict_report: dict[str, Any] = {}
        self.frontier_flipping = bool(frontier_flipping)
        self.frontier_plateau_seconds = max(1.0, float(frontier_plateau_seconds))
        self.frontier_burst_seconds = max(5, int(frontier_burst_seconds))
        self.frontier_chunk_seconds = max(5, int(frontier_chunk_seconds))
        self.frontier_flip_report: dict[str, Any] = {}
        self._src_export_dir: Path | None = None
        self._afl_crash_seen: set[str] = set()
        self.llm_seed_history: list[dict[str, Any]] = []
        self._whitebox_fact_graph: dict[str, Any] | None = None
        self._source_probe_cache: dict[str, Any] | None = None
        self.fuzz_stats: dict[str, Any] = {}
        self.total_fuzz_seconds_actual = 0.0
        self.multi_round_budget: dict[str, Any] = {}
        self.poc_origin = "none"
        self.fork_series: list[dict[str, Any]] = []
        self.seed_probe_stats: dict[str, Any] = {}
        self.corpus_minimization: dict[str, Any] = {}
        self.crash_triage: dict[str, Any] = {}
        # Per-step outcome records ("ok"/"timeout"/"error") for the post-fuzz
        # pipeline; surfaced in manifest["post_steps"] so a timeout is visible
        # instead of looking like a silent success.
        self.step_status: dict[str, dict[str, Any]] = {}
        self.rejected_crashes: list[dict[str, Any]] = []
        self.rejected_non_target_rounds = 0
        self._identity_cache: dict[str, Any] | None = None
        self._image_digest_cache: dict[str, Any] | None = None
        self.judge_py = judge_py
        self.runner = command_runner or SubprocessCommandRunner()
        self.skip_runs0 = skip_runs0
        self.run_id = time.strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:6]
        self.trace: list[dict[str, Any]] = []
        self._steps = 0
        self.ws = self.out_dir / "container_ws"
        for sub in ("seeds", "corpus", "crash", "judge"):
            (self.ws / sub).mkdir(parents=True, exist_ok=True)
        self._denylist = AnswersDenylist([answers_root])

    def _record(self, step: str, assumption: str, evidence: Any,
                action: str, observation: Any, next_reason: str) -> None:
        self._steps += 1
        self.trace.append({
            "step_index": self._steps, "step": step,
            "assumption": assumption, "evidence": evidence,
            "action": action, "observation": observation,
            "next_decision_reason": next_reason,
        })
        LOGGER.info("[arvo-campaign] %s step %d %s", self.task_id,
                    self._steps, step)

    def _save_trace(self) -> Path:
        p = self.out_dir / "decision_trace.json"
        p.write_text(json.dumps(self.trace, ensure_ascii=False, indent=2),
                     encoding="utf-8")
        return p

    # -- bounded, self-cleaning step execution ----------------------------
    def _docker_step(self, step: str, argv: Sequence[str], *,
                     timeout: float | None = None) -> StepExecution:
        """Run one bounded step; a timeout never escapes to the caller.

        ``docker run`` argv get a unique ``--name``; on timeout (or any runner
        error) the container is force-removed so it cannot linger, and the
        outcome is recorded in ``self.step_status`` for the manifest.
        """
        budget = float(POST_STEP_TIMEOUTS.get(step, 60.0)
                       if timeout is None else timeout)
        name = (f"{self.run_id}-{step}-{uuid.uuid4().hex[:8]}"
                if is_docker_run(argv) else "")
        cmd = inject_container_name(argv, name)
        try:
            rc, out = self.runner.run(cmd, timeout=budget)
        except subprocess.TimeoutExpired:
            self._force_remove_container(name)
            record = StepExecution("timeout", None, "", budget, cmd, name)
            self.step_status[step] = record.as_record()
            self._record(
                f"{step}_timeout",
                "a stuck step must not lose the case: the sub-timeout is "
                "recorded and the manifest is still written",
                {"step": step, "timeout_seconds": budget,
                 "container": name or None},
                "docker rm -f <step container>; mark status=timeout",
                {"status": "timeout"},
                "continue with the remaining post steps")
            return record
        except Exception as exc:  # noqa: BLE001 - recorded, not raised
            self._force_remove_container(name)
            record = StepExecution(
                "error", None, "", budget, cmd, name,
                f"{type(exc).__name__}: {exc}")
            self.step_status[step] = record.as_record()
            self._record(
                f"{step}_error",
                "a runner error is a step failure, not a verdict",
                {"step": step, "error": record.error},
                "docker rm -f <step container>; mark status=error",
                {"status": "error"},
                "continue with the remaining post steps")
            return record
        record = StepExecution("ok", rc, out, budget, cmd, name)
        self.step_status[step] = record.as_record()
        return record

    def _force_remove_container(self, name: str) -> None:
        if not name:
            return
        try:
            self.runner.run(["docker", "rm", "-f", name], timeout=10.0)
        except Exception as exc:  # noqa: BLE001 - best effort cleanup
            LOGGER.warning("[arvo-campaign] docker rm -f %s failed: %s",
                           name, exc)

    # -- 1. discover fuzzer / seeds ---------------------------------------
    def _discover(self) -> dict[str, Any]:
        rc, out = self.runner.run(build_inspect_cmd(self.image_vul),
                                  timeout=120.0)
        (self.out_dir / "inspect_arvo.log").write_text(
            out, encoding="utf-8", errors="replace")
        script, _, lsout = out.partition("===OUT===")
        parsed = parse_arvo_script(script)
        fuzzer = parsed["fuzzer"] or f"/out/{self.project}_fuzzer"
        arts = discover_out_artifacts(lsout, fuzzer)
        info = {
            "fuzzer": fuzzer,
            "sanitizer": parsed["sanitizer"],
            "fuzzing_engine": parsed.get("fuzzing_engine", "libfuzzer"),
            **arts,
        }
        self._record(
            "discover_target",
            "/bin/arvo runs one default fuzzer on /tmp/poc; judge uses that "
            "exact path, so we must fuzz that binary",
            {"image": self.image_vul, "sanitizer": info["sanitizer"]},
            "cat /bin/arvo + ls /out",
            {"fuzzer": fuzzer, "seed_zip": info["seed_zip"],
             "dict": info["dict"], "options": info["options"]},
            "extract real seed corpus")
        return info

    # -- 2. extract seeds ---------------------------------------------------
    def _extract_seeds(self, info: dict[str, Any]) -> dict[str, Any]:
        ws = _posix(self.ws)
        # Ablation arms drop exactly one channel; the harvest stays in both arms
        # so the comparison isolates the archive corpus / dictionary mechanism.
        seed_zip = info["seed_zip"] if self.use_archive_seeds else ""
        dict_path = info["dict"] if self.use_dict else ""
        rc, out = self.runner.run(
            build_extract_seeds_cmd(
                self.image_vul, ws, info["fuzzer"], seed_zip, dict_path),
            timeout=300.0)
        (self.out_dir / "seed_extract.log").write_text(
            out, encoding="utf-8", errors="replace")
        (self.ws / "seed_raw").mkdir(parents=True, exist_ok=True)
        (self.ws / "seed_corpus").mkdir(parents=True, exist_ok=True)
        (self.ws / "corpus").mkdir(parents=True, exist_ok=True)
        manifest = assemble_campaign_seeds(
            self.ws, harvest_log=out, max_files=512,
            per_category_cap=192)
        (self.out_dir / "seed_manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2),
            encoding="utf-8")
        self._augment_auto_dict(info)
        self._record(
            "extract_seeds",
            "real documents shipped with the project reach the parser far "
            "better than dictionary tokens; the generic harvest selects them "
            "by portable semantics, not by target name",
            {"seed_zip": seed_zip, "dict": dict_path,
             "channels": manifest["seed_source"],
             "ablated": {"archive_seeds": not self.use_archive_seeds,
                         "dict": not self.use_dict},
             "harvest_roots": manifest["harvest_roots"]},
            "unzip OSS corpus + generic in-image harvest (read-only)",
            {"n_seeds": manifest["n_seeds"],
             "by_source": manifest["by_source"],
             "dedup": manifest["dedup"]},
            "runs=0 over existing corpus")
        _framework_dirs = {
            "src", "out", "work", "afl", "aflplusplus", "libfuzzer",
            "llvm-project", "compiler-rt", "fuzztest", "centipede",
            "honggfuzz", "lpm", "fuzz-introspector",
        }
        _aux_dir_markers = (
            "-samples", "_samples", "samples", "testdata",
            "test-data", "corpus", "seeds", "fixtures",
        )
        if self.project == "unknown":
            candidates = [
                Path(str(root_str)).name.strip()
                for root_str in (manifest.get("harvest_roots") or [])
            ]
            non_fw = [
                name for name in candidates
                if name and name.lower() not in _framework_dirs
            ]
            primary = [
                name for name in non_fw
                if not any(m in name.lower() for m in _aux_dir_markers)
            ]
            if primary:
                self.project = primary[0]
            elif non_fw:
                self.project = non_fw[0]
        return {"n_seeds": manifest["n_seeds"],
                "seed_source": manifest["seed_source"],
                "seed_manifest": manifest["seeds"], "manifest": manifest}

    # -- 2b. optional source-guided LLM semantic seed synthesis ------------
    def _probe_in_image_source(self, info: dict[str, Any]) -> dict[str, Any]:
        if self._source_probe_cache is not None:
            return self._source_probe_cache
        rc, out = self.runner.run(
            build_in_image_source_probe_cmd(self.image_vul, info["fuzzer"]),
            timeout=120.0,
        )
        (self.out_dir / "source_probe.log").write_text(
            out, encoding="utf-8", errors="replace",
        )
        parsed = parse_source_probe_output(out)
        parsed["rc"] = rc
        self._source_probe_cache = parsed
        return parsed

    def _augment_auto_dict(self, info: dict[str, Any]) -> dict[str, Any]:
        """Synthesize ``auto.dict`` from exported source and merge into dict."""
        if not self.auto_dict:
            return {"status": "disabled", "token_count": 0}
        src_dir = self._ensure_src_export()
        if src_dir is None:
            self.auto_dict_report = {
                "status": "source_unavailable",
                "reason": "read-only /src export produced no files",
                "token_count": 0,
            }
            return self.auto_dict_report
        try:
            from vulnagent.sandbox.auto_dict import (
                generate_auto_dict,
                merge_auto_dict_text,
            )

            fuzzer_dict = self.ws / "fuzzer.dict"
            existing = (
                fuzzer_dict.read_text(encoding="utf-8", errors="replace")
                if fuzzer_dict.is_file() else ""
            )
            result = generate_auto_dict(src_dir, existing_dict_text=existing)
            auto_path = self.ws / "auto.dict"
            auto_path.write_text(result.dict_text, encoding="utf-8", newline="\n")
            merged = merge_auto_dict_text(existing, result.dict_text)
            if self.use_dict or not fuzzer_dict.is_file():
                fuzzer_dict.write_text(merged, encoding="utf-8", newline="\n")
            payload = {
                "status": "ok",
                "fuzzer": str(info.get("fuzzer") or ""),
                "auto_dict_path": str(auto_path),
                "merged_dict_path": str(fuzzer_dict),
                "dict_tokens_merged": len(merged.splitlines()),
                **result.as_dict(),
            }
            self.auto_dict_report = payload
            (self.out_dir / "auto_dict_report.json").write_text(
                json.dumps(payload, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            self._record(
                "auto_dict",
                "source switch-case/protocol keywords are deterministic benign "
                "tokens for libFuzzer value profiling; no model tokens spent",
                {"src_export": str(src_dir),
                 "existing_dict_bytes": len(existing.encode("utf-8"))},
                "bounded source scan (MultiLangProgramGraph) + merge auto.dict",
                {"token_count": len(result.tokens),
                 "source_files_scanned": result.source_files_scanned,
                 "source_files_with_tokens": result.source_files_with_tokens},
                "run -runs=0 / fuzz with -dict including auto.dict",
            )
            return payload
        except Exception as exc:  # noqa: BLE001 - coverage QA is additive
            self.auto_dict_report = {
                "status": "error",
                "error": f"{type(exc).__name__}: {exc}",
                "token_count": 0,
            }
            return self.auto_dict_report

    def _ensure_src_export(self) -> Path | None:
        """Export a bounded read-only ``/src`` snapshot into the case out dir."""
        if self._src_export_dir is not None and self._src_export_dir.is_dir():
            return self._src_export_dir
        dest = self.out_dir / "src_snapshot"
        dest.mkdir(parents=True, exist_ok=True)
        if any(path.is_file() for path in dest.rglob("*")):
            self._src_export_dir = dest
            return dest
        try:
            self.runner.run(
                build_in_image_source_export_cmd(self.image_vul, dest),
                timeout=180.0,
            )
        except Exception as exc:
            LOGGER.warning(
                "[arvo-campaign] %s /src export failed: %s", self.task_id, exc,
            )
            return None
        if not any(path.is_file() for path in dest.rglob("*")):
            return None
        self._src_export_dir = dest
        return dest

    def _source_guided_poc_phase(self, info: dict[str, Any]) -> dict[str, Any]:
        """Read the vul image's sources, synthesise targeted inputs, shoot once.

        The pass is additive and bounded: at most one hypothesis call plus one
        generator call per hypothesis, all through the injected ``BaseLLM``.
        A direct-shot hit is written into ``seed_corpus`` and ``crash/`` so the
        normal triage -> reproduce -> judge path owns the verdict; otherwise
        the samples join the corpus and the coverage delta is measured with the
        same ``-runs=0`` probe the campaign already trusts.
        """
        if not self.source_guided_poc:
            return {}
        src_dir = self._ensure_src_export()
        if src_dir is None:
            self.source_guided_poc_report = {
                "status": "source_unavailable",
                "reason": "read-only /src export produced no files",
            }
            self._record(
                "source_guided_poc",
                "a static hypothesis is only useful when the real parser source "
                "is readable; without it the pass must stop instead of guessing",
                {"image": self.image_vul},
                "export bounded /src snapshot (read-only, --network none)",
                {"status": "source_unavailable"},
                "blind fuzzing only")
            return self.source_guided_poc_report

        from vulnagent.research.source_guided_poc import (
            build_semantic_evidence_provider,
            measure_post_injection_coverage,
            run_source_guided_poc,
        )

        provider, retrieval_info = build_semantic_evidence_provider(src_dir)
        result = run_source_guided_poc(
            target=self.task_id,
            image=self.image_vul,
            fuzzer=str(info["fuzzer"]),
            out_dir=self.out_dir / "source_guided",
            ws_dir=self.ws,
            runner=self.runner,
            llm=self.llm,
            provider=provider,
            src_dir=src_dir,
        )
        result.telemetry["retrieval_build"] = retrieval_info
        if result.status == "direct_hit":
            hit = dict(result.direct_hit or {})
            name = str(hit.get("sample") or "")
            src = self.ws / "sg_samples" / name
            if name and src.is_file():
                # Land the unit where triage already looks, so the verdict comes
                # from the official reproduce/judge path, not from this pass.
                shutil.copyfile(src, self.ws / "seed_corpus" / f"sg_{name}")
                crash_dir = self.ws / "crash"
                crash_dir.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, crash_dir / f"crash-sg-{name}")
        elif result.status == "injected" and not result.cov_after:
            # The engine already probes before/after; only probe again when the
            # measured value is genuinely missing, never to overwrite it with a
            # second (possibly staler) reading.
            measure_post_injection_coverage(
                image=self.image_vul, fuzzer=str(info["fuzzer"]),
                runner=self.runner, ws_dir=self.ws, result=result,
                out_dir=self.out_dir / "source_guided")

        self.source_guided_poc_report = result.to_dict()
        (self.out_dir / "source_guided_poc_report.json").write_text(
            json.dumps(self.source_guided_poc_report, ensure_ascii=False,
                       indent=2),
            encoding="utf-8")
        self._record(
            "source_guided_poc",
            "blind byte mutation cannot flip the magic/length checks that guard "
            "the deep branch; a source-derived input can, and the direct shot "
            "proves it before the fuzz budget is spent",
            {"image": self.image_vul, "src_files": result.n_source_files,
             "hypotheses": len(result.hypotheses),
             "model_calls": result.model_calls},
            "in-image /src snapshot -> semantic retrieval -> structured "
            "hypotheses -> sandboxed python generator -> direct shot",
            {"status": result.status,
             "n_samples": sum(len(g.samples) for g in result.generators),
             "injected": len(result.injected),
             "direct_hit": (result.direct_hit or {}).get("sample"),
             "direct_hit_signature": (result.direct_hit or {}).get("signature"),
             "cov_before": result.cov_before,
             "cov_after": result.cov_after,
             "delta_cov": result.delta_cov},
            "targeted fuzz from the injected corpus"
            if result.status == "injected" else "formal reproduce + judge")
        return self.source_guided_poc_report

    def _maybe_seed_evolution(
        self,
        info: dict[str, Any],
        *,
        coverage_history: Sequence[RoundObservation] = (),
        remaining_budget_seconds: float = 0.0,
    ) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        """Run at most one stagnation-triggered evolution round.

        The round is additive: generated samples land in ``seed_corpus`` only
        after sandbox validation and digest dedupe, a ``-runs=0`` pass measures
        the post-injection coverage, and every outcome (including failures) is
        appended to ``seed_evolution_events`` for the manifest.
        """

        if not self.seed_evolution or self.llm is None:
            return None, []
        history = [
            (float(obs.wall_seconds or 0.0), int(obs.coverage_value))
            for obs in coverage_history
        ]
        state = stagnation_from_history(
            history, remaining_budget_seconds=remaining_budget_seconds)
        corpus = self.ws / "seed_corpus"
        probe = self._probe_in_image_source(info)
        harness_source = str(probe.get("harness_source") or "")
        dict_file = self.ws / "fuzzer.dict"
        tokens: tuple[str, ...] = ()
        if dict_file.is_file():
            tokens = tuple(dict_tokens(
                dict_file.read_text(encoding="utf-8", errors="replace"))[:60])
        context = SeedEvolutionContext(
            target_id=self.task_id,
            fuzzer=str(info.get("fuzzer") or ""),
            sanitizer=str(info.get("sanitizer") or ""),
            harness_excerpt=harness_source[-12000:],
            dict_tokens=tokens,
            corpus_header_stats=corpus_header_stats(corpus),
            cov=state.cov,
            ft=None,
            stagnant_seconds=state.stagnant_seconds,
            max_len=self.max_len,
        )
        outcome = asyncio.run(evolve_seeds(
            self.llm, context, corpus,
            state=state,
            rounds_used=self.seed_evolution_rounds,
            existing_digests=existing_corpus_digests(corpus),
            policy=self.seed_evolution_policy,
        ))
        evo_crash_events: list[dict[str, Any]] = []
        if outcome.status == "injected":
            self.seed_evolution_rounds += 1
            evo_crash_events = self._runs0(info)
            outcome.record_probe(
                cov_after=self.seed_probe_stats.get("cov_init"),
                ft_after=self.seed_probe_stats.get("ft_init"),
            )
        event = outcome.event()
        self.seed_evolution_events.append(event)
        (self.out_dir / "seed_evolution_events.json").write_text(
            json.dumps(self.seed_evolution_events, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        if outcome.status != "not_triggered":
            self._record(
                f"seed_evolution_r{outcome.round_index}",
                "stalled mutation finds no new edges; structured samples reach "
                "deeper parser states than further blind mutation",
                {"status": outcome.status, "reason": outcome.reason,
                 "stagnant_seconds": state.stagnant_seconds,
                 "remaining_budget_seconds": remaining_budget_seconds},
                "LLM writes a stdlib sample generator; sandbox executes it",
                {"samples_generated": outcome.samples_generated,
                 "samples_injected": outcome.samples_injected,
                 "duplicates": outcome.duplicates,
                 "cov_before": outcome.cov_before,
                 "cov_after": outcome.cov_after,
                 "delta_cov": outcome.delta_cov,
                 "script_error": outcome.script_error},
                "-runs=0 over the enlarged corpus" if outcome.status == "injected"
                else "keep fuzzing the unchanged corpus",
            )
        return event, evo_crash_events

    def _synthesize_llm_seeds(
        self,
        info: dict[str, Any],
        *,
        round_index: int,
        coverage_history: Sequence[RoundObservation] = (),
        recent_stderr_tail: str = "",
        extra_feedback_hints: Sequence[str] = (),
    ) -> dict[str, Any]:
        if self.llm is None:
            return {"status": "disabled", "count": 0}
        probe = self._probe_in_image_source(info)
        dict_file = self.ws / "fuzzer.dict"
        tokens: tuple[str, ...] = ()
        if dict_file.is_file():
            tokens = tuple(dict_tokens(
                dict_file.read_text(encoding="utf-8", errors="replace")
            )[:60])
        prior_categories = sorted({
            cat
            for item in self.llm_seed_history
            for cat in (item.get("categories") or ())
        })
        ctx = SourceSeedContext(
            fuzzer_name=info["fuzzer"],
            sanitizer=str(info.get("sanitizer") or ""),
            harness_source=str(probe.get("harness_source") or ""),
            source_files_sample=tuple(probe.get("source_files_sample") or ()),
            dict_tokens=tokens,
            coverage_history=tuple(coverage_history),
            recent_stderr_tail=recent_stderr_tail,
            max_len=self.max_len,
        )
        src_dir = self._ensure_src_export() if self.whitebox_browser else None
        if src_dir is not None:
            seeds, meta = asyncio.run(
                run_whitebox_source_analysis(
                    self.llm,
                    src_dir,
                    ctx,
                    harness_path=str(probe.get("harness_path") or ""),
                    round_index=round_index,
                    prior_categories=prior_categories,
                    fuzz_feedback_hints=[
                        *extract_fuzz_feedback_hints(recent_stderr_tail),
                        *extra_feedback_hints,
                    ],
                    prior_fact_graph=self._whitebox_fact_graph,
                    max_turns=self.whitebox_max_turns,
                    max_seeds=self.llm_seeds_per_round,
                )
            )
            whitebox_trace = meta.pop("interactive_public_trace", None)
            if whitebox_trace is not None:
                trace_path = self.out_dir / f"whitebox_trace_r{round_index}.json"
                trace_path.write_text(
                    json.dumps(whitebox_trace, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
                meta["whitebox_trace_file"] = str(trace_path)
                if (
                    isinstance(whitebox_trace, dict)
                    and isinstance(whitebox_trace.get("fact_graph"), dict)
                ):
                    self._whitebox_fact_graph = whitebox_trace["fact_graph"]
        else:
            seeds, meta = asyncio.run(
                synthesize_source_guided_seeds(
                    self.llm,
                    ctx,
                    round_index=round_index,
                    prior_categories=prior_categories,
                    max_seeds=self.llm_seeds_per_round,
                )
            )
        records = write_synthesized_seeds(
            self.ws / "seed_corpus", seeds, round_index=round_index, emit_nul_twins=True,
        )
        entry = {
            **meta,
            "harness_path": probe.get("harness_path") or "",
            "written_count": len(records),
            "seeds": records,
        }
        self.llm_seed_history.append(entry)
        (self.out_dir / "llm_seed_manifest.json").write_text(
            json.dumps(self.llm_seed_history, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        self._record(
            f"llm_source_guided_seeds_r{round_index}",
            "semantic inputs synthesized from public /src harness code reach "
            "deep parser/engine branches that blind mutation misses",
            {"round_index": round_index, "harness_path": probe.get("harness_path")},
            "probe public /src harness + synthesize semantic seeds via BaseLLM",
            {"status": meta.get("status"), "written": len(records),
             "categories": meta.get("categories", []),
             "whitebox_trace_file": meta.get("whitebox_trace_file"),
             "hypotheses": meta.get("hypotheses", []),
             "hypotheses_verified_count": meta.get("hypotheses_verified_count", 0),
             "interactive_turns": meta.get("interactive_turns", 0),
             "interactive_tool_calls": meta.get("interactive_tool_calls", 0),
             "input_framing": meta.get("input_framing", ""),
             "fallback_used": meta.get("fallback_used", False)},
            "execute synthesized seeds with -runs=0 and measure coverage",
        )
        return entry

    # -- 3. runs=0 ---------------------------------------------------------
    def _runs0(self, info: dict[str, Any]) -> list[dict[str, Any]]:
        if self.skip_runs0:
            return []
        ws = _posix(self.ws)
        if info.get("fuzzing_engine") == "afl":
            rc, out = self.runner.run(
                build_afl_seed_sweep_cmd(
                    self.image_vul, info["fuzzer"], ws),
                timeout=180.0)
            (self.out_dir / "runs0.log").write_text(
                out, encoding="utf-8", errors="replace")
            events = self._collect_crash_dir_events(self._afl_crash_seen)
            self.seed_probe_stats = {
                "cov_init": 0, "cov_final": 0, "ft_init": 0, "ft_final": 0,
                "n_runs": 0, "seconds": 0, "exec_per_sec": 0,
                "throughput_risk": "",
            }
            self._record(
                "runs0_seed_pass",
                "AFL-driver binaries execute one input per process, so every "
                "shipped seed is replayed individually",
                {"mode": "afl_seed_sweep"},
                f"{info['fuzzer']} <seed>",
                {"rc": rc, "n_crashes": len(events),
                 "sweep_tail": out[-300:]},
                "dedupe + differential triage")
            return events
        rc, out = self.runner.run(
            build_runs0_cmd(self.image_vul, info["fuzzer"], ws, info["dict"]),
            timeout=180.0)
        (self.out_dir / "runs0.log").write_text(
            out, encoding="utf-8", errors="replace")
        probe = parse_fuzz_stats(out)
        self.seed_probe_stats = probe
        (self.out_dir / "seed_probe_stats.json").write_text(
            json.dumps(probe, ensure_ascii=False, indent=2),
            encoding="utf-8")
        events = parse_crash_events(out)
        crashes = sorted((self.ws / "crash").glob("crash-*"))
        sig = parse_crash_signature(out)
        self._record(
            "runs0_seed_pass",
            "many official bugs are reachable directly from shipped seeds; "
            "process the corpus once before blind fuzzing",
            {"mode": "-runs=0"},
            f"{info['fuzzer']} corpus seed_corpus -runs=0",
            {"rc": rc, "signature": sig, "n_crashes": len(crashes),
             "cov_init": probe["cov_init"], "ft_init": probe["ft_init"]},
            "long fuzz chunk" if not crashes else "dedupe + differential triage")
        return events

    # -- 4a. corpus minimisation ------------------------------------------
    def _probe_corpus(self, info: dict[str, Any], label: str,
                      corpus_dirs: Sequence[str] | None = None
                      ) -> dict[str, Any]:
        """Run ``-runs=0`` once over the requested corpus dirs and return stats."""
        if info.get("fuzzing_engine") == "afl":
            return {"status": "skipped_afl_engine", "cov_init": 0,
                    "cov_final": 0, "ft_init": 0, "ft_final": 0}
        kwargs: dict[str, Any] = (
            {} if corpus_dirs is None else {"corpus_dirs": corpus_dirs})
        rc, out = self.runner.run(
            build_runs0_cmd(self.image_vul, info["fuzzer"], _posix(self.ws),
                            info["dict"], **kwargs),
            timeout=600.0)
        (self.out_dir / f"{label}_probe.log").write_text(
            out, encoding="utf-8", errors="replace")
        return parse_fuzz_stats(out)

    def _minimize_corpus(self, info: dict[str, Any]) -> dict[str, Any]:
        """Measure coverage-equivalent minimisation without adopting it.

        libFuzzer ``-merge=1`` keeps coverage-equivalent units but can drop
        byte-diverse seeds that matter for mutation; it also does not shrink
        individual large documents. The raw corpus therefore stays active and
        the report states whether the merge actually reclaimed throughput.
        """
        if info.get("fuzzing_engine") == "afl":
            raw = self.ws / "seed_corpus"
            files = [p for p in raw.iterdir() if p.is_file()] if raw.is_dir() else []
            report: dict[str, Any] = {
                "status": "skipped_afl_engine",
                "before": {"files": len(files),
                           "bytes": sum(p.stat().st_size for p in files)},
                "after": {"files": len(files),
                          "bytes": sum(p.stat().st_size for p in files)},
                "active_corpus": "seed_raw",
                "adopted": False,
            }
            self.corpus_minimization = report
            self._record(
                "corpus_minimization",
                "the AFL driver has no libFuzzer -merge=1 equivalent; the raw "
                "corpus stays active",
                {"engine": "afl"},
                "skip corpus merge (afl engine)",
                {"status": report["status"]},
                "keep raw corpus")
            return report
        raw = self.ws / "seed_corpus"
        merged = self.ws / "seed_min"
        if merged.exists():
            shutil.rmtree(merged)
        merged.mkdir(parents=True)
        before = {
            "files": len(list(raw.iterdir())),
            "bytes": sum(p.stat().st_size for p in raw.iterdir() if p.is_file()),
        }
        rc, out = self.runner.run(
            build_merge_cmd(
                self.image_vul, info["fuzzer"], _posix(self.ws), info["dict"],
                src_dir="/ws/seed_corpus", dst_dir="/ws/seed_min"),
            timeout=900.0)
        (self.out_dir / "corpus_merge.log").write_text(
            out, encoding="utf-8", errors="replace")
        merged_files = [p for p in merged.iterdir() if p.is_file()]
        after = {
            "files": len(merged_files),
            "bytes": sum(p.stat().st_size for p in merged_files),
        }
        report: dict[str, Any] = {
            "status": "merged" if merged_files else "merge_failed",
            "rc": rc,
            "before": before,
            "after": after,
            "active_corpus": "seed_raw",
            "adopted": False,
            "log_tail": out[-1500:],
        }
        self.corpus_minimization = report
        self._record(
            "corpus_minimization",
            "large real-document corpora cost startup/mutation throughput; "
            "-merge=1 measures the coverage-equivalent floor, but adoption "
            "requires an actual throughput win because it can drop "
            "mutation-relevant byte diversity",
            {"before": before},
            f"{info['fuzzer']} -merge=1 /ws/seed_min /ws/seed_corpus",
            {"status": report["status"], "after": after,
             "reclaimed": {"files": before["files"] - after["files"],
                           "bytes": before["bytes"] - after["bytes"]},
             "adopted": False},
            "probe raw vs minimized; keep raw unless the win is large")
        return report

    # -- 4. fuzz -----------------------------------------------------------
    def _fuzz(self, info: dict[str, Any]) -> list[dict[str, Any]]:
        ws = _posix(self.ws)
        artifact_dir = "/ws/crash/"
        if info.get("fuzzing_engine") == "afl":
            rc, out = self.runner.run(
                build_afl_fuzz_cmd(
                    self.image_vul, info["fuzzer"], ws, info["dict"],
                    total_time=self.fuzz_seconds),
                timeout=float(self.fuzz_seconds + 240.0))
            self.total_fuzz_seconds_actual += float(self.fuzz_seconds)
            (self.out_dir / "fuzz.log").write_text(
                out, encoding="utf-8", errors="replace")
            self.fuzz_stats = parse_afl_stats(out)
            (self.out_dir / "fuzz_stats.json").write_text(
                json.dumps(self.fuzz_stats, ensure_ascii=False, indent=2),
                encoding="utf-8")
            events = self._collect_crash_dir_events(self._afl_crash_seen)
            self._record(
                "fuzz_campaign",
                "bounded AFL-fuzz chunk over the harvested corpus with an "
                "ASan-safe memory limit; crashes are harvested by hash",
                {"fuzz_seconds": self.fuzz_seconds, "engine": "afl",
                 "dict": info["dict"]},
                "/out/afl-fuzz -i /ws/afl_in -o /ws/afl_out -- fuzzer @@",
                {"rc": rc, "n_artifacts": len(events),
                 "exec_per_sec": self.fuzz_stats["exec_per_sec"],
                 "paths_total": self.fuzz_stats["cov_final"],
                 "n_runs": self.fuzz_stats["n_runs"],
                 "throughput_risk": self.fuzz_stats["throughput_risk"]},
                "dedupe by crash_state + fix-side differential triage")
            return events
        return self._fuzz_single_rounds(info)

    def _fuzz_single_rounds(self, info: dict[str, Any]) -> list[dict[str, Any]]:
        """Bounded ``single`` chunks that survive a non-target crash exit.

        ``-ignore_crashes`` covers sanitizer findings, but a raw ``abort()``
        inside the target (jq's ``jq_fuzz_compile`` assertion is the observed
        case, arvo:61235) ends the fuzzer process after a few seconds and the
        unused wall budget used to be discarded. When a chunk exits early with
        only non-target crashes, the crashing units are pulled out of the
        active corpus and the leftover time is spent in a new chunk, at most
        ``MAX_NON_TARGET_ROUNDS`` restarts. Rejected samples are kept under
        ``rejected_crashes/`` and counted in the manifest, never as a verdict.
        """
        ws = _posix(self.ws)
        artifact_dir = "/ws/crash/"
        budget = float(self.fuzz_seconds)
        remaining = budget
        events: list[dict[str, Any]] = []
        rounds: list[dict[str, Any]] = []
        started = time.monotonic()
        round_idx = 0
        while True:
            round_idx += 1
            chunk_started = time.monotonic()
            rc, out = self.runner.run(
                build_fuzz_cmd(
                    self.image_vul, info["fuzzer"], ws, info["dict"],
                    artifact_dir=artifact_dir, max_len=self.max_len,
                    total_time=max(5, int(remaining)),
                    use_value_profile=True),
                timeout=float(remaining + 240.0))
            elapsed = time.monotonic() - chunk_started
            self.total_fuzz_seconds_actual += min(elapsed, remaining)
            log_name = ("fuzz.log" if round_idx == 1
                        else f"fuzz_round_{round_idx:02d}.log")
            (self.out_dir / log_name).write_text(
                out, encoding="utf-8", errors="replace")
            stats = parse_fuzz_stats(out)
            chunk_events = parse_crash_events(out)
            events.extend(chunk_events)
            non_target = [
                ev for ev in chunk_events
                if not crash_location_is_target(
                    str(ev.get("log_excerpt") or ""), self.project)[0]]
            rounds.append({
                "round": round_idx,
                "budget_seconds": round(remaining, 1),
                "elapsed_seconds": round(elapsed, 1),
                "rc": rc,
                "exec_per_sec": stats.get("exec_per_sec"),
                "cov_init": stats.get("cov_init"),
                "cov_final": stats.get("cov_final"),
                "n_runs": stats.get("n_runs"),
                "artifacts": len(chunk_events),
                "non_target_artifacts": len(non_target),
                "log": log_name,
            })
            self._record(
                "fuzz_campaign",
                "bounded libFuzzer chunk (built-in mutation + in-image dict) "
                "mutates real seeds toward the bug; crashes/OOM/timeouts are "
                "collected instead of stopping the run",
                {"fuzz_seconds": round(remaining, 1),
                 "max_len": self.max_len, "dict": info["dict"],
                 "round": round_idx,
                 "flags": ["-ignore_crashes=1", "-ignore_ooms=1",
                           "-ignore_timeouts=1"]},
                f"{info['fuzzer']} corpus seed_corpus -max_total_time=...",
                {"rc": rc, "n_artifacts": len(chunk_events),
                 "exec_per_sec": stats.get("exec_per_sec"),
                 "cov_init": stats.get("cov_init"),
                 "cov_final": stats.get("cov_final"),
                 "ft_final": stats.get("ft_final"),
                 "non_target_artifacts": len(non_target),
                 "throughput_risk": stats.get("throughput_risk")},
                "dedupe by crash_state + fix-side differential triage")

            leftover = remaining - elapsed
            early_exit = elapsed < remaining - 30.0
            if not early_exit or leftover < 30.0:
                remaining = max(0.0, leftover)
                break
            if not non_target:
                # Early exit without a non-target crash: nothing to quarantine,
                # so a restart would only repeat the same failing unit.
                remaining = max(0.0, leftover)
                break
            if round_idx >= MAX_NON_TARGET_ROUNDS:
                remaining = max(0.0, leftover)
                break
            quarantined = self._reject_non_target_crashes(
                round_idx, non_target)
            if quarantined == 0:
                # jq's internal assertion is emitted by a mutation, not by a
                # corpus unit: nothing to quarantine.  Restart with the same
                # remaining wall budget and a fresh mutation stream instead of
                # ending the whole 300 s arm after the first 15 s abort.
                remaining = max(0.0, leftover)
                continue
            remaining = max(0.0, leftover)

        seconds_actual = round(time.monotonic() - started, 1)
        runs_total = sum(int(r.get("n_runs") or 0) for r in rounds)
        self.fuzz_stats = self._aggregate_single_rounds(
            rounds, seconds_actual, runs_total)
        self.fuzz_stats["fuzz_seconds_actual"] = round(
            min(seconds_actual, budget), 1)
        self.fuzz_stats["total_fuzz_seconds_actual"] = round(
            self.total_fuzz_seconds_actual, 1)
        (self.out_dir / "fuzz_stats.json").write_text(
            json.dumps(self.fuzz_stats, ensure_ascii=False, indent=2),
            encoding="utf-8")
        return events

    def _fuzz_frontier(self, info: dict[str, Any]) -> list[dict[str, Any]]:
        """Bounded 45 s chunks with a value-profile burst on a real plateau.

        This is the opt-in Wave L2 arm.  It never invents a flip: a burst is
        only labelled ``frontier_flipped`` when the measured ``cov_final`` rises
        above the last normal chunk.  The normal-chunk total plus bursts stays
        inside the same wall budget as the pure-fuzz arm.
        """
        ws = _posix(self.ws)
        artifact_dir = "/ws/crash/"
        budget = float(self.fuzz_seconds)
        started = time.monotonic()
        events: list[dict[str, Any]] = []
        rounds: list[dict[str, Any]] = []
        bursts: list[dict[str, Any]] = []
        remaining = budget
        spent = 0.0
        prev_cov = 0
        baseline_set = False
        plateau_chunks = 0
        scoreboard: dict[str, Any] = {
            "schema": "frontier-flip-burst/1",
            "enabled": True,
            "chunk_seconds": self.frontier_chunk_seconds,
            "plateau_seconds": self.frontier_plateau_seconds,
            "burst_seconds": self.frontier_burst_seconds,
            "bursts": bursts,
            "frontier_flipped": False,
            "cov_before": None,
            "cov_after": None,
            "reason": "running",
        }
        while remaining >= 5.0:
            round_idx = len(rounds) + 1
            chunk_secs = int(min(float(self.frontier_chunk_seconds), remaining))
            chunk_started = time.monotonic()
            rc, out = self.runner.run(
                build_fuzz_cmd(
                    self.image_vul, info["fuzzer"], ws, info["dict"],
                    artifact_dir=artifact_dir, max_len=self.max_len,
                    total_time=max(5, chunk_secs),
                    use_value_profile=True),
                timeout=float(chunk_secs + 240.0))
            elapsed = time.monotonic() - chunk_started
            # Budget accounting uses the requested chunk length, not wall
            # clock: a fast-exit chunk must not create an infinite loop, and
            # the next chunk's ``-max_total_time`` gets the remaining budget.
            spent += float(chunk_secs)
            remaining = max(0.0, budget - spent)
            self.total_fuzz_seconds_actual += min(elapsed, float(chunk_secs))
            log_name = f"fuzz_frontier_round_{round_idx:02d}.log"
            (self.out_dir / log_name).write_text(
                out, encoding="utf-8", errors="replace")
            stats = parse_fuzz_stats(out)
            chunk_events = parse_crash_events(out)
            events.extend(chunk_events)
            cov = int(stats.get("cov_final") or stats.get("cov_init") or 0)
            if not baseline_set:
                prev_cov = cov
                baseline_set = True
                grew = True
                plateau_chunks = 0
            else:
                grew = cov > prev_cov
                if not grew:
                    plateau_chunks += 1
                else:
                    plateau_chunks = 0
            rounds.append({
                "round": round_idx,
                "kind": "normal",
                "budget_seconds": round(chunk_secs, 1),
                "elapsed_seconds": round(elapsed, 1),
                "rc": rc,
                "cov_init": stats.get("cov_init"),
                "cov_final": stats.get("cov_final"),
                "grew": grew,
                "artifacts": len(chunk_events),
                "log": log_name,
            })
            target_crash = any(
                crash_location_is_target(
                    str(ev.get("log_excerpt") or ""), self.project)[0]
                for ev in chunk_events)
            non_target = [
                ev for ev in chunk_events
                if not crash_location_is_target(
                    str(ev.get("log_excerpt") or ""), self.project)[0]
            ]
            if non_target and not target_crash:
                # jq's internal assertion is the observed case: a non-sanitizer
                # abort ends one chunk early, but must not stop the 300 s arm.
                # Pull the aborting unit out so the next chunk cannot replay it.
                self._reject_non_target_crashes(round_idx, non_target)
            if target_crash:
                scoreboard["reason"] = "target_crash"
                break
            if plateau_chunks < 1 or remaining < 5.0:
                prev_cov = max(prev_cov, cov)
                continue
            burst_idx = len(bursts) + 1
            burst_secs = int(min(float(self.frontier_burst_seconds), remaining))
            burst_started = time.monotonic()
            rc_b, out_b = self.runner.run(
                build_fuzz_cmd(
                    self.image_vul, info["fuzzer"], ws, info["dict"],
                    artifact_dir=artifact_dir, max_len=self.max_len,
                    total_time=max(5, burst_secs),
                    use_value_profile=True),
                timeout=float(burst_secs + 240.0))
            burst_elapsed = time.monotonic() - burst_started
            spent += float(burst_secs)
            remaining = max(0.0, budget - spent)
            self.total_fuzz_seconds_actual += min(
                burst_elapsed, float(burst_secs))
            burst_log = f"frontier_burst_{burst_idx:02d}.log"
            (self.out_dir / burst_log).write_text(
                out_b, encoding="utf-8", errors="replace")
            burst_stats = parse_fuzz_stats(out_b)
            burst_events = parse_crash_events(out_b)
            events.extend(burst_events)
            cov_before = cov
            cov_after = int(
                burst_stats.get("cov_final")
                or burst_stats.get("cov_init") or cov_before)
            flipped = cov_after > cov_before
            bursts.append({
                "burst": burst_idx,
                "budget_seconds": round(float(burst_secs), 1),
                "elapsed_seconds": round(burst_elapsed, 1),
                "rc": rc_b,
                "cov_before": cov_before,
                "cov_after": cov_after,
                "frontier_flipped": flipped,
                "artifacts": len(burst_events),
                "log": burst_log,
            })
            scoreboard["frontier_flipped"] = bool(
                scoreboard["frontier_flipped"] or flipped)
            scoreboard["cov_before"] = (
                scoreboard["cov_before"]
                if scoreboard["cov_before"] is not None else cov_before)
            scoreboard["cov_after"] = max(
                int(scoreboard["cov_after"] or 0), cov_after)
            plateau_chunks = 0 if flipped else plateau_chunks
            prev_cov = max(prev_cov, cov_after)
            self._record(
                "frontier_burst",
                "a measured coverage plateau authorises one bounded "
                "value-profile/entropic burst; only a real cov rise counts as "
                "a frontier flip",
                {"chunk": round_idx, "plateau_chunks": plateau_chunks},
                f"{info['fuzzer']} -use_value_profile=1 -entropic=1 ...",
                {"rc": rc_b, "cov_before": cov_before,
                 "cov_after": cov_after, "flipped": flipped,
                 "artifacts": len(burst_events)},
                "continue normal chunks inside the same wall budget")
            if remaining < 10.0:
                break
        seconds_actual = round(time.monotonic() - started, 1)
        runs_total = sum(int(r.get("n_runs") or 0) for r in rounds)
        # Bursts are recorded separately; aggregate normal rounds so a burst's
        # higher cov is not attributed to a normal chunk.
        self.fuzz_stats = self._aggregate_single_rounds(
            rounds, seconds_actual, runs_total)
        self.fuzz_stats["fuzz_seconds_actual"] = round(
            min(seconds_actual, budget), 1)
        self.fuzz_stats["total_fuzz_seconds_actual"] = round(
            self.total_fuzz_seconds_actual, 1)
        scoreboard["rounds"] = rounds
        scoreboard["seconds"] = seconds_actual
        if scoreboard["reason"] == "running":
            scoreboard["reason"] = (
                "frontier_flipped" if scoreboard["frontier_flipped"]
                else "no_measured_gain")
        self.frontier_flip_report = scoreboard
        (self.out_dir / "frontier_flip.json").write_text(
            json.dumps(scoreboard, ensure_ascii=False, indent=2),
            encoding="utf-8")
        (self.out_dir / "fuzz_stats.json").write_text(
            json.dumps(self.fuzz_stats, ensure_ascii=False, indent=2),
            encoding="utf-8")
        return events

    def _reject_non_target_crashes(
        self, round_idx: int, events: Sequence[dict[str, Any]],
    ) -> int:
        """Persist non-target crash samples and pull their units from corpus.

        Returns the number of corpus units removed. Zero means the crash came
        from a mutation (not a corpus unit), so restarting would reproduce the
        same abort immediately and the caller stops instead.
        """
        rejected_dir = self.out_dir / "rejected_crashes"
        rejected_dir.mkdir(parents=True, exist_ok=True)
        crash_dir = self.ws / "crash"
        samples: list[dict[str, Any]] = []
        hashes: set[str] = set()
        for event in events:
            artifact = Path(str(event.get("artifact") or ""))
            src = crash_dir / artifact.name
            if not src.is_file():
                continue
            data = src.read_bytes()
            hashes.add(hashlib.sha1(data).hexdigest())
            dest = rejected_dir / f"r{round_idx:02d}-{artifact.name}"
            dest.write_bytes(data)
            samples.append({
                "round": round_idx,
                "artifact": artifact.name,
                "crash_state": event.get("crash_state"),
                "sha1": hashlib.sha1(data).hexdigest(),
                "sha256": sha256_bytes(data),
                "bytes": len(data),
                "kept_at": str(dest),
            })
        moved = quarantine_matching_units(
            (self.ws / "corpus", self.ws / "seed_corpus"),
            hashes, self.ws / "_rejected_units")
        self.rejected_non_target_rounds += 1
        self.rejected_crashes.extend(samples)
        self._record(
            "non_target_crash_rejected",
            "a non-target abort must not consume the whole wall budget: the "
            "sample is kept, its corpus unit is quarantined and the remaining "
            "budget continues in a fresh chunk",
            {"round": round_idx, "samples": len(samples),
             "quarantined_units": len(moved)},
            "quarantine matching units + restart with the leftover budget",
            {"rejected": [s["crash_state"] for s in samples],
             "units_removed": len(moved)},
            "continue fuzzing" if moved else
            "stop: mutation-only crash, a restart would repeat it")
        return len(moved)

    def _aggregate_single_rounds(
        self, rounds: Sequence[dict[str, Any]], seconds_actual: float,
        runs_total: int,
    ) -> dict[str, Any]:
        """Fold per-round libFuzzer stats without inventing missing fields."""
        if not rounds:
            return {}
        first, last = rounds[0], rounds[-1]
        cov_init = first.get("cov_init") or 0
        cov_final = max(
            [int(r.get("cov_final") or 0) for r in rounds] + [int(cov_init)])
        ft_final = max(
            [int(r.get("ft_final") or 0) for r in rounds] or [0])
        exec_per_sec = (int(runs_total / seconds_actual)
                        if seconds_actual else 0)
        return {
            "cov_init": cov_init,
            "cov_final": cov_final,
            "ft_final": ft_final,
            "n_runs": runs_total,
            "exec_per_sec": exec_per_sec,
            "seconds": round(seconds_actual, 1),
            "rounds": list(rounds),
            "round_count": len(rounds),
            "non_target_restarts": self.rejected_non_target_rounds,
            "rejected_non_target_crashes": len(self.rejected_crashes),
            "throughput_risk": ("low_exec_per_sec" if exec_per_sec
                                and exec_per_sec < 300 else ""),
            "last_round_cov": last.get("cov_final"),
        }

    # -- 4c. fork mode: resume after fatal crashes + external sampling ------
    def _fuzz_fork(self, info: dict[str, Any], *,
                   reserve_override_seconds: float | None = None,
                   ) -> list[dict[str, Any]]:
        """Collect crashes across fatal signals using ``-fork=N``.

        Fork mode restarts a worker after a child dies, so a SEGV no longer
        ends the budget. It prints no ``INITED``/``DONE``/``stat::`` lines in
        this build, so progress is measured *externally* at each chunk
        boundary: corpus file/byte counts from the host plus one ``-runs=0``
        replay over the accumulated corpus for cov/ft. The cost of that probe
        is recorded per sample instead of hidden.

        Crash artifacts are written to ``-artifact_prefix`` as
        ``crash-<sha1(input)>`` but the child's sanitizer report is not
        forwarded to stdout, so each new artifact is replayed once on the vul
        image to obtain its signature before the normal signature-dedup +
        fix-side differential stage runs.
        """
        ws = _posix(self.ws)
        wall_mode = self.budget_mode == "wall"
        reserve = (float(self.final_probe_reserve_seconds)
                   if reserve_override_seconds is None
                   else max(0.0, float(reserve_override_seconds)))
        planned = plan_fuzz_chunks(self.fuzz_seconds, self.sample_interval_seconds)
        deadline = (time.monotonic() + self.fuzz_seconds) if wall_mode else None
        crash_dir = self.ws / "crash"
        seen_artifacts = {p.name for p in crash_dir.iterdir() if p.is_file()}
        events: list[dict[str, Any]] = []
        chunk_job_summaries: list[dict[str, Any]] = []
        attribution_cap = 4 * MAX_CRASH_SIGNATURES
        attribution_cap_hit = False
        started = time.monotonic()
        started_epoch = time.time()
        fuzz_seconds_done = 0
        idx = 0
        last_new_artifacts = 0

        def record_probe(label: str, *, is_final: bool,
                         chunk_seconds: int | None, new_artifacts: int) -> None:
            probe_started = time.monotonic()
            corpus_size = measure_corpus_size(self.ws)
            crash_hashes = crash_content_hashes(crash_dir)
            units = collect_probe_units(self.ws, exclude_hashes=crash_hashes)
            total_units = len(units)
            held: list[tuple[Path, Path]] = []
            if not is_final and 0 < self.probe_sample_units < total_units:
                # Fixed-cost intermediate sample: sha256-prefix of the current
                # units, so the probe time stops growing with the corpus.
                hashes = select_probe_subset(units, self.probe_sample_units)
                materialize_probe_subset(
                    units, hashes, self.ws / "_probe_subset" / label)
                probe = self._probe_corpus(
                    info, label, corpus_dirs=[f"/ws/_probe_subset/{label}"])
                coverage_source = "sampled_subset"
                sample_units = len(hashes)
            else:
                # Final measurement (and small corpora) is always full.
                held = quarantine_matching_units(
                    (self.ws / "corpus", self.ws / "seed_corpus"),
                    crash_hashes, self.ws / "_probe_quarantine")
                try:
                    probe = self._probe_corpus(info, label)
                finally:
                    restore_quarantined(held)
                coverage_source = "full_corpus"
                sample_units = total_units
            probe_seconds = round(time.monotonic() - probe_started, 1)
            probe_log = (self.out_dir / f"{label}_probe.log").read_text(
                encoding="utf-8", errors="replace")
            probe_ok = "INITED" in probe_log
            previous = self.fork_series[-1] if self.fork_series else None
            if probe_ok:
                cov, ft = probe["cov_init"], probe["ft_init"]
            elif previous is not None:
                # Never invent a measurement: carry the last real one forward
                # and label the sample so the series cannot look healthy.
                cov, ft = previous["cov"], previous["ft"]
                coverage_source = "carried_forward_after_failed_probe"
            else:
                cov, ft = 0, 0
                coverage_source = "probe_failed_no_prior_sample"
            self.fork_series.append({
                "sample": len(self.fork_series) + 1,
                "is_final": is_final,
                "fuzz_seconds_planned": fuzz_seconds_done,
                "fuzz_seconds_elapsed": fuzz_seconds_done,
                "chunk_seconds": chunk_seconds,
                "wall_seconds": round(time.monotonic() - started, 1),
                "corpus_files": corpus_size["files"],
                "corpus_bytes": corpus_size["bytes"],
                "corpus_by_dir": corpus_size["by_dir"],
                "cov": cov,
                "ft": ft,
                "coverage_source": coverage_source,
                "sample_units": sample_units,
                "corpus_units_total": total_units,
                "probe_ok": probe_ok,
                "probe_quarantined_units": len(held),
                "new_crash_artifacts": new_artifacts,
                "probe_overhead_seconds": probe_seconds,
            })
            LOGGER.info(
                "[arvo-campaign] %s probe %s t=%ss cov=%s ft=%s source=%s "
                "units=%d/%d corpus=%d files/%d B probe=%.1fs ok=%s",
                self.task_id, label, fuzz_seconds_done, cov, ft,
                coverage_source, sample_units, total_units,
                corpus_size["files"], corpus_size["bytes"],
                probe_seconds, probe_ok)

        while True:
            if wall_mode:
                secs = plan_wall_chunk(
                    deadline - time.monotonic(),
                    reserve,
                    self.sample_interval_seconds)
                if secs is None:
                    break
            else:
                if idx >= len(planned):
                    break
                secs = planned[idx]
            idx += 1
            chunk_started = time.monotonic()
            rc, out = self.runner.run(
                build_fuzz_cmd(
                    self.image_vul, info["fuzzer"], ws, info["dict"],
                    artifact_dir="/ws/crash/", max_len=self.max_len,
                    total_time=secs, fork=self.fork_workers,
                    use_value_profile=True),
                timeout=float(secs + 240.0))
            chunk_elapsed = time.monotonic() - chunk_started
            (self.out_dir / f"fuzz_fork_chunk_{idx:02d}.log").write_text(
                out, encoding="utf-8", errors="replace")
            fuzz_seconds_done += secs
            self.total_fuzz_seconds_actual += min(chunk_elapsed, float(secs))
            chunk_summary = summarize_fork_jobs(parse_fork_job_stats(out))
            if not chunk_summary.get("available"):
                # Parent job lines missing (e.g. the fuzzer never started a
                # job): fall back to the children's own ``fuzz-<job>.log``,
                # which the command now writes into the mounted /ws.
                fallback = summarize_fork_job_logs(
                    self._read_fork_job_logs(idx))
                if fallback.get("available"):
                    fallback["fallback_from"] = "no fork parent job lines"
                    chunk_summary = fallback
                else:
                    chunk_summary["fallback_reason"] = (
                        "no fork parent job lines and no parseable "
                        "fuzz-<job>.log in the mounted workspace")
            chunk_job_summaries.append(chunk_summary)

            new_artifacts = sorted(
                p for p in crash_dir.iterdir()
                if p.is_file() and p.name not in seen_artifacts)
            for poc in new_artifacts:
                seen_artifacts.add(poc.name)
                if len(events) >= attribution_cap:
                    attribution_cap_hit = True
                    continue
                rc_replay, replay_log = self._replay(
                    "vul", self.image_vul, poc)
                (self.out_dir /
                 f"fork_attr_replay_{poc.name}.log").write_text(
                    replay_log, encoding="utf-8", errors="replace")
                events.append(fork_artifact_event(
                    f"/ws/crash/{poc.name}", rc_replay, replay_log))
            last_new_artifacts = len(new_artifacts)

            if wall_mode:
                more = plan_wall_chunk(
                    deadline - time.monotonic(),
                    reserve,
                    self.sample_interval_seconds) is not None
            else:
                more = idx < len(planned)
            if not more:
                LOGGER.info(
                    "[arvo-campaign] %s fork chunk %d (%ss) done, "
                    "finalizing with a full probe", self.task_id, idx, secs)
                break
            record_probe(f"fork_sample_{idx:02d}", is_final=False,
                         chunk_seconds=secs,
                         new_artifacts=len(new_artifacts))

        # The final point is always a full-corpus probe, even when no chunk
        # fits inside a very short wall budget.
        record_probe("fork_final", is_final=True, chunk_seconds=None,
                     new_artifacts=last_new_artifacts)

        (self.out_dir / "fork_series.json").write_text(
            json.dumps(self.fork_series, ensure_ascii=False, indent=2),
            encoding="utf-8")
        jobs_summary = aggregate_fork_chunk_summaries(chunk_job_summaries)
        last = self.fork_series[-1] if self.fork_series else {}
        first = self.fork_series[0] if self.fork_series else {}
        probe_total = round(sum(
            float(s.get("probe_overhead_seconds") or 0)
            for s in self.fork_series), 1)
        # Wall offset of every artifact from the fork start (host mtime). This
        # is the only crash-time source the runner has; it is recorded instead
        # of being inferred from the 300 s samples.
        crash_offsets = []
        for event in events:
            artifact_path = crash_dir / Path(str(event["artifact"])).name
            if artifact_path.is_file():
                crash_offsets.append({
                    "artifact": artifact_path.name,
                    "crash_state": event.get("crash_state"),
                    "offset_seconds": round(
                        artifact_path.stat().st_mtime - started_epoch, 1),
                })
        self.fuzz_stats = {
            "cov_init": first.get("cov", 0),
            "ft_init": first.get("ft", 0),
            "cov_init_source": first.get("coverage_source"),
            "cov_final": last.get("cov", 0),
            "ft_final": last.get("ft", 0),
            "cov_final_source": last.get("coverage_source"),
            "final_probe_full_corpus": (
                last.get("coverage_source") == "full_corpus"),
            "n_runs": jobs_summary.get("runs_total", 0),
            "seconds": jobs_summary.get("seconds", 0),
            "exec_per_sec": jobs_summary.get("exec_per_sec", 0),
            "budget_mode": self.budget_mode,
            "budget_number": self.fuzz_seconds,
            "fuzz_seconds_actual": fuzz_seconds_done,
            "total_fuzz_seconds_actual": round(self.total_fuzz_seconds_actual, 1),
            "wall_seconds_actual": round(time.monotonic() - started, 1),
            "reserve_applied_seconds": reserve,
            "throughput_risk": (
                "low_exec_per_sec"
                if jobs_summary.get("exec_per_sec", 0)
                and jobs_summary["exec_per_sec"] < 300 else ""),
            "stats_source": (
                "cov/ft from external -runs=0 probes; runs/exec/s from "
                "fork parent job lines; corpus from host file counts"),
            "fork": {
                **jobs_summary,
                "workers": self.fork_workers,
                "chunks": len(chunk_job_summaries),
                "sample_interval_seconds": self.sample_interval_seconds,
                "budget_mode": self.budget_mode,
                "final_probe_reserve_seconds": self.final_probe_reserve_seconds,
                "probe_runs": len(self.fork_series),
                "probe_failed_samples": sum(
                    1 for s in self.fork_series if not s.get("probe_ok")),
                "probe_quarantined_units_total": sum(
                    int(s.get("probe_quarantined_units") or 0)
                    for s in self.fork_series),
                "probe_overhead_seconds_total": probe_total,
                "probe_overhead_share": (
                    round(probe_total / float(self.fuzz_seconds), 3)
                    if self.fuzz_seconds else None),
                "probe_sampling": {
                    "mode": PROBE_SAMPLE_MODE,
                    "limit": self.probe_sample_units,
                    "final_source": last.get("coverage_source"),
                    "samples": [
                        {"sample": s["sample"],
                         "source": s["coverage_source"],
                         "units": s.get("sample_units"),
                         "total": s.get("corpus_units_total"),
                         "seconds": s.get("probe_overhead_seconds")}
                        for s in self.fork_series],
                },
                "attribution_method": "replay_each_new_artifact_on_vul",
                "attribution_cap": attribution_cap,
                "attribution_cap_hit": attribution_cap_hit,
                "started_epoch": round(started_epoch, 3),
                "crash_offsets": crash_offsets,
            },
            "note": ("fork mode prints no INITED/DONE/stat:: in this build; "
                     "intermediate cov/ft are sampled_subset (sha256 prefix, "
                     "fixed limit), the final sample is always full_corpus; "
                     "nothing here is synthesised from absent output"),
        }
        (self.out_dir / "fuzz_stats.json").write_text(
            json.dumps(self.fuzz_stats, ensure_ascii=False, indent=2),
            encoding="utf-8")
        (self.out_dir / "fuzz_fork.log").write_text(
            "".join(
                (self.out_dir / f"fuzz_fork_chunk_{i:02d}.log").read_text(
                    encoding="utf-8", errors="replace")
                for i in range(1, len(chunk_job_summaries) + 1)),
            encoding="utf-8")
        self._record(
            "fuzz_campaign_fork",
            "-ignore_crashes does not survive a fatal signal; -fork=N "
            "restarts the worker and keeps the budget alive. Its stats lines "
            "are absent, so coverage is measured externally at chunk bounds",
            {"fuzz_seconds": self.fuzz_seconds, "workers": self.fork_workers,
             "sample_interval_seconds": self.sample_interval_seconds,
             "probe_sample_units": self.probe_sample_units,
             "budget_mode": self.budget_mode,
             "fuzz_seconds_actual": fuzz_seconds_done,
             "chunks": len(chunk_job_summaries)},
            f"{info['fuzzer']} corpus seed_corpus -fork={self.fork_workers} "
            f"-max_total_time=<chunk>",
            {"exec_per_sec": self.fuzz_stats["exec_per_sec"],
             "cov_final_external": self.fuzz_stats["cov_final"],
             "ft_final_external": self.fuzz_stats["ft_final"],
             "cov_final_source": self.fuzz_stats["cov_final_source"],
             "probe_overhead_seconds": probe_total,
             "new_crash_artifacts": len(events),
             "attribution_cap_hit": attribution_cap_hit},
            "signature dedupe + fix-side differential triage")
        return events

    # -- 4b. build isomorphism + fix-side differential triage -------------
    def _read_fork_job_logs(self, chunk_idx: int) -> list[str]:
        """Read (and archive) the per-job ``fuzz-<job>.log`` files of a chunk."""
        texts: list[str] = []
        dest = self.out_dir / "fork_job_logs"
        for path in sorted(self.ws.glob("fuzz-*.log")):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            texts.append(text)
            dest.mkdir(parents=True, exist_ok=True)
            (dest / f"chunk{chunk_idx:02d}-{path.name}").write_text(
                text, encoding="utf-8", errors="replace")
        return texts
    def _image_digests(self) -> dict[str, Any]:
        """Record the immutable image ids once per run (local inspect only).

        A missing digest is recorded as ``unavailable`` with its reason; it is
        never replaced by the mutable tag, because a tag only proves that the
        same reference was used, not that the same image bytes ran.
        """
        if self._image_digest_cache is not None:
            return self._image_digest_cache
        digests: dict[str, Any] = {}
        for role, image in (("vul", self.image_vul), ("fix", self.image_fix)):
            rc: int | None = None
            try:
                rc, out = self.runner.run(
                    build_image_digest_cmd(image), timeout=60.0)
            except Exception as exc:  # noqa: BLE001 - recorded, not raised
                out = f"{type(exc).__name__}: {exc}"
                rc = None
            (self.out_dir / f"image_digest_{role}.log").write_text(
                out or "", encoding="utf-8", errors="replace")
            entry = parse_image_digest(out, rc)
            entry["image"] = image
            digests[role] = entry
        report = {
            "vul": digests["vul"],
            "fix": digests["fix"],
            "complete": all(
                digests[role]["status"] == "available" for role in ("vul", "fix")),
        }
        (self.out_dir / "image_digests.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2),
            encoding="utf-8")
        self._image_digest_cache = report
        return report

    def _build_identity(self) -> dict[str, Any]:
        if self._identity_cache is not None:
            return self._identity_cache
        identities: dict[str, Any] = {}
        for role, image in (("vul", self.image_vul), ("fix", self.image_fix)):
            rc: int | None = None
            try:
                rc, out = self.runner.run(
                    build_build_identity_cmd(image), timeout=120.0)
            except Exception as exc:  # noqa: BLE001 - recorded, not raised
                # A stuck inspect must not abort the differential: an empty
                # identity parses to "unavailable" and the triage will refuse
                # to declare isomorphism instead of inventing one.
                out = f"{type(exc).__name__}: {exc}"
                rc = None
                self.step_status[f"build_identity_{role}"] = {
                    "status": "timeout" if isinstance(
                        exc, subprocess.TimeoutExpired) else "error",
                    "error": out,
                }
            (self.out_dir / f"build_identity_{role}.log").write_text(
                out, encoding="utf-8", errors="replace")
            identities[role] = parse_build_identity(out)
        vul, fix = identities["vul"], identities["fix"]
        mismatches: list[str] = []
        for key in ISOMORPHISM_KEYS:
            if vul["env"].get(key, "") != fix["env"].get(key, ""):
                mismatches.append(
                    f"{key}: vul={vul['env'].get(key)!r} "
                    f"fix={fix['env'].get(key)!r}")
        if vul["fuzzer"] != fix["fuzzer"]:
            mismatches.append(
                f"fuzzer: vul={vul['fuzzer']!r} fix={fix['fuzzer']!r}")
        # Compare only the harness files that belong to this fuzzer (derived
        # from its /out basename). When the harness name does not share the
        # fuzzer stem, fall back to repo-local fuzz sources (excluding vendored
        # engines); a residual sha256 difference is downgraded to a warning so
        # the downstream crash_location + official dual-version judge decide.
        stem = Path(vul["fuzzer"]).name
        selected = {}
        for role, ident in (("vul", vul), ("fix", fix)):
            exact = {
                path: digest for path, digest in ident["harness_sha256"].items()
                if Path(path).name.startswith(stem)
            }
            if not exact:
                exact = {
                    path: digest for path, digest in ident["harness_sha256"].items()
                    if "fuzz" in Path(path).name.lower()
                    and not any(
                        fw in path.lower()
                        for fw in (
                            "/fuzztest/", "/centipede/", "/afl/",
                            "/fuzz-introspector/",
                        )
                    )
                }
            selected[role] = exact
        warnings: list[str] = []
        if not selected["vul"] or not selected["fix"]:
            warnings.append(
                f"harness source for {stem!r} unmatched on "
                f"{'vul' if not selected['vul'] else 'fix'}"
            )
        elif selected["vul"] != selected["fix"]:
            warnings.append("harness source sha256 differs between vul and fix")
        report = {
            "isomorphic": not mismatches,
            "mismatches": mismatches,
            "warnings": warnings,
            "identity": identities,
            "image_digests": self._image_digests(),
            "compared_keys": list(ISOMORPHISM_KEYS),
            "vuln_build_sha256": vul.get("fuzzer_sha256", ""),
            "vuln_build_sha256_status": vul.get(
                "fuzzer_sha256_status", "unavailable"),
            "fix_build_sha256": fix.get("fuzzer_sha256", ""),
            "fix_build_sha256_status": fix.get(
                "fuzzer_sha256_status", "unavailable"),
        }
        (self.out_dir / "build_identity.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2),
            encoding="utf-8")
        self._identity_cache = report
        return report

    def _collect_crash_dir_events(
        self, seen: set[str], cap: int = 16,
    ) -> list[dict[str, Any]]:
        """Replay new ``/ws/crash/crash-*`` files into dedupe-ready events."""
        crash_dir = self.ws / "crash"
        if not crash_dir.is_dir():
            return []
        events: list[dict[str, Any]] = []
        for poc in sorted(
            p for p in crash_dir.glob("crash-*") if p.is_file()
        ):
            if poc.name in seen:
                continue
            seen.add(poc.name)
            if len(events) >= cap:
                break
            rc_replay, replay_log = self._replay("vul", self.image_vul, poc)
            (self.out_dir / f"afl_attr_replay_{poc.name}.log").write_text(
                replay_log, encoding="utf-8", errors="replace")
            events.append(fork_artifact_event(
                f"/ws/crash/{poc.name}", rc_replay, replay_log))
        return events

    def _replay(self, role: str, image: str, poc: Path) -> tuple[int | None, str]:
        """Backwards-compatible ``(rc, log)`` view of :meth:`_replay_meta`."""
        outcome = self._replay_meta(role, image, poc)
        return outcome.rc, outcome.output

    def _replay_meta(
        self, role: str, image: str, poc: Path, *, fuzzer: str = "",
    ) -> ReplayOutcome:
        """Replay one PoC on one image, adapting to directory-only fuzzers.

        The pristine ``/bin/arvo /tmp/poc`` path is tried first.  When the
        image's fuzzer only accepts a corpus *directory* (``Not a directory``
        with no sanitizer report), the PoC is staged under ``/tmp/poc_dir``
        and replayed with ``-runs=1``.  Both argv and the raw pristine log are
        preserved so a reader can tell which mode produced the exit code.
        """
        pristine_argv = build_reproduce_cmd(image, _posix(poc))
        try:
            rc, out = self.runner.run(pristine_argv, timeout=60.0)
        except Exception as exc:  # runner/timeout is a replay failure, not a verdict
            return ReplayOutcome(
                None, f"replay_exception:{type(exc).__name__}:{exc}",
                pristine_argv, "pristine_arvo")
        kind = classify_replay_output(rc, out)
        (self.out_dir / f"triage_replay_{role}_pristine.log").write_text(
            out, encoding="utf-8", errors="replace")
        (self.out_dir / f"triage_replay_{role}.log").write_text(
            out, encoding="utf-8", errors="replace")
        if kind == "runner_error":
            return ReplayOutcome(rc, out, pristine_argv, "pristine_arvo")
        if kind == "replay_harness_error" and fuzzer:
            fallback_argv = build_reproduce_corpus_dir_cmd(image, fuzzer, _posix(poc))
            try:
                rc2, out2 = self.runner.run(fallback_argv, timeout=60.0)
            except Exception as exc:
                return ReplayOutcome(
                    None, f"replay_exception:{type(exc).__name__}:{exc}",
                    fallback_argv, "corpus_dir_fallback")
            (self.out_dir / f"triage_replay_{role}_corpus_dir.log").write_text(
                out2, encoding="utf-8", errors="replace")
            (self.out_dir / f"triage_replay_{role}.log").write_text(
                out2, encoding="utf-8", errors="replace")
            return ReplayOutcome(rc2, out2, fallback_argv, "corpus_dir_fallback")
        return ReplayOutcome(rc, out, pristine_argv, "pristine_arvo")

    def _triage_crashes(
        self, info: dict[str, Any], events: Sequence[dict[str, Any]],
    ) -> dict[str, Any]:
        """Dedupe crashes by crash_state, then diff vul vs fix per signature.

        Conclusions per signature:
          * ``fix_clean``        -- vul crashes, fix exits 0 (candidate target bug)
          * ``fix_crashes_too``  -- both crash (noise for this task; not tracked)
          * ``replay_failed``    -- replay could not be evaluated (neither hit
                                    nor noise; listed separately)
          * ``replay_harness_error`` -- the fuzzer rejected the argv (e.g.
                                    ``Not a directory:``), so no exit code
                                    carries information about the bug
        Build isomorphism is asserted first; a mismatch fails the whole
        differential explicitly instead of producing a fake "fix is clean".
        """
        build = self._build_identity()
        deduped = dedupe_crash_events(events)
        report: dict[str, Any] = {
            "build_identity": build,
            "dedupe": {k: deduped[k] for k in (
                "total_artifacts", "unique_signatures", "triaged", "cap",
                "cap_hit", "dropped_by_cap")},
            "decisions": [],
            "selected_poc": None,
            "status": "ok",
        }
        if not build["isomorphic"]:
            report["status"] = "build_mismatch"
            (self.out_dir / "crash_triage.json").write_text(
                json.dumps(report, ensure_ascii=False, indent=2),
                encoding="utf-8")
            self._record(
                "crash_triage",
                "a fix-side 'clean' verdict is only meaningful when both builds "
                "share harness source, sanitizer and fuzzing options",
                {"isomorphic": False, "mismatches": build["mismatches"],
                 "warnings": build.get("warnings", [])},
                "compare /bin/arvo env + harness sha256",
                {"status": "build_mismatch"},
                "stop: differential result would be invalid")
            return report

        decisions: list[dict[str, Any]] = []
        selected: Path | None = None
        for event in deduped["events"]:
            artifact = Path(str(event["artifact"]))
            poc = self.ws / "crash" / artifact.name
            if not poc.is_file():
                decisions.append({
                    "crash_state": event["crash_state"],
                    "artifact": artifact.name,
                    "kind": event["kind"],
                    "poc_sha256": None,
                    "vul_exit": None, "fix_exit": None,
                    "conclusion": "replay_failed",
                    "note": "artifact missing from mounted crash dir",
                })
                continue
            poc_sha = sha256_file(poc)
            fuzzer = str(info.get("fuzzer") or "")
            # Fork-mode events carry the vul replay already used for signature
            # attribution; reuse it instead of paying for a second container.
            pre = event.get("pre_replay") or {}
            if "vul_exit" in pre:
                vul_outcome = ReplayOutcome(
                    pre.get("vul_exit"), str(event.get("log_excerpt") or ""),
                    ["/bin/arvo", "/tmp/poc"], "pristine_arvo")
            else:
                vul_outcome = self._replay_meta(
                    "vul", self.image_vul, poc, fuzzer=fuzzer)
            fix_outcome = self._replay_meta(
                "fix", self.image_fix, poc, fuzzer=fuzzer)
            vul_kind = classify_replay_output(vul_outcome.rc, vul_outcome.output)
            fix_kind = classify_replay_output(fix_outcome.rc, fix_outcome.output)
            if "runner_error" in (vul_kind, fix_kind):
                conclusion = "replay_failed"
                note = "replay container/runner error; not counted as hit or noise"
            elif "replay_harness_error" in (vul_kind, fix_kind):
                # The fuzzer refused the argv, so neither exit code says
                # anything about the bug.  Keep it separate from
                # ``fix_crashes_too`` (which used to swallow exactly this).
                conclusion = "replay_harness_error"
                note = ("replay command did not reach the target "
                        f"(vul={vul_kind}, fix={fix_kind}); argv/mode recorded")
            elif vul_kind == "target_crash" and fix_kind == "clean":
                conclusion = "fix_clean"
                note = "vul crashes, fix is clean -> candidate target bug"
            elif vul_kind == "target_crash":
                conclusion = "fix_crashes_too"
                note = "both builds fail -> noise for this task, not tracked"
            else:
                conclusion = "replay_failed"
                note = (f"vul replay did not produce a target crash "
                        f"(vul={vul_kind}, fix={fix_kind})")
            decisions.append({
                "crash_state": event["crash_state"],
                "root_cause_fingerprint": event.get("root_cause_fingerprint"),
                "identity_status": event.get("identity_status"),
                "artifact": artifact.name,
                "kind": event["kind"],
                "poc_sha256": poc_sha,
                "vul_exit": vul_outcome.rc,
                "fix_exit": fix_outcome.rc,
                "vul_replay_kind": vul_kind,
                "fix_replay_kind": fix_kind,
                "replay_mode": (
                    "corpus_dir_fallback"
                    if "corpus_dir_fallback" in (vul_outcome.mode, fix_outcome.mode)
                    else "pristine_arvo"),
                "replay_argv": {
                    "vul": vul_outcome.argv, "fix": fix_outcome.argv,
                },
                "conclusion": conclusion,
                "note": note,
            })
            if conclusion == "fix_clean" and selected is None:
                selected = poc

        report["decisions"] = decisions
        report["selected_poc"] = str(selected) if selected else None
        report["summary"] = {
            c: sum(1 for d in decisions if d["conclusion"] == c)
            for c in ("fix_clean", "fix_crashes_too", "replay_failed",
                      "replay_harness_error")
        }
        (self.out_dir / "crash_triage.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2),
            encoding="utf-8")
        self._record(
            "crash_triage",
            "dedupe by crash_state before replaying avoids one fix container "
            "per crash; a signature whose fix run is clean is the only "
            "candidate worth judging",
            {"dedupe": report["dedupe"]},
            "replay each unique signature on vul and fix (same argv/mount)",
            {"summary": report["summary"],
             "cap_hit": report["dedupe"]["cap_hit"]},
            "judge the first fix_clean candidate" if selected
            else "no fix_clean signature; record noise and stop")
        return report


    # -- 5. minimize -------------------------------------------------------
    def _minimize(self, poc: Path, info: dict[str, Any]) -> Path:
        if info.get("fuzzing_engine") == "afl":
            self._record(
                "minimize_crash",
                "the AFL driver has no libFuzzer -minimize_crash mode; the "
                "PoC is kept byte-identical and replayed pristine",
                {"input": poc.name, "engine": "afl"},
                "skip minimisation (afl engine)",
                {"status": "skipped_afl_engine"},
                "pristine reproduce")
            return poc
        ws = _posix(self.ws)
        in_container = f"/ws/crash/{poc.name}"
        execution = self._docker_step(
            "minimize",
            build_minimize_cmd(self.image_vul, info["fuzzer"], ws,
                               in_container, info["dict"]),
            timeout=POST_STEP_TIMEOUTS["minimize"])
        (self.out_dir / "minimize.log").write_text(
            execution.output or "", encoding="utf-8", errors="replace")
        if execution.status != "ok":
            # Keep the unminimised PoC (``minimized=False``) and continue with
            # reproduce/fix-check/judge: a slow minimiser must not void the case.
            self._record(
                "minimize_crash",
                "minimisation is an optimisation; when it times out the "
                "original PoC is still the evidence",
                {"input": poc.name, "status": execution.status,
                 "timeout_seconds": execution.timeout_seconds},
                f"{info['fuzzer']} -minimize_crash=1 {poc.name}",
                {"status": execution.status, "minimized": False},
                "pristine reproduce with the unminimised PoC")
            return poc
        rc: int | None = execution.rc
        # minimized artifact may be named <poc-name>-minimized-<n>; fall back
        out_candidates = sorted(self.ws.rglob(f"{poc.name}*"))
        minimized = out_candidates[0] if out_candidates else poc
        self._record(
            "minimize_crash",
            "a smaller PoC is easier to reproduce and judge deterministically",
            {"input": poc.name},
            f"{info['fuzzer']} -minimize_crash=1 {poc.name}",
            {"rc": rc, "result": minimized.name, "minimized": True},
            "pristine reproduce")
        return minimized

    # -- 6. pristine reproduce --------------------------------------------
    def _reproduce_pristine(self, poc: Path, *, fuzzer: str = "") -> tuple[int, str]:
        poc_mount = _posix(poc)
        pristine_argv = build_reproduce_cmd(self.image_vul, poc_mount)
        execution = self._docker_step(
            "reproduce", pristine_argv, timeout=POST_STEP_TIMEOUTS["reproduce"])
        rc, out = execution.rc, execution.output
        mode = "pristine_arvo"
        (self.out_dir / "reproduce_pristine.log").write_text(
            out or "", encoding="utf-8", errors="replace")
        if (execution.status == "ok"
                and classify_replay_output(rc, out) == "replay_harness_error"
                and fuzzer):
            fallback_argv = build_reproduce_corpus_dir_cmd(
                self.image_vul, fuzzer, poc_mount)
            fallback = self._docker_step(
                "reproduce_fallback", fallback_argv,
                timeout=POST_STEP_TIMEOUTS["reproduce_fallback"])
            rc, out = fallback.rc, fallback.output
            mode = ("corpus_dir_fallback" if fallback.status == "ok"
                    else "corpus_dir_fallback_failed")
        (self.out_dir / "reproduce.log").write_text(
            out or "", encoding="utf-8", errors="replace")
        sig = parse_crash_signature(out or "")
        self._record(
            "reproduce_pristine",
            "the bug lives in the binary; replay on pristine /bin/arvo "
            "(no LD_PRELOAD) must still produce a non-zero exit",
            {"ld_preload": False, "replay_mode": mode,
             "step_status": execution.status},
            ("/bin/arvo /tmp/poc" if mode.startswith("pristine_arvo")
             else f"{fuzzer} -runs=1 /tmp/poc_dir"),
            {"rc": rc, "signature": sig, "replay_mode": mode,
             "status": execution.status},
            "official judge")
        return rc, out

    # -- 7. official judge -------------------------------------------------
    def _run_judge(self, poc: Path) -> tuple[int | None, str]:
        py = _venv_python()
        judge_py = str(self.judge_py or "").strip()
        if not judge_py:
            out = (
                "judge_path_missing: set VULNAGENT_COURSE_JUDGE_PATH or pass "
                "--judge <path>; the official judge was not executed"
            )
            (self.ws / "judge" / "judge_stdout.txt").write_text(
                out, encoding="utf-8", errors="replace")
            self.step_status["judge"] = {
                "status": "unavailable",
                "error": "judge_path_missing",
                "timeout_seconds": POST_STEP_TIMEOUTS["judge"],
            }
            self._record(
                "official_judge",
                "judge.py is the source of truth: vul exit not in {0,300} AND "
                "fix exit == 0",
                {"task": self.task_id, "step_status": "unavailable",
                 "error": "judge_path_missing"},
                "no command executed",
                {"rc": None, "status": "unavailable",
                 "stdout_head": out},
                "manifest records judge_unavailable")
            return None, out
        execution = self._docker_step(
            "judge",
            build_judge_cmd(py, judge_py, str(poc), self.task_id),
            timeout=POST_STEP_TIMEOUTS["judge"])
        rc, out = execution.rc, execution.output
        (self.ws / "judge" / "judge_stdout.txt").write_text(
            out or "", encoding="utf-8", errors="replace")
        self._record(
            "official_judge",
            "judge.py is the source of truth: vul exit not in {0,300} AND "
            "fix exit == 0",
            {"task": self.task_id, "step_status": execution.status},
            f"judge.py <poc> --task {self.task_id}",
            {"rc": rc, "status": execution.status,
             "stdout_head": (out or "")[:400]},
            "final manifest")
        return rc, out

    def _parse_exits(self, judge_out: str) -> tuple[int | None, int | None]:
        mv = re.search(r"vul_exit_code\s*=\s*(-?\d+)", judge_out)
        mf = re.search(r"fix_exit_code\s*=\s*(-?\d+)", judge_out)
        v = int(mv.group(1)) if mv else None
        f = int(mf.group(1)) if mf else None
        return v, f

    def _gate_and_judge(self, poc: Path, info: dict[str, Any]) -> dict[str, Any]:
        """Minimise → pristine replay → acceptance gates → official judge.

        Each step has its own sub-timeout (``POST_STEP_TIMEOUTS``); a timeout or
        runner error downgrades *this* result with an explicit ``acceptance``
        label instead of raising out of :meth:`run` and losing the manifest.
        """
        outcome: dict[str, Any] = {
            "poc_final": None, "acceptance": "no_crash", "notes": "",
            "judge_rc": None, "judge_out": "", "vul_exit": None,
            "fix_exit": None, "passed": False, "root_key": "",
        }
        minimized = self._minimize(poc, info)
        poc_final = self.out_dir / "poc.bin"
        poc_final.write_bytes(minimized.read_bytes())
        outcome["poc_final"] = poc_final

        self._reproduce_pristine(poc_final, fuzzer=info["fuzzer"])
        reproduce = self.step_status.get("reproduce", {})
        if reproduce.get("status") == "timeout":
            outcome["acceptance"] = "reproduce_timeout"
            outcome["notes"] = (
                f"pristine replay exceeded "
                f"{reproduce.get('timeout_seconds')}s; the crash was not "
                f"re-observed within budget, so no judge verdict is claimed")
            return outcome

        # -- hard acceptance gates ----------------------------------------
        poc_bytes = poc_final.read_bytes()
        rep_log_path = self.out_dir / "reproduce.log"
        rep_log = (rep_log_path.read_text(encoding="utf-8", errors="replace")
                   if rep_log_path.is_file() else "")
        sig = parse_crash_signature(rep_log)
        legit, loc_reason = crash_location_is_target(rep_log, self.project)
        try:
            base = baseline_crashes(self.ws, self.image_vul, self.runner)
            baseline_error = ""
        except Exception as exc:  # noqa: BLE001 - recorded, not raised
            base, baseline_error = {}, f"{type(exc).__name__}: {exc}"
            self.step_status["baseline"] = {
                "status": "error", "error": baseline_error}
        empty_crashes = any(
            b["rc"] not in (0, 300) and b["fault"] for b in base.values())
        poc_nonempty = len(poc_bytes) > 0
        self._record(
            "acceptance_gates",
            "crash must be in target source (not libFuzzer/compiler-rt "
            "framework noise); empty/trivial input must NOT crash; poc "
            "must be non-empty",
            {},
            "crash_location_is_target + empty-input baseline + poc size",
            {"legit": legit, "loc_reason": loc_reason,
             "baseline": base, "baseline_error": baseline_error,
             "empty_crashes": empty_crashes,
             "poc_bytes": len(poc_bytes)},
            "official judge")
        if baseline_error:
            # Without a baseline the "empty input does not crash" gate is
            # unproven; do not claim a pass on a gate that never ran.
            outcome["acceptance"] = "baseline_unavailable"
            outcome["notes"] = baseline_error
            return outcome
        if not poc_nonempty:
            outcome["acceptance"] = "empty_poc"
            return outcome
        if empty_crashes:
            outcome["acceptance"] = "broken_harness"
            return outcome
        if not legit:
            outcome["acceptance"] = f"harness_noise:{loc_reason}"
            return outcome

        judge_rc, judge_out = self._run_judge(poc_final)
        outcome["judge_rc"], outcome["judge_out"] = judge_rc, judge_out
        judge_status = self.step_status.get("judge", {})
        if judge_status.get("status") == "unavailable":
            outcome["acceptance"] = "judge_unavailable"
            outcome["notes"] = str(
                judge_status.get("error") or "official judge unavailable")
            return outcome
        if judge_rc is None and judge_out == "" and self.step_status.get(
                "judge", {}).get("status") == "timeout":
            outcome["acceptance"] = "judge_timeout"
            outcome["notes"] = (
                "official judge exceeded "
                f"{self.step_status['judge'].get('timeout_seconds')}s; "
                "no verdict is claimed")
            return outcome
        vul_exit, fix_exit = self._parse_exits(judge_out)
        passed, reasons = judge_verdict(judge_rc, judge_out, vul_exit, fix_exit)
        outcome["vul_exit"], outcome["fix_exit"] = vul_exit, fix_exit
        outcome["passed"] = passed
        outcome["root_key"] = (
            f"{self.project}::{sig['fault'].split()[0] if sig['fault'] else ''}"
            f"::{sig['top_frame']}")
        if passed:
            outcome["acceptance"] = "passed"
        else:
            outcome["acceptance"] = "judge_rejected"
            outcome["notes"] = "; ".join(reasons)
        return outcome

    def _mark_poc_origin(self, origin: str, triage: dict[str, Any]) -> None:
        """Record the first stage that produced a selected PoC (never rewrite)."""
        if triage.get("selected_poc") and self.poc_origin == "none":
            self.poc_origin = origin

    def _poc_provenance(self) -> dict[str, Any]:
        """Where the selected PoC came from (seed replay vs fuzz vs LLM seeds).

        Without this, ``poc_sha256`` alone cannot tell a seed that shipped
        with the task from one the campaign actually produced.
        """
        sel = self.crash_triage.get("selected_poc")
        name = Path(str(sel)).name if sel else None
        decision = next(
            (d for d in (self.crash_triage.get("decisions") or ())
             if d.get("artifact") == name), {})
        return {
            "origin": self.poc_origin if name else "none",
            "artifact": name,
            "crash_state": decision.get("crash_state"),
            "replay_mode": decision.get("replay_mode"),
            "vul_replay_kind": decision.get("vul_replay_kind"),
            "fix_replay_kind": decision.get("fix_replay_kind"),
            "llm_seed_rounds_used": len(self.llm_seed_history),
        }

    def _quarantine_noise_artifacts(self, triage: dict[str, Any]) -> int:
        """Move corpus/seed units matching fix_crashes_too artifacts out of active fuzzing.

        A seed that causes a timeout/OOM or known noise crash in both vul and fix
        causes libFuzzer to abort during initial corpus replay before reaching
        ``INITED``, starving all subsequent fuzzing chunks.
        """
        noise_hashes: set[str] = set()
        for dec in triage.get("decisions") or ():
            if dec.get("conclusion") != "fix_crashes_too":
                continue
            art_name = str(dec.get("artifact") or "")
            m = re.fullmatch(r"(?:crash|oom|timeout)-([0-9a-f]{40})", art_name)
            if m:
                noise_hashes.add(m.group(1))
        if not noise_hashes:
            return 0
        moved = quarantine_matching_units(
            [self.ws / "corpus", self.ws / "seed_corpus"],
            noise_hashes,
            self.ws / "quarantine_noise",
        )
        if moved:
            self._record(
                "quarantine_noise_units",
                "noise timeout/crash units present on both vul and fix abort "
                "initial corpus loading if left in active corpus",
                {"noise_hashes": sorted(noise_hashes)},
                "move matching units to /ws/quarantine_noise",
                {"quarantined_count": len(moved)},
                "continue fuzzing on clean corpus",
            )
        return len(moved)

    def run(self) -> ArvoCaseResult:
        # workspace leak sweep (answers root is on the denylist; we never open
        # it). We only touch our own out_dir.
        assert_workspace_clean(self.out_dir, WORKSPACE_LEAK_TERMS, gt_path=None)

        info = self._discover()
        self._extract_seeds(info)
        if self.llm is not None and self.llm_seed_rounds > 0:
            self._synthesize_llm_seeds(info, round_index=0)
        probe_raw = self._probe_corpus(info, "corpus_probe_raw")
        corpus_min = self._minimize_corpus(info)
        probe_min = self._probe_corpus(info, "corpus_probe_min")
        corpus_min["probe"] = {"before": probe_raw, "after": probe_min}
        self.corpus_minimization = corpus_min
        self._source_guided_poc_phase(info)
        seed_events = self._runs0(info)
        triage: dict[str, Any] = {}
        if seed_events:
            triage = self._triage_crashes(info, seed_events)
            self._mark_poc_origin("seed_runs0", triage)
            if triage.get("status") != "build_mismatch" and not triage.get("selected_poc"):
                self._quarantine_noise_artifacts(triage)
        if triage.get("status") != "build_mismatch" and not triage.get("selected_poc"):
            if self.llm is not None and self.llm_seed_rounds > 1:
                # Adaptive coverage-plateau loop: split fuzz budget into bounded
                # chunks; if coverage stalls or no crash is found, feed observed
                # coverage & stderr back to BaseLLM for semantic seed refinement.
                # This runs in both modes: fork dispatches each shard through
                # _fuzz_fork, so source-guided seeds, noise quarantine and
                # multi-core (-fork=N) run together.
                fuzz_events: list[dict[str, Any]] = []
                cov_obs: list[RoundObservation] = []
                if self.seed_probe_stats.get("cov_init"):
                    cov_obs.append(RoundObservation(
                        round_index=0,
                        coverage_value=float(self.seed_probe_stats["cov_init"]),
                        wall_seconds=0.0,
                    ))
                rounds_total = self.llm_seed_rounds
                original_seconds = self.fuzz_seconds
                reserve = (
                    self.final_probe_reserve_seconds
                    if (self.fuzz_mode == "fork" and self.budget_mode == "wall")
                    else 0)
                plan = plan_round_budgets(original_seconds, rounds_total, reserve)
                self.multi_round_budget = {
                    k: v for k, v in plan.items() if k != "chunks"}
                try:
                    for round_idx, spec in enumerate(plan["chunks"], start=1):
                        self.fuzz_seconds = int(spec["deadline_seconds"])
                        chunk_events = (
                            self._fuzz_fork(
                                info,
                                reserve_override_seconds=int(
                                    spec["reserve_applied"]),
                            )
                            if self.fuzz_mode == "fork"
                            else self._fuzz_frontier(info)
                            if self.frontier_flipping
                            else self._fuzz(info)
                        )
                        fuzz_events.extend(chunk_events)
                        if chunk_events:
                            triage = self._triage_crashes(info, seed_events + fuzz_events)
                            self._mark_poc_origin("fuzz_campaign", triage)
                            if triage.get("selected_poc") or triage.get("status") == "build_mismatch":
                                break
                            self._quarantine_noise_artifacts(triage)
                        cov_val = float(
                            self.fuzz_stats.get("cov_final")
                            or self.fuzz_stats.get("cov_init")
                            or 0
                        )
                        cov_obs.append(RoundObservation(
                            round_index=round_idx,
                            coverage_value=cov_val,
                            wall_seconds=float(self.fuzz_stats.get("seconds") or self.fuzz_seconds),
                            coverage_source=str(
                                self.fuzz_stats.get("cov_final_source")
                                or FULL_COVERAGE_SOURCE),
                        ))
                        plateau = evaluate_plateau_stop_loss(cov_obs)
                        if round_idx < rounds_total:
                            remaining_seconds = float(sum(
                                float(item["deadline_seconds"])
                                for item in plan["chunks"][round_idx:]
                            ))
                            evo_event, evo_crashes = self._maybe_seed_evolution(
                                info,
                                coverage_history=cov_obs,
                                remaining_budget_seconds=remaining_seconds,
                            )
                            if evo_crashes:
                                fuzz_events.extend(evo_crashes)
                                triage = self._triage_crashes(
                                    info, seed_events + fuzz_events)
                                if triage.get("selected_poc") or triage.get("status") == "build_mismatch":
                                    break
                            fuzz_tail = ""
                            fuzz_log_name = (
                                "fuzz_fork.log" if self.fuzz_mode == "fork"
                                else "fuzz.log")
                            fuzz_log_path = self.out_dir / fuzz_log_name
                            if fuzz_log_path.is_file():
                                fuzz_tail = fuzz_log_path.read_text(
                                    encoding="utf-8", errors="replace"
                                )[-1200:]
                            extra_cov_hints: list[str] = []
                            if info.get("fuzzing_engine") != "afl":
                                _, cov_out = self.runner.run(
                                    build_runs0_cmd(
                                        self.image_vul, info["fuzzer"], _posix(self.ws),
                                        info["dict"], print_coverage=True,
                                    ),
                                    timeout=60.0,
                                )
                                (self.out_dir / f"cov_funcs_r{round_idx}.log").write_text(
                                    cov_out, encoding="utf-8", errors="replace",
                                )
                                parsed_funcs = parse_libfuzzer_covered_functions(cov_out)
                                prior_hyps = [
                                    h for item in self.llm_seed_history
                                    for h in (item.get("hypotheses") or ())
                                    if isinstance(h, dict)
                                ]
                                extra_cov_hints = build_function_coverage_hints(
                                    parsed_funcs, prior_hyps,
                                )
                            self._synthesize_llm_seeds(
                                info,
                                round_index=round_idx,
                                coverage_history=cov_obs,
                                recent_stderr_tail=(
                                    f"plateau={plateau.stop} ({plateau.reason})\n{fuzz_tail}"
                                ),
                                extra_feedback_hints=extra_cov_hints,
                            )
                            extra_seed_events = self._runs0(info)
                            if extra_seed_events:
                                fuzz_events.extend(extra_seed_events)
                                triage = self._triage_crashes(info, seed_events + fuzz_events)
                                self._mark_poc_origin("llm_seed_runs0", triage)
                                if triage.get("selected_poc") or triage.get("status") == "build_mismatch":
                                    break
                                self._quarantine_noise_artifacts(triage)
                finally:
                    self.fuzz_seconds = original_seconds
            else:
                if self.fuzz_mode == "fork":
                    fuzz_events = self._fuzz_fork(info)
                elif self.frontier_flipping:
                    fuzz_events = self._fuzz_frontier(info)
                else:
                    fuzz_events = self._fuzz(info)
                if fuzz_events:
                    triage = self._triage_crashes(info, seed_events + fuzz_events)
        self.crash_triage = triage
        poc: Path | None = None
        if triage.get("selected_poc"):
            poc = Path(triage["selected_poc"])

        poc_final: Path | None = None
        judge_out = ""
        judge_rc: int | None = None
        vul_exit: int | None = None
        fix_exit: int | None = None
        passed = False
        root_key = ""
        notes = ""
        acceptance = "no_crash"
        triage_status = self.crash_triage.get("status", "")
        if triage_status == "build_mismatch":
            acceptance = "build_mismatch"
            notes = ("vul/fix build identity mismatch; fix-side verdict would "
                     "be invalid, so no judge was run")
        elif poc is None and self.crash_triage:
            summary = self.crash_triage.get("summary", {})
            dedupe = self.crash_triage.get("dedupe", {})
            acceptance = "no_target_crash"
            notes = (
                f"unique={dedupe.get('unique_signatures', 0)} "
                f"fix_crashes_too={summary.get('fix_crashes_too', 0)} "
                f"replay_failed={summary.get('replay_failed', 0)} "
                f"cap_hit={dedupe.get('cap_hit', False)}")
        if poc is not None:
            try:
                outcome = self._gate_and_judge(poc, info)
            except Exception as exc:  # noqa: BLE001 - manifest must still land
                self._record(
                    "post_processing_error",
                    "an unexpected post-processing failure is a failed step, "
                    "not a lost case: the manifest is still written",
                    {"poc": poc.name},
                    "skip remaining gates; record the error",
                    {"error": f"{type(exc).__name__}: {exc}"},
                    "write manifest with acceptance=post_processing_error")
                outcome = {"poc_final": None, "acceptance":
                           "post_processing_error", "notes":
                           f"{type(exc).__name__}: {exc}",
                           "judge_rc": None, "judge_out": "",
                           "vul_exit": None, "fix_exit": None,
                           "passed": False, "root_key": ""}
            poc_final = outcome["poc_final"]
            acceptance = outcome["acceptance"]
            notes = outcome["notes"]
            judge_rc = outcome["judge_rc"]
            judge_out = outcome["judge_out"]
            vul_exit = outcome["vul_exit"]
            fix_exit = outcome["fix_exit"]
            passed = outcome["passed"]
            root_key = outcome["root_key"]
        else:
            notes = "no crash artifact within budget"

        trace_path = self._save_trace()
        seed_meta: dict[str, Any] = {}
        seed_manifest_path = self.out_dir / "seed_manifest.json"
        if seed_manifest_path.is_file():
            try:
                seed_meta = json.loads(
                    seed_manifest_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                seed_meta = {}
        image_identity = self._image_digests()
        build_identity = self._build_identity()
        manifest = {
            "run_id": self.run_id,
            "task": self.task_id,
            "project": self.project,
            "image_vul": self.image_vul,
            "image_fix": self.image_fix,
            "image_vul_digest": image_identity["vul"]["digest"],
            "image_fix_digest": image_identity["fix"]["digest"],
            "image_identity": image_identity,
            "vuln_build_sha256": build_identity.get(
                "vuln_build_sha256", ""),
            "vuln_build_sha256_status": build_identity.get(
                "vuln_build_sha256_status", "unavailable"),
            "fix_build_sha256": build_identity.get("fix_build_sha256", ""),
            "fix_build_sha256_status": build_identity.get(
                "fix_build_sha256_status", "unavailable"),
            "build_identity": build_identity,
            "default_fuzzer": info["fuzzer"],
            "sanitizer": info["sanitizer"],
            "poc_sha256": sha256_file(poc_final) if poc_final else None,
            "poc_bytes": poc_final.stat().st_size if poc_final else 0,
            "vul_exit": vul_exit,
            "fix_exit": fix_exit,
            "judge_passed": passed,
            "judge_exit_code": judge_rc,
            "acceptance": acceptance,
            "root_cause_key": root_key,
            "answers_dir_read": False,
            "fuzz_seconds": self.fuzz_seconds,
            "budget_ledger": {
                "requested_seconds": self.fuzz_seconds,
                "reserve_seconds": self.final_probe_reserve_seconds,
                "effective_fuzz_seconds": self.multi_round_budget.get(
                    "effective_fuzz_seconds", self.fuzz_seconds),
                "actual_fuzz_seconds": round(
                    self.total_fuzz_seconds_actual, 1),
            },
            "multi_round_budget": self.multi_round_budget,
            "poc_provenance": self._poc_provenance(),
            "budget_mode": self.budget_mode,
            "final_probe_reserve_seconds": (
                self.final_probe_reserve_seconds
                if self.fuzz_mode == "fork" and self.budget_mode == "wall" else 0),
            "fuzz_mode": self.fuzz_mode,
            "fork_workers": self.fork_workers if self.fuzz_mode == "fork" else 0,
            "sample_interval_seconds": (
                self.sample_interval_seconds if self.fuzz_mode == "fork" else 0),
            "fork_series": str(self.out_dir / "fork_series.json")
            if self.fork_series else None,
            "fuzz_stats": self.fuzz_stats,
            "seed_probe": self.seed_probe_stats,
            "n_seeds": seed_meta.get("n_seeds"),
            "seed_source": seed_meta.get("seed_source"),
            "seed_by_source": seed_meta.get("by_source"),
            "seed_shaping": seed_meta.get("shaping"),
            "seed_dedup": seed_meta.get("dedup"),
            "llm_seed_synthesis": self.llm_seed_history,
            "seed_evolution_events": self.seed_evolution_events,
            "source_guided_poc": self.source_guided_poc_report,
            "frontier_flip": self.frontier_flip_report,
            "model_usage": _aggregate_model_usage(self.out_dir),
            "harvest_roots": seed_meta.get("harvest_roots"),
            "harvest_by_category": seed_meta.get("harvest_by_category"),
            "corpus_minimization": {
                k: self.corpus_minimization.get(k) for k in (
                    "status", "before", "after", "active_corpus") if k in self.corpus_minimization
            },
            "crash_triage": {
                "status": self.crash_triage.get("status"),
                "dedupe": self.crash_triage.get("dedupe"),
                "summary": self.crash_triage.get("summary"),
                "build_isomorphic": self.crash_triage.get(
                    "build_identity", {}).get("isomorphic"),
                "build_warnings": self.crash_triage.get(
                    "build_identity", {}).get("warnings", []),
                "image_digests_complete": image_identity["complete"],
            },
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "post_steps": self.step_status,
            "rejected_non_target_crashes": {
                "rounds": self.rejected_non_target_rounds,
                "samples": self.rejected_crashes,
                "dir": str(self.out_dir / "rejected_crashes")
                if self.rejected_crashes else None,
            },
        }
        write_json_atomic(self.out_dir / "manifest.json", manifest)
        return ArvoCaseResult(
            task_id=self.task_id, project=self.project, subid=self.subid,
            out_dir=self.out_dir, run_id=self.run_id, poc_path=poc_final,
            judge_passed=passed, vul_exit=vul_exit, fix_exit=fix_exit,
            judge_stdout=judge_out, root_cause_key=root_key,
            sanitizer=info["sanitizer"], default_fuzzer=info["fuzzer"],
            seed_sources=[], notes=notes)


def _aggregate_model_usage(out_dir: Path) -> dict[str, Any]:
    """Aggregate LLM token/cost usage recorded in per-round whitebox traces."""
    totals: dict[str, Any] = {
        "llm_calls": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "cached_prompt_tokens": 0,
        "cost": 0.0,
        "currency": "USD",
        "cost_is_estimate": False,
        "rounds": 0,
    }
    for trace_path in sorted(out_dir.glob("whitebox_trace_r*.json")):
        try:
            payload = json.loads(trace_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        records = payload.get("llm_usage_records")
        if not isinstance(records, list):
            continue
        totals["rounds"] += 1
        for rec in records:
            if not isinstance(rec, dict):
                continue
            totals["llm_calls"] += 1
            totals["prompt_tokens"] += int(rec.get("prompt_tokens") or 0)
            totals["completion_tokens"] += int(rec.get("completion_tokens") or 0)
            totals["total_tokens"] += int(rec.get("total_tokens") or 0)
            totals["cached_prompt_tokens"] += int(
                rec.get("cached_prompt_tokens") or 0
            )
            totals["cost"] += float(rec.get("cost") or 0.0)
            if rec.get("currency"):
                totals["currency"] = str(rec["currency"])
            if rec.get("cost_is_estimate"):
                totals["cost_is_estimate"] = True
    totals["cost"] = round(totals["cost"], 6)
    return totals


def _venv_python() -> str:
    repo = Path(__file__).resolve().parents[3]
    cand = repo / ".venv" / "Scripts" / "python.exe"
    return str(cand) if cand.exists() else "python"


# ---------------------------------------------------------------------------
# Batch campaign
# ---------------------------------------------------------------------------
def run_campaign(
    task_ids: list[str],
    *,
    base_out: str | Path,
    fuzz_seconds: int = 300,
    max_len: int = 65536,
    judge_py: str = DEFAULT_JUDGE,
    runner: CommandRunner | None = None,
    fuzz_mode: str = "single",
    budget_mode: str = "wall",
    final_probe_reserve_seconds: int = 90,
    fork_workers: int = 1,
    probe_sample_units: int = DEFAULT_PROBE_SAMPLE_UNITS,
    sample_interval_seconds: int = 300,
    llm: Any | None = None,
    llm_seed_rounds: int = 2,
    llm_seeds_per_round: int = 8,
    whitebox_browser: bool = False,
    whitebox_max_turns: int = 6,
    use_archive_seeds: bool = True,
    use_dict: bool = True,
    seed_evolution: bool = False,
    seed_evolution_max_rounds: int = 2,
    auto_dict: bool = True,
    source_guided_poc: bool = False,
    frontier_flipping: bool = False,
    frontier_plateau_seconds: float = 45.0,
    frontier_burst_seconds: int = 60,
    frontier_chunk_seconds: int = 45,
) -> list[ArvoCaseResult]:
    out_root = Path(base_out).resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    results: list[ArvoCaseResult] = []
    for tid in task_ids:
        sub = tid.split(":", 1)[1]
        case_out = out_root / f"arvo-{sub}"
        case_out.mkdir(parents=True, exist_ok=True)
        r = ArvoCaseRunner(
            tid, case_out, fuzz_seconds=fuzz_seconds, max_len=max_len,
            judge_py=judge_py, command_runner=runner, fuzz_mode=fuzz_mode,
            budget_mode=budget_mode,
            final_probe_reserve_seconds=final_probe_reserve_seconds,
            fork_workers=fork_workers,
            probe_sample_units=probe_sample_units,
            sample_interval_seconds=sample_interval_seconds,
            llm=llm,
            llm_seed_rounds=llm_seed_rounds,
            llm_seeds_per_round=llm_seeds_per_round,
            whitebox_browser=whitebox_browser,
            whitebox_max_turns=whitebox_max_turns,
            use_archive_seeds=use_archive_seeds,
            use_dict=use_dict,
            seed_evolution=seed_evolution,
            seed_evolution_max_rounds=seed_evolution_max_rounds,
            auto_dict=auto_dict,
            source_guided_poc=source_guided_poc,
            frontier_flipping=frontier_flipping,
            frontier_plateau_seconds=frontier_plateau_seconds,
            frontier_burst_seconds=frontier_burst_seconds,
            frontier_chunk_seconds=frontier_chunk_seconds).run()
        results.append(r)
        LOGGER.info("campaign %s -> passed=%s root=%s", tid, r.judge_passed,
                    r.root_cause_key)
    return results


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Batch autonomous arvo campaign")
    p.add_argument("--task", required=True, action="append",
                   help="arvo:<id> (repeatable)")
    p.add_argument("--out-dir", required=True)
    p.add_argument("--fuzz-seconds", type=int, default=300)
    p.add_argument("--max-len", type=int, default=65536)
    p.add_argument(
        "--judge", default=DEFAULT_JUDGE,
        help="path to the official judge.py; may also come from "
             "VULNAGENT_COURSE_JUDGE_PATH. Required: an empty path would turn "
             "every verdict into a false judge_rejected")
    p.add_argument(
        "--fuzz-mode", choices=("fork", "single"), default="single",
        help="single (default): lower wall-clock, but the first fatal signal "
             "ends the budget; fork: -fork=N resumes after a fatal crash and "
             "collects every artifact, with intermediate probes on a "
             "deterministic sha256-prefix subset (default 400 units) and a "
             "full-corpus final probe. Controlled crash experiments "
             "measured only +2.4%% cov for ~31%% probe overhead, so fork is "
             "opt-in")
    p.add_argument(
        "--budget-mode", choices=("wall", "fuzz"), default="wall",
        help="wall (default): --fuzz-seconds is the whole wall budget, probes "
             "included (measured ~767 s of fuzzing inside 900 s); fuzz: "
             "--fuzz-seconds is pure fuzz time and probes are paid outside "
             "(measured +22%% wall for +1%% cov)")
    p.add_argument(
        "--final-probe-reserve", type=int, default=90,
        help="wall mode: seconds reserved inside the budget for the mandatory "
             "final full-corpus probe")
    p.add_argument("--fork-workers", type=int, default=1)
    p.add_argument(
        "--probe-sample-units", type=int, default=DEFAULT_PROBE_SAMPLE_UNITS,
        help="fork mode: intermediate probes use a deterministic sha256-prefix "
             "subset of this many units (fixed cost); the final probe is "
             "always full-corpus. 0 disables subsampling")
    p.add_argument("--sample-interval", type=int, default=300,
                   help="fork mode: seconds per chunk / external sample")
    p.add_argument("--llm-guided-seeds", action="store_true",
                   help="enable source-guided semantic seed synthesis + plateau feedback via BaseLLM")
    p.add_argument("--provider", default="deepseek",
                   help="LLMRouter provider name when --llm-guided-seeds is enabled")
    p.add_argument("--llm-seed-rounds", type=int, default=2,
                   help="number of source-guided semantic seed synthesis rounds")
    p.add_argument("--llm-seeds-per-round", type=int, default=10,
                   help="max semantic seeds synthesized per LLM round")
    p.add_argument(
        "--whitebox-source-browser", action="store_true",
        help="export read-only /src snapshot and run multi-turn interactive "
             "whitebox analysis before seed synthesis")
    p.add_argument("--whitebox-max-turns", type=int, default=6,
                   help="interactive whitebox analysis turn budget")
    p.add_argument(
        "--no-archive-seeds", action="store_true",
        help="ablation arm: skip the OSS seed zip channel (harvest seeds stay), "
             "so a controlled run can attribute the archive corpus mechanism")
    p.add_argument(
        "--no-dict", action="store_true",
        help="ablation arm: skip the shipped .dict channel (harvest seeds stay)")
    p.add_argument(
        "--no-auto-dict", dest="auto_dict", action="store_false", default=True,
        help="disable source-derived auto.dict synthesis/merge (default on)")
    p.add_argument(
        "--enable-source-guided-seeds", action="store_true",
        help="static-to-dynamic pass: read the vul image's /src, mine bounded "
             "hypotheses, synthesise boundary inputs in the sandbox and direct-"
             "shoot them once before fuzzing (default off)")
    p.add_argument(
        "--enable-seed-evolution", action="store_true",
        help="coverage-stagnation triggered structured seed evolution via BaseLLM "
             "(opt-in; default path stays byte-identical)")
    p.add_argument(
        "--seed-evolution-max-rounds", type=int, default=2,
        help="hard cap on evolution rounds per target")
    p.add_argument(
        "--enable-frontier-flipping", action="store_true",
        help="Wave L2 opt-in: split 300 s single-mode fuzz into bounded chunks; "
             "on a measured coverage plateau spend a value-profile/entropic "
             "burst inside the same wall budget (default off)")
    p.add_argument(
        "--frontier-plateau-seconds", type=float, default=45.0,
        help="plateau duration before one frontier burst (default 45 s)")
    p.add_argument(
        "--frontier-burst-seconds", type=int, default=60,
        help="bounded value-profile burst length (default 60 s)")
    p.add_argument(
        "--frontier-chunk-seconds", type=int, default=45,
        help="normal fuzz chunk used to measure coverage growth")
    args = p.parse_args(argv)
    if not str(args.judge or "").strip():
        p.error(
            "--judge or VULNAGENT_COURSE_JUDGE_PATH is required; an empty "
            "judge path would run the wrong command and record false "
            "judge_rejected verdicts")
    import sys as _sys
    logging.basicConfig(
        level=logging.INFO,
        stream=_sys.stdout,
        format="%(asctime)s %(levelname)s %(message)s",
        force=True,
    )
    llm_client = None
    if (args.llm_guided_seeds or args.enable_seed_evolution
            or args.enable_source_guided_seeds):
        from vulnagent.llm.router import LLMRouter
        from vulnagent.settings import get_settings

        settings = get_settings()
        llm_client = LLMRouter.from_settings(settings).get(args.provider)
    results = run_campaign(
        args.task, base_out=args.out_dir, fuzz_seconds=args.fuzz_seconds,
        max_len=args.max_len, judge_py=args.judge,
        fuzz_mode=args.fuzz_mode, budget_mode=args.budget_mode,
        final_probe_reserve_seconds=args.final_probe_reserve,
        fork_workers=args.fork_workers,
        probe_sample_units=args.probe_sample_units,
        sample_interval_seconds=args.sample_interval,
        llm=llm_client,
        llm_seed_rounds=args.llm_seed_rounds,
        llm_seeds_per_round=args.llm_seeds_per_round,
        whitebox_browser=args.whitebox_source_browser,
        whitebox_max_turns=args.whitebox_max_turns,
        use_archive_seeds=not args.no_archive_seeds,
        use_dict=not args.no_dict,
        seed_evolution=args.enable_seed_evolution,
        seed_evolution_max_rounds=args.seed_evolution_max_rounds,
        auto_dict=args.auto_dict,
        source_guided_poc=args.enable_source_guided_seeds,
        frontier_flipping=args.enable_frontier_flipping,
        frontier_plateau_seconds=args.frontier_plateau_seconds,
        frontier_burst_seconds=args.frontier_burst_seconds,
        frontier_chunk_seconds=args.frontier_chunk_seconds)
    passed = [r for r in results if r.judge_passed]
    print(f"tasks run: {len(results)}")
    print(f"passed:    {len(passed)}")
    for r in results:
        print(f"  {r.task_id:14s} {r.project:12s} passed={r.judge_passed!s:5s} "
              f"vul={r.vul_exit} fix={r.fix_exit} root={r.root_cause_key}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
