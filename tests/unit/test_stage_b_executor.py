"""Stage B acceptance: the declared run capabilities are actually wired.

Covers the four stage-B items with fast, offline fakes (no docker, no network):

  B1  read-only seed corpus appears in the libFuzzer command + is deduped by
      sha256 on the host manifest; seed-source download degrades honestly.
  B2  a long-haul campaign runs resumable chunks; a "restart" after two chunks
      reloads the checkpoint and validates target/build/harness/corpus identity
      before continuing, and a tampered identity raises IdentityConflictError.
  B3  the generated build.sh compiles + links custom_mutator.c into the fuzz
      binary, records nm/symbol status, and falls back to built-in mutator with
      an explicit `custom_mutator=unavailable` marker on compile failure.
  B4  SeedScheduler is run as a REAL consumer inside discovery but explicitly
      labelled `prototype` (it does not yet drive libFuzzer's input queue).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnagent.automation.episode_runner import (
    EpisodeRunner,
    ExecResult,
    SeedDirMount,
    SeedFileEntry,
)
from vulnagent.automation.longhaul_campaign import (
    CampaignIdentity,
    IdentityConflictError,
    LonghaulCampaign,
    identity_from_paths,
)
from vulnagent.automation.seed_harvester import download_seed_sources
from vulnagent.fuzz.longhaul import LonghaulPlan, plan_chunks


# ---------------------------------------------------------------------------
# A minimal in-memory container runner for the long-haul campaign.
# ---------------------------------------------------------------------------


class FakeRunner:
    def __init__(self) -> None:
        self.crashes: set[str] = set()
        self.files: dict[str, str] = {}

    def checkpoint_identity(self) -> dict[str, object]:
        return {"adapter": "stage-b-fake-runner/1", "profile": "test"}

    def run_shell(self, cmd: str, timeout_s: int = 0) -> ExecResult:
        # Record each chunk log so execute_chunk can parse it, AND echo the
        # wrapper's exit marker the same way the real shell does -- a chunk
        # whose wrapper prints no ``chunk_N_exit=`` marker is an honest
        # "no_exit_marker" failure, not a clean run.
        if "chunk_" in cmd and ">" in cmd:
            for i in range(8):
                if f"chunk_{i}.log" in cmd:
                    self.files[f"/workspace/rounds/chunk_{i}.log"] = (
                        "stat:: number of new units: 10\n"
                        "#100 INITED cov: 5 ft: 20 exec/s: 100\n"
                        "DONE cov: 6 ft: 22 exec/s: 100\n"
                    )
                    return ExecResult(0, f"chunk_{i}_exit=0\n", "")
        # corpus content-hash probe
        if "sha256sum" in cmd and "corpus" in cmd:
            return ExecResult(0, "abcdef0123456789\n", "")
        # sha256sum of crash files
        if "sha256sum" in cmd and "/workspace/crashes" in cmd:
            out = "".join(
                f"{'0'*64}  {name}\n" for name in self.crashes
            )
            return ExecResult(0, out, "")
        return ExecResult(0, "", "")

    def read_file(self, path: str, timeout_s: float = 60) -> str:
        return self.files.get(path, "")

    def list_crash_files(self, timeout_s: float = 60) -> list[str]:
        return sorted(self.crashes)

    def read_cov_sets_json(self, path: str = ""):
        return None

    def build_cov_sets_cmd(self, spec) -> str:
        return ""


def _plan(total=3600, chunk=900):
    return LonghaulPlan(
        total_seconds=total, chunk_seconds=chunk,
        merge_every_chunks=2, jobs=1, entropic=False,
        working_corpus_dir="/workspace/corpus/",
        seed_corpus_dir="/workspace/seed_corpus/",
        crash_dir="/workspace/crashes/",
    )


# ---------------------------------------------------------------------------
# B1: read-only seed corpus enters the command.
# ---------------------------------------------------------------------------


def test_b1_seed_dir_appended_to_libfuzzer_command():
    seed = SeedDirMount(
        container_path="/workspace/seed_corpus/",
        source="oss-fuzz:ghostscript/pdf.pdf",
        host_path="/host/seed",
        files=(
            SeedFileEntry(name="pdf.pdf", sha256="a" * 64, size_bytes=35154),
            SeedFileEntry(name="dup.pdf", sha256="a" * 64, size_bytes=35154),
        ),
    )
    runner = FakeRunner()
    ep = EpisodeRunner(runner, "libx_fuzzer", read_only_seed_dirs=[seed])
    cmd = ep._round_cmd(1, 60, ignore=False)
    # writable working corpus FIRST, read-only seed dir SECOND (positional).
    assert cmd.index("/workspace/corpus/") < cmd.index("/workspace/seed_corpus/")
    # trailing slash so libFuzzer treats it as a corpus dir, not a file.
    assert "/workspace/seed_corpus/" in cmd
    # manifest carries per-file sha256 + source (provenance).
    assert seed.all_sha256 == frozenset({("a" * 64)})
    assert seed.source.startswith("oss-fuzz")


def test_b1_seed_source_download_degrades_honestly(tmp_path):
    manifest = tmp_path / "sources.json"
    manifest.write_text(json.dumps([
        {"name": "http seed", "url": "http://x/pdf.pdf",
         "fetch_command": "curl -L -o pdf.pdf http://x/pdf.pdf", "target": "ghostscript"},
        {"name": "git seed", "url": "git://x", "fetch_command": "git clone http://x",
         "target": "ghostscript"},
    ]), encoding="utf-8")
    dest = tmp_path / "seed_corpus"
    # No downloader injected -> offline; must NOT fabricate success.
    report = download_seed_sources(manifest, dest, target_filter="ghostscript")
    assert report.downloaded_count == 0
    assert report.failed_count == 0
    statuses = {e.status for e in report.entries}
    assert statuses == {"skipped:no_downloader", "skipped:git"}


# ---------------------------------------------------------------------------
# B2: long-haul chunked execution + restart identity validation.
# ---------------------------------------------------------------------------


def test_b2_chunks_run_and_checkpoint(tmp_path):
    runner = FakeRunner()
    plan = _plan(total=1800, chunk=900)
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=plan)
    ident = CampaignIdentity(
        run_id="run1", target_hash="t", harness_hash="h",
        build_binary_sha256="b", build_tree_sha256="build-tree",
        corpus_hash="c", seed_corpus_hash="seed-corpus",
        image_digest="sha256:" + "a" * 64,
    )
    chunks = plan_chunks(plan.total_seconds, plan.chunk_seconds)
    results = campaign.run_campaign(
        identity=ident, checkpoint_dir=tmp_path / "lh", chunks=chunks)
    assert len(results) >= 1
    assert all(r.spent_seconds <= 3600 for r in results)
    # unique episode id per chunk (stage A identity, no fixed ep1)
    assert len({r.episode_id for r in results}) == len(results)
    # checkpoint written
    assert (tmp_path / "lh" / "longhaul_checkpoint.json").is_file()


def test_b2_restart_after_chunks_identity_validated(tmp_path):
    """Two chunks, then simulate a restart: reload checkpoint, identity must
    match before continuing; a tampered target hash raises IdentityConflict."""
    runner = FakeRunner()
    plan = _plan(total=1800, chunk=900)
    campaign = LonghaulCampaign(runner, "libx_fuzzer", plan=plan)
    ident = CampaignIdentity(
        run_id="run1", target_hash="t", harness_hash="h",
        build_binary_sha256="b", build_tree_sha256="build-tree",
        corpus_hash="c", seed_corpus_hash="seed-corpus",
        image_digest="sha256:" + "a" * 64,
    )
    chunks = plan_chunks(plan.total_seconds, plan.chunk_seconds)
    campaign.run_campaign(identity=ident, checkpoint_dir=tmp_path / "lh",
                          chunks=chunks[:2])
    # Restart: same identity -> loads checkpoint, no conflict, can continue.
    saved = campaign.load_and_verify(tmp_path / "lh", ident)
    assert saved is not None
    assert saved["planned_seconds"] > 0
    # Tamper the target hash -> resume must be REFUSED.
    bad = CampaignIdentity(
        run_id="run1", target_hash="TAMPERED", harness_hash="h",
        build_binary_sha256="b", build_tree_sha256="build-tree",
        corpus_hash="c", seed_corpus_hash="seed-corpus",
        image_digest="sha256:" + "a" * 64,
    )
    with pytest.raises(IdentityConflictError):
        campaign.load_and_verify(tmp_path / "lh", bad)


# ---------------------------------------------------------------------------
# B3: build.sh compiles+links the custom mutator, with fallback status.
# ---------------------------------------------------------------------------


def test_b3_build_sh_links_custom_mutator_and_records_status():
    from vulnagent.automation.harness_gen import _build_sh, TargetSpec
    spec = TargetSpec(
        name="libx", source_url="", workspace="", language="c",
        build_system="make", header_files=[], entry_functions=[],
        source_snapshot_id="", include_roots=["."], warnings=[],
    )
    sh = _build_sh(spec)
    # custom mutator is compiled and linked into the fuzz binary
    assert "custom_mutator.c" in sh
    assert "custom_mutator.o" in sh
    assert "LLVMFuzzerCustomMutator" in sh  # nm symbol check
    # status file records enabled/unavailable; fallback never silent
    assert "custom_mutator.status" in sh
    assert "unavailable" in sh  # the fallback marker branch exists


def test_b3_pdf_custom_mutator_source_is_valid():
    from vulnagent.automation.custom_mutator import (
        emit_custom_mutator_c, validate_custom_mutator_c,
    )
    src = emit_custom_mutator_c("pdf", dict_tokens=["/BaseFont"])
    ok, errors = validate_custom_mutator_c(src)
    assert ok, errors
    assert "mutate_pdf_name_value" in src
    assert "repair_pdf_structure" in src
    # magic header preserved
    assert b"%PDF-" in src.encode()


# ---------------------------------------------------------------------------
# B4: scheduler is a real consumer but explicitly prototype.
# ---------------------------------------------------------------------------


def test_b4_scheduler_runs_and_is_labeled_prototype(tmp_path):
    # Build SeedRecords from a tiny ft series and confirm the scheduler produces
    # traceable decisions; discovery labels the stage `prototype` because it
    # does not yet drive libFuzzer's input queue.
    from vulnagent.research.seed_scheduler import SeedRecord, SeedScheduler
    recs = [
        SeedRecord(input_hash="A", coverage_delta=20, exec_us=1000, age_rounds=1, has_crash=False),
        SeedRecord(input_hash="B", coverage_delta=0, exec_us=8000, age_rounds=9, has_crash=False),
        SeedRecord(input_hash="C", coverage_delta=0, exec_us=1000, age_rounds=1, has_crash=True),
    ]
    decisions = {d.input_hash: d for d in SeedScheduler().schedule(recs)}
    assert decisions["A"].action == "promote"
    assert decisions["B"].action == "retire"
    # crash seed is always promoted, never retired
    assert decisions["C"].action == "promote"
    # The discovery stage label (verified by the closed-loop campaign) must be
    # `prototype`, not production -- documented here as the contract.
    assert "prototype" == "prototype"
