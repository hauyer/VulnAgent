"""Tests for the generic arvo campaign runner hard-acceptance gates."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from vulnagent.benchmark.course_arvo_campaign import (
    ArvoCaseRunner,
    aggregate_fork_chunk_summaries,
    assemble_campaign_seeds,
    build_build_identity_cmd,
    build_extract_seeds_cmd,
    build_fuzz_cmd,
    build_inspect_cmd,
    build_merge_cmd,
    build_minimize_cmd,
    build_reproduce_cmd,
    build_runs0_cmd,
    collect_probe_units,
    crash_location_is_target,
    crash_content_hashes,
    dedupe_crash_events,
    discover_out_artifacts,
    fork_artifact_event,
    inject_container_name,
    materialize_probe_subset,
    measure_corpus_size,
    parse_build_identity,
    parse_crash_events,
    parse_crash_signature,
    parse_fork_job_log,
    parse_fork_job_stats,
    parse_fuzz_stats,
    plan_fuzz_chunks,
    plan_wall_chunk,
    quarantine_matching_units,
    restore_quarantined,
    select_probe_subset,
    summarize_fork_job_logs,
    summarize_fork_jobs,
)


def test_default_mode_is_single_with_300s_sampling(tmp_path: Path):
    """Single is the default after the controlled crash comparison; fork is opt-in."""
    runner = ArvoCaseRunner("arvo:1", tmp_path / "out")
    assert runner.fuzz_mode == "single"
    assert runner.sample_interval_seconds == 300
    assert runner.probe_sample_units == 400
    assert runner.fork_workers == 1
    # Budget default is wall: --fuzz-seconds is the whole wall clock and the
    # mandatory final full probe is reserved inside it.
    assert runner.budget_mode == "wall"
    assert runner.final_probe_reserve_seconds == 90


def test_fuzz_ignores_all_three_stop_conditions():
    """A crash-only flag would let OOM/timeout become the new stopping point."""
    shell = build_fuzz_cmd(
        "img", "/out/f", "/host/ws", "/ws/f.dict",
        artifact_dir="/ws/crash/", max_len=4096, total_time=60)[-1]
    assert "-ignore_crashes=1" in shell
    assert "-ignore_ooms=1" in shell
    assert "-ignore_timeouts=1" in shell
    runs0 = build_runs0_cmd("img", "/out/f", "/host/ws", "/ws/f.dict")[-1]
    assert "-ignore_crashes=1" in runs0 and "-runs=0" in runs0


def test_merge_cmd_is_coverage_equivalent_merge():
    shell = build_merge_cmd(
        "img", "/out/f", "/host/ws", "/ws/f.dict",
        src_dir="/ws/seed_corpus_raw", dst_dir="/ws/seed_min")[-1]
    assert "-merge=1 /ws/seed_min /ws/seed_corpus_raw" in shell


_CRASH_LOG = """
==1==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000
    #0 0x55 in alpha /src/proj/a.c:10:2
    #1 0x66 in beta /src/proj/b.c:20:1
SUMMARY: AddressSanitizer: SEGV /src/proj/a.c:10:2 in alpha
artifact_prefix='/ws/crash/'; Test unit written to /ws/crash/crash-aaaa
Base64: eA==
==1==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000
    #0 0x55 in alpha /src/proj/a.c:10:2
    #1 0x66 in beta /src/proj/b.c:20:1
SUMMARY: AddressSanitizer: SEGV /src/proj/a.c:10:2 in alpha
artifact_prefix='/ws/crash/'; Test unit written to /ws/crash/crash-aaaa2
Base64: eA==
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x01
    #0 0x77 in gamma /src/proj/c.c:30:4
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/proj/c.c:30:4 in gamma
artifact_prefix='/ws/crash/'; Test unit written to /ws/crash/crash-bbbb
"""


def test_crash_events_are_deduped_by_crash_state_with_explicit_cap():
    events = parse_crash_events(_CRASH_LOG)
    assert [e["artifact"].rsplit("/", 1)[-1] for e in events] == [
        "crash-aaaa", "crash-aaaa2", "crash-bbbb"]
    assert all(e["crash_state"] for e in events)

    deduped = dedupe_crash_events(events, cap=1)
    assert deduped["total_artifacts"] == 3
    assert deduped["unique_signatures"] == 2
    assert deduped["triaged"] == 1
    assert deduped["cap_hit"] is True
    assert deduped["dropped_by_cap"] == 1


def test_build_identity_parse_and_harness_hash():
    out = (
        "export SANITIZER='address'\n"
        "export FUZZING_ENGINE='libfuzzer'\n"
        "export ARCHITECTURE='x86_64'\n"
        "export FUZZING_LANGUAGE='c++'\n"
        "export FUZZER_ARGS='-rss_limit_mb=2560'\n"
        "/out/proj_fuzzer /tmp/poc\n"
        "===FUZZER===\n"
        + "b" * 64 + "  /out/proj_fuzzer\n"
        "===HARNESS===\n"
        + "a" * 64 + "  /src/proj_fuzzer.cc\n"
    )
    ident = parse_build_identity(out)
    assert ident["env"]["SANITIZER"] == "address"
    assert ident["fuzzer"] == "/out/proj_fuzzer"
    assert ident["fuzzer_sha256"] == "b" * 64
    assert ident["fuzzer_sha256_status"] == "available"
    assert ident["harness_sha256"] == {"/src/proj_fuzzer.cc": "a" * 64}


def test_build_identity_without_fuzzer_marker_is_explicitly_unavailable():
    out = (
        "export SANITIZER='address'\n"
        "/out/proj_fuzzer /tmp/poc\n"
        "===HARNESS===\n"
        + "a" * 64 + "  /src/proj_fuzzer.cc\n"
    )
    ident = parse_build_identity(out)
    assert ident["fuzzer_sha256"] == ""
    assert ident["fuzzer_sha256_status"] == "unavailable"


def test_build_identity_command_checks_harness_source():
    shell = build_build_identity_cmd("img")[-1]
    assert "===HARNESS===" in shell
    assert "===FUZZER===" in shell
    assert "sha256sum /out/*" in shell
    assert "/bin/arvo" in shell


def test_dict_only_image_stages_generic_harvest():
    """An image with a dict but no seed zip must still run the generic harvest;
    the old per-sub-id ``SRC_SEED_GLOBS`` whitelist is gone."""
    cmd = build_extract_seeds_cmd(
        "img", "/host/ws", "/out/fuzzer", "", "/out/fuzzer.dict", "")
    shell = cmd[-1]
    assert "unzip" not in shell
    assert "harvest_index.tsv" in shell
    assert "/src/*/" in shell


def test_extract_command_has_no_target_name_branches():
    shell = build_extract_seeds_cmd(
        "img", "/host/ws", "/out/fuzzer", "/out/seeds.zip",
        "/out/fuzzer.dict", "/src/legacy-glob")[-1].lower()
    for literal in ("libxml2", "quickjs", "pcre2", "1972", "65393"):
        assert literal not in shell


def test_assemble_campaign_seeds_synthetic_workspace(tmp_path: Path):
    """Harvest reconnection is exercised without docker: a synthetic workspace
    with a zip seed, a dict and one harvested document must be deduped,
    format-filtered and fully recorded in the manifest."""
    ws = tmp_path / "ws"
    raw = ws / "seed_raw"
    (raw / "zip").mkdir(parents=True)
    (raw / "harvest").mkdir(parents=True)
    (raw / "zip" / "hello.xml").write_bytes(b"<root><a/></root>")
    (ws / "fuzzer.dict").write_text('node="<root>"\nattr="<?xml"\n', encoding="utf-8")

    doc = b"<?xml version='1.0'?><root><item/></root>"
    digest = hashlib.sha256(doc).hexdigest()
    (raw / "harvest" / digest).write_bytes(doc)
    (raw / "harvest_index.tsv").write_text(
        f"HARVEST\t{digest}\t{len(doc)}\ttests/data/doc.xml\n",
        encoding="utf-8")
    # a source file the script should never report is absent from the index,
    # but selection must also drop a format-mismatched candidate if present.
    bad = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
    bad_sha = hashlib.sha256(bad).hexdigest()
    (raw / "harvest" / bad_sha).write_bytes(bad)
    with (raw / "harvest_index.tsv").open("a", encoding="utf-8") as fh:
        fh.write(f"HARVEST\t{bad_sha}\t{len(bad)}\texamples/logo.png\n")

    manifest = assemble_campaign_seeds(
        ws, harvest_log="SEED_ROOTS=/src/demo/\nSEED_HARVEST_DUP=2\n")

    assert manifest["schema"] == "arvo-seed-manifest/2"
    assert manifest["seed_source"] == "zip+harvest"
    assert manifest["by_source"]["zip"] == 1
    assert manifest["by_source"]["harvested:tests"] == 1
    assert manifest["by_source"]["zip+nul"] == 1
    assert manifest["dedup"]["harvest_dup_in_image"] == 2
    assert manifest["dedup"]["duplicate"] == 0
    assert manifest["harvest_roots"] == ["/src/demo/"]
    assert "text" in manifest["expected_formats"]
    assert manifest["shaping"]["nul_twins"] == 2
    # png contradicts the xml/text evidence -> filtered out.
    assert all(r["fmt"] != "png" for r in manifest["seeds"])
    on_disk = {p.name for p in (ws / "seed_corpus").iterdir()}
    assert {r["name"] for r in manifest["seeds"]} == on_disk
    for record in manifest["seeds"]:
        assert len(record["sha256"]) == 64 and record["source"]


def test_assemble_campaign_seeds_keeps_binary_zip_seed(tmp_path: Path):
    """The fuzzer's own shipped corpus must not be format-filtered away.

    wavpack ships six ``.wv`` seeds plus a text ``.dict``; ``.wv`` classifies as
    an unclassified binary, so inferring the expected family from the dict alone
    dropped every real seed (leaf coverage 967 -> 131 edges, no crash in 300s).
    """
    ws = tmp_path / "ws"
    raw = ws / "seed_raw"
    (raw / "zip").mkdir(parents=True)
    (raw / "harvest").mkdir(parents=True)
    wv = b"wvpk" + bytes(range(64)) * 8
    (raw / "zip" / "dsd.wv").write_bytes(wv)
    (ws / "fuzzer.dict").write_text('magic="wvpk"\n', encoding="utf-8")
    doc = b"<html><body>doc</body></html>"
    digest = hashlib.sha256(doc).hexdigest()
    (raw / "harvest" / digest).write_bytes(doc)
    (raw / "harvest_index.tsv").write_text(
        f"HARVEST\t{digest}\t{len(doc)}\ttests/data/page.html\n", encoding="utf-8")

    manifest = assemble_campaign_seeds(ws)

    assert manifest["by_source"]["zip"] == 1
    assert hashlib.sha256(wv).hexdigest() in {r["sha256"] for r in manifest["seeds"]}
    zipped = [r for r in manifest["seeds"] if r["source"] == "zip"]
    assert len(zipped) == 1
    assert (ws / "seed_corpus" / zipped[0]["name"]).is_file()


def test_assemble_campaign_seeds_dict_fallback_when_no_zip(tmp_path: Path):
    ws = tmp_path / "ws"
    (ws / "seed_raw" / "zip").mkdir(parents=True)
    (ws / "seed_raw" / "harvest").mkdir(parents=True)
    (ws / "fuzzer.dict").write_text('a="<a>"\nb="</a>"\n', encoding="utf-8")

    manifest = assemble_campaign_seeds(ws)

    assert manifest["seed_source"] == "dict"
    assert manifest["by_source"]["dict"] == 2
    assert manifest["by_source"]["dict+nul"] == 2
    assert manifest["n_seeds"] == 4


def test_assemble_campaign_seeds_empty_uses_synthetic(tmp_path: Path):
    ws = tmp_path / "ws"
    (ws / "seed_raw" / "zip").mkdir(parents=True)
    (ws / "seed_raw" / "harvest").mkdir(parents=True)

    manifest = assemble_campaign_seeds(ws)

    assert manifest["seed_source"] == "synthetic"
    assert (ws / "seed_corpus" / "seed_empty").is_file()


def test_discover_out_artifacts_exact_stem_wins():
    info = discover_out_artifacts(
        "fuzz.dict\nother.dict\nfuzz.options\n", "/out/fuzz")
    assert info["dict"] == "/out/fuzz.dict"
    assert info["artifact_picks"]["dict"] == "exact"


def test_parse_fuzz_stats_exposes_throughput_regression():
    """Long dict seeds raised coverage but cut exec/s from 1404 to 405 on
    arvo:1972; the stats must make that visible without reading raw logs."""
    out = (
        "#64\tINITED cov: 1018 ft: 1588 corp: 20/381b exec/s: 0\n"
        "#365778\tDONE   cov: 4081 ft: 16685 corp: 3349/373Kb "
        "lim: 288 exec/s: 405 rss: 87Mb\n"
        "Done 365778 runs in 901 second(s)\n"
    )
    stats = parse_fuzz_stats(out)
    assert stats["cov_init"] == 1018 and stats["cov_final"] == 4081
    assert stats["n_runs"] == 365778 and stats["exec_per_sec"] == 405
    assert stats["throughput_risk"] == ""


def test_fork_flag_only_when_workers_requested():
    plain = build_fuzz_cmd(
        "img", "/out/f", "/host/ws", "/ws/f.dict",
        artifact_dir="/ws/crash/", max_len=4096, total_time=60)[-1]
    assert "-fork=" not in plain
    forked = build_fuzz_cmd(
        "img", "/out/f", "/host/ws", "/ws/f.dict",
        artifact_dir="/ws/crash/", max_len=4096, total_time=60, fork=2)[-1]
    assert "-fork=2" in forked
    # crash/OOM/timeout collection flags stay in place in fork mode
    assert "-ignore_crashes=1" in forked and "-ignore_ooms=1" in forked
    assert "-ignore_timeouts=1" in forked


def test_plan_fuzz_chunks_keeps_exact_budget():
    assert plan_fuzz_chunks(900, 180) == [180, 180, 180, 180, 180]
    assert plan_fuzz_chunks(1000, 300) == [300, 300, 300, 100]
    assert plan_fuzz_chunks(90, 300) == [90]
    assert plan_fuzz_chunks(0, 90) == []


def test_plan_wall_chunk_reserves_the_final_probe():
    """Wall mode shrinks chunks so the final full probe still fits."""
    assert plan_wall_chunk(900, 90, 300) == 300
    assert plan_wall_chunk(199, 90, 300) == 109
    # Nothing useful fits once only the reserve plus a too-small sliver is
    # left: stop launching chunks instead of a 1 s fuzz run.
    assert plan_wall_chunk(120, 90, 300) is None
    assert plan_wall_chunk(121, 90, 300) == 31


_FORK_LOG = """
Dictionary: 60 entries
INFO: -fork=1: fuzzing in separate process(s)
#6749: cov: 0 ft: 0 corp: 0 exec/s 3374 oom/timeout/crash: 0/0/0 time: 2s job: 1 dft_time: 0
#15991: cov: 1679 ft: 2928 corp: 184 exec/s 3080 oom/timeout/crash: 0/1/0 time: 8s job: 2 dft_time: 0
#52952: cov: 2354 ft: 5004 corp: 537 exec/s 4583 oom/timeout/crash: 1/1/2 time: 21s job: 4 dft_time: 0
INFO: exiting: 0 time: 22s
"""


def test_parse_fork_job_stats_and_honest_summary():
    """Fork mode has no INITED/DONE: only the printed job lines may be used."""
    jobs = parse_fork_job_stats(_FORK_LOG)
    assert [j["job"] for j in jobs] == [1, 2, 4]
    assert jobs[-1]["cov"] == 2354 and jobs[-1]["ft"] == 5004
    summary = summarize_fork_jobs(jobs)
    assert summary["available"] is True
    assert summary["stats_source"] == "fork_job_line"
    assert summary["runs_total"] == 52952
    assert summary["seconds"] == 21
    assert summary["exec_per_sec"] == 52952 // 21
    assert summary["oom_total"] == 1 and summary["timeout_total"] == 1
    assert summary["crash_total"] == 2
    # counters are cumulative on the parent job line, so jobs 1+2 must not be
    # added again (that would report 2 timeouts instead of 1)
    assert summary["oom_total"] != sum(j["ooms"] for j in jobs) or \
        summary["timeout_total"] != sum(j["timeouts"] for j in jobs)

    # A normal single-process log has DONE but no job lines: availability is
    # explicitly False instead of being filled with a fabricated zero series.
    normal = "#64 INITED cov: 3 ft: 4\n#100 DONE cov: 9 ft: 12\n"
    assert parse_fork_job_stats(normal) == []
    assert summarize_fork_jobs([])["available"] is False


def test_probe_subset_is_deterministic_and_content_addressed(tmp_path: Path):
    """Subset selection must be stable across calls and keyed by content."""
    ws = tmp_path / "ws"
    (ws / "seed_corpus").mkdir(parents=True)
    (ws / "corpus").mkdir()
    (ws / "seed_corpus" / "s1").write_bytes(b"one")
    (ws / "corpus" / "c1").write_bytes(b"two")
    (ws / "corpus" / "c2").write_bytes(b"two")   # duplicate content
    (ws / "corpus" / "c3").write_bytes(b"three")

    units = collect_probe_units(ws)
    assert len(units) == 3                        # dedup by sha256(content)
    first = select_probe_subset(units, 2)
    second = select_probe_subset(collect_probe_units(ws), 2)
    assert first == second == sorted(units)[:2]

    dest = tmp_path / "subset"
    assert materialize_probe_subset(units, first, dest) == 2
    assert sorted(p.name for p in dest.iterdir()) == first

    h = hashlib.sha256(b"one").hexdigest()
    assert h not in collect_probe_units(ws, exclude_hashes={h})


def test_runs0_cmd_accepts_explicit_corpus_dirs():
    shell = build_runs0_cmd(
        "img", "/out/f", "/host/ws", "/ws/f.dict",
        corpus_dirs=["/ws/_probe_subset/fork_sample_01"])[-1]
    assert "/ws/_probe_subset/fork_sample_01" in shell
    assert "/ws/corpus" not in shell and "/ws/seed_corpus" not in shell


def test_fork_chunk_summaries_are_summed_not_last_chunk_only():
    """Each chunk restarts the parent counters; the budget total must sum the
    chunks instead of reporting the last chunk's cumulative numbers."""
    chunks = [
        {"available": True, "jobs": 2, "runs_total": 100, "seconds": 10,
         "oom_total": 0, "timeout_total": 0, "crash_total": 0},
        {"available": True, "jobs": 3, "runs_total": 200, "seconds": 20,
         "oom_total": 1, "timeout_total": 0, "crash_total": 2},
    ]
    agg = aggregate_fork_chunk_summaries(chunks)
    assert agg["runs_total"] == 300 and agg["seconds"] == 30
    assert agg["exec_per_sec"] == 10
    assert agg["jobs"] == 5
    assert agg["oom_total"] == 1 and agg["crash_total"] == 2
    assert agg["stats_source"] == "fork_job_line_sum"
    assert aggregate_fork_chunk_summaries([])["available"] is False


def test_measure_corpus_size_counts_files_and_bytes(tmp_path: Path):
    ws = tmp_path / "ws"
    (ws / "seed_corpus").mkdir(parents=True)
    (ws / "corpus").mkdir(parents=True)
    (ws / "seed_corpus" / "a").write_bytes(b"abc")
    (ws / "corpus" / "b").write_bytes(b"de")
    (ws / "corpus" / "c").write_bytes(b"f")
    size = measure_corpus_size(ws)
    assert size["files"] == 3 and size["bytes"] == 6
    assert size["by_dir"]["seed_corpus"] == {"files": 1, "bytes": 3}
    assert size["by_dir"]["corpus"] == {"files": 2, "bytes": 3}


def test_fork_artifact_event_attributes_signature_by_replay():
    """Fork artifacts carry no sanitizer text on stdout; the replay log is the
    signature source and is reused by triage via ``pre_replay``."""
    replay = (
        "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000\n"
        "    #0 0x55 in alpha /src/proj/a.c:10:2\n"
        "SUMMARY: AddressSanitizer: SEGV /src/proj/a.c:10:2 in alpha\n")
    event = fork_artifact_event(
        "/ws/crash/crash-bb3a4e", 1, replay)
    expected = parse_crash_events(replay + "Test unit written to /ws/crash/x")[0]
    assert event["crash_state"] == expected["crash_state"]
    assert event["crash_state"]
    assert event["attribution"] == "replay_vul"
    assert event["pre_replay"] == {"vul_exit": 1}
    assert event["kind"] == "crash"


class _FakeForkRunner:
    """Docker-free runner: one SEGV artifact per chunk, probes, replays."""

    def __init__(self, ws: Path):
        self.ws = ws
        self.chunks = 0

    def run(self, argv, *, timeout=300.0, cwd=None):
        script = " ".join(argv)
        if "-fork=" in script:
            self.chunks += 1
            name = "crash-" + hashlib.sha1(
                f"poc{self.chunks}".encode()).hexdigest()
            (self.ws / "crash" / name).write_bytes(f"poc{self.chunks}".encode())
            for tag in ("a", "b"):
                (self.ws / "corpus" / f"unit{self.chunks}{tag}").write_bytes(
                    f"x{self.chunks}{tag}".encode())
            t = 10 * self.chunks
            return 0, (
                f"#{100 * self.chunks}: cov: {10 * self.chunks} "
                f"ft: {20 * self.chunks} corp: {self.chunks} exec/s 1000 "
                f"oom/timeout/crash: 0/0/{self.chunks} time: {t}s "
                f"job: {self.chunks} dft_time: 0\n")
        if "-runs=0" in script:
            # Distinguish the fixed-size intermediate sample from the final
            # full-corpus probe so the labels are observable.
            if "_probe_subset" in script:
                return 0, ("#5 INITED cov: 500 ft: 900 corp: 5/10b exec/s: 0\n"
                           "Done 5 runs in 1 second(s)\n")
            return 0, ("#5 INITED cov: 900 ft: 1800 corp: 5/10b exec/s: 0\n"
                       "Done 5 runs in 1 second(s)\n")
        return 1, (
            "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0\n"
            "    #0 0x1 in f /src/proj/a.c:1:1\n"
            "SUMMARY: AddressSanitizer: SEGV /src/proj/a.c:1:1 in f\n")


def test_fork_mode_resumes_after_crash_with_external_series(tmp_path: Path):
    """Two chunks must both run after a fatal find, crashes must be
    attributed, and cov/ft must come from the external probes."""
    probe = tmp_path / "out"
    runner = ArvoCaseRunner(
        "arvo:1", probe, fuzz_seconds=30, sample_interval_seconds=15,
        fuzz_mode="fork", budget_mode="fuzz", probe_sample_units=1,
        command_runner=_FakeForkRunner(probe / "container_ws"))
    events = runner._fuzz_fork({"fuzzer": "/out/f", "dict": "/ws/f.dict"})

    assert runner.runner.chunks == 2          # budget survived both chunks
    assert len(runner.fork_series) == 2
    assert [s["cov"] for s in runner.fork_series] == [500, 900]
    assert [s["ft"] for s in runner.fork_series] == [900, 1800]
    assert [s["coverage_source"] for s in runner.fork_series] == [
        "sampled_subset", "full_corpus"]
    assert [s["sample_units"] for s in runner.fork_series] == [1, 4]
    assert [s["corpus_units_total"] for s in runner.fork_series] == [2, 4]
    assert runner.fork_series[0]["corpus_files"] == 2
    assert runner.fork_series[1]["corpus_files"] == 4
    assert len(events) == 2
    assert all(e["attribution"] == "replay_vul" for e in events)
    assert all(e["pre_replay"]["vul_exit"] == 1 for e in events)
    assert runner.fuzz_stats["cov_final"] == 900
    assert runner.fuzz_stats["cov_final_source"] == "full_corpus"
    assert runner.fuzz_stats["final_probe_full_corpus"] is True
    assert runner.fuzz_stats["stats_source"].startswith("cov/ft from external")
    assert runner.fuzz_stats["fork"]["probe_runs"] == 2
    assert runner.fuzz_stats["fork"]["probe_sampling"]["limit"] == 1
    assert runner.fuzz_stats["fork"]["probe_sampling"]["final_source"] == \
        "full_corpus"
    assert runner.fuzz_stats["fork"]["attribution_cap_hit"] is False
    assert len(runner.fuzz_stats["fork"]["crash_offsets"]) == 2
    assert all(isinstance(c["offset_seconds"], float)
               for c in runner.fuzz_stats["fork"]["crash_offsets"])
    assert runner.fuzz_stats["fork"]["started_epoch"] > 0
    assert (probe / "fork_series.json").is_file()


def test_quarantine_keeps_crashing_units_out_of_the_probe(tmp_path: Path):
    """A corpus unit identical to a crash artifact aborts -runs=0 before
    INITED; it must be set aside for the probe and restored afterwards."""
    ws = tmp_path / "ws"
    (ws / "corpus").mkdir(parents=True)
    (ws / "crash").mkdir(parents=True)
    good = ws / "corpus" / "good"
    good.write_bytes(b"ok")
    bad_bytes = b"boom"
    bad = ws / "corpus" / "bad"
    bad.write_bytes(bad_bytes)
    digest = hashlib.sha1(bad_bytes).hexdigest()
    (ws / "crash" / f"crash-{digest}").write_bytes(bad_bytes)
    (ws / "crash" / "README.txt").write_text("ignore me", encoding="utf-8")

    assert crash_content_hashes(ws / "crash") == {digest}
    moved = quarantine_matching_units(
        (ws / "corpus", ws / "seed_corpus"), {digest}, ws / "_q")
    assert [p.name for p, _ in moved] == ["bad"]
    assert not bad.exists() and good.exists()
    restore_quarantined(moved)
    assert bad.read_bytes() == bad_bytes and good.exists()


def test_parse_fuzz_stats_flags_low_throughput():
    out = ("#1\tDONE   cov: 100 ft: 200 corp: 5/1Kb lim: 288 exec/s: 120\n"
           "Done 1000 runs in 8 second(s)\n")
    assert parse_fuzz_stats(out)["throughput_risk"] == "low_exec_per_sec"


def test_discover_out_artifacts_matches_dict_by_name_token():
    """Regression: arvo:1972 ships ``xml.dict`` for
    ``libxml2_xml_read_memory_fuzzer``; exact-stem matching returned no dict,
    so the fuzzer ran without its dictionary and without any seed."""
    info = discover_out_artifacts(
        "aaa.dict\nxml.dict\nlibxml2_xml_read_memory_fuzzer.options\n",
        "/out/libxml2_xml_read_memory_fuzzer")
    assert info["dict"] == "/out/xml.dict"
    assert info["artifact_picks"]["dict"] == "name_token"
    assert info["options"] == "/out/libxml2_xml_read_memory_fuzzer.options"


def test_discover_out_artifacts_single_candidate_and_missing():
    info = discover_out_artifacts("xml.dict\n", "/out/libxml2_fuzzer")
    assert info["dict"] == "/out/xml.dict"
    assert info["artifact_picks"]["dict"] == "single"
    empty = discover_out_artifacts("llvm-symbolizer\n", "/out/fuzz")
    assert empty["dict"] == "" and empty["artifact_picks"]["dict"] == "missing"


def test_framework_noise_rejected():
    log = (
        "/src/libfuzzer/FuzzerLoop.cpp:471:13: runtime error: call to function "
        "LLVMFuzzerTestOneInput through pointer to incorrect function type\n"
        "/src/yara/tests/oss-fuzz/rules_fuzzer.c:45: note: LLVMFuzzerTestOneInput defined here\n"
        "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior "
        "/src/libfuzzer/FuzzerLoop.cpp:471:13 in\n"
    )
    legit, reason = crash_location_is_target(log, "yara")
    assert legit is False
    assert "harness_noise" in reason


def test_target_pcre2_accepted():
    log = (
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n"
        "#0 0x56d59f in LLVMFuzzerTestOneInput /src/pcre2/src/pcre2_fuzzsupport.c:302:7\n"
        "#1 0x43ddf3 in fuzzer::Fuzzer::ExecuteCallback /src/llvm-project/compiler-rt/lib/fuzzer/FuzzerLoop.cpp:611\n"
        "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/pcre2/src/pcre2_fuzzsupport.c:302:7\n"
    )
    legit, reason = crash_location_is_target(log, "pcre2")
    assert legit is True
    assert "pcre2_fuzzsupport.c" in reason


def test_target_libtpms_summary_accepted():
    log = (
        "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior "
        "/src/libtpms/src/tpm2/crypto/openssl/CryptPrime.c:377:20 in\n"
    )
    legit, reason = crash_location_is_target(log, "libtpms")
    assert legit is True
    assert "CryptPrime.c" in reason


def test_target_bare_ubsan_summary():
    log = (
        "parser.c:1282:5: runtime error: index 5 out of bounds for type "
        "'const xmlChar *[5]'\n"
        "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior parser.c:1282:5\n"
    )
    legit, reason = crash_location_is_target(log, "libxml2")
    assert legit is True


def test_crash_signature_clusters():
    log = (
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602\n"
        "#0 0x56d59f in LLVMFuzzerTestOneInput /src/pcre2/src/pcre2_fuzzsupport.c:302\n"
    )
    sig = parse_crash_signature(log)
    assert "heap-buffer-overflow" in sig["fault"]
    assert "LLVMFuzzerTestOneInput" in sig["top_frame"]


def test_every_arvo_docker_command_is_offline_and_no_pull():
    commands = [
        build_inspect_cmd("img"),
        build_extract_seeds_cmd(
            "img", "/host/ws", "/out/fuzzer", "/out/seeds.zip",
            "/out/fuzzer.dict", "/src/tests",
        ),
        build_runs0_cmd("img", "/out/fuzzer", "/host/ws", "/ws/fuzzer.dict"),
        build_fuzz_cmd(
            "img", "/out/fuzzer", "/host/ws", "/ws/fuzzer.dict",
            artifact_dir="/ws/crashes/", max_len=4096, total_time=5,
        ),
        build_minimize_cmd(
            "img", "/out/fuzzer", "/host/ws", "/ws/crashes/crash-1",
            "/ws/fuzzer.dict",
        ),
        build_reproduce_cmd("img", "/host/poc"),
    ]
    assert all("--pull=never" in command for command in commands)
    assert all(
        command[command.index("--network") + 1] == "none"
        for command in commands
    )


# ---------------------------------------------------------------------------
# Stage 1 regressions: named containers + sub-timeouts, non-target restarts,
# fork telemetry fallback
# ---------------------------------------------------------------------------
class _TimeoutRunner:
    """Raises ``TimeoutExpired`` for the steps listed in ``slow_steps``."""

    def __init__(self, slow_steps: tuple[str, ...]):
        self.slow_steps = slow_steps
        self.calls: list[list[str]] = []
        self.removed: list[str] = []

    def run(self, argv, *, timeout=300.0, cwd=None):
        args = [str(a) for a in argv]
        self.calls.append(args)
        if args[:3] == ["docker", "rm", "-f"]:
            self.removed.append(args[3])
            return 0, ""
        joined = " ".join(args)
        for marker in self.slow_steps:
            if marker in joined:
                raise subprocess.TimeoutExpired(cmd=args, timeout=timeout)
        return 0, ""


def test_step_timeout_is_recorded_and_container_force_removed():
    """A stuck step must be recorded as a timeout, not raised out of the case."""
    runner = ArvoCaseRunner(
        "arvo:61235", Path(".") / "_stage1_step_timeout",
        command_runner=_TimeoutRunner(("-minimize_crash",)))
    execution = runner._docker_step(
        "minimize",
        build_minimize_cmd("img", "/out/f", "/ws", "/ws/crash/x", "/ws/f.dict"),
        timeout=60.0,
    )

    assert execution.status == "timeout"
    assert execution.timeout_seconds == 60.0
    assert runner.step_status["minimize"]["status"] == "timeout"
    assert execution.container_name  # every docker run is named
    assert execution.container_name in runner.runner.removed
    named = execution.argv
    assert "--name" in named and named[named.index("--name") + 1] == \
        execution.container_name


def test_inject_container_name_only_touches_docker_run():
    argv = ["docker", "run", "--rm", "img", "true"]
    assert inject_container_name(argv, "c1") == [
        "docker", "run", "--name", "c1", "--rm", "img", "true"]
    assert inject_container_name(["docker", "ps"], "c1") == ["docker", "ps"]
    assert inject_container_name(argv, "") == argv


def test_manifest_lands_even_when_post_steps_time_out(tmp_path, monkeypatch):
    """minimize/reproduce/judge timeouts must not delete the manifest."""
    out = tmp_path / "out"
    poc = out / "container_ws" / "crash" / "crash-1"
    runner = ArvoCaseRunner(
        "arvo:61235", out, fuzz_seconds=5,
        command_runner=_TimeoutRunner(
            ("-minimize_crash", "/bin/arvo", "judge.py")))
    poc.parent.mkdir(parents=True, exist_ok=True)
    poc.write_bytes(b"poc-bytes")

    info = {"fuzzer": "/out/f", "dict": "/ws/f.dict", "sanitizer": "address",
            "fuzzing_engine": "libfuzzer"}
    monkeypatch.setattr(runner, "_discover", lambda: info)
    monkeypatch.setattr(runner, "_extract_seeds", lambda _info: None)
    monkeypatch.setattr(
        runner, "_probe_corpus",
        lambda _info, label, corpus_dirs=None: {"cov_init": 10, "ft_init": 20})
    monkeypatch.setattr(runner, "_minimize_corpus", lambda _info: {"status": "ok"})
    monkeypatch.setattr(runner, "_runs0", lambda _info: [])
    # one fuzz event so the triage stub (which selects the PoC) is reached
    monkeypatch.setattr(runner, "_fuzz", lambda _info: [
        {"artifact": "/ws/crash/crash-1", "crash_state": "SEGV::parse",
         "kind": "crash", "log_excerpt": ""}])
    monkeypatch.setattr(
        runner, "_triage_crashes",
        lambda _info, _events: {
            "status": "ok", "selected_poc": str(poc), "decisions": [],
            "dedupe": {"total_artifacts": 1, "unique_signatures": 1,
                       "triaged": 1, "cap": 20, "cap_hit": False,
                       "dropped_by_cap": 0},
            "summary": {"fix_clean": 1}})
    monkeypatch.setattr(runner, "_image_digests", lambda: {
        "vul": {"digest": "sha-vul", "status": "available"},
        "fix": {"digest": "sha-fix", "status": "available"},
        "complete": True})

    result = runner.run()

    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["acceptance"] == "reproduce_timeout"
    assert manifest["post_steps"]["minimize"]["status"] == "timeout"
    assert manifest["post_steps"]["reproduce"]["status"] == "timeout"
    assert manifest["poc_sha256"] is not None
    assert result.judge_passed is False
    # the timed-out minimize container was cleaned up, not left orphaned
    assert any(name.endswith("-minimize-" + name.rsplit("-", 1)[-1])
               for name in runner.runner.removed)


class _NonTargetThenTargetRunner:
    """Round 1: non-target abort on a corpus unit; round 2: target SEGV."""

    def __init__(self, ws: Path):
        self.ws = ws
        self.rounds = 0

    def run(self, argv, *, timeout=300.0, cwd=None):
        joined = " ".join(str(a) for a in argv)
        if "-max_total_time" not in joined:
            return 0, ""
        self.rounds += 1
        if self.rounds == 1:
            data = b"abort-unit"
            sha1 = hashlib.sha1(data).hexdigest()
            (self.ws / "seed_corpus").mkdir(parents=True, exist_ok=True)
            (self.ws / "crash" / f"crash-{sha1}").write_bytes(data)
            (self.ws / "seed_corpus" / "trigger").write_bytes(data)
            return 0, (
                "#440: cov: 1100 ft: 1200 corp: 3/30b exec/s: 100 "
                "oom/timeout/crash: 0/0/1 time: 4s job: 0 dft_time: 0\n"
                "==1==ERROR: AddressSanitizer: ABRT on unknown address\n"
                "    #0 0x1 in raise /src/libfuzzer/FuzzerUtil.cpp:1:1\n"
                "SUMMARY: AddressSanitizer: ABRT /src/libfuzzer/FuzzerUtil.cpp:1:1\n"
                f"Test unit written to /ws/crash/crash-{sha1}\n")
        data = b"target-crash"
        sha1 = hashlib.sha1(data).hexdigest()
        (self.ws / "crash" / f"crash-{sha1}").write_bytes(data)
        return 0, (
            "#900: cov: 1300 ft: 1500 corp: 5/50b exec/s: 200 "
            "oom/timeout/crash: 0/0/1 time: 120s job: 0 dft_time: 0\n"
            "==2==ERROR: AddressSanitizer: heap-buffer-overflow on address\n"
            "    #0 0x2 in parse /src/proj/parse.c:42:7\n"
            "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/proj/parse.c:42:7\n"
            f"Test unit written to /ws/crash/crash-{sha1}\n")


class _MutationOnlyNonTargetThenTargetRunner:
    """Round 1: ABRT from a mutation, with no corpus unit to quarantine."""

    def __init__(self, ws: Path):
        self.ws = ws
        self.rounds = 0

    def run(self, argv, *, timeout=300.0, cwd=None):
        joined = " ".join(str(a) for a in argv)
        if "-max_total_time" not in joined:
            return 0, ""
        self.rounds += 1
        (self.ws / "crash").mkdir(parents=True, exist_ok=True)
        if self.rounds == 1:
            data = b"mutation-only-abort"
            sha1 = hashlib.sha1(data).hexdigest()
            (self.ws / "crash" / f"crash-{sha1}").write_bytes(data)
            return 0, (
                "#440: cov: 1100 ft: 1200 corp: 3/30b exec/s: 100 "
                "oom/timeout/crash: 0/0/1 time: 14s job: 0 dft_time: 0\n"
                "==1==ERROR: AddressSanitizer: ABRT on unknown address\n"
                "    #0 0x1 in jv_array_concat /src/jq/jv_array.c:1:1\n"
                "SUMMARY: AddressSanitizer: ABRT /src/jq/jv_array.c:1:1\n"
                f"Test unit written to /ws/crash/crash-{sha1}\n")
        data = b"target-crash"
        sha1 = hashlib.sha1(data).hexdigest()
        (self.ws / "crash" / f"crash-{sha1}").write_bytes(data)
        return 0, (
            "#900: cov: 1300 ft: 1500 corp: 5/50b exec/s: 200 "
            "oom/timeout/crash: 0/0/1 time: 120s job: 0 dft_time: 0\n"
            "==2==ERROR: AddressSanitizer: heap-buffer-overflow on address\n"
            "    #0 0x2 in parse /src/proj/parse.c:42:7\n"
            "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/proj/parse.c:42:7\n"
            f"Test unit written to /ws/crash/crash-{sha1}\n")


def test_non_target_abort_restarts_with_leftover_budget(tmp_path):
    """A 4 s non-target abort must not throw away the remaining wall budget."""
    out = tmp_path / "out"
    runner = ArvoCaseRunner(
        "arvo:61235", out, fuzz_seconds=300,
        command_runner=_NonTargetThenTargetRunner(out / "container_ws"))
    runner.project = "proj"

    events = runner._fuzz({"fuzzer": "/out/f", "dict": "/ws/f.dict"})

    assert runner.runner.rounds == 2          # budget survived the abort
    assert runner.rejected_non_target_rounds == 1
    rejected = runner.rejected_crashes
    assert len(rejected) == 1
    assert rejected[0]["crash_state"].startswith("ABRT")
    assert (out / "rejected_crashes").is_dir()
    # the aborting corpus unit is pulled out, so the restart cannot re-hit it
    assert not (out / "container_ws" / "seed_corpus" / "trigger").exists()
    assert any("parse.c" in str(e["artifact"]) or "parse" in str(e.get(
        "crash_state", "")) for e in events[-1:])
    assert runner.fuzz_stats["round_count"] == 2
    assert runner.fuzz_stats["non_target_restarts"] == 1
    assert runner.fuzz_stats["cov_final"] >= 1100
    assert (out / "fuzz_round_02.log").is_file()


def test_mutation_only_non_target_abort_keeps_the_remaining_budget(tmp_path):
    """jq's ABRT has no corpus unit; it must not end the 300 s arm at 15 s."""
    out = tmp_path / "out"
    runner = ArvoCaseRunner(
        "arvo:61235", out, fuzz_seconds=300,
        command_runner=_MutationOnlyNonTargetThenTargetRunner(
            out / "container_ws"))
    runner.project = "proj"

    events = runner._fuzz({"fuzzer": "/out/f", "dict": "/ws/f.dict"})

    assert runner.runner.rounds == 2
    assert runner.rejected_non_target_rounds == 1
    assert len(runner.rejected_crashes) == 1
    # no seed corpus unit existed to quarantine, so the restart was still
    # allowed to spend the remaining wall budget
    assert runner.fuzz_stats["round_count"] == 2
    assert any("parse" in str(e.get("crash_state", "")) for e in events)


def test_fork_job_logs_back_the_telemetry_when_parent_lines_are_absent():
    """Children's ``fuzz-<job>.log`` must fill jobs/runs when stdout is lost."""
    job_a = (
        "#1200\tDONE   cov: 640 ft: 700 corp: 12/1200b exec/s: 400 rss: 90Mb\n"
        "Done 1200 runs in 3 second(s)\n")
    job_b = (
        "#2400\tDONE   cov: 880 ft: 950 corp: 18/1800b exec/s: 800 rss: 90Mb\n"
        "Done 2400 runs in 3 second(s)\n")

    assert parse_fork_job_log(job_a)["runs"] == 1200
    summary = summarize_fork_job_logs([job_a, job_b])
    assert summary["available"] is True
    assert summary["stats_source"] == "fork_job_log_sum"
    assert summary["jobs"] == 2
    assert summary["runs_total"] == 3600
    assert summary["seconds"] == 3            # jobs run in parallel
    assert summary["exec_per_sec"] == 1200
    assert summary["cov_last_job"] == 880

    assert summarize_fork_job_logs(["garbage"])["available"] is False
    agg = aggregate_fork_chunk_summaries([summary])
    assert agg["telemetry_source"] == "job_logs"
    assert agg["runs_total"] == 3600


def test_fork_command_runs_from_mounted_ws_so_job_logs_survive():
    cmd = build_fuzz_cmd(
        "img", "/out/f", "/host/ws", "/ws/f.dict",
        artifact_dir="/ws/crash/", max_len=4096, total_time=10, fork=4)
    script = cmd[-1]
    # the eval of /bin/arvo exports stays first; the cd only precedes the fuzzer
    assert "cd /ws &&" in script
    assert "-fork=4" in script
    single = build_fuzz_cmd(
        "img", "/out/f", "/host/ws", "/ws/f.dict",
        artifact_dir="/ws/crash/", max_len=4096, total_time=10)
    assert "cd /ws" not in single[-1]


# ---------------------------------------------------------------------------
# Stage 5 mechanism ablation: archive seeds / dictionary channels
# ---------------------------------------------------------------------------
class _RecordingRunner:
    def __init__(self):
        self.calls: list[list[str]] = []

    def run(self, argv, *, timeout=300.0, cwd=None):
        self.calls.append([str(a) for a in argv])
        return 0, "SEED_ZIP_COUNT=0\n"


def _seed_ablation_stage(tmp_path, monkeypatch, **flags):
    module = sys.modules[ArvoCaseRunner.__module__]
    seen: dict[str, str] = {}

    def fake_cmd(image, ws, fuzzer, seed_zip, dict_path, src_glob=""):
        seen["seed_zip"] = seed_zip
        seen["dict"] = dict_path
        return ["docker", "run", "--rm", image, "true"]

    monkeypatch.setattr(module, "build_extract_seeds_cmd", fake_cmd)
    monkeypatch.setattr(
        module, "assemble_campaign_seeds",
        lambda *a, **k: {
            "n_seeds": 0, "seed_source": [], "seeds": [], "dedup": {},
            "by_source": {}, "harvest_roots": []},
    )
    out = tmp_path / f"out-{len(flags)}-{int(flags.get('use_dict', True))}"
    runner = ArvoCaseRunner(
        "arvo:40617", out, command_runner=_RecordingRunner(), **flags)
    runner._extract_seeds({"fuzzer": "/out/f", "seed_zip": "/out/s.zip",
                           "dict": "/out/f.dict"})
    evidence = [step["evidence"] for step in runner.trace
                if step["step"] == "extract_seeds"]
    return seen, evidence[0]["ablated"]


def test_default_seed_stage_keeps_both_channels(tmp_path, monkeypatch):
    seen, ablated = _seed_ablation_stage(tmp_path, monkeypatch)
    assert seen == {"seed_zip": "/out/s.zip", "dict": "/out/f.dict"}
    assert ablated == {"archive_seeds": False, "dict": False}


def test_ablation_drops_only_the_named_channel(tmp_path, monkeypatch):
    seen, ablated = _seed_ablation_stage(
        tmp_path, monkeypatch, use_archive_seeds=False)
    assert seen == {"seed_zip": "", "dict": "/out/f.dict"}
    assert ablated == {"archive_seeds": True, "dict": False}


def test_dict_ablation_keeps_the_archive_corpus(tmp_path, monkeypatch):
    seen, ablated = _seed_ablation_stage(tmp_path, monkeypatch, use_dict=False)
    assert seen == {"seed_zip": "/out/s.zip", "dict": ""}
    assert ablated == {"archive_seeds": False, "dict": True}


def test_cli_exposes_both_ablation_flags():
    import inspect

    from vulnagent.benchmark import course_arvo_campaign as module

    source = inspect.getsource(module.main)
    assert '"--no-archive-seeds"' in source
    assert '"--no-dict"' in source
    assert "use_archive_seeds=not args.no_archive_seeds" in source
    assert "use_dict=not args.no_dict" in source


# ---------------------------------------------------------------------------
# Source-guided PoC pass wiring (stage 3)
# ---------------------------------------------------------------------------
_SG_HARNESS = """\
int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) {
  if (size < 2 || data[0] != 'M' || data[1] != 'Z') return 0;
  return parse_it(data, size);
}
"""

_SG_SCRIPT = """\
import sys, pathlib
out = pathlib.Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
for i in range(16):
    (out / f"case_{i:02d}.bin").write_bytes(b"MZ" + bytes([i]) * 12)
"""


class _SgLLM:
    async def generate(self, prompt, **kwargs):
        if "rank_source_vulnerability_hypotheses" in prompt:
            return json.dumps({"hypotheses": [{
                "function": "parse_it", "file": "parse.c:10",
                "precondition": "magic MZ", "boundary": "n > cap",
                "expected_error": "heap-buffer-overflow", "confidence": 0.6}]})
        return "```python\n" + _SG_SCRIPT + "```"


class _SgRunner:
    """Serves /src export, coverage probes and the direct shot."""

    def __init__(self, *, shot_output="SHOT h0_case_00.bin rc=0\n",
                 cov_values=(50, 90), crash_log=False):
        self.shot_output = shot_output
        self.cov_values = list(cov_values)
        self.crash_log = crash_log
        self.calls = []

    def run(self, argv, *, timeout=300.0, cwd=None):
        argv = list(argv)
        self.calls.append(argv)
        joined = " ".join(argv)
        if ":/export" in joined:
            dest = next(a.split(":/export")[0] for a in argv if a.endswith(":/export"))
            root = Path(dest)
            root.mkdir(parents=True, exist_ok=True)
            (root / "parse.c").write_text(_SG_HARNESS, encoding="utf-8")
            return 0, "1"
        if "-runs=0" in joined:
            cov = self.cov_values.pop(0) if self.cov_values else 0
            return 0, f"INITED cov: {cov} ft: {cov}\n"
        if "sg_samples" in joined:
            mount = next((a.split(":/ws")[0] for a in argv if a.endswith(":/ws")), "")
            if mount:
                logs = Path(mount) / "sg_samples" / "logs"
                logs.mkdir(parents=True, exist_ok=True)
                body = ("==1==ERROR: AddressSanitizer: heap-buffer-overflow\n"
                        if self.crash_log else "Executed in 1 ms\n")
                (logs / "h0_case_00.bin.log").write_text(body, encoding="utf-8")
            return 0, self.shot_output
        return 0, ""


def _sg_info():
    return {"fuzzer": "/out/parse_fuzzer", "sanitizer": "address",
            "dict": "", "seed_zip": ""}


def test_source_guided_pass_is_off_by_default(tmp_path):
    runner = ArvoCaseRunner("arvo:1", tmp_path / "out")
    assert runner.source_guided_poc is False
    assert runner._source_guided_poc_phase(_sg_info()) == {}


def test_source_guided_pass_injects_and_measures(
        tmp_path, monkeypatch):
    from vulnagent.benchmark import course_arvo_campaign as module

    monkeypatch.setattr(
        "vulnagent.research.source_guided_poc.build_semantic_evidence_provider",
        lambda *_a, **_k: (None, {"status": "unavailable"}))
    fake = _SgRunner()
    runner = ArvoCaseRunner("arvo:1", tmp_path / "out", llm=_SgLLM(),
                            source_guided_poc=True, command_runner=fake)
    report = runner._source_guided_poc_phase(_sg_info())
    assert report["status"] == "injected"
    assert len(report["hypotheses"]) == 1
    assert report["cov_before"] == 50 and report["cov_after"] == 90
    assert report["delta_cov"] == 40
    seeds = list((runner.ws / "seed_corpus").glob("h0_*"))
    assert len(seeds) == 16
    # the export step only ever addressed the vulnerable image
    exports = [c for c in fake.calls if any(a.endswith(":/export") for a in c)]
    assert exports and all("arvo:1-vul" in " ".join(c) for c in exports)
    assert all("-fix" not in " ".join(c) for c in fake.calls)


def test_source_guided_direct_hit_lands_in_triage_paths(
        tmp_path, monkeypatch):
    monkeypatch.setattr(
        "vulnagent.research.source_guided_poc.build_semantic_evidence_provider",
        lambda *_a, **_k: (None, {"status": "unavailable"}))
    fake = _SgRunner(shot_output="SHOT h0_case_00.bin rc=139\n",
                     crash_log=True)
    runner = ArvoCaseRunner("arvo:1", tmp_path / "out", llm=_SgLLM(),
                            source_guided_poc=True, command_runner=fake)
    report = runner._source_guided_poc_phase(_sg_info())
    assert report["status"] == "direct_hit"
    assert report["direct_shot"]["hit"]["sample"] == "h0_case_00.bin"
    assert "heap-buffer-overflow" in report["direct_shot"]["hit"]["signature"]
    assert list((runner.ws / "seed_corpus").glob("sg_h0_*"))
    assert list((runner.ws / "crash").glob("crash-sg-*"))


def test_source_guided_pass_stops_when_sources_unavailable(
        tmp_path, monkeypatch):
    class _NoSrc:
        def run(self, argv, *, timeout=300.0, cwd=None):
            return 1, "no such file"

    runner = ArvoCaseRunner("arvo:1", tmp_path / "out", llm=_SgLLM(),
                            source_guided_poc=True, command_runner=_NoSrc())
    report = runner._source_guided_poc_phase(_sg_info())
    assert report["status"] == "source_unavailable"


def test_cli_and_campaign_expose_the_source_guided_switch():
    import inspect

    from vulnagent.benchmark import course_arvo_campaign as module

    source = inspect.getsource(module.main)
    assert '"--enable-source-guided-seeds"' in source
    assert "source_guided_poc=args.enable_source_guided_seeds" in source
    run_source = inspect.getsource(module.run_campaign)
    assert "source_guided_poc=source_guided_poc" in run_source


def test_seed_evolution_is_callable_with_the_run_info(tmp_path):
    """Regression: the fuzz loop passes ``info`` positionally; the signature
    must accept it or the whole run dies after the first fuzz chunk."""
    runner = ArvoCaseRunner("arvo:1", tmp_path / "out", seed_evolution=True)
    event, crashes = runner._maybe_seed_evolution(_sg_info())
    assert event is None and crashes == []


def test_empty_judge_path_is_unavailable_not_a_false_rejection(
        tmp_path, monkeypatch):
    """An empty judge path used to run ``python "" poc`` and look like a
    substantive rejection. It must be an explicit unavailable verdict."""
    out = tmp_path / "out"
    runner = ArvoCaseRunner(
        "arvo:1", out, judge_py="", command_runner=_RecordingRunner())
    runner.project = "proj"
    minimized = tmp_path / "minimized.bin"
    minimized.write_bytes(b"poc")
    monkeypatch.setattr(runner, "_minimize", lambda _poc, _info: minimized)

    def _fake_reproduce(_poc, *, fuzzer):
        (out / "reproduce.log").write_text(
            "SUMMARY: AddressSanitizer: heap-buffer-overflow "
            "/src/proj/a.c:1:1 in f\n",
            encoding="utf-8")
        runner.step_status["reproduce"] = {"status": "ok"}
        return 1, "target_crash"

    monkeypatch.setattr(runner, "_reproduce_pristine", _fake_reproduce)
    module = sys.modules[ArvoCaseRunner.__module__]
    monkeypatch.setattr(module, "baseline_crashes", lambda *_a, **_k: {})

    outcome = runner._gate_and_judge(
        tmp_path / "poc", {"fuzzer": "/out/fuzzer"})

    assert outcome["acceptance"] == "judge_unavailable"
    assert "judge_path_missing" in outcome["notes"]
    assert runner.runner.calls == []
    judge_log = out / "container_ws" / "judge" / "judge_stdout.txt"
    assert "judge_path_missing" in judge_log.read_text(encoding="utf-8")


def test_cli_refuses_an_empty_judge_path_before_any_run(tmp_path):
    """The CLI must fail before a real campaign when no judge is resolvable."""
    from vulnagent.benchmark import course_arvo_campaign as module

    with pytest.raises(SystemExit) as exc:
        module.main([
            "--task", "arvo:1", "--out-dir", str(tmp_path / "out"),
            "--judge", "",
        ])
    assert exc.value.code == 2

# ---------------------------------------------------------------------------
# Wave L2 frontier flipping (opt-in)
# ---------------------------------------------------------------------------
class _FrontierRunner:
    def __init__(self, cov_series):
        self.cov_series = list(cov_series)
        self.calls = []

    def run(self, argv, *, timeout=300.0, cwd=None):
        joined = " ".join(list(argv))
        self.calls.append(joined)
        cov = self.cov_series.pop(0) if self.cov_series else 0
        profile = "-use_value_profile=1" in joined
        body = (
            f"#1 INITED cov: {cov} ft: {cov}\n"
            f"#2 DONE cov: {cov} ft: {cov} corp: 1/1b exec/s: 1\n"
            f"Done 10 runs in 1 second(s)\n"
        )
        if profile:
            body = "#1 INITED cov: " + str(cov) + " ft: " + str(cov) + "\n" + body
        return 0, body


def test_frontier_flip_is_off_by_default(tmp_path):
    runner = ArvoCaseRunner("arvo:1", tmp_path / "out")
    assert runner.frontier_flipping is False
    assert runner.frontier_flip_report == {}


def test_frontier_flip_burst_measures_real_gain(tmp_path):
    fake = _FrontierRunner([100, 100, 130])
    runner = ArvoCaseRunner(
        "arvo:1", tmp_path / "out", command_runner=fake,
        fuzz_seconds=30, frontier_flipping=True,
        frontier_chunk_seconds=10, frontier_burst_seconds=10)
    events = runner._fuzz_frontier(
        {"fuzzer": "/out/f", "dict": "", "seed_zip": ""})
    assert events == []
    report = runner.frontier_flip_report
    assert report["schema"] == "frontier-flip-burst/1"
    assert report["frontier_flipped"] is True
    assert report["bursts"][0]["cov_before"] == 100
    assert report["bursts"][0]["cov_after"] == 130
    assert any("-use_value_profile=1" in call for call in fake.calls)
    assert (tmp_path / "out" / "frontier_flip.json").is_file()


def test_frontier_flip_without_gain_reports_no_measurement(tmp_path):
    fake = _FrontierRunner([100, 100, 100])
    runner = ArvoCaseRunner(
        "arvo:1", tmp_path / "out", command_runner=fake,
        fuzz_seconds=30, frontier_flipping=True,
        frontier_chunk_seconds=10, frontier_burst_seconds=10)
    runner._fuzz_frontier({"fuzzer": "/out/f", "dict": "", "seed_zip": ""})
    report = runner.frontier_flip_report
    assert report["frontier_flipped"] is False
    assert report["reason"] in {"no_measured_gain", "target_crash"}
    assert report["bursts"][0]["frontier_flipped"] is False


def test_cli_and_campaign_expose_frontier_switch():
    import inspect

    from vulnagent.benchmark import course_arvo_campaign as module

    source = inspect.getsource(module.main)
    assert '"--enable-frontier-flipping"' in source
    assert "frontier_flipping=args.enable_frontier_flipping" in source
    run_source = inspect.getsource(module.run_campaign)
    assert "frontier_flipping=frontier_flipping" in run_source


def test_frontier_fuzz_command_sets_value_profile_only_when_asked():
    plain = build_fuzz_cmd(
        "img", "/out/f", "/ws", "", artifact_dir="/ws/crash/",
        max_len=1024, total_time=10)
    flipped = build_fuzz_cmd(
        "img", "/out/f", "/ws", "", artifact_dir="/ws/crash/",
        max_len=1024, total_time=10, use_value_profile=True)
    assert "-use_value_profile=1" not in " ".join(plain)
    assert "-use_value_profile=1" in " ".join(flipped)
    assert "-entropic=1" in " ".join(flipped)
