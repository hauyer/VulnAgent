"""Stage A combination acceptance: cross-version crash & replay identity.

Two harness versions v1 / v2.  v1 produced crash A, v2 produced crash B.
The stage-A rules must hold:

* each crash binds the harness/build/input/log that produced it and NEVER the
  then-active harness;
* a ReplayJob is built from the crash's OWN sealed manifest;
* A can only be reloaded against v1, B only against v2 -- a cross-version /
  content-mismatched harness is refused (UNCERTAIN) before any build;
* a missing four-way identity (source snapshot / harness / build / input) can
  never become CONFIRMED;
* seal conflicts on an existing destination (never delete-then-copy);
* improvement rejected / improvement raised / task cancel leave the sealed crash
  materials untouched;
* rebuilding the identity from the on-disk manifest after a "process restart"
  yields the same binding result.

No docker / no real model: the independent replay compile/run is faked.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest

from vulnagent.automation.episode_runner import ExecResult
from vulnagent.contracts import (
    VerificationContext,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)
from vulnagent.research.crash_identity import (
    CrashIdentity,
    SealConflictError,
    harness_version_dir_name,
    next_attempt_id,
    read_crash_manifest,
    read_legacy_harness_manifest,
    seal_directory,
    sha256_hex,
    write_crash_manifest,
)
from vulnagent.verification.project_replay import ProjectReplayVerifier
from vulnagent.verification.replay_job_builder import build_replay_job_from_crash_manifest
from vulnagent.utils.build_identity import build_identity_id

V1_HARNESS_C = b"/* v1 harness */\nint LLVMFuzzerTestOneInput(const uint8_t*d,size_t n){return 0;}\n"
V2_HARNESS_C = b"/* v2 harness -- different bytes */\nint LLVMFuzzerTestOneInput(const uint8_t*d,size_t n){return 0;}\n"
TARGET_C = "int x_parse(void*c,const void*b,int l){return 0;}\n"
VULN_STDERR = (
    "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
    "#0 0x41b2c0 in x_parse /workspace/src/libx.c:42:13\n"
)


def _make_harness_snapshot(root: Path, name: str, harness_bytes: bytes) -> Path:
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "libx_fuzzer.c").write_bytes(harness_bytes)
    (d / "build.sh").write_text("#!/bin/sh\necho BUILD_OK\n", encoding="utf-8")
    return d


class _ReplayRunner:
    """Fake independent replay runner: records which harness bytes it built."""

    def __init__(self, root: Path, factory: "_ReplayFactory") -> None:
        self.root = Path(root)
        self.factory = factory

    def run_shell(self, command: str, timeout_s: int = 3600) -> ExecResult:
        self.factory.commands.append(command)
        logs = self.root / "verification"
        logs.mkdir(parents=True, exist_ok=True)
        if "sh /workspace/harness/build.sh" in command:
            rc = self.factory.build_rc
            if rc == 0:
                out = self.root / "build" / "libx_fuzzer"
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(b"independent target")
            (logs / "build.exit_code").write_text(str(rc), encoding="utf-8")
            (logs / "build.stderr.log").write_text("", encoding="utf-8")
            return ExecResult(0, "", "")
        # replay run
        fixed = self.root.parent.name == "fixed"
        rc = self.factory.fixed_rc if fixed else self.factory.vuln_rc
        stderr = self.factory.fixed_stderr if fixed else self.factory.vuln_stderr
        (logs / "replay.exit_code").write_text(str(rc), encoding="utf-8")
        (logs / "replay.stderr.log").write_text(stderr, encoding="utf-8")
        return ExecResult(0, "", "")


class _ReplayFactory:
    def __init__(self, *, vuln_rc=1, vuln_stderr=VULN_STDERR,
                 fixed_rc=0, fixed_stderr="") -> None:
        self.build_rc = 0
        self.vuln_rc, self.vuln_stderr = vuln_rc, vuln_stderr
        self.fixed_rc, self.fixed_stderr = fixed_rc, fixed_stderr
        self.roots: list[Path] = []
        self.commands: list[str] = []

    def __call__(self, root: Path, image: str) -> _ReplayRunner:
        self.roots.append(Path(root))
        return _ReplayRunner(root, self)


class _ConfirmBase:
    async def verify(self, candidate, context):
        return VerificationResult(
            task_id=candidate.task_id, vulnerability_id=candidate.vulnerability_id,
            status=VulnerabilityStatus.CONFIRMED, confidence=0.9,
            rationale="rule layer: crash-log evidence present",
        )


def _build_fixture(tmp_path: Path):
    """Build a two-version workspace: v1 -> crashA, v2 -> crashB."""
    ws = tmp_path / "ws"
    (ws / "src").mkdir(parents=True)
    (ws / "src" / "libx.c").write_text(TARGET_C, encoding="utf-8")
    (ws / "crashes").mkdir()
    (ws / "rounds").mkdir()
    log = (ws / "rounds" / "round_0.log")
    log.write_text("DONE cov: 20 ft: 60\n", encoding="utf-8")

    v1 = _make_harness_snapshot(ws, harness_version_dir_name("run-1", "ep-aaa", "a" * 64), V1_HARNESS_C)
    v2 = _make_harness_snapshot(ws, harness_version_dir_name("run-1", "ep-bbb", "b" * 64), V2_HARNESS_C)

    inp_a = ws / "crashes" / "crash-A"
    inp_a.write_bytes(b"\xde\xad\xbe\xef A")
    inp_b = ws / "crashes" / "crash-B"
    inp_b.write_bytes(b"\xbb" * 8)

    def _identity(harness_dir: Path, input_path: Path, attempt: int, ep: str) -> CrashIdentity:
        h_files = {p.name: sha256_hex(p) for p in harness_dir.iterdir() if p.is_file()}
        binary_sha = hashlib.sha256(f"binary-{ep}".encode()).hexdigest()
        build_log_sha = sha256_hex(log)
        build_command = "sh /workspace/harness/build.sh"
        harness_sha = sha256_hex(harness_dir / "libx_fuzzer.c")
        source_snapshot = "src-tree-abc"
        return CrashIdentity(
            run_id="run-1", episode_id=ep, attempt_id=attempt,
            harness_version=-1,
            harness_sha256=harness_sha,
            harness_dir=harness_dir.name,
            harness_files_sha256=h_files,
            build_id=build_identity_id(
                binary_sha256=binary_sha, harness_sha256=harness_sha,
                build_log_sha256=build_log_sha,
                source_snapshot_id=source_snapshot,
                build_command=build_command,
            ),
            binary_sha256=binary_sha,
            build_log_sha256=build_log_sha,
            build_command=build_command,
            input_name=input_path.name,
            input_sha256=sha256_hex(input_path),
            input_relpath=str(input_path.relative_to(ws)),
            log_sha256=sha256_hex(log),
            log_relpath=str(log.relative_to(ws)),
            source_snapshot_id=source_snapshot,
            fault_kind="heap-buffer-overflow",
            root_cause_key="heap-buffer-overflow | x_parse",
            crash_fingerprint="crash-root-v1:" + "a" * 24,
            fingerprint_kind="root_cause",
            source_files_sha256={
                str((ws / "src" / "libx.c").resolve()): sha256_hex(ws / "src" / "libx.c"),
            },
            sealed_at="2026-10-18T00:00:00Z",
        )

    id_a = _identity(v1, inp_a, attempt=1, ep="ep-aaa")
    id_b = _identity(v2, inp_b, attempt=2, ep="ep-bbb")
    # Seal each crash's manifest into its own sealed crash directory.
    seal_a = ws / "crashes-sealed" / "crash-A"
    seal_b = ws / "crashes-sealed" / "crash-B"
    write_crash_manifest(seal_a, id_a)
    write_crash_manifest(seal_b, id_b)
    assert json.loads((seal_a / "crash_manifest.json").read_text(
        encoding="utf-8",
    ))["schema_version"] == "stage-a/4"
    return ws, v1, v2, inp_a, inp_b, seal_a, seal_b, id_a, id_b


def _build_candidate(ws: Path, manifest_dir: Path) -> VulnerabilityCandidate:
    job = build_replay_job_from_crash_manifest(
        manifest_path=manifest_dir,
        workspace=ws,
        task_id="t-a", vulnerability_id="cand-a", target_id="libx",
        vuln_sources=[str(ws / "src" / "libx.c")],
        expected_signature="heap-buffer-overflow",
        expected_location="libx.c:42", expected_access="write",
    )
    ctx = job.to_replay_context_dict()
    project = {"workspace": str(ws), "binary_name": "libx_fuzzer",
               "image": "research-base:m1", "authorized": True}
    return VulnerabilityCandidate(
        task_id="t-a", vulnerability_id="cand-a", target_id="libx", title="cand-a",
        vulnerability_type="fuzz_crash", cwe_id="CWE-122", description="",
        location=VulnerabilityLocation(file_path="libx.c", line_start=42),
        source_agent="research", confidence=0.5,
        metadata={"project_replay": project, "replay_context": ctx},
    ), job


def _run_verifier(cand: VulnerabilityCandidate, tmp_path: Path, factory=None):
    factory = factory or _ReplayFactory()
    verifier = ProjectReplayVerifier(
        base=_ConfirmBase(), runner_factory=factory, work_root=tmp_path / "ind",
    )
    loop = asyncio.new_event_loop()
    try:
        result = loop.run_until_complete(
            verifier.verify(cand, VerificationContext(task_id="t-a")))
    finally:
        loop.close()
    return result, factory


# ---------------------------------------------------------------------------
# 1. Each crash rebuilds only against its OWN harness version.
# ---------------------------------------------------------------------------

def test_crash_a_rebuilds_against_v1_bytes(tmp_path):
    ws, v1, v2, inp_a, inp_b, seal_a, seal_b, id_a, id_b = _build_fixture(tmp_path)
    cand, job = _build_candidate(ws, seal_a)
    result, factory = _run_verifier(cand, tmp_path)
    # The independent build ran and mapped the v1 snapshot bytes.
    assert factory.roots, "independent replay never ran for crash A"
    mapped = (factory.roots[0] / "harness" / "libx_fuzzer.c").read_bytes()
    assert mapped == V1_HARNESS_C, "crash A must rebuild against v1 harness bytes"
    assert mapped != V2_HARNESS_C
    # The job carried the crash-manifest marker and four-way identity.
    assert job.from_crash_manifest is True
    assert job.build_id and job.source_snapshot_id


def test_crash_b_rebuilds_against_v2_bytes(tmp_path):
    ws, v1, v2, inp_a, inp_b, seal_a, seal_b, id_a, id_b = _build_fixture(tmp_path)
    cand, job = _build_candidate(ws, seal_b)
    result, factory = _run_verifier(cand, tmp_path)
    assert factory.roots, "independent replay never ran for crash B"
    mapped = (factory.roots[0] / "harness" / "libx_fuzzer.c").read_bytes()
    assert mapped == V2_HARNESS_C, "crash B must rebuild against v2 harness bytes"


# ---------------------------------------------------------------------------
# 2. Cross-version mismatch: point crash A at v2 bytes -> refused, no build.
# ---------------------------------------------------------------------------

def test_cross_version_mismatch_is_refused_no_build(tmp_path):
    ws, v1, v2, inp_a, inp_b, seal_a, seal_b, id_a, id_b = _build_fixture(tmp_path)
    cand, job = _build_candidate(ws, seal_a)
    # Drift the on-disk v1 snapshot to v2 bytes AFTER the manifest sealed v1.
    (v1 / "libx_fuzzer.c").write_bytes(V2_HARNESS_C)
    result, factory = _run_verifier(cand, tmp_path)
    # Fail closed: hash mismatch -> UNCERTAIN, the clean build never ran.
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert factory.roots == [], "cross-version mismatch must refuse before any build"


def test_missing_four_way_identity_is_never_confirmed(tmp_path):
    ws, v1, v2, inp_a, inp_b, seal_a, seal_b, id_a, id_b = _build_fixture(tmp_path)
    cand, job = _build_candidate(ws, seal_a)
    # Strip build_id / source_snapshot_id from the replay context.
    ctx = dict(cand.metadata["replay_context"])
    ctx["build_id"] = ""
    cand.metadata["replay_context"] = ctx
    result, factory = _run_verifier(cand, tmp_path)
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert factory.roots == [], "incomplete four-way identity must refuse before build"


def test_missing_discovery_time_input_or_source_hash_is_not_replaced_later(tmp_path):
    ws, v1, v2, inp_a, inp_b, seal_a, seal_b, id_a, id_b = _build_fixture(tmp_path)
    incomplete_dir = ws / "crashes-sealed" / "crash-missing-hashes"
    incomplete = replace(id_a, input_sha256="", source_files_sha256={})
    write_crash_manifest(incomplete_dir, incomplete)
    candidate, job = _build_candidate(ws, incomplete_dir)

    # The builder must preserve missing discovery-time identity rather than
    # substituting hashes it happens to observe while building the ReplayJob.
    assert job.input_sha256 == ""
    assert set(job.vuln_sources_sha256.values()) == {""}
    result, factory = _run_verifier(candidate, tmp_path)
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["failure_classification"] == "insufficient_replay_identity"
    assert factory.roots == []


def test_source_changed_after_crash_manifest_is_refused_before_build(tmp_path):
    ws, v1, v2, inp_a, inp_b, seal_a, seal_b, id_a, id_b = _build_fixture(tmp_path)
    source = ws / "src" / "libx.c"
    source.write_text(TARGET_C + "/* changed after crash */\n", encoding="utf-8")
    candidate, job = _build_candidate(ws, seal_a)
    source_key = str(source.resolve())
    assert job.vuln_sources_sha256[source_key] == id_a.source_files_sha256[source_key]
    result, factory = _run_verifier(candidate, tmp_path)
    assert result.status is VulnerabilityStatus.UNCERTAIN
    assert result.metadata["failure_classification"] == "source_identity_mismatch"
    assert factory.roots == []


# ---------------------------------------------------------------------------
# 3. Seal conflicts; old materials never overwritten.
# ---------------------------------------------------------------------------

def test_seal_conflict_raises_and_old_dir_survives(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "f.txt").write_text("original", encoding="utf-8")
    dst = tmp_path / "sealed"
    seal_directory(src, dst)
    original_bytes = (dst / "f.txt").read_bytes()
    # re-seal identical content -> idempotent no-op, old bytes untouched
    seal_directory(src, dst)
    assert (dst / "f.txt").read_bytes() == original_bytes
    # re-seal DIFFERENT content -> conflict, never delete-then-copy
    (src / "f.txt").write_text("tampered", encoding="utf-8")
    with pytest.raises(SealConflictError):
        seal_directory(src, dst)
    assert (dst / "f.txt").read_bytes() == original_bytes, "old sealed material overwritten"


def test_duplicate_crash_manifest_seal_conflicts(tmp_path):
    ws, v1, v2, inp_a, inp_b, seal_a, seal_b, id_a, id_b = _build_fixture(tmp_path)
    with pytest.raises(SealConflictError):
        write_crash_manifest(seal_a, id_a)


# ---------------------------------------------------------------------------
# 4. Monotonic attempt id; restart re-read yields identical identity.
# ---------------------------------------------------------------------------

def test_attempt_id_is_monotonic(tmp_path):
    d = tmp_path / "ident"
    a = next_attempt_id(d)
    b = next_attempt_id(d)
    c = next_attempt_id(d)
    assert (a, b, c) == (1, 2, 3)


def test_restart_reread_manifest_identical_binding(tmp_path):
    ws, v1, v2, inp_a, inp_b, seal_a, seal_b, id_a, id_b = _build_fixture(tmp_path)
    # "Process restart": rebuild the identity purely from the on-disk manifest.
    reloaded = read_crash_manifest(seal_a)
    assert reloaded.input_sha256 == id_a.input_sha256
    assert reloaded.harness_dir == id_a.harness_dir
    assert reloaded.build_id == id_a.build_id
    assert reloaded.log_sha256 == id_a.log_sha256
    assert reloaded.crash_fingerprint == id_a.crash_fingerprint
    assert reloaded.fingerprint_kind == "root_cause"
    assert reloaded.source_files_sha256 == id_a.source_files_sha256
    assert reloaded.legacy is False


def test_stage_a_v1_manifest_remains_readable_without_fabricated_fingerprint(tmp_path):
    path = tmp_path / "old-crash-manifest.json"
    path.write_text(json.dumps({
        "schema_version": "stage-a/1",
        "run_id": "run-old",
        "fault": {"kind": "heap-buffer-overflow", "root_cause_key": "heap | x"},
    }), encoding="utf-8")
    old = read_crash_manifest(path)
    assert old.run_id == "run-old"
    assert old.root_cause_key == "heap | x"
    assert old.crash_fingerprint == ""
    assert old.fingerprint_kind == ""
    assert old.legacy is False


# ---------------------------------------------------------------------------
# 5. Legacy (pre-stage-A) layout stays readable, flagged legacy.
# ---------------------------------------------------------------------------

def test_legacy_harness_manifest_readable(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "harness_manifest.json").write_text(
        json.dumps({"active_version": 0, "versions": {"0": {"dir": "harness-v0"}}}),
        encoding="utf-8",
    )
    legacy = read_legacy_harness_manifest(ws)
    assert legacy is not None and legacy["legacy"] is True
    assert legacy["active_version"] == 0


def test_legacy_identity_missing_fields_is_legacy(tmp_path):
    d = tmp_path / "no-manifest"
    d.mkdir()
    ident = read_crash_manifest(d)
    assert ident.legacy is True
    assert ident.input_sha256 == ""
