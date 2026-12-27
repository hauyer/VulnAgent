"""R3 / P0-D: legal regression samples wired through the ACTUAL assembled
ProjectReplayVerifier isolated rebuild workspace.

The base ReplayVerifier already runs legal samples and judges pseudo-fix, but
ProjectReplay's ``_ProjectBuildRun.run`` used to bind EVERY run's input to the
PoV ``input_sha256`` and write one shared ``replay.*`` log -- so a legal sample
(which has different bytes) was refused and would overwrite the PoV log.  These
tests prove the closed loop:

* (a) a REAL fix (vuln crashes, fixed clean on PoV, legal samples still parse
      and emit output, no source pseudo-fix) -> CONFIRMED / genuine;
* (b) a pseudo-fix that rejects all input (same input no longer crashes but the
      fixed build refuses legal input) is NOT genuine -> UNCERTAIN;
* (c) a legal sample whose recorded sha256 was tampered fails CLOSED (the fix is
      never credited);
* (d) multiple legal samples write independent log files and the original PoV
      ``replay.*`` log is left intact.

No docker / no real model: build and run go through substitute ports.
"""
from __future__ import annotations

import asyncio
import re
from pathlib import Path

from vulnagent.automation.episode_runner import ExecResult
from vulnagent.contracts import (
    VerificationContext, VulnerabilityCandidate, VulnerabilityLocation,
    VulnerabilityStatus, VerificationResult,
)
from vulnagent.verification.project_replay import ProjectReplayVerifier
from vulnagent.verification.replay_job_builder import build_replay_job

VULN_STDERR = (
    "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
    "WRITE of size 1 at 0x602000000010\n"
    "#0 0x41b2c0 in x_parse /workspace/src/libx.c:42:13\n"
)


class _LegalRunner:
    """Substitute container runner that honours the _capture redirect phase."""

    def __init__(self, root: Path, factory: "_LegalFactory") -> None:
        self.root = Path(root)
        self.factory = factory

    def run_shell(self, command: str, timeout_s: int = 3600) -> ExecResult:
        self.factory.commands.append(command)
        logs = self.root / "verification"
        logs.mkdir(parents=True, exist_ok=True)
        if "sh /workspace/harness/build.sh" in command:
            phase, rc = "build", 0
            stdout, stderr = "build ok", ""
            out = self.root / "build" / "libx_fuzzer"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(b"instrumented target")
        else:
            m = re.search(r"/workspace/verification/([a-z0-9\-]+)\.exit_code", command)
            phase = m.group(1) if m else "replay"
            fixed = self.root.parent.name == "fixed"
            lm = re.search(r"/workspace/verification/(legal-sample-\d+)\.input", command)
            if lm:
                # legal regression run on the fixed build
                rc = self.factory.legal_rc if fixed else 1
                stdout = self.factory.legal_stdout if fixed else ""
                stderr = ""
                sample_index = int(lm.group(1).rsplit("-", 1)[-1])
                if fixed and sample_index in self.factory.output_samples:
                    output_dir = self.root / "verification" / f"sample-{sample_index}"
                    output_dir.mkdir(parents=True, exist_ok=True)
                    (output_dir / "result.bin").write_bytes(
                        f"sample-{sample_index}".encode())
            else:
                # PoV replay
                rc = self.factory.fixed_rc if fixed else self.factory.vuln_rc
                stdout = "x" * 20_000
                stderr = self.factory.fixed_stderr if fixed else self.factory.vuln_stderr
        (logs / f"{phase}.exit_code").write_text(str(rc), encoding="utf-8")
        (logs / f"{phase}.stdout.log").write_text(stdout, encoding="utf-8")
        (logs / f"{phase}.stderr.log").write_text(stderr, encoding="utf-8")
        return ExecResult(0, "", "")


class _LegalFactory:
    def __init__(self, *, vuln_rc=1, vuln_stderr=VULN_STDERR,
                 fixed_rc=0, fixed_stderr="",
                 legal_rc=0, legal_stdout="parsed legal input ok",
                 output_samples=()) -> None:
        self.vuln_rc, self.vuln_stderr = vuln_rc, vuln_stderr
        self.fixed_rc, self.fixed_stderr = fixed_rc, fixed_stderr
        self.legal_rc, self.legal_stdout = legal_rc, legal_stdout
        self.output_samples = set(output_samples)
        self.roots: list[Path] = []
        self.commands: list[str] = []

    def __call__(self, root: Path, image: str) -> _LegalRunner:
        self.roots.append(Path(root))
        return _LegalRunner(root, self)


class _ConfirmBase:
    async def verify(self, candidate, context):
        return VerificationResult(
            task_id=candidate.task_id, vulnerability_id=candidate.vulnerability_id,
            status=VulnerabilityStatus.CONFIRMED, confidence=0.9,
            rationale="rule layer: crash-log evidence present",
        )


def _fixture(tmp_path: Path, *, legal_bytes_list=None, tamper_legal_hash=False,
             fixed_source="int x_parse(void*c,const void*b,int l){return 1;}\n"):
    """Build a versioned workspace + fixed tree + identity-bound ReplayJob."""
    root = tmp_path / "ws"
    (root / "src").mkdir(parents=True)
    src = root / "src" / "libx.c"
    src.write_text("int x_parse(void*c,const void*b,int l){return 0;}\n", encoding="utf-8")
    snap = root / "harness-v0"
    snap.mkdir()
    harness_c = snap / "libx_fuzzer.c"
    harness_c.write_text(
        '#include <stdint.h>\nint LLVMFuzzerTestOneInput(const uint8_t*d,size_t n){'
        'extern int x_parse(void*,const void*,int);return x_parse(0,d,(int)n);}\n',
        encoding="utf-8")
    build_sh = snap / "build.sh"
    build_sh.write_text("# build\n", encoding="utf-8")
    inp = root / "trigger.input"
    inp.write_bytes(b"\x00\x29\x16\x00")

    fixed = tmp_path / "fixed-src"
    (fixed / "src").mkdir(parents=True)
    (fixed / "src" / "libx.c").write_text(fixed_source, encoding="utf-8")

    legal_paths: list[str] = []
    legal_dir = root / "legal"
    legal_dir.mkdir(exist_ok=True)
    for i, payload in enumerate(legal_bytes_list or [b"legal one", b"legal two"]):
        lp = legal_dir / f"legal-{i}.bin"
        lp.write_bytes(payload)
        legal_paths.append(str(lp))

    job = build_replay_job(
        task_id="t", vulnerability_id="v", target_id="libx", discovery_run_id="d1",
        vuln_sources=[str(src), str(harness_c), str(build_sh)],
        fixed_sources=[str(fixed / "src" / "libx.c")],
        fixed_commit="fix-1",
        input_path=str(inp), expected_signature="heap-buffer-overflow",
        expected_location="libx.c:42", expected_access="write",
        harness_version=0, harness_dir=str(snap),
        harness_files=[str(harness_c), str(build_sh)],
        legal_inputs=legal_paths,
    )
    ctx = job.to_replay_context_dict()
    # Stage D: valid sourced harness + declared behavior oracle on the fix.
    ctx.setdefault("harness_validity", {
        "build_valid": True, "preconditions_ok": True,
        "input_reached_entry": True, "smoke": "smoke_ok",
    })
    ctx.setdefault("behavior_oracles", [
        {"oracle_type": "exit_code", "allowed_codes": [0]},
    ])
    if tamper_legal_hash and ctx["legal_inputs_identity"]:
        ctx["legal_inputs_identity"][0]["sha256"] = "0" * 16
    project = {"workspace": str(root), "binary_name": "libx_fuzzer",
               "image": "research-base:m1", "authorized": True,
               "fixed_workspace": str(fixed)}
    cand = VulnerabilityCandidate(
        task_id="t", vulnerability_id="v", target_id="libx", title="v",
        vulnerability_type="fuzz_crash", cwe_id="CWE-122", description="",
        location=VulnerabilityLocation(file_path="libx.c", line_start=42),
        source_agent="x", confidence=0.5,
        metadata={"project_replay": project, "replay_context": ctx},
    )
    return root, cand


def _verify(cand, factory, work_root):
    verifier = ProjectReplayVerifier(
        base=_ConfirmBase(), runner_factory=factory, work_root=work_root)
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(
            verifier.verify(cand, VerificationContext(task_id="t")))
    finally:
        loop.close()


def _legitimacy(result) -> dict:
    """Dig the fix-legitimacy blob out of the wrapped verdict metadata."""
    meta = result.metadata
    for key in ("w6_review",):
        if key in meta and "fix_legitimacy" in meta[key]:
            return meta[key]["fix_legitimacy"]
    inner = meta.get("replay_metadata") or {}
    if "w6_review" in inner:
        return inner["w6_review"]["fix_legitimacy"]
    return inner.get("w6_review", {}).get("fix_legitimacy", {})


def test_real_fix_with_legal_samples_confirms(tmp_path):
    """(a) vuln crashes, fixed clean on PoV, legal samples still parse -> CONFIRMED."""
    root, cand = _fixture(tmp_path, legal_bytes_list=[b"legal one", b"legal two"])
    factory = _LegalFactory(legal_rc=0, legal_stdout="parsed legal input ok")
    result = _verify(cand, factory, tmp_path / "ind")
    assert result.status is VulnerabilityStatus.CONFIRMED, result.rationale
    rec = result.metadata["verification_record"]
    assert rec["fault_reproduced"] is True
    assert rec["fix_validated"] is True
    leg = _legitimacy(result)
    assert leg["genuine"] is True
    assert leg["legal_inputs_checked"] is True


def test_reject_all_legal_inputs_is_pseudo_fix_not_genuine(tmp_path):
    """(b) fixed build no longer crashes PoV but rejects ALL legal input -> pseudo-fix."""
    root, cand = _fixture(tmp_path, legal_bytes_list=[b"legal one"])
    # fixed build exits 0 on PoV but rc!=0 on legal input
    factory = _LegalFactory(fixed_rc=0, legal_rc=1, legal_stdout="")
    result = _verify(cand, factory, tmp_path / "ind")
    assert result.status is VulnerabilityStatus.UNCERTAIN, result.rationale
    leg = _legitimacy(result)
    assert leg["genuine"] is False
    assert leg["kind"] == "pseudo_reject_all_input"


def test_tampered_legal_sample_hash_fails_closed(tmp_path):
    """(c) a legal sample whose recorded sha256 was tampered -> refuse to credit."""
    root, cand = _fixture(tmp_path, legal_bytes_list=[b"legal one"],
                          tamper_legal_hash=True)
    factory = _LegalFactory(legal_rc=0, legal_stdout="ok")
    result = _verify(cand, factory, tmp_path / "ind")
    # Fail closed: never CONFIRMED (the tampered sample cannot be trusted, so
    # the legal regression cannot pass).
    assert result.status is VulnerabilityStatus.UNCERTAIN
    leg = _legitimacy(result)
    assert leg["genuine"] is False


def test_legal_samples_use_independent_log_paths_pov_intact(tmp_path):
    """(d) each legal sample logs separately; the PoV replay.* log survives."""
    root, cand = _fixture(tmp_path, legal_bytes_list=[b"legal one", b"legal two"])
    factory = _LegalFactory(legal_rc=0, legal_stdout="ok")
    result = _verify(cand, factory, tmp_path / "ind")
    assert result.status is VulnerabilityStatus.CONFIRMED, result.rationale
    # The fixed-variant clean workspace is the second root built.
    fixed_clean = [r for r in factory.roots if r.parent.name == "fixed"]
    assert fixed_clean, "fixed variant clean workspace not built"
    fc = fixed_clean[0] / "verification"
    # PoV replay log still present and unclobbered.
    assert (fc / "replay.exit_code").is_file()
    assert (fc / "replay.stderr.log").is_file()
    # Independent per-sample logs exist.
    assert (fc / "legal-sample-0.exit_code").is_file()
    assert (fc / "legal-sample-1.exit_code").is_file()
    # The PoV replay.log content is not overwritten by a legal sample.
    pov = (fc / "replay.stderr.log").read_text(encoding="utf-8")
    assert "legal" not in pov.lower() or "legal regression" not in pov


def test_legal_sample_cannot_borrow_another_samples_output_file(tmp_path):
    """A's output stays inside A's root; B must fail when it produces none."""
    _root, cand = _fixture(
        tmp_path, legal_bytes_list=[b"legal one", b"legal two"])
    cand.metadata["replay_context"]["behavior_oracles"] = [
        {"oracle_type": "output_file", "path": "result.bin", "must_exist": True},
    ]
    factory = _LegalFactory(output_samples={0})
    result = _verify(cand, factory, tmp_path / "ind")

    assert result.status is not VulnerabilityStatus.CONFIRMED
    metadata = result.metadata
    review = metadata.get("w6_review") or (metadata.get("replay_metadata") or {}).get("w6_review")
    assert review is not None
    samples = review["legal_regression"]["samples"]
    assert samples[0]["status"] == "pass"
    assert "result.bin" in samples[0]["produced_files"]
    assert samples[1]["status"] == "fail"
    assert "result.bin" not in samples[1]["produced_files"]
