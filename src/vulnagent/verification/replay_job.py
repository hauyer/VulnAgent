"""Section 4-A: immutable ReplayJob -- the discovery-side hand-off to the
independent replay service.

Before this module, a candidate carried at most a hand-written
``replay_context`` dict (see the former ``closed_loop_verify.py``) that named
sources/input/expected signature but recorded no identity: nothing tied the
independent re-execution to the exact input bytes, the exact source snapshot,
or the discovery run that produced the lead.

A :class:`ReplayJob` is built once, at the discovery side, from an authorized
``ExperimentSpec`` + the discovery run artifacts (see
``replay_job_builder.build_replay_job``).  It is immutable (frozen dataclass),
records the identity of every replay input (SHA-256 prefixes) and serializes
through :meth:`to_replay_context_dict` onto the EXISTING
``candidate.metadata["replay_context"]`` hook -- no frozen public Schema field
is touched.

Downstream, ``ReplayVerifier`` re-computes the on-disk hashes BEFORE compiling
and refuses (fail-closed ``UNCERTAIN``) when the recorded input or source
snapshot no longer matches the disk it is about to rebuild.

ReplayJob is an INTERNAL DTO -- it is NOT part of vulnagent.contracts.
Frozen public schemas (Task, AgentMessage, VulnerabilityCandidate, Evidence,
VerificationContext, VerificationResult) are never modified by this module.
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from dataclasses import dataclass, field
from pathlib import Path

__all__ = [
    "ReplayJob",
    "new_replay_job_id",
    "sha256_hex_prefix",
    "REPLAY_JOB_PREFIX_LEN",
    "DEFAULT_REPLAY_BUILD_FLAGS",
]

logger = logging.getLogger(__name__)

#: SHA-256 prefix length recorded for input/source identity binding.  Kept in
#: sync with the prefix convention already used across the sandbox tooling.
REPLAY_JOB_PREFIX_LEN = 16

#: Default build identity recorded for the replay build.
DEFAULT_REPLAY_BUILD_FLAGS = "-fsanitize=fuzzer,address -O0"


def new_replay_job_id() -> str:
    """Return a fresh, globally-unique ReplayJob identity."""
    return f"replay-job-{uuid.uuid4().hex[:12]}"


def sha256_hex_prefix(
    path: str | Path, length: int = REPLAY_JOB_PREFIX_LEN
) -> str:
    """Compute the SHA-256 hex prefix of a file (streamed, constant memory).

    Raises ``FileNotFoundError`` when the file is missing -- callers treat a
    missing artifact as a build-time failure, never as an empty digest.
    """
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"cannot hash missing file: {p}")
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:length]


@dataclass(frozen=True, slots=True)
class ReplayJob:
    """One immutable, independently re-runnable replay task.

    Built at the discovery side from an authorized ExperimentSpec + the
    discovery run artifacts; consumed by ``ReplayVerifier`` through
    ``candidate.metadata["replay_context"]``.  All identity hashes are recorded
    at build time and re-checked against disk before any independent build.
    """

    #: Unique identity of this replay job (generated at build time).
    replay_job_id: str
    #: Which discovery run produced the lead being replayed.
    discovery_run_id: str
    task_id: str
    vulnerability_id: str
    target_id: str
    #: Vulnerable source files to rebuild (as they existed at discovery time).
    vuln_sources: list[str]
    #: Per vulnerable-source path -> recorded SHA-256 prefix at discovery time.
    vuln_sources_sha256: dict[str, str]
    #: Fixed-version sources for the same-input comparison (may be empty).
    fixed_sources: list[str]
    #: Human/committish identity of the fixed version.
    fixed_commit: str
    #: Input file fed to the rebuilt target.
    input_path: str
    #: Recorded SHA-256 prefix of ``input_path`` at discovery time.
    input_sha256: str
    #: Build identity the replay was executed with.
    build_flags: str
    #: Sanitizer signature the independent run must reproduce.
    expected_signature: str
    #: Expected fault location (file:line / function), may be empty.
    expected_location: str = ""
    #: Discovery-side raw log path (crash/sanitizer output), traceable.
    discovery_log_path: str = ""
    #: Per fixed-source path -> recorded SHA-256 prefix at discovery time.
    #: Section 4-D: the verifier re-checks these BEFORE building the fixed
    #: comparison, so a swapped fixed tree cannot silently change the
    #: before/after comparison.
    fixed_sources_sha256: dict[str, str] = field(default_factory=dict)
    #: Expected fault read/write class ("read" / "write"), may be empty.
    #: Section 4-D: a same-CWE-family signature alone is NOT root-cause
    #: corroboration; the discovery job must bind at least one location/
    #: mechanism signal (this access class and/or ``expected_location``).
    expected_access: str = ""

    # -- R1 / P0-A: versioned harness identity -----------------------------
    #: Which immutable ``harness-v{N}/`` snapshot this job rebuilds.  ``-1``
    #: marks a legacy job that bound the old ``harness/build.sh`` promoted view
    #: directly (pre-versioning); versioned discovery jobs always set this.
    harness_version: int = -1
    #: Absolute path to the immutable ``harness-v{N}/`` snapshot directory on
    #: the discovery side.  The independent replay materialises THIS snapshot
    #: (never the drifted promoted ``workspace/harness/`` view) into its clean
    #: workspace before building.
    harness_dir: str = ""
    #: Per-file sha256 (prefix) of every file inside the bound harness
    #: snapshot, keyed by file name.  The verifier re-checks these after the
    #: snapshot is mapped into the clean execution view.
    harness_files_sha256: dict[str, str] = field(default_factory=dict)

    #: R3 / P0-D: legal regression samples with FULL identity.  Each entry is a
    #: dict ``{"path","sha256","expected_behavior","source"}``.  The independent
    #: fixed rebuild copies each sample into its own confined workspace view and
    #: re-checks the recorded sha256 BEFORE running it; a missing / escaped /
    #: hash-mismatched sample fails closed (the fix is never credited).
    legal_inputs: list[dict[str, str]] = field(default_factory=list)

    def to_replay_context_dict(self) -> dict:
        """Serialize onto the existing ``candidate.metadata["replay_context"]``
        hook.

        Carries every key the existing ``ReplayVerifier`` already consumes
        (``vuln_sources`` / ``fixed_sources`` / ``input_path`` /
        ``expected_signature`` / ``fixed_commit``) AND the new identity fields
        (``replay_job_id`` / ``discovery_run_id`` / ``input_sha256`` /
        ``vuln_sources_sha256`` / ``build_flags``) used by the fail-closed
        identity binding check.
        """
        return {
            # -- existing ReplayVerifier keys (unchanged contract) ----------
            "vuln_sources": list(self.vuln_sources),
            "fixed_sources": list(self.fixed_sources),
            "input_path": self.input_path,
            "expected_signature": self.expected_signature,
            "fixed_commit": self.fixed_commit,
            # -- section 4-A identity fields --------------------------------
            "replay_job_id": self.replay_job_id,
            "discovery_run_id": self.discovery_run_id,
            "input_sha256": self.input_sha256,
            "vuln_sources_sha256": dict(self.vuln_sources_sha256),
            "build_flags": self.build_flags,
            # -- extra traceability ------------------------------------------
            "expected_location": self.expected_location or "",
            "discovery_log_path": self.discovery_log_path,
            # -- section 4-D identity + root-cause corroboration fields -----
            "fixed_sources_sha256": dict(self.fixed_sources_sha256),
            "expected_access": self.expected_access or "",
            # -- R1 / P0-A versioned harness identity -----------------------
            "harness_version": self.harness_version,
            "harness_dir": self.harness_dir,
            "harness_files_sha256": dict(self.harness_files_sha256),
            # -- R3 / P0-D legal regression samples -------------------------
            # ``legal_inputs`` is the path list the base ReplayVerifier resolves
            # to run on the fixed build; ``legal_inputs_identity`` is the parallel
            # manifest (sha256 / expected behavior / source) the isolated
            # ProjectReplay workspace re-checks before running each sample.
            "legal_inputs": [li.get("path", "") for li in self.legal_inputs],
            "legal_inputs_identity": [
                {
                    "sha256": li.get("sha256", ""),
                    "expected_behavior": li.get("expected_behavior", ""),
                    "source": li.get("source", ""),
                }
                for li in self.legal_inputs
            ],
        }
