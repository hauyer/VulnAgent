"""Container build/run adapter for the single independent replay verifier.

Project workspaces reuse ``ReplayVerifier``'s identity, root-cause and fixed
comparison rules.  This module supplies only clean-directory build/run
callbacks; the automation package has no second verdict implementation.
"""

from __future__ import annotations

import hashlib
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Callable

from vulnagent.contracts import (
    VerificationContext,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
    VulnerabilityVerifier,
)
from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE
from vulnagent.sandbox.compiler import CompileResult
from vulnagent.verification.evidence_verifier import EvidenceVerifier
from vulnagent.verification.replay_backed_verifier import ReplayBackedVerifier
from vulnagent.verification.replay_job import sha256_hex_prefix
from vulnagent.verification.replay_verifier import ReplayVerifier, RunOutcome
from vulnagent.research.crash_identity import parse_harness_version_dir
from vulnagent.utils.build_identity import validate_build_identity

if TYPE_CHECKING:
    from vulnagent.automation.episode_runner import ContainerRunner

RunnerFactory = Callable[[Path, str], "ContainerRunner"]
_SAFE_BINARY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_CLEAN_DIRS = {
    ".git", ".venv", "__pycache__", "node_modules", "artifacts",
    "build", "crashes", "rounds", "corpus", "verification",
}
_BUILT_SUFFIXES = {".o", ".obj", ".a", ".so", ".dll", ".exe", ".profraw", ".profdata"}
_ENV = (
    "export ASAN_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer-18; "
    "export LLVM_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer-18; "
    "export ASAN_OPTIONS=symbolize=1:detect_leaks=0; "
    "export UBSAN_OPTIONS=symbolize=1:halt_on_error=1:print_stacktrace=1; "
)


def _default_runner(workspace: Path, image: str) -> "ContainerRunner":
    # Lazy import avoids automation.__init__ -> crash_verify -> this adapter.
    from vulnagent.automation.episode_runner import SubprocessDockerRunner

    return SubprocessDockerRunner(host_workspace=workspace, image=image)


def _bound_build_script(workspace: Path, replay: dict) -> Path | None:
    """Select an existing build recipe that the discovery job actually bound."""
    bound = {Path(str(path)).resolve() for path in replay.get("vuln_sources", [])}
    for relative in (Path("harness/build.sh"), Path("build.sh")):
        script = (workspace / relative).resolve()
        if script in bound and script.is_file():
            return script
    return None


def _hash_prefix_matches(on_disk: str, recorded: str) -> bool:
    """Tolerate a full 64-char digest on either side of a shorter prefix."""
    on_disk = str(on_disk).strip()
    recorded = str(recorded).strip()
    if not recorded:
        return True
    if len(recorded) >= len(on_disk):
        return on_disk == recorded
    return on_disk.startswith(recorded)


@dataclass(frozen=True, slots=True)
class _HarnessBinding:
    """The immutable ``harness-v{N}/`` snapshot a versioned replay job rebuilds.

    This is the ONLY identity the independent build trusts: the discovery
    workspace's promoted ``harness/`` view may have been re-pointed by a later
    improvement, so it is discarded and rebuilt from this hash-bound snapshot.
    """

    version: int
    #: discovery-side absolute snapshot dir (``.../workspace/harness-v{N}``).
    snapshot_dir: Path
    #: snapshot dir relative to the discovery workspace (``harness-v{N}``).
    snapshot_rel: Path
    #: recorded per-file sha256, keyed by file name inside the snapshot.
    files_sha256: dict[str, str]
    #: discovery-side bound build.sh (identity reference).
    build_script: Path


def _resolve_harness_binding(
    workspace: Path, replay: dict,
) -> tuple[_HarnessBinding | None, str | None]:
    """Resolve the versioned harness binding from the replay manifest.

    Returns ``(binding, None)`` for a well-formed versioned job,
    ``(None, None)`` for a legacy promoted-view job (no harness identity was
    bound), and ``(None, reason)`` when a versioned manifest is present but
    broken (wrong version, escaped path, missing file, hash mismatch).  A broken
    versioned manifest is refused -- never papered over with the old alias.
    """
    version = replay.get("harness_version")
    harness_dir = replay.get("harness_dir")
    files_sha = replay.get("harness_files_sha256")
    if version in (None, -1) and not harness_dir:
        return None, None  # legacy job bound the old promoted view directly

    try:
        version = int(version)
    except (TypeError, ValueError):
        return None, "harness_version must be an integer"
    if not isinstance(files_sha, dict) or not files_sha:
        return None, "a versioned replay job must carry a non-empty harness_files_sha256 manifest"

    root = workspace.resolve()
    snap = Path(str(harness_dir)).resolve()
    try:
        rel = snap.relative_to(root)
    except ValueError:
        return None, f"harness_dir {snap} escapes the discovery workspace {root}"
    parsed = parse_harness_version_dir(rel.name)
    if parsed is None:
        return None, f"harness_dir '{rel}' is not a recognized harness snapshot directory"
    # Legacy ``harness-v{N}`` must match the recorded numeric version exactly.
    # New-style content-addressed snapshots (``harness__{run}__{ep}__{hsha}``)
    # bind the harness by content hash, so the numeric version is informational
    # and may be -1.
    if parsed["style"] == "legacy" and parsed["version"] != version:
        return None, f"harness_dir '{rel}' does not match harness-v{version}"
    if not snap.is_dir():
        return None, f"immutable harness snapshot missing: {snap}"
    build_script = snap / "build.sh"
    if not build_script.is_file():
        return None, f"bound harness snapshot has no build.sh: {snap}"

    for name, expected in files_sha.items():
        p = snap / name
        if not p.is_file():
            return None, f"bound harness snapshot file missing: {name}"
        # Crash manifests bind the full discovery-time per-file SHA-256. The
        # replay check must calculate the full digest as well; comparing a
        # 16-character display prefix against a 64-character manifest value
        # incorrectly rejects an unchanged snapshot.
        if not _hash_prefix_matches(sha256_hex_prefix(p, length=64), expected):
            return None, f"bound harness file '{name}' sha256 mismatch"
    return (
        _HarnessBinding(
            version=version, snapshot_dir=snap, snapshot_rel=rel,
            files_sha256=dict(files_sha), build_script=build_script,
        ),
        None,
    )


def deferred_legacy_verdict(
    vuln_reproduced: bool, fixed_crashed: bool,
) -> tuple[VulnerabilityStatus, str]:
    """Retain the legacy call shape without treating two booleans as proof."""
    return (
        VulnerabilityStatus.UNCERTAIN,
        "Legacy crash flags lack an authorized, hash-bound source/input/build "
        "identity and independent root-cause evidence; submit a candidate "
        "through the formal verifier. "
        f"fault={vuln_reproduced}; fixed_fault={fixed_crashed}; "
        "root_cause=unverified; fix=unverified; course_judge=not_judged",
    )


def deferred_legacy_result(
    *, vulnerability_id: str, task_id: str, fault_kind: str, root_cause_key: str,
) -> VerificationResult:
    """Explain why an old CrashRecord cannot establish a formal verdict."""
    status, rationale = deferred_legacy_verdict(False, False)
    return VerificationResult(
        vulnerability_id=vulnerability_id,
        task_id=task_id,
        status=status,
        confidence=0.0,
        rationale=f"fault={fault_kind}; root_cause={root_cause_key}. {rationale}",
        metadata={
            "verification_deferred": True,
            "failure_classification": "insufficient_replay_identity",
            "fault_reproduced": None,
            "root_cause_supported": None,
            "fix_validated": None,
            "course_judge_status": "not_judged",
        },
    )


class _ProjectBuildRun:
    """One candidate's private build/run callbacks and artifact ledger."""

    def __init__(self, project: dict, replay: dict, runner_factory: RunnerFactory,
                 harness_binding: _HarnessBinding | None = None) -> None:
        self.workspace = Path(project["workspace"]).resolve()
        fixed = project.get("fixed_workspace")
        self.fixed_workspace = Path(fixed).resolve() if fixed else None
        self.binary_name = str(project["binary_name"])
        self.image = str(project.get("image") or DEFAULT_RESEARCH_IMAGE)
        self.replay = replay
        # Versioned jobs rebuild from the hash-bound harness-v{N} snapshot;
        # legacy jobs fall back to the promoted-view build script discovery
        # bound in vuln_sources.
        self.harness_binding = harness_binding
        self.build_script = (
            harness_binding.build_script if harness_binding is not None
            else _bound_build_script(self.workspace, replay)
        )
        self.runner_factory = runner_factory
        self.builds: dict[str, tuple[Path, "ContainerRunner"]] = {}
        self.artifacts: list[dict] = []
        self.failures: list[str] = []

    def _materialize_bound_harness(self, clean: Path) -> None:
        """Map the immutable harness-v{N} snapshot into ``clean/harness``.

        P0-A: the discovery workspace's promoted ``harness/`` view may have been
        re-pointed by a later improvement, so we never trust it. We delete it and
        copy the hash-bound snapshot into place, then re-verify every byte.  The
        fixed variant therefore rebuilds against the SAME harness version as the
        vulnerable variant.
        """
        binding = self.harness_binding
        assert binding is not None  # only called in versioned mode
        snap_in_clean = clean / binding.snapshot_rel
        if not snap_in_clean.is_dir():
            raise ValueError(
                f"bound harness snapshot '{binding.snapshot_rel}' missing from clean copy")
        promoted = clean / "harness"
        if promoted.exists():
            shutil.rmtree(promoted)
        shutil.copytree(snap_in_clean, promoted)
        for name, expected in binding.files_sha256.items():
            p = promoted / name
            if not p.is_file():
                raise ValueError(f"re-materialized harness file missing: {name}")
            if not _hash_prefix_matches(sha256_hex_prefix(p, length=64), expected):
                raise ValueError(f"re-materialized harness file '{name}' sha256 mismatch")

    @staticmethod
    def _copy_tree(source: Path, destination: Path) -> None:
        destination = destination.resolve()

        def ignore(directory: str, names: list[str]) -> list[str]:
            skipped = []
            for name in names:
                item = Path(directory) / name
                if item.is_symlink():
                    raise ValueError(f"symlink is not allowed in replay workspace: {item}")
                # Never recurse into the fresh verification output if its
                # parent happens to be within the discovery workspace.
                resolved = item.resolve()
                if (name in _CLEAN_DIRS or item.suffix.lower() in _BUILT_SUFFIXES
                        or resolved == destination or resolved in destination.parents):
                    skipped.append(name)
            return skipped

        shutil.copytree(source, destination, ignore=ignore)

    def _record(self, path: Path, phase: str, variant: str) -> None:
        if path.is_file():
            self.artifacts.append({
                "path": str(path), "sha256": sha256_hex_prefix(path, length=64),
                "phase": phase, "variant": variant,
            })

    def _failure(self, clean: Path, phase: str, variant: str, message: str) -> None:
        self.failures.append(message)
        try:
            directory = clean / "verification"
            directory.mkdir(parents=True, exist_ok=True)
            path = directory / f"{phase}.error.log"
            path.write_text(message, encoding="utf-8")
            for artifact in directory.glob(f"{phase}.*"):
                self._record(artifact, phase, variant)
        except OSError:
            # The original filesystem/runner failure remains in the result
            # even if the private log directory itself is unavailable.
            pass

    @staticmethod
    def _capture(runner: "ContainerRunner", command: str, log_dir: Path, phase: str,
                 timeout_s: float | None = None) -> tuple[int, str, str]:
        """Keep the inner exit status separate from Docker transport status."""
        log_dir.mkdir(parents=True, exist_ok=True)
        prefix = f"/workspace/verification/{phase}"
        wrapped = (
            f"({command}) > {shlex.quote(prefix + '.stdout.log')} "
            f"2> {shlex.quote(prefix + '.stderr.log')}; "
            "replay_status=$?; "
            f"printf '%s\\n' \"$replay_status\" > {shlex.quote(prefix + '.exit_code')}; "
            "exit 0"
        )
        # Stage C: honour the caller's reserved per-run budget when supplied;
        # never exceed it.  Defaults keep the existing 180s replay / 360s build.
        default_s = 180 if phase == "replay" else 360
        budget_s = default_s if timeout_s is None else min(default_s, float(timeout_s))
        transport = runner.run_shell(wrapped, timeout_s=budget_s)
        if transport.returncode != 0:
            raise RuntimeError(f"container transport failed ({transport.returncode}): {transport.stderr}")
        rc_path = log_dir / f"{phase}.exit_code"
        stdout_path = log_dir / f"{phase}.stdout.log"
        stderr_path = log_dir / f"{phase}.stderr.log"
        if not all(p.is_file() for p in (rc_path, stdout_path, stderr_path)):
            raise RuntimeError("container did not produce complete stdout/stderr/exit-code artifacts")
        raw_rc = rc_path.read_text(encoding="utf-8").strip()
        if not re.fullmatch(r"\d+", raw_rc):
            raise RuntimeError(f"invalid target exit code: {raw_rc!r}")
        return (
            int(raw_rc), stdout_path.read_text(encoding="utf-8", errors="replace"),
            stderr_path.read_text(encoding="utf-8", errors="replace"),
        )

    def compile(
        self, sources: list[Path], output_path: Path,
        *, timeout_s: float | None = None,
    ) -> CompileResult:
        """Copy authorized inputs and run the existing build script afresh."""
        variant = output_path.parent.name
        clean = output_path.parent.resolve() / "workspace"
        try:
            self._copy_tree(self.workspace, clean)
            if variant == "fixed":
                if self.fixed_workspace is None:
                    raise ValueError("no fixed_workspace supplied")
                # The fixed tree never supplies a new harness or build recipe.
                # Compare the same harness against an explicit fixed source tree.
                fixed_src = self.fixed_workspace / "src"
                if not fixed_src.is_dir():
                    fixed_src = self.fixed_workspace
                copied_src = clean / "src"
                if copied_src.exists():
                    # This is a freshly created private copy, never discovery data.
                    if not copied_src.resolve().is_relative_to(clean):
                        raise ValueError("fixed copy escaped the private workspace")
                    shutil.rmtree(copied_src)
                self._copy_tree(fixed_src, copied_src)
                source_root = fixed_src
            else:
                source_root = self.workspace

            hashes = self.replay.get(f"{variant}_sources_sha256", {})
            for source in sources:
                original = source.resolve()
                if variant == "fixed":
                    relative = original.relative_to(source_root)
                    copied = clean / "src" / relative
                else:
                    copied = clean / original.relative_to(self.workspace)
                expected = hashes.get(str(source))
                if not expected or not _hash_prefix_matches(
                    sha256_hex_prefix(copied, length=64), expected,
                ):
                    raise ValueError(f"copied {variant} source identity mismatch: {source}")

            # P0-A: for a versioned job, map the hash-bound harness-v{N} snapshot
            # into the execution view (discarding any drifted promoted view)
            # BEFORE building.  This runs for BOTH the vuln and the fixed variant
            # so the fixed comparison rebuilds against the SAME harness version.
            if self.harness_binding is not None:
                self._materialize_bound_harness(clean)

            if self.build_script is None or not (clean / "harness").is_dir():
                raise ValueError("workspace needs a bound build script and harness directory")
            if self.harness_binding is not None:
                # The executed recipe is the re-materialized (hash-verified)
                # execution view; the discovery-side harness-v{N}/build.sh remains
                # the identity reference recorded on the result metadata.
                executed_relative = Path("harness") / "build.sh"
                clean_script = clean / executed_relative
            else:
                executed_relative = self.build_script.relative_to(self.workspace)
                clean_script = clean / executed_relative
            if not clean_script.is_file():
                raise ValueError("the bound build script is missing from the clean copy")
            runner = self.runner_factory(clean, self.image)
            rc, stdout, stderr = self._capture(
                runner, "sh " + shlex.quote("/workspace/" + executed_relative.as_posix()),
                clean / "verification", "build", timeout_s=timeout_s,
            )
            for path in (clean / "verification").glob("build.*"):
                self._record(path, "build", variant)
            built = clean / "build" / self.binary_name
            if rc != 0 or not built.is_file():
                reason = f"project build exit={rc}; binary_present={built.is_file()}"
                self.failures.append(reason)
                return CompileResult(
                    compiled=False, reason=reason,
                    stderr=stderr + "\n" + stdout,
                )
            output_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(built, output_path)
            self.builds[str(output_path.resolve())] = (clean, runner)
            return CompileResult(
                compiled=True, binary_path=str(output_path),
                engine_version=f"container:{self.image}",
                compile_command_hash=hashlib.sha256(clean_script.read_bytes()).hexdigest()[:16],
                stderr=stderr,
            )
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            self._failure(clean, "build", variant, str(exc))
            return CompileResult(compiled=False, reason=f"project replay build unavailable: {exc}")

    @staticmethod
    def _legal_sample_index(work_dir) -> int | None:
        """Detect a legal-regression run from the ReplayVerifier's work dir.

        The base verifier runs each legal sample in
        ``work/fixed/legal/sample-{idx}/``; the PoV replay runs directly in
        ``work/fixed``.  Returns the sample index, or None for the PoV replay.
        """
        try:
            parts = Path(work_dir).resolve().parts
        except (OSError, ValueError):
            return None
        for i, part in enumerate(parts):
            if part == "legal" and i + 1 < len(parts):
                m = re.fullmatch(r"sample-(\d+)", parts[i + 1])
                if m:
                    return int(m.group(1))
        return None

    def _run_legal_sample(
        self, clean: Path, runner: "ContainerRunner",
        input_path: Path, sample_idx: int, binary: Path,
        timeout_s: float | None = None,
    ) -> RunOutcome:
        """Run ONE identity-bound legal regression sample on the fixed build.

        R3 / P0-D: the sample is copied into the isolated verification view and
        its recorded sha256 is re-checked BEFORE running.  A missing / tampered /
        mismatched sample raises (fail closed -> the fix is never credited).
        Each sample uses its OWN log phase, so the PoV ``replay.*`` log is never
        overwritten.
        """
        identity = self.replay.get("legal_inputs_identity") or []
        if not isinstance(identity, list) or sample_idx >= len(identity):
            raise ValueError(
                f"legal sample {sample_idx} has no identity manifest entry")
        entry = identity[sample_idx]
        expected_sha = str(entry.get("sha256") or "")
        if not expected_sha:
            raise ValueError(
                f"legal sample {sample_idx} identity manifest lacks sha256")
        legal_input_host = (
            clean / "verification" / f"legal-sample-{sample_idx}.input"
        )
        shutil.copy2(input_path, legal_input_host)
        if not _hash_prefix_matches(sha256_hex_prefix(legal_input_host), expected_sha):
            raise ValueError(
                f"legal sample {sample_idx} sha256 mismatch before execution")
        command = (
            _ENV
            + f"mkdir -p /workspace/verification/sample-{sample_idx} && "
            + f"cd /workspace/verification/sample-{sample_idx} && "
            + shlex.quote(f"/workspace/build/{self.binary_name}")
            + f" /workspace/verification/legal-sample-{sample_idx}.input -runs=1"
        )
        phase = f"legal-sample-{sample_idx}"
        rc, stdout, stderr = self._capture(
            runner, command, clean / "verification", phase, timeout_s=timeout_s,
        )
        for path in (clean / "verification").glob(f"{phase}.*"):
            self._record(path, phase, binary.parent.name)
        sample_root = clean / "verification" / f"sample-{sample_idx}"
        produced_files: dict[str, str | None] = {}
        if sample_root.is_dir():
            for path in sorted(sample_root.rglob("*")):
                try:
                    if (not path.is_file() or path.is_symlink()
                            or not path.resolve().is_relative_to(sample_root.resolve())):
                        continue
                    produced_files[path.relative_to(sample_root).as_posix()] = (
                        sha256_hex_prefix(path, length=64))
                except OSError:
                    continue
        return RunOutcome(
            True, False, rc, stderr, stdout,
            produced_files=produced_files,
        )

    def run(self, binary: Path, input_path: Path, work_dir: Path,
            timeout_s: float | None = None) -> RunOutcome:
        """Return the actual target status and complete output, without tail/pipes."""
        try:
            clean, runner = self.builds[str(binary.resolve())]
            built = clean / "build" / self.binary_name
            if sha256_hex_prefix(binary) != sha256_hex_prefix(built):
                raise ValueError("container replay binary identity changed after build")
            # R3 / P0-D: a legal-regression sample run gets its own identity
            # manifest + independent log path; the PoV replay uses the selected
            # raw/minimized digest and the shared ``replay.*`` log.
            sample_idx = self._legal_sample_index(work_dir)
            if sample_idx is not None:
                return self._run_legal_sample(
                    clean, runner, input_path, sample_idx, binary,
                    timeout_s=timeout_s)
            copied_input = clean / "verification" / "replay.input"
            shutil.copy2(input_path, copied_input)
            if not _hash_prefix_matches(
                sha256_hex_prefix(copied_input, length=64),
                str(
                    self.replay.get("replay_input_sha256")
                    or self.replay.get("input_sha256")
                    or ""
                ),
            ):
                raise ValueError("replay input identity changed before execution")
            command = (
                _ENV + shlex.quote(f"/workspace/build/{self.binary_name}")
                + " /workspace/verification/replay.input -runs=1"
            )
            rc, stdout, stderr = self._capture(
                runner, command, clean / "verification", "replay",
                timeout_s=timeout_s)
            for path in (clean / "verification").glob("replay.*"):
                self._record(path, "replay", binary.parent.name)
            # The process completed and produced a real exit status. Verdict
            # classification belongs to ReplayVerifier, including abnormal
            # exits that contain no recognized sanitizer signature.
            return RunOutcome(True, False, rc, stderr, stdout)
        except subprocess.TimeoutExpired as exc:
            if "clean" in locals():
                self._failure(clean, "replay", binary.parent.name, str(exc))
            return RunOutcome(False, True, -1, f"container replay timed out: {exc}")
        except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
            if "clean" in locals():
                self._failure(clean, "replay", binary.parent.name, str(exc))
            return RunOutcome(False, False, -1, f"container replay unavailable: {exc}")


class ProjectReplayVerifier:
    """Select the project container adapter while retaining formal verdict rules."""

    def __init__(
        self,
        fallback: VulnerabilityVerifier | None = None,
        *,
        artifact_root: str | Path | None = None,
        runner_factory: RunnerFactory | None = None,
        work_root: Path | None = None,
        base: VulnerabilityVerifier | None = None,
    ) -> None:
        self._base = base or EvidenceVerifier(
            artifact_root=artifact_root, enforce_artifact_identity=artifact_root is not None,
        )
        self._fallback = fallback or ReplayBackedVerifier(
            base=self._base, replay=ReplayVerifier(work_root=work_root),
            artifact_root=artifact_root,
        )
        self._runner_factory = runner_factory or _default_runner
        self._work_root = work_root

    @staticmethod
    def _unavailable(candidate: VulnerabilityCandidate, reason: str) -> VerificationResult:
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id, task_id=candidate.task_id,
            status=VulnerabilityStatus.UNCERTAIN, confidence=0.0, rationale=reason,
            metadata={"project_replay": True, "failure_classification": "insufficient_replay_identity"},
        )

    async def verify(
        self, candidate: VulnerabilityCandidate, context: VerificationContext,
    ) -> VerificationResult:
        result = await self._verify_project(candidate, context)
        metadata = dict(result.metadata)
        key = "verification_budget_remaining_ms"
        if key not in metadata and "verification_reserve_ms" in context.metadata:
            raw = context.metadata.get("verification_reserve_ms")
            # Identity/authorization rejection happens before any build or run,
            # so retain that reserve. An unmetered fallback is fail-closed.
            if (isinstance(candidate.metadata.get("project_replay"), dict)
                    and metadata.get("failure_classification")
                    == "insufficient_replay_identity"):
                try:
                    remaining = 0 if isinstance(raw, bool) else max(0, int(raw))
                except (TypeError, ValueError):
                    remaining = 0
            else:
                remaining = 0
            metadata[key] = remaining
        return result.model_copy(update={"metadata": metadata})

    async def _verify_project(
        self, candidate: VulnerabilityCandidate, context: VerificationContext,
    ) -> VerificationResult:
        """Verify only explicitly authorized, identity-bound project inputs."""
        project = candidate.metadata.get("project_replay")
        if not isinstance(project, dict):
            return await self._fallback.verify(candidate, context)
        if not (project.get("authorized") is True or candidate.metadata.get("authorized") is True):
            return self._unavailable(candidate, "project replay requires explicit target execution authorization")
        replay = candidate.metadata.get("replay_context")
        if not isinstance(replay, dict) or not replay.get("replay_job_id"):
            return self._unavailable(candidate, "project replay requires build_replay_job identity metadata")
        workspace = Path(str(project.get("workspace") or ""))
        binary = str(project.get("binary_name") or "")
        if not workspace.is_absolute() or not workspace.is_dir() or not _SAFE_BINARY.fullmatch(binary):
            return self._unavailable(candidate, "project replay needs an absolute existing workspace and safe binary_name")
        fixed = project.get("fixed_workspace")
        if fixed and (not Path(str(fixed)).is_absolute() or not Path(str(fixed)).is_dir()):
            return self._unavailable(candidate, "fixed_workspace must identify an existing absolute source tree")
        if replay.get("fixed_sources") and not fixed:
            return self._unavailable(candidate, "fixed_sources were supplied without a fixed_workspace")
        for variant in ("vuln", "fixed"):
            source_list = replay.get(f"{variant}_sources") or []
            hashes = replay.get(f"{variant}_sources_sha256")
            if (variant == "vuln" and not source_list) or (
                source_list and (not isinstance(hashes, dict) or any(not hashes.get(str(p)) for p in source_list))
            ):
                return self._unavailable(candidate, f"missing {variant} source identity manifest")
        if not replay.get("input_sha256") or not replay.get("discovery_run_id"):
            return self._unavailable(candidate, "replay input/discovery identity is missing")
        root = workspace.resolve()
        # P0-A: resolve the bound harness identity.  A versioned job carries
        # harness_version + harness_dir + harness_files_sha256; we select the
        # harness/build by that manifest (version id + file hash + confined
        # path), never by guessing the old promoted-view directory.  A broken
        # versioned manifest is refused outright.
        harness_binding, harness_err = _resolve_harness_binding(root, replay)
        if harness_err:
            return self._unavailable(
                candidate, f"versioned harness binding invalid: {harness_err}")
        # Stage A four-way identity gate.  A crash-manifest-driven job must carry
        # all four bindings -- source snapshot, harness, build, input.  Any
        # missing field downgrades to UNCERTAIN (never CONFIRMED).  Legacy
        # discovery jobs (from_crash_manifest unset) keep the existing R1 harness
        # hash-binding path.
        if replay.get("from_crash_manifest"):
            missing = [
                label for label, value in (
                    ("input_sha256", replay.get("input_sha256")),
                    ("vuln_sources_sha256", replay.get("vuln_sources_sha256")),
                    ("build_id", replay.get("build_id")),
                    ("source_snapshot_id", replay.get("source_snapshot_id")),
                ) if not value
            ]
            if harness_binding is None:
                missing.append("harness_snapshot")
            if missing:
                return self._unavailable(
                    candidate,
                    "stage-A four-way identity incomplete for crash-manifest job: "
                    f"missing {', '.join(missing)}; refusing to confirm without "
                    "source-snapshot/harness/build/input identity",
                )
            build_material = replay.get("build_material")
            if not isinstance(build_material, dict):
                return self._unavailable(
                    candidate,
                    "stage-A build identity incomplete: crash manifest has no build materials",
                )
            build_identity_error = validate_build_identity(
                build_id=str(replay.get("build_id") or ""),
                binary_sha256=str(build_material.get("binary_sha256") or ""),
                harness_sha256=str(build_material.get("harness_sha256") or ""),
                build_log_sha256=str(build_material.get("build_log_sha256") or ""),
                source_snapshot_id=str(replay.get("source_snapshot_id") or ""),
                build_command=str(build_material.get("command") or ""),
            )
            if build_identity_error:
                return self._unavailable(
                    candidate,
                    f"stage-A build identity invalid: {build_identity_error}",
                )
            expected_harness_name = f"{binary}.c"
            if (harness_binding is not None
                    and harness_binding.files_sha256.get(expected_harness_name)
                    != build_material.get("harness_sha256")):
                return self._unavailable(
                    candidate,
                    "stage-A build harness digest is not bound to the expected immutable harness source",
                )
        if harness_binding is not None:
            build_script = harness_binding.build_script
        else:
            # Legacy promoted-view job: keep the original contract.
            source_paths = {Path(str(p)).resolve() for p in replay["vuln_sources"]}
            build_script = _bound_build_script(root, replay)
            if (build_script is None or not any(
                path.is_relative_to(root / "harness") and path != build_script
                for path in source_paths
            )):
                return self._unavailable(candidate, "replay manifest must bind the build script and harness")
        backend = _ProjectBuildRun(project, replay, self._runner_factory,
                                   harness_binding=harness_binding)
        replay_verifier = ReplayVerifier(
            compile_fn=backend.compile, run_fn=backend.run, work_root=self._work_root,
        )
        formal = ReplayBackedVerifier(base=self._base, replay=replay_verifier)
        result = await formal.verify(candidate, context)
        metadata = dict(result.metadata)
        metadata["project_replay"] = {
            "workspace": str(workspace.resolve()), "image": backend.image,
            "binary_name": binary, "independent_build": bool(backend.builds),
            "build_script": str(build_script),
            "harness_version": harness_binding.version if harness_binding else -1,
            "workspaces": [str(clean) for clean, _runner in backend.builds.values()],
            "artifacts": list(backend.artifacts),
            "failures": list(backend.failures),
            "container_path": "/workspace",
        }
        rationale = result.rationale
        if backend.failures:
            rationale += " Project build/run diagnostics: " + "; ".join(backend.failures)
        return result.model_copy(update={"metadata": metadata, "rationale": rationale})
