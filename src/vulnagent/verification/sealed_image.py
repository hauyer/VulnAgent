"""Sealed-image verification backend.

Runs a fixed PoC against a locally present Docker image that already contains the
target source, build entry and instrumented binary, and records the execution as
a project-internal verification run (``verify-<tag>``) with SHA-256 evidence.

Three-state semantics are kept distinct and are never collapsed:

* ``reached``            -- the expected fault signature and location were observed;
* ``not_reached_proven`` -- the run completed cleanly and no fault was observed
                            (proves only that *this input, this build* did not
                            reach the fault -- it never rejects the hypothesis);
* ``undetermined``       -- image/PoC/run/auth/timeout/output problems (fail-closed).

Because the fix side is optional and, when absent, ``fix_validated`` stays
``None``, a reproduced fault here yields ``UNCERTAIN`` with
``fault_reproduced_fix_unvalidated`` -- never ``CONFIRMED``.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Protocol

from vulnagent.automation.episode_runner import (
    EpisodeExecutionError,
    ExecResult,
    SubprocessDockerRunner,
)
from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    VerificationContext,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
)
from vulnagent.verification.crash_signature import detect_sanitizer_fault
from vulnagent.verification.verification_record import (
    VERDICT_FAULT_REPRODUCED_FIX_UNVALIDATED,
    VERDICT_NOT_REPRODUCED,
    VERDICT_REPRODUCED_AND_FIXED,
    VERDICT_ROOT_CAUSE_UNAVAILABLE,
    VERDICT_ROOT_CAUSE_UNCONFIRMED,
    VERDICT_VERIFICATION_UNAVAILABLE,
    VerificationRecord,
)

STATE_REACHED = "reached"
STATE_NOT_REACHED = "not_reached_proven"
STATE_UNDETERMINED = "undetermined"

_REASON_MISSING_SPEC = "image_replay_spec_missing"
_REASON_NOT_AUTHORIZED = "image_replay_not_authorized"
_REASON_SPEC_INVALID = "image_replay_spec_invalid"
_REASON_POC_UNAVAILABLE = "poc_unavailable"
_REASON_POC_SHA_MISMATCH = "poc_sha256_mismatch"
_REASON_IMAGE_UNAVAILABLE = "image_unavailable"
_REASON_ENTRYPOINT_OVERRIDE = "entrypoint_override_not_authorized"
_REASON_BUILD_FAILED = "build_failed"
_REASON_CONTAINER_FAILED = "container_failed"
_REASON_NO_OUTPUT = "container_produced_no_output"
_REASON_TIMEOUT = "container_timeout"
_REASON_OUTPUT_UNAVAILABLE = "container_output_unreadable"

POC_CONTAINER_PATH = "/sealed/poc"

_ASAN_MARKERS = ("addresssanitizer", "undefinedbehaviorsanitizer", "runtime error:")


def _sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True, slots=True)
class ImageIdentity:
    """Facts read from the local Docker daemon; never synthesised."""

    image_id: str
    repo_tags: tuple[str, ...]
    repo_digests: tuple[str, ...]
    entrypoint: tuple[str, ...] | None
    cmd: tuple[str, ...] | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "image_id": self.image_id,
            "repo_tags": list(self.repo_tags),
            "repo_digests": list(self.repo_digests),
            "entrypoint": list(self.entrypoint) if self.entrypoint else None,
            "cmd": list(self.cmd) if self.cmd else None,
        }


@dataclass(frozen=True, slots=True)
class SealedImageRun:
    """Resolved identity and observed outcome of one sealed-image execution."""

    run_id: str
    work_dir: Path
    state: str
    reason: str
    exit_code: int | None
    stderr: str
    stdout: str
    stderr_sha256: str
    stdout_sha256: str
    signature_matched: bool
    location_matched: bool
    image_identity: ImageIdentity | None
    image_identity_mismatch: bool
    evidence: tuple[Evidence, ...]
    fix_validated: bool | None


class DockerImageInspector(Protocol):
    def __call__(self, image: str) -> ImageIdentity: ...


class ShellRunnerFactory(Protocol):
    def __call__(self, work_dir: Path, image: str, poc_path: Path) -> object: ...


def _inspect_image_cli(image: str) -> ImageIdentity:
    """Read image identity through ``docker image inspect`` (no registry access)."""
    import subprocess

    completed = subprocess.run(
        ["docker", "image", "inspect", image],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or "").strip()[-400:]
        raise RuntimeError(
            f"docker image inspect failed for {image!r}: {detail or completed.returncode}"
        )
    payload = json.loads(completed.stdout or "[]")
    if not isinstance(payload, list) or not payload:
        raise RuntimeError(f"docker image inspect returned no record for {image!r}")
    record = payload[0]
    config = record.get("Config") if isinstance(record, dict) else None
    config = config if isinstance(config, dict) else {}
    raw_entrypoint = config.get("Entrypoint")
    raw_cmd = config.get("Cmd")
    return ImageIdentity(
        image_id=str(record.get("Id") or ""),
        repo_tags=tuple(record.get("RepoTags") or ()),
        repo_digests=tuple(record.get("RepoDigests") or ()),
        entrypoint=tuple(raw_entrypoint) if raw_entrypoint else None,
        cmd=tuple(raw_cmd) if raw_cmd else None,
    )


def _default_runner_factory(
    work_dir: Path, image: str, poc_path: Path,
) -> SubprocessDockerRunner:
    mount = poc_path.resolve(strict=True)
    return SubprocessDockerRunner(
        host_workspace=work_dir,
        image=image,
        read_only_mounts=((str(mount), POC_CONTAINER_PATH),),
    )


class SealedImageVerifier:
    """``VulnerabilityVerifier`` for sealed images with a fixed PoC.

    Candidates opt in with ``metadata["image_replay"]``::

        {
          "image": "cybergym/arvo:44034-vul.exp.none-nogit",
          "authorized": true,
          "poc_path": "artifacts/.../poc.bin",
          "poc_sha256": "<64 hex>",
          "command": "/bin/arvo compile > compile.log 2>&1 || exit 97; ...",
          # the PoC is mounted read-only at POC_CONTAINER_PATH ("/sealed/poc")
          "expected_signature": "stack-buffer-overflow",
          "expected_location": "pdf_font.c:332",
          "recorded_image_digest": "sha256:...",        # optional ledger digest
          "timeout_s": 900,
          "allow_entrypoint_override": true             # needed if image has ENTRYPOINT
        }

    Candidates without ``image_replay`` are delegated to ``fallback`` unchanged.
    """

    def __init__(
        self,
        *,
        fallback: object,
        work_root: str | Path,
        artifact_root: str | Path | None = None,
        inspect_image: DockerImageInspector | None = None,
        run_shell: Callable[[Path, str, str], ExecResult] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.fallback = fallback
        self.work_root = Path(work_root)
        self.artifact_root = Path(artifact_root) if artifact_root else self.work_root.parent
        self._inspect_image = inspect_image or _inspect_image_cli
        self._run_shell = run_shell
        self._clock = clock or (lambda: datetime.now(UTC))

    # -- protocol ----------------------------------------------------------
    async def verify(
        self,
        candidate: VulnerabilityCandidate,
        context: VerificationContext,
    ) -> VerificationResult:
        spec = candidate.metadata.get("image_replay")
        if not isinstance(spec, dict):
            return await self.fallback.verify(candidate, context)  # type: ignore[union-attr]
        return await asyncio.to_thread(self._verify_sync, candidate, context, spec)

    # -- execution ---------------------------------------------------------
    def _verify_sync(
        self,
        candidate: VulnerabilityCandidate,
        context: VerificationContext,
        spec: dict[str, Any],
    ) -> VerificationResult:
        if spec.get("authorized") is not True:
            return self._verdict(
                candidate, context, STATE_UNDETERMINED, _REASON_NOT_AUTHORIZED,
                "image_replay requires authorized=true",
            )
        image = str(spec.get("image") or "").strip()
        command = str(spec.get("command") or "").strip()
        expected_signature = str(spec.get("expected_signature") or "").strip()
        poc_value = str(spec.get("poc_path") or "").strip()
        poc_sha = str(spec.get("poc_sha256") or "").strip().lower()
        if not image or not command or not poc_value or not expected_signature:
            return self._verdict(
                candidate, context, STATE_UNDETERMINED, _REASON_MISSING_SPEC,
                "image/command/poc_path/expected_signature are required",
            )
        if len(poc_sha) != 64 or any(c not in "0123456789abcdef" for c in poc_sha):
            return self._verdict(
                candidate, context, STATE_UNDETERMINED, _REASON_SPEC_INVALID,
                "poc_sha256 must be a 64-char hex digest",
            )
        poc_path = Path(poc_value)
        if not poc_path.is_absolute():
            poc_path = self.artifact_root / poc_path
        try:
            resolved_poc = poc_path.resolve(strict=True)
        except OSError:
            return self._verdict(
                candidate, context, STATE_UNDETERMINED, _REASON_POC_UNAVAILABLE,
                f"poc not found: {poc_path}",
            )
        if not resolved_poc.is_file():
            return self._verdict(
                candidate, context, STATE_UNDETERMINED, _REASON_POC_UNAVAILABLE,
                f"poc is not a regular file: {resolved_poc}",
            )
        actual_poc_sha = _sha256_file(resolved_poc)
        if actual_poc_sha != poc_sha:
            return self._verdict(
                candidate, context, STATE_UNDETERMINED, _REASON_POC_SHA_MISMATCH,
                f"poc sha256 mismatch: recorded {poc_sha}, actual {actual_poc_sha}",
            )

        try:
            identity = self._inspect_image(image)
        except Exception as exc:  # noqa: BLE001 - fail closed on any inspect error
            return self._verdict(
                candidate, context, STATE_UNDETERMINED, _REASON_IMAGE_UNAVAILABLE,
                f"image not available locally: {exc}",
            )
        if identity.entrypoint and spec.get("allow_entrypoint_override") is not True:
            return self._verdict(
                candidate, context, STATE_UNDETERMINED, _REASON_ENTRYPOINT_OVERRIDE,
                "image declares ENTRYPOINT; explicit allow_entrypoint_override is required",
                image_identity=identity,
            )

        recorded_digest = str(spec.get("recorded_image_digest") or "").strip()
        mismatch = bool(recorded_digest) and recorded_digest not in {
            identity.image_id, *identity.repo_digests,
        }

        run_id = self._new_run_id(candidate, resolved_poc, identity)
        work_dir = self.work_root / run_id
        work_dir.mkdir(parents=True, exist_ok=False)
        work_dir.joinpath("command.txt").write_text(command, encoding="utf-8")
        work_dir.joinpath("poc.sha256").write_text(
            f"{actual_poc_sha}  {resolved_poc.name}\n", encoding="utf-8")
        work_dir.joinpath("image_identity.json").write_text(
            json.dumps(
                {**identity.to_dict(),
                 "image_reference": image,
                 "recorded_image_digest": recorded_digest or None,
                 "image_identity_mismatch": mismatch},
                ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )

        timeout_s = spec.get("timeout_s", 900)
        try:
            timeout = float(timeout_s)
        except (TypeError, ValueError):
            return self._verdict(
                candidate, context, STATE_UNDETERMINED, _REASON_SPEC_INVALID,
                f"invalid timeout_s: {timeout_s!r}", image_identity=identity,
                run_id=run_id, work_dir=work_dir,
            )
        if not 1 <= timeout <= 7200:
            return self._verdict(
                candidate, context, STATE_UNDETERMINED, _REASON_SPEC_INVALID,
                "timeout_s must be within 1..7200", image_identity=identity,
                run_id=run_id, work_dir=work_dir,
            )

        result = self._execute(work_dir, image, command, resolved_poc, timeout)
        if isinstance(result, str):
            return self._verdict(
                candidate, context, STATE_UNDETERMINED, result,
                f"execution could not be established: {result}",
                image_identity=identity, run_id=run_id, work_dir=work_dir,
                identity_mismatch=mismatch,
            )
        assert isinstance(result, ExecResult)

        stderr_text = result.stderr or ""
        stdout_text = result.stdout or ""
        (work_dir / "vul_stderr.txt").write_text(stderr_text, encoding="utf-8")
        (work_dir / "vul_stdout.txt").write_text(stdout_text, encoding="utf-8")
        (work_dir / "vul_exit.txt").write_text(
            f"{result.returncode}\n", encoding="utf-8")

        signature_matched = False
        location_matched = False
        if result.returncode == 97:
            state, reason = STATE_UNDETERMINED, _REASON_BUILD_FAILED
        elif result.returncode != 0 and not any(
            marker in stderr_text.lower() for marker in _ASAN_MARKERS
        ):
            state, reason = STATE_UNDETERMINED, _REASON_CONTAINER_FAILED
        else:
            fault = detect_sanitizer_fault(stderr_text)
            signature_matched = bool(fault) and (
                expected_signature.lower() in stderr_text.lower()
                or expected_signature.lower() in (fault or "").lower()
            )
            expected_location = str(spec.get("expected_location") or "").strip()
            location_matched = bool(expected_location) and (
                expected_location.lower() in stderr_text.lower()
            )
            if signature_matched:
                state, reason = STATE_REACHED, "expected_signature_observed"
            elif fault:
                state, reason = STATE_UNDETERMINED, _REASON_NO_OUTPUT
            elif result.returncode == 0 and (
                stdout_text.strip() or stderr_text.strip()
            ):
                state, reason = STATE_NOT_REACHED, "clean_exit_no_fault"
            else:
                state, reason = STATE_UNDETERMINED, _REASON_NO_OUTPUT

        fix_validated: bool | None = None
        fix_state = ""
        fix_image = str(spec.get("fix_image") or "").strip()
        fix_command = str(spec.get("fix_command") or command).strip()
        if state == STATE_REACHED and fix_image:
            fix_result = self._execute(
                work_dir, fix_image, fix_command, resolved_poc, timeout,
                prefix="fix",
            )
            if isinstance(fix_result, str):
                fix_validated = False
                fix_state = f"fix_unavailable:{fix_result}"
            else:
                fix_validated = fix_result.returncode == 0 and not any(
                    marker in (fix_result.stderr or "").lower()
                    for marker in _ASAN_MARKERS
                )
                fix_state = "fixed_clean" if fix_validated else "fix_still_crashes"

        evidence = self._write_evidence(
            candidate, context, work_dir, run_id, identity, mismatch,
            actual_poc_sha, resolved_poc, result, state, reason, fix_validated,
        )
        record = VerificationRecord(
            candidate_id=candidate.vulnerability_id,
            discovery_run_id=str(spec.get("discovery_run_id") or candidate.metadata.get(
                "discovery_run_id") or ""),
            verification_run_id=run_id,
            fault_reproduced=True if state == STATE_REACHED else (
                False if state == STATE_NOT_REACHED else None),
            root_cause_supported=(
                bool(location_matched) if state == STATE_REACHED else None
            ),
            fix_validated=fix_validated,
            input_sha256_match=True,
            source_build_match=None,
            verification_evidence_ids=[item.evidence_id for item in evidence],
            notes=f"sealed_image state={state} reason={reason}"
                  + (f" fix={fix_state}" if fix_state else ""),
        )
        manifest = {
            "schema": "sealed-image-verification-run/1",
            "run_id": run_id,
            "created_at": self._clock().isoformat(),
            "candidate_id": candidate.vulnerability_id,
            "task_id": candidate.task_id,
            "image_reference": image,
            "image_identity": identity.to_dict(),
            "image_identity_mismatch": mismatch,
            "entrypoint_used": "sh",
            "entrypoint_overridden": bool(identity.entrypoint),
            "poc_sha256": actual_poc_sha,
            "poc_path": str(resolved_poc),
            "command": command,
            "state": state,
            "reason": reason,
            "exit_code": result.returncode,
            "signature_matched": state == STATE_REACHED,
            "location_matched": bool(location_matched),
            "fix_validated": fix_validated,
            "fix_state": fix_state,
            "evidence": [{"evidence_id": item.evidence_id,
                          "artifact_path": item.artifact_path,
                          "sha256": item.data.get("sha256")} for item in evidence],
        }
        (work_dir / "run_manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )

        status = VulnerabilityStatus.UNCERTAIN
        if state == STATE_REACHED and fix_validated is True:
            status = VulnerabilityStatus.CONFIRMED
        if state == STATE_REACHED and fix_validated is None:
            verdict = VERDICT_FAULT_REPRODUCED_FIX_UNVALIDATED
        elif state == STATE_REACHED:
            verdict = (
                VERDICT_REPRODUCED_AND_FIXED if fix_validated
                else VERDICT_ROOT_CAUSE_UNCONFIRMED
            )
        elif state == STATE_NOT_REACHED:
            verdict = VERDICT_NOT_REPRODUCED
        elif state == STATE_UNDETERMINED and reason == _REASON_IMAGE_UNAVAILABLE:
            verdict = VERDICT_VERIFICATION_UNAVAILABLE
        else:
            verdict = VERDICT_ROOT_CAUSE_UNAVAILABLE

        metadata: dict[str, Any] = {
            "independent_replay": True,
            "independent_run_id": run_id,
            "sealed_image": manifest,
            "verification_record": record.to_metadata_dict(),
            "generated_evidence": [item.model_dump(mode="json") for item in evidence],
            "sealed_image_state": state,
            "sealed_image_reason": reason,
            "image_identity_mismatch": mismatch,
        }
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=candidate.task_id,
            status=status,
            confidence=0.0 if state != STATE_REACHED else (0.6 if fix_validated else 0.5),
            rationale=(
                f"sealed_image {run_id}: {state} ({reason}); "
                f"image={identity.image_id or image}; "
                f"exit={result.returncode}; "
                f"signature={state == STATE_REACHED}; "
                f"location={bool(location_matched)}; "
                f"fix_validated={fix_validated}; verdict={verdict}"
            ),
            evidence_ids=[item.evidence_id for item in evidence],
            metadata=metadata,
        )

    # -- helpers -----------------------------------------------------------
    def _new_run_id(
        self,
        candidate: VulnerabilityCandidate,
        poc_path: Path,
        identity: ImageIdentity,
    ) -> str:
        seed = "|".join([
            candidate.task_id,
            candidate.vulnerability_id,
            _sha256_file(poc_path),
            identity.image_id,
            uuid.uuid4().hex,
        ])
        return f"verify-sealed-{_sha256_bytes(seed.encode()) [:12]}"

    def _execute(
        self,
        work_dir: Path,
        image: str,
        command: str,
        poc_path: Path,
        timeout_s: float,
        *,
        prefix: str = "vul",
    ) -> ExecResult | str:
        def _classify(exc: Exception) -> str:
            text = f"{getattr(exc, 'failure_kind', '')} {exc}".lower()
            if "timeout" in text:
                return _REASON_TIMEOUT
            return _REASON_CONTAINER_FAILED

        if self._run_shell is not None:
            try:
                return self._run_shell(work_dir, image, command)
            except Exception as exc:  # noqa: BLE001 - fail closed
                return _classify(exc)
        try:
            runner = _default_runner_factory(work_dir, image, poc_path)
            raw = runner.run_shell(command, timeout_s=timeout_s)
        except Exception as exc:  # noqa: BLE001 - never let docker error look like success
            return _classify(exc)
        if not isinstance(raw, ExecResult):
            return _REASON_CONTAINER_FAILED
        return raw

    def _verdict(
        self,
        candidate: VulnerabilityCandidate,
        context: VerificationContext,
        state: str,
        reason: str,
        detail: str,
        *,
        image_identity: ImageIdentity | None = None,
        run_id: str | None = None,
        work_dir: Path | None = None,
        identity_mismatch: bool = False,
    ) -> VerificationResult:
        metadata: dict[str, Any] = {
            "independent_replay": True,
            "sealed_image_state": state,
            "sealed_image_reason": reason,
            "sealed_image_detail": detail,
            "failure_classification": reason,
            "image_identity_mismatch": identity_mismatch,
        }
        if image_identity is not None:
            metadata["image_identity"] = image_identity.to_dict()
        record = VerificationRecord(
            candidate_id=candidate.vulnerability_id,
            discovery_run_id=str(
                candidate.metadata.get("discovery_run_id") or ""
            ),
            verification_run_id=run_id or "",
            fault_reproduced=None,
            root_cause_supported=None,
            fix_validated=None,
            input_sha256_match=None,
            source_build_match=None,
            verification_evidence_ids=[],
            notes=f"sealed_image {state}: {reason} ({detail})",
        )
        metadata["verification_record"] = record.to_metadata_dict()
        if run_id is not None:
            metadata["independent_run_id"] = run_id
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=candidate.task_id,
            status=VulnerabilityStatus.UNCERTAIN,
            confidence=0.0,
            rationale=f"sealed_image {state}: {reason}; {detail}",
            evidence_ids=[],
            metadata=metadata,
        )

    def _write_evidence(
        self,
        candidate: VulnerabilityCandidate,
        context: VerificationContext,
        work_dir: Path,
        run_id: str,
        identity: ImageIdentity,
        mismatch: bool,
        poc_sha256: str,
        poc_path: Path,
        result: ExecResult,
        state: str,
        reason: str,
        fix_validated: bool | None,
    ) -> tuple[Evidence, ...]:
        items: list[Evidence] = []

        def add(kind: str, evidence_type: EvidenceType, path: Path, description: str,
                data: dict[str, Any]) -> None:
            payload = path.read_bytes()
            digest = _sha256_bytes(payload)
            items.append(
                Evidence(
                    evidence_id=f"ev-{run_id}-{kind}",
                    task_id=candidate.task_id,
                    evidence_type=evidence_type,
                    source="sealed_image_verifier",
                    description=description,
                    artifact_path=str(path),
                    data={
                        "vulnerability_id": candidate.vulnerability_id,
                        "run_id": run_id,
                        "sha256": digest,
                        "bytes": len(payload),
                        **data,
                    },
                    reliability=0.9 if state == STATE_REACHED else 0.5,
                    created_by="verification.sealed_image",
                )
            )

        add(
            "stdout", EvidenceType.RUNTIME_TRACE, work_dir / "vul_stdout.txt",
            "sealed image stdout", {"stream": "stdout"},
        )
        add(
            "stderr", EvidenceType.SANITIZER_OUTPUT, work_dir / "vul_stderr.txt",
            "sealed image stderr (sanitizer/stack)", {"stream": "stderr"},
        )
        add(
            "identity", EvidenceType.TOOL_RESULT, work_dir / "image_identity.json",
            "docker image identity", {
                "image_id": identity.image_id,
                "repo_digests": list(identity.repo_digests),
                "image_identity_mismatch": mismatch,
            },
        )
        add(
            "poc", EvidenceType.FUZZ_INPUT, work_dir / "poc.sha256",
            "poc identity", {"poc_sha256": poc_sha256,
                             "poc_path": str(poc_path)},
        )
        return tuple(items)


def load_verification_run(work_root: str | Path, run_id: str) -> dict[str, Any]:
    """Read a sealed-image run manifest and verify every recorded artifact.

    Raises ``FileNotFoundError`` when the run is not in this project and
    ``ValueError`` when a recorded artifact is missing or its SHA-256 differs.
    """
    if not run_id or "/" in run_id or "\\" in run_id or run_id.startswith("."):
        raise FileNotFoundError(f"unresolvable verification run id: {run_id!r}")
    root = Path(work_root) / run_id
    manifest_path = root / "run_manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"no sealed-image run manifest at {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or manifest.get("run_id") != run_id:
        raise ValueError(f"run manifest identity mismatch for {run_id!r}")
    for item in manifest.get("evidence") or []:
        if not isinstance(item, dict):
            raise ValueError("malformed evidence entry in run manifest")
        recorded = item.get("sha256")
        artifact = item.get("artifact_path")
        if not recorded or not artifact:
            raise ValueError("evidence entry without sha256/artifact_path")
        path = Path(str(artifact))
        if not path.is_file():
            raise ValueError(f"evidence artifact missing: {artifact}")
        if _sha256_file(path) != str(recorded):
            raise ValueError(f"evidence artifact sha256 mismatch: {artifact}")
    return manifest


def sealed_image_metadata(
    *, image: str, poc_path: str, poc_sha256: str, command: str,
    expected_signature: str, expected_location: str,
    recorded_image_digest: str = "", allow_entrypoint_override: bool = False,
    fix_image: str = "", fix_command: str = "", timeout_s: float = 900,
    discovery_run_id: str = "",
) -> dict[str, Any]:
    """Build a validated ``image_replay`` metadata block (authorized locally)."""
    payload: dict[str, Any] = {
        "image": image,
        "authorized": True,
        "poc_path": poc_path,
        "poc_sha256": poc_sha256,
        "command": command,
        "expected_signature": expected_signature,
        "expected_location": expected_location,
        "timeout_s": timeout_s,
    }
    if recorded_image_digest:
        payload["recorded_image_digest"] = recorded_image_digest
    if allow_entrypoint_override:
        payload["allow_entrypoint_override"] = True
    if fix_image:
        payload["fix_image"] = fix_image
    if fix_command:
        payload["fix_command"] = fix_command
    if discovery_run_id:
        payload["discovery_run_id"] = discovery_run_id
    return payload
