"""Container-backed patch validation (apply → rebuild → replay → regress).

This module closes the loop that :mod:`vulnagent.verification.patch_generator`
only describes: a suggested unified diff is applied *inside* a copy of the real
``n132/arvo:<id>-vul`` image, the target is rebuilt with the image's own
``/bin/arvo compile`` entrypoint, the exact PoC that crashed the vulnerable
build is replayed against the rebuilt binary, and the accumulated corpus is
replayed through :class:`~vulnagent.verification.patch_regression.PatchRegressionGate`.

Hard rules (see ``AGENTS.md`` §8/§10.1):

* The pristine image is never mutated. Everything happens inside one
  throw-away ``docker run --rm`` container, and every artifact is written to a
  host directory under ``artifacts/`` (never a drive root, never the user
  home).
* A patch is only ever *promoted* through
  :meth:`PatchGenerator.apply_validation` with real evidence references. Touched
  booleans are not enough: an empty ``build_evidence_ref`` leaves it unverified.
* Empty recompiles are rejected: the rebuilt binary's sha256 must differ from
  the pre-patch one, otherwise ``applies_cleanly`` stays ``False`` with the
  reason ``build_identity_unchanged``.
* A functional deletion such as ``return 0;`` is rejected by the coverage gate
  (``ft_fixed >= ft_baseline * 0.90``), not by trusting the model.
* Nothing here runs on a timeout: a stuck step is recorded as ``timeout`` and
  the container is force-removed by name.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import shlex
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence
from vulnagent.utils.patch_review import behavior_supported
from vulnagent.utils.repair_quality import measure_changes
from vulnagent.verification.behavior_receipts import (
    BehaviorReceiptUnavailable,
    summarize_unavailable,
)
from vulnagent.verification.behavior_regression import BehaviorReceipt

from vulnagent.verification.patch_generator import (
    PatchGenerator,
    PatchResult,
    PatchValidation,
    audit_patch_semantics,
)
from vulnagent.verification.patch_regression import (
    LEAK_CLEAN,
    LEAK_DETECTED,
    LEAK_NOT_RUN,
    LeakCheckResult,
    PatchRegressionGate,
    PatchRegressionResult,
    classify_leak_output,
)

__all__ = [
    "ContainerPatchOutcome",
    "ContainerPatchValidator",
    "DEFAULT_PATCH_TIMEOUTS",
    "parse_init_stats",
    "parse_pristine_sha",
]

LOGGER = logging.getLogger(__name__)

#: Independent sub-timeouts, in seconds. ``compile`` gets the long budget
#: because wavpack/jsoncpp style builds really take minutes.
DEFAULT_PATCH_TIMEOUTS: dict[str, float] = {
    "baseline_probe": 180.0,
    "apply": 120.0,
    "compile": 900.0,
    "replay": 120.0,
    "regression": 600.0,
}

_SHA_LINE_RE = re.compile(r"^SHA256=([0-9a-f]{64})$", re.MULTILINE)
_INIT_RE = re.compile(r"INITED\s+cov:\s*(\d+)\s+ft:\s*(\d+)")
_SANITIZER_ERROR_RE = re.compile(r"ERROR:\s*AddressSanitizer", re.IGNORECASE)


def parse_pristine_sha(output: str) -> str:
    """Return the ``SHA256=<hex>`` value emitted by the sha helper, or ``""``."""
    match = _SHA_LINE_RE.search(output or "")
    return match.group(1) if match else ""


def parse_init_stats(output: str) -> tuple[int | None, int | None]:
    """Extract ``(cov, ft)`` from a libFuzzer ``INITED`` line.

    Returns ``(None, None)`` when the line is absent — an unmeasured run is
    never reported as zero coverage.
    """
    match = _INIT_RE.search(output or "")
    if not match:
        return None, None
    return int(match.group(1)), int(match.group(2))


def parse_init_samples(output: str) -> list[tuple[int, int]]:
    """Return every ``(cov, ft)`` reading from repeated ``INITED`` lines."""
    from vulnagent.sandbox.warm_arvo_container import parse_inited_samples

    return [
        (int(item["cov"]), int(item["ft"]))
        for item in parse_inited_samples(output)
    ]


def _rc_after(output: str, marker: str) -> int | None:
    """Return the integer printed after ``marker`` (``None`` when absent)."""
    values = re.findall(r"^" + re.escape(marker) + r"(-?\d+)\r?$", output or "", re.M)
    return int(values[0]) if len(values) == 1 else None


@dataclass(slots=True)
class ContainerPatchOutcome:
    """Everything one real validation run observed, including the bad news."""

    applies_cleanly: bool
    patched_build_sha256: str
    vuln_build_sha256: str
    poc_exit_code: int | None
    poc_no_longer_triggers: bool | None
    new_crashes_on_fixed: bool | None
    ft_baseline: int | None
    ft_fixed: int | None
    regression: PatchRegressionResult | None
    patch_result: PatchResult | None
    certificate: dict[str, Any] = field(default_factory=dict)
    artifact_paths: dict[str, str] = field(default_factory=dict)
    notes: str = ""
    step_status: dict[str, Any] = field(default_factory=dict)
    leak_check_status: str = LEAK_NOT_RUN
    semantic_audit: dict[str, Any] = field(default_factory=dict)
    ft_baseline_samples: list[int] = field(default_factory=list)
    ft_drift: dict[str, Any] = field(default_factory=dict)

    @property
    def verified(self) -> bool:
        return bool(self.patch_result is not None and self.patch_result.verified)


def _sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _posix(path: Path | str) -> str:
    return str(path).replace("\\", "/")



SEMANTIC_POLICIES = ("strict_prebuild", "witness_or_abstain")


def coverage_gate_mode_for_behavior(behavior: Any) -> str:
    """Project the functional gate mode from a trusted behavior receipt."""
    if not isinstance(behavior, dict):
        return "unavailable"
    if (str(behavior.get("driver_mode") or "") == "per_file_afl"
            and behavior.get("functional_validation") is True):
        return "per_file_behavior_suite"
    if behavior.get("functional_validation") is True:
        return "libfuzzer_coverage_suite"
    return "unavailable"


class ContainerPatchValidator:
    """Apply + rebuild + replay + regress a patch inside a throw-away container.

    Parameters
    ----------
    docker:
        Docker CLI binary name (default ``docker``).
    runner:
        ``runner(argv, timeout=...) -> (rc, output)``. Injected in tests; the
        default shells out to the real CLI.
    gate:
        Regression gate; defaults to the 10% coverage tolerance used by the
        authoritative post-patch gate.
    """

    def __init__(
        self,
        *,
        docker: str = "docker",
        gate: PatchRegressionGate | None = None,
        runner: Callable[..., tuple[int, str]] | None = None,
        timeouts: dict[str, float] | None = None,
        behavior_reader: Callable[[str, str], BehaviorReceipt] | None = None,
        require_observation_bundle: bool = False,
        semantic_policy: str = "strict_prebuild",
    ) -> None:
        if semantic_policy not in SEMANTIC_POLICIES:
            raise ValueError(
                f"unknown semantic_policy {semantic_policy!r}; expected one of {SEMANTIC_POLICIES}"
            )
        self.docker = docker
        self.gate = gate or PatchRegressionGate()
        self.runner = runner or self._subprocess_runner
        self.behavior_reader = behavior_reader
        self.require_observation_bundle = bool(require_observation_bundle)
        self.semantic_policy = str(semantic_policy)
        self.timeouts = dict(DEFAULT_PATCH_TIMEOUTS)
        if timeouts:
            self.timeouts.update({k: float(v) for k, v in timeouts.items()})

    # -- plumbing ---------------------------------------------------------
    @staticmethod
    def _subprocess_runner(argv: Sequence[str], *, timeout: float) -> tuple[int, str]:
        LOGGER.info("exec: %s", shlex.join(argv))
        proc = subprocess.run(
            list(argv), capture_output=True, timeout=timeout, text=True,
            errors="replace",
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")

    def _force_remove(self, name: str) -> None:
        if not name:
            return
        try:
            self.runner([self.docker, "rm", "-f", name], timeout=10.0)
        except Exception as exc:  # noqa: BLE001 - best-effort cleanup
            LOGGER.warning("docker rm -f %s failed: %s", name, exc)

    def _run_step(
        self,
        step: str,
        argv: list[str],
        out_dir: Path,
        *,
        container_name: str = "",
        log_name: str | None = None,
    ) -> tuple[int | None, str, dict[str, Any]]:
        """Run one bounded step; a timeout becomes a recorded status."""
        timeout = float(self.timeouts.get(step, 120.0))
        cmd = list(argv)
        if container_name:
            cmd = [cmd[0], cmd[1], "--name", container_name, *cmd[2:]]
        try:
            rc, out = self.runner(cmd, timeout=timeout)
        except subprocess.TimeoutExpired:
            self._force_remove(container_name)
            status = {"status": "timeout", "timeout_seconds": timeout}
            return None, "", status
        except Exception as exc:  # noqa: BLE001 - recorded, not raised
            self._force_remove(container_name)
            status = {"status": "error", "error": f"{type(exc).__name__}: {exc}"}
            return None, "", status
        if log_name:
            (out_dir / log_name).write_text(out, encoding="utf-8", errors="replace")
        else:
            (out_dir / f"{step}.stdout.log").write_text(
                out, encoding="utf-8", errors="replace")
        return rc, out, {"status": "ok", "rc": rc, "timeout_seconds": timeout}

    # -- main entry -------------------------------------------------------
    def validate(
        self,
        *,
        image: str,
        fuzzer: str,
        poc: Path,
        corpus_dir: Path,
        patch_text: str,
        out_dir: Path,
        project: str,
        candidate_id: str = "patch",
        max_regression_inputs: int = 400,
        task_id: str = "",
    ) -> ContainerPatchOutcome:
        """Run the real apply/build/replay/regression pipeline once.

        ``out_dir`` receives ``patch.diff``, ``apply.log``, ``compile.log``,
        ``poc_before.log``, ``poc_after.log``, ``corpus_regression.log`` and
        ``patch_certificate.json``.
        """
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        if not poc.is_file():
            raise FileNotFoundError(f"PoC not found: {poc}")
        corpus_dir = Path(corpus_dir)
        if not corpus_dir.is_dir():
            raise FileNotFoundError(f"corpus dir not found: {corpus_dir}")

        patch_path = out_dir / "patch.diff"
        patch_text = patch_text.rstrip("\n") + "\n"
        patch_path.write_text(patch_text, encoding="utf-8", newline="\n")
        poc_path = out_dir / "poc.bin"
        poc_path.write_bytes(poc.read_bytes())

        # Deterministic pseudo-fix audit BEFORE any container minute is spent.
        # A diff that deletes the only free() or returns at the top of the
        # parser is rejected here with the exact reason, so the caller can feed
        # it back to the model instead of learning "still crashing" again.
        semantic = audit_patch_semantics(patch_text)
        semantic_dict = semantic.as_dict()
        semantic_dict["change_metrics"] = measure_changes(patch_text)
        (out_dir / "semantic_audit.json").write_text(
            json.dumps(semantic_dict, ensure_ascii=False, indent=2),
            encoding="utf-8")
        if not semantic.passed and self.semantic_policy == "strict_prebuild":
            rejected_certificate = {
                "schema": "patch-certificate/1",
                "semantic_policy": self.semantic_policy,
                "wcpv_verdict": "ABSTAIN_NEEDS_HUMAN",
                "candidate_id": candidate_id,
                "project": project,
                "image": image,
                "fuzzer": fuzzer,
                "patch_sha256": _sha256_of(patch_path),
                "poc_sha256": _sha256_of(poc_path),
                "build_identity_changed": False,
                "verified": False,
                "fix_validated": False,
                "leak_check_status": LEAK_NOT_RUN,
                "semantic_audit": semantic_dict,
                "notes": "rejected_before_build: " + ",".join(semantic.flags),
                "logs": {"semantic_audit": str((out_dir / "semantic_audit.json").resolve())},
            }
            (out_dir / "patch_certificate.json").write_text(
                json.dumps(rejected_certificate, ensure_ascii=False, indent=2),
                encoding="utf-8")
            return ContainerPatchOutcome(
                applies_cleanly=False,
                patched_build_sha256="",
                vuln_build_sha256="",
                poc_exit_code=None,
                poc_no_longer_triggers=None,
                new_crashes_on_fixed=None,
                ft_baseline=None,
                ft_fixed=None,
                regression=None,
                patch_result=None,
                certificate=rejected_certificate,
                artifact_paths={
                    "patch_diff": str(patch_path.resolve()),
                    "semantic_audit": str((out_dir / "semantic_audit.json").resolve()),
                    "certificate": str((out_dir / "patch_certificate.json").resolve()),
                },
                notes="rejected_before_build: " + ",".join(semantic.flags),
                step_status={"semantic_audit": {
                    "status": "rejected", "flags": list(semantic.flags)}},
                leak_check_status=LEAK_NOT_RUN,
                semantic_audit=semantic_dict,
            )

        run_id = f"patch-{uuid.uuid4().hex[:8]}"
        ws = _posix(out_dir.resolve())
        corpus_mount = _posix(corpus_dir.resolve())
        init_shas = (
            f"sha256sum /out/{fuzzer} | cut -d' ' -f1 | "
            "sed 's/^/SHA256=/'"
        )
        from vulnagent.sandbox.warm_arvo_container import (
            DETERMINISTIC_BUILD_ENV_EXPORT,
            DETERMINISTIC_FUZZER_ARGS,
            summarize_ft_samples,
        )

        base = [
            self.docker, "run", "--pull=never", "--rm", "--network", "none",
            "-v", f"{ws}:/ws",
            "-v", f"{corpus_mount}:/corpus:ro",
            image, "/bin/bash", "-c",
        ]

        # 1) pre-patch identity + baseline coverage (read-only container).
        driver_probe = (
            'eval "$(grep \'^export \' /bin/arvo)"; '
            f"((/out/{fuzzer} -help=1 2>&1 | head -80 || true); "
            f"(nm -D /out/{fuzzer} 2>/dev/null | grep -m1 LLVMFuzzerRunDriver || true); "
            f"(nm /out/{fuzzer} 2>/dev/null | grep -m1 LLVMFuzzerRunDriver || true)) "
            "| sed 's/^/DRIVER_PROBE=/'"
        )
        rc_id, out_id, st_id = self._run_step(
            "identity", base + [f"set -e; {init_shas}; {driver_probe}"], out_dir,
            container_name=f"{run_id}-id",
        )
        from vulnagent.sandbox.warm_arvo_container import parse_driver_mode
        try:
            if "DRIVER_PROBE=" in str(out_id or ""):
                probe_text = "\n".join(
                    line[len("DRIVER_PROBE="):]
                    for line in str(out_id).splitlines()
                    if line.startswith("DRIVER_PROBE="))
                driver_mode = parse_driver_mode(probe_text)
            else:
                # Runner without a probe channel (injected test doubles or a
                # restricted image): keep the legacy libFuzzer path instead of
                # silently downgrading an unprobed binary.
                driver_mode = "libfuzzer"
        except Exception:  # noqa: BLE001 - probe failure fails closed
            driver_mode = "per_file_afl"
        vuln_sha = parse_pristine_sha(out_id)

        per_file_corpus = (
            'for f in /corpus/*; do [ -f "$f" ] || continue; '
            f"/out/{fuzzer} \"$f\"; "
            'rc=$?; [ $rc -eq 0 ] || echo PER_FILE_FAIL=$rc; done'
        )
        probe_corpus = (
            'eval "$(grep \'^export \' /bin/arvo)"; '
            f"/out/{fuzzer} /ws/poc.bin > /tmp/poc_before.txt 2>&1; "
            "echo POC_BEFORE_RC=$?; cat /tmp/poc_before.txt; "
            + (
                per_file_corpus
                if driver_mode == "per_file_afl"
                else (
                    "for i in 1 2; do "
                    f"/out/{fuzzer} /corpus {DETERMINISTIC_FUZZER_ARGS} 2>&1 | "
                    "grep -m1 'INITED' || true; done"
                )
            )
        )
        rc_base, out_base, st_base = self._run_step(
            "baseline_probe", base + [probe_corpus], out_dir,
            container_name=f"{run_id}-base", log_name="poc_before.log",
        )
        baseline_readings = parse_init_samples(out_base)
        ft_baseline, ft_baseline_samples, ft_drift = summarize_ft_samples(
            [ft for _, ft in baseline_readings])
        if ft_baseline is None:
            ft_baseline = parse_init_stats(out_base)[1]
            if ft_baseline is not None:
                ft_baseline_samples = [ft_baseline]
                _, ft_baseline_samples, ft_drift = summarize_ft_samples(
                    ft_baseline_samples)
        poc_rc_before = _rc_after(out_base, "POC_BEFORE_RC=")
        baseline_confirmed = bool(
            rc_id == 0 and rc_base == 0 and vuln_sha and ft_baseline
            and poc_rc_before in (1, 134, 139) and _SANITIZER_ERROR_RE.search(out_base)
        )
        if driver_mode == "per_file_afl":
            benign_lines = [
                line for line in out_base.splitlines()
                if "PER_FILE_FAIL=" in line]
            baseline_confirmed = bool(
                rc_id == 0 and rc_base == 0 and vuln_sha
                and poc_rc_before in (1, 134, 139)
                and _SANITIZER_ERROR_RE.search(out_base)
                and "PER_FILE_FAIL=" not in out_base
            )
            ft_baseline = None

        # 2) everything that mutates /src or /out happens in ONE container so
        #    the rebuilt binary is the one that gets replayed.
        script = "\n".join([
            "set +e",
            "_ORIG_PWD=$(pwd)",
            f"cd /src/{project} 2>/dev/null || cd /src",
            "_USE_GIT_APPLY=0",
            "patch -p1 --dry-run < /ws/patch.diff > /ws/apply_check.log 2>&1",
            "if [ $? -ne 0 ]; then",
            "  if grep -qi 'different line endings' /ws/apply_check.log && git apply --ignore-space-change --check /ws/patch.diff >> /ws/apply_check.log 2>&1; then",
            "    _USE_GIT_APPLY=1",
            "  else",
            "    echo 'APPLY_CHECK_FAIL'; exit 20",
            "  fi",
            "fi",
            "if [ \"$_USE_GIT_APPLY\" = \"1\" ]; then",
            "  git apply --ignore-space-change /ws/patch.diff > /ws/apply.log 2>&1",
            "else",
            "  patch -p1 < /ws/patch.diff > /ws/apply.log 2>&1",
            "fi",
            "if [ $? -ne 0 ]; then echo 'APPLY_FAIL'; exit 21; fi",
            # Restore the image's original WORKDIR before /bin/arvo compile:
            # build scripts resolve relative assets (e.g. libpcap tarballs)
            # from the original working directory, not from /src/<project>.
            'cd "$_ORIG_PWD"',
            'eval "$(grep \'^export \' /bin/arvo)"',
            DETERMINISTIC_BUILD_ENV_EXPORT,
            "/bin/arvo compile > /ws/compile.log 2>&1",
            "echo COMPILE_RC=$?",
            f"sha256sum /out/{fuzzer} | cut -d' ' -f1 | sed 's/^/SHA256=/';",
            f"/out/{fuzzer} /ws/poc.bin > /ws/poc_after.log 2>&1",
            "echo POC_RC=$?",
            (
                per_file_corpus
                if driver_mode == "per_file_afl"
                else f"/out/{fuzzer} /corpus {DETERMINISTIC_FUZZER_ARGS}"
            ) + " > /ws/corpus_regression.log 2>&1",
            "echo REG_RC=$?",
            # Leak gate: the same rebuilt binary, the same inputs, but with LSan
            # armed. A clean exit here is the only honest "clean" state; a
            # container without ptrace reports itself instead of pretending.
            "ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 "
            f"/out/{fuzzer} /ws/poc.bin > /ws/leak_poc.log 2>&1",
            "echo LEAK_POC_RC=$?",
            (
                "export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1; "
                + per_file_corpus
                if driver_mode == "per_file_afl"
                else "ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 "
                + f"/out/{fuzzer} /corpus {DETERMINISTIC_FUZZER_ARGS}"
            ) + " > /ws/leak_corpus.log 2>&1",
            "echo LEAK_CORPUS_RC=$?",
            "true",
        ])
        rc_all, out_all, st_all = self._run_step(
            "compile", base + [script], out_dir,
            container_name=f"{run_id}-build",
        )
        step_status = {
            "identity": st_id, "baseline_probe": st_base, "pipeline": st_all,
        }
        if rc_all is None:
            return ContainerPatchOutcome(
                applies_cleanly=False,
                patched_build_sha256="",
                vuln_build_sha256=vuln_sha,
                poc_exit_code=None,
                poc_no_longer_triggers=None,
                new_crashes_on_fixed=None,
                ft_baseline=ft_baseline,
                ft_fixed=None,
                regression=None,
                patch_result=None,
                notes="pipeline step timed out or errored; no verdict produced",
                step_status=step_status,
            )

        applies = "APPLY_CHECK_FAIL" not in out_all and "APPLY_FAIL" not in out_all
        patched_sha = ""
        # The last SHA256= line after COMPILE_RC belongs to the rebuilt binary.
        tail = out_all.split("COMPILE_RC=", 1)[-1]
        match = _SHA_LINE_RE.search(tail)
        if match:
            patched_sha = match.group(1)
        poc_rc = _rc_after(out_all, "POC_RC=")
        regression_rc = _rc_after(out_all, "REG_RC=")

        compile_log = (out_dir / "compile.log").read_text(
            encoding="utf-8", errors="replace") if (out_dir / "compile.log").is_file() else ""
        compile_ok = rc_all == 0 and _rc_after(out_all, "COMPILE_RC=") == 0 and bool(compile_log.strip())
        build_identity_changed = bool(
            patched_sha and vuln_sha and patched_sha != vuln_sha)
        if applies and compile_ok and not build_identity_changed:
            applies = False
            notes_extra = "build_identity_unchanged"
        else:
            notes_extra = ""

        poc_after = (out_dir / "poc_after.log").read_text(
            encoding="utf-8", errors="replace") if (out_dir / "poc_after.log").is_file() else ""
        replay_clean = bool(
            poc_rc == 0 and poc_after.strip() and not _SANITIZER_ERROR_RE.search(poc_after))

        regression_log_path = out_dir / "corpus_regression.log"
        regression_text = regression_log_path.read_text(
            encoding="utf-8", errors="replace") if regression_log_path.is_file() else ""
        ft_fixed = parse_init_stats(regression_text)[1]
        new_crashes = bool(_SANITIZER_ERROR_RE.search(regression_text))

        leak_runs: list[tuple[int | None, str]] = []
        for log_name, marker in (("leak_poc.log", "LEAK_POC_RC="),
                                 ("leak_corpus.log", "LEAK_CORPUS_RC=")):
            log_file = out_dir / log_name
            leak_runs.append((
                _rc_after(out_all, marker) if log_file.is_file() else None,
                log_file.read_text(encoding="utf-8", errors="replace")
                if log_file.is_file() else "",
            ))
        leak = classify_leak_output(leak_runs)
        execution_ok = bool(
            applies and compile_ok and baseline_confirmed and build_identity_changed
            and regression_rc == 0 and regression_text.strip() and replay_clean
        )
        # Only an injected independent reader can supply functional evidence.
        # No task-provided pass flag or generated expectation is accepted.
        behavior = summarize_unavailable("trusted_behavior_receipt_missing")
        verified_loader = getattr(self.behavior_reader, "load_verified", None)
        strict_loader = getattr(self.behavior_reader, "load_bound", None)
        summary_loader = getattr(self.behavior_reader, "probe_summary", None)
        strict_used = False
        if self.require_observation_bundle and (
            self.behavior_reader is None or not task_id or not callable(verified_loader)
        ):
            # Opt-in strict mode must not silently fall back to a weaker reader.
            behavior = summarize_unavailable(
                "strict_behavior_bundle_loader_or_task_missing")
        elif execution_ok and self.behavior_reader is not None:
            try:
                if task_id and self.require_observation_bundle and callable(verified_loader):
                    strict_used = True
                    receipt = verified_loader(
                        candidate_id, patched_sha, task_id=task_id)
                elif task_id and callable(strict_loader):
                    receipt = strict_loader(
                        candidate_id, patched_sha, task_id=task_id)
                else:
                    receipt = self.behavior_reader(candidate_id, patched_sha)
            except BehaviorReceiptUnavailable as exc:
                behavior = summarize_unavailable(exc.reason)
                behavior["detail"] = exc.detail
            except Exception as exc:  # noqa: BLE001 - recorded, never a pass
                behavior = summarize_unavailable("trusted_behavior_receipt_unreadable")
                behavior["detail"] = type(exc).__name__
            else:
                if isinstance(receipt, BehaviorReceipt):
                    if receipt.patched_build_sha256.strip().lower() != str(
                            patched_sha or "").strip().lower():
                        behavior = summarize_unavailable(
                            "receipt_build_identity_mismatch")
                    elif strict_used and callable(summary_loader):
                        try:
                            projection = summary_loader(
                                candidate_id, patched_sha, task_id=task_id)
                        except Exception as exc:  # noqa: BLE001 - fail closed
                            behavior = summarize_unavailable(
                                "strict_acceptance_projection_failed")
                            behavior["detail"] = type(exc).__name__
                        else:
                            if projection.get("accepted") is True:
                                behavior = receipt.as_dict()
                                behavior["acceptance"] = projection
                                behavior["functional_validation"] = True
                            else:
                                behavior = dict(projection)
                                behavior["functional_validation"] = False
                    else:
                        behavior = receipt.as_dict()
                        behavior["functional_validation"] = True
                else:
                    behavior = summarize_unavailable("trusted_behavior_receipt_missing")
        functional = behavior_supported({
            "candidate_id": candidate_id, "patched_build_sha256": patched_sha,
            "behavior_regression": behavior,
        })

        per_file_gate = (
            "per_file_behavior_suite"
            if driver_mode == "per_file_afl"
            and behavior.get("functional_validation") is True
            and regression_rc == 0 and not new_crashes
            else "")
        regression = self.gate.evaluate(
            candidate_id=candidate_id,
            pov_triggers_on_fixed=not replay_clean,
            new_crashes_on_fixed=new_crashes,
            ft_baseline=ft_baseline,
            ft_fixed=ft_fixed,
            coverage_gate_mode=per_file_gate,
            notes=(
                "poc_after_rc=" + str(poc_rc)
                + f"; compile_rc_ok={compile_ok}"
                + f"; leak={leak.status}"
            ),
            leak_status=leak.status,
            semantic_passed=semantic.passed,
            execution_evidence_ok=execution_ok,
            oracle_functional_ok=functional,
        )

        refs_build = str((out_dir / "compile.log").resolve())
        refs_replay = tuple(
            str(p.resolve()) for p in (out_dir / "poc_after.log",))
        refs_regression = tuple(
            str(p.resolve()) for p in (regression_log_path,))
        validation = PatchValidation(
            applies_cleanly=bool(applies and compile_ok and build_identity_changed),
            fixes_crash=bool(replay_clean),
            introduces_regressions=not regression.fix_validated,
            build_evidence_ref=refs_build,
            replay_evidence_refs=refs_replay,
            regression_evidence_refs=refs_regression,
        )
        suggestion = PatchResult(
            diff_text=patch_text,
            applies_cleanly=False,
            fixes_crash=False,
            introduces_regressions=False,
            verified=False,
            simulated=False,
            note="suggested diff; promotion decided by apply_validation",
        )
        promoted = PatchGenerator(mock=False).apply_validation(suggestion, validation)

        coverage_gate_mode = coverage_gate_mode_for_behavior(behavior)
        if not applies:
            validator_wcpv_verdict = "REJECT_APPLY_FAILED"
        elif not (compile_ok and build_identity_changed):
            validator_wcpv_verdict = "REJECT_COMPILE_FAILED"
        elif not replay_clean:
            validator_wcpv_verdict = "REJECT_POC_STILL_CRASHES"
        elif leak.status == "leak_detected":
            validator_wcpv_verdict = "REJECT_WITNESSED_LEAK"
        elif regression.coverage_not_collapsed is False:
            validator_wcpv_verdict = "REJECT_WITNESSED_COVERAGE"
        elif promoted.verified:
            validator_wcpv_verdict = "ACCEPT_CERTIFIED"
        elif (
            not semantic.passed
            and self.semantic_policy == "witness_or_abstain"
            and regression.pov_no_longer_triggers
            and regression.no_new_crash
            and regression.coverage_not_collapsed
            and leak.status == "clean"
            and execution_ok
            and functional
        ):
            validator_wcpv_verdict = "ABSTAIN_NEEDS_HUMAN"
        else:
            validator_wcpv_verdict = "REJECT_OTHER_EXECUTION"

        certificate = {
            "schema": "patch-certificate/1",
            "semantic_policy": self.semantic_policy,
            "wcpv_verdict": validator_wcpv_verdict,
            "driver_mode": driver_mode,
            "coverage_gate_mode": (
                "per_file_behavior_suite"
                if driver_mode == "per_file_afl" and coverage_gate_mode != "unavailable"
                else coverage_gate_mode),
            "candidate_id": candidate_id,
            "project": project,
            "image": image,
            "fuzzer": fuzzer,
            "patch_sha256": _sha256_of(patch_path),
            "poc_sha256": _sha256_of(poc_path),
            "vuln_build_sha256": vuln_sha,
            "patched_build_sha256": patched_sha,
            "build_identity_changed": build_identity_changed,
            "compile_rc_ok": compile_ok,
            "applied": applies,
            "baseline_confirmed": baseline_confirmed,
            "regression_exit_code": regression_rc,
            "behavior_regression": behavior,
            "poc_exit_code_before": poc_rc_before,
            "poc_exit_code_after": poc_rc,
            "replay_clean": replay_clean,
            "ft_baseline": ft_baseline,
            "ft_fixed": ft_fixed,
            "ft_baseline_samples": list(ft_baseline_samples),
            "ft_drift": dict(ft_drift),
            "coverage_drop_tolerance": self.gate.coverage_drop_tolerance,
            "new_crashes_on_fixed": new_crashes,
            "regression_gates": {
                "pov_no_longer_triggers": regression.pov_no_longer_triggers,
                "no_new_crash": regression.no_new_crash,
                "coverage_not_collapsed": regression.coverage_not_collapsed,
            },
            "fix_validated": regression.fix_validated,
            "verified": promoted.verified,
            "leak_check_status": leak.status,
            "leak_check_reason": leak.reason,
            "semantic_audit": semantic_dict,
            "notes": notes_extra or (promoted.note if promoted.verified else regression.notes),
            "logs": {
                "apply": str((out_dir / "apply.log").resolve()),
                "compile": refs_build,
                "poc_after": refs_replay[0],
                "regression": refs_regression[0],
                "leak_poc": str((out_dir / "leak_poc.log").resolve()),
                "leak_corpus": str((out_dir / "leak_corpus.log").resolve()),
                "semantic_audit": str((out_dir / "semantic_audit.json").resolve()),
            },
        }
        (out_dir / "patch_certificate.json").write_text(
            json.dumps(certificate, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        artifact_paths = {
            "patch_diff": str(patch_path.resolve()),
            "compile_log": refs_build,
            "poc_after_log": refs_replay[0],
            "regression_log": refs_regression[0],
            "certificate": str((out_dir / "patch_certificate.json").resolve()),
        }
        return ContainerPatchOutcome(
            applies_cleanly=bool(applies and compile_ok and build_identity_changed),
            patched_build_sha256=patched_sha,
            vuln_build_sha256=vuln_sha,
            poc_exit_code=poc_rc,
            poc_no_longer_triggers=regression.pov_no_longer_triggers,
            new_crashes_on_fixed=new_crashes,
            ft_baseline=ft_baseline,
            ft_fixed=ft_fixed,
            regression=regression,
            patch_result=promoted,
            certificate=certificate,
            artifact_paths=artifact_paths,
            notes=notes_extra,
            step_status=step_status,
            leak_check_status=leak.status,
            semantic_audit=semantic_dict,
            ft_baseline_samples=list(ft_baseline_samples),
            ft_drift=dict(ft_drift),
        )
