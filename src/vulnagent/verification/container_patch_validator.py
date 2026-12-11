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


def _rc_after(output: str, marker: str) -> int | None:
    """Return the integer printed after ``marker`` (``None`` when absent)."""
    match = re.search(re.escape(marker) + r"(-?\d+)", output or "")
    return int(match.group(1)) if match else None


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
    ) -> None:
        self.docker = docker
        self.gate = gate or PatchRegressionGate()
        self.runner = runner or self._subprocess_runner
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
        if not patch_text.rstrip().endswith("\n"):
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
        (out_dir / "semantic_audit.json").write_text(
            json.dumps(semantic_dict, ensure_ascii=False, indent=2),
            encoding="utf-8")
        if not semantic.passed:
            rejected_certificate = {
                "schema": "patch-certificate/1",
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
        probe_corpus = (
            'eval "$(grep \'^export \' /bin/arvo)"; '
            f"/out/{fuzzer} /ws/poc.bin > /tmp/poc_before.txt 2>&1; "
            "echo POC_BEFORE_RC=$?; cat /tmp/poc_before.txt; "
            f"/out/{fuzzer} /corpus -runs=0 2>&1 | "
            "grep -m1 'INITED' || true"
        )
        base = [
            self.docker, "run", "--pull=never", "--rm", "--network", "none",
            "-v", f"{ws}:/ws",
            "-v", f"{corpus_mount}:/corpus:ro",
            image, "/bin/bash", "-c",
        ]

        # 1) pre-patch identity + baseline coverage (read-only container).
        rc_id, out_id, st_id = self._run_step(
            "identity", base + [f"set -e; {init_shas}"], out_dir,
            container_name=f"{run_id}-id",
        )
        vuln_sha = parse_pristine_sha(out_id)

        rc_base, out_base, st_base = self._run_step(
            "baseline_probe", base + [probe_corpus], out_dir,
            container_name=f"{run_id}-base", log_name="poc_before.log",
        )
        ft_baseline = parse_init_stats(out_base)[1]
        before_match = re.search(r"POC_BEFORE_RC=(\d+)", out_base)
        poc_rc_before = int(before_match.group(1)) if before_match else None

        # 2) everything that mutates /src or /out happens in ONE container so
        #    the rebuilt binary is the one that gets replayed.
        script = "\n".join([
            "set +e",
            f"cd /src/{project} 2>/dev/null || cd /src",
            f"patch -p1 --dry-run < /ws/patch.diff > /ws/apply_check.log 2>&1",
            "if [ $? -ne 0 ]; then echo 'APPLY_CHECK_FAIL'; exit 20; fi",
            "patch -p1 < /ws/patch.diff > /ws/apply.log 2>&1",
            "if [ $? -ne 0 ]; then echo 'APPLY_FAIL'; exit 21; fi",
            'eval "$(grep \'^export \' /bin/arvo)"',
            "/bin/arvo compile > /ws/compile.log 2>&1",
            "echo COMPILE_RC=$?",
            f"sha256sum /out/{fuzzer} | cut -d' ' -f1 | sed 's/^/SHA256=/';",
            f"/out/{fuzzer} /ws/poc.bin > /ws/poc_after.log 2>&1",
            "echo POC_RC=$?",
            f"/out/{fuzzer} /corpus -runs=0 > /ws/corpus_regression.log 2>&1",
            "echo REG_RC=$?",
            # Leak gate: the same rebuilt binary, the same inputs, but with LSan
            # armed. A clean exit here is the only honest "clean" state; a
            # container without ptrace reports itself instead of pretending.
            "ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 "
            f"/out/{fuzzer} /ws/poc.bin > /ws/leak_poc.log 2>&1",
            "echo LEAK_POC_RC=$?",
            "ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 "
            f"/out/{fuzzer} /corpus -runs=0 > /ws/leak_corpus.log 2>&1",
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
        poc_rc_match = re.search(r"POC_RC=(\d+)", out_all)
        poc_rc = int(poc_rc_match.group(1)) if poc_rc_match else None

        compile_log = (out_dir / "compile.log").read_text(
            encoding="utf-8", errors="replace") if (out_dir / "compile.log").is_file() else ""
        compile_ok = "COMPILE_RC=0" in out_all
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
            poc_rc == 0 and not _SANITIZER_ERROR_RE.search(poc_after))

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
                _rc_after(out_all, marker),
                log_file.read_text(encoding="utf-8", errors="replace")
                if log_file.is_file() else "",
            ))
        leak = classify_leak_output(leak_runs)

        regression = self.gate.evaluate(
            candidate_id=candidate_id,
            pov_triggers_on_fixed=not replay_clean,
            new_crashes_on_fixed=new_crashes,
            ft_baseline=ft_baseline,
            ft_fixed=ft_fixed,
            notes=(
                "poc_after_rc=" + str(poc_rc)
                + f"; compile_rc_ok={compile_ok}"
                + f"; leak={leak.status}"
            ),
            leak_status=leak.status,
            semantic_passed=semantic.passed,
        )

        refs_build = str((out_dir / "compile.log").resolve())
        refs_replay = tuple(
            str(p.resolve()) for p in (out_dir / "poc_after.log",))
        refs_regression = tuple(
            str(p.resolve()) for p in (regression_log_path,))
        validation = PatchValidation(
            applies_cleanly=bool(applies and build_identity_changed),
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

        certificate = {
            "schema": "patch-certificate/1",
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
            "poc_exit_code_before": poc_rc_before,
            "poc_exit_code_after": poc_rc,
            "replay_clean": replay_clean,
            "ft_baseline": ft_baseline,
            "ft_fixed": ft_fixed,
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
            "notes": notes_extra or promoted.note,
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
            applies_cleanly=bool(applies and build_identity_changed),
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
        )
