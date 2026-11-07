"""Probe execution and fail-closed verification."""

from __future__ import annotations

import re
import shutil
import subprocess
import time
from pathlib import Path

from .models import (
    AuditCandidate,
    ProbeBundle,
    ProbeCase,
    VerifyCaseResult,
    VerifyResult,
)

_ASAN_RE = re.compile(
    r"AddressSanitizer|stack-buffer-overflow|heap-buffer-overflow|global-buffer-overflow"
)
_ZIPSLIP_RE = re.compile(r"EXISTS=true|VICTIM_CONTENT=ZIPSLIP-OVERWRITE")
_XXE_RE = re.compile(r"FILE_READ_CONFIRMED=true")
_RUN_TIMEOUT = 180


def _replace(command: list[str], values: dict[str, str]) -> list[str]:
    return [part.format(**values) for part in command]


def _run(command: list[str], cwd: Path, timeout: int = _RUN_TIMEOUT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        errors="replace",
        timeout=timeout,
        check=False,
    )


def _copy_tree(source: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    if not source.is_dir():
        return
    for item in source.iterdir():
        target = destination / item.name
        if item.is_dir():
            shutil.copytree(item, target, dirs_exist_ok=True)
        else:
            shutil.copy2(item, target)


def _signal(pattern: str, stdout: str, stderr: str) -> bool:
    combined = stdout + "\n" + stderr
    if pattern == "asan":
        return bool(_ASAN_RE.search(combined))
    if pattern == "zipslip":
        return bool(_ZIPSLIP_RE.search(combined))
    if pattern == "xxe":
        return bool(_XXE_RE.search(combined))
    return False


def _static_check(
    case: ProbeCase,
    candidates: list[AuditCandidate],
    repo_root: Path,
) -> VerifyCaseResult:
    matched: list[str] = []
    for candidate in candidates:
        if candidate.line not in case.candidate_lines:
            continue
        path = repo_root / candidate.path
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        if 0 < candidate.line <= len(lines):
            line = lines[candidate.line - 1].strip()
            head = candidate.evidence[:120]
            if line and (
                line == candidate.evidence
                or head in line
                or candidate.evidence in line
                or line.startswith(head)
            ):
                matched.append(candidate.slug)
    if matched and len(matched) == len(candidates):
        return VerifyCaseResult(
            case_id=case.case_id,
            pattern=case.pattern,
            status="static_confirmed",
            signal="static",
            run_count=0,
            signal_hits=0,
            control_clean=None,
            reason="source line re-read matches the recorded static evidence; no dynamic claim",
            candidate_lines=list(case.candidate_lines),
        )
    return VerifyCaseResult(
        case_id=case.case_id,
        pattern=case.pattern,
        status="unverified",
        signal="static",
        run_count=0,
        signal_hits=0,
        control_clean=None,
        reason="static evidence could not be re-read at the recorded line",
        candidate_lines=list(case.candidate_lines),
    )


def _execute_case(
    case: ProbeCase,
    case_dir: Path,
    log_root: Path,
) -> VerifyCaseResult:
    logs: list[str] = []
    if case.run_command is None:
        return VerifyCaseResult(
            case_id=case.case_id,
            pattern=case.pattern,
            status="unverified",
            signal=case.signal,
            run_count=0,
            signal_hits=0,
            control_clean=None,
            reason="no run command was prepared",
            candidate_lines=list(case.candidate_lines),
        )

    if case.build_command:
        build_log = log_root / f"{case.case_id}_build.log"
        try:
            built = _run(_replace(case.build_command, {"run_dir": str(case_dir), "run_id": "build", "mode": "malicious"}), case_dir)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return VerifyCaseResult(
                case_id=case.case_id,
                pattern=case.pattern,
                status="unverified",
                signal=case.signal,
                run_count=0,
                signal_hits=0,
                control_clean=None,
                reason=f"build failed to start: {exc}",
                candidate_lines=list(case.candidate_lines),
                logs=[str(build_log)],
            )
        build_log.parent.mkdir(parents=True, exist_ok=True)
        build_log.write_text(
            f"rc={built.returncode}\nstdout:\n{built.stdout}\nstderr:\n{built.stderr}",
            encoding="utf-8",
        )
        logs.append(str(build_log))
        if built.returncode != 0:
            return VerifyCaseResult(
                case_id=case.case_id,
                pattern=case.pattern,
                status="unverified",
                signal=case.signal,
                run_count=0,
                signal_hits=0,
                control_clean=None,
                reason=f"build exited with rc={built.returncode}",
                candidate_lines=list(case.candidate_lines),
                logs=logs,
                stdout_tail=built.stderr[-600:],
            )

    hits = 0
    tails: list[str] = []
    run_outputs: list[str] = []
    for index in range(1, 4):
        run_dir = case_dir / "runs" / f"run{index}"
        if run_dir.exists():
            shutil.rmtree(run_dir)
        run_dir.mkdir(parents=True, exist_ok=True)
        if any("java.io.tmpdir" in part for part in case.run_command or []):
            # java.io.tmpdir must exist before the JVM starts.  Both layouts are
            # created because the zip-slip probe nests its workdir in sandbox/.
            (run_dir / "tmp").mkdir(parents=True, exist_ok=True)
            (run_dir / "sandbox" / "tmp").mkdir(parents=True, exist_ok=True)
        _copy_tree(case_dir / "payload", run_dir)
        command = _replace(
            case.run_command,
            {"run_dir": str(run_dir), "run_id": f"run{index}", "mode": "malicious"},
        )
        stdout_path = log_root / f"{case.case_id}_run{index}.stdout.txt"
        stderr_path = log_root / f"{case.case_id}_run{index}.stderr.txt"
        try:
            completed = _run(command, case_dir)
        except (OSError, subprocess.TimeoutExpired) as exc:
            stdout_path.parent.mkdir(parents=True, exist_ok=True)
            stdout_path.write_text("", encoding="utf-8")
            stderr_path.write_text(f"{type(exc).__name__}: {exc}", encoding="utf-8")
            logs.extend([str(stdout_path), str(stderr_path)])
            tails.append(f"run{index}: {type(exc).__name__}: {exc}")
            continue
        stdout_path.parent.mkdir(parents=True, exist_ok=True)
        stdout_path.write_text(completed.stdout, encoding="utf-8")
        stderr_path.write_text(completed.stderr, encoding="utf-8")
        logs.extend([str(stdout_path), str(stderr_path)])
        combined = completed.stdout + "\n" + completed.stderr
        run_outputs.append(combined)
        if _signal(case.signal, combined, ""):
            hits += 1
        tails.append(f"run{index}: rc={completed.returncode}")

    control_dir = case_dir / "control_run"
    if control_dir.exists():
        shutil.rmtree(control_dir)
    control_dir.mkdir(parents=True, exist_ok=True)
    if any("java.io.tmpdir" in part for part in case.run_command or []):
        (control_dir / "tmp").mkdir(parents=True, exist_ok=True)
        (control_dir / "sandbox" / "tmp").mkdir(parents=True, exist_ok=True)
    _copy_tree(case_dir / "control", control_dir)
    control_command = _replace(
        case.run_command,
        {"run_dir": str(control_dir), "run_id": "control", "mode": "control"},
    )
    control_clean: bool | None = None
    try:
        control = _run(control_command, case_dir)
        control_stdout = log_root / f"{case.case_id}_control.stdout.txt"
        control_stderr = log_root / f"{case.case_id}_control.stderr.txt"
        control_stdout.parent.mkdir(parents=True, exist_ok=True)
        control_stdout.write_text(control.stdout, encoding="utf-8")
        control_stderr.write_text(control.stderr, encoding="utf-8")
        logs.extend([str(control_stdout), str(control_stderr)])
        control_clean = not _signal(case.signal, control.stdout, control.stderr)
    except (OSError, subprocess.TimeoutExpired) as exc:
        logs.append(f"control failed to start: {exc}")

    if hits == 3 and control_clean is True:
        status = "reproduced"
        reason = "signal reproduced in 3/3 runs with no signal in the control run"
    elif (
        hits == 0
        and case.kind == "java_zip_slip"
        and any("CTOR_EXCEPTION=" in output for output in run_outputs)
    ):
        # The container was rejected by the reader before the extraction sink
        # was reached.  That is a missing observation, not a negative result.
        status = "unverified"
        reason = "reader rejected the crafted container before extraction; no evidence either way"
    elif hits == 0:
        status = "not_reproduced"
        reason = "signal was absent in 3/3 runs"
    elif control_clean is False:
        status = "not_reproduced"
        reason = "signal also appears in the control run; the signal is not attributable to the candidate"
    else:
        status = "unverified"
        reason = f"signal appeared in {hits}/3 runs; non-deterministic or build/environment issue"

    return VerifyCaseResult(
        case_id=case.case_id,
        pattern=case.pattern,
        status=status,
        signal=case.signal,
        run_count=3,
        signal_hits=hits,
        control_clean=control_clean,
        reason=reason,
        candidate_lines=list(case.candidate_lines),
        logs=logs,
        stdout_tail="\n".join(tails),
    )


def verify_probes(
    bundle: ProbeBundle,
    candidates: list[AuditCandidate],
    repo_root: str | Path,
    output_dir: str | Path,
) -> VerifyResult:
    started = time.perf_counter()
    root = Path(output_dir).resolve()
    log_root = root / "logs"
    log_root.mkdir(parents=True, exist_ok=True)
    result = VerifyResult(target=bundle.target, status="completed")
    by_line = {candidate.slug: candidate for candidate in candidates}
    line_to_candidates: dict[int, list[AuditCandidate]] = {}
    for candidate in candidates:
        line_to_candidates.setdefault(candidate.line, []).append(candidate)

    for case in bundle.cases:
        case_dir = Path(case.cwd)
        if case.kind == "static":
            selected = [
                candidate
                for line in case.candidate_lines
                for candidate in line_to_candidates.get(line, [])
                if candidate.pattern == case.pattern
            ]
            result.cases.append(_static_check(case, selected, Path(repo_root)))
            continue
        result.cases.append(_execute_case(case, case_dir, log_root))

    for skipped in bundle.skipped:
        slug = str(skipped.get("candidate", ""))
        candidate = by_line.get(slug)
        result.cases.append(
            VerifyCaseResult(
                case_id=slug or "skipped",
                pattern=candidate.pattern if candidate else "unknown",
                status="unverified",
                signal="none",
                run_count=0,
                signal_hits=0,
                control_clean=None,
                reason=str(skipped.get("reason", "no probe prepared")),
                candidate_lines=[candidate.line] if candidate else [],
            )
        )

    if result.cases and all(case.status == "unverified" for case in result.cases):
        result.status = "unverified"
    result.duration_s = round(time.perf_counter() - started, 3)
    return result
