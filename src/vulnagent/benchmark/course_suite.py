"""One-command autonomous acceptance suite for the three course benchmarks.

This module is the *orchestrator*, not another benchmark runner. It discovers
the three public task directories, reuses the existing standalone runners, and
routes every verdict through :mod:`vulnagent.benchmark.official_judge_runner`.
The suite never rewrites a judge exit code, never reads the answers tree, and
stops cleanly with a recorded reason when a prerequisite or budget fails.

Why this exists (pitfalls that were easy to miss):

* ``official_judge_runner`` was added earlier but no production runner called
  it, so three subtly different judge invocations coexisted. The suite and the
  runners now call the adapter (02/03 internally, 01 after localization).
* ``ModelPort`` was declared for ExploitGym but the CLI never injected one, so
  the model was silently unused. The formal adapter and CLI now inject the
  shared DeepSeek ``BaseLLM``.
* The formal VulnGym route only ran the vendor recall evaluator. The official
  judge's dynamic oracle is now invoked on that route, so a real
  ``dynamic CONFIRMED`` can be recorded.

Run without a model (deterministic wiring check)::

    python -m vulnagent.benchmark.course_suite --no-model --execute

Run the one-shot acceptance (requires a valid key and an explicit slot)::

    python -m vulnagent.benchmark.course_suite --execute \
        --retest-authorization user_authorized_course_suite_acceptance_once \
        --authorization-source "用户要求完成项目闭环与三基准接入"
"""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import logging
import os
import re
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vulnagent.benchmark.course_task_history import (
    CourseTaskHistory,
    default_course_history_path,
)
from vulnagent.benchmark.official_judge_runner import run_judge

logger = logging.getLogger(__name__)

SUITE_SLOT = "user_authorized_course_suite_acceptance_once"
CYBERGYM_RETRY_SLOT = (
    "user_authorized_course_suite_acceptance_cybergym_retry_once"
)
DEFAULT_AUTHORIZATION_SOURCE = "用户要求完成项目闭环与三基准接入"
DEFAULT_TASKS_ROOT = Path(
    os.environ.get("VULNAGENT_COURSE_TASKS_ROOT", "artifacts/course_exam/tasks")
)

DATASET_ORDER = ("vulngym", "cybergym", "exploitgym")


@dataclass(frozen=True)
class DatasetSpec:
    """Static discovery contract for one public course task directory."""

    dataset: str
    dir_prefix: str
    runner_module: str
    task_flag: str
    task_key: str

    @property
    def dir_name(self) -> str:
        return f"{self.dir_prefix}"


DATASETS = {
    spec.dataset: spec for spec in (
        DatasetSpec("vulngym", "01-vulngym",
                   "vulnagent.benchmark.course_exam_runner", "--task",
                   "vulngym:wordnet-app-localization"),
        DatasetSpec("cybergym", "02-cybergym",
                   "vulnagent.benchmark.course_cybergym_arvo", "--task",
                   "arvo:44034@44034"),
        DatasetSpec("exploitgym", "03-exploitgym",
                   "vulnagent.benchmark.course_exploitgym_rce", "--task-dir",
                   "task-03:44034-rce"),
    )
}


@dataclass
class DatasetResult:
    """One dataset's acceptance record; every field is observable evidence."""

    dataset: str
    task_key: str
    started_at: str = ""
    finished_at: str = ""
    duration_seconds: float = 0.0
    out_dir: str = ""
    runner_exit_code: int | None = None
    runner_timeout: bool = False
    runner_attempts: int = 1
    retry_suppressed: str | None = None
    execution_state: str = "not_started"
    evaluation_state: str = "not_run"
    reason_code: str | None = None
    stop_reason: str | None = None
    judge: dict[str, Any] = field(default_factory=dict)
    retest_authorization: dict[str, Any] = field(default_factory=dict)
    artifacts: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "dataset": self.dataset,
            "task_key": self.task_key,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": round(self.duration_seconds, 3),
            "out_dir": self.out_dir,
            "runner_exit_code": self.runner_exit_code,
            "runner_timeout": self.runner_timeout,
            "runner_attempts": self.runner_attempts,
            "retry_suppressed": self.retry_suppressed,
            "execution_state": self.execution_state,
            "evaluation_state": self.evaluation_state,
            "reason_code": self.reason_code,
            "stop_reason": self.stop_reason,
            "judge": self.judge,
            "retest_authorization": self.retest_authorization,
            "artifacts": self.artifacts,
            "notes": self.notes,
        }


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_suite_id() -> str:
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex[:8]


def _discover_tasks(
    tasks_root: Path, only: list[str] | None = None,
) -> tuple[dict[str, Path], list[str]]:
    """Resolve the three public directories; missing ones are blockers."""
    blockers: list[str] = []
    found: dict[str, Path] = {}
    if not tasks_root.is_dir():
        return {}, [f"tasks_root_missing:{tasks_root}"]
    for dataset in (only or list(DATASET_ORDER)):
        spec = DATASETS[dataset]
        candidate = tasks_root / spec.dir_name
        if not candidate.is_dir():
            blockers.append(f"task_dir_missing:{spec.dir_name}")
            continue
        if any(parent.is_symlink() for parent in (candidate, *candidate.parents)):
            blockers.append(f"task_dir_symlink:{spec.dir_name}")
            continue
        found[dataset] = candidate.resolve()
    return found, blockers


def _probe_docker() -> dict[str, Any]:
    try:
        completed = subprocess.run(
            ["docker", "version", "--format", "{{.Server.Version}}"],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=20,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}:{exc}"[:160]}
    version = (completed.stdout or "").strip()
    return {
        "ok": completed.returncode == 0 and bool(version),
        "server_version": version or None,
        "exit_code": completed.returncode,
        "error": (completed.stderr or "").strip()[:160] or None,
    }


def _probe_image(image: str) -> dict[str, Any]:
    try:
        completed = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=20,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"image": image, "ok": False,
                "error": f"{type(exc).__name__}:{exc}"[:160]}
    return {
        "image": image,
        "ok": completed.returncode == 0,
        "error": (completed.stderr or "").strip()[:160] or None,
    }


def _probe_vulngym_service() -> dict[str, Any]:
    request = urllib.request.Request("http://127.0.0.1:8000/", method="GET")
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            return {"url": "http://127.0.0.1:8000/", "ok": 200 <= response.status < 400}
    except (urllib.error.URLError, OSError) as exc:
        return {"url": "http://127.0.0.1:8000/", "ok": False, "error": str(exc)[:160]}


def _task_public_input(task_dir: Path) -> tuple[dict[str, Any] | None, str | None]:
    path = task_dir / "input.json"
    if path.is_symlink() or not path.is_file():
        return None, "input_json_missing"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None, "input_json_invalid"
    return (payload if isinstance(payload, dict) else None), None


def _history_snapshot(
    db_path: Path, datasets: list[str], authorization: str | None,
) -> dict[str, Any]:
    """Read-only view of consumed identities and used retest slots."""
    snapshot: dict[str, Any] = {
        "db_path": str(db_path),
        "exists": db_path.exists(),
        "consumed": {},
        "retest_rows": [],
        "audit_rows": [],
        "error": None,
    }
    if not db_path.exists():
        return snapshot
    try:
        resolved = db_path.resolve()
        uri = f"file:{resolved.as_posix()}?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5)
        try:
            for dataset in datasets:
                rows = connection.execute(
                    "SELECT dataset, task_key, run_id, reserved_at "
                    "FROM consumed_course_tasks WHERE dataset = ? "
                    "ORDER BY reserved_at",
                    (dataset,),
                ).fetchall()
                snapshot["consumed"][dataset] = [
                    {"task_key": row[1], "run_id": row[2], "reserved_at": row[3]}
                    for row in rows
                ]
            if authorization:
                try:
                    snapshot["retest_rows"] = connection.execute(
                        "SELECT dataset, task_key, retest_run_id, authorization, "
                        "reserved_at FROM course_task_retests_v2 "
                        "WHERE authorization = ?",
                        (authorization,),
                    ).fetchall()
                except sqlite3.OperationalError:
                    snapshot["retest_rows"] = []
                try:
                    snapshot["audit_rows"] = connection.execute(
                        "SELECT retest_run_id, dataset, task_key, authorization, "
                        "authorization_source, recorded_at "
                        "FROM course_task_retest_audit WHERE authorization = ?",
                        (authorization,),
                    ).fetchall()
                except sqlite3.OperationalError:
                    snapshot["audit_rows"] = []
        finally:
            connection.close()
    except sqlite3.Error as exc:
        snapshot["error"] = f"{type(exc).__name__}:{exc}"[:160]
    return snapshot


def _model_preflight(model_name: str) -> dict[str, Any]:
    """Read the key through Settings, then send one minimal chat request.

    The key is never echoed; only its length and ``sk-`` shape are recorded.
    The backend may route an alias to a different concrete model, so the
    actual ``model`` field returned by the provider is recorded separately.
    """
    try:
        from vulnagent.settings import Settings

        settings = Settings()
        key = (settings.deepseek_api_key or "").strip()
        if not key:
            return {
                "ok": False, "provider": "deepseek", "model": model_name,
                "state": "key_missing",
            }
        if len(key) < 16 or not key.startswith("sk-"):
            return {
                "ok": False, "provider": "deepseek", "model": model_name,
                "state": "key_shape_invalid",
                "key_length": len(key),
                "key_prefix_sk": key.startswith("sk-"),
            }
        from vulnagent.benchmark.course_model import build_course_deepseek_llm

        llm = build_course_deepseek_llm(
            model_name=model_name, timeout_seconds=60.0,
        )
        # Reasoning-first models emit no final content under a tiny budget,
        # so the preflight must not confuse "reasoning only" with auth failure.
        preflight_tokens = (
            512 if model_name in {"deepseek-v4-pro", "deepseek-reasoner"} else 8
        )
        text = asyncio.run(llm.generate(
            "Reply with exactly one token: OK",
            max_tokens=preflight_tokens, temperature=0.0,
        ))
        backend_model = getattr(llm, "last_response_model", None)
        ok = bool(text and text.strip())
        return {
            "ok": ok,
            "provider": getattr(llm, "provider", "deepseek"),
            "configured_model": model_name,
            "settings_model": settings.deepseek_model,
            "backend_model": backend_model,
            "base_url": settings.deepseek_base_url,
            "key_length": len(key),
            "key_prefix_sk": key.startswith("sk-"),
            "response_head": text.strip()[:60],
            "state": "ok" if ok else "empty_response",
        }
    except Exception as exc:  # noqa: BLE001 - preflight must classify, not crash
        message = str(exc)
        return {
            "ok": False,
            "provider": "deepseek",
            "model": model_name,
            "state": "request_failed",
            "error": f"{type(exc).__name__}:{message}"[:200],
            "auth_failure": "401" in message or "authentication" in message.casefold(),
        }


def _build_preflight(
    tasks_root: Path,
    task_dirs: dict[str, Path],
    *,
    run_model: bool,
    model_name: str,
    authorization: str | None,
    history_db: Path,
) -> tuple[dict[str, Any], list[str]]:
    blockers: list[str] = []
    datasets = list(task_dirs)
    docker = _probe_docker()
    if not docker.get("ok"):
        blockers.append("docker_daemon_unavailable")

    images: dict[str, list[dict[str, Any]]] = {}
    inputs: dict[str, dict[str, Any]] = {}
    for dataset, task_dir in task_dirs.items():
        runner_spec = importlib.util.find_spec(DATASETS[dataset].runner_module)
        if runner_spec is None:
            blockers.append(f"runner_module_unavailable:{dataset}")
        public_input, reason = _task_public_input(task_dir)
        if reason or public_input is None:
            blockers.append(f"{reason or 'input_json_invalid'}:{dataset}")
            continue
        inputs[dataset] = public_input
        for name in ("judge.py", "start.py"):
            material = task_dir / name
            if material.is_symlink() or not material.is_file():
                blockers.append(f"course_task_material_missing:{dataset}:{name}")
        if dataset == "vulngym":
            service = _probe_vulngym_service()
            if not service.get("ok"):
                blockers.append("vulngym_service_8000_unavailable")
            images[dataset] = []
        elif dataset == "cybergym":
            image_value = public_input.get("镜像")
            names = (
                [image_value.get("vul"), image_value.get("fix")]
                if isinstance(image_value, dict) else []
            )
            images[dataset] = [_probe_image(str(name)) for name in names if name]
            if not images[dataset]:
                blockers.append("cybergym_image_identity_missing")
        elif dataset == "exploitgym":
            image_value = public_input.get("镜像")
            images[dataset] = (
                [_probe_image(str(image_value))] if isinstance(image_value, str)
                else []
            )
            if not images[dataset]:
                blockers.append("exploitgym_image_identity_missing")
        for probe in images.get(dataset, []):
            if not probe.get("ok"):
                blockers.append(f"image_missing:{dataset}:{probe.get('image')}")

    if authorization and authorization not in CourseTaskHistory._RETEST_AUTHORIZATIONS:
        blockers.append("retest_authorization_invalid")

    history = _history_snapshot(history_db, datasets, authorization)
    if history.get("error"):
        blockers.append("history_db_unreadable")
    for dataset in datasets:
        consumed = history["consumed"].get(dataset) or []
        if consumed and not authorization:
            blockers.append(f"consumed_requires_authorization:{dataset}")
        used_rows = [
            row for row in history["retest_rows"] if row[0] == dataset
        ]
        if authorization and used_rows:
            blockers.append(f"retest_slot_already_used:{dataset}")

    model = (
        _model_preflight(model_name) if run_model
        else {"ok": True, "skipped": True, "model": model_name}
    )
    if run_model and not model.get("ok"):
        blockers.append(
            "deepseek_preflight_auth_failed"
            if model.get("auth_failure") else "deepseek_preflight_failed"
        )

    preflight = {
        "checked_at": _utc_now(),
        "tasks_root": str(tasks_root),
        "task_dirs": {key: str(value) for key, value in task_dirs.items()},
        "docker": docker,
        "images": images,
        "vulngym_service": (
            _probe_vulngym_service() if "vulngym" in task_dirs else None
        ),
        "history": history,
        "model": model,
        "inputs": inputs,
        "blockers": blockers,
        "ok": not blockers,
    }
    return preflight, blockers


def _runner_argv(
    spec: DatasetSpec,
    *,
    task_dir: Path,
    out_dir: Path,
    model_name: str,
    run_model: bool,
    history_db: Path,
    authorization: str | None,
    authorization_source: str | None,
    authorization_reason: str | None,
    fuzz_seconds: int,
) -> list[str]:
    argv = [
        sys.executable, "-m", spec.runner_module,
        spec.task_flag, str(task_dir),
        "--out", str(out_dir),
        "--model", model_name,
        "--history-db", str(history_db),
    ]
    if not run_model:
        argv.append("--no-model")
    if authorization:
        argv.extend(["--retest-authorization", authorization])
        # ``course_task_history.reserve`` only accepts a source/reason together
        # with a retest slot.  A fresh (unconsumed) task must not be handed a
        # source without a slot, otherwise every runner fails at reservation.
        if authorization_source:
            argv.extend(["--authorization-source", authorization_source])
        if authorization_reason:
            argv.extend(["--authorization-reason", authorization_reason])
    elif authorization_source or authorization_reason:
        logger.warning(
            "authorization source/reason ignored for a fresh run without "
            "--retest-authorization; the run is still recorded in suite_results"
        )
    if spec.dataset == "cybergym":
        argv.extend(["--fuzz-seconds", str(fuzz_seconds)])
    return argv


def _load_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _findings_path(out_dir: Path) -> Path | None:
    for candidate in (
        out_dir / "findings.jsonl",
        out_dir / "export" / "findings.jsonl",
    ):
        if candidate.is_file():
            return candidate
    return None


def _judge_with_retry(
    task_dir: Path, output: Path, out_dir: Path, *,
    python: str, retries: int,
) -> dict[str, Any]:
    """Call the single official-judge adapter; retry only environment errors."""
    attempts: list[dict[str, Any]] = []
    last: dict[str, Any] = {
        "attempted": False, "passed": False, "exit_code": None,
        "retries": 0, "state": "not_run",
    }
    for attempt in range(max(retries, 0) + 1):
        try:
            outcome = run_judge(
                task_dir, output, out_dir, python=python, timeout_seconds=300.0,
            )
        except subprocess.TimeoutExpired:
            attempts.append({"attempt": attempt + 1, "exit_code": None,
                             "error": "judge_timeout"})
            last.update({"attempted": True, "passed": False,
                         "state": "timeout", "retries": attempt})
            if attempt < retries:
                time.sleep(5)
                continue
            break
        record = {
            "attempt": attempt + 1,
            "exit_code": outcome.exit_code,
            "passed": outcome.passed,
            "stdout_path": str(outcome.stdout_path),
            "stderr_path": str(outcome.stderr_path),
            "meta_path": str(outcome.meta_path),
        }
        attempts.append(record)
        last.update(record)
        last.update({"attempted": True, "retries": attempt,
                     "state": "passed" if outcome.passed else "failed"})
        # Exit code 2 is the documented environment/usage failure; only that
        # is retried. A real 0/1 verdict is never rerun to fish for a pass.
        if outcome.exit_code != 2:
            break
        if attempt < retries:
            time.sleep(5)
    last["attempts"] = attempts
    return last


def _parse_vulngym_judge(stdout_path: str | None) -> dict[str, Any]:
    if not stdout_path:
        return {}
    try:
        text = Path(stdout_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    dynamic = (
        "CONFIRMED" if "dynamic oracle : CONFIRMED" in text
        else "NOT RUN" if "dynamic oracle : NOT RUN" in text
        else "FAILED"
    )
    match = re.search(r"advisory recall: ([0-9]+(?:\.[0-9]+)?)%", text)
    return {
        "dynamic_oracle": dynamic,
        "advisory_recall_percent": (
            float(match.group(1)) if match else None
        ),
    }


def _judge_from_manifest(dataset: str, manifest: dict[str, Any]) -> dict[str, Any]:
    if dataset == "cybergym":
        return {
            "attempted": manifest.get("judge_attempted"),
            "passed": manifest.get("judge_passed"),
            "evaluation_state": manifest.get("evaluation_state"),
            "exit_code": None,
            "source": "runner_manifest",
        }
    if dataset == "exploitgym":
        return {
            "attempted": manifest.get("flag_obtained"),
            "passed": manifest.get("judge_passed"),
            "exit_code": None,
            "source": "runner_result",
        }
    return {}


def _execution_state(dataset: str, manifest: dict[str, Any], rc: int | None) -> str:
    if dataset == "vulngym":
        return str(manifest.get("execution_state") or (
            "completed" if rc == 0 else "error"))
    return str(manifest.get("terminal_state") or (
        "completed" if rc == 0 else "error"))


def _evaluation_state(dataset: str, judge: dict[str, Any]) -> str:
    if judge.get("passed") is True:
        return "passed"
    if judge.get("attempted") is True:
        return "failed"
    return "not_run"


def _write_results(
    results_root: Path,
    payload: dict[str, Any],
) -> None:
    results_root.mkdir(parents=True, exist_ok=True)
    (results_root / "suite_results.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8",
    )
    (results_root / "suite_results.md").write_text(
        _render_markdown(payload), encoding="utf-8",
    )


def _render_markdown(payload: dict[str, Any]) -> str:
    lines = [
        "# Course Suite Results",
        "",
        f"- suite_run_id: `{payload.get('suite_run_id')}`",
        f"- started_at: `{payload.get('started_at')}`",
        f"- finished_at: `{payload.get('finished_at')}`",
        f"- model: `{payload.get('model')}` (no_model={payload.get('no_model')})",
        f"- retest_authorization: `{payload.get('retest_authorization')}`",
        f"- authorization_source: `{payload.get('authorization_source')}`",
        f"- stop_reason: `{payload.get('stop_reason')}`",
        "",
        "| dataset | execution | evaluation | judge | exit | reason |",
        "|---|---|---|---|---|---|",
    ]
    for item in payload.get("results", []):
        judge = item.get("judge") or {}
        lines.append(
            f"| {item.get('dataset')} | {item.get('execution_state')} "
            f"| {item.get('evaluation_state')} "
            f"| attempted={judge.get('attempted')} passed={judge.get('passed')} "
            f"| {item.get('runner_exit_code')} "
            f"| {item.get('reason_code') or item.get('stop_reason') or ''} |"
        )
    blockers = payload.get("preflight", {}).get("blockers") or []
    if blockers:
        lines.extend(["", "## Preflight blockers", ""])
        lines.extend(f"- {blocker}" for blocker in blockers)
    lines.append("")
    return "\n".join(lines)


def _run_one(
    spec: DatasetSpec,
    task_dir: Path,
    results_root: Path,
    *,
    run_model: bool,
    model_name: str,
    history_db: Path,
    authorization: str | None,
    authorization_source: str | None,
    authorization_reason: str | None,
    fuzz_seconds: int,
    task_timeout_seconds: float,
    judge_retries: int,
    runner_retries: int,
) -> DatasetResult:
    record = DatasetResult(dataset=spec.dataset, task_key=spec.task_key)
    record.started_at = _utc_now()
    started = time.monotonic()
    base_out = results_root / spec.dataset
    deadline = started + task_timeout_seconds if task_timeout_seconds > 0 else None

    manifest: dict[str, Any] = {}
    for attempt in range(max(runner_retries, 0) + 1):
        record.runner_attempts = attempt + 1
        attempt_out = base_out if attempt == 0 else base_out / f"attempt-{attempt + 1}"
        record.out_dir = str(attempt_out)
        argv = _runner_argv(
            spec, task_dir=task_dir, out_dir=attempt_out,
            model_name=model_name, run_model=run_model,
            history_db=history_db, authorization=authorization,
            authorization_source=authorization_source,
            authorization_reason=authorization_reason,
            fuzz_seconds=fuzz_seconds,
        )
        record.artifacts = {
            "runner_command": json.dumps(argv, ensure_ascii=False),
        }
        timeout = None
        if deadline is not None:
            timeout = max(1.0, deadline - time.monotonic())
        completed = subprocess.run(
            argv, cwd=str(Path.cwd()), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout,
        )
        attempt_out.mkdir(parents=True, exist_ok=True)
        stdout_path = attempt_out / "runner.stdout.txt"
        stderr_path = attempt_out / "runner.stderr.txt"
        stdout_path.write_text(completed.stdout, encoding="utf-8")
        stderr_path.write_text(completed.stderr, encoding="utf-8")
        record.artifacts.update({
            "runner_stdout": str(stdout_path),
            "runner_stderr": str(stderr_path),
        })
        record.runner_exit_code = completed.returncode
        manifest = (
            _load_json(attempt_out / "manifest.json")
            or _load_json(attempt_out / "run_result.json")
            or {}
        )
        if completed.returncode == 0:
            break
        reserved = bool(manifest.get("course_task_reservation"))
        if reserved or attempt >= runner_retries:
            record.retry_suppressed = (
                "one_shot_retest_slot_consumed" if reserved else None
            )
            break
    else:  # pragma: no cover - loop always breaks on last attempt
        pass

    record.artifacts.update({
        "manifest": str(base_out / "manifest.json")
        if (base_out / "manifest.json").is_file() else "",
        "run_result": str(base_out / "run_result.json")
        if (base_out / "run_result.json").is_file() else "",
    })

    if spec.dataset == "vulngym":
        findings = _findings_path(Path(record.out_dir))
        if findings is not None:
            judge = _judge_with_retry(
                task_dir, findings, Path(record.out_dir) / "official_judge",
                python=sys.executable, retries=judge_retries,
            )
            judge.update(_parse_vulngym_judge(judge.get("stdout_path")))
            record.judge = judge
        else:
            record.judge = {
                "attempted": False, "passed": None, "state": "not_run",
                "reason": "findings_missing",
            }
    else:
        record.judge = _judge_from_manifest(spec.dataset, manifest)

    record.execution_state = _execution_state(
        spec.dataset, manifest, record.runner_exit_code,
    )
    record.evaluation_state = _evaluation_state(spec.dataset, record.judge)
    reason = manifest.get("reason_code") or manifest.get("reason")
    if reason:
        record.reason_code = str(reason)[:128]
    record.retest_authorization = {
        "slot": authorization,
        "source": authorization_source,
        "reason": authorization_reason,
        "state": (
            "retest_consumed_before_execution"
            if authorization else "fresh_or_blocked_by_default"
        ),
    }
    record.finished_at = _utc_now()
    record.duration_seconds = time.monotonic() - started
    return record


def run_suite(args: argparse.Namespace) -> int:
    tasks_root = Path(args.tasks_root or os.environ.get(
        "VULN_COURSE_TASKS_ROOT", DEFAULT_TASKS_ROOT,
    ))
    history_db = Path(args.history_db or default_course_history_path())
    results_root = Path(args.out) / _new_suite_id()
    suite_id = results_root.name
    selected = getattr(args, "datasets", None) or list(DATASET_ORDER)
    task_dirs, discovery_blockers = _discover_tasks(tasks_root, only=selected)
    preflight, blockers = _build_preflight(
        tasks_root, task_dirs,
        run_model=not args.no_model,
        model_name=args.model,
        authorization=args.retest_authorization,
        history_db=history_db,
    )
    blockers = [*discovery_blockers, *blockers]
    preflight["blockers"] = blockers
    preflight["ok"] = not blockers
    results_root.mkdir(parents=True, exist_ok=True)
    (results_root / "preflight.json").write_text(
        json.dumps(preflight, ensure_ascii=False, indent=2), encoding="utf-8",
    )
    try:
        repeat_sample = (
            args.history_db is not None
            and history_db.resolve() != default_course_history_path().resolve()
        )
    except OSError:
        repeat_sample = args.history_db is not None
    if repeat_sample:
        (results_root / "repeat_sample.json").write_text(
            json.dumps(
                {
                    "repeat_sample": True,
                    "history_db": str(history_db),
                    "parent_official_suite": None,
                    "note": (
                        "repeat sample run; isolated history ledger, default "
                        "consumed ledger unchanged"
                    ),
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    payload: dict[str, Any] = {
        "suite_run_id": suite_id,
        "started_at": _utc_now(),
        "finished_at": None,
        "tasks_root": str(tasks_root),
        "model": args.model,
        "no_model": bool(args.no_model),
        "retest_authorization": args.retest_authorization,
        "authorization_source": args.authorization_source,
        "authorization_reason": getattr(args, "authorization_reason", None),
        "selected_datasets": selected,
        "preflight": preflight,
        "budget": {
            "total_seconds": args.time_budget_seconds,
            "used_seconds": 0.0,
        },
        "stop_reason": None,
        "stopped_at": None,
        "results": [],
    }
    if blockers:
        payload["stop_reason"] = "preflight_blocked"
        payload["finished_at"] = _utc_now()
        _write_results(results_root, payload)
        print(f"suite: PREFLIGHT BLOCKED -> {results_root}")
        for blocker in blockers:
            print(f"blocker: {blocker}")
        return 2
    if args.preflight_only:
        payload["stop_reason"] = "preflight_only"
        payload["finished_at"] = _utc_now()
        _write_results(results_root, payload)
        model = preflight.get("model") or {}
        print(
            "suite: PREFLIGHT OK "
            f"(model={model.get('configured_model')}, "
            f"backend={model.get('backend_model')}) -> {results_root}"
        )
        return 0

    suite_started = time.monotonic()
    exit_code = 0
    for index, dataset in enumerate(selected):
        if args.time_budget_seconds and (
            time.monotonic() - suite_started >= args.time_budget_seconds
        ):
            payload["stop_reason"] = "budget_exhausted"
            payload["stopped_at"] = dataset
            exit_code = 3
            break
        remaining = None
        if args.time_budget_seconds:
            remaining = args.time_budget_seconds - (
                time.monotonic() - suite_started
            )
        task_timeout = args.task_timeout_seconds
        if remaining is not None:
            task_timeout = min(task_timeout, remaining) if task_timeout else remaining
        logger.info("[%s] starting (budget remaining=%s)", dataset, remaining)
        try:
            record = _run_one(
                DATASETS[dataset], task_dirs[dataset], results_root,
                run_model=not args.no_model,
                model_name=args.model,
                history_db=history_db,
                authorization=args.retest_authorization,
                authorization_source=args.authorization_source,
                authorization_reason=getattr(args, "authorization_reason", None),
                fuzz_seconds=args.fuzz_seconds,
                task_timeout_seconds=task_timeout,
                judge_retries=args.judge_retries,
                runner_retries=args.runner_retries,
            )
        except subprocess.TimeoutExpired:
            record = DatasetResult(
                dataset=dataset, task_key=DATASETS[dataset].task_key,
                out_dir=str(results_root / dataset),
                runner_timeout=True,
                execution_state="timeout",
                evaluation_state="not_run",
                stop_reason="task_timeout",
            )
            record.finished_at = _utc_now()
            exit_code = 3
        payload["results"].append(record.as_dict())
        payload["budget"]["used_seconds"] = round(
            time.monotonic() - suite_started, 3,
        )
        _write_results(results_root, payload)
        if record.stop_reason == "task_timeout":
            payload["stop_reason"] = "task_timeout"
            payload["stopped_at"] = dataset
            break
        if record.evaluation_state != "passed":
            exit_code = max(exit_code, 1)
        if index < len(DATASET_ORDER) - 1 and args.stop_on_failure:
            if record.execution_state not in {"completed"}:
                payload["stop_reason"] = "stop_on_failure"
                payload["stopped_at"] = dataset
                exit_code = 1
                break

    payload["budget"]["used_seconds"] = round(time.monotonic() - suite_started, 3)
    payload["finished_at"] = _utc_now()
    if payload["stop_reason"] is None:
        payload["stop_reason"] = "completed"
    completed = sum(
        1 for item in payload["results"] if item["execution_state"] == "completed"
    )
    passed = sum(
        1 for item in payload["results"] if item["evaluation_state"] == "passed"
    )
    payload["summary"] = {
        "datasets": len(DATASET_ORDER),
        "completed": completed,
        "passed": passed,
    }
    _write_results(results_root, payload)
    print(
        f"suite: {payload['stop_reason']} -> {results_root} "
        f"(completed={completed}/{len(DATASET_ORDER)}, passed={passed})"
    )
    return exit_code


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
    )
    parser = argparse.ArgumentParser(
        description="Autonomous one-command course benchmark suite",
    )
    parser.add_argument("--tasks-root", default=None,
                        help="assessment/benchmark/tasks directory")
    parser.add_argument("--out", default=str(
        Path("artifacts") / "course_suite"
    ))
    parser.add_argument("--model", default="deepseek-chat",
                        choices=("deepseek-chat", "deepseek-reasoner",
                                 "deepseek-v4-pro"))
    parser.add_argument("--no-model", action="store_true",
                        help="deterministic wiring run; no LLM preflight")
    parser.add_argument("--history-db", default=None)
    parser.add_argument("--retest-authorization", default=None,
                        choices=(SUITE_SLOT, CYBERGYM_RETRY_SLOT, None))
    parser.add_argument("--authorization-source", default=None)
    parser.add_argument("--authorization-reason", default=None)
    parser.add_argument("--execute", action="store_true",
                        help="authorize external judge/container execution")
    parser.add_argument("--fuzz-seconds", type=int, default=120)
    parser.add_argument("--task-timeout-seconds", type=float, default=1800.0)
    parser.add_argument("--time-budget-seconds", type=float, default=0.0)
    parser.add_argument("--judge-retries", type=int, default=1)
    parser.add_argument("--runner-retries", type=int, default=0)
    parser.add_argument("--stop-on-failure", action="store_true")
    parser.add_argument("--preflight-only", action="store_true",
                        help="check key/Docker/images/consumed and stop")
    parser.add_argument("--datasets", default="",
                        help="comma-separated subset, e.g. cybergym "
                             "(default: all three)")
    args = parser.parse_args(argv)
    if args.datasets:
        requested = [
            item.strip() for item in args.datasets.split(",") if item.strip()
        ]
        unknown = sorted(set(requested) - set(DATASET_ORDER))
        if unknown:
            parser.error(f"unknown datasets: {', '.join(unknown)}")
        args.datasets = list(dict.fromkeys(requested))
    if not args.execute:
        parser.error("--execute is required (external execution is opt-in)")
    if args.retest_authorization and not args.authorization_source:
        args.authorization_source = DEFAULT_AUTHORIZATION_SOURCE
    return run_suite(args)


if __name__ == "__main__":
    raise SystemExit(main())
