"""Zero-strategy deterministic Watchdog for unattended VulnAgent runs.

Inspired by external zero-strategy watchdog supervision:
- Zero LLM calls and zero vulnerability decision logic.
- Wraps any bounded CLI command with:
  1. a hard wall-clock ``deadline_seconds`` ceiling,
  2. output-heartbeat stall detection (``stall_seconds``),
  3. bounded crash/stall restarts (``max_restarts``) with optional pre-restart
     health probe (e.g. verifying Docker responsiveness without altering host
     configuration),
  4. atomic JSON state persistence (``watchdog_state.json``) on every transition
     for post-mortem auditing and crash-safe resume.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

HealthProbe = Callable[[], tuple[bool, str]]


@dataclass(frozen=True, slots=True)
class WatchdogConfig:
    """Explicit bounds for one deterministic watchdog session."""

    command: tuple[str, ...]
    state_path: Path
    log_path: Path | None = None
    heartbeat_dir: Path | None = None
    cwd: Path | None = None
    deadline_seconds: float = 1800.0
    stall_seconds: float = 300.0
    max_restarts: int = 2
    restart_backoff_seconds: float = 3.0
    poll_interval_seconds: float = 0.5

    def __post_init__(self) -> None:
        if not self.command:
            raise ValueError("command must be non-empty")
        if self.deadline_seconds <= 0:
            raise ValueError("deadline_seconds must be positive")
        if self.stall_seconds <= 0:
            raise ValueError("stall_seconds must be positive")
        if self.max_restarts < 0:
            raise ValueError("max_restarts cannot be negative")
        if self.poll_interval_seconds <= 0:
            raise ValueError("poll_interval_seconds must be positive")


@dataclass(frozen=True, slots=True)
class WatchdogAttempt:
    """Record of one child process execution attempt."""

    attempt: int
    pid: int | None
    started_at: str
    finished_at: str
    elapsed_seconds: float
    exit_code: int | None
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempt": self.attempt,
            "pid": self.pid,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "exit_code": self.exit_code,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class WatchdogOutcome:
    """Final auditable outcome of a watchdog session."""

    stop_reason: str
    exit_code: int
    attempts: tuple[WatchdogAttempt, ...] = field(default_factory=tuple)
    restarts: int = 0
    elapsed_seconds: float = 0.0
    state_path: Path | None = None
    health_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "zero-strategy-watchdog/1",
            "stop_reason": self.stop_reason,
            "exit_code": self.exit_code,
            "restarts": self.restarts,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "health_note": self.health_note,
            "attempts": [item.to_dict() for item in self.attempts],
        }


class ProcessWatchdog:
    """Pure deterministic process supervisor with deadline and stall bounds."""

    def __init__(
        self,
        config: WatchdogConfig,
        *,
        health_probe: HealthProbe | None = None,
    ) -> None:
        self.config = config
        self.health_probe = health_probe

    def run(self) -> WatchdogOutcome:
        cfg = self.config
        cfg.state_path.parent.mkdir(parents=True, exist_ok=True)
        log_path = cfg.log_path or cfg.state_path.with_suffix(".log")
        log_path.parent.mkdir(parents=True, exist_ok=True)

        session_start = time.monotonic()
        deadline = session_start + cfg.deadline_seconds
        attempts: list[WatchdogAttempt] = []
        restarts = 0
        last_exit = 1
        stop_reason = "failed_nonzero"
        health_note = ""

        for attempt_idx in range(1, cfg.max_restarts + 2):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                stop_reason = "deadline_exceeded"
                break

            if attempt_idx > 1 and self.health_probe is not None:
                ok, note = self.health_probe()
                health_note = note
                if not ok:
                    stop_reason = "health_check_failed"
                    break

            attempt_start_iso = _utc_iso()
            attempt_start = time.monotonic()
            self._persist_state(
                status="running",
                attempt=attempt_idx,
                restarts=restarts,
                elapsed=attempt_start - session_start,
                attempts=attempts,
                health_note=health_note,
            )

            attempt_reason = "completed"
            proc_pid: int | None = None
            exit_code: int | None = None
            with log_path.open("ab") as log_handle:
                header = (
                    f"\n=== watchdog attempt {attempt_idx} ({attempt_start_iso}) ===\n"
                ).encode("utf-8")
                log_handle.write(header)
                log_handle.flush()
                last_size = log_path.stat().st_size
                last_dir_sig = _dir_heartbeat_signature(cfg.heartbeat_dir)
                last_heartbeat = time.monotonic()

                proc = subprocess.Popen(
                    list(cfg.command),
                    cwd=str(cfg.cwd) if cfg.cwd else None,
                    stdout=log_handle,
                    stderr=subprocess.STDOUT,
                )
                proc_pid = proc.pid

                while True:
                    rc = proc.poll()
                    now = time.monotonic()
                    try:
                        size = log_path.stat().st_size
                    except OSError:
                        size = last_size
                    dir_sig = _dir_heartbeat_signature(cfg.heartbeat_dir)
                    if size != last_size or dir_sig != last_dir_sig:
                        last_size = size
                        last_dir_sig = dir_sig
                        last_heartbeat = now

                    if rc is not None:
                        exit_code = int(rc)
                        attempt_reason = "completed" if exit_code == 0 else f"exit_{exit_code}"
                        break

                    if now >= deadline:
                        _terminate_process(proc)
                        exit_code = proc.returncode
                        attempt_reason = "deadline_exceeded"
                        break

                    if (now - last_heartbeat) >= cfg.stall_seconds:
                        _terminate_process(proc)
                        exit_code = proc.returncode
                        attempt_reason = "stall_detected"
                        break

                    time.sleep(min(cfg.poll_interval_seconds, max(0.05, deadline - now)))

            attempt_elapsed = time.monotonic() - attempt_start
            attempts.append(
                WatchdogAttempt(
                    attempt=attempt_idx,
                    pid=proc_pid,
                    started_at=attempt_start_iso,
                    finished_at=_utc_iso(),
                    elapsed_seconds=attempt_elapsed,
                    exit_code=exit_code,
                    reason=attempt_reason,
                )
            )
            last_exit = 0 if exit_code == 0 else (exit_code if exit_code is not None else 124)

            if exit_code == 0:
                stop_reason = "completed"
                break
            if attempt_reason == "deadline_exceeded":
                stop_reason = "deadline_exceeded"
                break
            if attempt_idx <= cfg.max_restarts:
                restarts += 1
                stop_reason = "max_restarts_exceeded"
                backoff = min(cfg.restart_backoff_seconds, max(0.0, deadline - time.monotonic()))
                if backoff > 0:
                    time.sleep(backoff)
            else:
                stop_reason = (
                    "stall_max_restarts" if attempt_reason == "stall_detected" else "max_restarts_exceeded"
                )
                break

        total_elapsed = time.monotonic() - session_start
        outcome = WatchdogOutcome(
            stop_reason=stop_reason,
            exit_code=last_exit,
            attempts=tuple(attempts),
            restarts=restarts,
            elapsed_seconds=total_elapsed,
            state_path=cfg.state_path,
            health_note=health_note,
        )
        self._persist_state(
            status=stop_reason,
            attempt=len(attempts),
            restarts=restarts,
            elapsed=total_elapsed,
            attempts=attempts,
            health_note=health_note,
            exit_code=last_exit,
        )
        return outcome

    def _persist_state(
        self,
        *,
        status: str,
        attempt: int,
        restarts: int,
        elapsed: float,
        attempts: Sequence[WatchdogAttempt],
        health_note: str = "",
        exit_code: int | None = None,
    ) -> None:
        payload = {
            "schema": "zero-strategy-watchdog/1",
            "status": status,
            "command": list(self.config.command),
            "deadline_seconds": self.config.deadline_seconds,
            "stall_seconds": self.config.stall_seconds,
            "max_restarts": self.config.max_restarts,
            "current_attempt": attempt,
            "restarts": restarts,
            "elapsed_seconds": round(elapsed, 3),
            "exit_code": exit_code,
            "health_note": health_note,
            "updated_at": _utc_iso(),
            "attempts": [item.to_dict() for item in attempts],
        }
        tmp = self.config.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, self.config.state_path)


def _terminate_process(proc: subprocess.Popen[Any]) -> None:
    try:
        proc.terminate()
        proc.wait(timeout=5.0)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=3.0)
        except Exception:
            pass


def _dir_heartbeat_signature(directory: Path | None) -> tuple[int, int]:
    """Return ``(file_count, latest_mtime_ns)`` for files under ``directory``."""
    if directory is None or not directory.exists():
        return (0, 0)
    count = 0
    latest = 0
    try:
        for root, _dirs, files in os.walk(directory):
            for name in files:
                count += 1
                try:
                    st = os.stat(os.path.join(root, name))
                    if st.st_mtime_ns > latest:
                        latest = st.st_mtime_ns
                except OSError:
                    continue
    except OSError:
        return (count, latest)
    return (count, latest)


def _utc_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


__all__ = [
    "HealthProbe",
    "ProcessWatchdog",
    "WatchdogAttempt",
    "WatchdogConfig",
    "WatchdogOutcome",
]
