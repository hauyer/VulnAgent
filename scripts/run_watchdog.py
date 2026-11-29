"""Thin CLI wrapper for the VulnAgent zero-strategy deterministic Watchdog.

Example::

    python scripts/run_watchdog.py \\
        --state artifacts/watchdog_run/state.json \\
        --deadline-seconds 1200 \\
        --stall-seconds 180 \\
        --max-restarts 2 \\
        -- python -m vulnagent.benchmark.course_arvo_campaign --help
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from vulnagent.automation.watchdog import ProcessWatchdog, WatchdogConfig


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a VulnAgent command under zero-strategy Watchdog supervision")
    parser.add_argument("--state", required=True, help="Path for watchdog_state.json (must be under artifacts/)")
    parser.add_argument("--log", default="", help="Optional combined child log path")
    parser.add_argument("--heartbeat-dir", default="", help="Optional output directory whose file writes refresh stall heartbeat")
    parser.add_argument("--deadline-seconds", type=float, default=1800.0)
    parser.add_argument("--stall-seconds", type=float, default=300.0)
    parser.add_argument("--max-restarts", type=int, default=2)
    parser.add_argument("--backoff-seconds", type=float, default=3.0)
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Command after '--'")
    args = parser.parse_args(argv)

    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        parser.error("Provide the supervised command after '--'")

    cfg = WatchdogConfig(
        command=tuple(cmd),
        state_path=Path(args.state),
        log_path=Path(args.log) if args.log else None,
        heartbeat_dir=Path(args.heartbeat_dir) if args.heartbeat_dir else None,
        deadline_seconds=args.deadline_seconds,
        stall_seconds=args.stall_seconds,
        max_restarts=args.max_restarts,
        restart_backoff_seconds=args.backoff_seconds,
    )
    outcome = ProcessWatchdog(cfg).run()
    print(json.dumps(outcome.to_dict(), ensure_ascii=False, indent=2))
    return outcome.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
