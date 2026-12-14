"""Explicit human reconciliation for unresolved paid model attempts.

The ledger deliberately parks a timed-out/cancelled HTTP request in
``pending_reconciliation`` instead of guessing that the provider did nothing.
Until a human supplies the provider-billed token count, strict-budget scopes
block new paid calls. This CLI is the missing, auditable interface:

* default action lists unresolved rows and never creates a ledger;
* ``--attempt-id`` plus ``--tokens`` reconciles exactly one row;
* ``--tokens unknown`` passes ``None`` to :meth:`SpendLedger.reconcile`:
  the attempt becomes settled-but-unmetered and its reservation stays spent.

It never writes ``0`` for an unknown remote outcome and never edits evidence.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

from vulnagent.llm.spend_ledger import SpendLedger
from vulnagent.settings import Settings


def _default_ledger() -> str:
    settings = Settings()
    return str(settings.model_spend_ledger_path)


def _read_unresolved(path: Path) -> list[dict[str, Any]]:
    """Read-only query; a missing ledger is an error, not an empty success."""
    if not path.is_file():
        raise FileNotFoundError(path)
    uri = path.resolve().as_uri() + "?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(
            """
            SELECT id, state, reason, scopes, tokens_reserved,
                   tokens_reported, metadata, created_at, settled_at
            FROM attempts
            WHERE state IN ('pending_reconciliation', 'settled_unmetered')
            ORDER BY created_at DESC
            """
        ).fetchall()
    finally:
        connection.close()
    result: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        for key in ("scopes", "metadata"):
            raw = item.get(key)
            try:
                item[key] = json.loads(raw) if raw else ([] if key == "scopes" else {})
            except (TypeError, ValueError):
                item[key] = raw
        result.append(item)
    return result


def _parse_tokens(value: str) -> int | None:
    text = str(value).strip().lower()
    if text in {"unknown", "none", "unmetered"}:
        return None
    try:
        number = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "--tokens must be 'unknown' or a non-negative integer") from exc
    if number < 0:
        raise argparse.ArgumentTypeError("--tokens must be non-negative")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", default="", help="SQLite spend ledger path")
    parser.add_argument("--list", action="store_true", help="list unresolved attempts")
    parser.add_argument("--attempt-id", default="", help="attempt to reconcile")
    parser.add_argument(
        "--tokens",
        default="unknown",
        help="provider-billed token count, or 'unknown' (reservation stays spent)",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    ledger_path = SpendLedger.resolve_path(args.ledger or _default_ledger())

    if not args.attempt_id:
        try:
            rows = _read_unresolved(ledger_path)
        except FileNotFoundError:
            print(json.dumps({
                "schema": "reconcile-spend/1",
                "ledger": str(ledger_path),
                "status": "missing",
                "attempts": [],
            }, ensure_ascii=False, indent=2) if args.json else
                f"ledger not found: {ledger_path}")
            return 2
        except (sqlite3.DatabaseError, OSError) as exc:
            print(f"ledger read failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
        payload = {
            "schema": "reconcile-spend/1",
            "ledger": str(ledger_path),
            "status": "ok",
            "attempts": rows,
        }
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"ledger: {ledger_path}")
            if not rows:
                print("no unresolved attempts")
            for row in rows:
                print(
                    f"{row['id']}  {row['state']}  reason={row.get('reason') or ''}  "
                    f"reserved={row.get('tokens_reserved')}  "
                    f"reported={row.get('tokens_reported')}  "
                    f"created={row.get('created_at')}")
        return 0

    try:
        tokens = _parse_tokens(args.tokens)
    except argparse.ArgumentTypeError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    ledger = SpendLedger.open_existing(ledger_path)
    if ledger is None:
        print(f"ledger not found: {ledger_path}", file=sys.stderr)
        return 2
    try:
        reconciled = ledger.reconcile(args.attempt_id, tokens=tokens)
        attempt = ledger.attempt(args.attempt_id)
        snapshot = ledger.snapshot()
    finally:
        ledger.close()
    result = {
        "schema": "reconcile-spend/1",
        "ledger": str(ledger_path),
        "attempt_id": args.attempt_id,
        "tokens": tokens,
        "reconciled": reconciled,
        "attempt": attempt,
        "quota_snapshot": snapshot.get("quotas", []),
    }
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    elif not reconciled:
        print(
            f"not reconciled: {args.attempt_id} is missing or not in "
            "pending_reconciliation/settled_unmetered")
    else:
        label = "settled-unmetered (reservation kept)" if tokens is None else (
            f"settled with {tokens} tokens")
        print(f"reconciled {args.attempt_id}: {label}")
    return 0 if reconciled else 3


if __name__ == "__main__":
    raise SystemExit(main())
