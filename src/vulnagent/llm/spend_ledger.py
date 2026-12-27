"""Persistent, atomic spend reservations for remote model requests (COST-02).

The existing :class:`vulnagent.llm.budget.BudgetLedger` is an in-process ledger:
it is exact for one run, and useless against the two failure modes measured in
the cost audit — several processes sharing one metered account, and a burst of
concurrent calls each passing the same pre-check. This module adds the missing
*pre-send* half:

* quotas are rows, not instance counters, so a restart does not forget spend;
* every HTTP attempt reserves its request slot and payload bytes in one
  ``BEGIN IMMEDIATE`` transaction across every scope (account / day / batch /
  task), so a partial reservation can never survive;
* settlement is idempotent, and an attempt that timed out stays in
  ``pending_reconciliation`` instead of pretending the server did nothing;
* tokens are recorded per attempt when the provider reports them, but token
  quota is only reserved when the caller supplies a real upper bound — character
  counts divided by a constant are not an upper bound.

Costs are *not* stored as floats: ``settled_cost_units`` is an integer count of
the smallest billing unit (with an explicit ``currency``), which keeps platform
points and USD from being added together by accident.
"""

from __future__ import annotations

import json
import os
import random
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from vulnagent.settings import Settings
from vulnagent.utils.process_liveness import process_is_alive

LEDGER_SCHEMA = "model-spend-ledger/1"

# No CHECK on the remaining balances: consuming beyond a lowered limit must stay
# recorded as a negative balance, otherwise raising the limit later would invent
# capacity that was already spent. The configured limit is the authority; the
# balance is "limit - consumed" and may be negative.
_QUOTAS_DDL = """
    CREATE TABLE {if_not_exists}quotas (
        scope TEXT PRIMARY KEY,
        calls_left INTEGER NOT NULL,
        bytes_left INTEGER NOT NULL,
        tokens_left INTEGER,
        calls_limit INTEGER NOT NULL DEFAULT -1,
        bytes_limit INTEGER NOT NULL DEFAULT -1,
        tokens_limit INTEGER NOT NULL DEFAULT -1,
        updated_at TEXT NOT NULL
    )
"""


class SpendBlocked(RuntimeError):
    """Quota is exhausted, missing or unusable; the request must not be sent.

    ``code`` mirrors the structured API vocabulary. Like
    :class:`vulnagent.llm.remote_policy.RemoteCallDenied` it must not be caught
    by a degradation path that silently starts a different paid call.
    """

    code = "SPEND_BLOCKED"

    def __init__(self, reason: str, *, scope: str | None = None) -> None:
        self.reason = reason
        self.scope = scope
        super().__init__(f"{reason}:{scope}" if scope else reason)


@dataclass(frozen=True, slots=True)
class SpendQuota:
    """Deterministic limits for one scope. ``None`` means "not limited here"."""

    scope: str
    calls: int | None
    bytes: int | None
    tokens: int | None = None


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_attempt_id(prefix: str = "attempt") -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


def day_scope(moment: datetime | None = None) -> str:
    stamp = moment or datetime.now(timezone.utc)
    return f"day:{stamp.date().isoformat()}"


#: A transient ``inflight_limit`` refusal is a concurrency collision, not an
#: exhausted budget: wait briefly (jittered) and try to reserve again before
#: reporting the call as blocked.  The schedule is capped at three waits and
#: six seconds in total so an interactive turn never stalls for long.
INFLIGHT_RETRY_MAX_ATTEMPTS = 3
INFLIGHT_RETRY_TOTAL_SECONDS = 6.0
INFLIGHT_RETRY_BASE_SECONDS = 0.25
INFLIGHT_RETRY_MAX_SINGLE_SECONDS = 2.0


def inflight_backoff_delays(
    *,
    attempts: int = INFLIGHT_RETRY_MAX_ATTEMPTS,
    total_seconds: float = INFLIGHT_RETRY_TOTAL_SECONDS,
    base_seconds: float = INFLIGHT_RETRY_BASE_SECONDS,
    max_single_seconds: float = INFLIGHT_RETRY_MAX_SINGLE_SECONDS,
    random_source: Callable[[], float] | None = None,
) -> tuple[float, ...]:
    """Return a bounded, jittered wait schedule for ``inflight_limit`` blocks.

    Each step grows exponentially from ``base_seconds`` up to
    ``max_single_seconds`` and is scaled by a jitter factor in ``[0.5, 1.0)``
    so two contenders that collided rarely wake at the same instant.  The
    returned delays never exceed ``attempts`` entries or ``total_seconds``.
    """

    if attempts <= 0 or total_seconds <= 0:
        return ()
    rand = random_source or random.random
    delays: list[float] = []
    spent = 0.0
    for index in range(int(attempts)):
        remaining = total_seconds - spent
        if remaining <= 0:
            break
        ceiling = min(
            max(0.0, float(max_single_seconds)),
            max(0.0, float(base_seconds)) * (2 ** index),
        )
        if ceiling <= 0:
            break
        draw = float(rand())
        jitter = 0.5 + 0.5 * max(0.0, min(1.0, draw))
        delay = min(ceiling * jitter, remaining)
        if delay <= 0:
            break
        delays.append(delay)
        spent += delay
    return tuple(delays)


def is_inflight_block(exc: BaseException) -> bool:
    """True only for the transient concurrency refusal of the spend ledger."""

    return isinstance(exc, SpendBlocked) and getattr(exc, "reason", "") == "inflight_limit"


class SpendLedger:
    """SQLite-backed quota ledger shared by every process on this machine."""

    @staticmethod
    def resolve_path(path: str | Path) -> Path:
        """Resolve a configured ledger path; relative means repo root."""

        resolved = Path(path)
        if not resolved.is_absolute():
            # Repo-relative by contract; never a drive root.
            resolved = Path(__file__).resolve().parents[3] / resolved
        return resolved

    @classmethod
    def open_existing(
        cls, path: str | Path
    ) -> "SpendLedger | None":
        """Open an already-created ledger without creating or seeding one."""

        resolved = cls.resolve_path(path)
        if not resolved.is_file():
            return None
        return cls(resolved, recover_on_open=False)

    def __init__(
        self,
        path: str | Path,
        *,
        max_inflight_attempts: int = 2,
        require_token_upper_bound: bool = False,
        inflight_ttl_seconds: int = 900,
        recover_on_open: bool = True,
    ) -> None:
        self.path = self.resolve_path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        # No trusted pre-send token bound exists, so concurrent attempts could
        # each pass the same balance check. The cap bounds that overshoot; 0
        # disables it. ``require_token_upper_bound`` is the strict alternative:
        # a token-limited scope then refuses any attempt without a real bound.
        self.max_inflight_attempts = max(0, int(max_inflight_attempts))
        # A killed process never calls settle/mark_pending, so its ``reserved``
        # row would otherwise block every later call forever. Only attempts that
        # can still be in flight count against the concurrency cap; older rows
        # keep their reservation (no refund) and remain visible for reconciliation.
        self.inflight_ttl_seconds = max(0, int(inflight_ttl_seconds))
        self.require_token_upper_bound = bool(require_token_upper_bound)
        self._daily_limits: tuple[int, int, int] | None = None
        self._task_limits: tuple[int, int, int] | None = None
        # Embedding/rerank calls get their own task quota namespace
        # (``task:<scope>:embed``) so an indexing pass cannot exhaust the chat
        # budget of the same task.
        self._task_embed_limits: tuple[int, int, int] | None = None
        self._task_rerank_limits: tuple[int, int, int] | None = None
        self._seeded_day: str | None = None
        self._seeded_tasks: set[str] = set()
        self._connection = sqlite3.connect(
            self.path, timeout=30.0, isolation_level=None, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA busy_timeout = 30000")
        self._connection.execute(
            _QUOTAS_DDL.format(if_not_exists="IF NOT EXISTS "))
        self._migrate_quota_balances()
        self._migrate_quota_limits()
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS attempts (
                id TEXT PRIMARY KEY,
                scopes TEXT NOT NULL,
                nbytes INTEGER NOT NULL CHECK(nbytes >= 0),
                tokens_reserved INTEGER NOT NULL DEFAULT 0,
                tokens_reported INTEGER,
                cost_units INTEGER,
                currency TEXT,
                state TEXT NOT NULL DEFAULT 'reserved',
                reason TEXT,
                metadata TEXT,
                created_at TEXT NOT NULL,
                settled_at TEXT,
                owner_pid INTEGER
            )
            """
        )
        self._connection.execute(
            "CREATE INDEX IF NOT EXISTS attempts_state ON attempts(state)")

        self._owners_ready = False
        if recover_on_open:
            try:
                self._ensure_owner_column()
                if self.inflight_ttl_seconds:
                    self.sweep_stale_reservations(skip_live_owners=True)
            except BaseException:
                self.close()
                raise

    def _ensure_owner_column(self) -> None:
        """Migrate on writable use only. Serialize concurrent legacy upgrades."""
        with self._lock, self._connection:
            if self._owners_ready:
                return
            self._connection.execute("BEGIN IMMEDIATE")
            if not any(r["name"] == "owner_pid" for r in self._connection.execute(
                    "PRAGMA table_info(attempts)")):
                self._connection.execute("ALTER TABLE attempts ADD COLUMN owner_pid INTEGER")
        self._owners_ready = True

    # ------------------------------------------------------------- lifecycle
    def _migrate_quota_balances(self) -> None:
        """Rebuild legacy quota tables whose CHECK forbids negative balances.

        ``CHECK(calls_left >= 0)`` makes it impossible to remember that a
        lowered limit was already over-consumed. Only balances move; attempt
        rows are untouched, so the migration cannot change spend history.
        """

        row = self._connection.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'quotas'"
        ).fetchone()
        definition = str(row["sql"] or "") if row is not None else ""
        if "CHECK(calls_left" not in definition:
            return
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            self._connection.execute(
                "ALTER TABLE quotas RENAME TO quotas_legacy_checks")
            self._connection.execute(_QUOTAS_DDL.format(if_not_exists=""))
            self._connection.execute(
                """
                INSERT INTO quotas(
                    scope, calls_left, bytes_left, tokens_left,
                    calls_limit, bytes_limit, tokens_limit, updated_at
                )
                SELECT scope, calls_left, bytes_left, tokens_left,
                       calls_limit, bytes_limit, tokens_limit, updated_at
                FROM quotas_legacy_checks
                """
            )
            self._connection.execute("DROP TABLE quotas_legacy_checks")
            self._connection.commit()
        except BaseException:
            self._connection.rollback()
            raise

    def _migrate_quota_limits(self) -> None:
        """Add limit columns to a ledger created before configuration deltas.

        ``-1`` means "limit unknown". A legacy row keeps its current balance and
        simply records the next configured limit, so an upgrade cannot hand the
        account a second full budget.
        """

        columns = {
            row["name"]
            for row in self._connection.execute("PRAGMA table_info(quotas)")
        }
        for name in ("calls_limit", "bytes_limit", "tokens_limit"):
            if name not in columns:
                self._connection.execute(
                    f"ALTER TABLE quotas ADD COLUMN {name} INTEGER NOT NULL DEFAULT -1"
                )

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> "SpendLedger":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # ------------------------------------------------------------ quota seed
    def ensure_quota(self, quota: SpendQuota) -> None:
        """Seed a quota, or re-base its balance when the limit changed.

        Re-seeding must not refill what was already spent, and lowering a limit
        must not be silently ignored. The balance therefore moves by the *delta*
        between the stored and the configured limit; the first time a legacy row
        learns its limit the balance is kept as-is (used amount unknown).
        """

        calls_limit = int(quota.calls if quota.calls is not None else 2 ** 31 - 1)
        bytes_limit = int(quota.bytes if quota.bytes is not None else 2 ** 31 - 1)
        tokens_limit = int(quota.tokens) if quota.tokens is not None else -1
        with self._lock:
            self._connection.execute(
                """
                INSERT INTO quotas(
                    scope, calls_left, bytes_left, tokens_left,
                    calls_limit, bytes_limit, tokens_limit, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scope) DO UPDATE SET
                    calls_left = CASE
                        WHEN quotas.calls_limit < 0 THEN quotas.calls_left
                        ELSE quotas.calls_left
                             + excluded.calls_limit - quotas.calls_limit
                    END,
                    bytes_left = CASE
                        WHEN quotas.bytes_limit < 0 THEN quotas.bytes_left
                        ELSE quotas.bytes_left
                             + excluded.bytes_limit - quotas.bytes_limit
                    END,
                    tokens_left = CASE
                        WHEN excluded.tokens_limit < 0 THEN quotas.tokens_left
                        WHEN quotas.tokens_limit < 0 THEN COALESCE(
                            quotas.tokens_left, excluded.tokens_limit)
                        ELSE COALESCE(quotas.tokens_left, excluded.tokens_limit)
                             + excluded.tokens_limit - quotas.tokens_limit
                    END,
                    calls_limit = excluded.calls_limit,
                    bytes_limit = excluded.bytes_limit,
                    tokens_limit = excluded.tokens_limit,
                    updated_at = excluded.updated_at
                """,
                (
                    quota.scope,
                    calls_limit,
                    bytes_limit,
                    tokens_limit if tokens_limit >= 0 else None,
                    calls_limit,
                    bytes_limit,
                    tokens_limit,
                    utc_now(),
                ),
            )

    def ensure_scopes(self, quotas: Iterable[SpendQuota]) -> None:
        for quota in quotas:
            self.ensure_quota(quota)

    # -------------------------------------------------------------- reserve
    def reserve(
        self,
        attempt_id: str,
        scopes: Iterable[str],
        body_bytes: int,
        *,
        tokens: int | None = None,
        metadata: Mapping[str, Any] | None = None,
        block_on_unresolved: bool = False,
    ) -> bool:
        """Atomically reserve one attempt across every scope.

        Returns ``True`` when this call created the reservation and ``False``
        when the same ``attempt_id`` was already reserved (no second deduction).
        Raises :class:`SpendBlocked` when any scope is missing or exhausted; the
        whole transaction is rolled back, so no scope is charged partially.

        ``block_on_unresolved`` enforces "unknown usage stops new spend": any
        attempt in these scopes that is still pending reconciliation, or settled
        without provider-reported usage, blocks the next paid request until it is
        reconciled via :meth:`reconcile`.
        """

        keys = tuple(dict.fromkeys(str(scope) for scope in scopes))
        if type(body_bytes) is not int or body_bytes < 0:
            raise SpendBlocked("invalid_request_size")
        if not attempt_id or not keys or not all(keys):
            raise SpendBlocked("missing_scope")
        if tokens is not None and (type(tokens) is not int or tokens < 0):
            raise SpendBlocked("invalid_token_reservation")

        payload = json.dumps(dict(metadata or {}), ensure_ascii=False, sort_keys=True)
        if not self._owners_ready:
            self._ensure_owner_column()
        # Recovery must survive the rollback of a refused reservation. Use
        # exactly the same cutoff for the sweep and the in-flight count.
        now = datetime.now(timezone.utc)
        cutoff = None
        if self.inflight_ttl_seconds:
            cutoff = (now - timedelta(seconds=self.inflight_ttl_seconds)).isoformat(
                timespec="seconds")
            self.sweep_stale_reservations(now=now, skip_live_owners=True)
        with self._lock:
            if self._connection.in_transaction:  # pragma: no cover - defensive
                raise SpendBlocked("unexpected_open_transaction")
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                existing = self._connection.execute(
                    "SELECT state FROM attempts WHERE id = ?", (attempt_id,)
                ).fetchone()
                if existing is not None:
                    self._connection.rollback()
                    return False
                if self.require_token_upper_bound and tokens is None:
                    for key in keys:
                        row = self._connection.execute(
                            "SELECT tokens_limit FROM quotas WHERE scope = ?",
                            (key,),
                        ).fetchone()
                        if row is not None and int(row["tokens_limit"] or -1) >= 0:
                            raise SpendBlocked(
                                "token_upper_bound_required", scope=key)
                if self.max_inflight_attempts > 0:
                    for key in keys:
                        inflight = self._connection.execute(
                            """
                            SELECT COUNT(*) AS n FROM attempts AS a
                            WHERE a.state = 'reserved'
                              AND (? IS NULL OR a.created_at >= ?)
                              AND json_valid(a.scopes)
                              AND EXISTS (
                                  SELECT 1 FROM json_each(a.scopes) AS s
                                  WHERE s.value = ? COLLATE BINARY
                              )
                            """,
                            # Strict consumers retain the concurrency bound on
                            # overdue but still-owned requests.
                            (None if block_on_unresolved else cutoff, cutoff, key),
                        ).fetchone()
                        if int(inflight["n"] or 0) >= self.max_inflight_attempts:
                            raise SpendBlocked("inflight_limit", scope=key)
                if block_on_unresolved:
                    # Isolate the block to the narrowest scope this call owns:
                    # an unresolved attempt in one task must not lock the whole
                    # account. ``task:*`` wins over ``batch:*``; calls with no
                    # task/batch attribution still check every scope they touch
                    # (account/day), preserving the strict-budget default.
                    narrow = [key for key in keys if key.startswith("task:")]
                    if not narrow:
                        narrow = [key for key in keys if key.startswith("batch:")]
                    for key in (narrow or list(keys)):
                        unresolved = self._connection.execute(
                            """
                            SELECT COUNT(*) AS n FROM attempts AS a
                            WHERE a.state IN ('pending_reconciliation',
                                              'settled_unmetered')
                              AND a.id != ?
                              AND json_valid(a.scopes)
                              AND EXISTS (
                                  SELECT 1 FROM json_each(a.scopes) AS s
                                  WHERE s.value = ? COLLATE BINARY
                              )
                            """,
                            (attempt_id, key),
                        ).fetchone()
                        if int(unresolved["n"] or 0) > 0:
                            raise SpendBlocked("usage_unresolved", scope=key)
                self._connection.execute(
                    """
                    INSERT INTO attempts(
                        id, scopes, nbytes, tokens_reserved, state, metadata, created_at, owner_pid
                    ) VALUES (?, ?, ?, ?, 'reserved', ?, ?, ?)
                    """,
                    (
                        attempt_id,
                        json.dumps(keys),
                        body_bytes,
                        int(tokens or 0),
                        payload,
                        utc_now(),
                        os.getpid(),
                    ),
                )
                for key in keys:
                    changed = self._connection.execute(
                        """
                        UPDATE quotas
                        SET calls_left = calls_left - 1,
                            bytes_left = bytes_left - ?,
                            tokens_left = CASE
                                WHEN tokens_left IS NULL THEN NULL
                                ELSE tokens_left - ?
                            END,
                            updated_at = ?
                        WHERE scope = ?
                          AND calls_left >= 1
                          AND bytes_left >= ?
                          AND (tokens_left IS NULL OR tokens_left > 0)
                          AND (tokens_left IS NULL OR tokens_left >= ?)
                        """,
                        (
                            body_bytes,
                            int(tokens or 0),
                            utc_now(),
                            key,
                            body_bytes,
                            int(tokens or 0),
                        ),
                    ).rowcount
                    if changed != 1:
                        raise SpendBlocked("quota_missing_or_exhausted", scope=key)
                self._connection.commit()
                return True
            except BaseException:
                self._connection.rollback()
                raise

    # -------------------------------------------------------------- settle
    def settle(
        self,
        attempt_id: str,
        *,
        tokens: int | None = None,
        cost_units: int | None = None,
        currency: str | None = None,
        state: str = "settled",
    ) -> bool:
        """Close an attempt once. Repeated settlement does not double-count.

        ``reserve`` already removed ``tokens_reserved`` from every scope, so
        settlement adjusts by the *difference* between the reservation and the
        reported usage: ``reserved - reported`` is added back. Charging the
        reported tokens a second time would bill one call twice. When the provider
        reports nothing, the reservation is kept and the attempt stays visibly
        unmetered.
        """

        if tokens is not None and (type(tokens) is not int or tokens < 0):
            raise SpendBlocked("invalid_reported_tokens")
        with self._lock:
            if self._connection.in_transaction:  # pragma: no cover - defensive
                raise SpendBlocked("unexpected_open_transaction")
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute(
                    "SELECT scopes, state, tokens_reserved FROM attempts WHERE id = ?",
                    (attempt_id,),
                ).fetchone()
                if row is None or row["state"] not in (
                        "reserved", "pending_reconciliation"):
                    self._connection.rollback()
                    return False
                cursor = self._connection.execute(
                    """
                    UPDATE attempts
                    SET state = ?, tokens_reported = ?, cost_units = ?,
                        currency = ?, settled_at = ?
                    WHERE id = ? AND state IN ('reserved', 'pending_reconciliation')
                    """,
                    (state, tokens, cost_units, currency, utc_now(), attempt_id),
                )
                if cursor.rowcount != 1:
                    self._connection.rollback()
                    return False
                reserved = int(row["tokens_reserved"] or 0)
                actual = reserved if tokens is None else int(tokens)
                self._apply_token_delta(row["scopes"], reserved - actual)
                self._connection.commit()
                return True
            except BaseException:
                self._connection.rollback()
                raise

    def _apply_token_delta(self, scopes_json: str, delta: int) -> None:
        """Add ``delta`` to each scope's token balance (no-op when zero)."""

        if delta == 0:
            return
        for key in json.loads(scopes_json):
            self._connection.execute(
                """
                UPDATE quotas
                SET tokens_left = CASE
                        WHEN tokens_left IS NULL THEN NULL
                        ELSE tokens_left + ?
                    END,
                    updated_at = ?
                WHERE scope = ?
                """,
                (int(delta), utc_now(), key),
            )

    def reconcile(self, attempt_id: str, *, tokens: int | None) -> bool:
        """Resolve an unresolved attempt at most once, across processes.

        The state read, the conditional update and the balance adjustment happen
        inside one ``BEGIN IMMEDIATE`` transaction. Two processes may both call
        this; the second sees the committed state (or loses the conditional
        update) and returns ``False`` without touching the budget.

        ``tokens=None`` clears the blocking state while leaving the attempt
        visibly unmetered; the reservation stays spent.
        """

        if tokens is not None and (type(tokens) is not int or tokens < 0):
            raise SpendBlocked("invalid_reported_tokens")
        with self._lock:
            if self._connection.in_transaction:  # pragma: no cover - defensive
                raise SpendBlocked("unexpected_open_transaction")
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute(
                    """
                    SELECT scopes, state, tokens_reserved FROM attempts
                    WHERE id = ?
                    """,
                    (attempt_id,),
                ).fetchone()
                if row is None or row["state"] not in (
                        "pending_reconciliation", "settled_unmetered"):
                    self._connection.rollback()
                    return False
                cursor = self._connection.execute(
                    """
                    UPDATE attempts
                    SET state = 'settled', tokens_reported = ?, settled_at = ?
                    WHERE id = ?
                      AND state IN ('pending_reconciliation', 'settled_unmetered')
                    """,
                    (tokens, utc_now(), attempt_id),
                )
                if cursor.rowcount != 1:
                    self._connection.rollback()
                    return False
                reserved = int(row["tokens_reserved"] or 0)
                actual = reserved if tokens is None else int(tokens)
                self._apply_token_delta(row["scopes"], reserved - actual)
                self._connection.commit()
                return True
            except BaseException:
                self._connection.rollback()
                raise

    def mark_pending(self, attempt_id: str, reason: str) -> bool:
        """A timeout/transport failure: the server may still have executed it."""

        with self._lock:
            cursor = self._connection.execute(
                """
                UPDATE attempts
                SET state = 'pending_reconciliation', reason = ?
                WHERE id = ? AND state = 'reserved'
                """,
                (reason, attempt_id),
            )
            return cursor.rowcount == 1

    def sweep_stale_reservations(
        self,
        *,
        now: datetime | None = None,
        ttl_seconds: int | None = None,
        reason: str = "stale_inflight_orphan",
        skip_live_owners: bool = False,
    ) -> list[str]:
        """Move expired crashed ``reserved`` attempts into ``pending_reconciliation``.

        A hard-killed process leaves its reservation in ``state='reserved'``
        forever.  Once ``ttl_seconds`` elapses, this atomic sweep surfaces
        those orphans in ``unresolved`` so operators and :meth:`reconcile` can
        close them. Automatic recovery skips live owners. Explicit sweeps
        retain the existing administrative override for known abandoned calls.
        Quotas are NEVER refunded here (AGENTS.md §12.1: a crash
        does not prove the remote provider did not execute the call).
        """
        effective_ttl = (
            self.inflight_ttl_seconds
            if ttl_seconds is None
            else max(0, int(ttl_seconds))
        )
        reference = now or datetime.now(timezone.utc)
        cutoff = (reference - timedelta(seconds=effective_ttl)).isoformat(
            timespec="seconds"
        )
        if not self._owners_ready:
            self._ensure_owner_column()
        with self._lock:
            if self._connection.in_transaction:  # pragma: no cover - defensive
                raise SpendBlocked("unexpected_open_transaction")
            if not self._connection.execute(
                "SELECT 1 FROM attempts WHERE state = 'reserved' AND created_at < ? LIMIT 1",
                (cutoff,),
            ).fetchone():
                return []
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                rows = self._connection.execute(
                    """
                    SELECT id, owner_pid FROM attempts
                    WHERE state = 'reserved' AND created_at < ?
                    ORDER BY created_at, id
                    """,
                    (cutoff,),
                ).fetchall()
                swept: list[str] = []
                live: dict[int, bool] = {}
                for row in rows:
                    pid = row["owner_pid"]
                    if skip_live_owners and pid is not None:
                        if type(pid) is not int or not 0 < pid < 2**31:
                            continue
                        if pid not in live:
                            live[pid] = pid == os.getpid() or process_is_alive(pid)
                        if live[pid]:
                            continue
                    aid = str(row["id"])
                    cur = self._connection.execute(
                        """
                        UPDATE attempts
                        SET state = 'pending_reconciliation', reason = ?
                        WHERE id = ? AND state = 'reserved'
                        """,
                        (reason, aid),
                    )
                    if cur.rowcount == 1:
                        swept.append(aid)
                self._connection.commit()
                return swept
            except BaseException:
                self._connection.rollback()
                raise

    def verify_budget_conservation(self, scope: str) -> dict[str, Any]:
        """Check calls, bytes and tokens using one consistent read transaction."""
        snap = self.snapshot(scope=scope)
        quotas = snap.get("quotas") or []
        if not quotas:
            return {"scope": scope, "found": False, "conserved": False, "drift": None}
        q = quotas[0]
        deltas = {}
        for unit in ("calls", "bytes"):
            cap = q[f"{unit}_limit"]
            deltas[f"{unit}_drift"] = (
                q[f"{unit}_left"] + q[f"{unit}_charged"] - cap if cap >= 0 else None
            )
        amounts_ok = all(delta in (0, None) for delta in deltas.values())
        limit = q.get("tokens_limit")
        avail = q.get("tokens_available")
        settled = int(q.get("tokens_settled") or 0)
        inflight = int(q.get("tokens_inflight") or 0)
        pending = int(q.get("tokens_pending_reconciliation") or 0)
        if limit is None or int(limit) < 0 or avail is None:
            return {
                "scope": scope,
                "found": True,
                "conserved": amounts_ok,
                **deltas,
                "unbounded_tokens": True,
                "drift": 0,
            }
        expected_avail = int(limit) - settled - inflight - pending
        drift = int(avail) - expected_avail
        return {
            "scope": scope,
            "found": True,
            "tokens_limit": int(limit),
            "tokens_settled": settled,
            "tokens_inflight": inflight,
            "tokens_pending_reconciliation": pending,
            "tokens_available": int(avail),
            "expected_available": expected_avail,
            "drift": drift,
            **deltas,
            "conserved": drift == 0 and amounts_ok,
        }

    def release(self, attempt_id: str, reason: str = "released") -> bool:
        """Return a reservation that never left the process (policy denial).

        Refund happens only if this call actually flips ``reserved`` to
        ``released``; a concurrent release loses the conditional update and
        performs no second refund.
        """

        with self._lock:
            if self._connection.in_transaction:  # pragma: no cover - defensive
                raise SpendBlocked("unexpected_open_transaction")
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute(
                    "SELECT scopes, nbytes, tokens_reserved, state FROM attempts "
                    "WHERE id = ?",
                    (attempt_id,),
                ).fetchone()
                if row is None or row["state"] != "reserved":
                    self._connection.rollback()
                    return False
                cursor = self._connection.execute(
                    "UPDATE attempts SET state = 'released', reason = ?, settled_at = ? "
                    "WHERE id = ? AND state = 'reserved'",
                    (reason, utc_now(), attempt_id),
                )
                if cursor.rowcount != 1:
                    self._connection.rollback()
                    return False
                for key in json.loads(row["scopes"]):
                    self._connection.execute(
                        """
                        UPDATE quotas
                        SET calls_left = calls_left + 1,
                            bytes_left = bytes_left + ?,
                            tokens_left = CASE
                                WHEN tokens_left IS NULL THEN NULL
                                ELSE tokens_left + ?
                            END,
                            updated_at = ?
                        WHERE scope = ?
                        """,
                        (row["nbytes"], row["tokens_reserved"], utc_now(), key),
                    )
                self._connection.commit()
                return True
            except BaseException:
                self._connection.rollback()
                raise

    # ------------------------------------------------------------ reporting
    def attempt(self, attempt_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM attempts WHERE id = ?", (attempt_id,)
            ).fetchone()
        if row is None:
            return None
        payload = dict(row)
        payload["scopes"] = json.loads(payload["scopes"])
        payload["metadata"] = json.loads(payload["metadata"] or "{}")
        return payload

    def attempts(self, *, limit: int | None = 5000) -> list[dict[str, Any]]:
        """Every recorded attempt, oldest first, for usage reporting only."""

        query = "SELECT * FROM attempts ORDER BY created_at"
        with self._lock:
            if limit is None:
                rows = self._connection.execute(query).fetchall()
            else:
                rows = self._connection.execute(
                    f"{query} LIMIT ?", (max(0, int(limit)),)).fetchall()
        payload: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["scopes"] = json.loads(item["scopes"])
            item["metadata"] = json.loads(item["metadata"] or "{}")
            payload.append(item)
        return payload

    def get_attempt(self, attempt_id: str) -> dict[str, Any] | None:
        """One attempt by id, or ``None`` when the ledger never saw it."""

        return self.attempt(attempt_id)

    def usage_aggregate(self) -> list[dict[str, Any]]:
        """Full-ledger totals grouped by model/operation, computed inside SQLite.

        Never build a total from ``attempts(limit=...)``: a display limit must not
        change the reported spend.
        """

        agent = "json_extract(metadata, '$.agent')"
        query = f"""
            SELECT
                json_extract(metadata, '$.model') AS model,
                json_extract(metadata, '$.operation') AS operation,
                {agent} AS agent,
                COUNT(*) AS attempts,
                SUM(CASE WHEN state = 'settled' THEN 1 ELSE 0 END) AS settled,
                SUM(CASE WHEN state = 'settled'
                          AND tokens_reported IS NOT NULL THEN 1 ELSE 0 END)
                    AS metered,
                SUM(CASE WHEN state = 'settled'
                          AND tokens_reported IS NULL THEN 1 ELSE 0 END)
                    AS unmetered,
                SUM(CASE WHEN state = 'settled_unmetered' THEN 1 ELSE 0 END)
                    AS unresolved,
                SUM(CASE WHEN state = 'pending_reconciliation' THEN 1 ELSE 0 END)
                    AS pending,
                SUM(CASE WHEN state = 'reserved' THEN 1 ELSE 0 END) AS reserved,
                SUM(CASE WHEN state = 'released' THEN 1 ELSE 0 END) AS released,
                COALESCE(SUM(CASE WHEN state = 'settled'
                                  THEN COALESCE(tokens_reported, 0) ELSE 0 END), 0)
                    AS tokens,
                MIN(created_at) AS first_seen,
                MAX(created_at) AS last_seen
            FROM attempts
            GROUP BY model, operation, agent
            ORDER BY model, operation, agent
        """
        with self._lock:
            rows = self._connection.execute(query).fetchall()
        return [dict(row) for row in rows]

    def report_snapshot(self) -> dict[str, Any]:
        """One consistent read transaction for the usage center.

        Quotas, attempt states and per-model totals must describe the same
        instant; reading them in three separate statements can mix a settlement
        into the totals that the balance read missed.
        """

        with self._lock:
            self._connection.execute("BEGIN")
            try:
                quota_rows = self._connection.execute(
                    "SELECT * FROM quotas ORDER BY scope").fetchall()
                state_rows = self._connection.execute(
                    """
                    SELECT state, COUNT(*) AS n,
                           COALESCE(SUM(tokens_reported), 0) AS tokens
                    FROM attempts GROUP BY state
                    """).fetchall()
                aggregate = [dict(row) for row in self._connection.execute(
                    """
                    SELECT
                        json_extract(metadata, '$.model') AS model,
                        json_extract(metadata, '$.operation') AS operation,
                        json_extract(metadata, '$.agent') AS agent,
                        COUNT(*) AS attempts,
                        SUM(CASE WHEN state = 'settled' THEN 1 ELSE 0 END)
                            AS settled,
                        SUM(CASE WHEN state = 'settled'
                                  AND tokens_reported IS NOT NULL THEN 1 ELSE 0 END)
                            AS metered,
                        SUM(CASE WHEN state = 'settled'
                                  AND tokens_reported IS NULL THEN 1 ELSE 0 END)
                            AS unmetered,
                        SUM(CASE WHEN state = 'settled_unmetered' THEN 1 ELSE 0 END)
                            AS unresolved,
                        SUM(CASE WHEN state IN ('pending_reconciliation',
                                                'settled_unmetered')
                                  OR (state = 'settled'
                                      AND tokens_reported IS NULL)
                                 THEN 1 ELSE 0 END) AS pending,
                        SUM(CASE WHEN state = 'reserved' THEN 1 ELSE 0 END)
                            AS reserved,
                        SUM(CASE WHEN state = 'released' THEN 1 ELSE 0 END)
                            AS released,
                        COALESCE(SUM(CASE WHEN state = 'settled'
                                          THEN COALESCE(tokens_reported, 0)
                                          ELSE 0 END), 0) AS tokens
                    FROM attempts
                    GROUP BY model, operation, agent
                    ORDER BY model, operation, agent
                    """).fetchall()]
                unresolved = [
                    dict(row) for row in self._connection.execute(
                        """
                        SELECT id, state, reason, metadata, created_at
                        FROM attempts
                        WHERE state IN ('pending_reconciliation',
                                        'settled_unmetered')
                        ORDER BY created_at DESC LIMIT 50
                        """).fetchall()
                ]
                scope_rows = self._connection.execute(
                    "SELECT scopes, state, nbytes, tokens_reserved, tokens_reported "
                    "FROM attempts").fetchall()
                run_rows = [dict(row) for row in self._connection.execute(
                    """
                    SELECT json_extract(metadata, '$.run_id') AS run_id,
                           COUNT(*) AS attempts,
                           SUM(CASE WHEN state = 'settled' THEN 1 ELSE 0 END)
                               AS settled,
                           SUM(CASE WHEN state IN ('pending_reconciliation',
                                                   'settled_unmetered')
                                     OR (state = 'settled'
                                         AND tokens_reported IS NULL)
                                    THEN 1 ELSE 0 END) AS pending,
                           SUM(CASE WHEN state = 'reserved' THEN 1 ELSE 0 END)
                               AS inflight,
                           COALESCE(SUM(CASE WHEN state = 'settled'
                                             THEN COALESCE(tokens_reported, 0)
                                             ELSE 0 END), 0) AS tokens
                    FROM attempts
                    GROUP BY json_extract(metadata, '$.run_id')
                    ORDER BY run_id
                    """).fetchall()]
                task_rows = [dict(row) for row in self._connection.execute(
                    """
                    SELECT json_extract(metadata, '$.task_scope') AS task_scope,
                           COUNT(*) AS attempts,
                           SUM(CASE WHEN state = 'settled' THEN 1 ELSE 0 END)
                               AS settled,
                           SUM(CASE WHEN state IN ('pending_reconciliation',
                                                   'settled_unmetered')
                                     OR (state = 'settled'
                                         AND tokens_reported IS NULL)
                                    THEN 1 ELSE 0 END) AS pending,
                           SUM(CASE WHEN state = 'reserved' THEN 1 ELSE 0 END)
                               AS inflight,
                           COALESCE(SUM(CASE WHEN state = 'settled'
                                             THEN COALESCE(tokens_reported, 0)
                                             ELSE 0 END), 0) AS tokens
                    FROM attempts
                    GROUP BY json_extract(metadata, '$.task_scope')
                    ORDER BY task_scope
                    """).fetchall()]
            finally:
                self._connection.commit()
        for row in unresolved:
            row["metadata"] = json.loads(row["metadata"] or "{}")
        return {
            "schema": LEDGER_SCHEMA,
            "path": str(self.path),
            "quotas": self._quota_projections(quota_rows, scope_rows),
            "attempt_states": {row["state"]: int(row["n"]) for row in state_rows},
            "reported_tokens_by_state": {
                row["state"]: int(row["tokens"] or 0) for row in state_rows
            },
            "aggregate": aggregate,
            "runs": run_rows,
            "tasks": task_rows,
            "unresolved": unresolved,
        }

    def snapshot(self, *, scope: str | None = None) -> dict[str, Any]:
        """Quota balances plus attempt states, safe for APIs and manifests."""

        with self._lock, self._connection:
            self._connection.execute("BEGIN")
            if scope is None:
                quota_rows = self._connection.execute(
                    "SELECT * FROM quotas ORDER BY scope").fetchall()
                attempts = self._connection.execute(
                    """
                    SELECT state, COUNT(*) AS n,
                           COALESCE(SUM(tokens_reported), 0) AS tokens
                    FROM attempts GROUP BY state
                    """).fetchall()
                scope_rows = self._connection.execute(
                    "SELECT scopes, state, nbytes, tokens_reserved, tokens_reported "
                    "FROM attempts").fetchall()
            else:
                quota_rows = self._connection.execute(
                    "SELECT * FROM quotas WHERE scope = ?", (scope,)).fetchall()
                attempts = self._connection.execute(
                    """
                    SELECT state, COUNT(*) AS n,
                           COALESCE(SUM(tokens_reported), 0) AS tokens
                    FROM attempts AS a
                    WHERE json_valid(a.scopes)
                      AND EXISTS (
                        SELECT 1 FROM json_each(a.scopes) AS s
                        WHERE s.value = ? COLLATE BINARY
                    )
                    GROUP BY state
                    """,
                    (scope,),
                ).fetchall()
                scope_rows = self._connection.execute(
                    """
                    SELECT scopes, state, nbytes, tokens_reserved, tokens_reported
                    FROM attempts AS a
                    WHERE json_valid(a.scopes)
                      AND EXISTS (
                        SELECT 1 FROM json_each(a.scopes) AS s
                        WHERE s.value = ? COLLATE BINARY
                    )
                    """,
                    (scope,),
                ).fetchall()
        return {
            "schema": LEDGER_SCHEMA,
            "path": str(self.path),
            "quotas": self._quota_projections(quota_rows, scope_rows),
            "attempt_states": {row["state"]: int(row["n"]) for row in attempts},
            "reported_tokens_by_state": {
                row["state"]: int(row["tokens"] or 0) for row in attempts
            },
        }

    @staticmethod
    def _quota_projections(
        quota_rows: Iterable[sqlite3.Row | dict[str, Any]],
        attempt_rows: Iterable[sqlite3.Row | dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Split every balance into settled / in-flight / pending components.

        ``tokens_left`` is already net of both settlement and reservations; the
        components make it auditable instead of one unexplained number. A
        timeout or an unmetered success keeps its reservation, so it is reported
        as pending rather than silently disappearing from the sum. Scopes are
        parsed once per attempt, so this stays linear in ledger size.
        """

        cells: dict[str, dict[str, int]] = {}
        for row in attempt_rows:
            scopes = row["scopes"]
            if isinstance(scopes, str):
                try:
                    scopes = json.loads(scopes)
                except ValueError:  # pragma: no cover - defensive
                    continue
            if not isinstance(scopes, list):
                continue
            state = str(row["state"])
            reserved = int(row["tokens_reserved"] or 0)
            reported = row["tokens_reported"]
            for key in scopes:
                cell = cells.setdefault(
                    str(key),
                    {"settled": 0, "inflight": 0, "pending": 0,
                     "unmetered": 0, "calls": 0, "bytes": 0},
                )
                if state != "released":
                    cell["calls"] += 1
                    cell["bytes"] += int(row["nbytes"])
                if state == "reserved":
                    cell["inflight"] += reserved
                elif state in ("pending_reconciliation", "settled_unmetered"):
                    cell["pending"] += reserved
                    cell["unmetered"] += 1
                elif state == "settled":
                    if reported is None:
                        cell["pending"] += reserved
                        cell["unmetered"] += 1
                    else:
                        cell["settled"] += int(reported)
        projected_rows: list[dict[str, Any]] = []
        for row in quota_rows:
            quota = dict(row)
            key = str(quota.get("scope") or "")
            cell = cells.get(key, {})
            quota["calls_charged"] = int(cell.get("calls", 0))
            quota["bytes_charged"] = int(cell.get("bytes", 0))
            quota["tokens_settled"] = int(cell.get("settled", 0))
            quota["tokens_inflight"] = int(cell.get("inflight", 0))
            quota["tokens_pending_reconciliation"] = int(
                cell.get("pending", 0))
            quota["unmetered_attempts"] = int(cell.get("unmetered", 0))
            quota["tokens_available"] = quota.get("tokens_left")
            projected_rows.append(quota)
        return projected_rows

    # ------------------------------------------------------------- factories
    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        *,
        batch_scope: str | None = None,
        task_scope: str | None = None,
    ) -> "SpendLedger":
        """Open the configured ledger and seed the account/day scopes.

        Task and batch scopes are seeded by the caller that owns them, because
        only it knows how many requests that unit of work may spend.
        """

        ledger = cls(
            str(getattr(settings, "model_spend_ledger_path",
                        "_external/model_spend.sqlite3")),
            max_inflight_attempts=int(getattr(
                settings, "model_max_inflight_attempts_per_scope", 2)),
            inflight_ttl_seconds=int(getattr(
                settings, "model_inflight_ttl_seconds", 900)),
            require_token_upper_bound=bool(getattr(
                settings, "model_require_token_upper_bound", False)),
        )
        daily_calls = int(getattr(settings, "model_daily_request_budget", 1500))
        daily_bytes = int(getattr(settings, "model_daily_upload_bytes", 64_000_000))
        daily_tokens = int(getattr(settings, "model_daily_token_budget", 1_000_000))

        def _account_override(name: str, fallback: int) -> int:
            value = getattr(settings, name, None)
            return fallback if value is None else int(value)

        # Two different lifetimes: ``account:*`` is cumulative for this machine
        # (no daily reset), ``day:*`` is re-seeded each UTC day. Overrides exist
        # because a cumulative cap should usually be larger than a daily one;
        # when unset the daily number is kept for backward compatibility.
        quotas = [
            SpendQuota(
                "account:local-gateway",
                _account_override("model_account_request_budget", daily_calls),
                _account_override("model_account_upload_bytes", daily_bytes),
                _account_override("model_account_token_budget", daily_tokens),
            ),
            SpendQuota(
                day_scope(),
                daily_calls,
                daily_bytes,
                daily_tokens,
            ),
        ]
        if batch_scope:
            quotas.append(SpendQuota(
                f"batch:{batch_scope}",
                int(getattr(settings, "model_batch_request_budget", 150)),
                2 ** 31 - 1,
            ))
        if task_scope:
            quotas.append(SpendQuota(
                f"task:{task_scope}",
                int(getattr(settings, "model_task_request_budget", 30)),
                2 ** 31 - 1,
                int(getattr(settings, "model_task_token_budget", 50_000)),
            ))
        ledger.ensure_scopes(quotas)
        # Remember the configured lifetimes so a long-lived client can roll the
        # day scope forward and seed a per-task scope without re-reading config.
        ledger._daily_limits = (daily_calls, daily_bytes, daily_tokens)
        ledger._task_limits = (
            int(getattr(settings, "model_task_request_budget", 30)),
            2 ** 31 - 1,
            int(getattr(settings, "model_task_token_budget", 50_000)),
        )
        # Embedding/rerank calls use their own task namespace and token budget
        # (``MODEL_TASK_EMBED_TOKEN_BUDGET``, default 150k): sharing the chat
        # task quota let a semantic-index build exhaust the answer loop's quota.
        ledger._task_embed_limits = (
            int(getattr(settings, "model_task_request_budget", 30)),
            2 ** 31 - 1,
            int(getattr(settings, "model_task_embed_token_budget", 150_000)),
        )
        # /rerank gets its own task namespace so an unmetered reranker never
        # blocks semantic embeddings or the second retrieval pass. It shares the
        # configured embedding-stage numeric budget unless a dedicated override
        # is later introduced.
        ledger._task_rerank_limits = ledger._task_embed_limits
        # Interactive localization separates exploration and Skeptic chat
        # budgets so pending embed/rerank usage or an exhausted exploration
        # budget can never lock or starve the independent Skeptic review.
        ledger._task_explore_limits = (
            int(getattr(settings, "model_task_explore_request_budget", 20)),
            2 ** 31 - 1,
            int(getattr(settings, "model_task_explore_token_budget", 45_000)),
        )
        ledger._task_skeptic_limits = (
            int(getattr(settings, "model_task_skeptic_request_budget", 25)),
            2 ** 31 - 1,
            int(getattr(settings, "model_task_skeptic_token_budget", 20_000)),
        )
        return ledger

    # ------------------------------------------------------- lifetime scopes
    def refresh_day_scope(self) -> str | None:
        """Return today's scope, seeding it when a client crosses midnight."""

        if self._daily_limits is None:
            return None
        scope = day_scope()
        if self._seeded_day == scope:
            return scope
        self.ensure_quota(SpendQuota(scope, *self._daily_limits))
        self._seeded_day = scope
        return scope

    def ensure_task_scope(self, task_scope: str) -> str | None:
        """Seed (or re-base) the budget for one task, if configured."""

        if self._task_limits is None or not task_scope:
            return None
        scope = f"task:{task_scope}"
        if scope not in self._seeded_tasks:
            self.ensure_quota(SpendQuota(scope, *self._task_limits))
            self._seeded_tasks.add(scope)
        return scope

    def ensure_explore_task_scope(
        self, task_scope: str, *, requests: int = 20, tokens: int = 45_000,
    ) -> str | None:
        """Seed the interactive exploration chat budget for one task."""
        if not task_scope:
            return None
        scope = f"task:{task_scope}:explore"
        limits = getattr(self, "_task_explore_limits", None) or (
            int(requests), 2 ** 31 - 1, int(tokens))
        if scope not in self._seeded_tasks:
            self.ensure_quota(SpendQuota(scope, *limits))
            self._seeded_tasks.add(scope)
        return scope

    def ensure_skeptic_task_scope(
        self, task_scope: str, *, requests: int = 25, tokens: int = 20_000,
    ) -> str | None:
        """Seed the independent Skeptic chat budget for one task."""
        if not task_scope:
            return None
        scope = f"task:{task_scope}:skeptic"
        limits = getattr(self, "_task_skeptic_limits", None) or (
            int(requests), 2 ** 31 - 1, int(tokens))
        if scope not in self._seeded_tasks:
            self.ensure_quota(SpendQuota(scope, *limits))
            self._seeded_tasks.add(scope)
        return scope

    def ensure_embed_task_scope(self, task_scope: str) -> str | None:
        """Seed the separate embedding quota for one task.

        Retrieval calls charge ``task:<scope>:embed`` instead of the chat
        ``task:<scope>`` quota, so an index build and the interactive answer
        loop no longer drain one shared request/token budget.
        """

        if self._task_embed_limits is None or not task_scope:
            return None
        scope = f"task:{task_scope}:embed"
        if scope not in self._seeded_tasks:
            self.ensure_quota(SpendQuota(scope, *self._task_embed_limits))
            self._seeded_tasks.add(scope)
        return scope

    def ensure_rerank_task_scope(self, task_scope: str) -> str | None:
        """Seed the separate rerank quota for one task.

        ``/rerank`` reserves against ``task:<scope>:rerank``, never the
        embedding quota.  A reranker response without usage therefore cannot
        lock semantic search or the next retrieval stage.
        """

        if self._task_rerank_limits is None or not task_scope:
            return None
        scope = f"task:{task_scope}:rerank"
        if scope not in self._seeded_tasks:
            self.ensure_quota(SpendQuota(scope, *self._task_rerank_limits))
            self._seeded_tasks.add(scope)
        return scope

    def effective_scopes(self, scopes: Iterable[str]) -> list[str]:
        """Replace a stale ``day:*`` scope with the current UTC day."""

        items = list(dict.fromkeys(str(scope) for scope in scopes if scope))
        current = self.refresh_day_scope()
        if current is None:
            return items
        return [current if item.startswith("day:") else item for item in items]


__all__ = [
    "INFLIGHT_RETRY_BASE_SECONDS",
    "INFLIGHT_RETRY_MAX_ATTEMPTS",
    "INFLIGHT_RETRY_MAX_SINGLE_SECONDS",
    "INFLIGHT_RETRY_TOTAL_SECONDS",
    "LEDGER_SCHEMA",
    "SpendBlocked",
    "SpendLedger",
    "SpendQuota",
    "day_scope",
    "inflight_backoff_delays",
    "is_inflight_block",
    "new_attempt_id",
]
