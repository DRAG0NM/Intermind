"""PostgreSQL-backed multi-worker TNR ledger & proposal store (H2-10 & H2-23).

Guarantees across multiple FastAPI workers sharing PostgreSQL 17:
- Every query runs inside an explicit transaction with
  ``SET LOCAL app.current_workspace_id = '<uuid>'`` (FORCE RLS safe).
- Atomic ``INSERT INTO harness.tnr_ledger ... ON CONFLICT (workspace_id, idempotency_key)
  DO NOTHING RETURNING txn_id`` serializes concurrent workers on the exact same
  ``idempotency_key`` so a mutation NEVER executes twice.
- Replaying an existing key with a mismatched ``request_fingerprint`` raises
  ``IdempotencyConflictError`` (HTTP 409).
- Persists and loads dual-party HITL proposals in ``harness.tnr_proposals``.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import socket
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Sequence
from uuid import UUID

from app.investigation.tnr_saga import (
    IdempotencyConflictError,
    TNRSagaResult,
    TNRState,
)
from app.shared.cloudevents import ensure_utc
from app.shared.db import _validate_workspace_id

_IN_PROGRESS_STATE = "in_progress"
_DEFAULT_LEASE_SEC = 60.0
_DEFAULT_WAIT_TIMEOUT_SEC = 30.0
_DEFAULT_POLL_INTERVAL_SEC = 0.025


@dataclass(frozen=True)
class TNRLedgerClaim:
    """Outcome of attempting to claim an idempotency key in ``harness.tnr_ledger``."""

    acquired: bool
    txn_id: str
    existing_fingerprint: str
    existing_result: TNRSagaResult | None = None
    reconcile_retry: bool = False


@dataclass(frozen=True)
class TNRProposalRecord:
    """Persistent row from ``harness.tnr_proposals``."""

    workspace_id: str
    proposal_id: str
    incident_id: str
    txn_id: str
    requested_by: str
    capability: str
    target_urn: str
    target_version: str
    args_hash: str
    status: str
    approved_by: str | None = None
    approved_at: datetime | None = None
    created_at: datetime | None = None


_PROPOSAL_COLUMNS = (
    "workspace_id, proposal_id, incident_id, txn_id, requested_by, "
    "capability, target_urn, target_version, args_hash, status, "
    "approved_by, approved_at, created_at"
)


def _row_to_proposal(row: Sequence[Any]) -> TNRProposalRecord:
    return TNRProposalRecord(
        workspace_id=str(row[0]),
        proposal_id=str(row[1]),
        incident_id=str(row[2]),
        txn_id=str(row[3]),
        requested_by=str(row[4]),
        capability=str(row[5]),
        target_urn=str(row[6]),
        target_version=str(row[7]),
        args_hash=str(row[8]),
        status=str(row[9]),
        approved_by=str(row[10]) if row[10] is not None else None,
        approved_at=ensure_utc(row[11]) if row[11] is not None else None,
        created_at=ensure_utc(row[12]) if row[12] is not None else None,
    )


def _parse_result_json(raw: Any) -> TNRSagaResult | None:
    if not raw:
        return None
    if isinstance(raw, str):
        parsed = json.loads(raw)
    elif isinstance(raw, dict):
        parsed = raw
    else:
        return None
    if not parsed:
        return None
    return TNRSagaResult.model_validate(parsed)


class PgTNRLedgerStore:
    """PostgreSQL store for ``harness.tnr_ledger`` and ``harness.tnr_proposals``."""

    def __init__(
        self,
        pool: Any | None = None,
        *,
        database_url: str | None = None,
        owner_instance: str | None = None,
        lease_seconds: float = _DEFAULT_LEASE_SEC,
        wait_timeout_sec: float = _DEFAULT_WAIT_TIMEOUT_SEC,
        poll_interval_sec: float = _DEFAULT_POLL_INTERVAL_SEC,
        min_size: int = 1,
        max_size: int = 10,
    ) -> None:
        self._pool = pool
        self._database_url = database_url
        self._owner_instance = (
            (owner_instance or "").strip()
            or f"{socket.gethostname()}:{os.getpid()}:{secrets.token_hex(4)}"
        )
        self._lease_seconds = max(1.0, float(lease_seconds))
        self._wait_timeout_sec = max(0.1, float(wait_timeout_sec))
        self._poll_interval_sec = max(0.005, float(poll_interval_sec))
        self._min_size = min_size
        self._max_size = max_size
        self._owns_pool = False

    @property
    def owner_instance(self) -> str:
        return self._owner_instance

    async def open(self) -> None:
        """Open a psycopg AsyncConnectionPool if initialized with database_url."""
        if self._pool is not None:
            return
        if not self._database_url:
            raise RuntimeError("Either pool or database_url must be provided")
        from psycopg_pool import AsyncConnectionPool

        self._pool = AsyncConnectionPool(
            conninfo=self._database_url,
            min_size=self._min_size,
            max_size=self._max_size,
            open=False,
        )
        await self._pool.open()
        self._owns_pool = True

    async def close(self) -> None:
        """Close the pool if owned by this store."""
        if self._pool is not None and self._owns_pool:
            await self._pool.close()
            self._pool = None
            self._owns_pool = False

    def _require_pool(self) -> Any:
        if self._pool is None:
            raise RuntimeError("PgTNRLedgerStore pool is not open")
        return self._pool

    async def _set_local_workspace(self, cur: Any, workspace_id: str | UUID) -> str:
        canonical_ws = _validate_workspace_id(str(workspace_id))
        await cur.execute(f"SET LOCAL app.current_workspace_id = '{canonical_ws}'")
        return canonical_ws

    # ------------------------------------------------------------------
    # Multi-worker idempotent TNR ledger (harness.tnr_ledger)
    # ------------------------------------------------------------------

    async def claim_or_load(
        self,
        *,
        workspace_id: str | UUID,
        idempotency_key: str,
        request_fingerprint: str,
        txn_id: str,
        simulated: bool = True,
        allow_reconcile_retry: bool = False,
    ) -> TNRLedgerClaim:
        """Atomically claim ``(workspace_id, idempotency_key)`` or wait for/return existing result.

        Uses ``INSERT ... ON CONFLICT (workspace_id, idempotency_key) DO NOTHING RETURNING txn_id``
        inside an RLS-scoped transaction so two separate ``TNRSagaRunner`` instances never
        double-execute the same mutation.
        """
        clean_key = idempotency_key.strip()
        if not clean_key:
            raise ValueError("idempotency_key must not be empty")

        deadline = time.monotonic() + self._wait_timeout_sec
        pool = self._require_pool()

        while True:
            async with pool.connection() as conn:
                async with conn.transaction():
                    async with conn.cursor() as cur:
                        canonical_ws = await self._set_local_workspace(cur, workspace_id)
                        await cur.execute(
                            "INSERT INTO harness.tnr_ledger ("
                            "  workspace_id, idempotency_key, request_fingerprint, txn_id, "
                            "  state, simulated, result_json, owner_instance, lease_expires_at, updated_at"
                            ") VALUES ("
                            "  %s, %s, %s, %s, "
                            "  %s, %s, '{}'::jsonb, %s, NOW() + (%s * INTERVAL '1 second'), NOW()"
                            ") ON CONFLICT (workspace_id, idempotency_key) DO NOTHING "
                            "RETURNING txn_id",
                            (
                                canonical_ws,
                                clean_key,
                                request_fingerprint,
                                txn_id,
                                _IN_PROGRESS_STATE,
                                bool(simulated),
                                self._owner_instance,
                                self._lease_seconds,
                            ),
                        )
                        inserted = await cur.fetchone()
                        if inserted is not None:
                            return TNRLedgerClaim(
                                acquired=True,
                                txn_id=str(inserted[0]),
                                existing_fingerprint=request_fingerprint,
                                existing_result=None,
                                reconcile_retry=False,
                            )

                        await cur.execute(
                            "SELECT request_fingerprint, txn_id, state, simulated, "
                            "       result_json, owner_instance, (lease_expires_at <= NOW()) AS lease_expired "
                            "FROM harness.tnr_ledger "
                            "WHERE workspace_id = %s AND idempotency_key = %s "
                            "FOR UPDATE",
                            (canonical_ws, clean_key),
                        )
                        row = await cur.fetchone()
                        if row is None:
                            # Row was deleted concurrently (e.g., pre-execute release); retry claim.
                            continue

                        existing_fp = str(row[0])
                        existing_txn_id = str(row[1])
                        existing_state = str(row[2])
                        existing_result = _parse_result_json(row[4])
                        lease_expired = bool(row[6])

                        if existing_fp != request_fingerprint:
                            raise IdempotencyConflictError(
                                f"Idempotency key '{clean_key}' already bound to a different request payload"
                            )

                        if existing_state != _IN_PROGRESS_STATE:
                            if (
                                existing_state == TNRState.COMPENSATION_FAILED.value
                                and allow_reconcile_retry
                                and existing_result is not None
                                and existing_result.snapshot_id
                            ):
                                await cur.execute(
                                    "UPDATE harness.tnr_ledger "
                                    "SET owner_instance = %s, "
                                    "    lease_expires_at = NOW() + (%s * INTERVAL '1 second'), "
                                    "    updated_at = NOW() "
                                    "WHERE workspace_id = %s AND idempotency_key = %s",
                                    (
                                        self._owner_instance,
                                        self._lease_seconds,
                                        canonical_ws,
                                        clean_key,
                                    ),
                                )
                                return TNRLedgerClaim(
                                    acquired=True,
                                    txn_id=existing_txn_id,
                                    existing_fingerprint=existing_fp,
                                    existing_result=existing_result,
                                    reconcile_retry=True,
                                )
                            return TNRLedgerClaim(
                                acquired=False,
                                txn_id=existing_txn_id,
                                existing_fingerprint=existing_fp,
                                existing_result=existing_result,
                                reconcile_retry=False,
                            )

                        if lease_expired:
                            await cur.execute(
                                "UPDATE harness.tnr_ledger "
                                "SET owner_instance = %s, "
                                "    lease_expires_at = NOW() + (%s * INTERVAL '1 second'), "
                                "    updated_at = NOW() "
                                "WHERE workspace_id = %s AND idempotency_key = %s",
                                (
                                    self._owner_instance,
                                    self._lease_seconds,
                                    canonical_ws,
                                    clean_key,
                                ),
                            )
                            return TNRLedgerClaim(
                                acquired=True,
                                txn_id=existing_txn_id,
                                existing_fingerprint=existing_fp,
                                existing_result=None,
                                reconcile_retry=False,
                            )

            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"Timed out waiting for in-progress TNR ledger entry '{clean_key}' to complete"
                )
            await asyncio.sleep(self._poll_interval_sec)

    async def complete_entry(
        self,
        *,
        workspace_id: str | UUID,
        idempotency_key: str,
        result: TNRSagaResult,
    ) -> None:
        """Persist the terminal ``TNRSagaResult`` into ``harness.tnr_ledger``."""
        clean_key = idempotency_key.strip()
        payload_json = json.dumps(result.model_dump(mode="json"))
        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    canonical_ws = await self._set_local_workspace(cur, workspace_id)
                    await cur.execute(
                        "UPDATE harness.tnr_ledger "
                        "SET state = %s, "
                        "    simulated = %s, "
                        "    result_json = %s::jsonb, "
                        "    owner_instance = %s, "
                        "    updated_at = NOW() "
                        "WHERE workspace_id = %s AND idempotency_key = %s",
                        (
                            result.state.value,
                            bool(result.simulated),
                            payload_json,
                            self._owner_instance,
                            canonical_ws,
                            clean_key,
                        ),
                    )

    async def release_unexecuted_claim(
        self,
        *,
        workspace_id: str | UUID,
        idempotency_key: str,
    ) -> None:
        """Delete an ``in_progress`` claim owned by this instance when execution never started."""
        clean_key = idempotency_key.strip()
        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    canonical_ws = await self._set_local_workspace(cur, workspace_id)
                    await cur.execute(
                        "DELETE FROM harness.tnr_ledger "
                        "WHERE workspace_id = %s "
                        "  AND idempotency_key = %s "
                        "  AND state = %s "
                        "  AND owner_instance = %s",
                        (
                            canonical_ws,
                            clean_key,
                            _IN_PROGRESS_STATE,
                            self._owner_instance,
                        ),
                    )

    # ------------------------------------------------------------------
    # Persistent HITL TNR proposals (harness.tnr_proposals)
    # ------------------------------------------------------------------

    async def create_proposal(
        self,
        *,
        workspace_id: str | UUID,
        proposal_id: str,
        incident_id: str,
        txn_id: str,
        requested_by: str,
        capability: str,
        target_urn: str,
        target_version: str,
        args_hash: str,
        status: str = "pending",
    ) -> TNRProposalRecord:
        """Persist a newly created TNR proposal under transaction-scoped RLS."""
        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    canonical_ws = await self._set_local_workspace(cur, workspace_id)
                    await cur.execute(
                        f"INSERT INTO harness.tnr_proposals ("
                        f"  workspace_id, proposal_id, incident_id, txn_id, requested_by, "
                        f"  capability, target_urn, target_version, args_hash, status"
                        f") VALUES ("
                        f"  %s, %s, %s, %s, %s, %s, %s, %s, %s, %s"
                        f") ON CONFLICT (workspace_id, proposal_id) DO UPDATE SET "
                        f"  status = EXCLUDED.status "
                        f"RETURNING {_PROPOSAL_COLUMNS}",
                        (
                            canonical_ws,
                            proposal_id.strip(),
                            incident_id.strip(),
                            txn_id.strip(),
                            requested_by.strip(),
                            capability.strip(),
                            target_urn.strip(),
                            target_version.strip(),
                            args_hash.strip(),
                            status.strip() or "pending",
                        ),
                    )
                    row = await cur.fetchone()
                    if row is None:
                        raise RuntimeError(f"Failed to persist proposal '{proposal_id}'")
                    return _row_to_proposal(row)

    async def get_proposal(
        self,
        *,
        workspace_id: str | UUID,
        proposal_id: str | None = None,
        txn_id: str | None = None,
    ) -> TNRProposalRecord | None:
        """Load a TNR proposal by ``proposal_id`` or ``txn_id`` under RLS."""
        if not (proposal_id and proposal_id.strip()) and not (txn_id and txn_id.strip()):
            return None
        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    canonical_ws = await self._set_local_workspace(cur, workspace_id)
                    if proposal_id and proposal_id.strip():
                        await cur.execute(
                            f"SELECT {_PROPOSAL_COLUMNS} "
                            f"FROM harness.tnr_proposals "
                            f"WHERE workspace_id = %s AND proposal_id = %s "
                            f"LIMIT 1",
                            (canonical_ws, proposal_id.strip()),
                        )
                    else:
                        await cur.execute(
                            f"SELECT {_PROPOSAL_COLUMNS} "
                            f"FROM harness.tnr_proposals "
                            f"WHERE workspace_id = %s AND txn_id = %s "
                            f"ORDER BY created_at DESC LIMIT 1",
                            (canonical_ws, (txn_id or "").strip()),
                        )
                    row = await cur.fetchone()
                    return _row_to_proposal(row) if row is not None else None

    async def mark_approved(
        self,
        *,
        workspace_id: str | UUID,
        proposal_id: str,
        approved_by: str,
        approved_at: datetime | None = None,
    ) -> TNRProposalRecord | None:
        """Mark a persisted TNR proposal approved under RLS."""
        effective_time = ensure_utc(approved_at) if approved_at is not None else datetime.now(timezone.utc)
        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    canonical_ws = await self._set_local_workspace(cur, workspace_id)
                    await cur.execute(
                        f"UPDATE harness.tnr_proposals "
                        f"SET status = 'approved', "
                        f"    approved_by = %s, "
                        f"    approved_at = %s "
                        f"WHERE workspace_id = %s AND proposal_id = %s "
                        f"RETURNING {_PROPOSAL_COLUMNS}",
                        (
                            approved_by.strip(),
                            effective_time,
                            canonical_ws,
                            proposal_id.strip(),
                        ),
                    )
                    row = await cur.fetchone()
                    return _row_to_proposal(row) if row is not None else None
