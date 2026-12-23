"""PostgreSQL repository for ``harness.incidents`` with transaction-scoped RLS (H2-23)."""

from __future__ import annotations

import json
from typing import Any, Sequence
from uuid import UUID

from app.incident.models import IncidentDTO
from app.shared.cloudevents import ensure_utc
from app.shared.db import _validate_workspace_id

_INCIDENT_COLUMNS = (
    "workspace_id, incident_id, title, severity, status, "
    "service_urn, fingerprint, payload, created_at, updated_at"
)


def _row_to_incident_dto(row: Sequence[Any]) -> IncidentDTO:
    """Reconstruct an IncidentDTO from a ``harness.incidents`` row."""
    raw_payload = row[7]
    if isinstance(raw_payload, str):
        payload: dict[str, Any] = json.loads(raw_payload)
    elif isinstance(raw_payload, dict):
        payload = dict(raw_payload)
    else:
        payload = {}

    ws_id = row[0] if isinstance(row[0], UUID) else UUID(str(row[0]))
    created_at = ensure_utc(row[8])
    merged: dict[str, Any] = {
        **payload,
        "incident_id": str(row[1]),
        "workspace_id": ws_id,
        "title": str(row[2]),
        "severity": str(row[3]),
        "status": str(row[4]),
        "primary_urn": str(row[5]),
        "fingerprint": str(row[6]),
        "started_at": payload.get("started_at") or created_at.isoformat(),
    }
    return IncidentDTO.model_validate(merged)


class PgIncidentRepository:
    """PostgreSQL async repository for ``harness.incidents`` enforcing ``SET LOCAL`` RLS."""

    def __init__(
        self,
        pool: Any | None = None,
        *,
        database_url: str | None = None,
        min_size: int = 1,
        max_size: int = 10,
    ) -> None:
        self._pool = pool
        self._database_url = database_url
        self._min_size = min_size
        self._max_size = max_size
        self._owns_pool = False

    async def open(self) -> None:
        """Open a dedicated psycopg AsyncConnectionPool when initialized with database_url."""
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
        """Close the pool if owned by this repository."""
        if self._pool is not None and self._owns_pool:
            await self._pool.close()
            self._pool = None
            self._owns_pool = False

    def _require_pool(self) -> Any:
        if self._pool is None:
            raise RuntimeError("PgIncidentRepository pool is not open")
        return self._pool

    async def _set_local_workspace(self, cur: Any, workspace_id: str | UUID) -> str:
        canonical_ws = _validate_workspace_id(str(workspace_id))
        await cur.execute(f"SET LOCAL app.current_workspace_id = '{canonical_ws}'")
        return canonical_ws

    async def upsert_incident(self, incident: IncidentDTO) -> IncidentDTO:
        """Insert or update an incident row under transaction-scoped RLS."""
        payload_json = json.dumps(incident.model_dump(mode="json"))
        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    canonical_ws = await self._set_local_workspace(cur, incident.workspace_id)
                    await cur.execute(
                        f"INSERT INTO harness.incidents ("
                        f"  workspace_id, incident_id, title, severity, status, "
                        f"  service_urn, fingerprint, payload, created_at, updated_at"
                        f") VALUES ("
                        f"  %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, NOW()"
                        f") ON CONFLICT (workspace_id, incident_id) DO UPDATE SET "
                        f"  title = EXCLUDED.title, "
                        f"  severity = EXCLUDED.severity, "
                        f"  status = EXCLUDED.status, "
                        f"  service_urn = EXCLUDED.service_urn, "
                        f"  fingerprint = EXCLUDED.fingerprint, "
                        f"  payload = EXCLUDED.payload, "
                        f"  updated_at = NOW() "
                        f"RETURNING {_INCIDENT_COLUMNS}",
                        (
                            canonical_ws,
                            incident.incident_id,
                            incident.title,
                            incident.severity,
                            incident.status,
                            incident.primary_urn,
                            incident.fingerprint,
                            payload_json,
                            ensure_utc(incident.started_at),
                        ),
                    )
                    row = await cur.fetchone()
                    if row is None:
                        raise RuntimeError(
                            f"Failed to upsert incident '{incident.incident_id}'"
                        )
                    return _row_to_incident_dto(row)

    async def get_incident(
        self,
        workspace_id: str | UUID,
        incident_id: str,
    ) -> IncidentDTO | None:
        """Fetch a single incident by ID strictly scoped to workspace_id via RLS."""
        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    canonical_ws = await self._set_local_workspace(cur, workspace_id)
                    await cur.execute(
                        f"SELECT {_INCIDENT_COLUMNS} "
                        f"FROM harness.incidents "
                        f"WHERE workspace_id = %s AND incident_id = %s",
                        (canonical_ws, incident_id.strip()),
                    )
                    row = await cur.fetchone()
                    return _row_to_incident_dto(row) if row is not None else None

    async def list_incidents(
        self,
        workspace_id: str | UUID,
        *,
        status: str | None = None,
    ) -> list[IncidentDTO]:
        """List incidents scoped to workspace_id ordered by most recently updated."""
        pool = self._require_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    canonical_ws = await self._set_local_workspace(cur, workspace_id)
                    if status is not None:
                        await cur.execute(
                            f"SELECT {_INCIDENT_COLUMNS} "
                            f"FROM harness.incidents "
                            f"WHERE workspace_id = %s AND status = %s "
                            f"ORDER BY updated_at DESC, created_at DESC",
                            (canonical_ws, status),
                        )
                    else:
                        await cur.execute(
                            f"SELECT {_INCIDENT_COLUMNS} "
                            f"FROM harness.incidents "
                            f"WHERE workspace_id = %s "
                            f"ORDER BY updated_at DESC, created_at DESC",
                            (canonical_ws,),
                        )
                    rows = await cur.fetchall()
                    return [_row_to_incident_dto(row) for row in rows]
