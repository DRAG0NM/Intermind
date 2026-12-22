"""Ports for bi-temporal memory retrieval."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from app.memory.models import BiTemporalFactDTO


@runtime_checkable
class MemoryRetrieverPort(Protocol):
    """Hexagonal port for RLS-scoped bi-temporal vector & entity retrieval."""

    async def recall_verified_similar(
        self,
        workspace_id: str,
        embedding: list[float],
        *,
        limit: int = 10,
    ) -> list[BiTemporalFactDTO]:
        """Recall active verified facts via pgvector 0.8 iterative_scan under RLS."""
        ...

    async def get_active_facts(
        self,
        workspace_id: str,
        entity_urn: str,
    ) -> list[BiTemporalFactDTO]:
        """Return currently valid, non-invalidated facts for an entity URN."""
        ...
