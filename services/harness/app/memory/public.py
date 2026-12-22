"""Public facade for app.memory (enforced by tach.toml [[interfaces]])."""

from app.memory.memtx import MemTXDecision, MemTXGate, MemTXVerdict
from app.memory.models import BiTemporalFactDTO
from app.memory.pg_repo import (
    BiTemporalStorePort,
    InMemoryBiTemporalStore,
    PgBiTemporalRepository,
)
from app.memory.ports import MemoryRetrieverPort
from app.memory.projector import TopologyEntityProjector
from app.memory.rollback import RollbackPlan, TemporalRollbackService

__all__ = [
    "BiTemporalFactDTO",
    "BiTemporalStorePort",
    "InMemoryBiTemporalStore",
    "MemTXDecision",
    "MemTXGate",
    "MemTXVerdict",
    "MemoryRetrieverPort",
    "PgBiTemporalRepository",
    "RollbackPlan",
    "TemporalRollbackService",
    "TopologyEntityProjector",
]
