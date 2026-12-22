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
from app.memory.retrievers import (
    AMemLink,
    AMemNote,
    AMemRetriever,
    BiTemporalHybridRetriever,
    HippoRAGRetriever,
    ScoredMemoryFact,
)
from app.memory.rollback import RollbackPlan, TemporalRollbackService
from app.memory.sleep_consolidator import (
    ConsolidatedFactRecord,
    ConsolidatedNegativeLesson,
    PromotedSkillCandidate,
    SleepConsolidationReport,
    SleepConsolidationWorker,
    SleepEpisodeInput,
    build_demo_sleep_episodes,
)

__all__ = [
    "AMemLink",
    "AMemNote",
    "AMemRetriever",
    "BiTemporalFactDTO",
    "BiTemporalHybridRetriever",
    "BiTemporalStorePort",
    "ConsolidatedFactRecord",
    "ConsolidatedNegativeLesson",
    "HippoRAGRetriever",
    "InMemoryBiTemporalStore",
    "MemTXDecision",
    "MemTXGate",
    "MemTXVerdict",
    "MemoryRetrieverPort",
    "PgBiTemporalRepository",
    "PromotedSkillCandidate",
    "RollbackPlan",
    "ScoredMemoryFact",
    "SleepConsolidationReport",
    "SleepConsolidationWorker",
    "SleepEpisodeInput",
    "TemporalRollbackService",
    "TopologyEntityProjector",
    "build_demo_sleep_episodes",
]
