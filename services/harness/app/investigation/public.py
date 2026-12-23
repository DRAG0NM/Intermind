"""Public facade for app.investigation."""

from app.investigation.camel_runtime import CaMeLPlan, CaMeLRuntime, CaMeLTaintViolationError
from app.investigation.citation_verifier import (
    CitationVerificationResult,
    CitationVerifier,
    compute_evidence_provenance_hash,
)
from app.investigation.hypothesis_board import (
    HypothesisBoard,
    HypothesisEntry,
    HypothesisStatus,
)
from app.investigation.llm_client import (
    DeterministicPlannerAdapter,
    LLMClientError,
    LLMCompletionResult,
    LLMProviderError,
    LLMProviderPort,
    OpenAICompatibleLLMClient,
    ProviderMode,
    build_llm_provider,
    parse_json_object,
)
from app.investigation.monty_sandbox import (
    run_codemode_sandbox,
    shutdown_codemode_pool,
    warm_codemode_pool,
)
from app.investigation.orchestrator import InvestigationOrchestrator, InvestigationOutcome
from app.investigation.pg_tnr_store import (
    PgTNRLedgerStore,
    TNRLedgerClaim,
    TNRProposalRecord,
)
from app.investigation.tnr_saga import (
    HITLApprovalRegistry,
    HITLApprovalRequiredError,
    IdempotencyConflictError,
    InvariantCheck,
    PendingHITLContract,
    SelfApprovalForbiddenError,
    TNRContract,
    TNRSagaResult,
    TNRSagaRunner,
    TNRState,
    compute_args_hash,
)

__all__ = [
    "CaMeLPlan",
    "CaMeLRuntime",
    "CaMeLTaintViolationError",
    "CitationVerificationResult",
    "CitationVerifier",
    "DeterministicPlannerAdapter",
    "HITLApprovalRegistry",
    "HITLApprovalRequiredError",
    "HypothesisBoard",
    "HypothesisEntry",
    "HypothesisStatus",
    "IdempotencyConflictError",
    "InvariantCheck",
    "InvestigationOrchestrator",
    "InvestigationOutcome",
    "LLMClientError",
    "LLMCompletionResult",
    "LLMProviderError",
    "LLMProviderPort",
    "OpenAICompatibleLLMClient",
    "PendingHITLContract",
    "PgTNRLedgerStore",
    "ProviderMode",
    "SelfApprovalForbiddenError",
    "TNRContract",
    "TNRLedgerClaim",
    "TNRProposalRecord",
    "TNRSagaResult",
    "TNRSagaRunner",
    "TNRState",
    "build_llm_provider",
    "compute_args_hash",
    "compute_evidence_provenance_hash",
    "parse_json_object",
    "run_codemode_sandbox",
    "shutdown_codemode_pool",
    "warm_codemode_pool",
]
