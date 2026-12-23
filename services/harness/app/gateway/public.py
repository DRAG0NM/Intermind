"""Public facade for app.gateway (enforced by tach.toml [[interfaces]])."""

from app.gateway.guard_router import (
    GuardEnforcementRouter,
    GuardRouterMode,
    RustGuardClient,
)
from app.gateway.prompt_prefix import (
    CodeModeStubSpec,
    KVCachePrompt,
    KVCachePromptBuilder,
    SOPIndexEntry,
)
from app.gateway.rust_guard_client import (
    DEFAULT_GUARD_HTTP_ADDR,
    DEFAULT_GUARD_TIMEOUT_SEC,
    GUARD_ADDR_ENV,
    GUARD_API_TOKEN_ENV,
    GUARD_HTTP_ADDR_ENV,
    GuardBiscuitVerifyResult,
    GuardRedactResult,
    GuardValidationResult,
    GuardViolation,
    ParsedGuardAddr,
    RedactionEntryDTO,
    RustGuardBridgeClient,
    parse_guard_http_addr,
)

__all__ = [
    "CodeModeStubSpec",
    "DEFAULT_GUARD_HTTP_ADDR",
    "DEFAULT_GUARD_TIMEOUT_SEC",
    "GUARD_ADDR_ENV",
    "GUARD_API_TOKEN_ENV",
    "GUARD_HTTP_ADDR_ENV",
    "GuardBiscuitVerifyResult",
    "GuardEnforcementRouter",
    "GuardRedactResult",
    "GuardRouterMode",
    "GuardValidationResult",
    "GuardViolation",
    "KVCachePrompt",
    "KVCachePromptBuilder",
    "ParsedGuardAddr",
    "RedactionEntryDTO",
    "RustGuardBridgeClient",
    "RustGuardClient",
    "SOPIndexEntry",
    "parse_guard_http_addr",
]
