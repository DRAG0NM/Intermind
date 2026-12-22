"""Public facade for app.knowledge (enforced by tach.toml [[interfaces]])."""

from __future__ import annotations

import hashlib
from datetime import datetime
from enum import StrEnum
from typing import Protocol, runtime_checkable
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.shared.types import MemTXZone


class SkillKind(StrEnum):
    """Supported L4 procedural skill kinds in harness.procedural_skills."""

    SOP_MARKDOWN = "sop_markdown"
    MONTY_CODE_SKILL = "monty_code_skill"


class SkillStatus(StrEnum):
    """Lifecycle status for versioned procedural skills."""

    DRAFT = "draft"
    ACTIVE = "active"
    DEPRECATED = "deprecated"
    QUARANTINED = "quarantined"


class CodeSkillDTO(BaseModel):
    """Immutable DTO representing a versioned SOP or read-only Monty code skill."""

    model_config = ConfigDict(frozen=True)

    id: UUID | None = None
    workspace_id: UUID
    skill_slug: str = Field(min_length=1)
    version: int = Field(ge=1)
    skill_kind: SkillKind
    title: str = Field(min_length=1)
    description: str = ""
    applies_to_urn: str = "*"
    content_body: str = Field(min_length=1)
    content_sha256: str = Field(min_length=1)
    readonly_only: bool = True
    status: SkillStatus = SkillStatus.ACTIVE
    memtx_zone: MemTXZone = MemTXZone.VERIFIED
    author_actor: str = Field(min_length=1)
    provenance_hash: str = Field(min_length=1)
    created_at: datetime | None = None
    deprecated_at: datetime | None = None

    @staticmethod
    def compute_content_sha256(content_body: str) -> str:
        """Compute deterministic SHA-256 digest for skill content."""
        return hashlib.sha256(content_body.encode("utf-8")).hexdigest()


@runtime_checkable
class SOPRepositoryPort(Protocol):
    """Hexagonal port for querying versioned L4 SOPs and Monty code skills."""

    async def list_active_skills(
        self,
        workspace_id: str,
        *,
        applies_to_urn: str | None = None,
    ) -> list[CodeSkillDTO]:
        """Return active, non-deprecated procedural skills for a workspace."""
        ...

    async def get_skill(
        self,
        workspace_id: str,
        skill_slug: str,
        *,
        version: int | None = None,
    ) -> CodeSkillDTO | None:
        """Fetch a specific version (or latest active) of a procedural skill."""
        ...


from app.knowledge.sitemind import (  # noqa: E402
    InMemorySiteMindStore,
    NegativeLessonDTO,
    ProvenanceAnchorResult,
    SOPSectionDTO,
    build_default_sitemind_store,
    extract_markdown_sections,
    parse_sop_anchor,
)

__all__ = [
    "CodeSkillDTO",
    "InMemorySiteMindStore",
    "NegativeLessonDTO",
    "ProvenanceAnchorResult",
    "SOPRepositoryPort",
    "SOPSectionDTO",
    "SkillKind",
    "SkillStatus",
    "build_default_sitemind_store",
    "extract_markdown_sections",
    "parse_sop_anchor",
]
