"""SiteMind versioned SOP & executable Monty Code Skill repository (L4 Procedural Memory).

Supports dual-provenance anchor resolution such as ``sop:pg-pool@v3#sec-2.1`` and
stores Negative Lessons (anti-patterns SREs and agents must avoid).
"""

from __future__ import annotations

import hashlib
import re
from collections import OrderedDict
from datetime import datetime, timezone
from fnmatch import fnmatch
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.shared.types import MemTXZone

MAX_SKILL_BODY_BYTES = 256 * 1024
DEFAULT_MAX_SKILLS = 1024
DEFAULT_MAX_LESSONS_PER_WORKSPACE = 512

_ANCHOR_RE = re.compile(
    r"^sop:(?P<slug>[a-z0-9][a-z0-9._-]*)@v(?P<version>\d+)(?:#(?P<section>[a-z0-9._-]+))?$",
    re.IGNORECASE,
)
_SECTION_TAG_RE = re.compile(r"^#{1,4}\s+(?:\[(?P<id>[a-z0-9._-]+)\]\s*)?(?P<title>.+)$", re.MULTILINE)


class SOPSectionDTO(BaseModel):
    """Indexed section within a versioned SiteMind SOP."""

    model_config = ConfigDict(frozen=True)

    section_id: str = Field(min_length=1)
    heading: str = Field(min_length=1)
    body: str


class NegativeLessonDTO(BaseModel):
    """Anti-pattern or postmortem failure lesson recorded in SiteMind."""

    model_config = ConfigDict(frozen=True)

    lesson_id: str = Field(min_length=1)
    workspace_id: UUID
    applies_to_urn: str = "*"
    title: str = Field(min_length=1)
    anti_pattern: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    recommended_alternative: str = Field(min_length=1)
    severity: str = "high"
    anchor: str | None = None


class ProvenanceAnchorResult(BaseModel):
    """Result of resolving a dual-provenance SOP anchor such as ``sop:pg-pool@v3#sec-2.1``."""

    model_config = ConfigDict(frozen=True)

    anchor: str
    slug: str
    version: int
    section_id: str | None = None
    title: str
    excerpt: str
    content_sha256: str
    readonly_only: bool = True


def parse_sop_anchor(anchor: str) -> tuple[str, int, str | None]:
    """Parse ``sop:<slug>@v<version>[#<section>]`` into ``(slug, version, section_id)``."""
    match = _ANCHOR_RE.match(anchor.strip())
    if not match:
        raise ValueError(
            f"Invalid SiteMind provenance anchor '{anchor}'; expected sop:<slug>@v<N>[#<section>]"
        )
    slug = match.group("slug").lower()
    version = int(match.group("version"))
    section = match.group("section").lower() if match.group("section") else None
    return slug, version, section


def extract_markdown_sections(markdown_body: str) -> list[SOPSectionDTO]:
    """Extract indexed sections from markdown using optional ``[sec-x.y]`` tags."""
    matches = list(_SECTION_TAG_RE.finditer(markdown_body))
    if not matches:
        return [
            SOPSectionDTO(
                section_id="sec-1.0",
                heading="Overview",
                body=markdown_body.strip(),
            )
        ]

    sections: list[SOPSectionDTO] = []
    for idx, match in enumerate(matches):
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(markdown_body)
        raw_id = match.group("id")
        heading = match.group("title").strip()
        if raw_id:
            sec_id = raw_id.lower()
        else:
            slug = re.sub(r"[^a-z0-9.]+", "-", heading.lower()).strip("-")
            sec_id = f"sec-{idx + 1}" if not slug else slug
        sections.append(
            SOPSectionDTO(
                section_id=sec_id,
                heading=heading,
                body=markdown_body[start:end].strip(),
            )
        )
    return sections


def _compute_provenance(slug: str, version: int, content_body: str) -> str:
    payload = f"{slug}@v{version}:{content_body}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class InMemorySiteMindStore:
    """In-memory SiteMind repository implementing SOPRepositoryPort + anchor & lesson lookup."""

    def __init__(
        self,
        *,
        max_skills: int = DEFAULT_MAX_SKILLS,
        max_lessons_per_workspace: int = DEFAULT_MAX_LESSONS_PER_WORKSPACE,
    ) -> None:
        # Imported locally? No, avoid circular imports by placing CodeSkillDTO definitions cleanly
        # in app.knowledge.public and constructing generic entries via models.
        from app.knowledge.public import CodeSkillDTO, SkillKind, SkillStatus

        if max_skills < 1:
            raise ValueError("max_skills must be at least 1")
        if max_lessons_per_workspace < 1:
            raise ValueError("max_lessons_per_workspace must be at least 1")

        self._skill_cls = CodeSkillDTO
        self._skill_kind = SkillKind
        self._skill_status = SkillStatus
        self._max_skills = max_skills
        self._max_lessons_per_workspace = max_lessons_per_workspace
        self._skills: OrderedDict[tuple[str, str, int], CodeSkillDTO] = OrderedDict()
        self._sections: dict[tuple[str, str, int], dict[str, SOPSectionDTO]] = {}
        self._negative_lessons: dict[str, list[NegativeLessonDTO]] = {}

    def register_skill(self, skill: object) -> None:
        """Register a versioned SOP or executable read-only Monty Code Skill."""
        dto = skill
        assert isinstance(dto, self._skill_cls)
        body_size = len(dto.content_body.encode("utf-8"))
        if body_size > MAX_SKILL_BODY_BYTES:
            raise ValueError(
                f"Skill content_body size ({body_size} bytes) exceeds maximum of "
                f"{MAX_SKILL_BODY_BYTES} bytes"
            )
        key = (str(dto.workspace_id).lower(), dto.skill_slug.lower(), dto.version)
        if key in self._skills:
            self._skills.move_to_end(key)
        self._skills[key] = dto
        parsed = extract_markdown_sections(dto.content_body)
        self._sections[key] = {sec.section_id: sec for sec in parsed}
        while len(self._skills) > self._max_skills:
            evicted_key, _ = self._skills.popitem(last=False)
            self._sections.pop(evicted_key, None)

    def add_negative_lesson(self, lesson: NegativeLessonDTO) -> None:
        """Record an anti-pattern / negative lesson for a workspace."""
        ws = str(lesson.workspace_id).lower()
        bucket = self._negative_lessons.setdefault(ws, [])
        bucket.append(lesson)
        if len(bucket) > self._max_lessons_per_workspace:
            del bucket[: len(bucket) - self._max_lessons_per_workspace]

    async def list_active_skills(
        self,
        workspace_id: str,
        *,
        applies_to_urn: str | None = None,
    ) -> list[object]:
        """Return active, non-deprecated, verified procedural skills for a workspace."""
        ws = str(workspace_id).strip().lower()
        # Keep only the latest active version per slug.
        latest_by_slug: dict[str, object] = {}
        for (item_ws, slug, version), skill in sorted(
            self._skills.items(), key=lambda kv: kv[0][2]
        ):
            if item_ws != ws:
                continue
            if skill.status != self._skill_status.ACTIVE:
                continue
            if skill.memtx_zone != MemTXZone.VERIFIED:
                continue
            if applies_to_urn and not fnmatch(applies_to_urn, skill.applies_to_urn):
                continue
            latest_by_slug[slug] = skill
        return list(latest_by_slug.values())

    async def get_skill(
        self,
        workspace_id: str,
        skill_slug: str,
        *,
        version: int | None = None,
    ) -> object | None:
        """Fetch a specific version (or latest active version) of a procedural skill."""
        ws = str(workspace_id).strip().lower()
        slug = skill_slug.strip().lower()
        if version is not None:
            return self._skills.get((ws, slug, version))

        candidates = [
            skill
            for (item_ws, item_slug, _ver), skill in self._skills.items()
            if item_ws == ws
            and item_slug == slug
            and skill.status == self._skill_status.ACTIVE
        ]
        if not candidates:
            return None
        candidates.sort(key=lambda s: s.version, reverse=True)
        return candidates[0]

    def resolve_anchor(
        self,
        workspace_id: str | UUID,
        anchor: str,
    ) -> ProvenanceAnchorResult | None:
        """Resolve a dual-provenance anchor like ``sop:pg-pool@v3#sec-2.1``."""
        slug, version, section_id = parse_sop_anchor(anchor)
        ws = str(workspace_id).strip().lower()
        key = (ws, slug, version)
        skill = self._skills.get(key)
        if skill is None:
            return None

        if section_id is not None:
            sec = self._sections.get(key, {}).get(section_id)
            if sec is None:
                return None
            return ProvenanceAnchorResult(
                anchor=f"sop:{slug}@v{version}#{section_id}",
                slug=slug,
                version=version,
                section_id=sec.section_id,
                title=f"{skill.title} — {sec.heading}",
                excerpt=sec.body,
                content_sha256=skill.content_sha256,
                readonly_only=skill.readonly_only,
            )

        return ProvenanceAnchorResult(
            anchor=f"sop:{slug}@v{version}",
            slug=slug,
            version=version,
            section_id=None,
            title=skill.title,
            excerpt=skill.content_body[:400],
            content_sha256=skill.content_sha256,
            readonly_only=skill.readonly_only,
        )

    def list_negative_lessons(
        self,
        workspace_id: str | UUID,
        *,
        applies_to_urn: str | None = None,
    ) -> list[NegativeLessonDTO]:
        """Return matching Negative Lessons (anti-patterns) for a workspace & URN."""
        ws = str(workspace_id).strip().lower()
        lessons = self._negative_lessons.get(ws, [])
        if not applies_to_urn:
            return list(lessons)
        return [
            item
            for item in lessons
            if fnmatch(applies_to_urn, item.applies_to_urn)
        ]

    def list_code_skills(
        self,
        workspace_id: str | UUID,
        *,
        applies_to_urn: str | None = None,
    ) -> list[object]:
        """Return active read-only Monty executable code skills matching the URN."""
        ws = str(workspace_id).strip().lower()
        results = []
        for (item_ws, _slug, _ver), skill in self._skills.items():
            if item_ws != ws:
                continue
            if skill.skill_kind != self._skill_kind.MONTY_CODE_SKILL:
                continue
            if skill.status != self._skill_status.ACTIVE:
                continue
            if not skill.readonly_only:
                continue
            if applies_to_urn and not fnmatch(applies_to_urn, skill.applies_to_urn):
                continue
            results.append(skill)
        return results


def build_default_sitemind_store(workspace_id: UUID) -> InMemorySiteMindStore:
    """Create a pre-seeded SiteMind store with Intermind v1 SOPs, Code Skills, and Negative Lessons."""
    from app.knowledge.public import CodeSkillDTO, SkillKind, SkillStatus

    store = InMemorySiteMindStore()
    now = datetime(2026, 12, 22, 0, 0, 0, tzinfo=timezone.utc)

    def _add_sop(slug: str, version: int, urn: str, title: str, body: str) -> None:
        store.register_skill(
            CodeSkillDTO(
                workspace_id=workspace_id,
                skill_slug=slug,
                version=version,
                skill_kind=SkillKind.SOP_MARKDOWN,
                title=title,
                description=f"Versioned SiteMind SOP {slug}@v{version}",
                applies_to_urn=urn,
                content_body=body,
                content_sha256=CodeSkillDTO.compute_content_sha256(body),
                readonly_only=True,
                status=SkillStatus.ACTIVE,
                memtx_zone=MemTXZone.VERIFIED,
                author_actor="sre-platform",
                provenance_hash=_compute_provenance(slug, version, body),
                created_at=now,
            )
        )

    _add_sop(
        "pg-pool",
        3,
        "urn:*:checkout/*",
        "PostgreSQL Pool Saturation Runbook",
        (
            "## [sec-1.0] Triage\n"
            "Verify active connections vs max_connections and inspect recent rollout diffs.\n\n"
            "## [sec-2.1] Rollback & Recovery\n"
            "If db.max_pool_size decreased in the latest revision and pg_active_conns_ratio >= 0.90, "
            "propose k8s.rollout_rollback via STRATUS TNR with invariant check p99_latency_ms < 500.\n"
        ),
    )
    _add_sop(
        "cpu-high",
        1,
        "urn:host:*",
        "Host CPU Saturation Runbook",
        "## [sec-1.0] Diagnosis\nCheck run queue, top CPU PIDs, and recent batch cron deployments.\n",
    )
    _add_sop(
        "db-backup",
        1,
        "urn:pg:*",
        "Database Backup Failure Runbook",
        "## [sec-1.0] Storage & Credentials\nInspect WAL archive destination quota, snapshot lock wait, and object-store connectivity.\n",
    )
    _add_sop(
        "k8s-crashloop",
        2,
        "urn:k8s:*",
        "Kubernetes Pod CrashLoopBackOff Runbook",
        "## [sec-1.2] Exit Code Triage\nCorrelate OOMKilled (137) vs config crash (1) with memory limits and recent ConfigMap diffs.\n",
    )
    _add_sop(
        "nginx-502",
        1,
        "urn:nginx:*",
        "Nginx 502 Bad Gateway Runbook",
        "## [sec-1.1] Upstream Health\nInspect upstream pool saturation, keepalive timeouts, and backend deploy revisions.\n",
    )
    _add_sop(
        "ssh-timeout",
        1,
        "urn:host:*",
        "SSH Connection Timeout Runbook",
        "## [sec-1.0] Tunnel & Firewall\nCheck gateway tunnel SVID expiry, security group rules, and host sshd backlog.\n",
    )

    code_body = (
        "ratio = prefetch.get('pg_active_conns_ratio', 0.0)\n"
        "{'pool_saturated': ratio >= 0.9, 'ratio': ratio}\n"
    )
    store.register_skill(
        CodeSkillDTO(
            workspace_id=workspace_id,
            skill_slug="check-pg-pool-ratio",
            version=1,
            skill_kind=SkillKind.MONTY_CODE_SKILL,
            title="Check PG Pool Saturation Ratio",
            description="Read-only Monty code skill checking pg_active_conns_ratio >= 0.9.",
            applies_to_urn="urn:*",
            content_body=code_body,
            content_sha256=CodeSkillDTO.compute_content_sha256(code_body),
            readonly_only=True,
            status=SkillStatus.ACTIVE,
            memtx_zone=MemTXZone.VERIFIED,
            author_actor="sre-platform",
            provenance_hash=_compute_provenance("check-pg-pool-ratio", 1, code_body),
            created_at=now,
        )
    )

    store.add_negative_lesson(
        NegativeLessonDTO(
            lesson_id="nl_pg_restart_blindly",
            workspace_id=workspace_id,
            applies_to_urn="urn:*:checkout/*",
            title="Do not restart PostgreSQL primary to clear app pool exhaustion",
            anti_pattern="Running pg_ctl restart or pod delete on checkout-db primary during app connection spike",
            reason="Drops in-flight transactions, triggers cold cache storm, and fails to fix misconfigured app max_pool_size.",
            recommended_alternative="Roll back the offending checkout-api deployment revision via STRATUS TNR (sop:pg-pool@v3#sec-2.1).",
            severity="critical",
            anchor="sop:pg-pool@v3#sec-2.1",
        )
    )
    store.add_negative_lesson(
        NegativeLessonDTO(
            lesson_id="nl_skip_dry_run_oom",
            workspace_id=workspace_id,
            applies_to_urn="urn:k8s:*",
            title="Do not raise pod limits above node allocatable capacity without dry-run",
            anti_pattern="Applying unvalidated memory limit bump directly in production",
            reason="Triggers Pending scheduling deadlock across sibling pods in the namespace.",
            recommended_alternative="Run TNR dry_run and verify node allocatable headroom first (sop:k8s-crashloop@v2#sec-1.2).",
            severity="high",
            anchor="sop:k8s-crashloop@v2#sec-1.2",
        )
    )
    return store
