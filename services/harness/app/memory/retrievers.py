"""Pluggable L3 bi-temporal memory retrievers (Intermind v1.1 performance hardened, H-16).

Implementations satisfying ``MemoryRetrieverPort``:
- ``BiTemporalHybridRetriever``: baseline single-hop cosine + active-fact retriever.
- ``HippoRAGRetriever``: multi-hop associative recall using Personalized PageRank (PPR)
  with store-revision-keyed graph caching and candidate-subgraph PPR.
- ``AMemRetriever``: Zettelkasten-style dynamic contextual linking using an O(N)
  tag/keyword inverted index with bounded posting scan and ``max_links_per_note = 16``.
"""

from __future__ import annotations

import hashlib
import heapq
import inspect
import math
import operator
import re
from collections import OrderedDict, defaultdict, deque
from collections.abc import Callable, Hashable, Sequence
from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.memory.models import BiTemporalFactDTO
from app.memory.pg_repo import BiTemporalStorePort
from app.shared.types import MemTXZone, TaintLevel

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,}", re.IGNORECASE)
_URN_KEYS: frozenset[str] = frozenset(
    {
        "target_urn",
        "to_urn",
        "from_urn",
        "depends_on_urn",
        "downstream_urn",
        "upstream_urn",
        "connected_to",
        "related_urn",
        "caused_by_urn",
        "neighbor_urn",
    }
)
_URN_LIST_KEYS: frozenset[str] = frozenset(
    {
        "target_urns",
        "depends_on",
        "downstream",
        "upstream",
        "neighbors",
        "related_entities",
        "links",
        "causal_targets",
        "connected_urns",
    }
)
_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "into",
        "onto",
        "that",
        "this",
        "after",
        "before",
        "when",
        "where",
        "over",
        "under",
        "was",
        "were",
        "are",
        "has",
        "have",
        "had",
        "been",
        "due",
        "via",
        "urn",
        "prod",
        "core",
    }
)


def _cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = 0.0
    sum_sq_a = 0.0
    sum_sq_b = 0.0
    for x, y in zip(a, b, strict=True):
        fx = float(x)
        fy = float(y)
        if not math.isfinite(fx) or not math.isfinite(fy):
            return 0.0
        dot += fx * fy
        sum_sq_a += fx * fx
        sum_sq_b += fy * fy
    norm_a = math.sqrt(sum_sq_a)
    norm_b = math.sqrt(sum_sq_b)
    if (
        not math.isfinite(dot)
        or not math.isfinite(norm_a)
        or not math.isfinite(norm_b)
        or norm_a == 0.0
        or norm_b == 0.0
    ):
        return 0.0
    result = dot / (norm_a * norm_b)
    return result if math.isfinite(result) else 0.0


def _normalize_vector(vec: Sequence[float]) -> tuple[float, ...]:
    """Return a unit-length tuple of finite floats, or ``()`` for empty/invalid/zero vectors."""
    if not vec:
        return ()
    sum_sq = 0.0
    vals: list[float] = []
    for x in vec:
        fx = float(x)
        if not math.isfinite(fx):
            return ()
        vals.append(fx)
        sum_sq += fx * fx
    if not math.isfinite(sum_sq) or sum_sq == 0.0:
        return ()
    norm = math.sqrt(sum_sq)
    if not math.isfinite(norm) or norm == 0.0:
        return ()
    return tuple(v / norm for v in vals)


_TOKEN_EMBED_CACHE: dict[tuple[str, int], tuple[int, float]] = {}


def _deterministic_text_embedding(text: str, dims: int = 32) -> tuple[float, ...]:
    """Fallback deterministic bag-of-tokens embedding for stores without vectors."""
    vec = [0.0] * dims
    tokens = [t.lower() for t in _TOKEN_RE.findall(text) if t.lower() not in _STOPWORDS]
    if not tokens:
        return tuple(vec)
    for token in tokens:
        key = (token, dims)
        cached = _TOKEN_EMBED_CACHE.get(key)
        if cached is None:
            digest = hashlib.sha256(token.encode("utf-8")).digest()
            idx = int.from_bytes(digest[:2], "big") % dims
            sign = 1.0 if (digest[2] & 1) == 0 else -1.0
            cached = (idx, sign)
            if len(_TOKEN_EMBED_CACHE) < 16384:
                _TOKEN_EMBED_CACHE[key] = cached
        vec[cached[0]] += cached[1]
    norm = math.sqrt(sum(v * v for v in vec))
    if norm == 0.0:
        return tuple(vec)
    return tuple(v / norm for v in vec)


def _extract_tokens(text: str) -> frozenset[str]:
    return frozenset(
        tok.lower()
        for tok in _TOKEN_RE.findall(text)
        if tok.lower() not in _STOPWORDS and len(tok) >= 2
    )


def _extract_related_urns(fact: BiTemporalFactDTO) -> list[str]:
    """Extract normalized neighbor entity URNs from a bi-temporal fact payload."""
    found: list[str] = []
    seen: set[str] = set()

    def _add(val: object) -> None:
        if isinstance(val, str):
            candidate = val.strip()
            if candidate.startswith("urn:") and candidate != fact.entity_urn and candidate not in seen:
                seen.add(candidate)
                found.append(candidate)

    def _walk(obj: object, depth: int = 0) -> None:
        if depth > 2:
            return
        if isinstance(obj, dict):
            for key, val in obj.items():
                key_l = str(key).lower()
                if key_l in _URN_KEYS:
                    _add(val)
                elif key_l in _URN_LIST_KEYS and isinstance(val, (list, tuple)):
                    for item in val:
                        _add(item)
                elif isinstance(val, str) and val.strip().startswith("urn:"):
                    _add(val)
                elif isinstance(val, (dict, list, tuple)):
                    _walk(val, depth + 1)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                if isinstance(item, str) and item.strip().startswith("urn:"):
                    _add(item)
                elif isinstance(item, dict):
                    _walk(item, depth + 1)

    _walk(fact.fact_value)
    return found


def _is_verified_fact(fact: BiTemporalFactDTO) -> bool:
    return (
        fact.memtx_zone == MemTXZone.VERIFIED
        and fact.taint_level != TaintLevel.BLOCKED
    )


def _get_fact_vector(
    store: BiTemporalStorePort,
    fact: BiTemporalFactDTO,
    target_dim: int,
) -> tuple[float, ...]:
    if fact.id is not None:
        getter = getattr(store, "get_fact_embedding", None)
        if callable(getter):
            emb = getter(fact.id)
            if emb is not None and len(emb) == target_dim:
                return tuple(float(v) for v in emb)
    dim = target_dim if target_dim > 0 else 32
    return _deterministic_text_embedding(
        f"{fact.entity_urn} {fact.fact_key} {fact.summary_text}",
        dims=dim,
    )


class ScoredMemoryFact(BaseModel):
    """Ranked retrieval result emitted by v1.1 memory retrievers."""

    model_config = ConfigDict(frozen=True)

    fact: BiTemporalFactDTO
    score: float
    vector_score: float = 0.0
    graph_score: float = 0.0
    tag_score: float = 0.0
    hop_distance: int | None = None
    strategy: str
    reason: str = ""


class AMemNote(BaseModel):
    """Immutable Zettelkasten atomic note appended for a verified bi-temporal fact."""

    model_config = ConfigDict(frozen=True)

    note_id: str
    workspace_id: UUID
    fact_id: UUID | None = None
    entity_urn: str
    fact_key: str
    tags: tuple[str, ...]
    keywords: tuple[str, ...]
    summary_text: str
    memtx_zone: MemTXZone
    taint_level: TaintLevel
    created_at: datetime | None = None


class AMemLink(BaseModel):
    """Immutable append-only contextual link between two Zettelkasten notes."""

    model_config = ConfigDict(frozen=True)

    source_note_id: str
    target_note_id: str
    weight: float = Field(ge=0.0, le=1.0)
    shared_terms: tuple[str, ...]


class BiTemporalHybridRetriever:
    """Baseline single-hop cosine + active-fact retriever over ``BiTemporalStorePort``."""

    strategy_name: str = "baseline_hybrid"

    def __init__(self, store: BiTemporalStorePort) -> None:
        self._store = store

    async def get_active_facts(
        self,
        workspace_id: str,
        entity_urn: str,
    ) -> list[BiTemporalFactDTO]:
        return await self._store.get_active_facts(workspace_id, entity_urn)

    async def recall_verified_similar(
        self,
        workspace_id: str,
        embedding: list[float],
        *,
        limit: int = 10,
    ) -> list[BiTemporalFactDTO]:
        scored = await self.retrieve(
            workspace_id=workspace_id,
            query_embedding=embedding,
            limit=limit,
        )
        return [item.fact for item in scored]

    async def retrieve(
        self,
        *,
        workspace_id: str,
        query_embedding: Sequence[float],
        seed_entities: Sequence[str] = (),
        query_text: str = "",
        as_of_valid_time: datetime | None = None,
        as_of_system_time: datetime | None = None,
        limit: int = 5,
    ) -> list[ScoredMemoryFact]:
        if limit <= 0:
            raise ValueError("limit must be positive")
        facts = await self._store.list_workspace_facts(
            workspace_id,
            as_of_valid_time=as_of_valid_time,
            as_of_system_time=as_of_system_time,
            verified_only=True,
        )
        seed_set = {s.strip() for s in seed_entities if s.strip()}
        query_tokens = _extract_tokens(query_text) if query_text else frozenset()
        q_dim = len(query_embedding)

        scored: list[ScoredMemoryFact] = []
        for fact in facts:
            if not _is_verified_fact(fact):
                continue
            vec = _get_fact_vector(self._store, fact, q_dim)
            vec_sim = max(0.0, _cosine_similarity(query_embedding, vec)) if q_dim else 0.0
            direct_seed = fact.entity_urn in seed_set
            hop = 0 if direct_seed else None
            tag_sim = 0.0
            if query_tokens:
                fact_tokens = _extract_tokens(f"{fact.fact_key} {fact.summary_text}")
                if fact_tokens:
                    tag_sim = len(query_tokens & fact_tokens) / len(query_tokens)
            total = vec_sim + (0.08 if direct_seed else 0.0) + (0.05 * tag_sim)
            scored.append(
                ScoredMemoryFact(
                    fact=fact,
                    score=round(total, 6),
                    vector_score=round(vec_sim, 6),
                    graph_score=0.0,
                    tag_score=round(tag_sim, 6),
                    hop_distance=hop,
                    strategy=self.strategy_name,
                    reason="single-hop cosine" + (" + direct seed" if direct_seed else ""),
                )
            )

        scored.sort(key=lambda item: (-item.score, item.fact.entity_urn, item.fact.fact_key))
        return scored[:limit]


class HippoRAGRetriever:
    """Multi-hop associative retriever with revision-cached graph & candidate-subgraph PPR."""

    strategy_name: str = "hipporag_ppr"

    def __init__(
        self,
        store: BiTemporalStorePort,
        *,
        damping: float = 0.85,
        max_iterations: int = 30,
        tolerance: float = 1e-6,
        reverse_edge_weight: float = 0.85,
        ppr_weight: float = 0.65,
        vector_weight: float = 0.25,
        hop_weight: float = 0.10,
        vector_seed_top_k: int = 2,
        max_ppr_nodes: int = 256,
        max_graph_cache_entries: int = 32,
        max_embedding_cache_entries: int = 16384,
    ) -> None:
        if not (0.0 < damping < 1.0):
            raise ValueError("damping must be between 0 and 1")
        if max_graph_cache_entries < 1:
            raise ValueError("max_graph_cache_entries must be >= 1")
        self._store = store
        self._damping = damping
        self._max_iterations = max_iterations
        self._tolerance = tolerance
        self._reverse_edge_weight = reverse_edge_weight
        self._ppr_weight = ppr_weight
        self._vector_weight = vector_weight
        self._hop_weight = hop_weight
        self._vector_seed_top_k = vector_seed_top_k
        self._max_ppr_nodes = max_ppr_nodes
        self._max_graph_cache_entries = max_graph_cache_entries
        self._max_embedding_cache_entries = max(64, max_embedding_cache_entries)
        # Bounded LRU cache: (workspace_id, as_of_valid, as_of_sys) -> (revision, facts, adjacency)
        self._graph_cache: OrderedDict[
            tuple[str, datetime | None, datetime | None],
            tuple[Hashable, list[BiTemporalFactDTO], dict[str, dict[str, float]]],
        ] = OrderedDict()
        self._embedding_cache: OrderedDict[tuple[str, int], tuple[float, ...]] = OrderedDict()

    async def get_active_facts(
        self,
        workspace_id: str,
        entity_urn: str,
    ) -> list[BiTemporalFactDTO]:
        return await self._store.get_active_facts(workspace_id, entity_urn)

    async def recall_verified_similar(
        self,
        workspace_id: str,
        embedding: list[float],
        *,
        limit: int = 10,
    ) -> list[BiTemporalFactDTO]:
        scored = await self.retrieve(
            workspace_id=workspace_id,
            query_embedding=embedding,
            limit=limit,
        )
        return [item.fact for item in scored]

    def _build_graph(
        self,
        facts: Sequence[BiTemporalFactDTO],
    ) -> dict[str, dict[str, float]]:
        adjacency: dict[str, dict[str, float]] = defaultdict(dict)
        for fact in facts:
            src = fact.entity_urn
            adjacency.setdefault(src, {})
            weight_base = max(0.25, float(fact.confidence))
            for dst in _extract_related_urns(fact):
                adjacency.setdefault(dst, {})
                adjacency[src][dst] = max(adjacency[src].get(dst, 0.0), weight_base)
                rev_w = weight_base * self._reverse_edge_weight
                adjacency[dst][src] = max(adjacency[dst].get(src, 0.0), rev_w)
        return adjacency

    def _extract_candidate_subgraph(
        self,
        adjacency: dict[str, dict[str, float]],
        seeds: set[str],
    ) -> dict[str, dict[str, float]]:
        """BFS-expand from seeds up to ``max_ppr_nodes`` to avoid full-graph PPR on huge workspaces."""
        if len(adjacency) <= self._max_ppr_nodes or not seeds:
            return adjacency

        selected: set[str] = set()
        queue: deque[str] = deque()
        for seed in seeds:
            if seed in adjacency and seed not in selected:
                selected.add(seed)
                queue.append(seed)
                if len(selected) >= self._max_ppr_nodes:
                    break

        while queue and len(selected) < self._max_ppr_nodes:
            cur = queue.popleft()
            for nbr in adjacency.get(cur, ()):
                if nbr not in selected:
                    selected.add(nbr)
                    queue.append(nbr)
                    if len(selected) >= self._max_ppr_nodes:
                        break

        sub: dict[str, dict[str, float]] = {}
        for node in selected:
            sub[node] = {
                dst: w for dst, w in adjacency.get(node, {}).items() if dst in selected
            }
        return sub

    def _compute_ppr(
        self,
        adjacency: dict[str, dict[str, float]],
        personalization: dict[str, float],
    ) -> dict[str, float]:
        nodes = list(adjacency.keys())
        if not nodes or not personalization:
            return {n: 0.0 for n in nodes}

        total_p = sum(v for v in personalization.values() if v > 0.0)
        if total_p <= 0.0:
            return {n: 0.0 for n in nodes}
        p = {n: personalization.get(n, 0.0) / total_p for n in nodes}

        ranks = dict(p)
        alpha = 1.0 - self._damping
        out_sums = {n: sum(neighbors.values()) for n, neighbors in adjacency.items()}

        for _ in range(self._max_iterations):
            new_ranks = {n: alpha * p[n] for n in nodes}
            dangling_mass = 0.0
            for src in nodes:
                r_src = ranks[src]
                if r_src == 0.0:
                    continue
                total_out = out_sums[src]
                if total_out <= 0.0:
                    dangling_mass += r_src
                    continue
                scaled = self._damping * r_src / total_out
                for dst, w in adjacency[src].items():
                    new_ranks[dst] += scaled * w

            if dangling_mass > 0.0:
                dangling_contrib = self._damping * dangling_mass
                for n in nodes:
                    new_ranks[n] += dangling_contrib * p[n]

            delta = sum(abs(new_ranks[n] - ranks[n]) for n in nodes)
            ranks = new_ranks
            if delta < self._tolerance:
                break
        return ranks

    @staticmethod
    def _compute_hop_distances(
        adjacency: dict[str, dict[str, float]],
        seeds: set[str],
    ) -> dict[str, int]:
        distances: dict[str, int] = {}
        queue: deque[str] = deque()
        for seed in seeds:
            if seed in adjacency:
                distances[seed] = 0
                queue.append(seed)
        while queue:
            cur = queue.popleft()
            next_d = distances[cur] + 1
            for nbr in adjacency.get(cur, ()):
                if nbr not in distances:
                    distances[nbr] = next_d
                    queue.append(nbr)
        return distances

    def _cached_fact_vector(
        self,
        fact: BiTemporalFactDTO,
        target_dim: int,
        *,
        _emb_getter: Callable[[UUID], Sequence[float] | None] | None | bool = False,
    ) -> tuple[float, ...]:
        """Return a cached unit-normalized vector (or ``()`` if zero/non-finite)."""
        dim = target_dim if target_dim > 0 else 32
        cache_key = (
            str(fact.id) if fact.id is not None else f"{fact.entity_urn}:{fact.fact_key}:{fact.provenance_hash}",
            dim,
        )
        vec = self._embedding_cache.get(cache_key)
        if vec is not None:
            self._embedding_cache.move_to_end(cache_key)
            return vec

        if fact.id is not None:
            if _emb_getter is False:
                raw_getter = getattr(self._store, "get_fact_embedding", None)
                getter: Callable[[UUID], Sequence[float] | None] | None = (
                    raw_getter if callable(raw_getter) else None
                )
            else:
                getter = _emb_getter  # type: ignore[assignment]
            if getter is not None:
                emb = getter(fact.id)
                if emb is not None and len(emb) == target_dim:
                    vec = _normalize_vector(emb)
                    self._embedding_cache[cache_key] = vec
                    self._embedding_cache.move_to_end(cache_key)
                    while len(self._embedding_cache) > self._max_embedding_cache_entries:
                        self._embedding_cache.popitem(last=False)
                    return vec

        vec = _normalize_vector(
            _deterministic_text_embedding(
                f"{fact.entity_urn} {fact.fact_key} {fact.summary_text}",
                dims=dim,
            )
        )
        self._embedding_cache[cache_key] = vec
        self._embedding_cache.move_to_end(cache_key)
        while len(self._embedding_cache) > self._max_embedding_cache_entries:
            self._embedding_cache.popitem(last=False)
        return vec

    async def _load_cached_graph(
        self,
        workspace_id: str,
        as_of_valid_time: datetime | None,
        as_of_system_time: datetime | None,
    ) -> tuple[list[BiTemporalFactDTO], dict[str, dict[str, float]]]:
        # M3-12: Prefer cross-worker DB-backed revision when available on PgBiTemporalRepository.
        db_rev_fn = getattr(self._store, "fetch_db_revision", None)
        current_rev: Hashable | None = None
        if callable(db_rev_fn):
            current_rev = await db_rev_fn(workspace_id)
        else:
            rev_fn = getattr(self._store, "revision", None)
            if callable(rev_fn):
                raw_rev = rev_fn(workspace_id)
                current_rev = await raw_rev if inspect.isawaitable(raw_rev) else raw_rev
        cache_key = (workspace_id, as_of_valid_time, as_of_system_time)
        if current_rev is not None:
            cached = self._graph_cache.get(cache_key)
            if cached is not None and cached[0] == current_rev:
                self._graph_cache.move_to_end(cache_key)
                return cached[1], cached[2]

        facts = [
            f
            for f in await self._store.list_workspace_facts(
                workspace_id,
                as_of_valid_time=as_of_valid_time,
                as_of_system_time=as_of_system_time,
                verified_only=True,
            )
            if _is_verified_fact(f)
        ]
        adjacency = self._build_graph(facts)
        if current_rev is not None:
            self._graph_cache[cache_key] = (current_rev, facts, adjacency)
            self._graph_cache.move_to_end(cache_key)
            while len(self._graph_cache) > self._max_graph_cache_entries:
                self._graph_cache.popitem(last=False)
        return facts, adjacency

    async def retrieve(
        self,
        *,
        workspace_id: str,
        query_embedding: Sequence[float],
        seed_entities: Sequence[str] = (),
        query_text: str = "",
        as_of_valid_time: datetime | None = None,
        as_of_system_time: datetime | None = None,
        limit: int = 5,
    ) -> list[ScoredMemoryFact]:
        if limit <= 0:
            raise ValueError("limit must be positive")
        facts, adjacency = await self._load_cached_graph(
            workspace_id,
            as_of_valid_time,
            as_of_system_time,
        )
        if not facts:
            return []

        q_dim = len(query_embedding)
        q_unit = _normalize_vector(query_embedding) if q_dim else ()
        if q_unit:
            raw_getter = getattr(self._store, "get_fact_embedding", None)
            emb_getter: Callable[[UUID], Sequence[float] | None] | None = (
                raw_getter if callable(raw_getter) else None
            )
            mul = operator.mul
            vec_scores: list[float] = []
            for fact in facts:
                vec = self._cached_fact_vector(fact, q_dim, _emb_getter=emb_getter)
                if vec and len(vec) == q_dim:
                    sim = sum(map(mul, q_unit, vec))
                    vec_scores.append(sim if sim > 0.0 else 0.0)
                else:
                    vec_scores.append(0.0)
        else:
            vec_scores = [0.0] * len(facts)

        # Build personalization seeds from explicit seeds + top vector-matched entities.
        explicit_seeds = {s.strip() for s in seed_entities if s.strip() and s.strip() in adjacency}
        top_vec_indices = (
            heapq.nlargest(self._vector_seed_top_k, range(len(facts)), key=vec_scores.__getitem__)
            if self._vector_seed_top_k > 0
            else []
        )

        seed_nodes = set(explicit_seeds)
        for idx in top_vec_indices:
            if vec_scores[idx] > 0.0:
                seed_nodes.add(facts[idx].entity_urn)

        subgraph = self._extract_candidate_subgraph(adjacency, seed_nodes)
        personalization: dict[str, float] = {}
        for seed in explicit_seeds:
            if seed in subgraph:
                personalization[seed] = personalization.get(seed, 0.0) + 1.0
        for idx in top_vec_indices:
            sim = vec_scores[idx]
            if sim > 0.0:
                urn = facts[idx].entity_urn
                if urn in subgraph:
                    personalization[urn] = personalization.get(urn, 0.0) + (0.4 * sim)

        ppr_scores = self._compute_ppr(subgraph, personalization)
        max_ppr = max(ppr_scores.values(), default=0.0) or 1.0

        hop_seeds = explicit_seeds or {
            facts[idx].entity_urn for idx in top_vec_indices if vec_scores[idx] > 0.0
        }
        hop_distances = self._compute_hop_distances(subgraph, hop_seeds)

        ppr_w = self._ppr_weight
        vec_w = self._vector_weight
        hop_w = self._hop_weight
        candidates: list[tuple[float, str, str, int, float, float, float, int | None]] = []
        for idx, (fact, vec_sim) in enumerate(zip(facts, vec_scores, strict=True)):
            urn = fact.entity_urn
            raw_ppr = ppr_scores.get(urn, 0.0)
            norm_ppr = raw_ppr / max_ppr
            hop = hop_distances.get(urn)
            if hop is None:
                hop_bonus = 0.0
            elif hop == 0:
                hop_bonus = 1.0
            else:
                hop_bonus = 1.0 / (1.0 + 0.35 * hop)

            total = ppr_w * norm_ppr + vec_w * vec_sim + hop_w * hop_bonus
            candidates.append(
                (
                    round(total, 6),
                    urn,
                    fact.fact_key,
                    idx,
                    vec_sim,
                    norm_ppr,
                    raw_ppr,
                    hop,
                )
            )

        top_candidates = heapq.nsmallest(
            limit,
            candidates,
            key=lambda item: (-item[0], item[1], item[2]),
        )
        strategy = self.strategy_name
        results: list[ScoredMemoryFact] = []
        for score_rounded, _urn, _key, idx, vec_sim, norm_ppr, raw_ppr, hop in top_candidates:
            reason = (
                f"ppr={raw_ppr:.4f}, hop={hop}"
                if hop is not None
                else f"vector-only (ppr={raw_ppr:.4f})"
            )
            results.append(
                ScoredMemoryFact(
                    fact=facts[idx],
                    score=score_rounded,
                    vector_score=round(vec_sim, 6),
                    graph_score=round(norm_ppr, 6),
                    tag_score=0.0,
                    hop_distance=hop,
                    strategy=strategy,
                    reason=reason,
                )
            )
        return results


DEFAULT_AMEM_MAX_NOTES = 4096


class AMemRetriever:
    """O(N) inverted-index Zettelkasten retriever with bounded notes, Top-K links & revision LRU cache (H-16, M4-11)."""

    strategy_name: str = "amem_zettelkasten"
    _URN_SPLIT_RE = re.compile(r"[:/]+")

    def __init__(
        self,
        store: BiTemporalStorePort,
        *,
        link_jaccard_threshold: float = 0.14,
        vector_weight: float = 0.55,
        tag_weight: float = 0.25,
        link_weight: float = 0.20,
        max_links_per_note: int = 16,
        max_posting_candidates: int = 24,
        max_cached_workspaces: int = 32,
        max_embedding_cache_entries: int = 4096,
        max_notes: int = DEFAULT_AMEM_MAX_NOTES,
    ) -> None:
        if max_links_per_note < 1:
            raise ValueError("max_links_per_note must be >= 1")
        if max_notes < 1:
            raise ValueError("max_notes must be >= 1")
        self._store = store
        self._link_threshold = link_jaccard_threshold
        self._vector_weight = vector_weight
        self._tag_weight = tag_weight
        self._link_weight = link_weight
        self._max_links_per_note = max_links_per_note
        self._max_posting_candidates = max_posting_candidates
        self._max_cached_workspaces = max(1, int(max_cached_workspaces))
        self._max_embedding_cache_entries = max(64, int(max_embedding_cache_entries))
        self._max_notes = int(max_notes)
        self._posting_maxlen = max(64, max_posting_candidates * 4)
        # Bounded FIFO/LRU-ordered Zettelkasten note and contextual link stores (M4-11).
        self._notes_by_id: OrderedDict[str, AMemNote] = OrderedDict()
        self._note_kw_sets: dict[str, frozenset[str]] = {}
        self._note_tag_sets: dict[str, frozenset[str]] = {}
        self._links: OrderedDict[tuple[str, str], AMemLink] = OrderedDict()
        self._outgoing: dict[str, list[AMemLink]] = defaultdict(list)
        self._incoming_sources: dict[str, set[str]] = defaultdict(set)
        self._indexed_keys: set[str] = set()
        # Bounded inverted index: (workspace_id, token) -> deque of note_ids (most recent at tail).
        self._kw_index: dict[tuple[UUID, str], deque[str]] = {}
        # Revision-keyed workspace fact snapshot & embedding LRU caches.
        self._facts_cache: OrderedDict[
            tuple[str, datetime | None, datetime | None],
            tuple[Hashable, list[BiTemporalFactDTO], set[str]],
        ] = OrderedDict()
        self._embedding_cache: OrderedDict[tuple[str, int], tuple[float, ...]] = OrderedDict()

    @property
    def notes(self) -> tuple[AMemNote, ...]:
        """Immutable snapshot of retained Zettelkasten notes."""
        return tuple(self._notes_by_id.values())

    @property
    def links(self) -> tuple[AMemLink, ...]:
        """Immutable snapshot of retained contextual links."""
        return tuple(self._links.values())

    def _evict_oldest_note(self) -> None:
        """Evict the oldest note and clean up its inverted-index and link entries (M4-11)."""
        evicted_id, evicted_note = self._notes_by_id.popitem(last=False)
        self._indexed_keys.discard(evicted_id)
        ev_kws = self._note_kw_sets.pop(evicted_id, frozenset())
        self._note_tag_sets.pop(evicted_id, None)

        ev_ws = evicted_note.workspace_id
        kw_index = self._kw_index
        for tok in ev_kws:
            key = (ev_ws, tok)
            posting = kw_index.get(key)
            if posting is None:
                continue
            try:
                posting.remove(evicted_id)
            except ValueError:
                pass
            if not posting:
                del kw_index[key]

        outgoing = self._outgoing
        links = self._links
        incoming = self._incoming_sources
        ev_out = outgoing.pop(evicted_id, ())
        for link in ev_out:
            target_id = link.target_note_id
            links.pop((evicted_id, target_id), None)
            in_set = incoming.get(target_id)
            if in_set is not None:
                in_set.discard(evicted_id)
                if not in_set:
                    del incoming[target_id]

        ev_in = incoming.pop(evicted_id, ())
        for src_id in ev_in:
            links.pop((src_id, evicted_id), None)
            src_out = outgoing.get(src_id)
            if src_out is not None:
                filtered = [lnk for lnk in src_out if lnk.target_note_id != evicted_id]
                if filtered:
                    outgoing[src_id] = filtered
                else:
                    del outgoing[src_id]

    @staticmethod
    def _note_key(fact: BiTemporalFactDTO) -> str:
        if fact.id is not None:
            return str(fact.id)
        return f"{fact.workspace_id}:{fact.entity_urn}:{fact.fact_key}:{fact.provenance_hash}"

    @staticmethod
    def _extract_tags_and_keywords(fact: BiTemporalFactDTO) -> tuple[tuple[str, ...], tuple[str, ...]]:
        explicit_tags: set[str] = set()
        for k in ("tags", "keywords", "domains", "labels"):
            raw = fact.fact_value.get(k)
            if isinstance(raw, (list, tuple)):
                for item in raw:
                    if isinstance(item, str) and item.strip():
                        explicit_tags.add(item.strip().lower())
            elif isinstance(raw, str) and raw.strip():
                explicit_tags.update(_extract_tokens(raw))

        domain_tokens = _extract_tokens(f"{fact.fact_key} {fact.summary_text}")
        urn_parts = AMemRetriever._URN_SPLIT_RE.split(fact.entity_urn)
        urn_tokens = {
            part.lower()
            for part in urn_parts
            if part and part.lower() not in _STOPWORDS and len(part) >= 2
        }
        all_keywords = sorted(explicit_tags | domain_tokens | urn_tokens)
        return tuple(sorted(explicit_tags)), tuple(all_keywords)

    def _index_fact_append_only(self, fact: BiTemporalFactDTO) -> None:
        if not _is_verified_fact(fact):
            return
        note_id = self._note_key(fact)
        if note_id in self._indexed_keys:
            return

        while len(self._notes_by_id) >= self._max_notes:
            self._evict_oldest_note()

        tags, keywords = self._extract_tags_and_keywords(fact)
        note = AMemNote.model_construct(
            note_id=note_id,
            workspace_id=fact.workspace_id,
            fact_id=fact.id,
            entity_urn=fact.entity_urn,
            fact_key=fact.fact_key,
            tags=tags,
            keywords=keywords,
            summary_text=fact.summary_text,
            memtx_zone=fact.memtx_zone,
            taint_level=fact.taint_level,
            created_at=fact.recorded_at,
        )
        new_kw = frozenset(keywords)
        new_tags = frozenset(tags)
        ws_id = fact.workspace_id

        # Gather bounded candidates via inverted index (avoids O(N^2) dense scans).
        candidate_counts: dict[str, int] = {}
        max_cand = self._max_posting_candidates
        kw_index = self._kw_index
        notes_by_id = self._notes_by_id
        for tok in new_kw:
            posting = kw_index.get((ws_id, tok))
            if not posting:
                continue
            checked = 0
            for ex_note_id in reversed(posting):
                if ex_note_id not in notes_by_id:
                    continue
                candidate_counts[ex_note_id] = candidate_counts.get(ex_note_id, 0) + 1
                checked += 1
                if checked >= max_cand:
                    break

        if candidate_counts:
            kw_sets = self._note_kw_sets
            tag_sets = self._note_tag_sets
            new_kw_len = len(new_kw)
            threshold = self._link_threshold
            has_new_tags = bool(new_tags)
            scored_candidates: list[tuple[float, str, tuple[str, ...]]] = []

            top_items = sorted(candidate_counts.items(), key=lambda kv: kv[1], reverse=True)[
                : self._max_links_per_note * 2
            ]
            for ex_note_id, shared_count in top_items:
                ex_kw = kw_sets[ex_note_id]
                union_size = new_kw_len + len(ex_kw) - shared_count
                if union_size <= 0:
                    continue
                jaccard = shared_count / union_size
                tag_bonus = 0.15 if (has_new_tags and (new_tags & tag_sets[ex_note_id])) else 0.0
                weight = 1.0 if jaccard + tag_bonus > 1.0 else jaccard + tag_bonus
                if weight >= threshold:
                    shared_tuple = tuple(sorted(new_kw & ex_kw)[:8])
                    scored_candidates.append((weight, ex_note_id, shared_tuple))

            scored_candidates.sort(key=lambda item: (-item[0], item[1]))
            pair_budget = max(1, self._max_links_per_note // 2)
            links_map = self._links
            outgoing = self._outgoing
            incoming = self._incoming_sources
            max_total_after = (len(notes_by_id) + 1) * self._max_links_per_note
            for weight, ex_note_id, shared_tuple in scored_candidates[:pair_budget]:
                w_round = round(weight, 4)
                fwd = AMemLink.model_construct(
                    source_note_id=note_id,
                    target_note_id=ex_note_id,
                    weight=w_round,
                    shared_terms=shared_tuple,
                )
                links_map[(note_id, ex_note_id)] = fwd
                outgoing[note_id].append(fwd)
                incoming[ex_note_id].add(note_id)
                if len(links_map) < max_total_after:
                    rev = AMemLink.model_construct(
                        source_note_id=ex_note_id,
                        target_note_id=note_id,
                        weight=w_round,
                        shared_terms=shared_tuple,
                    )
                    links_map[(ex_note_id, note_id)] = rev
                    outgoing[ex_note_id].append(rev)
                    incoming[note_id].add(ex_note_id)

        notes_by_id[note_id] = note
        self._note_kw_sets[note_id] = new_kw
        self._note_tag_sets[note_id] = new_tags
        self._indexed_keys.add(note_id)
        posting_maxlen = self._posting_maxlen
        for tok in new_kw:
            key = (ws_id, tok)
            posting = kw_index.get(key)
            if posting is None:
                posting = deque(maxlen=posting_maxlen)
                kw_index[key] = posting
            posting.append(note_id)

    async def get_active_facts(
        self,
        workspace_id: str,
        entity_urn: str,
    ) -> list[BiTemporalFactDTO]:
        return await self._store.get_active_facts(workspace_id, entity_urn)

    async def recall_verified_similar(
        self,
        workspace_id: str,
        embedding: list[float],
        *,
        limit: int = 10,
    ) -> list[BiTemporalFactDTO]:
        scored = await self.retrieve(
            workspace_id=workspace_id,
            query_embedding=embedding,
            limit=limit,
        )
        return [item.fact for item in scored]

    def _cached_fact_vector(self, fact: BiTemporalFactDTO, target_dim: int) -> tuple[float, ...]:
        if fact.id is not None:
            getter = getattr(self._store, "get_fact_embedding", None)
            if callable(getter):
                emb = getter(fact.id)
                if emb is not None and len(emb) == target_dim:
                    return tuple(float(v) for v in emb)
        dim = target_dim if target_dim > 0 else 32
        cache_key = (self._note_key(fact), dim)
        vec = self._embedding_cache.get(cache_key)
        if vec is not None:
            self._embedding_cache.move_to_end(cache_key)
            return vec
        vec = _deterministic_text_embedding(
            f"{fact.entity_urn} {fact.fact_key} {fact.summary_text}",
            dims=dim,
        )
        self._embedding_cache[cache_key] = vec
        self._embedding_cache.move_to_end(cache_key)
        while len(self._embedding_cache) > self._max_embedding_cache_entries:
            self._embedding_cache.popitem(last=False)
        return vec

    async def _load_indexed_facts(
        self,
        workspace_id: str,
        as_of_valid_time: datetime | None,
        as_of_system_time: datetime | None,
    ) -> tuple[list[BiTemporalFactDTO], set[str]]:
        db_rev_fn = getattr(self._store, "fetch_db_revision", None)
        current_rev: Hashable | None = None
        if callable(db_rev_fn):
            current_rev = await db_rev_fn(workspace_id)
        else:
            rev_fn = getattr(self._store, "revision", None)
            if callable(rev_fn):
                raw_rev = rev_fn(workspace_id)
                current_rev = await raw_rev if inspect.isawaitable(raw_rev) else raw_rev

        cache_key = (workspace_id, as_of_valid_time, as_of_system_time)
        if current_rev is not None:
            cached = self._facts_cache.get(cache_key)
            if cached is not None and cached[0] == current_rev:
                self._facts_cache.move_to_end(cache_key)
                return cached[1], cached[2]

        facts = [
            f
            for f in await self._store.list_workspace_facts(
                workspace_id,
                as_of_valid_time=as_of_valid_time,
                as_of_system_time=as_of_system_time,
                verified_only=True,
            )
            if _is_verified_fact(f)
        ]
        for fact in facts:
            self._index_fact_append_only(fact)
        active_note_ids = {self._note_key(f) for f in facts}
        if current_rev is not None:
            self._facts_cache[cache_key] = (current_rev, facts, active_note_ids)
            self._facts_cache.move_to_end(cache_key)
            while len(self._facts_cache) > self._max_cached_workspaces:
                self._facts_cache.popitem(last=False)
        return facts, active_note_ids

    async def retrieve(
        self,
        *,
        workspace_id: str,
        query_embedding: Sequence[float],
        seed_entities: Sequence[str] = (),
        query_text: str = "",
        as_of_valid_time: datetime | None = None,
        as_of_system_time: datetime | None = None,
        limit: int = 5,
    ) -> list[ScoredMemoryFact]:
        if limit <= 0:
            raise ValueError("limit must be positive")
        facts, active_note_ids = await self._load_indexed_facts(
            workspace_id,
            as_of_valid_time,
            as_of_system_time,
        )
        if not facts:
            return []

        q_dim = len(query_embedding)
        query_tokens = _extract_tokens(query_text) if query_text else frozenset()
        seed_set = {s.strip() for s in seed_entities if s.strip()}

        base_vec: dict[str, float] = {}
        base_tag: dict[str, float] = {}
        for fact in facts:
            nid = self._note_key(fact)
            vec = self._cached_fact_vector(fact, q_dim)
            v_sim = max(0.0, _cosine_similarity(query_embedding, vec)) if q_dim else 0.0
            base_vec[nid] = v_sim
            kw_set = self._note_kw_sets.get(nid, frozenset())
            if query_tokens and kw_set:
                t_sim = len(query_tokens & kw_set) / len(query_tokens)
            else:
                t_sim = 0.0
            if fact.entity_urn in seed_set:
                t_sim = max(t_sim, 0.75)
            base_tag[nid] = t_sim

        # 1-hop Zettelkasten dynamic contextual link expansion over active outgoing adjacency only.
        link_activation: dict[str, float] = defaultdict(float)
        for src_id in active_note_ids:
            src_strength = max(base_vec.get(src_id, 0.0), base_tag.get(src_id, 0.0))
            if src_strength <= 0.0:
                continue
            for link in self._outgoing.get(src_id, ()):
                if link.target_note_id not in active_note_ids:
                    continue
                candidate = src_strength * link.weight
                if candidate > link_activation[link.target_note_id]:
                    link_activation[link.target_note_id] = candidate

        scored: list[ScoredMemoryFact] = []
        for fact in facts:
            nid = self._note_key(fact)
            v_sim = base_vec[nid]
            t_sim = base_tag[nid]
            l_sim = link_activation.get(nid, 0.0)
            total = (
                self._vector_weight * v_sim
                + self._tag_weight * t_sim
                + self._link_weight * l_sim
            )
            hop = 0 if fact.entity_urn in seed_set else (1 if l_sim > 0.0 else None)
            scored.append(
                ScoredMemoryFact(
                    fact=fact,
                    score=round(total, 6),
                    vector_score=round(v_sim, 6),
                    graph_score=round(l_sim, 6),
                    tag_score=round(t_sim, 6),
                    hop_distance=hop,
                    strategy=self.strategy_name,
                    reason=f"vec={v_sim:.3f}, tag={t_sim:.3f}, zettel_link={l_sim:.3f}",
                )
            )

        scored.sort(key=lambda item: (-item.score, item.fact.entity_urn, item.fact.fact_key))
        return scored[:limit]
