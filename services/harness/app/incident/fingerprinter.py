"""3-layer alert fingerprinting engine (L1 exact, L2 Drain3-style template, L3 cosine clustering).

- L1: Deterministic canonical SHA-256 over (workspace_id, normalized URN, sorted alert codes, symptom).
- L2: Drain3-style structural template normalizer replacing IPs, UUIDs, hex tokens,
      timestamps, and numbers with ``<*>``, plus prefix-tree slot generalization.
- L3: Lightweight L2-normalized hashed bag-of-tokens + char-ngram vector cosine clustering.
"""

from __future__ import annotations

import hashlib
import math
import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

MAX_FINGERPRINT_ALERT_CODES = 128

_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b", re.IGNORECASE)
_HEX_RE = re.compile(r"\b0x[0-9a-f]+\b|\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)[0-9a-f]{8,}\b", re.IGNORECASE)
_NUMBER_RE = re.compile(r"\b\d+(?:\.\d+)?(?:ns|us|ms|s|m|h|b|kb|mb|gb|tb|%)?\b", re.IGNORECASE)
_EPOCH_RE = re.compile(r"\b\d{10,13}\b")
_WHITESPACE_RE = re.compile(r"\s+")
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9_<>*]+")

_VOLATILE_L1_RE = re.compile(
    r"(\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
    r"|\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b"
    r"|\b\d{10,13}\b)",
    re.IGNORECASE,
)


def normalize_l1_token(value: str) -> str:
    """Strip volatile timestamps/UUIDs/epochs while preserving exact semantic keys."""
    normalized = unicodedata.normalize("NFKC", value)
    cleaned = _VOLATILE_L1_RE.sub("", normalized.strip().lower())
    return _WHITESPACE_RE.sub(" ", cleaned).strip()


def compute_l1_exact_key(
    *,
    workspace_id: UUID | str,
    primary_urn: str,
    alert_codes: Sequence[str],
    symptom_key: str = "",
) -> str:
    """L1: Deterministic SHA-256[:32] fingerprint over canonical alert attributes."""
    ws = unicodedata.normalize("NFKC", str(workspace_id)).strip().lower()
    urn = normalize_l1_token(primary_urn)
    deduped_codes = sorted(
        {norm for c in alert_codes if (norm := normalize_l1_token(c))}
    )
    codes = ",".join(deduped_codes[:MAX_FINGERPRINT_ALERT_CODES])
    symptom = normalize_l1_token(symptom_key)
    canonical = f"v1|{ws}|{urn}|{codes}|{symptom}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def normalize_template_l2(message: str) -> str:
    """L2: Drain3-style structural template normalizer replacing dynamic slots with ``<*>``."""
    text = message.strip().lower()
    text = _UUID_RE.sub("<*>", text)
    text = _ISO_TS_RE.sub("<*>", text)
    text = _IPV4_RE.sub("<*>", text)
    text = _IPV6_RE.sub("<*>", text)
    text = _HEX_RE.sub("<*>", text)
    text = _EPOCH_RE.sub("<*>", text)
    text = _NUMBER_RE.sub("<*>", text)
    text = _WHITESPACE_RE.sub(" ", text).strip()
    return text


def compute_template_hash(template: str) -> str:
    """Compute a stable template identifier for an L2 normalized template."""
    return "tpl_" + hashlib.sha256(template.encode("utf-8")).hexdigest()[:16]


def embed_text_vector(text: str, *, dims: int = 64) -> list[float]:
    """Build a lightweight deterministic L2-normalized hashed vector for L3 cosine clustering."""
    vec = [0.0] * dims
    normalized = normalize_template_l2(text)
    tokens = [tok for tok in _TOKEN_SPLIT_RE.split(normalized) if tok and tok != "<*>"]
    if not tokens:
        return vec

    features: list[tuple[str, float]] = []
    for tok in tokens:
        features.append((f"w:{tok}", 2.0))
        if len(tok) >= 3:
            for i in range(len(tok) - 2):
                features.append((f"c3:{tok[i : i + 3]}", 0.6))
    for i in range(len(tokens) - 1):
        features.append((f"b:{tokens[i]}_{tokens[i + 1]}", 1.2))

    for feat, weight in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        val = int.from_bytes(digest, "little")
        idx = val % dims
        sign = 1.0 if (val & 0x100) == 0 else -1.0
        vec[idx] += sign * weight

    norm = math.sqrt(sum(x * x for x in vec))
    if norm > 0.0:
        return [x / norm for x in vec]
    return vec


def cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    """Compute cosine similarity between two equal-length float vectors."""
    if len(vec_a) != len(vec_b) or not vec_a:
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return max(-1.0, min(1.0, dot / (norm_a * norm_b)))


class FingerprintResult(BaseModel):
    """Structured output from the 3-layer alert fingerprinter."""

    model_config = ConfigDict(frozen=True)

    canonical_fingerprint: str = Field(min_length=1)
    layer_matched: Literal["L1_exact", "L2_template", "L3_cosine", "new"]
    l1_key: str = Field(min_length=1)
    l2_template: str
    l2_template_hash: str = Field(min_length=1)
    l3_cluster_id: str = Field(min_length=1)
    l3_similarity: float = Field(ge=0.0, le=1.0)


@dataclass
class _DrainCluster:
    cluster_id: str
    canonical_fingerprint: str
    tokens: list[str]
    template: str


@dataclass
class _VectorCluster:
    cluster_id: str
    canonical_fingerprint: str
    centroid: list[float]
    count: int


class ThreeLayerFingerprinter:
    """Stateful 3-layer alert fingerprinter combining L1 exact, L2 Drain3, and L3 cosine."""

    def __init__(
        self,
        *,
        l2_similarity_threshold: float = 0.70,
        l3_cosine_threshold: float = 0.78,
        vector_dims: int = 64,
    ) -> None:
        self._l2_threshold = l2_similarity_threshold
        self._l3_threshold = l3_cosine_threshold
        self._vector_dims = vector_dims
        self._l1_to_cluster: dict[str, str] = {}
        self._l2_buckets: dict[tuple[str, int, str], list[_DrainCluster]] = {}
        self._l3_clusters: dict[str, list[_VectorCluster]] = {}

    @staticmethod
    def _token_similarity(tokens_a: Sequence[str], tokens_b: Sequence[str]) -> float:
        if len(tokens_a) != len(tokens_b) or not tokens_a:
            return 0.0
        matches = sum(
            1
            for a, b in zip(tokens_a, tokens_b)
            if a == b and a != "<*>"
        )
        non_wild = max(1, sum(1 for a, b in zip(tokens_a, tokens_b) if a != "<*>" or b != "<*>"))
        return matches / non_wild

    def compute_l1(
        self,
        *,
        workspace_id: UUID | str,
        primary_urn: str,
        alert_codes: Sequence[str],
        symptom_key: str = "",
    ) -> str:
        """Return the stateless L1 exact fingerprint."""
        return compute_l1_exact_key(
            workspace_id=workspace_id,
            primary_urn=primary_urn,
            alert_codes=alert_codes,
            symptom_key=symptom_key,
        )

    def fingerprint_and_cluster(
        self,
        *,
        workspace_id: UUID | str,
        primary_urn: str,
        alert_codes: Sequence[str],
        message: str,
        symptom_key: str = "",
    ) -> FingerprintResult:
        """Run L1 exact -> L2 Drain3 structural template -> L3 cosine clustering."""
        ws = str(workspace_id).strip().lower()
        l1_key = self.compute_l1(
            workspace_id=ws,
            primary_urn=primary_urn,
            alert_codes=alert_codes,
            symptom_key=symptom_key or message,
        )
        template = normalize_template_l2(f"{primary_urn} {' '.join(sorted(alert_codes))} {message}")
        template_hash = compute_template_hash(template)
        tokens = template.split()
        first_token = tokens[0] if tokens else ""
        bucket_key = (ws, len(tokens), first_token)
        vec = embed_text_vector(message or symptom_key, dims=self._vector_dims)

        # Layer 1: Exact key match.
        existing_l1_fp = self._l1_to_cluster.get(l1_key)
        if existing_l1_fp is not None:
            return FingerprintResult(
                canonical_fingerprint=existing_l1_fp,
                layer_matched="L1_exact",
                l1_key=l1_key,
                l2_template=template,
                l2_template_hash=template_hash,
                l3_cluster_id=f"cls_{existing_l1_fp[:12]}",
                l3_similarity=1.0,
            )

        # Layer 2: Drain3-style structural template matching within (workspace, len, head).
        bucket = self._l2_buckets.setdefault(bucket_key, [])
        best_drain: _DrainCluster | None = None
        best_l2_sim = 0.0
        for cluster in bucket:
            if cluster.template == template:
                best_drain = cluster
                best_l2_sim = 1.0
                break
            sim = self._token_similarity(cluster.tokens, tokens)
            if sim > best_l2_sim:
                best_l2_sim = sim
                best_drain = cluster

        if best_drain is not None and best_l2_sim >= self._l2_threshold:
            # Generalize differing token slots into <*>.
            generalized = [
                a if a == b else "<*>" for a, b in zip(best_drain.tokens, tokens)
            ]
            best_drain.tokens = generalized
            best_drain.template = " ".join(generalized)
            self._l1_to_cluster[l1_key] = best_drain.canonical_fingerprint
            return FingerprintResult(
                canonical_fingerprint=best_drain.canonical_fingerprint,
                layer_matched="L2_template",
                l1_key=l1_key,
                l2_template=best_drain.template,
                l2_template_hash=compute_template_hash(best_drain.template),
                l3_cluster_id=best_drain.cluster_id,
                l3_similarity=round(best_l2_sim, 4),
            )

        # Layer 3: Cosine similarity clustering over normalized vectors (scoped to workspace).
        ws_clusters = self._l3_clusters.setdefault(ws, [])
        best_vec_cluster: _VectorCluster | None = None
        best_cos = 0.0
        for vcluster in ws_clusters:
            sim = cosine_similarity(vcluster.centroid, vec)
            if sim > best_cos:
                best_cos = sim
                best_vec_cluster = vcluster

        if best_vec_cluster is not None and best_cos >= self._l3_threshold:
            n = best_vec_cluster.count
            merged = [
                (old * n + new) / (n + 1)
                for old, new in zip(best_vec_cluster.centroid, vec)
            ]
            norm = math.sqrt(sum(x * x for x in merged))
            best_vec_cluster.centroid = [x / norm for x in merged] if norm > 0 else merged
            best_vec_cluster.count += 1
            self._l1_to_cluster[l1_key] = best_vec_cluster.canonical_fingerprint
            bucket.append(
                _DrainCluster(
                    cluster_id=best_vec_cluster.cluster_id,
                    canonical_fingerprint=best_vec_cluster.canonical_fingerprint,
                    tokens=list(tokens),
                    template=template,
                )
            )
            return FingerprintResult(
                canonical_fingerprint=best_vec_cluster.canonical_fingerprint,
                layer_matched="L3_cosine",
                l1_key=l1_key,
                l2_template=template,
                l2_template_hash=template_hash,
                l3_cluster_id=best_vec_cluster.cluster_id,
                l3_similarity=round(best_cos, 4),
            )

        # New cluster registration.
        cluster_id = f"cls_{l1_key[:12]}"
        self._l1_to_cluster[l1_key] = l1_key
        bucket.append(
            _DrainCluster(
                cluster_id=cluster_id,
                canonical_fingerprint=l1_key,
                tokens=list(tokens),
                template=template,
            )
        )
        ws_clusters.append(
            _VectorCluster(
                cluster_id=cluster_id,
                canonical_fingerprint=l1_key,
                centroid=vec,
                count=1,
            )
        )
        return FingerprintResult(
            canonical_fingerprint=l1_key,
            layer_matched="new",
            l1_key=l1_key,
            l2_template=template,
            l2_template_hash=template_hash,
            l3_cluster_id=cluster_id,
            l3_similarity=1.0,
        )
