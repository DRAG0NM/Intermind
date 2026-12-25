"""PASTE T=0ms Speculative First-Hop Prefetcher.

Concurrently collects three read-only context slices via ``asyncio.gather``
before the Privileged LLM emits token 1:
1. 1-hop topology neighbor snapshot
2. Last 15-minute config/deploy changes
3. Top-50 error signals

All prefetched artifacts are strictly marked ``tainted=True`` (CaMeL invariant).
"""

from __future__ import annotations

import asyncio
import math
import time
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.incident.models import PrefetchSnapshotDTO

TopologyFetcher = Callable[[UUID, str], Awaitable[list[str]]]
ConfigChangeFetcher = Callable[[UUID, str, int], Awaitable[list[dict[str, Any]]]]
ErrorSignalFetcher = Callable[[UUID, str, int], Awaitable[list[dict[str, Any]]]]
MetricsFetcher = Callable[[UUID, str], Awaitable[dict[str, Any]]]

MAX_PREFETCH_NEIGHBORS = 128
MAX_PREFETCH_CONFIG_CHANGES = 64
MAX_PREFETCH_ACTIVE_ALERTS = 100
MIN_PREFETCH_TIMEOUT_SEC = 0.05
MAX_PREFETCH_TIMEOUT_SEC = 30.0


class PrefetchResult(BaseModel):
    """Envelope returned by SpeculativePrefetcher with latency & partial-error telemetry."""

    model_config = ConfigDict(frozen=True)

    snapshot: PrefetchSnapshotDTO
    latency_ms: float = Field(ge=0.0)
    warnings: list[str] = Field(default_factory=list)
    concurrent_calls: int = Field(ge=0)


async def _default_topology_fetcher(_ws: UUID, _urn: str) -> list[str]:
    return []


async def _default_config_fetcher(_ws: UUID, _urn: str, _window_min: int) -> list[dict[str, Any]]:
    return []


async def _default_error_fetcher(_ws: UUID, _urn: str, _limit: int) -> list[dict[str, Any]]:
    return []


class SpeculativePrefetcher:
    """Concurrent T=0ms prefetcher collecting 1-hop topology, 15m changes, and top-50 errors."""

    def __init__(
        self,
        *,
        topology_fetcher: TopologyFetcher | None = None,
        config_change_fetcher: ConfigChangeFetcher | None = None,
        error_signal_fetcher: ErrorSignalFetcher | None = None,
        metrics_fetcher: MetricsFetcher | None = None,
        per_call_timeout_sec: float = 2.0,
        config_window_minutes: int = 15,
        error_signal_limit: int = 50,
    ) -> None:
        self._topology_fetcher = topology_fetcher or _default_topology_fetcher
        self._config_fetcher = config_change_fetcher or _default_config_fetcher
        self._error_fetcher = error_signal_fetcher or _default_error_fetcher
        self._metrics_fetcher = metrics_fetcher
        if (
            isinstance(per_call_timeout_sec, bool)
            or not isinstance(per_call_timeout_sec, (int, float))
            or not math.isfinite(per_call_timeout_sec)
            or per_call_timeout_sec <= 0.0
        ):
            raise ValueError(
                "per_call_timeout_sec must be a positive finite number"
            )
        self._timeout = max(
            MIN_PREFETCH_TIMEOUT_SEC,
            min(float(per_call_timeout_sec), MAX_PREFETCH_TIMEOUT_SEC),
        )
        self._config_window_minutes = config_window_minutes
        self._error_signal_limit = max(1, min(error_signal_limit, 50))

    async def prefetch(
        self,
        *,
        snapshot_id: str,
        workspace_id: UUID,
        primary_urn: str,
        active_alerts: list[dict[str, Any]] | None = None,
        captured_at: datetime | None = None,
    ) -> PrefetchResult:
        """Concurrently gather first-hop evidence before P-LLM emits its first token."""
        started = time.perf_counter()
        tasks: list[Awaitable[Any]] = [
            asyncio.wait_for(
                self._topology_fetcher(workspace_id, primary_urn),
                timeout=self._timeout,
            ),
            asyncio.wait_for(
                self._config_fetcher(
                    workspace_id, primary_urn, self._config_window_minutes
                ),
                timeout=self._timeout,
            ),
            asyncio.wait_for(
                self._error_fetcher(workspace_id, primary_urn, self._error_signal_limit),
                timeout=self._timeout,
            ),
        ]
        if self._metrics_fetcher is not None:
            tasks.append(
                asyncio.wait_for(
                    self._metrics_fetcher(workspace_id, primary_urn),
                    timeout=self._timeout,
                )
            )

        results = await asyncio.gather(*tasks, return_exceptions=True)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        warnings: list[str] = []

        topo_res = results[0]
        if isinstance(topo_res, BaseException):
            warnings.append(f"topology_1hop failed: {topo_res}")
            neighbors: list[str] = []
        else:
            neighbors = list(topo_res)
            if len(neighbors) > MAX_PREFETCH_NEIGHBORS:
                warnings.append(
                    f"topology_1hop truncated from {len(neighbors)} to {MAX_PREFETCH_NEIGHBORS}"
                )
                neighbors = neighbors[:MAX_PREFETCH_NEIGHBORS]

        cfg_res = results[1]
        if isinstance(cfg_res, BaseException):
            warnings.append(f"config_changes_15m failed: {cfg_res}")
            config_changes: list[dict[str, Any]] = []
        else:
            config_changes = list(cfg_res)
            if len(config_changes) > MAX_PREFETCH_CONFIG_CHANGES:
                warnings.append(
                    "config_changes_15m truncated from "
                    f"{len(config_changes)} to {MAX_PREFETCH_CONFIG_CHANGES}"
                )
                config_changes = config_changes[:MAX_PREFETCH_CONFIG_CHANGES]

        err_res = results[2]
        if isinstance(err_res, BaseException):
            warnings.append(f"top_error_signals failed: {err_res}")
            error_signals: list[dict[str, Any]] = []
        else:
            error_signals = list(err_res)[: self._error_signal_limit]

        metrics_summary: dict[str, Any] = {}
        if self._metrics_fetcher is not None:
            m_res = results[3]
            if isinstance(m_res, BaseException):
                warnings.append(f"metrics_summary failed: {m_res}")
            else:
                metrics_summary = dict(m_res)

        alerts_list = list(active_alerts or [])
        if len(alerts_list) > MAX_PREFETCH_ACTIVE_ALERTS:
            warnings.append(
                f"active_alerts truncated from {len(alerts_list)} to {MAX_PREFETCH_ACTIVE_ALERTS}"
            )
            alerts_list = alerts_list[:MAX_PREFETCH_ACTIVE_ALERTS]

        if warnings:
            metrics_summary["prefetch_warnings"] = list(warnings)

        snapshot = PrefetchSnapshotDTO(
            snapshot_id=snapshot_id,
            workspace_id=workspace_id,
            primary_urn=primary_urn,
            captured_at=captured_at or datetime.now(timezone.utc),
            active_alerts=alerts_list,
            metrics_summary=metrics_summary,
            recent_deploys=config_changes,
            topology_neighbors=neighbors,
            config_changes_15m=config_changes,
            top_error_signals=error_signals,
            prefetch_latency_ms=round(elapsed_ms, 3),
            tainted=True,
        )
        return PrefetchResult(
            snapshot=snapshot,
            latency_ms=round(elapsed_ms, 3),
            warnings=warnings,
            concurrent_calls=len(tasks),
        )
