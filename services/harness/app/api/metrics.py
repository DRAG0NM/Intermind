"""Prometheus `/metrics` exposition and ASGI request instrumentation middleware."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from typing import Any

from app.shared.metrics import (
    ALLOWED_HTTP_METHODS,
    PROMETHEUS_CONTENT_TYPE,
    IntermindMetricsRegistry,
    get_metrics_registry,
    metrics_registry,
    normalize_http_method,
)

ASGIApp = Callable[
    [
        dict[str, Any],
        Callable[[], Awaitable[dict[str, Any]]],
        Callable[[dict[str, Any]], Awaitable[None]],
    ],
    Awaitable[None],
]


class PrometheusMetricsMiddleware:
    """Pure ASGI middleware recording HTTP request counts and latency histograms."""

    def __init__(
        self,
        app: ASGIApp,
        registry: IntermindMetricsRegistry | None = None,
    ) -> None:
        self._app = app
        self._registry = registry or metrics_registry

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        started = time.perf_counter()
        method = normalize_http_method(str(scope.get("method") or ""))
        status_code = 500

        async def _send_wrapper(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status", 500))
            await send(message)

        try:
            await self._app(scope, receive, _send_wrapper)
        finally:
            duration = time.perf_counter() - started
            route = scope.get("route")
            route_path = getattr(route, "path", None)
            if isinstance(route_path, str) and route_path:
                label_path = route_path
            else:
                raw_path = str(scope.get("path") or "/")
                # Avoid unbounded label cardinality on arbitrary unmatched paths.
                label_path = raw_path if status_code < 400 else "/__unmatched__"
            self._registry.record_http_request(
                method=method,
                path=label_path,
                status=status_code,
                duration_seconds=duration,
            )


__all__ = [
    "ALLOWED_HTTP_METHODS",
    "IntermindMetricsRegistry",
    "PROMETHEUS_CONTENT_TYPE",
    "PrometheusMetricsMiddleware",
    "get_metrics_registry",
    "metrics_registry",
    "normalize_http_method",
]
