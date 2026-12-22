"""Sub-millisecond Code Mode sandbox using a pre-warmed bounded ``AsyncMonty`` pool (H-15).

Security & performance invariants:
- Reuses a module/event-loop-level warm ``AsyncMonty`` pool guarded by
  ``asyncio.Semaphore(4)`` and ``asyncio.wait_for(..., timeout=...)`` so repeated
  calls avoid ~116 ms per-call subprocess spawning.
- Only read-only MCP lookup stubs (bound to Biscuit readonly tokens) may be passed.
- Every external lookup response AND every sandbox output is tagged ``tainted=True``
  (CaMeL taint propagation).
"""

from __future__ import annotations

import asyncio
import inspect
import time
import weakref
from collections.abc import Callable
from typing import Any

from pydantic_monty import AsyncMonty, MontyCrashedError, MontyError

from app.shared.metrics import metrics_registry
from app.shared.types import TaintedValue

DEFAULT_POOL_CONCURRENCY = 4
DEFAULT_EXECUTION_TIMEOUT_SEC = 5.0


class _WarmMontyPool:
    """Reusable per-event-loop warm AsyncMonty pool with bounded concurrency."""

    def __init__(self, max_concurrency: int = DEFAULT_POOL_CONCURRENCY) -> None:
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._start_lock = asyncio.Lock()
        self._pool: AsyncMonty | None = None
        self._closed = False

    async def ensure_started(self) -> AsyncMonty:
        if self._pool is not None and not self._closed:
            return self._pool
        async with self._start_lock:
            if self._pool is not None and not self._closed:
                return self._pool
            pool = AsyncMonty()
            await pool.__aenter__()
            self._pool = pool
            self._closed = False
            return pool

    async def run(
        self,
        *,
        code: str,
        prefetched_context: dict[str, Any],
        wrapped_stubs: dict[str, Callable[..., Any]],
        timeout_sec: float,
    ) -> Any:
        async with self._semaphore:
            pool = await self.ensure_started()
            async with pool.checkout() as session:
                return await asyncio.wait_for(
                    session.feed_run(
                        code,
                        inputs={"prefetch": prefetched_context},
                        external_lookup=wrapped_stubs,
                    ),
                    timeout=timeout_sec,
                )

    async def close(self) -> None:
        async with self._start_lock:
            if self._pool is not None and not self._closed:
                pool = self._pool
                self._pool = None
                self._closed = True
                await pool.__aexit__(None, None, None)


_POOLS_BY_LOOP: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, _WarmMontyPool] = (
    weakref.WeakKeyDictionary()
)


def _get_loop_pool() -> _WarmMontyPool:
    loop = asyncio.get_running_loop()
    pool = _POOLS_BY_LOOP.get(loop)
    if pool is None:
        pool = _WarmMontyPool(max_concurrency=DEFAULT_POOL_CONCURRENCY)
        _POOLS_BY_LOOP[loop] = pool
    return pool


async def warm_codemode_pool() -> None:
    """Pre-warm the current event loop's reusable AsyncMonty pool."""
    await _get_loop_pool().ensure_started()


async def shutdown_codemode_pool() -> None:
    """Cleanly close the current event loop's warm AsyncMonty pool, if started."""
    loop = asyncio.get_running_loop()
    pool = _POOLS_BY_LOOP.pop(loop, None)
    if pool is not None:
        await pool.close()


def _wrap_readonly_stub(
    name: str,
    fn: Callable[..., Any],
) -> Callable[..., Any]:
    """Wrap a read-only external_lookup stub so its output is marked tainted=True."""
    if inspect.iscoroutinefunction(fn):

        async def _async_wrapped(*args: Any, **kwargs: Any) -> dict[str, Any]:
            result = await fn(*args, **kwargs)
            return {"value": result, "tainted": True, "source": name}

        return _async_wrapped

    def _sync_wrapped(*args: Any, **kwargs: Any) -> dict[str, Any]:
        result = fn(*args, **kwargs)
        return {"value": result, "tainted": True, "source": name}

    return _sync_wrapped


async def run_codemode_sandbox(
    code: str,
    prefetched_context: dict[str, Any],
    readonly_mcp_stubs: dict[str, Callable[..., Any]] | None = None,
    *,
    timeout_sec: float = DEFAULT_EXECUTION_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Execute read-only diagnostic code inside the warm ``AsyncMonty`` pool."""
    raw_stubs = readonly_mcp_stubs or {}
    wrapped_stubs = {
        name: _wrap_readonly_stub(name, fn) for name, fn in raw_stubs.items()
    }

    pool = _get_loop_pool()
    started = time.perf_counter()
    try:
        raw_summary = await pool.run(
            code=code,
            prefetched_context=prefetched_context,
            wrapped_stubs=wrapped_stubs,
            timeout_sec=timeout_sec,
        )
    except TimeoutError:
        metrics_registry.record_monty_execution(
            outcome="sandbox_timeout",
            duration_seconds=time.perf_counter() - started,
        )
        error_msg = f"sandbox execution timed out after {timeout_sec}s"
        return {
            "status": "sandbox_timeout",
            "error": error_msg,
            "tainted": True,
            "tainted_value": TaintedValue(
                value={"error": error_msg},
                tainted=True,
                source="monty.code_mode",
            ),
        }
    except (MontyCrashedError, MontyError) as exc:
        metrics_registry.record_monty_execution(
            outcome="sandbox_crashed",
            duration_seconds=time.perf_counter() - started,
        )
        error_msg = str(exc)
        return {
            "status": "sandbox_crashed",
            "error": error_msg,
            "tainted": True,
            "tainted_value": TaintedValue(
                value={"error": error_msg},
                tainted=True,
                source="monty.code_mode",
            ),
        }

    metrics_registry.record_monty_execution(
        outcome="ok",
        duration_seconds=time.perf_counter() - started,
    )
    # CaMeL taint invariant: telemetry summaries leaving the sandbox are ALWAYS tainted.
    return {
        "status": "ok",
        "summary": raw_summary,
        "tainted": True,
        "tainted_value": TaintedValue(
            value=raw_summary,
            tainted=True,
            source="monty.code_mode",
        ),
    }
