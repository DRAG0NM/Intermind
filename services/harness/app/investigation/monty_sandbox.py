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
import atexit
import inspect
import json
import math
import sys
import threading
import time
import weakref
from collections.abc import Callable
from typing import Any

from pydantic_monty import AsyncMonty, MontyCrashedError, MontyError

from app.shared.metrics import metrics_registry
from app.shared.types import TaintedValue

DEFAULT_POOL_CONCURRENCY = 4
DEFAULT_EXECUTION_TIMEOUT_SEC = 5.0
MAX_SANDBOX_CODE_BYTES = 64 * 1024
MIN_EXECUTION_TIMEOUT_SEC = 0.05
MAX_EXECUTION_TIMEOUT_SEC = 30.0
MAX_PREFETCH_BYTES = 1024 * 1024
MAX_SANDBOX_OUTPUT_BYTES = 512 * 1024


class _WarmMontyPool:
    """Reusable per-event-loop warm AsyncMonty pool with bounded concurrency."""

    def __init__(self, max_concurrency: int = DEFAULT_POOL_CONCURRENCY) -> None:
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._start_lock = asyncio.Lock()
        self._pool: AsyncMonty | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._closed = False

    async def ensure_started(self) -> AsyncMonty:
        if self._pool is not None and not self._closed:
            return self._pool
        async with self._start_lock:
            if self._pool is not None and not self._closed:
                return self._pool
            _ensure_atexit_registered()
            loop = asyncio.get_running_loop()
            pool = AsyncMonty()
            await pool.__aenter__()
            self._pool = pool
            self._loop = loop
            self._closed = False
            with _POOLS_LOCK:
                _ACTIVE_POOLS.add(self)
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
            pool = self._pool
            already_closed = self._closed
            loop = self._loop
            try:
                if pool is not None and not already_closed:
                    if sys.is_finalizing():
                        return
                    if loop is not None and loop.is_closed():
                        return
                    try:
                        await pool.__aexit__(None, None, None)
                    except RuntimeError as exc:
                        msg = str(exc).lower()
                        if (
                            "closed" not in msg
                            and "closing" not in msg
                            and "no running event loop" not in msg
                        ):
                            raise
            finally:
                self._pool = None
                self._closed = True
                self._loop = None
                with _POOLS_LOCK:
                    _ACTIVE_POOLS.discard(self)


_POOLS_LOCK = threading.Lock()
_POOLS_BY_LOOP: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, _WarmMontyPool] = (
    weakref.WeakKeyDictionary()
)
_ACTIVE_POOLS: weakref.WeakSet[_WarmMontyPool] = weakref.WeakSet()
_ATEXIT_REGISTERED = False


def _atexit_cleanup_pools() -> None:
    """Idempotent best-effort teardown of open AsyncMonty pools before exit finalization."""
    if sys.is_finalizing():
        return
    with _POOLS_LOCK:
        pools = list(_ACTIVE_POOLS)
        _ACTIVE_POOLS.clear()
        for loop_key, mapped_pool in list(_POOLS_BY_LOOP.items()):
            if mapped_pool in pools or mapped_pool._closed:
                _POOLS_BY_LOOP.pop(loop_key, None)

    for warm_pool in pools:
        pool = warm_pool._pool
        if pool is None or warm_pool._closed:
            warm_pool._pool = None
            warm_pool._closed = True
            warm_pool._loop = None
            continue
        loop = warm_pool._loop
        try:
            if loop is not None and not loop.is_closed() and not loop.is_running():
                loop.run_until_complete(warm_pool.close())
        except Exception:
            pass
        finally:
            warm_pool._pool = None
            warm_pool._closed = True
            warm_pool._loop = None


def _ensure_atexit_registered() -> None:
    global _ATEXIT_REGISTERED
    if not _ATEXIT_REGISTERED:
        with _POOLS_LOCK:
            if not _ATEXIT_REGISTERED:
                atexit.register(_atexit_cleanup_pools)
                _ATEXIT_REGISTERED = True


def _get_loop_pool() -> _WarmMontyPool:
    _ensure_atexit_registered()
    loop = asyncio.get_running_loop()
    with _POOLS_LOCK:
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
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    with _POOLS_LOCK:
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


def _sandbox_error_result(
    *,
    status: str,
    error_msg: str,
    duration_seconds: float,
) -> dict[str, Any]:
    metrics_registry.record_monty_execution(
        outcome=status,
        duration_seconds=duration_seconds,
    )
    return {
        "status": status,
        "error": error_msg,
        "tainted": True,
        "tainted_value": TaintedValue(
            value={"error": error_msg},
            tainted=True,
            source="monty.code_mode",
        ),
    }


async def run_codemode_sandbox(
    code: str,
    prefetched_context: dict[str, Any],
    readonly_mcp_stubs: dict[str, Callable[..., Any]] | None = None,
    *,
    timeout_sec: float = DEFAULT_EXECUTION_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Execute read-only diagnostic code inside the warm ``AsyncMonty`` pool."""
    started = time.perf_counter()

    if not isinstance(code, str) or not code.strip():
        return _sandbox_error_result(
            status="sandbox_rejected",
            error_msg="sandbox code must be a non-empty string",
            duration_seconds=time.perf_counter() - started,
        )
    code_bytes = len(code.encode("utf-8"))
    if code_bytes > MAX_SANDBOX_CODE_BYTES:
        return _sandbox_error_result(
            status="sandbox_rejected",
            error_msg=(
                f"sandbox code size ({code_bytes} bytes) exceeds "
                f"{MAX_SANDBOX_CODE_BYTES} byte limit"
            ),
            duration_seconds=time.perf_counter() - started,
        )

    if (
        isinstance(timeout_sec, bool)
        or not isinstance(timeout_sec, (int, float))
        or not math.isfinite(timeout_sec)
        or timeout_sec <= 0
        or timeout_sec > MAX_EXECUTION_TIMEOUT_SEC
    ):
        return _sandbox_error_result(
            status="sandbox_rejected",
            error_msg=(
                f"sandbox timeout_sec must be finite and in "
                f"(0, {MAX_EXECUTION_TIMEOUT_SEC}]"
            ),
            duration_seconds=time.perf_counter() - started,
        )
    effective_timeout_sec = max(MIN_EXECUTION_TIMEOUT_SEC, float(timeout_sec))

    try:
        prefetch_bytes = len(
            json.dumps(prefetched_context, default=str).encode("utf-8")
        )
    except (TypeError, ValueError) as exc:
        return _sandbox_error_result(
            status="sandbox_rejected",
            error_msg=f"prefetched_context could not be serialized: {type(exc).__name__}",
            duration_seconds=time.perf_counter() - started,
        )
    if prefetch_bytes > MAX_PREFETCH_BYTES:
        return _sandbox_error_result(
            status="sandbox_rejected",
            error_msg=(
                f"prefetched_context size ({prefetch_bytes} bytes) exceeds "
                f"{MAX_PREFETCH_BYTES} byte limit"
            ),
            duration_seconds=time.perf_counter() - started,
        )

    raw_stubs = readonly_mcp_stubs or {}
    wrapped_stubs = {
        name: _wrap_readonly_stub(name, fn) for name, fn in raw_stubs.items()
    }

    pool = _get_loop_pool()
    try:
        raw_summary = await pool.run(
            code=code,
            prefetched_context=prefetched_context,
            wrapped_stubs=wrapped_stubs,
            timeout_sec=effective_timeout_sec,
        )
    except TimeoutError:
        return _sandbox_error_result(
            status="sandbox_timeout",
            error_msg=f"sandbox execution timed out after {effective_timeout_sec}s",
            duration_seconds=time.perf_counter() - started,
        )
    except (MontyCrashedError, MontyError) as exc:
        return _sandbox_error_result(
            status="sandbox_crashed",
            error_msg=str(exc),
            duration_seconds=time.perf_counter() - started,
        )
    except Exception as exc:
        # H-13: Contain unexpected sandbox exceptions (never swallow CancelledError/BaseException).
        return _sandbox_error_result(
            status="sandbox_crashed",
            error_msg=f"unexpected sandbox error: {type(exc).__name__}",
            duration_seconds=time.perf_counter() - started,
        )

    try:
        output_bytes = len(json.dumps(raw_summary, default=str).encode("utf-8"))
    except (TypeError, ValueError) as exc:
        return _sandbox_error_result(
            status="sandbox_output_too_large",
            error_msg=f"sandbox output could not be serialized: {type(exc).__name__}",
            duration_seconds=time.perf_counter() - started,
        )
    if output_bytes > MAX_SANDBOX_OUTPUT_BYTES:
        return _sandbox_error_result(
            status="sandbox_output_too_large",
            error_msg=(
                f"sandbox output size ({output_bytes} bytes) exceeds "
                f"{MAX_SANDBOX_OUTPUT_BYTES} byte limit"
            ),
            duration_seconds=time.perf_counter() - started,
        )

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
