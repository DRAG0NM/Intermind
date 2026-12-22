"""Sub-millisecond Code Mode sandbox using ``pydantic_monty.AsyncMonty``.

Security invariants (implementation_spec.md §4.1):
- MUST use ``AsyncMonty`` inside asyncio / FastAPI (never synchronous ``Monty``).
- Only read-only MCP lookup stubs (bound to Biscuit readonly tokens) may be passed.
- Every external lookup response AND every sandbox output is tagged ``tainted=True``
  (CaMeL taint propagation).
"""

from __future__ import annotations

import inspect
from collections.abc import Callable
from typing import Any

from pydantic_monty import AsyncMonty, MontyCrashedError, MontyError

from app.shared.types import TaintedValue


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
) -> dict[str, Any]:
    """Execute read-only diagnostic code inside ``AsyncMonty`` and taint all outputs.

    Returns a dictionary matching implementation_spec.md §4.1 with ``tainted=True``
    plus a ``TaintedValue`` wrapper under ``tainted_value`` for callers enforcing
    strict CaMeL dataflow checks.
    """
    raw_stubs = readonly_mcp_stubs or {}
    wrapped_stubs = {
        name: _wrap_readonly_stub(name, fn) for name, fn in raw_stubs.items()
    }

    async with AsyncMonty() as pool:
        async with pool.checkout() as session:
            try:
                raw_summary = await session.feed_run(
                    code,
                    inputs={"prefetch": prefetched_context},
                    external_lookup=wrapped_stubs,
                )
            except (MontyCrashedError, MontyError) as exc:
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
