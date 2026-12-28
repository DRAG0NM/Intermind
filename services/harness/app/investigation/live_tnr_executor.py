"""Live HTTP Control Plane TNR Executor & Prometheus SLO Observer (v1.6.0 C2-02).

Closes the final piece of C2-02 by executing real pre-snapshots, real Go Control
Plane mutations, real post-remediation SLO observation (Prometheus PromQL or Go
Control Plane telemetry), and real snapshot-backed compensating rollbacks.

Security & honesty invariants:
- Fail-closed on any missing auth configuration, HTTP 4xx/5xx, network timeout,
  malformed payload, missing/NaN/Inf SLO metric, or unsupported capability.
- Mints short-lived HMAC-SHA256 Bearer tokens matching Go Control Plane's
  ``kernel.VerifySignedToken`` format (``base64url(claims).base64url(hmac_sha256)``)
  when ``INTERMIND_CONTROL_PLANE_TOKEN`` is unset and ``INTERMIND_AUTH_SECRET`` is set.
- Propagates ``simulated = bool(resp_json.get("simulated", False))`` honestly:
  NEVER reports ``simulated=False`` when Go Control Plane itself reports
  ``simulated=True`` (e.g., no live Kubernetes cluster or Nginx reloader attached).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable
from urllib.parse import quote
from uuid import UUID

import httpx

DEFAULT_CONTROL_PLANE_TIMEOUT_SEC = 15.0
DEFAULT_PROMETHEUS_TIMEOUT_SEC = 10.0
DEFAULT_CP_TOKEN_TTL_SEC = 120
DEFAULT_CP_ACTOR_ID = "intermind-harness-tnr"

TNRExecutorMode = Literal["live_control_plane", "simulated_local"]

_REV_PATTERN = re.compile(r"(?:^|:|@)rev(\d+)$", re.IGNORECASE)
_VERSION_TAG_PATTERN = re.compile(r"^v?(\d+)$", re.IGNORECASE)
_PROM_METRIC_NAME_RE = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*$")
_BEARER_TOKEN_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")


def _redact_bearer_secret(text: str, active_token: str = "") -> str:
    """Scrub raw Bearer tokens from error messages before raising ControlPlaneTNRError (v1.36.0)."""
    redacted = text
    if active_token:
        redacted = redacted.replace(active_token, "<REDACTED>")
    return _BEARER_TOKEN_RE.sub("Bearer <REDACTED>", redacted)

_K8S_ROLLBACK_CAPABILITIES = frozenset({"k8s.rollout_rollback"})
_K8S_SCALE_CAPABILITIES = frozenset({"k8s.scale_deployment", "k8s.deployment_scale"})
_NGINX_RELOAD_CAPABILITIES = frozenset({"nginx.reload_config", "nginx.config_reload"})

_SEVERE_ALERT_LEVELS = frozenset({"critical", "high", "error", "p0", "p1"})

DEFAULT_PROMQL_TEMPLATES: dict[str, str] = {
    "p99_latency_ms": (
        'histogram_quantile(0.99, sum(rate(http_request_duration_seconds_bucket{service="$target"}[2m])) by (le)) * 1000'
    ),
    "error_rate_5xx": (
        'sum(rate(http_requests_total{service="$target",status=~"5.."}[2m])) '
        '/ clamp_min(sum(rate(http_requests_total{service="$target"}[2m])), 1)'
    ),
    "error_rate": (
        'sum(rate(http_requests_total{service="$target",status=~"5.."}[2m])) '
        '/ clamp_min(sum(rate(http_requests_total{service="$target"}[2m])), 1)'
    ),
    "http_5xx_rate": (
        'sum(rate(nginx_http_requests_total{upstream="$target",status=~"5.."}[2m])) '
        '/ clamp_min(sum(rate(nginx_http_requests_total{upstream="$target"}[2m])), 1)'
    ),
    "ready_ratio": (
        'kube_deployment_status_replicas_available{deployment="$target"} '
        '/ clamp_min(kube_deployment_spec_replicas{deployment="$target"}, 1)'
    ),
    "worker_healthy": 'nginx_up{upstream="$target"}',
}


class ControlPlaneTNRError(RuntimeError):
    """Raised when a live Go Control Plane TNR operation fails closed."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        error_code: str = "",
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


class ControlPlaneAuthError(ControlPlaneTNRError):
    """Raised when live Control Plane authentication cannot be established."""


class SLOObservationError(RuntimeError):
    """Raised when live SLO observation fails closed (unreachable, NaN, Inf, missing)."""


@dataclass
class TNRExecutionContext:
    """Mutable per-transaction context shared across TNR saga phases."""

    txn_id: str
    incident_id: str
    workspace_id: str
    capability: str
    target_version: str
    idempotency_key: str
    target_urn: str = ""
    args: dict[str, Any] = field(default_factory=dict)
    invariant_metrics: tuple[str, ...] = ("p99_latency_ms", "error_rate_5xx")
    snapshot_id: str | None = None
    pre_snapshot_state: dict[str, Any] = field(default_factory=dict)
    post_execute_state: dict[str, Any] = field(default_factory=dict)
    resolved_urn: str = ""
    resolved_version_tag: str = ""
    last_simulated: bool | None = None


@runtime_checkable
class SLOObserver(Protocol):
    """Protocol for post-remediation live SLO observation."""

    async def observe(self, ctx: TNRExecutionContext) -> dict[str, float]: ...


@runtime_checkable
class TNRExecutor(Protocol):
    """Protocol implemented by live/remote TNR executors wired into TNRSagaRunner."""

    async def dry_run(self, ctx: TNRExecutionContext) -> dict[str, Any]: ...

    async def snapshot(self, ctx: TNRExecutionContext) -> str: ...

    async def execute(self, ctx: TNRExecutionContext) -> dict[str, Any]: ...

    async def observe(self, ctx: TNRExecutionContext) -> dict[str, float]: ...

    async def rollback(self, ctx: TNRExecutionContext, snapshot_id: str) -> dict[str, Any]: ...

    async def aclose(self) -> None: ...


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def mint_control_plane_token(
    *,
    secret: str,
    workspace_id: str,
    actor_id: str = DEFAULT_CP_ACTOR_ID,
    roles: tuple[str, ...] = ("operator", "admin"),
    ttl_seconds: int = DEFAULT_CP_TOKEN_TTL_SEC,
    now: float | None = None,
) -> str:
    """Mint a short-lived HMAC-SHA256 Bearer token matching Go ``kernel.VerifySignedToken``."""
    clean_secret = secret.strip()
    if not clean_secret:
        raise ControlPlaneAuthError("Cannot mint control-plane token: auth_secret is empty")
    try:
        canonical_ws = str(UUID(workspace_id.strip()))
    except ValueError as exc:
        raise ControlPlaneAuthError(
            f"Cannot mint control-plane token: invalid workspace_id '{workspace_id}'"
        ) from exc
    clean_actor = actor_id.strip()
    if not clean_actor:
        raise ControlPlaneAuthError("Cannot mint control-plane token: actor_id is empty")
    current = time.time() if now is None else now
    exp = int(current) + max(1, int(ttl_seconds))
    claims = {
        "workspace_id": canonical_ws,
        "actor_id": clean_actor,
        "roles": [r.strip().lower() for r in roles if r.strip()],
        "exp": exp,
    }
    payload_bytes = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    sig = hmac.new(
        clean_secret.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def _parse_finite_float(raw: Any, *, label: str) -> float:
    if raw is None or isinstance(raw, bool):
        raise SLOObservationError(f"SLO metric '{label}' returned null/bool value: {raw!r}")
    try:
        val = float(raw)
    except (TypeError, ValueError) as exc:
        raise SLOObservationError(f"SLO metric '{label}' returned non-numeric value: {raw!r}") from exc
    if not math.isfinite(val):
        raise SLOObservationError(f"SLO metric '{label}' returned non-finite value: {raw!r}")
    return val


def _extract_target_label(ctx: TNRExecutionContext) -> str:
    name = str(ctx.pre_snapshot_state.get("name") or "").strip()
    if name:
        return name
    urn = (ctx.resolved_urn or ctx.target_urn or str(ctx.args.get("urn") or "")).strip()
    if urn:
        tail = urn.rsplit("/", 1)[-1].strip()
        if tail:
            return tail
    tv = ctx.target_version.strip()
    if ":" in tv:
        return tv.split(":", 1)[0].strip() or tv
    return tv or ctx.incident_id


def _sanitize_promql_label(value: str) -> str:
    # Escape backslashes, double quotes, and common whitespace escapes, and strip
    # remaining ASCII control characters to prevent PromQL label injection.
    out: list[str] = []
    for ch in value:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            continue
        else:
            out.append(ch)
    return "".join(out)


def _parse_revision_from_target(target_version: str) -> int | None:
    match = _REV_PATTERN.search(target_version.strip())
    if not match:
        return None
    try:
        return int(match.group(1))
    except ValueError:
        return None


def _is_version_tag(value: str) -> bool:
    return bool(_VERSION_TAG_PATTERN.match(value.strip()))


def _extract_version_tag(obj: Mapping[str, Any]) -> str:
    raw_tag = obj.get("version_tag")
    if isinstance(raw_tag, str) and raw_tag.strip():
        return raw_tag.strip()
    raw_ver = obj.get("version")
    if isinstance(raw_ver, int) and not isinstance(raw_ver, bool) and raw_ver > 0:
        return f"v{raw_ver}"
    return ""


class PrometheusSLOObserver:
    """Queries live SLO metrics strictly from Prometheus PromQL (C3-02 hardened).

    Strictly fail-closed:
    - If ``prometheus_url`` is not configured, ALWAYS raises ``SLOObservationError``
      (never fabricates healthy numeric metrics from empty Control Plane alerts).
    - Unreachable endpoints, HTTP errors, empty query results, missing metrics, and
      ``NaN``/``Inf`` values raise ``SLOObservationError``.
    - When ``check_control_plane_alerts=True`` alongside a configured ``prometheus_url``,
      Control Plane ``/api/v1/telemetry/alerts`` acts strictly as a degradation veto
      (active critical/severe alerts raise ``SLOObservationError``), NEVER as a
      replacement for real numeric Prometheus measurements.
    """

    def __init__(
        self,
        *,
        prometheus_url: str = "",
        control_plane_url: str = "",
        auth_headers_fn: Callable[[str], dict[str, str]] | None = None,
        promql_queries: Mapping[str, str] | None = None,
        check_control_plane_alerts: bool = False,
        timeout_sec: float = DEFAULT_PROMETHEUS_TIMEOUT_SEC,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._prometheus_url = prometheus_url.strip().rstrip("/")
        self._control_plane_url = control_plane_url.strip().rstrip("/")
        self._auth_headers_fn = auth_headers_fn
        self._promql_queries = dict(promql_queries or {})
        self._check_control_plane_alerts = bool(check_control_plane_alerts)
        self._timeout_sec = max(0.5, float(timeout_sec))
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            timeout=self._timeout_sec,
            follow_redirects=False,
        )

    @property
    def prometheus_url(self) -> str:
        return self._prometheus_url

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    def _build_promql(self, metric: str, target_label: str) -> str:
        safe_target = _sanitize_promql_label(target_label)
        template = self._promql_queries.get(metric) or DEFAULT_PROMQL_TEMPLATES.get(metric)
        if template:
            return template.replace("$target", safe_target)
        if not _PROM_METRIC_NAME_RE.fullmatch(metric):
            raise SLOObservationError(f"Invalid Prometheus metric name: {metric!r}")
        return f'{metric}{{service="{safe_target}"}}'

    async def _query_prometheus_metric(self, metric: str, target_label: str) -> float:
        query = self._build_promql(metric, target_label)
        url = f"{self._prometheus_url}/api/v1/query"
        try:
            resp = await self._client.get(url, params={"query": query})
        except httpx.HTTPError as exc:
            raise SLOObservationError(
                f"Prometheus unreachable while querying '{metric}': {exc}"
            ) from exc

        if resp.status_code != 200:
            raise SLOObservationError(
                f"Prometheus returned HTTP {resp.status_code} for metric '{metric}'"
            )

        try:
            payload = resp.json()
        except Exception as exc:
            raise SLOObservationError(
                f"Prometheus returned non-JSON body for metric '{metric}'"
            ) from exc

        if not isinstance(payload, dict) or payload.get("status") != "success":
            raise SLOObservationError(
                f"Prometheus query failed for '{metric}': {payload!r}"
            )

        data = payload.get("data")
        if not isinstance(data, dict):
            raise SLOObservationError(f"Prometheus response missing 'data' for '{metric}'")

        result_type = data.get("resultType")
        result = data.get("result")
        if result_type == "scalar":
            if not isinstance(result, list) or len(result) < 2:
                raise SLOObservationError(f"Prometheus scalar result empty for '{metric}'")
            return _parse_finite_float(result[1], label=metric)

        if result_type == "vector":
            if not isinstance(result, list) or not result:
                raise SLOObservationError(f"Prometheus vector result empty for '{metric}'")
            if len(result) > 1:
                raise SLOObservationError(
                    f"Prometheus vector result for '{metric}' returned {len(result)} series "
                    "(expected single series); failing closed"
                )
            first = result[0]
            if not isinstance(first, dict):
                raise SLOObservationError(f"Malformed Prometheus vector entry for '{metric}'")
            val_pair = first.get("value")
            if not isinstance(val_pair, list) or len(val_pair) < 2:
                raise SLOObservationError(f"Missing sample value in Prometheus response for '{metric}'")
            return _parse_finite_float(val_pair[1], label=metric)

        raise SLOObservationError(
            f"Unsupported Prometheus resultType '{result_type}' for metric '{metric}'"
        )

    async def _check_control_plane_alert_veto(
        self,
        ctx: TNRExecutionContext,
    ) -> None:
        """Check Go Control Plane ``/api/v1/telemetry/alerts`` strictly as a degradation veto.

        Active severe alerts reject SLO recovery by raising ``SLOObservationError``.
        Empty alert lists NEVER synthesize numeric SLO metrics.
        """
        if not self._control_plane_url:
            return
        headers = self._auth_headers_fn(ctx.workspace_id) if self._auth_headers_fn else {}
        params: dict[str, str] = {}
        target_urn = (ctx.resolved_urn or ctx.target_urn or str(ctx.args.get("urn") or "")).strip()
        if target_urn:
            params["target_urn"] = target_urn

        url = f"{self._control_plane_url}/api/v1/telemetry/alerts"
        try:
            resp = await self._client.get(url, params=params, headers=headers)
        except httpx.HTTPError as exc:
            raise SLOObservationError(
                f"Control Plane alert veto endpoint unreachable: {exc}"
            ) from exc

        if resp.status_code != 200:
            raise SLOObservationError(
                f"Control Plane alert veto endpoint returned HTTP {resp.status_code}"
            )

        try:
            payload = resp.json()
        except Exception as exc:
            raise SLOObservationError("Control Plane alert veto endpoint returned invalid JSON") from exc

        if not isinstance(payload, dict):
            raise SLOObservationError("Control Plane alert veto payload must be a JSON object")

        alerts = payload.get("alerts")
        if not isinstance(alerts, list):
            raise SLOObservationError("Control Plane alert veto response missing 'alerts' list")

        active_severe: list[dict[str, Any]] = []
        for item in alerts:
            if not isinstance(item, dict):
                continue
            ends_at = item.get("ends_at")
            if isinstance(ends_at, str) and ends_at.strip():
                continue
            severity = str(item.get("severity") or "").strip().lower()
            if severity in _SEVERE_ALERT_LEVELS:
                active_severe.append(item)

        if active_severe:
            alert_ids = ", ".join(
                str(a.get("alert_id") or a.get("title") or "unknown")
                for a in active_severe[:5]
            )
            raise SLOObservationError(
                f"Control Plane reports {len(active_severe)} active severe alert(s) "
                f"({alert_ids}); vetoing SLO recovery"
            )

    async def observe(self, ctx: TNRExecutionContext) -> dict[str, float]:
        """Observe all required SLO metrics for ``ctx``; fails closed on any error."""
        metrics = tuple(dict.fromkeys(m.strip() for m in ctx.invariant_metrics if m.strip()))
        if not metrics:
            raise SLOObservationError("No invariant metrics specified for live SLO observation")

        if not self._prometheus_url:
            raise SLOObservationError(
                "INTERMIND_PROMETHEUS_URL is not configured; refusing to synthesize "
                "healthy SLO metrics without real Prometheus numeric measurements"
            )

        target_label = _extract_target_label(ctx)
        results: dict[str, float] = {}
        for metric in metrics:
            results[metric] = await self._query_prometheus_metric(metric, target_label)

        if self._control_plane_url and self._check_control_plane_alerts:
            await self._check_control_plane_alert_veto(ctx)

        return results


class ControlPlaneTNRExecutor:
    """Live HTTP TNR executor targeting Go Control Plane + live SLO observer."""

    def __init__(
        self,
        *,
        control_plane_url: str,
        control_plane_token: str = "",
        auth_secret: str = "",
        actor_id: str = DEFAULT_CP_ACTOR_ID,
        token_ttl_sec: int = DEFAULT_CP_TOKEN_TTL_SEC,
        prometheus_url: str = "",
        slo_observer: SLOObserver | None = None,
        timeout_sec: float = DEFAULT_CONTROL_PLANE_TIMEOUT_SEC,
        client: httpx.AsyncClient | None = None,
        prom_client: httpx.AsyncClient | None = None,
    ) -> None:
        clean_url = control_plane_url.strip().rstrip("/")
        if not clean_url:
            raise ValueError("control_plane_url must not be empty")
        self._control_plane_url = clean_url
        self._control_plane_token = control_plane_token.strip()
        self._auth_secret = auth_secret.strip()
        self._actor_id = actor_id.strip() or DEFAULT_CP_ACTOR_ID
        self._token_ttl_sec = max(10, int(token_ttl_sec))
        self._timeout_sec = max(0.5, float(timeout_sec))
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            timeout=self._timeout_sec,
            follow_redirects=False,
        )

        if slo_observer is not None:
            self._slo_observer: SLOObserver = slo_observer
            self._owns_observer = False
        else:
            self._slo_observer = PrometheusSLOObserver(
                prometheus_url=prometheus_url,
                control_plane_url=self._control_plane_url,
                auth_headers_fn=self._auth_headers,
                timeout_sec=min(self._timeout_sec, DEFAULT_PROMETHEUS_TIMEOUT_SEC),
                client=prom_client if prom_client is not None else self._client,
            )
            self._owns_observer = False

    @property
    def control_plane_url(self) -> str:
        return self._control_plane_url

    @property
    def slo_observer(self) -> SLOObserver:
        return self._slo_observer

    async def aclose(self) -> None:
        """Close owned HTTP clients cleanly."""
        if self._owns_observer:
            close_obs = getattr(self._slo_observer, "aclose", None)
            if callable(close_obs):
                await close_obs()
        if self._owns_client:
            await self._client.aclose()

    def _auth_headers(self, workspace_id: str) -> dict[str, str]:
        if self._control_plane_token:
            token = self._control_plane_token
        elif self._auth_secret:
            token = mint_control_plane_token(
                secret=self._auth_secret,
                workspace_id=workspace_id,
                actor_id=self._actor_id,
                roles=("operator", "admin"),
                ttl_seconds=self._token_ttl_sec,
            )
        else:
            raise ControlPlaneAuthError(
                "Live Control Plane requires INTERMIND_CONTROL_PLANE_TOKEN or INTERMIND_AUTH_SECRET"
            )
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    @staticmethod
    def _capability_family(capability: str) -> tuple[str, str]:
        cap = capability.strip().lower()
        if cap in _K8S_ROLLBACK_CAPABILITIES:
            return ("k8s", "rollback")
        if cap in _K8S_SCALE_CAPABILITIES:
            return ("k8s", "scale")
        if cap in _NGINX_RELOAD_CAPABILITIES:
            return ("nginx", "reload")
        raise ControlPlaneTNRError(f"Unsupported live Control Plane TNR capability: '{capability}'")

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        workspace_id: str,
        params: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        headers = self._auth_headers(workspace_id)
        auth_val = headers.get("Authorization", "")
        active_token = auth_val.split(" ", 1)[1].strip() if auth_val.startswith("Bearer ") else ""
        url = f"{self._control_plane_url}{path}"
        try:
            resp = await self._client.request(
                method,
                url,
                params=params,
                json=json_body,
                headers=headers,
            )
        except httpx.HTTPError as exc:
            safe_exc = _redact_bearer_secret(f"{type(exc).__name__}: {exc}", active_token)
            raise ControlPlaneTNRError(
                f"Control Plane {method} {path} failed: {safe_exc}"
            ) from exc

        raw_body: Any = None
        try:
            raw_body = resp.json()
        except Exception:
            raw_body = None

        if resp.status_code < 200 or resp.status_code >= 300:
            err_code = ""
            err_msg = resp.text[:300]
            if isinstance(raw_body, dict):
                err_code = str(raw_body.get("error_code") or raw_body.get("code") or "")
                err_msg = str(raw_body.get("message") or raw_body.get("error") or err_msg)
            safe_msg = _redact_bearer_secret(err_msg, active_token)
            raise ControlPlaneTNRError(
                f"Control Plane {method} {path} returned HTTP {resp.status_code}: {safe_msg}",
                status_code=resp.status_code,
                error_code=err_code,
            )

        if not isinstance(raw_body, dict):
            raise ControlPlaneTNRError(
                f"Control Plane {method} {path} returned non-object JSON payload",
                status_code=resp.status_code,
            )
        return raw_body

    def _candidate_urn(self, ctx: TNRExecutionContext) -> str:
        for candidate in (
            ctx.resolved_urn,
            str(ctx.args.get("urn") or ""),
            ctx.target_urn,
        ):
            trimmed = candidate.strip()
            if trimmed.startswith("urn:"):
                return trimmed
        return ""

    async def _resolve_target(self, ctx: TNRExecutionContext, family: str) -> dict[str, Any]:
        candidate_urn = self._candidate_urn(ctx)
        if family == "k8s":
            if candidate_urn:
                data = await self._request_json(
                    "GET",
                    "/api/v1/k8s/deployments/lookup",
                    workspace_id=ctx.workspace_id,
                    params={"urn": candidate_urn},
                )
                return data
            listed = await self._request_json(
                "GET",
                "/api/v1/k8s/deployments",
                workspace_id=ctx.workspace_id,
            )
            deployments = listed.get("deployments")
            if not isinstance(deployments, list) or not deployments:
                raise ControlPlaneTNRError("No Kubernetes deployments registered in Control Plane workspace")
            target_hint = _extract_target_label(ctx).lower()
            for item in deployments:
                if isinstance(item, dict) and (
                    str(item.get("name") or "").strip().lower() == target_hint
                    or str(item.get("urn") or "").strip().lower().endswith(f"/{target_hint}")
                ):
                    return item
            if len(deployments) == 1 and isinstance(deployments[0], dict):
                return deployments[0]
            raise ControlPlaneTNRError(
                f"Target Kubernetes deployment '{target_hint}' not found in Control Plane inventory"
            )

        # family == "nginx"
        if candidate_urn:
            return await self._request_json(
                "GET",
                "/api/v1/nginx/upstreams/lookup",
                workspace_id=ctx.workspace_id,
                params={"urn": candidate_urn},
            )
        listed = await self._request_json(
            "GET",
            "/api/v1/nginx/upstreams",
            workspace_id=ctx.workspace_id,
        )
        upstreams = listed.get("upstreams")
        if not isinstance(upstreams, list) or not upstreams:
            raise ControlPlaneTNRError("No Nginx upstreams registered in Control Plane workspace")
        target_hint = _extract_target_label(ctx).lower()
        for item in upstreams:
            if isinstance(item, dict) and (
                str(item.get("name") or "").strip().lower() == target_hint
                or str(item.get("urn") or "").strip().lower().endswith(f"/{target_hint}")
            ):
                return item
        if len(upstreams) == 1 and isinstance(upstreams[0], dict):
            return upstreams[0]
        raise ControlPlaneTNRError(
            f"Target Nginx upstream '{target_hint}' not found in Control Plane inventory"
        )

    def _effective_version_tag(self, ctx: TNRExecutionContext) -> str:
        override = str(ctx.args.get("control_plane_version") or "").strip()
        if override:
            return override
        if ctx.resolved_version_tag:
            return ctx.resolved_version_tag
        if _is_version_tag(ctx.target_version):
            return ctx.target_version.strip()
        snap_tag = _extract_version_tag(ctx.pre_snapshot_state)
        if snap_tag:
            return snap_tag
        return ctx.target_version.strip()

    async def dry_run(self, ctx: TNRExecutionContext) -> dict[str, Any]:
        """Authenticated preflight check verifying Control Plane reachability and target existence."""
        family, _action = self._capability_family(ctx.capability)
        target_dto = await self._resolve_target(ctx, family)

        urn = str(target_dto.get("urn") or self._candidate_urn(ctx)).strip()
        if not urn:
            raise ControlPlaneTNRError("Control Plane preflight response missing target 'urn'")
        ctx.resolved_urn = urn

        ver_tag = _extract_version_tag(target_dto)
        if ver_tag:
            ctx.resolved_version_tag = ver_tag
        ctx.pre_snapshot_state.update(target_dto)

        simulated_flag: bool | None = None
        if family == "nginx":
            snippet = str(ctx.args.get("config_snippet") or "")
            if snippet.strip():
                test_res = await self._request_json(
                    "POST",
                    "/api/v1/nginx/config/test",
                    workspace_id=ctx.workspace_id,
                    json_body={"urn": urn, "config_snippet": snippet},
                )
                if test_res.get("passed") is not True:
                    raise ControlPlaneTNRError(
                        f"Nginx config syntax check failed: {test_res.get('message', 'unknown error')}"
                    )
                if isinstance(test_res.get("simulated"), bool):
                    simulated_flag = test_res["simulated"]

        if (
            isinstance(self._slo_observer, PrometheusSLOObserver)
            and not self._slo_observer.prometheus_url
        ):
            raise SLOObservationError(
                "prometheus_url required for live non-simulated TNR"
            )

        summary = f"Control Plane preflight verified {urn}"
        if ver_tag:
            summary += f" ({ver_tag})"
        result: dict[str, Any] = {
            "ok": True,
            "urn": urn,
            "version_tag": ver_tag,
            "summary": summary,
            "target": target_dto,
        }
        if simulated_flag is not None:
            result["simulated"] = simulated_flag
        return result

    async def snapshot(self, ctx: TNRExecutionContext) -> str:
        """Capture an authoritative pre-mutation snapshot via Go Control Plane."""
        family, _action = self._capability_family(ctx.capability)
        urn = self._candidate_urn(ctx)
        if not urn:
            await self.dry_run(ctx)
            urn = ctx.resolved_urn
        if not urn:
            raise ControlPlaneTNRError("Cannot capture pre-snapshot: target URN could not be resolved")

        path = (
            "/api/v1/k8s/deployments/snapshot"
            if family == "k8s"
            else "/api/v1/nginx/config/snapshot"
        )
        snap = await self._request_json(
            "POST",
            path,
            workspace_id=ctx.workspace_id,
            json_body={"urn": urn},
        )
        snapshot_id = str(snap.get("snapshot_id") or "").strip()
        if not snapshot_id:
            raise ControlPlaneTNRError(f"Control Plane {path} returned empty snapshot_id")

        ctx.snapshot_id = snapshot_id
        ctx.pre_snapshot_state.update(snap)
        snap_ver_tag = _extract_version_tag(snap)
        if snap_ver_tag:
            ctx.resolved_version_tag = snap_ver_tag
        if not ctx.resolved_urn:
            ctx.resolved_urn = str(
                snap.get("deployment_urn") or snap.get("upstream_urn") or urn
            ).strip()
        return snapshot_id

    async def execute(self, ctx: TNRExecutionContext) -> dict[str, Any]:
        """Execute the real Control Plane mutation and propagate ``simulated`` honestly."""
        family, action = self._capability_family(ctx.capability)
        urn = self._candidate_urn(ctx)
        if not urn:
            raise ControlPlaneTNRError("Cannot execute live TNR mutation without resolved target URN")
        if not ctx.snapshot_id:
            raise ControlPlaneTNRError("Cannot execute live TNR mutation without pre_snapshot_id")

        version_tag = self._effective_version_tag(ctx)

        if family == "k8s" and action == "rollback":
            raw_rev = ctx.args.get("target_revision")
            if raw_rev is not None and not isinstance(raw_rev, bool):
                try:
                    target_revision = int(raw_rev)
                except (TypeError, ValueError) as exc:
                    raise ControlPlaneTNRError(
                        f"k8s.rollout_rollback requires integer 'target_revision', got {raw_rev!r}"
                    ) from exc
            else:
                parsed_rev = _parse_revision_from_target(ctx.target_version)
                target_revision = parsed_rev if parsed_rev is not None else 0
            body: dict[str, Any] = {
                "urn": urn,
                "target_revision": target_revision,
                "idempotency_key": ctx.idempotency_key,
                "target_version": version_tag,
                "pre_snapshot_id": ctx.snapshot_id,
                "dry_run": False,
            }
            if ctx.pre_snapshot_state.get("namespace"):
                body["namespace"] = str(ctx.pre_snapshot_state["namespace"])
            if ctx.pre_snapshot_state.get("name"):
                body["name"] = str(ctx.pre_snapshot_state["name"])
            resp = await self._request_json(
                "POST",
                "/api/v1/k8s/deployments/rollback",
                workspace_id=ctx.workspace_id,
                json_body=body,
            )
            simulated = bool(resp.get("simulated", False))

        elif family == "k8s" and action == "scale":
            raw_replicas = ctx.args.get("target_replicas", ctx.args.get("replicas"))
            if raw_replicas is None or isinstance(raw_replicas, bool):
                raise ControlPlaneTNRError(
                    "k8s.scale_deployment requires integer 'target_replicas' in args"
                )
            try:
                target_replicas = int(raw_replicas)
            except (TypeError, ValueError) as exc:
                raise ControlPlaneTNRError(
                    f"k8s.scale_deployment requires integer 'target_replicas', got {raw_replicas!r}"
                ) from exc
            if target_replicas < 0:
                raise ControlPlaneTNRError(
                    f"target_replicas must be >= 0, got {target_replicas}"
                )
            body = {
                "urn": urn,
                "target_replicas": target_replicas,
                "idempotency_key": ctx.idempotency_key,
                "target_version": version_tag,
                "pre_snapshot_id": ctx.snapshot_id,
                "dry_run": False,
            }
            if ctx.pre_snapshot_state.get("namespace"):
                body["namespace"] = str(ctx.pre_snapshot_state["namespace"])
            if ctx.pre_snapshot_state.get("name"):
                body["name"] = str(ctx.pre_snapshot_state["name"])
            resp = await self._request_json(
                "POST",
                "/api/v1/k8s/deployments/scale",
                workspace_id=ctx.workspace_id,
                json_body=body,
            )
            simulated = bool(resp.get("simulated", False))

        else:
            # family == "nginx" and action == "reload"
            snippet = str(ctx.args.get("config_snippet") or "")
            body = {
                "urn": urn,
                "config_snippet": snippet,
                "idempotency_key": ctx.idempotency_key,
                "target_version": version_tag,
                "pre_snapshot_id": ctx.snapshot_id,
                "dry_run": False,
            }
            resp = await self._request_json(
                "POST",
                "/api/v1/nginx/config/reload",
                workspace_id=ctx.workspace_id,
                json_body=body,
            )
            simulated = bool(resp.get("simulated", False)) or (resp.get("applied") is False)

        ctx.post_execute_state = resp
        ctx.last_simulated = simulated
        return {
            "ok": True,
            "simulated": simulated,
            "status": str(resp.get("status") or "ok"),
            "response": resp,
        }

    async def observe(self, ctx: TNRExecutionContext) -> dict[str, float]:
        """Query live post-remediation SLO metrics via configured observer."""
        return await self._slo_observer.observe(ctx)

    def _post_execute_version_tag(self, ctx: TNRExecutionContext) -> str:
        for key in ("deployment", "upstream"):
            nested = ctx.post_execute_state.get(key)
            if isinstance(nested, dict):
                tag = _extract_version_tag(nested)
                if tag:
                    return tag
        pre_ver = ctx.pre_snapshot_state.get("version")
        if isinstance(pre_ver, int) and not isinstance(pre_ver, bool) and pre_ver > 0:
            if ctx.post_execute_state:
                return f"v{pre_ver + 1}"
            return f"v{pre_ver}"
        return self._effective_version_tag(ctx)

    def _build_rollback_request(
        self,
        ctx: TNRExecutionContext,
        family: str,
        action: str,
        *,
        urn: str,
        snapshot_id: str,
        version_tag: str,
    ) -> tuple[str, dict[str, Any]]:
        rb_idem = f"rollback:{ctx.idempotency_key}"
        nested_snap = (
            ctx.pre_snapshot_state.get("pre_snapshot")
            if isinstance(ctx.pre_snapshot_state.get("pre_snapshot"), Mapping)
            else {}
        )
        if family == "k8s" and action == "scale":
            raw_prev = ctx.pre_snapshot_state.get("replicas")
            if raw_prev is None or isinstance(raw_prev, bool):
                raw_prev = nested_snap.get("replicas")
            if raw_prev is None or isinstance(raw_prev, bool):
                raise ControlPlaneTNRError(
                    f"Cannot roll back scale operation for snapshot '{snapshot_id}': pre-snapshot missing 'replicas'"
                )
            body: dict[str, Any] = {
                "urn": urn,
                "target_replicas": int(raw_prev),
                "idempotency_key": rb_idem,
                "target_version": version_tag,
                "pre_snapshot_id": snapshot_id,
                "dry_run": False,
            }
            if ctx.pre_snapshot_state.get("namespace"):
                body["namespace"] = str(ctx.pre_snapshot_state["namespace"])
            if ctx.pre_snapshot_state.get("name"):
                body["name"] = str(ctx.pre_snapshot_state["name"])
            return ("/api/v1/k8s/deployments/scale", body)

        if family == "k8s":
            raw_rev = ctx.pre_snapshot_state.get("revision")
            if raw_rev is None or isinstance(raw_rev, bool):
                raw_rev = nested_snap.get("revision")
            prev_rev = int(raw_rev) if isinstance(raw_rev, int) and not isinstance(raw_rev, bool) else 0
            body = {
                "urn": urn,
                "target_revision": prev_rev,
                "idempotency_key": rb_idem,
                "target_version": version_tag,
                "pre_snapshot_id": snapshot_id,
                "dry_run": False,
            }
            if ctx.pre_snapshot_state.get("namespace"):
                body["namespace"] = str(ctx.pre_snapshot_state["namespace"])
            if ctx.pre_snapshot_state.get("name"):
                body["name"] = str(ctx.pre_snapshot_state["name"])
            return ("/api/v1/k8s/deployments/rollback", body)

        # family == "nginx"
        prev_snippet = str(
            ctx.args.get("rollback_config_snippet")
            or ctx.pre_snapshot_state.get("config_snippet")
            or nested_snap.get("config_snippet")
            or ""
        )
        body = {
            "urn": urn,
            "config_snippet": prev_snippet,
            "idempotency_key": rb_idem,
            "target_version": version_tag,
            "pre_snapshot_id": snapshot_id,
            "dry_run": False,
        }
        return ("/api/v1/nginx/config/reload", body)

    async def rollback(self, ctx: TNRExecutionContext, snapshot_id: str) -> dict[str, Any]:
        """Execute a real snapshot-backed compensating rollback via Go Control Plane."""
        family, action = self._capability_family(ctx.capability)
        urn = self._candidate_urn(ctx)
        if not urn:
            raise ControlPlaneTNRError(
                f"Cannot roll back snapshot '{snapshot_id}': target URN unknown"
            )
        if not snapshot_id or not snapshot_id.strip():
            raise ControlPlaneTNRError("Cannot roll back without snapshot_id")

        version_tag = self._post_execute_version_tag(ctx)
        path, body = self._build_rollback_request(
            ctx,
            family,
            action,
            urn=urn,
            snapshot_id=snapshot_id,
            version_tag=version_tag,
        )
        try:
            resp = await self._request_json(
                "POST",
                path,
                workspace_id=ctx.workspace_id,
                json_body=body,
            )
        except ControlPlaneTNRError as exc:
            # Live Go Control Plane invalidates pre-execute snapshots once execute increments
            # resource.Version. When TNR_SNAPSHOT_INVALID is returned, capture a fresh
            # compensation snapshot bound to the current post-execute version and retry once.
            if exc.status_code == 400 and exc.error_code == "TNR_SNAPSHOT_INVALID":
                snap_path = (
                    "/api/v1/k8s/deployments/snapshot"
                    if family == "k8s"
                    else "/api/v1/nginx/config/snapshot"
                )
                comp_snap = await self._request_json(
                    "POST",
                    snap_path,
                    workspace_id=ctx.workspace_id,
                    json_body={"urn": urn},
                )
                comp_snap_id = str(comp_snap.get("snapshot_id") or "").strip()
                if not comp_snap_id:
                    raise
                comp_ver = _extract_version_tag(comp_snap) or version_tag
                path, retry_body = self._build_rollback_request(
                    ctx,
                    family,
                    action,
                    urn=urn,
                    snapshot_id=comp_snap_id,
                    version_tag=comp_ver,
                )
                resp = await self._request_json(
                    "POST",
                    path,
                    workspace_id=ctx.workspace_id,
                    json_body=retry_body,
                )
            else:
                raise

        simulated = bool(resp.get("simulated", False)) or (
            family == "nginx" and resp.get("applied") is False
        )
        return {
            "ok": True,
            "restored_snapshot": snapshot_id,
            "simulated": simulated,
            "response": resp,
        }


def encode_urn_query_param(urn: str) -> str:
    """URL-encode a URN query parameter safely."""
    return quote(urn.strip(), safe="")
