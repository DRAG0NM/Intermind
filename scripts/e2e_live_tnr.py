#!/usr/bin/env python3
"""Real multi-service live TNR auto-rollback E2E verifier and HTTP backend helper (H3-06).

Stdlib-only Python 3.12 script that supports three modes:
1. Default E2E mode: executes real end-to-end live HTTP TNR transactions over TCP
   against a running Go Control Plane, Python Harness, optional live Kubernetes
   ``apps/v1`` API backend, optional live Prometheus PromQL backend, and optional
   live Nginx ``AtomicFileNginxReloader`` config directory (``--nginx-config-dir``):
   - Path A: Healthy PromQL SLO vector -> ``state == "succeeded"``, ``simulated == False``,
     dual-party approval (``operator-alice`` proposes, ``operator-bob`` approves),
     real K8s ``PATCH .../scale`` verified with Bearer Authorization header.
   - Path B: Degraded PromQL SLO vector -> ``state == "rolled_back"``, ``simulated == False``,
     real K8s forward ``PATCH .../scale`` AND automatic compensating rollback ``PATCH .../scale``
     restoring the exact pre-snapshot replica count.
   - Path C (when ``--nginx-config-dir`` is set): Live Nginx atomic config reload +
     degraded PromQL -> ``state == "rolled_back"``, ``simulated == False``,
     ``rollbackTriggered == True``, and the actual ``.conf`` file on disk is
     automatically restored byte-for-byte to the baseline v1 snippet.
2. ``--serve-backends`` mode: launches real threaded HTTP servers implementing:
   - Kubernetes ``apps/v1`` Deployment GET / PATCH / ``/scale`` PATCH API + ``/_control/*``
   - Prometheus ``/api/v1/query`` instant vector API + ``/_control/*``
3. ``--self-test`` mode: runs an ephemeral loopback smoke check of both backend HTTP servers.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import signal
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from uuid import UUID

DEFAULT_WORKSPACE_ID = "01944000-0000-7000-8000-000000000001"
DEFAULT_DEPLOYMENT_NAME = "checkout-api"
DEFAULT_NGINX_UPSTREAM_URN = "urn:nginx:prod:edge/upstream/checkout-edge"
DEFAULT_NGINX_UPSTREAM_NAME = "checkout-edge"
DEFAULT_NGINX_BASELINE_SNIPPET = (
    "# intermind-v1-baseline\n"
    "upstream checkout_edge { server 10.0.0.10:8080; }\n"
)
DEFAULT_NGINX_BAD_SNIPPET = (
    "# intermind-v2-bad\n"
    "upstream checkout_edge { server 10.0.0.99:8080; }\n"
)
DEFAULT_IMAGE = "registry.intermind.local/checkout-api:v42"
DEFAULT_INCIDENT_PREFIX = "inc_live_tnr_e2e"
HEALTHY_PROM_METRICS: dict[str, str] = {
    "p99_latency_ms": "42.0",
    "error_rate_5xx": "0.001",
    "http_5xx_rate": "0.001",
    "ready_ratio": "1.0",
    "worker_healthy": "1.0",
}
DEGRADED_PROM_METRICS: dict[str, str] = {
    "p99_latency_ms": "980.0",
    "error_rate_5xx": "0.35",
    "http_5xx_rate": "0.40",
    "ready_ratio": "0.25",
    "worker_healthy": "0.0",
}


def default_workspace_namespace(workspace_id: str) -> str:
    """Match Go ``kubernetes/internal/app.DefaultWorkspaceNamespace``."""
    raw = workspace_id.strip().lower()
    chars: list[str] = []
    last_dash = False
    for ch in raw:
        if ("a" <= ch <= "z") or ("0" <= ch <= "9"):
            chars.append(ch)
            last_dash = False
        elif not last_dash and chars:
            chars.append("-")
            last_dash = True
    sanitized = "".join(chars).strip("-")[:60].rstrip("-")
    if not sanitized:
        raise ValueError(f"Cannot derive Kubernetes namespace from workspace_id '{workspace_id}'")
    return f"ws-{sanitized}"


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def mint_token(
    *,
    secret: str,
    workspace_id: str,
    actor_id: str,
    roles: tuple[str, ...],
    ttl_seconds: int = 300,
) -> str:
    """Mint an HMAC-SHA256 Bearer token matching both Go and Python Harness verifiers."""
    clean_secret = secret.strip()
    if not clean_secret:
        raise ValueError("auth_secret must not be empty")
    canonical_ws = str(UUID(workspace_id.strip()))
    claims = {
        "workspace_id": canonical_ws,
        "actor_id": actor_id.strip(),
        "roles": [r.strip().lower() for r in roles if r.strip()],
        "exp": int(time.time()) + max(10, int(ttl_seconds)),
    }
    payload_bytes = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    sig = hmac.new(
        clean_secret.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    timeout: float = 15.0,
) -> tuple[int, Any]:
    """Perform an HTTP request using stdlib urllib and return (status_code, decoded_body)."""
    req_headers = dict(headers or {})
    data: bytes | None = None
    if json_body is not None:
        data = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req_headers.setdefault("Accept", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            status = int(resp.status)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        status = int(exc.code)
    try:
        parsed: Any = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        parsed = raw
    return status, parsed


def _http_get_text(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[int, str, str]:
    """Perform an HTTP GET and return (status_code, content_type, text_body)."""
    req_headers = dict(headers or {})
    req_headers.setdefault("Accept", "text/plain; version=0.0.4, text/plain;q=0.9, */*;q=0.1")
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            content_type = resp.headers.get("Content-Type", "")
            status = int(resp.status)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        content_type = exc.headers.get("Content-Type", "") if exc.headers else ""
        status = int(exc.code)
    return status, content_type, raw


def _verify_prometheus_metrics(
    url: str,
    *,
    expected_metric: str,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
    label: str = "",
) -> None:
    """Verify a live Prometheus /metrics endpoint returns 200 text/plain with expected metric."""
    st, content_type, body = _http_get_text(url, headers=headers, timeout=timeout)
    target = label or url
    _assert(st == 200, f"{target} returned HTTP {st}: {body[:300]}")
    _assert(
        "text/plain" in content_type.lower(),
        f"{target} expected text/plain Content-Type, got {content_type!r}",
    )
    _assert(
        expected_metric in body,
        f"{target} missing expected metric {expected_metric!r}: {body[:300]}",
    )


def read_sse_stream(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 30.0,
) -> tuple[int, str]:
    """Consume an SSE endpoint to completion (or RUN_FINISHED) and return (status, body)."""
    req_headers = dict(headers or {})
    req_headers.setdefault("Accept", "text/event-stream")
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    chunks: list[str] = []
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        status = int(resp.status)
        for raw_line in resp:
            line = raw_line.decode("utf-8", errors="replace")
            chunks.append(line)
            if "RUN_FINISHED" in line or "RUN_ERROR" in line:
                break
    return status, "".join(chunks)


def wait_http_200(url: str, *, timeout: float = 30.0, label: str = "") -> dict[str, Any]:
    """Poll an HTTP URL until it returns 200 JSON or raise TimeoutError."""
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        try:
            status, body = http_request("GET", url, timeout=3.0)
            if status == 200:
                return body if isinstance(body, dict) else {"raw": body}
            last_err = f"HTTP {status}: {body}"
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {exc}"
        time.sleep(0.25)
    raise TimeoutError(f"Timed out waiting for {label or url}: {last_err}")


def _assert(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


# ---------------------------------------------------------------------------
# Live HTTP Backend Servers (Kubernetes apps/v1 + Prometheus PromQL)
# ---------------------------------------------------------------------------


class KubeBackendState:
    """Thread-safe in-memory state backing the mock Kubernetes apps/v1 HTTP server."""

    def __init__(
        self,
        *,
        expected_bearer: str = "",
        initial_namespace: str = "",
        initial_name: str = DEFAULT_DEPLOYMENT_NAME,
        initial_image: str = DEFAULT_IMAGE,
        initial_replicas: int = 3,
    ) -> None:
        self._lock = threading.Lock()
        self.expected_bearer = expected_bearer.strip()
        self.deployments: dict[tuple[str, str], dict[str, Any]] = {}
        self.patch_history: list[dict[str, Any]] = []
        self.request_count = 0
        self.last_authorization = ""
        if initial_namespace and initial_name:
            self.seed(
                namespace=initial_namespace,
                name=initial_name,
                image=initial_image,
                replicas=initial_replicas,
                revision=1,
            )

    def seed(
        self,
        *,
        namespace: str,
        name: str,
        image: str = DEFAULT_IMAGE,
        replicas: int = 3,
        revision: int = 1,
        container_name: str = "",
    ) -> dict[str, Any]:
        with self._lock:
            dep = {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": name,
                    "namespace": namespace,
                    "labels": {"app": name},
                    "annotations": {"deployment.kubernetes.io/revision": str(revision)},
                },
                "spec": {
                    "replicas": int(replicas),
                    "template": {
                        "metadata": {"labels": {"app": name}},
                        "spec": {
                            "containers": [
                                {
                                    "name": container_name or name,
                                    "image": image,
                                }
                            ]
                        },
                    },
                },
                "status": {
                    "replicas": int(replicas),
                    "availableReplicas": int(replicas),
                },
            }
            self.deployments[(namespace, name)] = dep
            return json.loads(json.dumps(dep))

    def get_deployment(self, namespace: str, name: str) -> dict[str, Any] | None:
        with self._lock:
            dep = self.deployments.get((namespace, name))
            return json.loads(json.dumps(dep)) if dep is not None else None

    def scale_deployment(
        self,
        *,
        namespace: str,
        name: str,
        replicas: int,
        authorization: str,
        content_type: str,
        raw_body: dict[str, Any],
    ) -> dict[str, Any] | None:
        with self._lock:
            dep = self.deployments.get((namespace, name))
            if dep is None:
                return None
            prev = int(dep["spec"]["replicas"])
            dep["spec"]["replicas"] = int(replicas)
            dep["status"]["replicas"] = int(replicas)
            dep["status"]["availableReplicas"] = int(replicas)
            self.patch_history.append(
                {
                    "kind": "scale",
                    "namespace": namespace,
                    "name": name,
                    "previous_replicas": prev,
                    "replicas": int(replicas),
                    "authorization": authorization,
                    "content_type": content_type,
                    "body": raw_body,
                    "timestamp": time.time(),
                }
            )
            return {
                "apiVersion": "autoscaling/v1",
                "kind": "Scale",
                "metadata": {"name": name, "namespace": namespace},
                "spec": {"replicas": int(replicas)},
                "status": {"replicas": int(replicas)},
            }

    def patch_deployment(
        self,
        *,
        namespace: str,
        name: str,
        patch_body: dict[str, Any],
        authorization: str,
        content_type: str,
    ) -> dict[str, Any] | None:
        with self._lock:
            dep = self.deployments.get((namespace, name))
            if dep is None:
                return None
            prev_replicas = int(dep["spec"]["replicas"])
            spec_patch = patch_body.get("spec") if isinstance(patch_body.get("spec"), dict) else {}
            if "replicas" in spec_patch and spec_patch["replicas"] is not None:
                new_replicas = int(spec_patch["replicas"])
                dep["spec"]["replicas"] = new_replicas
                dep["status"]["replicas"] = new_replicas
                dep["status"]["availableReplicas"] = new_replicas
            template_patch = (
                spec_patch.get("template") if isinstance(spec_patch.get("template"), dict) else {}
            )
            t_spec = (
                template_patch.get("spec") if isinstance(template_patch.get("spec"), dict) else {}
            )
            containers_patch = t_spec.get("containers")
            if isinstance(containers_patch, list) and containers_patch:
                first = containers_patch[0]
                if isinstance(first, dict) and first.get("image"):
                    dep["spec"]["template"]["spec"]["containers"][0]["image"] = str(first["image"])
            meta_patch = (
                patch_body.get("metadata") if isinstance(patch_body.get("metadata"), dict) else {}
            )
            ann_patch = meta_patch.get("annotations")
            if isinstance(ann_patch, dict):
                dep["metadata"].setdefault("annotations", {}).update(
                    {str(k): str(v) for k, v in ann_patch.items()}
                )
            self.patch_history.append(
                {
                    "kind": "deployment_patch",
                    "namespace": namespace,
                    "name": name,
                    "previous_replicas": prev_replicas,
                    "replicas": int(dep["spec"]["replicas"]),
                    "authorization": authorization,
                    "content_type": content_type,
                    "body": patch_body,
                    "timestamp": time.time(),
                }
            )
            return json.loads(json.dumps(dep))

    def record_request(self, authorization: str) -> None:
        with self._lock:
            self.request_count += 1
            if authorization:
                self.last_authorization = authorization

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            deps_out = {
                f"{ns}/{name}": json.loads(json.dumps(dep))
                for (ns, name), dep in self.deployments.items()
            }
            return {
                "deployments": deps_out,
                "patch_history": json.loads(json.dumps(self.patch_history)),
                "request_count": self.request_count,
                "last_authorization": self.last_authorization,
                "expected_bearer_configured": bool(self.expected_bearer),
            }

    def reset(self) -> None:
        with self._lock:
            self.patch_history.clear()
            self.request_count = 0
            self.last_authorization = ""


class PromBackendState:
    """Thread-safe state backing the mock Prometheus /api/v1/query HTTP server."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.mode = "healthy"
        self.metrics: dict[str, str] = dict(HEALTHY_PROM_METRICS)
        self.query_count = 0
        self.last_queries: list[str] = []

    def set_mode(self, mode: str, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
        clean = mode.strip().lower()
        if clean not in {"healthy", "degraded"}:
            raise ValueError(f"Unsupported Prometheus mode '{mode}' (expected healthy or degraded)")
        with self._lock:
            self.mode = clean
            base = dict(HEALTHY_PROM_METRICS if clean == "healthy" else DEGRADED_PROM_METRICS)
            if overrides:
                for key, val in overrides.items():
                    base[str(key)] = str(val)
            self.metrics = base
            return {"mode": self.mode, "metrics": dict(self.metrics)}

    def query(self, expr: str) -> str:
        with self._lock:
            self.query_count += 1
            self.last_queries.append(expr)
            if len(self.last_queries) > 64:
                self.last_queries = self.last_queries[-64:]
            lower = expr.lower()
            if "http_request_duration_seconds_bucket" in lower or "p99_latency_ms" in lower:
                return self.metrics.get("p99_latency_ms", "42.0")
            if "nginx_http_requests_total" in lower or "http_5xx_rate" in lower:
                return self.metrics.get("http_5xx_rate", self.metrics.get("error_rate_5xx", "0.001"))
            if "http_requests_total" in lower or "error_rate" in lower or "5xx" in lower:
                return self.metrics.get("error_rate_5xx", "0.001")
            if "kube_deployment_status_replicas_available" in lower or "ready_ratio" in lower:
                return self.metrics.get("ready_ratio", "1.0")
            if "nginx_up" in lower or "worker_healthy" in lower:
                return self.metrics.get("worker_healthy", "1.0")
            return self.metrics.get(expr, "1.0")

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "mode": self.mode,
                "metrics": dict(self.metrics),
                "query_count": self.query_count,
                "last_queries": list(self.last_queries),
            }


def _send_json(handler: BaseHTTPRequestHandler, status: int, payload: dict[str, Any]) -> None:
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(encoded)))
    handler.send_header("Connection", "close")
    handler.end_headers()
    handler.wfile.write(encoded)


def _read_json_body(handler: BaseHTTPRequestHandler) -> dict[str, Any]:
    raw_len = handler.headers.get("Content-Length", "0").strip()
    length = int(raw_len) if raw_len else 0
    if length <= 0:
        return {}
    raw = handler.rfile.read(length)
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("JSON body must be an object")
    return parsed


def _make_kube_handler(state: KubeBackendState) -> type[BaseHTTPRequestHandler]:
    class KubeHandler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args: Any) -> None:
            return

        def _check_auth(self) -> tuple[bool, str]:
            auth_header = self.headers.get("Authorization", "").strip()
            state.record_request(auth_header)
            if state.expected_bearer:
                expected = f"Bearer {state.expected_bearer}"
                if not hmac.compare_digest(auth_header, expected):
                    _send_json(
                        self,
                        401,
                        {
                            "kind": "Status",
                            "status": "Failure",
                            "message": "Unauthorized: invalid or missing Kubernetes bearer token",
                            "code": 401,
                        },
                    )
                    return False, auth_header
            return True, auth_header

        def _parse_deployment_path(self, path: str) -> tuple[str, str, bool] | None:
            prefix = "/apis/apps/v1/namespaces/"
            if not path.startswith(prefix):
                return None
            parts = path[len(prefix) :].split("/")
            if len(parts) == 3 and parts[1] == "deployments":
                return (urllib.parse.unquote(parts[0]), urllib.parse.unquote(parts[2]), False)
            if len(parts) == 4 and parts[1] == "deployments" and parts[3] == "scale":
                return (urllib.parse.unquote(parts[0]), urllib.parse.unquote(parts[2]), True)
            return None

        def do_GET(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            if path == "/healthz":
                _send_json(self, 200, {"status": "ok", "service": "mock-kube-api"})
                return
            if path == "/_control/state":
                _send_json(self, 200, state.snapshot())
                return
            parsed = self._parse_deployment_path(path)
            if parsed is None:
                _send_json(self, 404, {"kind": "Status", "status": "Failure", "message": f"not found: {path}", "code": 404})
                return
            ok, _auth = self._check_auth()
            if not ok:
                return
            ns, name, is_scale = parsed
            dep = state.get_deployment(ns, name)
            if dep is None:
                _send_json(self, 404, {"kind": "Status", "status": "Failure", "message": f"deployment {ns}/{name} not found", "code": 404})
                return
            if is_scale:
                _send_json(
                    self,
                    200,
                    {
                        "apiVersion": "autoscaling/v1",
                        "kind": "Scale",
                        "metadata": {"name": name, "namespace": ns},
                        "spec": {"replicas": dep["spec"]["replicas"]},
                        "status": {"replicas": dep["status"]["replicas"]},
                    },
                )
                return
            _send_json(self, 200, dep)

        def do_POST(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            if path == "/_control/seed":
                try:
                    body = _read_json_body(self)
                    dep = state.seed(
                        namespace=str(body["namespace"]),
                        name=str(body["name"]),
                        image=str(body.get("image") or DEFAULT_IMAGE),
                        replicas=int(body.get("replicas", 3)),
                        revision=int(body.get("revision", 1)),
                        container_name=str(body.get("container_name") or ""),
                    )
                except Exception as exc:
                    _send_json(self, 400, {"error": str(exc)})
                    return
                _send_json(self, 200, {"ok": True, "deployment": dep})
                return
            if path == "/_control/reset":
                state.reset()
                _send_json(self, 200, {"ok": True})
                return
            _send_json(self, 404, {"error": f"unknown route: {path}"})

        def do_PATCH(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            parsed = self._parse_deployment_path(path)
            if parsed is None:
                _send_json(self, 404, {"kind": "Status", "status": "Failure", "message": f"not found: {path}", "code": 404})
                return
            ok, auth_header = self._check_auth()
            if not ok:
                return
            try:
                body = _read_json_body(self)
            except Exception as exc:
                _send_json(self, 400, {"kind": "Status", "status": "Failure", "message": str(exc), "code": 400})
                return
            ns, name, is_scale = parsed
            content_type = self.headers.get("Content-Type", "")
            if is_scale:
                spec = body.get("spec") if isinstance(body.get("spec"), dict) else {}
                if "replicas" not in spec or isinstance(spec["replicas"], bool):
                    _send_json(self, 400, {"kind": "Status", "status": "Failure", "message": "spec.replicas integer required", "code": 400})
                    return
                res = state.scale_deployment(
                    namespace=ns,
                    name=name,
                    replicas=int(spec["replicas"]),
                    authorization=auth_header,
                    content_type=content_type,
                    raw_body=body,
                )
                if res is None:
                    _send_json(self, 404, {"kind": "Status", "status": "Failure", "message": f"deployment {ns}/{name} not found", "code": 404})
                    return
                _send_json(self, 200, res)
                return
            res = state.patch_deployment(
                namespace=ns,
                name=name,
                patch_body=body,
                authorization=auth_header,
                content_type=content_type,
            )
            if res is None:
                _send_json(self, 404, {"kind": "Status", "status": "Failure", "message": f"deployment {ns}/{name} not found", "code": 404})
                return
            _send_json(self, 200, res)

    return KubeHandler


def _make_prom_handler(state: PromBackendState) -> type[BaseHTTPRequestHandler]:
    class PromHandler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args: Any) -> None:
            return

        def do_GET(self) -> None:
            split = urllib.parse.urlsplit(self.path)
            path = split.path
            if path in {"/healthz", "/-/healthy", "/-/ready"}:
                _send_json(self, 200, {"status": "ok", "service": "mock-prometheus"})
                return
            if path == "/_control/state":
                _send_json(self, 200, state.snapshot())
                return
            if path == "/api/v1/query":
                params = urllib.parse.parse_qs(split.query)
                query = (params.get("query") or [""])[0].strip()
                if not query:
                    _send_json(self, 400, {"status": "error", "error": "missing query parameter"})
                    return
                value = state.query(query)
                _send_json(
                    self,
                    200,
                    {
                        "status": "success",
                        "data": {
                            "resultType": "vector",
                            "result": [
                                {
                                    "metric": {"service": DEFAULT_DEPLOYMENT_NAME},
                                    "value": [time.time(), value],
                                }
                            ],
                        },
                    },
                )
                return
            _send_json(self, 404, {"status": "error", "error": f"unknown route: {path}"})

        def do_POST(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            if path == "/_control/mode":
                try:
                    body = _read_json_body(self)
                    mode = str(body.get("mode") or "")
                    overrides = body.get("metrics") if isinstance(body.get("metrics"), dict) else None
                    updated = state.set_mode(mode, overrides)
                except Exception as exc:
                    _send_json(self, 400, {"status": "error", "error": str(exc)})
                    return
                _send_json(self, 200, {"ok": True, **updated})
                return
            _send_json(self, 404, {"status": "error", "error": f"unknown route: {path}"})

    return PromHandler


def start_backends(
    *,
    kube_host: str,
    kube_port: int,
    prom_host: str,
    prom_port: int,
    expected_kube_bearer: str,
    namespace: str,
    deployment_name: str,
    initial_replicas: int,
) -> tuple[ThreadingHTTPServer, ThreadingHTTPServer, list[threading.Thread]]:
    """Start real threaded HTTP servers for K8s apps/v1 and Prometheus PromQL."""
    kube_state = KubeBackendState(
        expected_bearer=expected_kube_bearer,
        initial_namespace=namespace,
        initial_name=deployment_name,
        initial_replicas=initial_replicas,
    )
    prom_state = PromBackendState()
    kube_srv = ThreadingHTTPServer((kube_host, kube_port), _make_kube_handler(kube_state))
    prom_srv = ThreadingHTTPServer((prom_host, prom_port), _make_prom_handler(prom_state))
    kube_srv.daemon_threads = True
    prom_srv.daemon_threads = True
    threads = [
        threading.Thread(target=kube_srv.serve_forever, daemon=True, name="mock-kube-api"),
        threading.Thread(target=prom_srv.serve_forever, daemon=True, name="mock-prometheus"),
    ]
    for thread in threads:
        thread.start()
    return kube_srv, prom_srv, threads


def run_serve_backends(args: argparse.Namespace) -> int:
    namespace = args.namespace or default_workspace_namespace(args.workspace_id)
    expected_bearer = args.expected_kube_bearer or os.getenv("KUBE_BEARER_TOKEN", "")
    kube_srv, prom_srv, _threads = start_backends(
        kube_host=args.kube_host,
        kube_port=args.kube_port,
        prom_host=args.prom_host,
        prom_port=args.prom_port,
        expected_kube_bearer=expected_bearer,
        namespace=namespace,
        deployment_name=args.deployment_name,
        initial_replicas=args.initial_replicas,
    )
    stop_event = threading.Event()

    def _handle_stop(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_stop)

    info = {
        "status": "ready",
        "kube_api_url": f"http://{kube_srv.server_address[0]}:{kube_srv.server_address[1]}",
        "prom_url": f"http://{prom_srv.server_address[0]}:{prom_srv.server_address[1]}",
        "namespace": namespace,
        "deployment": args.deployment_name,
        "initial_replicas": args.initial_replicas,
        "expected_bearer_configured": bool(expected_bearer.strip()),
    }
    print(json.dumps(info), flush=True)

    try:
        while not stop_event.wait(0.25):
            pass
    finally:
        kube_srv.shutdown()
        prom_srv.shutdown()
        kube_srv.server_close()
        prom_srv.server_close()
    return 0


def run_self_test() -> int:
    """Quick local self-test exercising the mock K8s apps/v1 and PromQL HTTP servers."""
    ws = DEFAULT_WORKSPACE_ID
    ns = default_workspace_namespace(ws)
    dep_name = DEFAULT_DEPLOYMENT_NAME
    tok = "self-test-kube-bearer-token-0123456789abcdef"
    kube_srv, prom_srv, _threads = start_backends(
        kube_host="127.0.0.1",
        kube_port=0,
        prom_host="127.0.0.1",
        prom_port=0,
        expected_kube_bearer=tok,
        namespace=ns,
        deployment_name=dep_name,
        initial_replicas=3,
    )
    kube_url = f"http://127.0.0.1:{kube_srv.server_address[1]}"
    prom_url = f"http://127.0.0.1:{prom_srv.server_address[1]}"
    try:
        st, _ = http_request("GET", f"{kube_url}/healthz")
        _assert(st == 200, f"kube /healthz failed: {st}")

        # Missing bearer token must return 401.
        st, _ = http_request("GET", f"{kube_url}/apis/apps/v1/namespaces/{ns}/deployments/{dep_name}")
        _assert(st == 401, f"expected 401 without bearer token, got {st}")

        auth = {"Authorization": f"Bearer {tok}"}
        st, dep = http_request(
            "GET",
            f"{kube_url}/apis/apps/v1/namespaces/{ns}/deployments/{dep_name}",
            headers=auth,
        )
        _assert(st == 200 and dep["spec"]["replicas"] == 3, f"unexpected GET deployment: {st} {dep}")

        st, scale = http_request(
            "PATCH",
            f"{kube_url}/apis/apps/v1/namespaces/{ns}/deployments/{dep_name}/scale",
            headers={**auth, "Content-Type": "application/merge-patch+json"},
            json_body={"spec": {"replicas": 6}},
        )
        _assert(st == 200 and scale["spec"]["replicas"] == 6, f"unexpected PATCH scale: {st} {scale}")

        st, kstate = http_request("GET", f"{kube_url}/_control/state")
        _assert(st == 200 and kstate["deployments"][f"{ns}/{dep_name}"]["spec"]["replicas"] == 6, f"bad kube state: {kstate}")
        _assert(len(kstate["patch_history"]) == 1, f"expected 1 patch, got {kstate['patch_history']}")
        _assert(kstate["patch_history"][0]["authorization"] == f"Bearer {tok}", "missing captured bearer token")

        # Prometheus healthy -> degraded flip (K8s and Nginx metrics).
        prom_queries = [
            (
                'histogram_quantile(0.99, sum(rate(http_request_duration_seconds_bucket{service="checkout-api"}[2m])) by (le)) * 1000',
                "42.0",
                "980.0",
            ),
            (
                'sum(rate(http_requests_total{service="checkout-api",status=~"5.."}[2m])) / clamp_min(sum(rate(http_requests_total{service="checkout-api"}[2m])), 1)',
                "0.001",
                "0.35",
            ),
            (
                'kube_deployment_status_replicas_available{deployment="checkout-api"} / clamp_min(kube_deployment_spec_replicas{deployment="checkout-api"}, 1)',
                "1.0",
                "0.25",
            ),
            (
                'sum(rate(nginx_http_requests_total{upstream="checkout-edge",status=~"5.."}[2m])) / clamp_min(sum(rate(nginx_http_requests_total{upstream="checkout-edge"}[2m])), 1)',
                "0.001",
                "0.40",
            ),
            (
                'http_5xx_rate{service="checkout-edge"}',
                "0.001",
                "0.40",
            ),
            (
                'nginx_up{upstream="checkout-edge"}',
                "1.0",
                "0.0",
            ),
            (
                'worker_healthy{service="checkout-edge"}',
                "1.0",
                "0.0",
            ),
        ]
        for raw_q, expected_ok, _expected_bad in prom_queries:
            q = urllib.parse.quote(raw_q)
            st, p_ok = http_request("GET", f"{prom_url}/api/v1/query?query={q}")
            _assert(
                st == 200 and p_ok["status"] == "success" and p_ok["data"]["result"][0]["value"][1] == expected_ok,
                f"bad healthy prom for {raw_q!r}: expected {expected_ok}, got {p_ok}",
            )

        st, _ = http_request("POST", f"{prom_url}/_control/mode", json_body={"mode": "degraded"})
        _assert(st == 200, f"failed flipping prom mode: {st}")
        for raw_q, _expected_ok, expected_bad in prom_queries:
            q = urllib.parse.quote(raw_q)
            st, p_bad = http_request("GET", f"{prom_url}/api/v1/query?query={q}")
            _assert(
                st == 200 and p_bad["status"] == "success" and p_bad["data"]["result"][0]["value"][1] == expected_bad,
                f"bad degraded prom for {raw_q!r}: expected {expected_bad}, got {p_bad}",
            )

        print(json.dumps({"status": "self_test_ok", "kube_url": kube_url, "prom_url": prom_url}))
        return 0
    finally:
        kube_srv.shutdown()
        prom_srv.shutdown()
        kube_srv.server_close()
        prom_srv.server_close()


# ---------------------------------------------------------------------------
# Real Multi-Service Live TNR E2E Verification
# ---------------------------------------------------------------------------


def _register_incident_via_sse(
    *,
    harness_url: str,
    incident_id: str,
    operator_headers: dict[str, str],
    prompt: str,
    timeout: float,
) -> None:
    encoded_prompt = urllib.parse.quote(prompt, safe="")
    url = f"{harness_url}/api/v1/investigations/{incident_id}/stream?prompt={encoded_prompt}"
    status, body = read_sse_stream(url, headers=operator_headers, timeout=timeout)
    _assert(status == 200, f"SSE stream for {incident_id} returned HTTP {status}: {body[:300]}")
    _assert("RUN_STARTED" in body, f"SSE stream for {incident_id} missing RUN_STARTED: {body[:300]}")


def _propose_approve_execute_tnr(
    *,
    harness_url: str,
    incident_id: str,
    txn_id: str,
    idempotency_key: str,
    capability: str,
    target_urn: str,
    target_version: str,
    tnr_args: dict[str, Any],
    alice_headers: dict[str, str],
    bob_headers: dict[str, str],
    timeout: float,
) -> dict[str, Any]:
    # 1. operator-alice proposes TNR remediation.
    st, prop = http_request(
        "POST",
        f"{harness_url}/api/v1/incidents/{incident_id}/tnr/proposals",
        headers=alice_headers,
        json_body={
            "txnId": txn_id,
            "capability": capability,
            "targetUrn": target_urn,
            "targetVersion": target_version,
            "args": tnr_args,
        },
        timeout=timeout,
    )
    _assert(st == 201, f"TNR proposal failed ({incident_id}): HTTP {st} {prop}")
    proposal_id = str(prop.get("proposalId") or "").strip()
    _assert(bool(proposal_id), f"TNR proposal missing proposalId: {prop}")

    # 2. Dual-party self-approval rejection check (operator-alice cannot approve own proposal).
    st_self, self_resp = http_request(
        "POST",
        f"{harness_url}/api/v1/incidents/{incident_id}/tnr/approvals",
        headers=alice_headers,
        json_body={"proposalId": proposal_id},
        timeout=timeout,
    )
    _assert(
        st_self == 403,
        f"Expected HTTP 403 on self-approval for {incident_id}, got HTTP {st_self} {self_resp}",
    )

    # 3. Distinct operator-bob approves proposal.
    st, approval = http_request(
        "POST",
        f"{harness_url}/api/v1/incidents/{incident_id}/tnr/approvals",
        headers=bob_headers,
        json_body={"proposalId": proposal_id},
        timeout=timeout,
    )
    _assert(st == 200, f"TNR approval failed ({incident_id}): HTTP {st} {approval}")
    approval_token = str(approval.get("approvalToken") or "").strip()
    _assert(bool(approval_token), f"TNR approval missing approvalToken: {approval}")

    # 4. Execute live TNR transaction through Harness -> Go CP -> K8s + PromQL.
    st, result = http_request(
        "POST",
        f"{harness_url}/api/v1/incidents/{incident_id}/tnr",
        headers=bob_headers,
        json_body={
            "dryRun": False,
            "txnId": txn_id,
            "capability": capability,
            "targetVersion": target_version,
            "idempotencyKey": idempotency_key,
            "approvalToken": approval_token,
            "args": tnr_args,
        },
        timeout=timeout,
    )
    _assert(st == 200, f"TNR execute failed ({incident_id}): HTTP {st} {result}")
    _assert(isinstance(result, dict), f"TNR execute returned non-JSON object: {result!r}")
    return result


def _verify_patch_auth(patch: dict[str, Any], expected_bearer: str) -> None:
    auth = str(patch.get("authorization") or "")
    _assert(
        auth.startswith("Bearer ") and len(auth) > len("Bearer "),
        f"Expected Bearer Authorization header on K8s PATCH, got {auth!r}",
    )
    if expected_bearer:
        _assert(
            hmac.compare_digest(auth, f"Bearer {expected_bearer}"),
            "K8s PATCH Authorization bearer token did not match expected token",
        )


def run_e2e(args: argparse.Namespace) -> int:
    if not args.control_plane_url or not args.harness_url or not args.auth_secret:
        raise ValueError("--control-plane-url, --harness-url, and --auth-secret are required in E2E mode")

    cp_url = args.control_plane_url.strip().rstrip("/")
    harness_url = args.harness_url.strip().rstrip("/")
    kube_ctrl_url = (args.kube_api_control_url or "").strip().rstrip("/")
    prom_ctrl_url = (args.prom_control_url or "").strip().rstrip("/")
    workspace_id = str(UUID(args.workspace_id.strip()))
    namespace = (args.namespace or default_workspace_namespace(workspace_id)).strip()
    dep_name = args.deployment_name.strip()
    dep_urn = f"urn:k8s:prod:{namespace}/deployment/{dep_name}"
    expected_bearer = (args.expected_kube_bearer or "").strip()
    timeout = float(args.timeout_sec)

    alice_token = mint_token(
        secret=args.auth_secret,
        workspace_id=workspace_id,
        actor_id="operator-alice",
        roles=("operator",),
    )
    bob_token = mint_token(
        secret=args.auth_secret,
        workspace_id=workspace_id,
        actor_id="operator-bob",
        roles=("operator", "admin"),
    )
    alice_headers = {"Authorization": f"Bearer {alice_token}"}
    bob_headers = {"Authorization": f"Bearer {bob_token}"}

    # 1. Pre-condition checks.
    cp_live = wait_http_200(f"{cp_url}/livez", timeout=timeout, label="Go Control Plane /livez")
    _assert(cp_live.get("status") == "ok", f"Unexpected Go Control Plane /livez payload: {cp_live}")

    har_health = wait_http_200(f"{harness_url}/healthz", timeout=timeout, label="Python Harness /healthz")
    _assert(har_health.get("status") == "ok", f"Unexpected Harness /healthz payload: {har_health}")
    _assert(
        har_health.get("tnrExecutorMode") == "live_control_plane",
        f"Harness MUST run in live_control_plane mode, got: {har_health}",
    )

    if kube_ctrl_url:
        wait_http_200(f"{kube_ctrl_url}/healthz", timeout=timeout, label="K8s backend /healthz")
        st, seed_res = http_request(
            "POST",
            f"{kube_ctrl_url}/_control/seed",
            json_body={
                "namespace": namespace,
                "name": dep_name,
                "image": DEFAULT_IMAGE,
                "replicas": args.initial_replicas,
                "revision": 1,
            },
            timeout=timeout,
        )
        _assert(st == 200, f"Failed to seed K8s backend: HTTP {st} {seed_res}")
        st, reset_res = http_request("POST", f"{kube_ctrl_url}/_control/reset", timeout=timeout)
        _assert(st == 200, f"Failed to reset K8s patch history: HTTP {st} {reset_res}")

    if prom_ctrl_url:
        wait_http_200(f"{prom_ctrl_url}/healthz", timeout=timeout, label="Prometheus backend /healthz")

    # Register K8s deployment in Go Control Plane bound to authorized workspace namespace.
    st, created_dep = http_request(
        "POST",
        f"{cp_url}/api/v1/k8s/deployments",
        headers=alice_headers,
        json_body={
            "urn": dep_urn,
            "cluster": "prod",
            "namespace": namespace,
            "name": dep_name,
            "image": DEFAULT_IMAGE,
            "replicas": args.initial_replicas,
            "available_replicas": args.initial_replicas,
            "status": "degraded",
            "labels": {"env": "e2e", "service": dep_name},
        },
        timeout=timeout,
    )
    _assert(st == 200, f"Go CP deployment upsert failed: HTTP {st} {created_dep}")
    initial_version_tag = str(created_dep.get("version_tag") or f"v{created_dep.get('version', 1)}")

    inc_a = f"{args.incident_prefix}_ok"
    inc_b = f"{args.incident_prefix}_rb"
    _register_incident_via_sse(
        harness_url=harness_url,
        incident_id=inc_a,
        operator_headers=alice_headers,
        prompt=f"Investigate high load on {dep_name} (live TNR healthy scale test)",
        timeout=timeout,
    )
    _register_incident_via_sse(
        harness_url=harness_url,
        incident_id=inc_b,
        operator_headers=alice_headers,
        prompt=f"Investigate 5xx regression on {dep_name} (live TNR auto-rollback test)",
        timeout=timeout,
    )

    # 2. Path A — Live TNR Scale + Healthy Prometheus PromQL -> SUCCEEDED.
    if prom_ctrl_url:
        st, mode_res = http_request(
            "POST",
            f"{prom_ctrl_url}/_control/mode",
            json_body={"mode": "healthy", "metrics": HEALTHY_PROM_METRICS},
            timeout=timeout,
        )
        _assert(st == 200, f"Failed setting Prometheus healthy mode: HTTP {st} {mode_res}")

    res_a = _propose_approve_execute_tnr(
        harness_url=harness_url,
        incident_id=inc_a,
        txn_id=f"tnr_{inc_a}_01",
        idempotency_key=f"idem_{inc_a}_01",
        capability="k8s.scale_deployment",
        target_urn=dep_urn,
        target_version=initial_version_tag,
        tnr_args={"urn": dep_urn, "target_replicas": args.target_replicas},
        alice_headers=alice_headers,
        bob_headers=bob_headers,
        timeout=timeout,
    )
    _assert(res_a.get("state") == "succeeded", f"Path A expected state='succeeded', got: {res_a}")
    _assert(res_a.get("simulated") is False, f"Path A expected simulated=False, got: {res_a}")
    _assert(res_a.get("rollbackTriggered") is False, f"Path A unexpected rollback: {res_a}")
    _assert(res_a.get("incidentMitigated") is True, f"Path A expected incidentMitigated=True: {res_a}")
    _assert(res_a.get("approvedBy") == "operator-bob", f"Path A unexpected approvedBy: {res_a}")

    patches_after_a = 0
    if kube_ctrl_url:
        st, kstate_a = http_request("GET", f"{kube_ctrl_url}/_control/state", timeout=timeout)
        _assert(st == 200, f"Failed reading K8s backend state after Path A: HTTP {st} {kstate_a}")
        dep_key = f"{namespace}/{dep_name}"
        backend_replicas_a = int(kstate_a["deployments"][dep_key]["spec"]["replicas"])
        _assert(
            backend_replicas_a == args.target_replicas,
            f"Path A K8s backend replicas mismatch: expected {args.target_replicas}, got {backend_replicas_a}",
        )
        history_a = kstate_a.get("patch_history") or []
        scale_patches_a = [p for p in history_a if p.get("kind") == "scale"]
        _assert(len(scale_patches_a) >= 1, f"Path A expected K8s PATCH .../scale, got: {history_a}")
        _verify_patch_auth(scale_patches_a[-1], expected_bearer)
        patches_after_a = len(history_a)

    if prom_ctrl_url:
        st, pstate_a = http_request("GET", f"{prom_ctrl_url}/_control/state", timeout=timeout)
        _assert(st == 200 and int(pstate_a.get("query_count", 0)) >= 2, f"Path A expected live PromQL queries: {pstate_a}")

    # 3. Path B — Live TNR Scale + Degraded Prometheus PromQL -> AUTOMATIC ROLLED_BACK.
    st, cp_dep_pre_b = http_request(
        "GET",
        f"{cp_url}/api/v1/k8s/deployments/lookup?urn={urllib.parse.quote(dep_urn, safe='')}",
        headers=alice_headers,
        timeout=timeout,
    )
    _assert(st == 200, f"Go CP lookup before Path B failed: HTTP {st} {cp_dep_pre_b}")
    pre_b_replicas = int(cp_dep_pre_b["replicas"])
    pre_b_version_tag = str(cp_dep_pre_b["version_tag"])
    _assert(
        pre_b_replicas == args.target_replicas,
        f"Go CP replicas before Path B expected {args.target_replicas}, got {pre_b_replicas}",
    )

    if prom_ctrl_url:
        st, mode_res = http_request(
            "POST",
            f"{prom_ctrl_url}/_control/mode",
            json_body={"mode": "degraded", "metrics": DEGRADED_PROM_METRICS},
            timeout=timeout,
        )
        _assert(st == 200, f"Failed setting Prometheus degraded mode: HTTP {st} {mode_res}")

    res_b = _propose_approve_execute_tnr(
        harness_url=harness_url,
        incident_id=inc_b,
        txn_id=f"tnr_{inc_b}_01",
        idempotency_key=f"idem_{inc_b}_01",
        capability="k8s.scale_deployment",
        target_urn=dep_urn,
        target_version=pre_b_version_tag,
        tnr_args={"urn": dep_urn, "target_replicas": args.rollback_target_replicas},
        alice_headers=alice_headers,
        bob_headers=bob_headers,
        timeout=timeout,
    )
    _assert(res_b.get("state") == "rolled_back", f"Path B expected state='rolled_back', got: {res_b}")
    _assert(res_b.get("simulated") is False, f"Path B expected simulated=False, got: {res_b}")
    _assert(res_b.get("rollbackTriggered") is True, f"Path B expected rollbackTriggered=True: {res_b}")
    _assert(res_b.get("incidentMitigated") is False, f"Path B expected incidentMitigated=False: {res_b}")

    if kube_ctrl_url:
        st, kstate_b = http_request("GET", f"{kube_ctrl_url}/_control/state", timeout=timeout)
        _assert(st == 200, f"Failed reading K8s backend state after Path B: HTTP {st} {kstate_b}")
        dep_key = f"{namespace}/{dep_name}"
        backend_replicas_b = int(kstate_b["deployments"][dep_key]["spec"]["replicas"])
        _assert(
            backend_replicas_b == pre_b_replicas,
            f"Path B K8s backend replicas NOT rolled back: expected {pre_b_replicas}, got {backend_replicas_b}",
        )
        new_patches = (kstate_b.get("patch_history") or [])[patches_after_a:]
        new_scales = [p for p in new_patches if p.get("kind") == "scale"]
        _assert(
            len(new_scales) >= 2,
            f"Path B expected BOTH forward and rollback K8s PATCH .../scale, got: {new_patches}",
        )
        _assert(
            int(new_scales[0]["replicas"]) == args.rollback_target_replicas,
            f"Path B first PATCH expected replicas={args.rollback_target_replicas}, got: {new_scales[0]}",
        )
        _assert(
            int(new_scales[-1]["replicas"]) == pre_b_replicas,
            f"Path B final rollback PATCH expected replicas={pre_b_replicas}, got: {new_scales[-1]}",
        )
        for patch in new_scales:
            _verify_patch_auth(patch, expected_bearer)

    st, cp_dep_post_b = http_request(
        "GET",
        f"{cp_url}/api/v1/k8s/deployments/lookup?urn={urllib.parse.quote(dep_urn, safe='')}",
        headers=alice_headers,
        timeout=timeout,
    )
    _assert(st == 200, f"Go CP lookup after Path B failed: HTTP {st} {cp_dep_post_b}")
    _assert(
        int(cp_dep_post_b["replicas"]) == pre_b_replicas,
        f"Go CP replicas after Path B expected {pre_b_replicas}, got {cp_dep_post_b}",
    )

    summary: dict[str, Any] = {
        "status": "passed",
        "workspace_id": workspace_id,
        "namespace": namespace,
        "deployment_urn": dep_urn,
        "path_a": {
            "incident_id": inc_a,
            "state": res_a["state"],
            "simulated": res_a["simulated"],
            "replicas": args.target_replicas,
            "incident_mitigated": res_a["incidentMitigated"],
        },
        "path_b": {
            "incident_id": inc_b,
            "state": res_b["state"],
            "simulated": res_b["simulated"],
            "forward_replicas": args.rollback_target_replicas,
            "restored_replicas": pre_b_replicas,
            "rollback_triggered": res_b["rollbackTriggered"],
        },
        "kube_backend_verified": bool(kube_ctrl_url),
        "prom_backend_verified": bool(prom_ctrl_url),
    }

    # 4. Path C — Live Nginx AtomicFileNginxReloader + Degraded PromQL -> Byte-for-Byte Auto-Rollback.
    nginx_config_dir_raw = (args.nginx_config_dir or "").strip()
    if nginx_config_dir_raw:
        nginx_dir = Path(nginx_config_dir_raw)
        _assert(nginx_dir.is_dir(), f"--nginx-config-dir does not exist or is not a directory: {nginx_dir}")
        upstream_urn = DEFAULT_NGINX_UPSTREAM_URN
        upstream_name = DEFAULT_NGINX_UPSTREAM_NAME
        baseline_snippet = DEFAULT_NGINX_BASELINE_SNIPPET
        bad_snippet = DEFAULT_NGINX_BAD_SNIPPET
        inc_c = f"{args.incident_prefix}_nginx_rb"

        # 4a. Register Nginx upstream on live Go Control Plane.
        st, created_up = http_request(
            "POST",
            f"{cp_url}/api/v1/nginx/upstreams",
            headers=alice_headers,
            json_body={
                "urn": upstream_urn,
                "name": upstream_name,
                "cluster": "edge",
                "host_urn": "urn:host:prod:edge/node/edge-01",
                "backends": [{"address": "10.0.0.10:8080", "weight": 1, "status": "up"}],
                "status": "degraded",
            },
            timeout=timeout,
        )
        _assert(st == 200, f"Go CP nginx upstream upsert failed: HTTP {st} {created_up}")
        initial_up_version = str(created_up.get("version_tag") or f"v{created_up.get('version', 1)}")

        # 4b. Snapshot and apply baseline v1 config snippet via Go Control Plane.
        st, base_snap = http_request(
            "POST",
            f"{cp_url}/api/v1/nginx/config/snapshot",
            headers=alice_headers,
            json_body={"urn": upstream_urn},
            timeout=timeout,
        )
        _assert(st == 200, f"Go CP nginx baseline snapshot failed: HTTP {st} {base_snap}")
        base_snap_id = str(base_snap.get("snapshot_id") or "").strip()
        _assert(bool(base_snap_id), f"Go CP nginx baseline snapshot missing snapshot_id: {base_snap}")

        st, base_reload = http_request(
            "POST",
            f"{cp_url}/api/v1/nginx/config/reload",
            headers=alice_headers,
            json_body={
                "urn": upstream_urn,
                "config_snippet": baseline_snippet,
                "idempotency_key": f"idem_{inc_c}_baseline",
                "target_version": initial_up_version,
                "pre_snapshot_id": base_snap_id,
                "dry_run": False,
            },
            timeout=timeout,
        )
        _assert(st == 200, f"Go CP nginx baseline reload failed: HTTP {st} {base_reload}")
        _assert(base_reload.get("simulated") is False, f"Nginx baseline reload expected simulated=False, got: {base_reload}")
        _assert(base_reload.get("applied") is True, f"Nginx baseline reload expected applied=True, got: {base_reload}")
        baseline_version_tag = str(
            (base_reload.get("upstream") or {}).get("version_tag") or ""
        ).strip()
        _assert(bool(baseline_version_tag), f"Nginx baseline reload missing upstream version_tag: {base_reload}")

        conf_matches = [
            p for p in sorted(nginx_dir.glob("*.conf"))
            if "intermind-v1-baseline" in p.read_text(encoding="utf-8", errors="replace")
        ]
        _assert(
            len(conf_matches) == 1,
            f"Expected exactly 1 baseline .conf file containing 'intermind-v1-baseline' in {nginx_dir}, found: {[str(p) for p in sorted(nginx_dir.glob('*.conf'))]}",
        )
        conf_path = conf_matches[0]
        baseline_bytes = conf_path.read_bytes()
        _assert(
            baseline_bytes == baseline_snippet.encode("utf-8"),
            f"Baseline .conf bytes mismatch at {conf_path}: {baseline_bytes!r}",
        )

        # 4c. Register fresh incident via live Harness SSE stream.
        _register_incident_via_sse(
            harness_url=harness_url,
            incident_id=inc_c,
            operator_headers=alice_headers,
            prompt=f"Investigate nginx 5xx regression on {upstream_name} (live atomic config auto-rollback test)",
            timeout=timeout,
        )

        # 4d. Flip PromQL backend to degraded mode (including Nginx metrics).
        if prom_ctrl_url:
            st, mode_res = http_request(
                "POST",
                f"{prom_ctrl_url}/_control/mode",
                json_body={
                    "mode": "degraded",
                    "metrics": {
                        **DEGRADED_PROM_METRICS,
                        "http_5xx_rate": "0.40",
                        "worker_healthy": "0.0",
                    },
                },
                timeout=timeout,
            )
            _assert(st == 200, f"Failed setting Prometheus degraded mode for Path C: HTTP {st} {mode_res}")

        # 4e. Propose (alice) -> approve (bob) -> execute live nginx.reload_config TNR.
        res_c = _propose_approve_execute_tnr(
            harness_url=harness_url,
            incident_id=inc_c,
            txn_id=f"tnr_{inc_c}_01",
            idempotency_key=f"idem_{inc_c}_01",
            capability="nginx.reload_config",
            target_urn=upstream_urn,
            target_version=baseline_version_tag,
            tnr_args={"urn": upstream_urn, "config_snippet": bad_snippet},
            alice_headers=alice_headers,
            bob_headers=bob_headers,
            timeout=timeout,
        )
        _assert(res_c.get("state") == "rolled_back", f"Path C expected state='rolled_back', got: {res_c}")
        _assert(res_c.get("simulated") is False, f"Path C expected simulated=False, got: {res_c}")
        _assert(res_c.get("rollbackTriggered") is True, f"Path C expected rollbackTriggered=True: {res_c}")
        _assert(res_c.get("incidentMitigated") is False, f"Path C expected incidentMitigated=False: {res_c}")

        # 4f. Verify the actual .conf file on disk was automatically restored byte-for-byte.
        restored_bytes = conf_path.read_bytes()
        _assert(
            b"intermind-v1-baseline" in restored_bytes,
            f"Path C .conf at {conf_path} missing 'intermind-v1-baseline' after rollback: {restored_bytes!r}",
        )
        _assert(
            b"intermind-v2-bad" not in restored_bytes,
            f"Path C .conf at {conf_path} still contains 'intermind-v2-bad' after rollback: {restored_bytes!r}",
        )
        _assert(
            restored_bytes == baseline_bytes,
            f"Path C .conf at {conf_path} was NOT restored byte-for-byte (expected {baseline_bytes!r}, got {restored_bytes!r})",
        )

        st, cp_up_post_c = http_request(
            "GET",
            f"{cp_url}/api/v1/nginx/upstreams/lookup?urn={urllib.parse.quote(upstream_urn, safe='')}",
            headers=alice_headers,
            timeout=timeout,
        )
        _assert(st == 200, f"Go CP nginx lookup after Path C failed: HTTP {st} {cp_up_post_c}")
        expected_hash = hashlib.sha256(baseline_bytes).hexdigest()
        _assert(
            cp_up_post_c.get("config_hash") == expected_hash,
            f"Go CP nginx config_hash after Path C mismatch: expected {expected_hash}, got {cp_up_post_c}",
        )

        summary["path_c_nginx"] = {
            "incident_id": inc_c,
            "upstream_urn": upstream_urn,
            "config_file": str(conf_path),
            "config_sha256": expected_hash,
            "state": res_c["state"],
            "simulated": res_c["simulated"],
            "rollback_triggered": res_c["rollbackTriggered"],
            "byte_for_byte_restored": True,
        }

    # 5. Verify live Prometheus /metrics endpoints on Go Control Plane and Python Harness.
    # Pass admin Bearer token (operator-bob) cleanly for strict production deployments.
    # Note: Harness checks INTERMIND_METRICS_TOKEN when configured and ignores extra Authorization headers otherwise.
    _verify_prometheus_metrics(
        f"{cp_url}/metrics",
        expected_metric="intermind_cp_http_requests_total",
        headers=bob_headers,
        timeout=timeout,
        label="Go Control Plane /metrics",
    )
    _verify_prometheus_metrics(
        f"{harness_url}/metrics",
        expected_metric="intermind_http_requests_total",
        headers=bob_headers,
        timeout=timeout,
        label="Python Harness /metrics",
    )
    summary["cp_metrics_verified"] = True
    summary["harness_metrics_verified"] = True

    print(json.dumps(summary, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Intermind live multi-service TNR auto-rollback E2E verifier & backend server.",
    )
    parser.add_argument("--serve-backends", action="store_true", help="Serve mock K8s apps/v1 and Prometheus PromQL HTTP servers.")
    parser.add_argument("--self-test", action="store_true", help="Run a quick loopback self-test of the mock K8s and Prometheus servers.")

    parser.add_argument("--control-plane-url", default="", help="Base URL of running Go Control Plane (e.g. http://127.0.0.1:18080).")
    parser.add_argument("--harness-url", default="", help="Base URL of running Python Harness (e.g. http://127.0.0.1:18000).")
    parser.add_argument("--auth-secret", default="", help="Shared HMAC-SHA256 auth secret for Go CP and Python Harness.")
    parser.add_argument("--kube-api-control-url", default="", help="Control base URL of live mock Kubernetes apps/v1 HTTP server.")
    parser.add_argument("--prom-control-url", default="", help="Control base URL of live mock Prometheus HTTP server.")
    parser.add_argument("--expected-kube-bearer", default="", help="Optional exact Bearer token expected on K8s apps/v1 requests.")
    parser.add_argument("--nginx-config-dir", default="", help="Optional managed NGINX_CONFIG_DIR to execute Path C live Nginx atomic config auto-rollback.")

    parser.add_argument("--workspace-id", default=DEFAULT_WORKSPACE_ID, help="Workspace UUID for E2E execution.")
    parser.add_argument("--namespace", default="", help="Kubernetes namespace (default: ws-<workspace_id>).")
    parser.add_argument("--deployment-name", default=DEFAULT_DEPLOYMENT_NAME, help="Kubernetes deployment name.")
    parser.add_argument("--initial-replicas", type=int, default=3, help="Initial deployment replicas.")
    parser.add_argument("--target-replicas", type=int, default=6, help="Target replicas for Path A (healthy scale).")
    parser.add_argument("--rollback-target-replicas", type=int, default=8, help="Target replicas for Path B (degraded scale -> rollback).")
    parser.add_argument("--incident-prefix", default=DEFAULT_INCIDENT_PREFIX, help="Incident ID prefix.")
    parser.add_argument("--timeout-sec", type=float, default=30.0, help="Per-request and readiness timeout in seconds.")

    parser.add_argument("--kube-host", default="127.0.0.1", help="Bind host for mock K8s server (--serve-backends).")
    parser.add_argument("--kube-port", type=int, default=16443, help="Bind port for mock K8s server (--serve-backends).")
    parser.add_argument("--prom-host", default="127.0.0.1", help="Bind host for mock Prometheus server (--serve-backends).")
    parser.add_argument("--prom-port", type=int, default=19090, help="Bind port for mock Prometheus server (--serve-backends).")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if args.serve_backends:
        return run_serve_backends(args)
    return run_e2e(args)


if __name__ == "__main__":
    sys.exit(main())
