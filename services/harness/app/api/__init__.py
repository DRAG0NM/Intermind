"""API subdomain — FastAPI entrypoint and AG-UI SSE streaming endpoints."""

from app.api.main import app, create_app

__all__ = ["app", "create_app"]
