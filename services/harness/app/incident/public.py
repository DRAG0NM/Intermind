"""Public facade for app.incident (enforced by tach.toml [[interfaces]])."""

from app.incident.models import IncidentDTO, PrefetchSnapshotDTO
from app.incident.service import IncidentService

__all__ = ["IncidentDTO", "IncidentService", "PrefetchSnapshotDTO"]
