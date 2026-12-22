"""NATS JetStream CQRS event worker for Intermind v2.2 harness.

Consumes CloudEvents 1.0 JSON envelopes from:
- ``intermind.v1.*.topology.entity_upserted`` -> ``TopologyEntityProjector``
- ``intermind.v1.*.telemetry.alert_observed`` -> ``TelemetryAlertConsumer``
"""

from __future__ import annotations

import logging
from typing import Any

from pydantic import ValidationError

from app.incident.public import TelemetryAlertConsumer
from app.memory.public import TopologyEntityProjector
from app.shared.cloudevents import (
    TELEMETRY_SUBJECT_PATTERN,
    TOPOLOGY_SUBJECT_PATTERN,
)

logger = logging.getLogger(__name__)

TOPOLOGY_SUBJECT = TOPOLOGY_SUBJECT_PATTERN
TELEMETRY_SUBJECT = TELEMETRY_SUBJECT_PATTERN
DEFAULT_STREAM_NAME = "INTERMIND_EVENTS"
DEFAULT_DURABLE_TOPOLOGY = "harness-topology-projector"
DEFAULT_DURABLE_TELEMETRY = "harness-telemetry-consumer"


class HarnessEventsWorker:
    """Subscribes to NATS JetStream subjects and routes CloudEvents 1.0 envelopes."""

    def __init__(
        self,
        *,
        projector: TopologyEntityProjector,
        alert_consumer: TelemetryAlertConsumer,
        nats_url: str = "nats://localhost:4222",
        stream_name: str = DEFAULT_STREAM_NAME,
    ) -> None:
        self._projector = projector
        self._alert_consumer = alert_consumer
        self._nats_url = nats_url
        self._stream_name = stream_name
        self._nc: Any | None = None
        self._subs: list[Any] = []

    async def dispatch_message(
        self,
        subject: str,
        payload: str | bytes,
    ) -> dict[str, Any]:
        """Route a single NATS message payload by subject without requiring a live broker."""
        parts = subject.split(".")
        if (
            len(parts) == 5
            and parts[0] == "intermind"
            and parts[1] == "v1"
            and parts[3] == "topology"
            and parts[4] == "entity_upserted"
        ):
            facts = await self._projector.handle_raw_event(payload)
            return {
                "handler": "topology.entity_upserted",
                "projectedCount": len(facts),
                "factIds": [str(f.id) for f in facts if f.id is not None],
            }

        if (
            len(parts) == 5
            and parts[0] == "intermind"
            and parts[1] == "v1"
            and parts[3] == "telemetry"
            and parts[4] == "alert_observed"
        ):
            incident = await self._alert_consumer.handle_raw_event(payload)
            return {
                "handler": "telemetry.alert_observed",
                "incidentId": incident.incident_id,
                "fingerprint": incident.fingerprint,
            }

        raise ValueError(f"Unsupported NATS subject: {subject}")

    async def _handle_nats_msg(self, msg: Any) -> None:
        try:
            await self.dispatch_message(msg.subject, msg.data)
            await msg.ack()
        except (ValidationError, ValueError) as exc:
            logger.warning(
                "Terminating invalid CloudEvent on %s: %s", msg.subject, exc
            )
            await msg.term()
        except Exception:
            logger.exception(
                "Transient error handling CloudEvent on %s; requesting redelivery",
                msg.subject,
            )
            await msg.nak()

    async def start(self) -> None:
        """Connect to NATS JetStream and bind durable CQRS consumers."""
        import nats

        self._nc = await nats.connect(self._nats_url)
        js = self._nc.jetstream()
        topo_sub = await js.subscribe(
            TOPOLOGY_SUBJECT,
            durable=DEFAULT_DURABLE_TOPOLOGY,
            stream=self._stream_name,
            cb=self._handle_nats_msg,
            manual_ack=True,
        )
        alert_sub = await js.subscribe(
            TELEMETRY_SUBJECT,
            durable=DEFAULT_DURABLE_TELEMETRY,
            stream=self._stream_name,
            cb=self._handle_nats_msg,
            manual_ack=True,
        )
        self._subs = [topo_sub, alert_sub]

    async def stop(self) -> None:
        """Unsubscribe from JetStream and drain the NATS connection."""
        for sub in self._subs:
            await sub.unsubscribe()
        self._subs = []
        if self._nc is not None:
            await self._nc.drain()
            self._nc = None
