"""Tenant-scoped event bus with local subscribers and pluggable external sinks.

The bus is fail-open: detection and enforcement never block on event delivery.
External transports (NATS core, webhook/HTTP) are stdlib-only and configured via
environment variables so the appliance needs no broker to boot.
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable

MAX_HISTORY = 500
MAX_SUBSCRIBERS = 64
MAX_NATS_PAYLOAD = 1_048_576
EVENT_TYPES = frozenset({
    "detection.alert",
    "ips.decision",
    "ips.kill_switch",
    "sensor.heartbeat",
    "sensor.command",
    "audit.entry",
    "enterprise.config",
})


class EventBusError(Exception):
    """Raised for invalid event publication."""


@dataclass(frozen=True)
class Event:
    event_id: str
    event_type: str
    tenant_id: str
    ts: int
    producer: str
    data: dict[str, Any]
    trace_id: str = ""


@dataclass
class BusStats:
    published: int = 0
    local_delivered: int = 0
    external_delivered: int = 0
    external_failed: int = 0
    dropped: int = 0
    history: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=MAX_HISTORY))


class EventSink:
    """Base interface for an external event transport."""

    def publish(self, event: Event) -> None:
        raise NotImplementedError


class NatsCoreSink(EventSink):
    """Minimal NATS core `PUB` publisher (no third-party dependency)."""

    def __init__(self, url: str, subject_prefix: str = "netblood", timeout: float = 1.0) -> None:
        self.url = url.strip()
        self.subject_prefix = subject_prefix.strip(" .") or "netblood"
        self.timeout = timeout

    def _host_port(self) -> tuple[str, int]:
        raw = self.url.replace("nats://", "", 1)
        host, _, port_text = raw.rpartition(":")
        if not host:
            host = raw
            port = 4222
        else:
            port = int(port_text)
        return host, port

    def subject(self, event: Event) -> str:
        safe_tenant = "".join(ch if ch.isalnum() or ch in "_-" else "_" for ch in event.tenant_id)
        safe_type = event.event_type.replace(".", "_")
        return f"{self.subject_prefix}.{safe_tenant}.{safe_type}"

    def publish(self, event: Event) -> None:
        host, port = self._host_port()
        payload = json.dumps(
            {"id": event.event_id, "type": event.event_type, "tenant_id": event.tenant_id,
             "ts": event.ts, "producer": event.producer, "trace_id": event.trace_id, "data": event.data},
            separators=(",", ":"),
        ).encode("utf-8")
        if len(payload) > MAX_NATS_PAYLOAD:
            raise EventBusError("event payload exceeds NATS limit")
        subject = self.subject(event)
        frame = f"PUB {subject} {len(payload)}\r\n".encode("ascii") + payload + b"\r\n"
        with socket.create_connection((host, port), timeout=self.timeout) as sock:
            sock.sendall(frame)
            # NATS sends -ERR on malformed publish; PING/PONG confirms flush.
            sock.sendall(b"PING\r\n")
            response = sock.recv(128)
            if response.startswith(b"-ERR"):
                raise EventBusError(f"NATS rejected event: {response.decode(errors='replace').strip()}")


class WebhookSink(EventSink):
    """HTTP POST NDJSON event to an operator-controlled collector."""

    def __init__(self, url: str, *, token: str = "", timeout: float = 2.0) -> None:
        self.url = url.strip()
        self.token = token
        self.timeout = timeout

    def publish(self, event: Event) -> None:
        body = json.dumps(
            {"id": event.event_id, "type": event.event_type, "tenant_id": event.tenant_id,
             "ts": event.ts, "producer": event.producer, "trace_id": event.trace_id, "data": event.data},
            separators=(",", ":"),
        ).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "Net-Blood-EventBus/1.0"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                if response.status >= 300:
                    raise EventBusError(f"webhook returned HTTP {response.status}")
        except urllib.error.URLError as exc:
            raise EventBusError(f"webhook delivery failed: {exc}") from exc


class EventBus:
    """In-process pub/sub with tenant-isolated history and fail-open external sinks."""

    def __init__(self, sinks: list[EventSink] | None = None) -> None:
        self.lock = threading.RLock()
        self.sinks: list[EventSink] = list(sinks or [])
        self.subscribers: list[tuple[str | None, Callable[[Event], None]]] = []
        self.stats = BusStats()

    def add_sink(self, sink: EventSink) -> None:
        with self.lock:
            self.sinks.append(sink)

    def subscribe(self, callback: Callable[[Event], None], tenant_id: str | None = None) -> None:
        with self.lock:
            if len(self.subscribers) >= MAX_SUBSCRIBERS:
                raise EventBusError("subscriber limit reached")
            self.subscribers.append((tenant_id, callback))

    def publish(self, event_type: str, tenant_id: str, data: dict[str, Any], *,
                producer: str = "control-plane", trace_id: str = "") -> Event:
        if event_type not in EVENT_TYPES:
            raise EventBusError(f"unsupported event type '{event_type}'")
        if not tenant_id or not isinstance(data, dict):
            raise EventBusError("event requires tenant_id and dict data")
        event = Event(
            event_id=f"evt-{int(time.time() * 1000)}-{os.urandom(4).hex()}",
            event_type=event_type,
            tenant_id=tenant_id,
            ts=int(time.time() * 1000),
            producer=producer,
            data=data,
            trace_id=trace_id,
        )
        with self.lock:
            self.stats.published += 1
            self.stats.history.append({
                "event_id": event.event_id, "type": event.event_type, "tenant_id": event.tenant_id,
                "ts": event.ts, "producer": event.producer, "trace_id": event.trace_id,
            })
            for scope, callback in list(self.subscribers):
                if scope is not None and scope != tenant_id:
                    continue
                try:
                    callback(event)
                    self.stats.local_delivered += 1
                except Exception:  # pragma: no cover - subscriber isolation
                    self.stats.dropped += 1
            for sink in list(self.sinks):
                try:
                    sink.publish(event)
                    self.stats.external_delivered += 1
                except Exception:  # pragma: no cover - fail-open event delivery
                    self.stats.external_failed += 1
        return event

    def history(self, tenant_id: str, limit: int = 100, event_type: str | None = None) -> list[dict[str, Any]]:
        with self.lock:
            rows = [dict(item) for item in reversed(self.stats.history) if item["tenant_id"] == tenant_id]
        if event_type:
            rows = [row for row in rows if row["type"] == event_type]
        return rows[: min(max(limit, 1), MAX_HISTORY)]

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return {
                "published": self.stats.published,
                "local_delivered": self.stats.local_delivered,
                "external_delivered": self.stats.external_delivered,
                "external_failed": self.stats.external_failed,
                "dropped": self.stats.dropped,
                "sinks": [type(s).__name__ for s in self.sinks],
                "subscribers": len(self.subscribers),
            }


_BUS: EventBus | None = None


def init_event_bus(bus: EventBus | None = None) -> EventBus:
    global _BUS
    if bus is None:
        bus = EventBus()
        nats_url = os.getenv("AI_NIDS_NATS_URL", "").strip()
        if nats_url:
            bus.add_sink(NatsCoreSink(nats_url, os.getenv("AI_NIDS_NATS_SUBJECT_PREFIX", "netblood")))
        webhook_url = os.getenv("AI_NIDS_EVENT_WEBHOOK_URL", "").strip()
        if webhook_url:
            bus.add_sink(WebhookSink(webhook_url, token=os.getenv("AI_NIDS_EVENT_WEBHOOK_TOKEN", "")))
    _BUS = bus
    return _BUS


def get_event_bus() -> EventBus:
    if _BUS is None:
        return init_event_bus()
    return _BUS
