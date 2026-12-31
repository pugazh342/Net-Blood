"""SIEM export formatters and fail-open delivery (CEF, RFC5424, Splunk HEC, webhook).

Exports never block detection. Integration configs are redacted in all API
responses so HEC tokens and webhook credentials never leave the control plane.
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import time
import urllib.error
import urllib.request
from typing import Any

from .bus import Event

SECRET_KEYS = frozenset({"token", "api_key", "apikey", "secret", "password", "authorization", "url"})
TIMEOUT_SECONDS = 2.0
MAX_EXPORT_BYTES = 256 * 1024


class SiemError(Exception):
    """Raised for invalid SIEM integration configuration."""


def redact_config(config: dict[str, Any]) -> dict[str, Any]:
    safe: dict[str, Any] = {}
    for key, value in config.items():
        lower = key.lower()
        if any(secret in lower for secret in SECRET_KEYS):
            if lower == "url" and isinstance(value, str) and value:
                # Keep host+path visible for operator debugging, strip credentials/query.
                try:
                    parts = value.split("://", 1)[1]
                    host = parts.split("/", 1)[0].split("@")[-1]
                    path = "/" + parts.split("/", 1)[1].split("?")[0] if "/" in parts else ""
                    safe[key] = f"{value.split('://', 1)[0]}://{host}{path}"
                except (IndexError, ValueError):
                    safe[key] = "[redacted]"
            elif value:
                safe[key] = "[redacted]"
            else:
                safe[key] = ""
        else:
            safe[key] = value
    return safe


def _cef_escape(value: object) -> str:
    text = "" if value is None else str(value)
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("=", "\\=").replace("\n", "\\n").replace("\r", "\\r")


def format_cef(event: Event) -> str:
    severity = 7
    data = event.data
    raw_sev = str(data.get("severity") or data.get("risk") or "").upper()
    if raw_sev in {"CRITICAL", "HIGH", "4", "5"}:
        severity = 9 if raw_sev == "CRITICAL" else 8
    elif raw_sev in {"MEDIUM", "3"}:
        severity = 6
    elif raw_sev in {"LOW", "2"}:
        severity = 4
    extension = {
        "tenant": event.tenant_id,
        "eventId": event.event_id,
        "src": data.get("src_ip") or data.get("source") or "",
        "dst": data.get("dst_ip") or data.get("destination") or "",
        "spt": data.get("src_port") or "",
        "dpt": data.get("dst_port") or "",
        "proto": data.get("protocol") or "",
        "attackType": data.get("attack_type") or data.get("kind") or "",
        "confidence": data.get("confidence") or "",
        "reason": data.get("reason") or "",
    }
    fields = " ".join(f"{k}={_cef_escape(v)}" for k, v in extension.items() if v not in (None, ""))
    return (
        f"CEF:0|Net-Blood|Enterprise Control Plane|1.0|{event.event_type}|"
        f"Net-Blood {event.event_type}|{severity}|{fields}"
    )


def format_syslog(event: Event, host: str | None = None) -> str:
    """RFC5424 syslog line with structured event metadata."""
    hostname = host or socket.gethostname() or "netblood"
    structured = (
        f'[netblood@32473 tenant="{_cef_escape(event.tenant_id)}" '
        f'event_id="{_cef_escape(event.event_id)}" type="{_cef_escape(event.event_type)}"]'
    )
    payload = json.dumps(event.data, separators=(",", ":"), default=str)
    # Priority: facility 16 (local0) + severity 3 (error) / 5 (notice).
    pri = 16 * 8 + (3 if str(event.data.get("severity", "")).upper() in {"CRITICAL", "HIGH"} else 5)
    timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(event.ts / 1000))
    return f"<{pri}>1 {timestamp} {hostname} netblood-control-plane {event.event_id} - {structured} {payload}"


def format_splunk_hec(event: Event, token: str, *, index: str = "netblood", source: str = "netblood:control-plane") -> dict[str, Any]:
    return {
        "time": event.ts / 1000.0,
        "host": socket.gethostname() or "netblood",
        "index": index,
        "source": source,
        "sourcetype": "netblood:event",
        "event": {
            "event_id": event.event_id,
            "event_type": event.event_type,
            "tenant_id": event.tenant_id,
            "trace_id": event.trace_id,
            "producer": event.producer,
            **event.data,
        },
        "_token": token,  # stripped immediately by build_hec_request
    }


def build_hec_request(event: Event, config: dict[str, Any]) -> tuple[str, dict[str, str], bytes]:
    token = str(config.get("token") or "")
    if not token:
        raise SiemError("Splunk HEC integration requires a token")
    url = str(config.get("url") or "").strip()
    if not url:
        raise SiemError("Splunk HEC integration requires a url")
    validate_destination(url)
    payload = format_splunk_hec(event, token, index=str(config.get("index") or "netblood"))
    payload.pop("_token", None)
    return (
        url if url.endswith("/services/collector/event") else url.rstrip("/") + "/services/collector/event",
        {"Authorization": f"Splunk {token}", "Content-Type": "application/json"},
        json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8"),
    )


def validate_destination(url: str) -> None:
    if not url.startswith(("https://", "http://")):
        raise SiemError("integration url must use https:// (or http:// with AI_NIDS_SIEM_ALLOW_HTTP=1)")
    if url.startswith("http://") and os.getenv("AI_NIDS_SIEM_ALLOW_HTTP", "0") != "1":
        raise SiemError("cleartext http:// destinations require AI_NIDS_SIEM_ALLOW_HTTP=1")
    if "@" in url.split("://", 1)[1].split("/", 1)[0]:
        raise SiemError("credentials in integration url are not allowed; use token config instead")


class SiemDispatcher:
    """Deliver events to configured tenant integrations; failures are swallowed."""

    def __init__(self, store: Any) -> None:
        self.store = store
        self.stats = {"sent": 0, "failed": 0, "skipped": 0}

    def format(self, kind: str, event: Event, config: dict[str, Any]) -> tuple[str, dict[str, str], bytes]:
        if kind == "cef":
            return str(config.get("url") or ""), {"Content-Type": "text/plain"}, format_cef(event).encode("utf-8")
        if kind == "syslog":
            return str(config.get("url") or ""), {"Content-Type": "text/plain"}, format_syslog(event).encode("utf-8")
        if kind == "webhook":
            url = str(config.get("url") or "")
            body = json.dumps(
                {"event_id": event.event_id, "type": event.event_type, "tenant_id": event.tenant_id,
                 "ts": event.ts, "producer": event.producer, "data": event.data},
                separators=(",", ":"), default=str,
            ).encode("utf-8")
            headers = {"Content-Type": "application/json"}
            if config.get("token"):
                headers["Authorization"] = f"Bearer {config['token']}"
            return url, headers, body
        if kind == "splunk_hec":
            return build_hec_request(event, config)
        if kind == "json_file":
            return "", {}, format_cef(event).encode("utf-8") if config.get("format") == "cef" else json.dumps(
                {"event_id": event.event_id, "type": event.event_type, "tenant_id": event.tenant_id,
                 "ts": event.ts, "producer": event.producer, "data": event.data},
                separators=(",", ":"), default=str,
            ).encode("utf-8")
        raise SiemError(f"unsupported integration kind '{kind}'")

    def dispatch(self, event: Event) -> dict[str, int]:
        integrations = self.store.list_integrations(event.tenant_id)
        for integration in integrations:
            if integration.get("status") != "enabled":
                self.stats["skipped"] += 1
                continue
            try:
                url, headers, body = self.format(integration["kind"], event, integration.get("config") or {})
                if len(body) > MAX_EXPORT_BYTES:
                    body = body[:MAX_EXPORT_BYTES]
                if integration["kind"] == "json_file":
                    self._write_file(str((integration.get("config") or {}).get("path") or ""), body)
                else:
                    if not url:
                        raise SiemError("integration destination url is missing")
                    validate_destination(url)
                    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
                    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                        if response.status >= 300:
                            raise SiemError(f"SIEM endpoint returned HTTP {response.status}")
                self.stats["sent"] += 1
            except (SiemError, urllib.error.URLError, OSError, ValueError):
                self.stats["failed"] += 1
        return dict(self.stats)

    @staticmethod
    def _write_file(path: str, body: bytes) -> None:
        if not path:
            raise SiemError("json_file integration requires config.path")
        root = os.getenv("AI_NIDS_SIEM_EXPORT_DIR", "").strip()
        if root:
            root_abs = os.path.abspath(root)
            path_abs = os.path.abspath(os.path.join(root_abs, path))
            if not path_abs.startswith(root_abs + os.sep):
                raise SiemError("export path escapes allowed directory")
            path = path_abs
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "ab") as handle:
            handle.write(body + b"\n")
