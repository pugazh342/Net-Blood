"""Phase 2 inline prevention: Suricata EVE ingestion and rule library.

Net-Blood acts as the AI/SOC/policy brain; Suricata performs wire-speed inline
verdicts via Linux NFQUEUE. This module is platform-independent and safe by
default: inline integration is disabled, fail-open, and dry-run until an
operator explicitly opts in.
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Any

from .core import is_protected_address, now_ms
from .service import IpsService

VALID_ACTIONS = {"alert", "drop", "reject", "pass"}
VALID_SOURCES = {"et_open", "custom", "netblood"}
VALID_FAIL_POLICIES = {"open", "closed"}
UNSAFE_RULE_CHARS = set('\r\n();"\\')

INLINE_POLICY: dict[str, Any] = {
    "id": "pol-inline-suricata",
    "name": "Suricata inline high-severity response",
    "enabled": True,
    "rule_ids": [],
    "min_severity": "HIGH",
    "min_confidence": 0.9,
    "ttl_seconds": 900,
    "priority": 1,
    "actions": [{"action": "block_src", "ttl_seconds": 900}],
}


def severity_label(suricata_severity: int) -> str:
    return {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM"}.get(suricata_severity, "LOW")


def render_nftables_inline_rules(queue_number: int, fail_policy: str) -> str:
    """Generate operator-provisioned nftables NFQUEUE rules (fail-open by default)."""
    bypass = " bypass" if fail_policy == "open" else ""
    note = (
        "# Fail-open: packets bypass NFQUEUE if Suricata is unavailable."
        if fail_policy == "open"
        else "# Fail-closed: traffic stops if NFQUEUE is unavailable (use with HA/bypass NIC)."
    )
    return (
        "# Net-Blood Phase 2 inline prevention — operator-provisioned nftables table\n"
        f"{note}\n"
        "table inet netblood_inline {\n"
        "    chain nb_inline {\n"
        "        type filter hook forward priority filter - 20; policy accept;\n"
        "        ip saddr @nb_block_src counter drop\n"
        f"        queue num {queue_number}{bypass}\n"
        "    }\n"
        "}\n"
    )


def render_suricata_yaml(queue_number: int, eve_path: str) -> str:
    return (
        "# Net-Blood Phase 2 Suricata inline snippet (merge into suricata.yaml)\n"
        "nfq:\n"
        "  mode: accept\n"
        "  repeat-mark: 1\n"
        "  repeat-mask: 1\n"
        "  bypass-mark: 1\n"
        "  bypass-mask: 1\n"
        "  route-queue: 0\n"
        "\n"
        f"# Start Suricata with: suricata -q {queue_number} -c /etc/suricata/suricata.yaml\n"
        "\n"
        "outputs:\n"
        "  - eve-log:\n"
        "      enabled: yes\n"
        "      filetype: regular\n"
        f"      filename: {eve_path}\n"
        "      types:\n"
        "        - alert:\n"
        "            tagged-packets: yes\n"
        "        - flow\n"
        "        - anomaly:\n"
        "            enabled: yes\n"
        "            types:\n"
        "              decode: yes\n"
        "              stream: yes\n"
        "              applayer: yes\n"
    )


def suricatasc_command(action: str) -> list[str]:
    if action not in {"reload-rules", "ruleset-stats", "shutdown"}:
        raise ValueError(f"unsupported suricatasc action '{action}'")
    return ["suricatasc", "-c", action]


def eve_pipeline_config(vector_endpoint: str, nats_topic: str) -> str:
    return (
        "# Vector → NATS pipeline for Suricata EVE JSON → Net-Blood analytics\n"
        "[sources.suricata_eve]\n"
        'type = "file"\n'
        'include = ["/var/log/suricata/eve.json"]\n'
        'read_from = "end"\n'
        "\n"
        "[transforms.eve_parse]\n"
        'type = "remap"\n'
        'inputs = ["suricata_eve"]\n'
        "source = '''\n"
        "  . = parse_json!(.message)\n"
        "  .ingested_at = now()\n"
        "'''\n"
        "\n"
        "[sinks.nats_eve]\n"
        'type = "nats"\n'
        'inputs = ["eve_parse"]\n'
        f'subject = "{nats_topic}"\n'
        f'url = "{vector_endpoint}"\n'
        'encoding.codec = "json"\n'
    )


def _unsafe(value: str, allow_semicolon: bool = False) -> bool:
    bad = UNSAFE_RULE_CHARS - ({";"} if allow_semicolon else set())
    return any(char in bad for char in value)


def validate_rule(rule: dict[str, Any]) -> None:
    for key in (
        "id", "protocol", "source_ip", "source_port", "direction",
        "dest_ip", "dest_port", "message",
    ):
        value = str(rule.get(key) or "")
        if not value or _unsafe(value):
            raise ValueError(f"unsafe or empty rule field '{key}'")
    if rule.get("direction") not in {"->", "<>"}:
        raise ValueError("invalid rule direction")
    if rule.get("action") not in VALID_ACTIONS:
        raise ValueError(f"invalid rule action '{rule.get('action')}'")
    if rule.get("source", "custom") not in VALID_SOURCES:
        raise ValueError(f"invalid rule source '{rule.get('source')}'")
    try:
        sid = int(rule.get("sid") or 0)
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid rule sid") from exc
    if sid <= 0:
        raise ValueError("rule sid must be greater than zero")
    for key in ("threshold", "flow"):
        value = rule.get(key)
        if value is not None:
            if not str(value) or _unsafe(str(value), allow_semicolon=True):
                raise ValueError(f"unsafe {key} option")


def render_rule(rule: dict[str, Any]) -> str:
    validate_rule(rule)
    options = [f'msg:"{rule["message"]}"']
    if rule.get("flow"):
        options.append(f'flow:{rule["flow"]}')
    if rule.get("threshold"):
        options.append(f'threshold:{rule["threshold"]}')
    if rule.get("classtype"):
        options.append(f'classtype:{rule["classtype"]}')
    options.extend([
        f'sid:{int(rule["sid"])}',
        f'rev:{int(rule.get("rev") or 1)}',
        f'priority:{int(rule.get("priority") or 2)}',
    ])
    return (
        f'{rule["action"]} {rule["protocol"]} {rule["source_ip"]} {rule["source_port"]} '
        f'{rule["direction"]} {rule["dest_ip"]} {rule["dest_port"]} ({"; ".join(options)})'
    )


def parse_rule_line(line: str, source: str = "custom") -> dict[str, Any]:
    """Parse a standard single-line Suricata rule into the library schema."""
    line = line.strip()
    if "(" not in line or ")" not in line:
        raise ValueError("rule has no option block")
    open_at = line.find("(")
    close_at = line.rfind(")")
    if close_at <= open_at:
        raise ValueError("invalid rule option block")
    header = line[:open_at].split()
    if len(header) != 7:
        raise ValueError(f"expected 7 header fields, got {len(header)}")
    rule: dict[str, Any] = {
        "id": "", "action": header[0], "protocol": header[1],
        "source_ip": header[2], "source_port": header[3], "direction": header[4],
        "dest_ip": header[5], "dest_port": header[6],
        "message": "", "sid": 0, "rev": 1, "classtype": "", "priority": 2,
        "enabled": True, "source": source, "threshold": None, "flow": None,
    }
    for part in line[open_at + 1:close_at].split(";"):
        part = part.strip()
        if not part or ":" not in part:
            continue
        key, value = part.split(":", 1)
        key, value = key.strip(), value.strip()
        if key == "msg":
            rule["message"] = value.strip('"').replace('\\"', '"')
        elif key == "sid":
            rule["sid"] = int(value)
        elif key == "rev":
            rule["rev"] = int(value)
        elif key == "priority":
            rule["priority"] = int(value)
        elif key == "classtype":
            rule["classtype"] = value
        elif key == "threshold":
            rule["threshold"] = value
        elif key == "flow":
            rule["flow"] = value
    if rule["sid"] <= 0:
        raise ValueError("rule is missing a valid sid")
    rule["id"] = f"NB-RULE-{source}-{rule['sid']}"
    validate_rule(rule)
    return rule


def netblood_rules(action: str = "alert") -> list[dict[str, Any]]:
    """Translations of the seven Net-Blood deterministic rules into Suricata rules."""
    if action not in VALID_ACTIONS:
        raise ValueError(f"invalid rule action '{action}'")
    definitions = [
        ("NB-1001", "Net-Blood SYN_FLOOD", "tcp", "attempted-dos", 1,
         "type both, track by_src, count 50, seconds 10", None),
        ("NB-1002", "Net-Blood PORT_SCAN", "tcp", "attempted-recon", 2,
         "type threshold, track by_src, count 20, seconds 10", "stateless"),
        ("NB-1003", "Net-Blood DATA_EXFILTRATION", "tcp", "policy-violation", 2,
         "type threshold, track by_src, count 100, seconds 10", "established,to_server"),
        ("NB-1004", "Net-Blood BRUTE_FORCE", "tcp", "attempted-admin", 2,
         "type threshold, track by_src, count 10, seconds 10", None),
        ("NB-1005", "Net-Blood DDoS_VOLUME", "ip", "attempted-dos", 1,
         "type both, track by_dst, count 5000, seconds 1", None),
        ("NB-1006", "Net-Blood SLOW_DOS", "tcp", "attempted-dos", 3,
         "type threshold, track by_src, count 5, seconds 30", "established,to_server"),
        ("NB-1007", "Net-Blood BOTNET_BEACON", "tcp", "trojan-activity", 2,
         "type threshold, track by_src, count 30, seconds 10", "established,to_server"),
    ]
    rules = []
    for index, (rid, msg, proto, classtype, priority, threshold, flow) in enumerate(definitions):
        rules.append({
            "id": rid, "action": action, "protocol": proto,
            "source_ip": "$EXTERNAL_NET", "source_port": "any", "direction": "->",
            "dest_ip": "$HOME_NET", "dest_port": "any", "message": msg,
            "sid": 9_001_001 + index, "rev": 1, "classtype": classtype,
            "priority": priority, "enabled": True, "source": "netblood",
            "threshold": threshold, "flow": flow,
        })
    return rules


class RuleLibrary:
    """Suricata rule library with staged validation before promotion."""

    def __init__(self, rules: list[dict[str, Any]] | None = None) -> None:
        self.rules: dict[str, dict[str, Any]] = {}
        for rule in rules if rules is not None else netblood_rules("alert"):
            validate_rule(rule)
            self.rules[rule["id"]] = dict(rule)

    def list(self) -> list[dict[str, Any]]:
        return [dict(rule) for rule in self.rules.values()]

    def upsert(self, rule: dict[str, Any]) -> dict[str, Any]:
        validate_rule(rule)
        saved = dict(rule)
        self.rules[saved["id"]] = saved
        return saved

    def set_enabled(self, rule_id: str, enabled: bool) -> dict[str, Any] | None:
        rule = self.rules.get(rule_id)
        if rule is None:
            return None
        rule["enabled"] = bool(enabled)
        return dict(rule)

    def set_action(self, rule_id: str, action: str) -> dict[str, Any] | None:
        if action not in VALID_ACTIONS:
            raise ValueError(f"invalid rule action '{action}'")
        rule = self.rules.get(rule_id)
        if rule is None:
            return None
        rule["action"] = action
        return dict(rule)

    def remove(self, rule_id: str) -> bool:
        return self.rules.pop(rule_id, None) is not None

    def stage(self, candidates: list[dict[str, Any]]) -> dict[str, Any]:
        errors: list[str] = []
        seen_sids: set[int] = set()
        seen_ids: set[str] = set()
        for rule in candidates:
            rid = str(rule.get("id") or "")
            try:
                validate_rule(rule)
            except ValueError as exc:
                errors.append(f"{rid or '?'}: {exc}")
            sid = int(rule.get("sid") or 0)
            if sid in seen_sids:
                errors.append(f"{rid}: duplicate sid {sid} in staged set")
            seen_sids.add(sid)
            if rid in seen_ids:
                errors.append(f"{rid}: duplicate id in staged set")
            seen_ids.add(rid)
            replaces_existing = rid in self.rules
            if sid in {int(r.get("sid") or 0) for r in self.rules.values()} and not replaces_existing:
                errors.append(f"{rid}: sid {sid} already active")
        return {"valid": not errors, "errors": errors, "staged": candidates}

    def promote(self, staged: dict[str, Any]) -> int:
        if not staged.get("valid"):
            raise ValueError("staged update is not valid")
        for rule in staged["staged"]:
            self.upsert(rule)
        return len(staged["staged"])

    def render_enabled(self) -> str:
        return "\n".join(render_rule(rule) for rule in self.rules.values() if rule.get("enabled"))


def timestamp_ms(value: str, fallback: int) -> int:
    if not value:
        return fallback
    try:
        return max(0, int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() * 1000))
    except (ValueError, OverflowError, OSError):
        return fallback


def is_allowed_source(ip: str, allowlist: list[str]) -> bool:
    return is_protected_address(ip) or any(
        pattern == ip or ("/" in pattern and _cidr_contains(pattern, ip))
        for pattern in allowlist
    )


def _cidr_contains(cidr: str, ip: str) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False


def parse_eve_ndjson(payload: str | list[dict[str, Any]], fallback_ts_ms: int | None = None) -> tuple[list[dict[str, Any]], int]:
    """Parse EVE JSON (NDJSON string or list of dicts); tolerate bad lines."""
    fallback = now_ms() if fallback_ts_ms is None else fallback_ts_ms
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)], 0
    events: list[dict[str, Any]] = []
    invalid = 0
    for line in str(payload).splitlines():
        if not line.strip():
            continue
        try:
            parsed = json.loads(line)
            if not isinstance(parsed, dict):
                invalid += 1
                continue
            events.append(parsed)
        except json.JSONDecodeError:
            invalid += 1
    return events, invalid


def enforcement_signal(event: dict[str, Any], max_severity: int,
                       allowlist: list[str], fallback_ts_ms: int) -> dict[str, Any] | None:
    """Map a high-severity EVE alert into the IPS TriggerEvent contract."""
    if event.get("event_type") != "alert":
        return None
    alert = event.get("alert") or {}
    if not isinstance(alert, dict):
        return None
    try:
        sev = int(alert.get("severity") or 0)
    except (TypeError, ValueError):
        return None
    if sev <= 0 or sev > max(1, max_severity):
        return None
    src_ip = str(event.get("src_ip") or "").strip()
    if not src_ip or is_allowed_source(src_ip, allowlist):
        return None
    sid = int(alert.get("signature_id") or 0)
    ts = timestamp_ms(str(event.get("timestamp") or ""), fallback_ts_ms)
    flow_id = event.get("flow_id")
    event_id = f"eve:{flow_id}:{sid}" if flow_id is not None else f"eve:{ts}:{sid}"
    return {
        "event_id": event_id,
        "rule_id": f"SURICATA:{sid}" if sid else "SURICATA:unknown",
        "severity": severity_label(sev),
        "confidence": 1.0 if sev <= 2 else 0.6,
        "is_attack": True,
        "src_ip": src_ip,
        "dst_ip": event.get("dest_ip"),
        "src_port": event.get("src_port"),
        "dst_port": event.get("dest_port"),
        "protocol": event.get("proto"),
        "ts_ms": ts,
        "signature": str(alert.get("signature") or alert.get("category") or ""),
    }


class InlineManager:
    """Suricata inline integration facade backed by the Phase 1 IpsService."""

    def __init__(self, service: IpsService) -> None:
        self.service = service
        self.enabled = os.getenv("AI_NIDS_IPS_INLINE", "0").strip() == "1"
        self.fail_policy = os.getenv("AI_NIDS_IPS_INLINE_FAIL_POLICY", "open").strip().lower()
        if self.fail_policy not in VALID_FAIL_POLICIES:
            self.fail_policy = "open"
        self.dry_run = os.getenv("AI_NIDS_IPS_INLINE_DRY_RUN", "1").strip() != "0"
        try:
            self.queue_number = int(os.getenv("AI_NIDS_IPS_INLINE_QUEUE", "0").strip())
        except ValueError:
            self.queue_number = 0
        self.eve_path = os.getenv("AI_NIDS_EVE_PATH", "/var/log/suricata/eve.json")
        self.min_severity = 2
        self.rules = RuleLibrary()
        self.last_ingest: dict[str, Any] = {"parsed": 0, "invalid": 0, "signals": 0, "decisions": 0}
        self._init_db()
        self._load_rules()
        self._ensure_policy()

    def _ensure_policy(self) -> None:
        """Seed the lower-priority Suricata response policy if absent."""
        if not any(p.get("id") == INLINE_POLICY["id"] for p in self.service.engine.policies):
            self.service.upsert_policy(dict(INLINE_POLICY), actor="inline-bootstrap")

    def _init_db(self) -> None:
        with self.service.store.lock:
            self.service.store.connection.executescript(
                "CREATE TABLE IF NOT EXISTS ips_suricata_rules ("
                "id TEXT PRIMARY KEY, doc TEXT NOT NULL);"
            )
            self.service.store.connection.commit()

    def _load_rules(self) -> None:
        with self.service.store.lock:
            rows = self.service.store.connection.execute(
                "SELECT doc FROM ips_suricata_rules"
            ).fetchall()
        if rows:
            self.rules = RuleLibrary([json.loads(row["doc"]) for row in rows])

    def _save_rules(self) -> None:
        with self.service.store.lock:
            conn = self.service.store.connection
            conn.execute("DELETE FROM ips_suricata_rules")
            for rule in self.rules.list():
                conn.execute(
                    "INSERT INTO ips_suricata_rules(id,doc) VALUES(?,?)",
                    (rule["id"], json.dumps(rule)),
                )
            conn.commit()

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "dry_run": self.dry_run,
            "fail_policy": self.fail_policy,
            "queue_number": self.queue_number,
            "eve_path": self.eve_path,
            "min_severity": self.min_severity,
            "rule_count": len(self.rules.rules),
            "last_ingest": dict(self.last_ingest),
            "nftables_rules": render_nftables_inline_rules(self.queue_number, self.fail_policy),
            "suricata_yaml": render_suricata_yaml(self.queue_number, self.eve_path),
            "suricatasc_reload": suricatasc_command("reload-rules"),
            "eve_pipeline": eve_pipeline_config("nats://127.0.0.1:4222", "netblood.eve.alerts"),
            "platform": "linux-inline-suricata",
            "note": "Inline NFQUEUE config is generated for operator provisioning; "
                    "Windows remains reactive-firewall only.",
        }

    def configure(self, enabled: bool, fail_policy: str, queue_number: int,
                  dry_run: bool | None = None) -> dict[str, Any]:
        if fail_policy not in VALID_FAIL_POLICIES:
            raise ValueError(f"invalid fail policy '{fail_policy}'")
        if not 0 <= queue_number <= 65535:
            raise ValueError("queue_number must be 0..65535")
        self.enabled = bool(enabled)
        self.fail_policy = fail_policy
        self.queue_number = int(queue_number)
        if dry_run is not None:
            self.dry_run = bool(dry_run)
        self.service._audit(now_ms(), "operator", "inline_config", "ok",
                            detail=f"enabled={self.enabled} fail_policy={self.fail_policy} "
                                   f"queue={self.queue_number} dry_run={self.dry_run}")
        return self.status()

    def stage_rules(self, candidates: list[dict[str, Any]]) -> dict[str, Any]:
        return self.rules.stage(candidates)

    def promote_rules(self, staged: dict[str, Any]) -> dict[str, Any]:
        count = self.rules.promote(staged)
        self._save_rules()
        self.service._audit(now_ms(), "operator", "inline_rule_update", "ok",
                            detail=f"promoted {count} rules; reload Suricata via suricatasc")
        return {"promoted": count, "rules": self.rules.list()}

    def upsert_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        saved = self.rules.upsert(rule)
        self._save_rules()
        self.service._audit(now_ms(), "operator", "inline_rule_upsert", "ok",
                            target=saved["id"], detail=saved["message"])
        return saved

    def toggle_rule(self, rule_id: str, enabled: bool) -> dict[str, Any] | None:
        rule = self.rules.set_enabled(rule_id, enabled)
        if rule:
            self._save_rules()
            self.service._audit(now_ms(), "operator", "inline_rule_toggle", "ok",
                                target=rule_id, detail=f"enabled={enabled}")
        return rule

    def set_rule_action(self, rule_id: str, action: str) -> dict[str, Any] | None:
        rule = self.rules.set_action(rule_id, action)
        if rule:
            self._save_rules()
            self.service._audit(now_ms(), "operator", "inline_rule_action", "ok",
                                target=rule_id, detail=f"action={action}")
        return rule

    def ingest_eve(self, payload: str | list[dict[str, Any]]) -> dict[str, Any]:
        """Ingest EVE JSON. Enforces only when inline is enabled AND dry_run is false."""
        ts = now_ms()
        events, invalid = parse_eve_ndjson(payload, ts)
        allowlist = [p for p in self.service.engine.blocklist.allow]
        signals = [
            signal for event in events
            if (signal := enforcement_signal(event, self.min_severity, allowlist, ts)) is not None
        ]
        decisions: list[dict[str, Any]] = []
        enforce = self.enabled and not self.dry_run
        if enforce:
            self._ensure_policy()
        for signal in signals:
            if enforce:
                decisions.extend(self.service.process_event(signal))
            else:
                decisions.append({
                    "event_id": signal["event_id"],
                    "rule_id": signal["rule_id"],
                    "severity": signal["severity"],
                    "target": signal["src_ip"],
                    "state": "simulated",
                    "simulated": True,
                    "reason": f"inline {'disabled' if not self.enabled else 'dry-run'}: {signal['signature']}",
                })
        self.last_ingest = {
            "parsed": len(events), "invalid": invalid,
            "signals": len(signals), "decisions": len(decisions),
        }
        self.service._audit(ts, "automation", "eve_ingest", "ok",
                            detail=f"parsed={len(events)} signals={len(signals)} "
                                   f"enforced={enforce} decisions={len(decisions)}")
        return {
            "parsed": len(events),
            "invalid": invalid,
            "signals": signals,
            "decisions": decisions,
            "enforced": enforce,
            "fail_policy": self.fail_policy,
        }


_INLINE_MANAGER: InlineManager | None = None


def init_inline(service: IpsService) -> InlineManager:
    global _INLINE_MANAGER
    _INLINE_MANAGER = InlineManager(service)
    return _INLINE_MANAGER


def get_inline() -> InlineManager:
    if _INLINE_MANAGER is None:
        raise RuntimeError("Inline manager is not initialized")
    return _INLINE_MANAGER
