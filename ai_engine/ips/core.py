"""Framework-free IPS domain core: severity, CIDR, blocklist, audit, policy engine.

This is the Python reference implementation of ``crates/enforcement``. It is
intentionally free of FastAPI/sqlite so it can be unit-tested in isolation.
"""

from __future__ import annotations

import time
from collections import deque
from typing import Any

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
PROTECTED_ADDRESSES = {"127.0.0.1", "0.0.0.0", "::1", "::"}

MODE_IDS = "ids"
MODE_MONITOR = "monitor"
MODE_SAFE = "safe"
MODE_AI = "ai"
VALID_MODES = {MODE_IDS, MODE_MONITOR, MODE_SAFE, MODE_AI}

BLOCK_WINDOW_MS = 60_000
DEFAULT_MAX_BLOCKS_PER_MINUTE = 200


def now_ms() -> int:
    return int(time.time() * 1000)


def severity_rank(severity: str | None) -> int:
    return SEVERITY_RANK.get(str(severity or "").strip().upper(), 0)


def is_protected_address(value: str) -> bool:
    host = str(value or "").split("/", 1)[0].strip()
    return host in PROTECTED_ADDRESSES


def _ipv4_bytes(value: str) -> bytes | None:
    parts = value.split(".")
    if len(parts) != 4:
        return None
    try:
        return bytes(int(part) for part in parts)
    except ValueError:
        return None


def cidr_contains(cidr: str, ip: str) -> bool:
    if "/" not in cidr:
        return False
    network, prefix_text = cidr.split("/", 1)
    try:
        prefix = int(prefix_text)
    except ValueError:
        return False
    if not 0 <= prefix <= 32:
        return False
    network_bytes = _ipv4_bytes(network)
    ip_bytes = _ipv4_bytes(ip)
    if network_bytes is None or ip_bytes is None:
        return False
    if prefix == 0:
        return True
    mask = ((1 << 32) - 1) << (32 - prefix) & 0xFFFFFFFF
    network_value = int.from_bytes(network_bytes, "big")
    ip_value = int.from_bytes(ip_bytes, "big")
    return (network_value & mask) == (ip_value & mask)


def classify_target(target: str) -> str:
    if "/" in target:
        return "cidr"
    if "-" in target and ":" in target:
        return "tuple"
    return "ip"


class KillSwitch:
    def __init__(self) -> None:
        self.engaged = False
        self.engaged_at_ms: int | None = None
        self.reason: str | None = None

    def engage(self, ts: int, reason: str) -> None:
        self.engaged = True
        self.engaged_at_ms = ts
        self.reason = reason

    def release(self) -> None:
        self.engaged = False
        self.engaged_at_ms = None
        self.reason = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "engaged": self.engaged,
            "engaged_at_ms": self.engaged_at_ms,
            "reason": self.reason,
        }


class Blocklist:
    """TTL-aware block entries with allowlist precedence (exact + IPv4 CIDR)."""

    def __init__(self) -> None:
        self.entries: dict[str, dict[str, Any]] = {}
        self.allow: set[str] = set()

    def allow_add(self, target: str) -> None:
        self.allow.add(target.strip())

    def is_allowed(self, target: str) -> bool:
        target = str(target or "").strip()
        if is_protected_address(target) or target in self.allow:
            return True
        if "/" not in target and "-" not in target:
            for pattern in self.allow:
                if "/" in pattern and cidr_contains(pattern, target):
                    return True
        return False

    def add(self, entry: dict[str, Any]) -> None:
        target = entry["target"]
        if self.is_allowed(target):
            raise ValueError(f"target is protected/allowlisted: {target}")
        self.entries[target] = entry

    def remove(self, target: str) -> dict[str, Any] | None:
        return self.entries.pop(target, None)

    def get(self, target: str) -> dict[str, Any] | None:
        return self.entries.get(target)

    def is_blocked(self, target: str, ts: int) -> bool:
        if self.is_allowed(target):
            return False
        entry = self.entries.get(target)
        return bool(entry and not self._expired(entry, ts))

    @staticmethod
    def _expired(entry: dict[str, Any], ts: int) -> bool:
        expires = entry.get("expires_ms")
        return expires is not None and ts >= int(expires)

    def revoke_expired(self, ts: int) -> list[dict[str, Any]]:
        expired = [target for target, entry in self.entries.items() if self._expired(entry, ts)]
        return [self.entries.pop(target) for target in expired]

    def active(self, ts: int) -> list[dict[str, Any]]:
        return [entry for entry in self.entries.values() if not self._expired(entry, ts)]


def _fnv1a64(text: str) -> str:
    value = 0xCBF29CE484222325
    for byte in text.encode("utf-8"):
        value ^= byte
        value = (value * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{value:016x}"


_GENESIS = "0000000000000000"


class AuditLog:
    """Append-only hash-chained audit events."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self.last_hash = _GENESIS

    def load(self, events: list[dict[str, Any]]) -> None:
        self.events = list(events)
        self.last_hash = self.events[-1]["hash"] if self.events else _GENESIS

    @staticmethod
    def _digest(prev: str, seq: int, ts: int, actor: str, kind: str,
                target: str | None, decision_id: str | None, result: str, detail: str) -> str:
        payload = "|".join([
            prev, str(seq), str(ts), actor, kind, target or "",
            decision_id or "", result, detail,
        ])
        return _fnv1a64(payload)

    def append(self, ts: int, actor: str, kind: str, result: str,
               target: str | None = None, decision_id: str | None = None,
               detail: str = "") -> dict[str, Any]:
        seq = len(self.events) + 1
        event_hash = self._digest(
            self.last_hash, seq, ts, actor, kind, target, decision_id, result, detail
        )
        event = {
            "seq": seq, "ts_ms": ts, "actor": actor, "kind": kind,
            "target": target, "decision_id": decision_id, "result": result,
            "detail": detail, "prev_hash": self.last_hash, "hash": event_hash,
        }
        self.events.append(event)
        self.last_hash = event_hash
        return event

    def verify_chain(self) -> bool:
        previous = _GENESIS
        for event in self.events:
            if event["prev_hash"] != previous:
                return False
            expected = self._digest(
                event["prev_hash"], event["seq"], event["ts_ms"], event["actor"],
                event["kind"], event.get("target"), event.get("decision_id"),
                event["result"], event.get("detail", ""),
            )
            if event["hash"] != expected:
                return False
            previous = event["hash"]
        return True


class PolicyEngine:
    """Evaluate detection events against policies and produce IPS decisions."""

    def __init__(self, mode: str = MODE_IDS) -> None:
        self.mode = mode if mode in VALID_MODES else MODE_IDS
        self.kill_switch = KillSwitch()
        self.blocklist = Blocklist()
        self.policies: list[dict[str, Any]] = []
        self.max_blocks_per_minute = DEFAULT_MAX_BLOCKS_PER_MINUTE
        self._recent_blocks: deque[int] = deque()
        self._seq = 0

    def bootstrap_protected(self, extra_allow: list[str] | None = None) -> None:
        for pattern in extra_allow or []:
            if pattern and pattern.strip():
                self.blocklist.allow_add(pattern.strip())

    def set_mode(self, mode: str) -> None:
        if mode not in VALID_MODES:
            raise ValueError(f"invalid IPS mode: {mode}")
        self.mode = mode

    def engage_kill_switch(self, ts: int, reason: str) -> None:
        self.kill_switch.engage(ts, reason)

    def release_kill_switch(self) -> None:
        self.kill_switch.release()

    def add_policy(self, policy: dict[str, Any]) -> None:
        self.policies = [p for p in self.policies if p.get("id") != policy.get("id")]
        self.policies.append(policy)
        self.policies.sort(key=lambda p: int(p.get("priority", 0)), reverse=True)

    def remove_policy(self, policy_id: str) -> dict[str, Any] | None:
        for index, policy in enumerate(self.policies):
            if policy.get("id") == policy_id:
                return self.policies.pop(index)
        return None

    def _new_id(self, ts: int) -> str:
        self._seq += 1
        return f"dec-{ts}-{self._seq:06d}"

    def _rate_budget_available(self, ts: int) -> bool:
        while self._recent_blocks and ts - self._recent_blocks[0] >= BLOCK_WINDOW_MS:
            self._recent_blocks.popleft()
        if len(self._recent_blocks) >= self.max_blocks_per_minute:
            return False
        self._recent_blocks.append(ts)
        return True

    @staticmethod
    def _policy_matches(policy: dict[str, Any], event: dict[str, Any]) -> bool:
        if not policy.get("enabled", True) or not event.get("is_attack"):
            return False
        rule_ids = policy.get("rule_ids") or []
        if rule_ids:
            rule = event.get("rule_id")
            if rule not in rule_ids:
                return False
        if severity_rank(event.get("severity")) < severity_rank(policy.get("min_severity", "HIGH")):
            return False
        if float(event.get("confidence") or 0.0) < float(policy.get("min_confidence") or 0.0):
            return False
        return True

    @staticmethod
    def _primary_action(policy: dict[str, Any]) -> str:
        block_family = {"block_src", "block_dst", "block_5tuple", "blackhole"}
        for spec in policy.get("actions") or []:
            if spec.get("action") in block_family:
                return spec["action"]
        return "block_src"

    def evaluate(self, event: dict[str, Any], ts: int | None = None) -> list[dict[str, Any]]:
        ts = ts if ts is not None else now_ms()
        if self.kill_switch.engaged or self.mode == MODE_IDS or not event.get("is_attack"):
            return []

        policy = next((p for p in self.policies if self._policy_matches(p, event)), None)
        if policy is None:
            return []

        target = (event.get("src_ip") or "").strip()
        if not target or self.blocklist.is_allowed(target):
            return []

        ttl = int(policy.get("ttl_seconds", 900))
        primary = self._primary_action(policy)

        if self.mode == MODE_MONITOR:
            return [self._decision(
                ts, event, policy, primary, target, ttl,
                state="simulated", simulated=True,
                reason=f"{policy.get('name')} (monitor: would {primary})",
            )]

        if not self._rate_budget_available(ts):
            return []

        decision_id = self._new_id(ts)
        entry = {
            "target": target,
            "kind": classify_target(target),
            "reason": policy.get("name", "policy"),
            "source": f"event:{event.get('event_id')}",
            "created_ms": ts,
            "expires_ms": ts + ttl * 1000,
            "decision_id": decision_id,
        }
        try:
            self.blocklist.add(entry)
        except ValueError:
            return []

        decisions = [self._decision(
            ts, event, policy, primary, target, ttl,
            state="enforced", simulated=False, decision_id=decision_id,
            reason=f"{policy.get('name')} matched {event.get('rule_id') or ''}".strip(),
        )]

        block_family = {"block_src", "block_dst", "block_5tuple", "blackhole"}
        for spec in policy.get("actions") or []:
            action = spec.get("action")
            if action == primary or action in block_family:
                continue
            decisions.append(self._decision(
                ts, event, policy, action, target, spec.get("ttl_seconds"),
                state="enforced", simulated=False,
                reason=f"{policy.get('name')} companion action",
            ))
        return decisions

    def _decision(self, ts, event, policy, action, target, ttl, *,
                  state, simulated, reason, decision_id=None) -> dict[str, Any]:
        return {
            "decision_id": decision_id or self._new_id(ts),
            "event_id": event.get("event_id", ""),
            "ts_ms": ts,
            "mode": self.mode,
            "action": action,
            "target": target,
            "ttl_seconds": ttl,
            "reason": reason,
            "policy_id": policy.get("id", ""),
            "state": state,
            "simulated": simulated,
        }

    def manual_block(self, target: str, ttl_seconds: int, reason: str,
                     ts: int | None = None) -> dict[str, Any]:
        ts = ts if ts is not None else now_ms()
        if self.blocklist.is_allowed(target):
            raise ValueError(f"target is protected/allowlisted: {target}")
        decision_id = self._new_id(ts)
        self.blocklist.add({
            "target": target, "kind": classify_target(target), "reason": reason,
            "source": "manual", "created_ms": ts,
            "expires_ms": ts + int(ttl_seconds) * 1000, "decision_id": decision_id,
        })
        return {
            "decision_id": decision_id, "event_id": "manual", "ts_ms": ts,
            "mode": self.mode, "action": "block_src", "target": target,
            "ttl_seconds": ttl_seconds, "reason": reason, "policy_id": "manual",
            "state": "enforced", "simulated": False,
        }

    def revoke(self, target: str) -> dict[str, Any] | None:
        return self.blocklist.remove(target)
